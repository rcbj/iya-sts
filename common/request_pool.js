// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: request_pool.js
//
// ---------------------------------------------------------------------------
// THE FRONT PROCESS'S END OF THE REQUEST WORKERS: START, ROUTE, PROXY, DRAIN.
//
// **A WORKER IS A THREAD SINCE #364 (2026-09-30)** — a `worker_threads`
// Worker of this process, with its own V8 isolate, heap and event loop — and
// it was a forked process until then. Everything else about it is as it was:
// it loads the whole stack, answers real HTTP on its own unix socket, and
// shares state with this thread through the store and its change log, never
// through memory. `startThread()` is the one function that knows it is a
// thread; the rest of this file speaks to `entry.child` as it spoke to a
// ChildProcess, and still says "fork" for starting one. Two consequences run
// through it: a worker's id is its `threadId` (every thread has this
// process's pid), and a worker's heap exhaustion is ERR_WORKER_OUT_OF_MEMORY
// where it was a SIGABRT. The default is ONE worker where the store
// coordinates (`process_memory.ts`'s `requestWorkers()`).
//
// `request_worker.ts` says what a worker is and why it speaks real HTTP over a
// unix socket. This file is the half that runs where the sockets are, and its
// job is the sentence the whole change exists for: **the front process should
// be doing request/response I/O and nothing else.**
//
// So the middleware below does exactly four things — read the request, choose a
// worker, stream it there, stream the answer back — and every one of them is
// I/O. No handler runs here for a dispatched path.
//
// ---------------------------------------------------------------------------
// ROUTING: AFFINITY WHERE THERE IS A SESSION, FANOUT WHERE THERE IS NOT.
//
// This is the one place the two halves of the design meet, and the distinction
// is NOT "stateful versus stateless" — it is **sessionless versus
// session-bearing**, which is a different cut and the one that decides routing:
//
//   * **SESSIONLESS.** `/scim/v2`, `/ldap`-backed console reads, `/xacml` and
//     `/admin-api` carry their own credential on every request and name their
//     own target. Nothing about one request has to be remembered to answer the
//     next, so they FAN OUT to the least-loaded worker. They are not stateless
//     — SCIM and LDAP writes mutate the directory every other family reads —
//     but that is a question about the STATE CHANNEL and not about which worker
//     answers.
//   * **SESSION-BEARING.** Everything a browser does — the authorization
//     endpoint, both SAML profiles, WS-Federation, the portal, the console —
//     hangs off a sign-on session, so those requests hold AFFINITY to one
//     worker, keyed on the session cookie.
//
// **AFFINITY IS A LOCALITY MEASURE AND NEVER A CORRECTNESS ONE**, and that has
// to be said here because this file is where somebody will be tempted to rely
// on it. Of the stores this service keeps, only the sign-on sessions and the
// pending authentication records are per-session; authorization codes, the
// token registry, credential offers, SAML artifacts, the KDC replay cache, the
// SCIM nonces, the SPIFFE registry, the directory, the realm table, the
// settings, the statistics and the audit log are all read by a request other
// than the one that wrote them. Correctness for every one of those comes from
// the state channel. What affinity buys is that one person's requests queue
// behind each other instead of interleaving across the pool.
//
// ---------------------------------------------------------------------------
// THE ALLOW-LIST STARTS EMPTY, AND THAT IS THE SAFETY PROPERTY.
//
// `workers.dispatch` names the path prefixes that go to a worker. With nothing
// in it — the default — this middleware calls `next()` for everything and the
// service behaves exactly as it did, which is what made this landable before
// the state channel existed.
//
// **THE STATE CHANNEL IS `persistence_replication.js` AND THERE IS NO
// `state_channel.js` (corrected 2026-09-12).** This block named one, and so did
// `request_worker.js`'s header; no such file was ever written. What was built
// instead is the thing `common/CLAUDE.md` argues at length — a worker is just
// ANOTHER PROCESS AGAINST THE STORE, running the same four startup steps from
// `service_state.js`, reconciled by the change log in
// `persistence/persistence_replication.js`. A reader following either sentence
// went looking for a file that does not exist and could reasonably have
// concluded the channel was unfinished.
//
// So the rule for adding a prefix is not "wait for a module" — it is
// `start()`'s refusal below: **nothing may be dispatched unless this process is
// coordinating**, and what decides whether a store is reachable from a worker
// is whether its changes are rows in `sts_changes`.
//
// **A REQUEST IS NEVER SILENTLY HALF-DISPATCHED.** If a worker cannot be
// reached the request is answered 503 with a sentence naming the pool, rather
// than falling back to running the handler here: a fallback would mean the same
// path is served from two processes depending on timing, which is the shape of
// bug that shows up as one caller in a thousand seeing stale state.
// ---------------------------------------------------------------------------

const path = require('path');
const os = require('os');
const fs = require('fs');
const http = require('http');
const EventEmitter = require('events');
const workerThreads = require('worker_threads');
// The channel's other half (#364): a message a thread posts has its Buffers
// turned back into Buffers here, as the thread does for what it receives.
const WorkerChannel = require('./worker_channel');
const bunyan = require('bunyan');
const config = require('./config');
// The one place this service hashes and draws random values (#453). A leaf
// over `config`, so this require cannot close a cycle.
const stsCrypto = require('./crypto');
// A LEAF (rule 3) — it registers no route, so requiring it here cannot move one
// and cannot join a cycle. It is the shared-key registry this file arbitrates;
// see keystore.js's block above storedFor().
const keystore = require('./keystore');
// A LEAF with no requires: the failure codes on the log lines and the 502s and
// 503s below. See common/error_codes.js.
const errorCodes = require('./error_codes');
// Which listener a request arrived on (#472), for LISTENER_HEADER. A LEAF: it
// requires the settings, the realms and the catalogue of applications.
const listenerMap = require('./listener_map');
// Who a request came from, a LEAF (config, net, bunyan). See the
// `x-forwarded-for` line in proxy() below.
const clientAddress = require('./client_address');
// A LEAF: the affinity maps below, described to `/admin/caches` (#74).
const cacheRegistry = require('./cache_registry');
const lingeringClose = require('./lingering_close');
// A LEAF: where a dispatched request's time goes (#820).
const requestPhases = require('./request_phases');
// The HTTP/2 authority rule (#407): a leaf (node, express, the error-code
// table).
const Http2Express = require('./http2_express');
// A LEAF (config, error_codes, node's own modules): every process's heap
// budget, which fork() hands each worker, and the container's OOM-kill count,
// which reap() reads for a worker that was SIGKILLed (#341).
const processMemory = require('./process_memory');
// A LEAF (worker_threads, perf_hooks, bunyan): a worker's name for the
// scheduler's run lines (#2614).
const threadActivity = require('./thread_activity');
const HttpStatus = require('./http_status');
// THE JA4 READER (#62 P0) IS REQUIRED LAZILY, in `clientHelloModule()`
// below: this file is loaded by `app.js` before the composition root defers
// instance building, and a load here would build `tls/client_hello`'s
// default instance before the root could install its own.

let logLevelProblem = null;
const log = bunyan.createLogger({
  name: 'request_pool',
  level: (function () {
    try {
      return config.value('global.logLevel') || 'info';
    } catch (e) {
      logLevelProblem = e;
      return 'info';
    }
  })()
});
if (logLevelProblem) {
  log.debug('No log level could be read, so info: ' +
            logLevelProblem.message);
}

const WORKER_MODULE = path.join(__dirname, 'request_worker.js');

// ---------------------------------------------------------------------------
// THE SERVER CERTIFICATE, HANDED IN BY `server.js` BEFORE THE POOL STARTS.
//
// An INVERTED HOOK for the reason `admin.js` has its many slots (rule 3e):
// this file is loaded by `app.js`, which is above every route, and
// `tls/tls_server.js` sits at 20 in the require order — so a require in the
// obvious direction would drag every /tls route to the front of the router
// (rule 1). The material travels
// the other way instead, filled once, before any worker is forked.
// ---------------------------------------------------------------------------
let tlsMaterial = null;
// (The OpenID4VCI request-encryption key used to be held here and handed down
// the fork beside the certificate. It is a member of each realm's key set since
// 2026-09-12 and travels on the key channel with the rest of it — see
// `common/helpers.js`'s makeRequestEncryptionKey().)
// Workers announce their own commits (see receiveCommitted()), so proxy()
// must NOT bump the generation when a response goes out — doing both would
// move it twice per write and make every worker permanently one behind.
// Writes that have been ANSWERED and not yet reported committed, as TICKETS.
//
// **A COUNTER WAS NOT ENOUGH AND THE DIFFERENCE IS THE WHOLE OF THIS BLOCK.**
// The first version counted outstanding writes and made a reader wait for the
// count to reach ZERO — which under continuous traffic it never does, because
// the next request arrives before the last one is confirmed. A dispatched run
// measured 52 waits giving up at their 2000ms bound, and a wait that gives up
// serves exactly the stale read it was there to prevent.
//
// What a reader actually needs is narrower: everything answered BEFORE IT
// ARRIVED must be committed. Anything answered after is not its business. So
// each answered request takes a ticket, a reader remembers the ticket count it
// arrived at, and it waits only until every ticket at or below that number is
// confirmed. That terminates under load, because the tickets a reader is
// waiting for are a fixed, finite set that cannot grow while it waits.
let issuedTickets = 0;
let outstanding = new Set();
// Tickets whose response has finished — see blockedBelow().
let finishedTickets = new Set();
// WHEN each of those finished, which is what reapStuckTickets() needs and
// nothing else reads. Kept beside the set rather than on the worker entry
// because the reaper walks `outstanding`, and a ticket's owner is exactly what
// a lost announcement makes unreliable.
const finishedAt = new Map();
let ticketWaiters = [];

// ---------------------------------------------------------------------------
// WHAT EACH TICKET WAS, FOR THE LINE THAT DROPS ONE (#620, 2026-10-14).
//
// STS-WORKER-0008 said how many tickets it dropped and nothing else, so six
// of them under a bulk load on 8081 left nothing to go on but timestamps: not
// the request, not the worker, not whether that worker had announced anything
// at all since. Those are the two causes the line names, and they are told
// apart by exactly that last fact — a worker that has said NOTHING since it
// answered is stalled or stuck in a flush; one that has announced since
// without naming the ticket has lost it.
//
// ticket -> { what, entry, dispatchedAt, answeredAt, heardAtAnswer }.
// Written at dispatch and forgotten wherever the ticket is, so it holds what
// `outstanding` holds and no more. `what` is the method and path (no query
// string) or the operation's kind — never a body, an identity or a header.
// ---------------------------------------------------------------------------
const ticketInfo = new Map();

// Forgets a ticket's description; called beside every `outstanding.delete()`.
// And its CLIENT KEYS (2026-10-22, #820): every way a ticket ends — announced,
// abandoned, reaped, its worker gone — passes here, so this is the one place
// a key's set of outstanding tickets is kept honest. See clientStateFor().
function forgetTicket(ticket) {
  log.debug("Entering forgetTicket().");
  const info = ticketInfo.get(ticket);
  if (info && info.keys) {
    for (let i = 0; i < info.keys.length; i++) {
      const state = clientStates.get(info.keys[i]);
      if (state) {
        state.tickets.delete(ticket);
      }
    }
  }
  spilledTickets.delete(ticket);
  ticketInfo.delete(ticket);
  log.debug("Leaving forgetTicket().");
}

// One dropped ticket, in a phrase: what it was, which worker answered it, how
// long ago, and whether that worker has announced anything since. `now` is
// reapStuckTickets()' clock, which a test moves; absent, it is the time.
/**
 * Describes one outstanding ticket for STS-WORKER-0008.
 *
 * @param ticket - the ticket number
 * @param now - optional; the current time in milliseconds
 * @returns the description
 */
function describeTicket(ticket, now) {
  log.debug("Entering describeTicket().");
  const info = ticketInfo.get(ticket);
  if (!info) {
    log.debug("Leaving describeTicket(). Nothing recorded.");
    return 'ticket ' + ticket + ' (not recorded)';
  }
  // THE ENTRY ITSELF, not a pid looked up in the table: a worker that died
  // has had its tickets released by reap(), so the owner of a ticket reaped
  // here is one that is still running.
  const owner = info.entry;
  const at = now || Date.now();
  const secs = function (since) {
    return since ? ((at - since) / 1000).toFixed(1) + 's' : '?';
  };
  const heard = (owner.announcements || 0) - info.heardAtAnswer;
  let state;
  if (heard > 0) {
    state = 'that worker has announced ' + heard + ' commit(s) since without ' +
      'naming it (last ' + secs(owner.lastAnnouncedAt) + ' ago): LOST';
  } else {
    state = 'that worker has announced nothing since (' +
      (owner.lastAnnouncedAt
        ? 'last ' + secs(owner.lastAnnouncedAt) + ' ago'
        : 'never') +
      ', ' + (owner.inFlight || 0) + ' in flight): STALLED or a slow flush';
  }
  log.debug("Leaving describeTicket().");
  return 'ticket ' + ticket + ' ' + info.what + ' on ' +
    (owner.pool || PROTOCOL_POOL) + ' worker ' + owner.pid + ', answered ' + secs(info.answeredAt) +
    ' ago (dispatched ' + secs(info.dispatchedAt) + ' ago); ' + state;
}

// The highest ticket for which EVERY earlier ticket is confirmed too. A reader
// is satisfied when this reaches the number it arrived at.
// **ONLY A FINISHED REQUEST CAN BLOCK A READER (2026-09-07).**
//
// Tickets are taken at DISPATCH, so the outstanding set includes requests still
// IN FLIGHT — and a request in flight has not been acknowledged to anybody, so
// nothing can be depending on having seen it. Counting those made a single slow
// request block every reader behind it for the full 2000ms bound, which is
// exactly the "waiting for ticket N, confirmed through N-1" the log kept
// showing: one ticket, never confirmable, because its request had not returned.
//
// What a reader must wait for is narrower and is the whole of read-your-write:
// every write that had ALREADY BEEN ANSWERED when the reader arrived. A ticket
// counts once its response has finished — and until then it is somebody else's
// business.
//
// ---------------------------------------------------------------------------
// **AND IT WALKS THE FINISHED SET, NOT THE OUTSTANDING ONE (2026-09-13).**
//
// Only a finished ticket can block, so walking `outstanding` to find them was
// walking every request IN FLIGHT to find the few that were answered. Under
// the loopback push storm a session sweep sets off, that was 8,000 in flight
// against 67 finished — and this function is called once per WAITER on every
// release, which is where the quadratic lived. See releaseTicketWaiters().
// ---------------------------------------------------------------------------
function blockedBelow(need, servedBy) {
  log.debug("Entering blockedBelow().");
  log.debug("Leaving blockedBelow().");
  return lowestBlocking(servedBy) <= need;
}

// The lowest ticket that blocks a reader about to be served by `servedBy`, or
// Infinity. A reader is blocked exactly when this is at or below the number it
// arrived at, so one walk answers every waiter served by the same worker.
function lowestBlocking(servedBy) {
  log.debug("Entering lowestBlocking().");
  let lowest = Infinity;
  finishedTickets.forEach(function (t) {
    if (t >= lowest || !outstanding.has(t)) {
      return;
    }
    // --------------------------------------------------------------------
    // A WRITE THIS WORKER ANSWERED DOES NOT BLOCK A READ IT IS ABOUT TO
    // ANSWER (2026-09-08).
    //
    // The wait exists so that a reader cannot be told it is current before
    // a write somebody else answered has reached the store. That reasoning
    // does not apply to the worker's OWN outstanding writes: those are in
    // its memory already, and the request is going to that same worker, so
    // it will see them whether or not they have been flushed.
    //
    // Waiting for them anyway is what made a sequential client pay a full
    // commit round trip per request. Measured on SCIM creates: 16.2ms each
    // with the barrier, 5.1ms with it switched off entirely — so about
    // eleven of those sixteen milliseconds were a client waiting for its
    // own previous write to be written down.
    // --------------------------------------------------------------------
    if (servedBy && servedBy.tickets && servedBy.tickets.has(t)) {
      return;
    }
    lowest = t;
  });
  log.debug("Leaving lowestBlocking().");
  return lowest;
}

// ---------------------------------------------------------------------------
// A WAITER THAT TIMED OUT LEFT THE LIST ONLY WHEN IT STOPPED BEING BLOCKED,
// AND THAT WEDGED THE FRONT PROCESS FOR MINUTES (2026-09-13).
//
// The filter below removed a waiter when its tickets had cleared, and the
// 2,000ms timeout in awaitCommitConfirmations() RESOLVED a waiter without
// removing it. A reader that timed out is a reader whose tickets had not
// cleared, so it stayed in the list for as long as they did — and every
// release walked it again, calling blockedBelow() for it, which walked the
// whole outstanding set. O(waiters × outstanding) per commit announcement.
//
// **IT IS A CLIFF AND IT FEEDS ITSELF.** Measured in process: 10,000 waiters
// timed out against 6,000 outstanding tickets made ONE receiveCommitted() take
// 980ms of synchronous CPU. Announcements arrive from every worker many times
// a second, so the event loop stops being free; every proxied request, every
// timer and every other announcement queues behind it; the queue produces
// more waiters. Measured on the `--modes=dispatch` run of 2026-09-13: a
// session sweep's CAEP storm put 5,752 requests in flight, the front process
// logged nothing for three minutes, one SCIM create went unanswered for 300s
// (undici's headers timeout) and 6,479 loopback pushes died together at the
// server's 300s request timeout. `sts_directory_bulk_load_scim` reported it as
// `fetch failed` after 290 of 5,000 creates.
//
// So a settled waiter is DROPPED here whatever its tickets say, the lowest
// blocking ticket is computed ONCE per worker rather than once per waiter, and
// `settledWaiters` lets the timeout compact the list without a walk per
// timeout. `tests/request_barrier.js` section 6 pins all three.
// ---------------------------------------------------------------------------
let settledWaiters = 0;

function releaseTicketWaiters() {
  log.debug("Entering releaseTicketWaiters().");
  if (!ticketWaiters.length) {
    log.debug("Leaving releaseTicketWaiters().");
    return;
  }
  const lowest = new Map();
  // A keyed reader (session mode, #820) is answered from its keys' tickets,
  // once per worker and key set, as the global readers are once per worker.
  const lowestKeyed = new Map();
  ticketWaiters = ticketWaiters.filter(function (w) {
    if (w.settled) {
      return false;
    }
    let blocking;
    if (w.keys) {
      const id = (w.servedBy ? w.servedBy.pid : '') + '|' + w.keys.join('\n');
      if (!lowestKeyed.has(id)) {
        lowestKeyed.set(id, lowestBlockingFor(w.keys, w.servedBy));
      }
      blocking = lowestKeyed.get(id);
    } else {
      const key = w.servedBy || null;
      if (!lowest.has(key)) {
        lowest.set(key, lowestBlocking(key));
      }
      blocking = lowest.get(key);
    }
    if (blocking > w.need) {
      w.resolve();
      return false;
    }
    return true;
  });
  settledWaiters = 0;
  log.debug("Leaving releaseTicketWaiters().");
}

// A waiter that gave up, taken out of the list rather than left in it to be
// walked by every later release. Compacted only once settled waiters are half
// the list, so a burst of timeouts costs a walk per doubling rather than one
// per timeout.
function dropSettledWaiter() {
  log.debug("Entering dropSettledWaiter().");
  settledWaiters++;
  if (settledWaiters * 2 < ticketWaiters.length) {
    log.debug("Leaving dropSettledWaiter(). Left for the next compaction.");
    return;
  }
  ticketWaiters = ticketWaiters.filter(function (w) {
    return !w.settled;
  });
  settledWaiters = 0;
  log.debug("Leaving dropSettledWaiter(). Compacted.");
}

// ---------------------------------------------------------------------------
// SESSION READ-YOUR-WRITE: A REQUEST WAITS FOR ITS OWN CLIENT'S WRITES, NOT
// EVERYBODY'S (2026-10-22, #820).
//
// The barrier above was GLOBAL: every dispatched request waited for every
// ticket answered before it on another worker, and for its worker to reach the
// generation every worker's writes had moved. Under a sign-in load on 8081
// that was 17–26 ms p50 of `/oauth2/authorize` and `/oauth2/token` and about
// 72 ms of a 790 ms sign-in, nearly all of it spent waiting for writes made by
// OTHER browsers. Turning the barrier off was not the answer: about one code
// exchange in five then found "unknown code", a code another worker had just
// written.
//
// What a client depends on is narrower, and it is Bayou's session guarantee
// read-your-writes: a request must see the writes made by earlier requests of
// the SAME client. So, with `workers.readYourWrite` at `session` (rcbj, on
// #820):
//
// * **A CLIENT IS NAMED BY THE KEYS THE POOL ALREADY ROUTES BY** —
//   clientKeysOf(): every session cookie it carries (`s:<sid>`), its pool pin
//   (`p:<pid>`) and a flow it carries in the URL (`authn:<id>` …). ALL of
//   them, not affinityKeyOf()'s first: a browser that signed in still sends
//   the pin and the flow its pre-sign-in writes were made under, so waiting
//   for the union is what carries a client across its own key changes.
// * **A TICKET IS FILED UNDER THE KEYS ITS REQUEST CARRIED AND THE KEYS ITS
//   ANSWER HANDED OUT** (learnTicketKeys(), the same Set-Cookie and Location
//   reading learn() does for routing): the sign-in that mints a session is
//   that session's write, though the request that made it had no session yet.
// * **A KEYED REQUEST WAITS FOR ITS KEYS' FINISHED TICKETS ONLY**
//   (lowestBlockingFor()), and for its worker to reach only the generation its
//   keys' writes reached ON OTHER WORKERS (sessionWanted()) — a write the
//   chosen worker made itself is in its memory, lowestBlocking()'s argument.
// * **A REQUEST WITH NO KEY KEEPS THE GLOBAL WAIT, UNCHANGED.** That is every
//   back channel — a client's server redeeming a code at `/oauth2/token`,
//   SCIM, `/admin-api` with a bearer token and no cookie. A refresh grant
//   is the exception below: it is keyed by its token (#879).
// * **A POOL PIN THE ROUTE DID NOT HONOUR IS NO KEY.** `p:<pid>` names a
//   worker, shared by every client pinned there, and this service's own back
//   channel (`oidc_rp.ts`) sends one to reach the worker that minted a code a
//   DIFFERENT client (the browser) wrote. Landing on that worker, the code is
//   in its memory; landing anywhere else (the worker is gone) it is not, so
//   the request is served globally (sessionKeysFor()).
// * **WHAT THE FRONT PROCESS WRITES ITSELF IS EVERYBODY'S** (frontGeneration):
//   those writes carry no ticket and so no key, and they are rare.
//
// What is given up, and `docs/v1.3.x/configuration.md` says so: a request does
// not wait for ANOTHER BROWSER's write; a console page reads another session's
// writes only once the workers converge, half a second to a second. A
// request that carried no key — a back channel, SCIM, an API call, a
// dispatched LDAP operation — is everybody's write (SHARED_KEY, below), so
// a browser waits for it. A refresh grant this process could read is not
// one of those (#879). `global` is the old barrier, whole.
//
// BOUNDED WITHOUT A TIMER (the root CLAUDE.md, *Anything periodic is a
// scheduler job*): at most CLIENT_KEYS_MAX keys, least recently used first;
// a key is dropped when it holds no ticket and every other worker has passed
// its writes (pruneClientStates(), a few of the oldest on every dispatch);
// and a key evicted while it still matters SPILLS — its tickets and its
// generation become every keyed request's (spilledTickets,
// spilledGeneration), so an eviction costs waiting, never a stale read.
// ---------------------------------------------------------------------------
const CommonProperties = require('./properties');
const CLIENT_KEYS_MAX = CommonProperties.CLIENT_KEYS_MAX;
// THE WRITES NO BROWSER MADE (2026-10-22, the full run). A request with no
// client key — a relying party's server, an API caller — writes what a
// browser's request then reads: a GNAP grant before its interaction start
// URI, a pushed request before the authorize that names it, a SIOP or
// OpenID4VP request object, a CIBA request, a client registered by DCR. In
// `session` mode as first written a keyed request waited only for its own
// keys, so it could read a worker that had not heard of any of those, and
// thirteen single-node jobs failed (sts_gnap_interaction, sts_siop,
// sts_userinfo_protected, sts_consent_withdrawal, …). So such a request's
// ticket is filed under SHARED_KEY as well, and every keyed request waits
// for SHARED_KEY with its own keys: a browser waits for every keyless
// write, and still not for another browser's. A refresh grant keyed by its
// token is not filed there (#879, THE REFRESH GRANT, below), so neither a
// browser nor the next refresh of a different token waits for it.
const SHARED_KEY = '*';
// How many of the oldest keys each dispatch looks at to drop.
const CLIENT_KEYS_PRUNED_PER_DISPATCH =
  CommonProperties.CLIENT_KEYS_PRUNED_PER_DISPATCH;
// key -> { tickets: Set<ticket>, writes: Map<worker pid, generation> }, in
// least-recently-used order.
const clientStates = new Map();
const spilledTickets = new Set();
let spilledGeneration = 0;
let frontGeneration = 0;
let clientEvictions = 0;
let sessionDispatches = 0;
let globalDispatches = 0;

// ---------------------------------------------------------------------------
// THE CODE EXCHANGE, KEYED BY ITS CODE (2026-10-22, #820).
//
// Once the barrier became per client, `POST /oauth2/token` got slower: 43 ms
// to 70 ms p50 waiting on 8081, while `GET /oauth2/authorize` fell from 36 to
// 9 ms and `/authn-api/pending` from 25 to 0. The code exchange comes from
// the relying party's SERVER. It carries no cookie, and its code is in the
// form BODY, which the barrier is decided before reading. So it took the
// global wait, now shared with every other back channel.
//
// What the exchange depends on is narrow: the write that minted its code,
// and the session and sign-in writes that code was minted from. So:
//
// * **AN ANSWER WHOSE `Location` CARRIES `code=` IN ITS QUERY FILES ITS
//   TICKET UNDER `code:<value>`** (learnTicketKeys()). That is the
//   authorization code redirect. The code key also INHERITS what is
//   outstanding under the request's own keys at that moment: their tickets,
//   and the generations their writes reached on each worker
//   (inheritIntoCodeKey()). A ticket filed under the code key is in its
//   `info.keys`, so forgetTicket() and noteCommittedFor() keep the code
//   key's state as honest as any other key's.
// * **A `POST` TO THE TOKEN ENDPOINT THAT WOULD WAIT GLOBALLY IS READ
//   FIRST, IF IT IS SMALL AND PLAIN**: a form body, a `content-length` of at
//   most CODE_BODY_MAX and no transfer or content encoding
//   (codeExchangeCandidate()). The body is held whole (readCodeExchangeBody())
//   and handed to proxy() as it arrived. Its bytes are signed and hashed by
//   HTTP message signatures (#178), DPoP and client authentication, so they
//   must reach the worker byte for byte. Any other body is not buffered at
//   all; it streams as before.
// * **IT IS KEYED BY ITS CODE ONLY IF THE POOL KNOWS THAT CODE**: an
//   `authorization_code` grant naming one `code` this pool holds state for
//   (codeKeysOf()). A refresh grant is keyed by its token instead (#879,
//   below).
// * **AN UNKNOWN CODE IS NEVER "WAIT FOR NOTHING"; IT IS THE GLOBAL WAIT,
//   EXACTLY AS BEFORE.** The code may have come in a `form_post` body or a
//   fragment, been minted by the front process, or come from another node.
//   The pool learnt none of those, so it knows nothing it could wait for.
//
// Bounded like every other key: it is a key in `clientStates`, under the
// same LRU, and an eviction spills it. One thing is added. A code key that
// pruneClientStates() drops is SETTLED: no ticket outstanding, and every
// other worker past its writes. Forgetting it would turn the exchange that
// arrives a moment later into a global wait for nothing. So its name is kept
// in `settledCodes`, a bounded set of names with no state, and an exchange
// naming it is keyed and waits only for what every keyed request waits for
// (the front process's writes and anything spilled). A name evicted from
// `settledCodes` simply makes that code unknown again, which is global.
// ---------------------------------------------------------------------------
// The largest token request body read before the barrier. A code exchange
// is a few hundred bytes; a client assertion or an attestation makes it a
// few kilobytes.
const CODE_BODY_MAX = CommonProperties.CODE_BODY_MAX;
// The token endpoint: the default authorization server's, a named one's
// (`/<as>/oauth2/token`), and either under a realm. The pool reads
// `originalUrl`, which keeps the `/realm/<id>` prefix app.js strips.
const TOKEN_PATH = /^(?:\/realm\/[^/]+)?(?:\/[^/]+)?\/oauth2\/token$/;
// Code keys pruned once settled, oldest first; see above.
const settledCodes = new Set();
let codeKeyedDispatches = 0;
let codeKeysLearnt = 0;

// ---------------------------------------------------------------------------
// THE REFRESH GRANT, KEYED BY ITS TOKEN (2026-11-11, #879).
//
// About half of `/oauth2/token` in the soak is `grant_type=refresh_token`.
// It carried no cookie, so once the barrier was per client it took the
// global wait: every other browser's sign-in, and every other back channel.
// The token in the body is usually hours old. The one write it must not
// miss is a rotation of THAT token that this process has not finished with,
// because a replay the worker cannot yet see is redeemed as a second use
// and the family is revoked.
//
// * **A SMALL, PLAIN REFRESH GRANT IS KEYED BY `rt:<digest>`** whether or
//   not this process has seen that token before (refreshKeysOf()). The
//   same body read as a code exchange. It waits for that key, for
//   SHARED_KEY (a keyless write, which is where an issuance this process
//   could not read is filed) and for REVOKE_KEY (every write that ended
//   what a refresh token rests on, below). It is NOT filed under
//   SHARED_KEY, so the next refresh of another token does not wait for it,
//   and neither does a browser.
// * **THE KEY IS A DIGEST OF THE TOKEN, NEVER THE TOKEN** (refreshKeyOf(),
//   the review of #879). The key table lives as long as the process and is
//   what a heap snapshot or a debugger reads first; a refresh token is a
//   bearer credential good for hours. `crypto.credentialDigest()` (SHA-256)
//   is the one place it is hashed, as the opaque access-token store hashes
//   its handles.
// * **AN ANSWER FROM THE TOKEN ENDPOINT WHOSE JSON CARRIES `refresh_token`
//   FILES ITS TICKET UNDER ITS KEY** (learnRefreshToken()), inheriting
//   the tickets and write generations outstanding under the request's own
//   keys except SHARED_KEY (inheritIntoRefreshKey()). The client's next
//   refresh of the new token waits for the response that minted it. The
//   body is buffered only when it is a 200 JSON of a declared length of at
//   most REFRESH_LEARN_MAX, and the same bytes are what the client is sent.
// * **A TOKEN THIS PROCESS NEVER SAW IS THAT KEY, EMPTY.** Nothing
//   outstanding under it means no rotation of it is unfinished here:
//   pruning drops a key only once its tickets are gone and every other
//   worker has passed its writes. That is "unknown = old". It is never
//   "wait for nothing" while a write for it is still in the table, and a
//   token response this process could not read (too large, unframed, not
//   JSON) is filed under SHARED_KEY so the grant still waits for it
//   (noteUnlearntRefresh()).
// * **A GRANT THIS PROCESS CANNOT READ STAYS GLOBAL.** More than one
//   refresh token, a token longer than REFRESH_TOKEN_MAX, a body over
//   CODE_BODY_MAX, a chunked or encoded body, HTTP/2 with no length. The
//   same rule as an unknown code.
//
// ~~A sign-out is a browser's write, not this token's. The refresh grant
// sees it when the workers converge.~~ **REVERSED BY THE REVIEW OF #879
// (2026-11-13)**: in product that let a refresh routed to a lagging worker
// be issued new tokens from a session signed out a moment before. A
// sign-out, and every other write that ends what a refresh token rests on,
// is now filed under REVOKE_KEY, which every refresh grant waits for — see
// THE WRITES A REFRESH MUST NOT ANSWER AHEAD OF, below. 8081 was not
// re-measured.
// ---------------------------------------------------------------------------
// The largest token RESPONSE buffered to read `refresh_token` out of it.
// The grant's own body stays at CODE_BODY_MAX; a token response also
// carries the access token and the ID token.
const REFRESH_LEARN_MAX = CommonProperties.REFRESH_LEARN_MAX;
// The longest refresh token used as a key. A longer one stays the global
// wait: the form that carries it is then past CODE_BODY_MAX anyway.
const REFRESH_TOKEN_MAX = CommonProperties.REFRESH_TOKEN_MAX;
let refreshKeyedDispatches = 0;
let refreshKeysLearnt = 0;

// ---------------------------------------------------------------------------
// THE WRITES A REFRESH MUST NOT ANSWER AHEAD OF (2026-11-13, the review of
// #879).
//
// Keyed by its token, a refresh grant stopped waiting for browsers' writes,
// and one kind of browser write is exactly what it must wait for: one that
// ENDS what the refresh token rests on. A sign-out of its session, a global
// logout, a token revoked at `/oauth2/revoke` or on the console, a refresh
// family revoked (a replay detected on another worker), a disabled account,
// a Grant Management grant revoked, a consent withdrawn. The old global
// wait held a refresh for every one of them; keyed, a refresh routed to a
// worker that had not applied the sign-out was issued a new token set from
// a session that had ended.
//
// * **REVOKE_KEY IS ONE KEY, AND ONLY TOKEN-ENDPOINT REQUESTS WAIT FOR IT.**
//   A refresh grant keyed by its token waits for its key, SHARED_KEY and
//   REVOKE_KEY; so does a code exchange keyed by its code, for the same
//   reason (a code minted from a session signed out since), and a token
//   request that carries a browser's cookie (the console's and the
//   portal's own refreshes). A browser's ordinary request does NOT wait for
//   it, so a sign-out holds no other browser — #879's gain for every
//   unrelated browser write stands, and so does #820's.
// * **A TICKET IS FILED UNDER IT TWO WAYS, and either is enough:**
//   - **BY ITS PATH, AT DISPATCH** (revokingRequest()): every method on a
//     sign-out path (`/logout`, `/oauth2/logout`, `/saml2/slo`, any
//     `logout`, `slo` or `signout` segment, WS-Federation's `wsignout1.0`
//     and `wsignoutcleanup1.0`), a write to `/oauth2/revoke` and
//     `/oauth2/grants`, any write to `/admin-api`, `/account-api`, `/scim`
//     and `/ssf`, and any DELETE. Coarse on purpose: it is the backstop for
//     a door nobody taught to say so, and what it costs is a refresh
//     waiting for an administrator's write.
//   - **BY ITS ANSWER** (REVOKING_HEADER): the funnels that end a session,
//     a token, a family, a grant or an account say so through
//     `common/revoking_writes.ts`, and the worker sets the header on the
//     answer in flight. This catches what no path names — a sign-in that
//     replaces another session in the same browser, a disabled account, a
//     refresh replay that revokes its family. It is filed when the answer's
//     headers arrive, before the client is sent a byte, and a ticket only
//     blocks once finished, so it is always in time.
// * **WHAT A REVOKING TICKET COSTS**: a token request that arrives after
//   it was answered waits until it is announced and the worker it lands on
//   has reached the generation it wrote — the same wait a browser has
//   always had for its own write.
// * **WHAT IT CANNOT SEE**: a revocation made after its answer's headers
//   had gone (`STS-WORKER-0052`, logged by the worker), and one made by a
//   cluster job's body, which has no answer — a session expiry, which a
//   refresh reads as ended whatever any worker has applied.
// ---------------------------------------------------------------------------
const REVOKE_KEY = '!revoke';
// The answer header a worker marks a revoking answer with. Spelled here, in
// `request_worker.ts` and in `common/revoking_writes.ts`;
// `tests/revoking_writes.js` compares the three.
const REVOKING_HEADER = 'x-sts-pool-revoking';
// ---------------------------------------------------------------------------
// AN ANSWER THAT WROTE A SETTING IS HELD UNTIL THIS PROCESS HAS IT (found in
// #2019; rcbj, 2026-11-23: "catch up on change").
//
// This process decides some things BEFORE dispatch, on its own copy of the
// realm — `common/forwarded_client_certificate.ts`'s proxy pins and ranges
// above all — and a setting a worker wrote reached that copy only at the
// next change-log pull. A worker marks an answer during which a realm row or
// a setting changed (`x-sts-pool-settings`, `request_worker.ts`'s
// `markSettingsAnswer()`); the answer goes out after its commit on every
// database store, so `persistence.syncSettingsNow()` (the cell's log and the
// global tier's) here pulls it, and only then is a byte forwarded
// (`holdForSettings()`). Coalesced: one catch-up in flight and at most one
// queued behind it, which every answer that arrived meanwhile shares — the
// queued one starts after they arrived, so it covers them (the minted
// flush's arrangement). Never a timer, never a per-request store round trip:
// only a marked answer waits. A catch-up that runs out (syncNow()'s own
// deadline) or fails forwards the answer anyway, logged under
// STS-WORKER-0058: the settings arrive at the next pull, as before.
// persistence.js, THE SETTINGS GENERATION, carries the whole argument and
// what it does not cover (another node's write).
// ---------------------------------------------------------------------------
const SETTINGS_HEADER = 'x-sts-pool-settings';
// ---------------------------------------------------------------------------
// AN ANSWER THAT SAVED THE LISTENER'S HIERARCHY IS HELD UNTIL THIS PROCESS'S
// LISTENER CHAINS TO IT (#3102, 2026-12-20).
//
// `POST /admin-api/pki/build-root` lands on a worker, which replaces the
// Root and rebuilds every branch in the same act (`pki.md`: "Every branch is
// re-issued under the new Root in the same act"). The main port is THIS
// process's socket, and its certificate is re-issued here only once the
// process branch under the new Root reaches this process. Where the store
// merges a certificate authority's row the worker's broadcast is a nudge to
// read the row (`keystore.adoptPki()`), and it is sent when the worker
// HOLDS the row, before the row commits — so the read found the old branch,
// and the new one arrived with this process's change-log pull. In the
// MariaDB run 50660909304 that was nine seconds after `build-root` had
// answered 200, and for those nine seconds the revocation listener published
// the new Root while the main port presented a chain under the old one:
// `sts_console_after_root` fetched the anchor the moment the answer came
// and could verify nothing.
//
// So a worker marks THE ANSWER OF THE ACT THAT REPLACED THE SERVICE ROOT AND
// REBUILT THE PROCESS BRANCH UNDER IT (`request_worker.ts`,
// `markListenerAnswer()`; a request merely in flight beside it, an act that
// moves the Root without its branch, a rollback and an error answer are
// not marked), with the fingerprint of that Root, and this
// process forwards it only once its listener presents a chain under THAT
// Root (`tls.listenerChainsTo()`): it reads both rows as the store holds
// them now, runs one listener pass, and looks again after a pause until the
// budget (`LISTENER_HOLD_MS`) runs out. Every answer held for one Root
// shares ONE such wait (`sharedListenerWait()`), and every step of a look
// is bounded by the time left, so a store that stalls cannot keep an answer
// past the budget. A pause or a step's timeout inside one held answer is a
// retry within one operation, not periodic work. **There is no early exit
// for "the Root is here and its branch is not"**: only the act that rebuilt
// the branch is marked, so a branch is always coming, and that state is the
// very window being waited out (the third review of #3103). **A wait whose
// Root has since been replaced AGAIN** — two build-roots, or a build-root
// and an HSM re-key, answered by two workers — ends as superseded, at
// debug, once the listener chains to the newer Root this process holds now
// (neither the one asked for nor the one held when the wait began), so it
// never goes out while the port is on a stale chain. A hold that runs out
// forwards the answer anyway, logged under STS-WORKER-0060: the listener is
// re-issued when the branch arrives, as
// before. **What it does not cover is another NODE's listener**: each node
// re-issues its own when the rows reach it, and no answer of this node
// passes through another node's front (`tls/CLAUDE.md`).
// ---------------------------------------------------------------------------
const LISTENER_ROOT_HEADER = 'x-sts-pool-listener-root';
const LISTENER_HOLD_MS = CommonProperties.LISTENER_HOLD_MS;
const LISTENER_HOLD_RETRY_MS = CommonProperties.LISTENER_HOLD_RETRY_MS;
let listenerHolds = 0;
let listenerHoldsRunOut = 0;
let listenerWaitsStarted = 0;
let listenerHoldsSuperseded = 0;
let settingsCatchUp = null;
let settingsCatchUpQueued = null;
let settingsHolds = 0;
let settingsNudges = 0;
// A path whose every request may end a session: a sign-out door.
const SIGN_OUT_PATH = /(?:^|\/)(?:logout|slo|signout|sign-out)(?:\/|$)/i;
// WS-Federation's sign-out is a query on `/wsfed`.
const WSFED_PATH = /(?:^|\/)wsfed$/;
const WSFED_SIGN_OUT = /(?:^|&)wa=wsignout(?:cleanup)?1\.0(?:&|$)/;
// A write to one of these may revoke a token, a grant, a session or an
// account. A realm's prefix and a named authorization server's are allowed.
const REVOKING_WRITE_PATH = new RegExp(
  '^(?:/realm/[^/]+)?(?:' +
  '(?:/[^/]+)?/oauth2/(?:revoke|grants)|' +
  '/(?:admin-api|account-api|scim|ssf)' +
  ')(?:/|$)');
let revokingDispatches = 0;
let revokingAnswers = 0;
let revokeWaits = 0;

/**
 * Returns a client key's state, most recently used from now.
 *
 * @param key - the client key
 * @param create - whether to make one when there is none
 * @returns the state, or null
 */
function clientStateFor(key, create) {
  log.debug("Entering clientStateFor().");
  let state = clientStates.get(key);
  if (state) {
    clientStates.delete(key);
    clientStates.set(key, state);
    log.debug("Leaving clientStateFor(). Held.");
    return state;
  }
  if (!create) {
    log.debug("Leaving clientStateFor(). None.");
    return null;
  }
  state = { tickets: new Set(), writes: new Map() };
  clientStates.set(key, state);
  while (clientStates.size > CLIENT_KEYS_MAX) {
    const oldest = clientStates.keys().next().value;
    spillClientState(clientStates.get(oldest));
    clientStates.delete(oldest);
    clientEvictions++;
  }
  log.debug("Leaving clientStateFor(). Made.");
  return state;
}

// A key forgotten while it still had something to wait for hands it to every
// keyed request instead — the safe direction. A clean key spills nothing.
function spillClientState(state) {
  log.debug("Entering spillClientState().");
  state.tickets.forEach(function (t) {
    spilledTickets.add(t);
  });
  state.writes.forEach(function (gen) {
    if (gen > spilledGeneration) {
      spilledGeneration = gen;
    }
  });
  log.debug("Leaving spillClientState().");
}

/**
 * The client keys a request carries, in this pool: every session cookie, the
 * pool's pin cookie and every flow the URL names.
 *
 * @param req - the request
 * @param pool - the pool, which decides the pin cookie read
 * @returns the keys, perhaps none
 */
function clientKeysOf(req, pool) {
  log.debug("Entering clientKeysOf().");
  const keys = [];
  const pinCookie = poolCookieFor(pool);
  const header = req.headers && req.headers.cookie;
  if (header) {
    const parts = String(header).split(';');
    for (let i = 0; i < parts.length; i++) {
      const bit = parts[i].trim();
      const named = sessionCookieName(bit);
      if (named) {
        const sid = sidOfCookieValue(bit.slice(named.length + 1));
        if (sid) {
          keys.push('s:' + sid);
        }
      } else if (bit.indexOf(pinCookie + '=') === 0) {
        const pin = bit.slice(pinCookie.length + 1);
        if (pin) {
          keys.push('p:' + pin);
        }
      }
    }
  }
  const url = String(req.originalUrl || req.url || '');
  const q = url.indexOf('?');
  if (q >= 0) {
    const query = url.slice(q + 1);
    for (let i = 0; i < FLOW_PARAMS.length; i++) {
      const found = flowParam(query, FLOW_PARAMS[i]);
      if (found) {
        keys.push(FLOW_PARAMS[i] + ':' + found);
      }
    }
  }
  log.debug("Leaving clientKeysOf(). " + keys.length + " key(s).");
  return keys.filter(function (k, i) {
    return keys.indexOf(k) === i;
  });
}

/**
 * The client keys a dispatched request is held to in `session` mode, or
 * null for the global wait: no key at all, or a pin the route did not honour.
 *
 * @param req - the request
 * @param pool - its pool
 * @param entry - the worker it was routed to
 * @returns the keys, or null
 */
function sessionKeysFor(req, pool, entry) {
  log.debug("Entering sessionKeysFor().");
  const keys = clientKeysOf(req, pool);
  for (let i = 0; i < keys.length; i++) {
    if (keys[i].indexOf('p:') === 0 &&
        String(entry.pid) !== keys[i].slice(2)) {
      log.debug("Leaving sessionKeysFor(). A pin not honoured: global.");
      return null;
    }
  }
  log.debug("Leaving sessionKeysFor().");
  return keys.length ? keys : null;
}

// Files a ticket under more client keys — its request's at dispatch, and those
// its answer handed out (learnTicketKeys()).
function fileTicketUnder(ticket, keys) {
  log.debug("Entering fileTicketUnder().");
  const info = ticketInfo.get(ticket);
  if (!info || !keys || !keys.length) {
    log.debug("Leaving fileTicketUnder(). Nothing to file.");
    return;
  }
  if (!info.keys) {
    info.keys = [];
  }
  for (let i = 0; i < keys.length; i++) {
    if (info.keys.indexOf(keys[i]) < 0) {
      info.keys.push(keys[i]);
    }
    clientStateFor(keys[i], true).tickets.add(ticket);
  }
  log.debug("Leaving fileTicketUnder().");
}

/**
 * Files a ticket under the session cookies and flows its answer hands the
 * client, so the client's next request, carrying them, waits for it.
 *
 * @param ticket - the request's ticket, or undefined
 * @param answer - the worker's response
 */
function learnTicketKeys(ticket, answer) {
  log.debug("Entering learnTicketKeys().");
  if (!ticket || !answer || !answer.headers) {
    log.debug("Leaving learnTicketKeys().");
    return;
  }
  const keys = [];
  const setCookie = answer.headers['set-cookie'];
  if (setCookie) {
    const list = Array.isArray(setCookie) ? setCookie : [setCookie];
    for (let i = 0; i < list.length; i++) {
      const bit = String(list[i]).split(';')[0].trim();
      const named = sessionCookieName(bit);
      if (named) {
        const sid = sidOfCookieValue(bit.slice(named.length + 1));
        if (sid) {
          keys.push('s:' + sid);
        }
      }
    }
  }
  const location = answer.headers.location;
  let code = '';
  if (location) {
    const q = String(location).indexOf('?');
    if (q >= 0) {
      // The query only: a fragment is not part of it, and a code carried in
      // one is not learnt (it is the global wait, see THE CODE EXCHANGE).
      const query = String(location).slice(q + 1).split('#')[0];
      for (let i = 0; i < FLOW_PARAMS.length; i++) {
        const found = flowParam(query, FLOW_PARAMS[i]);
        if (found) {
          keys.push(FLOW_PARAMS[i] + ':' + found);
        }
      }
      code = flowParam(query, 'code');
    }
  }
  fileTicketUnder(ticket, keys);
  // AFTER the keys above are filed, so a session cookie this answer handed
  // out is one of the keys the code inherits from.
  if (code) {
    inheritIntoCodeKey(ticket, 'code:' + code);
  }
  log.debug("Leaving learnTicketKeys().");
}

/**
 * Files an authorization code redirect's ticket under the code's key, with
 * everything outstanding under the request's own keys: their tickets, and
 * the generations their writes reached on each worker. See THE CODE
 * EXCHANGE, KEYED BY ITS CODE.
 *
 * @param ticket - the redirect's ticket
 * @param codeKey - `code:<value>`
 */
function inheritIntoCodeKey(ticket, codeKey) {
  log.debug("Entering inheritIntoCodeKey().");
  const info = ticketInfo.get(ticket);
  if (!info) {
    log.debug("Leaving inheritIntoCodeKey(). No such ticket.");
    return;
  }
  // A copy: fileTicketUnder() below adds the code key to `info.keys`.
  const own = (info.keys || []).filter(function (k) {
    return k !== codeKey;
  });
  const state = clientStateFor(codeKey, true);
  codeKeysLearnt++;
  for (let i = 0; i < own.length; i++) {
    const from = clientStates.get(own[i]);
    if (!from) {
      // Evicted, and so spilled: every keyed request waits for it already.
      continue;
    }
    // Each inherited ticket is filed under the code key properly, so the
    // code key is told when it commits (noteCommittedFor()) and loses it
    // when it ends (forgetTicket()).
    Array.from(from.tickets).forEach(function (t) {
      fileTicketUnder(t, [codeKey]);
    });
    from.writes.forEach(function (gen, pid) {
      if (!((state.writes.get(pid) || 0) >= gen)) {
        state.writes.set(pid, gen);
      }
    });
  }
  fileTicketUnder(ticket, [codeKey]);
  log.debug("Leaving inheritIntoCodeKey(). " + own.length +
            " key(s) inherited.");
}

/**
 * Files a token response's ticket under the refresh token it handed out,
 * with everything outstanding under the request's own keys except
 * SHARED_KEY. See THE REFRESH GRANT, KEYED BY ITS TOKEN.
 *
 * @param ticket - the token response's ticket
 * @param refreshKey - `rt:<digest>` (refreshKeyOf())
 */
function inheritIntoRefreshKey(ticket, refreshKey) {
  log.debug("Entering inheritIntoRefreshKey().");
  const info = ticketInfo.get(ticket);
  if (!info) {
    log.debug("Leaving inheritIntoRefreshKey(). No such ticket.");
    return;
  }
  // SHARED_KEY is every keyless write. Copying it onto this token would
  // make the next refresh of it wait for all of them twice, and would pin
  // those tickets to a key that stands for one family.
  const own = (info.keys || []).filter(function (k) {
    return k !== refreshKey && k !== SHARED_KEY;
  });
  const state = clientStateFor(refreshKey, true);
  refreshKeysLearnt++;
  for (let i = 0; i < own.length; i++) {
    const from = clientStates.get(own[i]);
    if (!from) {
      // Evicted, and so spilled: every keyed request waits for it already.
      continue;
    }
    Array.from(from.tickets).forEach(function (t) {
      fileTicketUnder(t, [refreshKey]);
    });
    from.writes.forEach(function (gen, pid) {
      if (!((state.writes.get(pid) || 0) >= gen)) {
        state.writes.set(pid, gen);
      }
    });
  }
  fileTicketUnder(ticket, [refreshKey]);
  log.debug("Leaving inheritIntoRefreshKey(). " + own.length +
            " key(s) inherited.");
}

/**
 * Files a token response's ticket under the refresh token its JSON names.
 *
 * @param ticket - the token response's ticket
 * @param buf - the response body, the bytes the client is also sent
 * @returns whether the body was read as a token response. False means a
 *   refresh token may have been issued and was not keyed, so the caller
 *   files the ticket under SHARED_KEY.
 */
function learnRefreshToken(ticket, buf) {
  log.debug("Entering learnRefreshToken().");
  let parsed;
  try {
    parsed = JSON.parse(buf.toString('utf8'));
  } catch (e) {
    log.debug("Caught in learnRefreshToken(): " + ((e && e.message) || e));
    log.debug("Leaving learnRefreshToken(). Not JSON.");
    return false;
  }
  const token = parsed && parsed.refresh_token;
  if (typeof token !== 'string' || token.length === 0) {
    // A token response that names no refresh token issued none.
    log.debug("Leaving learnRefreshToken(). No refresh token.");
    return true;
  }
  if (token.length > REFRESH_TOKEN_MAX) {
    log.debug("Leaving learnRefreshToken(). Too long to be a key.");
    return false;
  }
  inheritIntoRefreshKey(ticket, refreshKeyOf(token));
  log.debug("Leaving learnRefreshToken().");
  return true;
}

// A token response this process could not read may still have issued a
// refresh token. The next refresh waits for SHARED_KEY, so the ticket is
// filed there. One already filed there gains nothing.
function noteUnlearntRefresh(ticket) {
  log.debug("Entering noteUnlearntRefresh().");
  fileTicketUnder(ticket, [SHARED_KEY]);
  log.debug("Leaving noteUnlearntRefresh().");
}

// Whether a token response is small enough to read `refresh_token` out of
// before the client is sent it. Runs on every proxied answer, so no
// Entering/Leaving pair, for the reason route() has none.
function refreshAnswerCandidate(req, answer) {
  if (!answer || !answer.headers || answer.statusCode !== HttpStatus.OK) {
    return false;
  }
  if (req.method !== 'POST') {
    return false;
  }
  const path = String(req.originalUrl || req.url || '').split('?')[0];
  if (!TOKEN_PATH.test(path)) {
    return false;
  }
  const type = String(answer.headers['content-type'] || '').split(';')[0]
    .trim().toLowerCase();
  if (type !== 'application/json') {
    return false;
  }
  if (answer.headers['content-encoding'] ||
      answer.headers['transfer-encoding']) {
    return false;
  }
  const declared = String(answer.headers['content-length'] === undefined
    ? '' : answer.headers['content-length']).trim();
  return /^[0-9]{1,7}$/.test(declared) && Number(declared) > 0 &&
    Number(declared) <= REFRESH_LEARN_MAX;
}

/**
 * Holds a token response's body, then sends the client those same bytes.
 * `done` is called with the buffer when it was within REFRESH_LEARN_MAX,
 * and with null when it was not, before the bytes are sent.
 *
 * @param answer - the worker's response
 * @param res - the client's response
 * @param done - called once with the buffer, or null
 */
function bufferRefreshAnswer(answer, res, done) {
  log.debug("Entering bufferRefreshAnswer().");
  const chunks = [];
  let size = 0;
  let over = false;
  let settled = false;
  const finishRead = function () {
    log.debug("Entering finishRead().");
    if (settled) {
      log.debug("Leaving finishRead(). Already settled.");
      return;
    }
    settled = true;
    const buf = Buffer.concat(chunks);
    done(over ? null : buf);
    if (!res.destroyed && !res.writableEnded) {
      res.end(buf);
    }
    log.debug("Leaving finishRead().");
  };
  // `end` before `data`. A body already buffered emits both in the turn
  // `data` is attached, and an `end` listener registered after that has
  // missed it: the client would never be sent the bytes, and the ticket
  // would never be armed.
  answer.on('end', finishRead);
  answer.on('data', function (chunk) {
    chunks.push(chunk);
    size += chunk.length;
    if (size > REFRESH_LEARN_MAX) {
      over = true;
    }
  });
  log.debug("Leaving bufferRefreshAnswer().");
}

// Whether a request might be a code exchange or a refresh grant worth
// reading before the barrier: a POST to the token endpoint with a small,
// plain form body of a declared length. HTTP/2 may send no
// `content-length`; such a body is not read first, and the request waits
// globally. A HOT PATH — every request that would wait globally in
// `session` mode asks — so no Entering/Leaving pair, for the reason
// route() has none.
function codeExchangeCandidate(req) {
  if (req.method !== 'POST') {
    return false;
  }
  const path = String(req.originalUrl || req.url || '').split('?')[0];
  if (!TOKEN_PATH.test(path)) {
    return false;
  }
  const h = req.headers || {};
  if (h['transfer-encoding'] || h['content-encoding']) {
    return false;
  }
  const type = String(h['content-type'] || '').split(';')[0].trim()
    .toLowerCase();
  if (type !== 'application/x-www-form-urlencoded') {
    return false;
  }
  const length = h['content-length'];
  const declared = String(length === undefined ? '' : length).trim();
  return /^[0-9]{1,6}$/.test(declared) && Number(declared) <= CODE_BODY_MAX;
}

/**
 * Reads a code exchange's body before the barrier is decided, holding the
 * chunks exactly as they arrived. Stops at CODE_BODY_MAX whatever the
 * declared length said, pausing the request with the rest unread.
 *
 * @param req - the request
 * @param res - its response, whose `close` before the end means the client
 *   went away
 * @param done - called once: `{ chunks, ended }`, or null when the client
 *   went away or the request failed
 */
function readCodeExchangeBody(req, res, done) {
  log.debug("Entering readCodeExchangeBody().");
  const chunks = [];
  let bytes = 0;
  let settled = false;
  const settle = function (outcome) {
    log.debug("Entering settle().");
    if (settled) {
      log.debug("Leaving settle(). Already settled.");
      return;
    }
    settled = true;
    req.removeListener('data', onData);
    req.removeListener('end', onEnd);
    req.removeListener('aborted', onGone);
    req.removeListener('error', onError);
    res.removeListener('close', onGone);
    log.debug("Leaving settle().");
    done(outcome);
  };
  const onData = function (chunk) {
    log.debug("Entering onData().");
    chunks.push(chunk);
    bytes += chunk.length;
    if (bytes > CODE_BODY_MAX) {
      // More than the declared length allowed (an HTTP/2 client may say one
      // thing and send another). Paused, not read further: proxy() writes
      // what is held and streams the rest, and the request waits globally.
      req.pause();
      settle({ chunks: chunks, ended: false });
    }
    log.debug("Leaving onData().");
  };
  const onEnd = function () {
    log.debug("Entering onEnd().");
    settle({ chunks: chunks, ended: true });
    log.debug("Leaving onEnd().");
  };
  const onGone = function () {
    log.debug("Entering onGone().");
    settle(null);
    log.debug("Leaving onGone().");
  };
  const onError = function (e) {
    log.debug("Entering onError().");
    log.debug("Caught in readCodeExchangeBody(): " +
              ((e && e.message) || e));
    // A request stream that failed has nothing to send a worker. The same
    // answer as a client that went away: nothing is dispatched, and no
    // ticket was ever taken.
    settle(null);
    log.debug("Leaving onError().");
  };
  req.on('data', onData);
  req.on('end', onEnd);
  req.on('aborted', onGone);
  req.on('error', onError);
  res.on('close', onGone);
  log.debug("Leaving readCodeExchangeBody().");
}

/**
 * The keys a code exchange is held to: `['code:<value>']` when the body is a
 * whole `authorization_code` grant naming one code this pool knows, else
 * null for the global wait.
 *
 * @param body - what readCodeExchangeBody() handed over
 * @returns the keys, or null
 */
function codeKeysOf(body) {
  log.debug("Entering codeKeysOf().");
  if (!body || !body.ended) {
    log.debug("Leaving codeKeysOf(). Not read whole.");
    return null;
  }
  let form;
  try {
    form = new URLSearchParams(Buffer.concat(body.chunks).toString('utf8'));
  } catch (e) {
    log.debug("Caught in codeKeysOf(): " + ((e && e.message) || e));
    // Not a form this process can read. The worker answers it as it
    // always did; the wait is the global one.
    log.debug("Leaving codeKeysOf(). Unreadable.");
    return null;
  }
  const grants = form.getAll('grant_type');
  const codes = form.getAll('code');
  if (grants.length !== 1 || grants[0] !== 'authorization_code' ||
      codes.length !== 1 || !codes[0]) {
    log.debug("Leaving codeKeysOf(). Not one authorization code.");
    return null;
  }
  const key = 'code:' + codes[0];
  if (clientStateFor(key, false)) {
    log.debug("Leaving codeKeysOf(). Held.");
    return [key];
  }
  if (settledCodes.has(key)) {
    // A code is redeemed once; a second exchange of it is global.
    settledCodes.delete(key);
    log.debug("Leaving codeKeysOf(). Settled.");
    return [key];
  }
  log.debug("Leaving codeKeysOf(). Unknown: global.");
  return null;
}

/**
 * The key a refresh token is held under: `rt:` and the token's SHA-256,
 * through the one crypto module, so the token itself is never a key in this
 * process's tables (the review of #879). See THE REFRESH GRANT, KEYED BY ITS
 * TOKEN.
 *
 * @param token - the refresh token
 * @returns the key
 */
function refreshKeyOf(token) {
  log.debug("Entering refreshKeyOf().");
  const key = 'rt:' + stsCrypto.credentialDigest(String(token));
  log.debug("Leaving refreshKeyOf().");
  return key;
}

/**
 * The client keys the session barrier holds, oldest first: names only, for
 * a test that must see no refresh token among them.
 *
 * @returns the keys
 */
function clientKeyNames() {
  log.debug("Entering clientKeyNames().");
  const names = Array.from(clientStates.keys());
  log.debug("Leaving clientKeyNames(). " + names.length);
  return names;
}

// Whether a request may end what a refresh token rests on, by its method and
// path alone: see THE WRITES A REFRESH MUST NOT ANSWER AHEAD OF. A HOT PATH —
// every dispatched request asks — so no Entering/Leaving pair, for the reason
// route() has none.
function revokingRequest(req) {
  const method = String((req && req.method) || 'GET').toUpperCase();
  const url = String((req && (req.originalUrl || req.url)) || '');
  const q = url.indexOf('?');
  const path = q >= 0 ? url.slice(0, q) : url;
  if (SIGN_OUT_PATH.test(path)) {
    return true;
  }
  if (q >= 0 && WSFED_PATH.test(path) &&
      WSFED_SIGN_OUT.test(url.slice(q + 1))) {
    return true;
  }
  if (method === 'DELETE') {
    return true;
  }
  if (READ_ONLY_METHODS[method]) {
    return false;
  }
  return REVOKING_WRITE_PATH.test(path);
}

// Whether a request is a POST to a token endpoint: what waits for REVOKE_KEY
// when it is keyed by a browser's cookie. Hot path, for route()'s reason.
function tokenRequest(req) {
  if (!req || req.method !== 'POST') {
    return false;
  }
  const url = String(req.originalUrl || req.url || '');
  return TOKEN_PATH.test(url.split('?')[0]);
}

/**
 * The keys a refresh grant is held to: `[refreshKeyOf(token)]` when the
 * body is a whole `refresh_token` grant naming one token short enough to be
 * a key, else null for the global wait. An unknown token is still that key. See
 * THE REFRESH GRANT, KEYED BY ITS TOKEN.
 *
 * @param body - what readCodeExchangeBody() handed over
 * @returns the keys, or null
 */
function refreshKeysOf(body) {
  log.debug("Entering refreshKeysOf().");
  if (!body || !body.ended) {
    log.debug("Leaving refreshKeysOf(). Not read whole.");
    return null;
  }
  let form;
  try {
    form = new URLSearchParams(Buffer.concat(body.chunks).toString('utf8'));
  } catch (e) {
    log.debug("Caught in refreshKeysOf(): " + ((e && e.message) || e));
    log.debug("Leaving refreshKeysOf(). Unreadable.");
    return null;
  }
  const grants = form.getAll('grant_type');
  const tokens = form.getAll('refresh_token');
  if (grants.length !== 1 || grants[0] !== 'refresh_token' ||
      tokens.length !== 1 || !tokens[0] ||
      tokens[0].length > REFRESH_TOKEN_MAX) {
    log.debug("Leaving refreshKeysOf(). Not one refresh token.");
    return null;
  }
  log.debug("Leaving refreshKeysOf(). Held.");
  return [refreshKeyOf(tokens[0])];
}

// Remembers a pruned code key's name, so its exchange stays keyed; see THE
// CODE EXCHANGE, KEYED BY ITS CODE. Bounded as the key table is.
function noteSettledCode(key) {
  log.debug("Entering noteSettledCode().");
  settledCodes.delete(key);
  settledCodes.add(key);
  while (settledCodes.size > CLIENT_KEYS_MAX) {
    settledCodes.delete(settledCodes.values().next().value);
  }
  log.debug("Leaving noteSettledCode().");
}

// A ticket announced committed by `entry`: each of its keys has a write on
// that worker no later than the worker's last writing announcement. That
// generation, not one this announcement's own `wrote` says, because a write
// can commit in a flush that does not yet name its ticket (the response had
// not finished), and the later announcement that does may write nothing.
function noteCommittedFor(ticket, entry) {
  log.debug("Entering noteCommittedFor().");
  const info = ticketInfo.get(ticket);
  const gen = entry.wroteGeneration || 0;
  if (!info || !info.keys || !gen) {
    log.debug("Leaving noteCommittedFor().");
    return;
  }
  for (let i = 0; i < info.keys.length; i++) {
    const state = clientStates.get(info.keys[i]);
    if (state && !((state.writes.get(entry.pid) || 0) >= gen)) {
      state.writes.set(entry.pid, gen);
    }
  }
  log.debug("Leaving noteCommittedFor().");
}

/**
 * The generation a worker must reach before serving a keyed request: what
 * the keys' writes on OTHER workers reached, what the front process wrote
 * itself, and whatever was spilled.
 *
 * @param keys - the request's client keys
 * @param entry - the worker it is going to
 * @returns the generation
 */
function sessionWanted(keys, entry) {
  log.debug("Entering sessionWanted().");
  let wanted = Math.max(frontGeneration, spilledGeneration);
  for (let i = 0; i < keys.length; i++) {
    const state = clientStates.get(keys[i]);
    if (!state) {
      continue;
    }
    state.writes.forEach(function (gen, pid) {
      if (pid !== entry.pid && gen > wanted) {
        wanted = gen;
      }
    });
  }
  log.debug("Leaving sessionWanted(). " + wanted);
  return wanted;
}

// The lowest finished, unannounced ticket of these keys (or spilled) that a
// reader served by `servedBy` must wait for, or Infinity.
function lowestBlockingFor(keys, servedBy) {
  log.debug("Entering lowestBlockingFor().");
  let lowest = Infinity;
  const consider = function (t) {
    if (t < lowest && finishedTickets.has(t) && outstanding.has(t) &&
        !(servedBy && servedBy.tickets && servedBy.tickets.has(t))) {
      lowest = t;
    }
  };
  for (let i = 0; i < keys.length; i++) {
    const state = clientStates.get(keys[i]);
    if (state) {
      state.tickets.forEach(consider);
    }
  }
  spilledTickets.forEach(consider);
  log.debug("Leaving lowestBlockingFor().");
  return lowest;
}

// Drops the oldest keys that no longer make anybody wait: no ticket, and
// every other worker already past their writes. A few per dispatch, so the
// table drains under traffic with no timer and no walk.
function pruneClientStates() {
  log.debug("Entering pruneClientStates().");
  let looked = 0;
  const it = clientStates.keys();
  const gone = [];
  while (looked < CLIENT_KEYS_PRUNED_PER_DISPATCH) {
    const next = it.next();
    if (next.done) {
      break;
    }
    looked++;
    const state = clientStates.get(next.value);
    if (state.tickets.size) {
      continue;
    }
    let passed = true;
    state.writes.forEach(function (gen, pid) {
      workers.forEach(function (w) {
        if (w.pid !== pid && !(w.generation >= gen)) {
          passed = false;
        }
      });
    });
    if (passed) {
      gone.push(next.value);
    }
  }
  gone.forEach(function (key) {
    clientStates.delete(key);
    // A settled code key keeps its name, so the exchange that names it is
    // still keyed (#820, THE CODE EXCHANGE, KEYED BY ITS CODE).
    if (key.indexOf('code:') === 0) {
      noteSettledCode(key);
    }
  });
  log.debug("Leaving pruneClientStates(). " + gone.length + " dropped.");
}

// A ticket for a request about to be sent to `entry`. Cleared when that worker
// reports a commit — see receiveCommitted(), which clears everything the worker
// owes, because its flush covers every request it has finished.
/**
 * Issues a read-barrier ticket for a request about to be sent to a worker.
 *
 * @param entry - the worker's table entry
 * @param what - optional; the method and path, or the operation's kind, named
 *   should the ticket ever be dropped (STS-WORKER-0008)
 * @param keys - optional; the client keys it is filed under in `session`
 *   mode (see SESSION READ-YOUR-WRITE, above)
 * @returns the ticket number, or undefined when read-your-write is off
 */
function dispatchTicket(entry, what, keys) {
  log.debug("Entering dispatchTicket().");
  if (!readYourWrite()) {
    log.debug("Leaving dispatchTicket().");
    return;
  }
  issuedTickets++;
  outstanding.add(issuedTickets);
  // What it is, for STS-WORKER-0008 should it ever be dropped (#620).
  ticketInfo.set(issuedTickets, { what: String(what || 'a request'),
                                  entry: entry,
                                  dispatchedAt: Date.now(),
                                  answeredAt: 0, heardAtAnswer: 0 });
  if (!entry.tickets) { entry.tickets = new Set(); }
  entry.tickets.add(issuedTickets);
  fileTicketUnder(issuedTickets, keys);
  log.debug("Leaving dispatchTicket().");
  return issuedTickets;
}

// This response has finished, so it may now block a reader — see
// blockedBelow(). It says nothing about whether the WRITE has committed; only
// the worker's announcement says that, and it names the tickets.
//
// **IT USED TO NUMBER THE TICKET IN THIS PROCESS'S FINISH ORDER, and that was
// a real defect (2026-09-08).** The worker's announcement carried a COUNT of
// the responses its flush covered, and clearing "every ticket numbered at or
// below it" assumed the two processes complete the same responses in the same
// order. They do not: the worker finishes when it has written the response,
// this process when it has piped it out, so two concurrent responses of
// different sizes can finish here in the opposite order. The ticket cleared was
// then somebody else's, and a reader was released against a write that had not
// committed — which is a stale read, silent, and rare enough to look like
// nothing. It cost one lost group member in five thousand in the bulk-load
// job, which is exactly what a race like this looks like from outside.
/**
 * Marks a ticket's response finished, so that it may now block readers
 * until the worker reports the write committed.
 *
 * @param entry - the worker's table entry
 * @param ticket - the ticket number
 */
function ticketFinished(entry, ticket) {
  log.debug("Entering ticketFinished().");
  if (!ticket || !entry.tickets || !entry.tickets.has(ticket)) {
    log.debug("Leaving ticketFinished().");
    return;
  }
  finishedTickets.add(ticket);
  finishedAt.set(ticket, Date.now());
  const info = ticketInfo.get(ticket);
  if (info) {
    info.answeredAt = Date.now();
    // How many announcements this worker had made when it answered: the
    // difference later is what describeTicket() tells the two causes by.
    info.heardAtAnswer = entry.announcements || 0;
  }
  log.debug("Leaving ticketFinished().");
}

// ---------------------------------------------------------------------------
// A TICKET THE WORKER NEVER ANSWERED, DROPPED RATHER THAN MARKED FINISHED
// (2026-09-11).
//
// **THIS IS THE BUG THAT WEDGED `dispatch` MODE, AND IT WEDGED IT FOR GOOD.**
// `proxy()` calls `finish()` from `upstream.on('error')` — the path where the
// request never got an answer out of the worker at all — and `finish()` marked
// the ticket FINISHED, which is what makes a ticket block readers. The worker,
// which in that case never ran the handler, never announces it. So the ticket
// sat in `outstanding` and in `finishedTickets` for the life of the process,
// and EVERY subsequent read waited the full 2000ms bound and then gave up.
//
// It is not a slow degradation; it is a cliff, and it is permanent. Measured on
// the run that found it: a service 41 minutes idle, 5,521 stuck tickets, and a
// `GET /admin-api/ldap/directory?per=1` taking 2.6s — with the four bulk-load
// jobs failing outright because a 10s connect timeout is shorter than the queue
// those waits build. The SCIM job got through 536 of 5,000 creates in 405
// seconds, against 93 in the same suite's single-process mode.
//
// **A 502 IS NOT AN ACKNOWLEDGEMENT**, which is the whole argument for
// dropping rather than keeping. The barrier's contract is "everything ANSWERED
// before this reader arrived must have committed", and the comment above
// blockedBelow() already draws the line where it belongs: a request that has
// not been acknowledged to anybody is one nothing can be depending on. A
// request the client was handed a 502 for is exactly that — the client knows
// its write did not happen, and no reader is owed it.
//
// The worker MAY still announce the ticket later, in the case where it did run
// the handler and the failure was on the way back. That is harmless:
// receiveCommitted() skips a ticket the entry no longer owns.
// ---------------------------------------------------------------------------
/**
 * Drops a ticket the worker never answered (a 502), rather than marking it
 * finished, and reconsiders every waiting reader.
 *
 * @param entry - the worker's table entry, or null
 * @param ticket - the ticket number
 */
function ticketAbandoned(entry, ticket) {
  log.debug("Entering ticketAbandoned().");
  if (!ticket) {
    log.debug("Leaving ticketAbandoned().");
    return;
  }
  outstanding.delete(ticket);
  finishedTickets.delete(ticket);
  finishedAt.delete(ticket);
  forgetTicket(ticket);
  if (entry && entry.tickets) {
    entry.tickets.delete(ticket);
  }
  releaseTicketWaiters();
  log.debug("Leaving ticketAbandoned().");
}

// ---------------------------------------------------------------------------
// THE SAFETY NET, AND WHY IT COSTS NOTHING TO BE WRONG ABOUT (2026-09-11).
//
// The drop above closes the one leak this run actually found. It cannot be the
// last one: any path where a worker finishes a response in this process's
// bookkeeping and never announces it in its own leaves a ticket that blocks
// every reader for ever, and the symptom — a service that answers correctly
// and 2,000ms slower than it should, with a warning nobody reads — is the
// hardest shape of failure to notice there is.
//
// So a ticket that has ALREADY been given up on is reaped. The argument is one
// sentence: **a wait that timed out was served without that ticket, and so
// will every wait after it** — the set only grows, and each reader pays the
// full bound to reach the same answer. Reaping changes no read's OUTCOME; it
// changes how long the next one waits to get it.
//
// `REAP_AFTER_MS` is deliberately far above the bound rather than equal to it.
// A flush during a bulk load genuinely can run for seconds — `persistence.
// flush()` diffs the whole directory — and a ticket reaped while its flush is
// merely slow WOULD release a reader early. At thirty seconds that is not a
// slow flush, it is a lost announcement, and the log line says which one so
// that the next leak is reported rather than inferred from the latency.
// ---------------------------------------------------------------------------
const REAP_AFTER_MS = CommonProperties.REAP_AFTER_MS;
let reaped = 0;
// How many dropped tickets one STS-WORKER-0008 line describes; the rest are
// counted. Enough to show a pattern, few enough that a backlog of thousands
// is still one readable line.
const REAP_DESCRIBED = CommonProperties.REAP_DESCRIBED;

// `at` is the clock, and it is a parameter for one reason: the threshold is
// thirty seconds and a test that waited thirty seconds to assert one `if` is a
// test nobody runs. Every caller in this file passes nothing.
/**
 * Drops finished tickets at or below `need` that no worker has reported
 * committed for more than thirty seconds, and releases waiting readers.
 *
 * Changes no read's outcome, only how long the next reader waits.
 * @param need - the highest ticket the timed-out reader was waiting below
 * @param clock - optional; the current time in milliseconds, for tests
 */
function reapStuckTickets(need, clock) {
  log.debug('Entering reapStuckTickets(). need=' + need);
  const now = clock || Date.now();
  const gone = [];
  // THE FINISHED SET AND NOT THE OUTSTANDING ONE: this runs on every timeout,
  // and only a finished ticket can be reaped. See blockedBelow() for what
  // walking every request in flight cost under a storm.
  finishedTickets.forEach(function (t) {
    if (t > need || !outstanding.has(t)) {
      return;
    }
    const armedAt = finishedAt.get(t);
    // NO TIMESTAMP AT ALL MEANS REAP IT. A ticket in `finishedTickets` always
    // gets one; a ticket in there without one is bookkeeping this process can
    // no longer explain, which is exactly the state this function is for.
    if (armedAt && (now - armedAt) < REAP_AFTER_MS) {
      return;
    }
    gone.push(t);
  });
  if (!gone.length) {
    log.debug('Leaving reapStuckTickets(). Nothing old enough.');
    return;
  }
  // WHAT THEY WERE, described before they are forgotten (#620).
  const described = gone.slice(0, REAP_DESCRIBED).map(function (t) {
    return describeTicket(t, now);
  });
  gone.forEach(function (t) {
    outstanding.delete(t);
    finishedTickets.delete(t);
    finishedAt.delete(t);
    forgetTicket(t);
    workers.forEach(function (entry) {
      if (entry.tickets) {
        entry.tickets.delete(t);
      }
    });
  });
  reaped += gone.length;
  // AND EVERY OTHER WAITER IS RECONSIDERED, not just the one whose timeout ran
  // this. They are blocked on the same tickets; leaving them to reach their own
  // bounds would pay the 2,000ms again for something that is already gone.
  releaseTicketWaiters();
  // WARN AND NOT ERROR, to match the timeout line this always follows: by the
  // time a ticket is reaped, every reader that met it has already been served
  // without it, so nothing here is a new loss.
  //
  // **TWO CAUSES REACH THIS AND THEY ARE NOT THE SAME THING**, and nothing in
  // this process can tell them apart — which is why the line names both rather
  // than guessing. One is a LOST announcement: a ticket no worker will ever
  // report, which is what ticketAbandoned() exists to stop being created. The
  // other is a flush that has simply been running longer than the threshold —
  // `persistence.flush()` diffs the whole directory, and under a five-thousand
  // entry bulk load it does take tens of seconds. In that second case the
  // barrier has degraded, and it had already degraded at the 2,000ms bound:
  // this only stops the backlog making every OTHER read pay for it too.
  log.warn(errorCodes.tag('STS-WORKER-0008') +
           'request_pool: ' + gone.length + ' ticket(s) had been answered ' +
           'for more than ' + (REAP_AFTER_MS / 1000) + 's without any ' +
           'worker reporting them committed, and were dropped (' + reaped +
           ' so far). Every read since has been served without them anyway, ' +
           'after waiting the full barrier bound for each — so this changes ' +
           'no answer and removes that wait. Either a worker lost an ' +
           'announcement (see ticketAbandoned()) or its flush has been ' +
           'running longer than that, which a bulk load can do. Dropped: ' +
           described.join('; ') +
           (gone.length > described.length
             ? '; and ' + (gone.length - described.length) + ' more'
             : '') + '.');
  log.debug('Leaving reapStuckTickets(). ' + gone.length + ' dropped.');
}

// ---------------------------------------------------------------------------
// ONE LINE A SECOND PER CODE FOR THE TWO BARRIER TIMEOUTS (2026-09-13).
//
// Both are written once per READER, and a storm is thousands of readers: the
// 2026-09-13 dispatch run wrote 29,504 `STS-WORKER-0007` lines and 6,307
// `STS-WORKER-0027`, 14,246 of them in one minute, every one a synchronous
// write to a pipe from the process whose event loop was the thing in short
// supply. What a reader of the log needs is that it happened, how often, and
// the state at the time — so the first in each second is written whole and the
// next one written says how many were not.
//
// Nothing else reads these lines: the counts an operator can rely on are
// `stats().tickets`, and no audit row was ever written for either code.
// ---------------------------------------------------------------------------
const WARN_WINDOW_MS = CommonProperties.WARN_WINDOW_MS;
const sparedWarnings = new Map();

function warnSparingly(code, message) {
  log.debug("Entering warnSparingly(). " + code);
  const now = Date.now();
  const held = sparedWarnings.get(code);
  if (held && (now - held.at) < WARN_WINDOW_MS) {
    held.suppressed += 1;
    log.debug("Leaving warnSparingly(). Counted, not written.");
    return;
  }
  const more = (held && held.suppressed)
    ? ' (' + held.suppressed + ' more like this since the last one written ' +
      'were counted and not logged)'
    : '';
  sparedWarnings.set(code, { at: now, suppressed: 0 });
  log.warn(errorCodes.tag(code) + message + more);
  log.debug("Leaving warnSparingly().");
}

/**
 * Waits until every write answered before now has been reported committed,
 * bounded at two seconds.
 *
 * Resolves at once when read-your-write is off or nothing blocks; a timeout
 * is logged and the read is served anyway.
 * @param servedBy - the worker entry that will serve the read
 * @param keys - optional; the reader's client keys in `session` mode, when
 *   only those keys' tickets (and any spilled) are waited for — see SESSION
 *   READ-YOUR-WRITE, above dispatchTicket()
 * @returns a promise that resolves when the reader may go on
 */
function awaitCommitConfirmations(servedBy, keys) {
  log.debug("Entering awaitCommitConfirmations().");
  if (!readYourWrite()) {
    log.debug("Leaving awaitCommitConfirmations().");
    return Promise.resolve();
  }
  const need = issuedTickets;
  const keyed = keys && keys.length ? keys : null;
  const blocked = keyed
    ? lowestBlockingFor(keyed, servedBy) <= need
    : blockedBelow(need, servedBy);
  if (!blocked) {
    log.debug("Leaving awaitCommitConfirmations().");
    return Promise.resolve();
  }
  log.debug("Leaving awaitCommitConfirmations().");
  return new Promise(/** @param {(value?: any) => void} resolve */
                     function (resolve) {
    let done = false;
    const waiter = { need: need, servedBy: servedBy, keys: keyed,
                     resolve: function () {
      log.debug("Entering resolve().");
      if (done) {
        log.debug("Leaving resolve().");
        return;
      }
      done = true;
      resolve();
      log.debug("Leaving resolve().");
    } };
    ticketWaiters.push(waiter);
    // Counted (#626): a reader that actually waited, for stats().
    ticketWaits++;
    setTimeout(function () {
      if (!done) {
        // SETTLED BEFORE ANYTHING ELSE, so that the release reapStuckTickets()
        // may run below drops it rather than walking it — see
        // releaseTicketWaiters() for what keeping it cost.
        waiter.settled = true;
        warnSparingly('STS-WORKER-0007',
                      'request_pool: a write answered before this read was ' +
                      'not reported committed within 2000ms (waiting below ' +
                      'ticket ' + need + '; ' + outstanding.size +
                      ' outstanding, ' + finishedTickets.size + ' of them ' +
                      'finished, ' + (ticketWaiters.length - settledWaiters) +
                      ' reader(s) still held); serving without it.');
        // WHAT THIS READER WAS JUST SERVED WITHOUT, taken out so that the next
        // one does not wait the bound to be served without it too. See
        // reapStuckTickets(); it only reaps what is long past explaining.
        reapStuckTickets(need);
        dropSettledWaiter();
      }
      waiter.resolve();
    }, 2000);
  });
}


/**
 * Records the TLS certificate every worker must present and pin.
 *
 * @param material - `{ certPem, keyPem, chainPem, trustAnchorPem,
 *   extraCertPems }`; the first two are required
 * @throws Error when `certPem` or `keyPem` is missing
 */
function setServerCertificate(material) {
  log.debug("Entering setServerCertificate().");
  if (!material || !material.certPem || !material.keyPem) {
    throw new Error('request_pool: setServerCertificate() needs certPem and ' +
      'keyPem. Every process in this service must present and pin the SAME ' +
      'certificate, or the console and the portal fail TLS against ' +
      'themselves.');
  }
  // **THE CHAIN AND THE ANCHOR ARE CARRIED TOO**, and they are not optional
  // extras: a worker with the leaf alone presents no chain and, having no
  // anchor handed to it, asks its OWN `common/pki.js` for one — which answers
  // a Root that worker built. See server.js's call site. They are PUBLIC
  // material, unlike the key beside them, which is why they can go through
  // `process.env` at the other end while the key deliberately does not.
  tlsMaterial = { certPem: material.certPem, keyPem: material.keyPem,
                  chainPem: (material.chainPem || []).slice(0),
                  trustAnchorPem: material.trustAnchorPem || '',
                  // The other leaves the socket presents (#248): public, and
                  // what `tls_server.presentedCertificatePems()` answers in a
                  // worker beside the first.
                  extraCertPems: (material.extraCertPems || []).slice(0) };
  log.debug("Leaving setServerCertificate().");
}

// ---------------------------------------------------------------------------
// AM I MYSELF A REQUEST WORKER? If so this file does nothing at all, and the
// reason is the first thing that went wrong when the pool was wired up.
//
// A worker loads `app.js` — that is the whole point, it runs the same service —
// and `app.js` installs the middleware below. So without this marker a worker
// matched the dispatch list exactly as the front process did, looked for a
// worker of ITS OWN, found none, and answered 503. The front process then
// faithfully piped that 503 back to the client: the proxy was working
// perfectly and every dispatched request failed.
//
// The marker is an environment variable set on the fork rather than anything
// cleverer, because it has to survive `require` order, be readable before any
// configuration is loaded, and be obviously true or false to somebody reading a
// `ps` line while wondering which process is which.
// ---------------------------------------------------------------------------
const IS_REQUEST_WORKER = !!process.env.STS_REQUEST_WORKER;

// ---------------------------------------------------------------------------
// THE TWO HEADERS THAT CARRY THE TLS CONNECTION INTO A WORKER.
//
// Named here because both ends need the same spelling and because the STRIPPING
// in proxy() has to name them too — a header a client may not set is only safe
// while every place that touches it agrees what it is called.
// ---------------------------------------------------------------------------
/**
 * The internal header that carries a client certificate to a worker;
 * stripped from what a client sends.
 */
const PEER_CERT_HEADER = 'x-sts-peer-certificate';

// ---------------------------------------------------------------------------
// AND THE ONE THAT CARRIES A SIGN-OUT BACK OUT OF A WORKER (2026-09-09).
//
// In LDAP the connection IS the session (RFC 4511 section 4.2), so the only
// sign-out that protocol has is the socket closing — and the socket belongs to
// THIS process, which is the one that called listen(). A worker running
// `/logout` can decide that a directory connection must end and cannot end it.
//
// **IT RIDES THE RESPONSE RATHER THAN THE IPC CHANNEL BESIDE IT, AND THAT IS
// THE WHOLE POINT.** A `process.send()` from the worker would arrive here on a
// different channel from the answer it belongs to, so the answer could reach
// the client first and a sign-out would once again report a connection ended
// while it was still open — the exact bug this fixes, made rarer and harder to
// see rather than fixed. The header is IN the answer, and this process closes
// the socket before it forwards a byte of it, so the order is a property of the
// mechanism and not of a race.
//
// STRIPPED FROM WHAT THE CLIENT SENT, like the two above and for a sharper
// reason: it names an identity whose directory connections are to be closed, so
// a client that could set it could sign anybody out of the directory. It is
// deleted on the way in before anything else touches the request.
// ---------------------------------------------------------------------------
/**
 * The internal response header in which a worker names the identities whose
 * directory connections the front process must close; stripped from what a
 * client sends.
 */
const LDAP_DROP_HEADER = 'x-sts-ldap-drop';

// The headers `app.js`'s enterRealm() writes on a response before this module
// sees it, which a dispatched answer replaces whole — present or ABSENT. See
// proxy(); `tests/proxy_early_headers.js` holds this list to that function.
const WORKER_DECIDES = ['x-content-type-options', 'x-frame-options',
                        'content-security-policy'];

// THE TICKET THIS REQUEST WAS DISPATCHED UNDER, told to the worker so that the
// worker can say which tickets its flush covered — see receiveCommitted().
// Stripped from what the client sent, exactly like the two above: nothing a
// caller says about it may be believed.
const POOL_TICKET_HEADER = 'x-sts-pool-ticket';
/**
 * The internal header that tells a worker whether the client certificate
 * verified; stripped from what a client sends.
 */
const PEER_AUTHORIZED_HEADER = 'x-sts-peer-authorized';

// WHICH LISTENER THE REQUEST ARRIVED ON (#472), told to the worker so that its
// own copy of `app.js`'s `enterListener()` asks the same question the front
// process did, and so that `helpers.baseUrlOf()` knows where it was asked.
// Stripped from what the client sent first, as the certificate is: a client
// that could set it could claim to have come in on a listener that answers
// an application this one does not.
const LISTENER_HEADER = 'x-sts-listener';

// ---------------------------------------------------------------------------
// AND THE ONE THAT TELLS A HOSTED-SURFACE WORKER WHERE ITS BACK CHANNEL GOES
// (2026-09-13).
//
// The console and the portal redeem their authorization code over a real HTTP
// request to this service's own token endpoint (`common/oidc_rp.ts`), and the
// code lives in the memory of the worker that ran `/oauth2/authorize` until
// replication carries it anywhere else. With one pool that worker was the one
// running `/admin/callback` too — the browser's session held both to it — so
// the back channel named ITS OWN pid in the protocol pool's cookie and landed
// where the code was.
//
// With a surface pool the callback runs in a surface worker, whose own pid is
// no protocol worker at all. The browser's request to the callback still
// carries the session cookie the protocol pool bound, and ONLY THIS PROCESS
// holds that binding — so it looks the worker up and says which, on the
// request, before a byte reaches the surface worker. The worker hands it to
// the back channel as the value of that cookie.
//
// **A ROUTING HINT, NOT A CREDENTIAL**, for exactly the reason the pool cookie
// is not one: it selects which of N identical processes answers, and the worst
// a forged one achieves is choosing that. It is STRIPPED from what the client
// sent anyway, like every header here that this process writes, so that no
// handler ever sees a value that did not come from the pool.
// ---------------------------------------------------------------------------
/**
 * The internal header that tells a hosted-surface worker which protocol
 * worker holds the browser's session, for its back channel; a routing hint,
 * not a credential.
 */
const PROTOCOL_WORKER_HEADER = 'x-sts-pool-protocol-worker';

// The cookie names' translation, loaded on first use for the JA4 reader's
// reason: a leaf this module needs only once a request is proxied.
function cookieWireModule() {
  log.debug("Entering cookieWireModule().");
  log.debug("Leaving cookieWireModule().");
  return require('./cookie_wire');
}

// The JA4 reader, loaded on first use — see the note at the requires.
function clientHelloModule() {
  log.debug("Entering clientHelloModule().");
  log.debug("Leaving clientHelloModule().");
  return require('../tls/client_hello');
}

// What the front process saw of this connection, in a shape that survives a
// header. `raw` is a Buffer and is the only field that needs care; everything
// else node puts on a peer certificate is a string or a plain object.
//
// It returns null for a plain HTTP connection and for an https one where the
// client sent nothing, and those are the same answer to the worker: no
// certificate. The DIFFERENCE between them is reported by the surfaces that
// care, out of `global.https`, exactly as it is today.
/**
 * Encodes what the front process saw of a request's client certificate,
 * issuer chain included, for the header a worker is handed.
 *
 * The chain is dropped first when the header would be too large.
 * @param req - the request
 * @returns `{ cert, authorized }`, `cert` base64 JSON, or null when no
 *   certificate was presented or it is too large to forward
 */
function peerOf(req) {
  log.debug("Entering peerOf().");
  const socket = req && req.socket;
  if (!socket || typeof socket.getPeerCertificate !== 'function') {
    log.debug("Leaving peerOf().");
    return null;
  }
  let cert;
  try {
    cert = socket.getPeerCertificate();
  } catch (e) {
    log.debug("Caught in peerOf(): " + ((e && e.message) || e));
    log.debug("Leaving peerOf().");
    return null;
  }
  if (!cert || !cert.raw || !cert.raw.length) {
    log.debug("Leaving peerOf().");
    return null;
  }
  const flat = {};
  Object.keys(cert).forEach(function (name) {
    const value = cert[name];
    if (Buffer.isBuffer(value)) {
      flat[name] = { __buffer: value.toString('base64') };
      return;
    }
    // `issuerCertificate` is a CHAIN and is self-referential at the root, so
    // walking it would not terminate. It is not copied as it stands; the DER
    // of each certificate above the leaf goes in `issuerChain` below instead.
    if (name === 'issuerCertificate') {
      return;
    }
    flat[name] = value;
  });
  // THE CHAIN ABOVE THE LEAF, AS DER (2026-09-12). The sentence this replaced
  // said nothing here reads it, and that stopped being true the day
  // `common/revocation_status.js` started CONSULTING revocation: a foreign
  // CRL is verified against the issuer's certificate, and a worker handed the
  // leaf alone has no issuer to verify it with. This is the path OpenSSL built
  // in the front process, anchor included, bounded because its shape is
  // somebody else's bytes. The register half of the check needs none of it.
  //
  // READ THROUGH `revocation_status.fromSocket()` SINCE 2026-09-21, not by a
  // walk of this file's own: a RESUMED session gives node the leaf alone, and
  // that function hands back the chain the full handshake showed this process
  // (its header argues it). A second walk here lost it for every request
  // after a client's first connection. Required lazily — this file loads
  // before the stack.
  const chain = [];
  try {
    const input = require('./revocation_status').fromSocket(socket);
    ((input && input.chain) || []).slice(0, 8).forEach(function (der) {
      chain.push(der.toString('base64'));
    });
  } catch (e) {
    log.debug("Caught in peerOf(): " + ((e && e.message) || e));
    // A socket that went away between the two reads. The leaf still goes; a
    // worker without the chain answers a foreign certificate as unknown, which
    // is what the policy exists to decide about.
    chain.length = 0;
  }
  if (chain.length) {
    flat.issuerChain = chain;
  }
  let encoded;
  try {
    encoded = Buffer.from(JSON.stringify(flat), 'utf8').toString('base64');
  } catch (e) {
    log.debug("Caught in peerOf(): " + ((e && e.message) || e));
    log.debug("Leaving peerOf().");
    return null;
  }
  // THE CHAIN IS WHAT IS GIVEN UP FIRST when the header would be too large:
  // the leaf binds a token and names a caller, and losing it would be the
  // request presenting nothing at all.
  if (encoded.length > 12000 && flat.issuerChain) {
    log.warn(errorCodes.tag('STS-WORKER-0037') +
             'request_pool: a client certificate\'s issuer chain is too ' +
             'large to forward ' +
             '(' + encoded.length + ' bytes encoded); the worker ' +
             'gets the leaf alone and cannot verify a foreign CRL about it.');
    delete flat.issuerChain;
    try {
      encoded = Buffer.from(JSON.stringify(flat), 'utf8').toString('base64');
    } catch (e) {
      log.debug("Caught in peerOf(): " + ((e && e.message) || e));
      log.debug("Leaving peerOf().");
      return null;
    }
  }
  // A header this size would be refused by the worker's own parser, and a
  // refused request is worse than one that behaves as though no certificate
  // was sent. 12KB is comfortably under node's default 16KB header limit.
  if (encoded.length > 12000) {
    log.warn(errorCodes.tag('STS-WORKER-0009') +
             'request_pool: a client certificate is too large to forward (' +
             encoded.length + ' bytes encoded); the worker will see this ' +
             'request as having presented none.');
    log.debug("Leaving peerOf().");
    return null;
  }
  // A RESUMED SESSION WHOSE VERDICT IS STILL PENDING IS NOT VERIFIED
  // (#3105). `revocation_status.awaitResumedChain()` settles paranoid PKI
  // mode's hold and the row of the ticket the session resumes, and until it
  // has, `authorized` is OpenSSL's `true` for a chain this process may
  // already have demoted. `common/app.js` runs that wait above every reader
  // of this function, the cell relay included; this is the backstop for any
  // reader that gets here first, so it can only fail closed. The predicate
  // is `revocation_status`'s, shared with `recordClientCertificate()`.
  let pending = true;
  try {
    pending = require('./revocation_status').resumedVerdictPending(socket);
  } catch (e) {
    log.debug("Caught in peerOf(): " + ((e && e.message) || e));
    pending = true;
  }
  log.debug("Leaving peerOf().");
  return { cert: encoded,
           authorized: socket.authorized === true && !pending };
}

// The session cookie, which is the affinity key. Named here rather than
// imported from authn.js because this file must not require a protocol module:
// it is loaded by app.js, which is above every route, and a require in that
// direction would have dragged authn's routes to the front of the router
// (rule 1, before #50's R1) — and would still run authn's load-time code, and
// reach its JavaScript requires, from underneath app.js.
/**
 * The sign-on session cookie, the main affinity key.
 */
const SESSION_COOKIE = 'sts_session';

// AND THE TWO RELYING-PARTY COOKIES (2026-09-08). Since this service's own
// console and user portal became OpenID Connect clients, each holds a session
// of its OWN on a cookie of its own — `common/oidc_rp.ts` names them — and a
// request carrying one of those and no sign-on cookie was, to this file, a
// request with no affinity at all. Two consequences, and the second is the one
// that broke a suite: it was routed by load rather than to the worker holding
// the session, and it was handed a pin, which in every client written against
// this service's one-cookie-per-response habit REPLACED the console cookie in
// the jar. So the hop after signing in to `/admin` arrived carrying nothing.
//
// Named here for SESSION_COOKIE's reason: this file is loaded by app.js, above
// every route, so it may not require the module that owns them.
const RP_COOKIES = ['sts_admin', 'sts_portal'];

function sessionCookieName(bit) {
  log.debug("Entering sessionCookieName().");
  if (bit.indexOf(SESSION_COOKIE + '=') === 0) {
    log.debug("Leaving sessionCookieName().");
    return SESSION_COOKIE;
  }
  for (let i = 0; i < RP_COOKIES.length; i++) {
    if (bit.indexOf(RP_COOKIES[i] + '=') === 0) {
      log.debug("Leaving sessionCookieName().");
      return RP_COOKIES[i];
    }
  }
  log.debug("Leaving sessionCookieName().");
  return '';
}

// A worker that exits within this long of being forked, having served no
// request, did not fail — it never started.
const QUICK_EXIT_MS = CommonProperties.QUICK_EXIT_MS;
const QUICK_EXIT_LIMIT = CommonProperties.QUICK_EXIT_LIMIT;

// How many sessions the affinity map remembers, and the same argument
// worker_pool.js makes for its cap: forgetting an entry re-routes the next
// request and loses nothing, because correctness was never in the routing.
const AFFINITY_MAX = CommonProperties.AFFINITY_MAX;

// ---------------------------------------------------------------------------
// TWO POOLS, ONE TABLE OF WORKERS (2026-09-13).
//
// `protocol` is the pool this file always had: `workers.requestCount` workers
// running every protocol family. `surfaces` is `workers.surfaceCount` workers
// kept for this service's OWN two hosted surfaces, the console and the portal
// (`workers.surfaces`), so that a page a person is waiting on never queues
// behind a SCIM bulk load or a CAEP storm on the same worker — and a console
// page walking the directory never holds a protocol worker.
//
// **WHAT IS PER POOL IS ROUTING, AND NOTHING ELSE.** A worker in either pool
// loads the same stack, runs the same four startup steps and is one more
// process against the same store, so everything that exists to keep PROCESSES
// agreeing stays global and walks the one `workers` array: the read barrier's
// generation and tickets (a write answered in one pool must make every worker
// in BOTH stale — that is the whole of why the console can sign in through a
// protocol worker at all), the signing keys, the certificate authority, the
// listener certificate and the directory's connection list. What each pool has
// of its own is what decides WHICH worker answers: its size, its affinity map,
// its routing cookie and whether it has given up.
//
// **THE AFFINITY MAPS HAVE TO BE TWO.** One browser holds a worker in each
// pool, under the SAME session cookie. With one map, `s:<id>` would name the
// protocol worker on the way to `/oauth2/authorize`, fail to name a surface
// worker on the way to `/admin`, be re-bound there, and then fail the other
// way on the next protocol hop — every request flipping the binding the last
// one made.
//
// **AND SO DO THE ROUTING COOKIES**, for the reason read the other way: the
// pin's value names a worker and is honoured directly, so one cookie could name
// a worker in only one pool, and every browser pinned to a given surface worker
// would share ONE key in the protocol pool's map — every such browser sent to
// the same protocol worker. That is not a locality loss; it is a funnel.
// ---------------------------------------------------------------------------
/**
 * The name of the pool that runs every protocol family.
 */
const PROTOCOL_POOL = 'protocol';
/**
 * The name of the pool kept for the console and the portal.
 */
const SURFACE_POOL = 'surfaces';
const POOLS = [PROTOCOL_POOL, SURFACE_POOL];

// The live workers of BOTH pools. Each is
//   { child, pid, pool, socket, ready, inFlight, served, startedAt, retiring }
let workers = [];

// session id -> pid, one map per pool. Insertion-ordered, which makes the cap a
// least-recently-added eviction without a second structure.
const affinities = {};
affinities[PROTOCOL_POOL] = new Map();
affinities[SURFACE_POOL] = new Map();

// The lifetime sentence below, as a template (#543): `lifetime()` fills it
// and `cache_registry.js`'s `prose()` reads it from the descriptor, so an
// answer to `GET /admin-api/caches` can be refilled in a reader's language.
const AFFINITY_SENTENCES = Object.freeze({
  lifetime: 'No expiry: forgotten when its worker exits; the oldest goes ' +
    'first when a pool holds {{max}}. Front process only.'
});

// Described to `/admin/caches` (#74, rule 3ap), one row per pin across both
// pools. Only the FRONT process fills these, so a request worker drawing the
// page lists none. Keys are session ids and flow values, shown digested.
const affinityCount = cacheRegistry.register({
  name: 'workers.request-affinity',
  title: 'Request worker affinity',
  description: 'Which request worker a browser session, a credential or a ' +
    'flow is pinned to, one map per pool (protocol and surfaces), so a ' +
    'multi-step flow stays on the worker that holds it.',
  owner: 'common/request_pool.js',
  scope: 'process',
  settings: ['workers.requestCount', 'workers.surfaceCount'],
  maxEntries: function () {
    return AFFINITY_MAX * POOLS.length;
  },
  bound: 'Enforced: 5000 per pool, the oldest dropped; a dropped pin is ' +
    'simply routed afresh.',
  sentences: AFFINITY_SENTENCES,
  lifetime: function () {
    // Lazily: this module is loaded long before what server_prose.ts
    // requires.
    const serverProse = require('./server_prose');
    return serverProse.fill(AFFINITY_SENTENCES.lifetime,
                            { max: AFFINITY_MAX });
  },
  entries: function () {
    const out = [];
    POOLS.forEach(function (pool) {
      affinities[pool].forEach(function (pid, key) {
        out.push({ key: pool + ' ' + cacheRegistry.digestKey(key) +
                     ' → pid ' + pid,
                   validUntil: null,
                   valid: workers.some(function (one) {
                     return one.pid === pid;
                   }),
                   basis: 'worker pool' });
      });
    });
    return out;
  }
});

let socketDir = '';
let nextSocket = 1;
const quickExits = {};
quickExits[PROTOCOL_POOL] = 0;
quickExits[SURFACE_POOL] = 0;
const givenUp = {};
givenUp[PROTOCOL_POOL] = false;
givenUp[SURFACE_POOL] = false;
// THE COOL-DOWN AFTER A GIVE-UP (#333). `attempt` is how many cool-downs
// have already failed (the wait doubles), `at` is when the next try is due,
// `timer` is that one wait, and `probing` is the try itself: routing still
// treats the pool as given up, and forking is allowed again for one run of
// QUICK_EXIT_LIMIT. See armGiveUpRetry().
const giveUpState = {};
giveUpState[PROTOCOL_POOL] = { attempt: 0, at: 0, delay: 0, timer: null,
                               probing: false };
giveUpState[SURFACE_POOL] = { attempt: 0, at: 0, delay: 0, timer: null,
                              probing: false };
// The longest a cool-down grows to. An hour is long enough that a broken
// configuration is not forking, and short enough that a node which recovers
// is not left on one thread until somebody restarts it.
const GIVE_UP_RETRY_CAP_MS = CommonProperties.GIVE_UP_RETRY_CAP_MS;
// `workers.giveUpRetryMs`'s default, which the row in config.js also
// carries: five minutes. Used where the setting cannot be read.
const GIVE_UP_RETRY_DEFAULT_MS = CommonProperties.GIVE_UP_RETRY_DEFAULT_MS;

// How long the pool waits before trying again. `attempt` 0 is the setting;
// each failed attempt doubles it, and the cap above is the ceiling. 0 — the
// setting, or a base that is not a positive number — means it does not try
// again. A decision over its arguments, so a test does not wait an hour to
// see the doubling.
/**
 * Returns the cool-down before the next give-up retry, in milliseconds.
 *
 * @param attempt - how many cool-downs have already failed
 * @param baseMs - `workers.giveUpRetryMs`; 0 means do not retry
 * @returns the wait, or 0 when retrying is off
 */
function giveUpRetryDelay(attempt, baseMs) {
  log.debug("Entering giveUpRetryDelay().");
  const base = Number(baseMs);
  if (!(base > 0)) {
    log.debug("Leaving giveUpRetryDelay(). Off.");
    return 0;
  }
  const n = attempt > 0 ? Math.min(attempt, 6) : 0;
  const delay = Math.min(base * Math.pow(2, n), GIVE_UP_RETRY_CAP_MS);
  log.debug("Leaving giveUpRetryDelay(). " + delay + ".");
  return delay;
}

// The setting, read when a cool-down is armed and when the setting changes
// (applyGiveUpRetrySetting()). 0 is legal and means the pool stays given
// up, so it is not read as `value || default`.
function giveUpRetryBaseMs() {
  log.debug("Entering giveUpRetryBaseMs().");
  let n = GIVE_UP_RETRY_DEFAULT_MS;
  try {
    n = Number(config.value('workers.giveUpRetryMs'));
  } catch (e) {
    log.debug("Caught in giveUpRetryBaseMs(): " + ((e && e.message) || e));
    // No configuration at all — an in-process job that loaded this module
    // on its own. The default is the same five minutes the row carries.
    n = GIVE_UP_RETRY_DEFAULT_MS;
  }
  if (!(n >= 0)) {
    n = GIVE_UP_RETRY_DEFAULT_MS;
  }
  log.debug("Leaving giveUpRetryBaseMs(). " + n + ".");
  return n;
}
// How many dead workers each pool has replaced, for stats(). See
// replacementFor().
const replaced = {};
replaced[PROTOCOL_POOL] = 0;
replaced[SURFACE_POOL] = 0;
// ---------------------------------------------------------------------------
// WHAT HAS HAPPENED TO EACH POOL SINCE THIS PROCESS STARTED, for Monitoring →
// Worker Pools (#327). `stats()` answered what each pool IS and how many dead
// workers it replaced, and nothing else about its history: not how many
// workers died unasked against how many were stopped, not how long a
// dispatched request took.
//
// * `initial` — the workers `start()` forked into the pool (the configured
//   count, or 0 when the surface pool was idled for want of prefixes), and
//   `startedAt` when.
// * `forked` — every fork, replacements included.
// * `crashed` — a worker that exited while nobody had asked it to;
//   `stoppedExits` one that exited because `stop()` retired it.
//   `failedStarts` is the subset of crashes that never became ready (or went
//   within QUICK_EXIT_MS having served nothing), counted for good where
//   `quickExits` counts only a run of them.
// * `answered`, `answerMs`, `maxAnswerMs`, `recentMs` — every request and
//   operation a worker ANSWERED, from dispatch to the end of its answer as
//   the front process saw it; a 502 for a worker that never answered is not a
//   response time and is not counted. `recentMs` is an exponentially weighted
//   average (a weight of RECENT_WEIGHT for the newest), because a mean since
//   start stops moving after the first hour and is not what an operator
//   looking at a slow console wants to see.
//
// **THE HOT PATH PAYS ONE `Date.now()` AND FOUR ADDITIONS PER REQUEST**, in
// the process whose whole job is request/response I/O; it keeps no list and
// nothing grows. That is below the cost of the headers proxy() already copies.
// ---------------------------------------------------------------------------
const RECENT_WEIGHT = CommonProperties.RECENT_WEIGHT;
function freshHistory() {
  log.debug("Entering freshHistory().");
  log.debug("Leaving freshHistory().");
  return { initial: 0, startedAt: 0, forked: 0, crashed: 0, stoppedExits: 0,
           failedStarts: 0, answered: 0, answerMs: 0, maxAnswerMs: 0,
           recentMs: 0 };
}
const history = {};
history[PROTOCOL_POOL] = freshHistory();
history[SURFACE_POOL] = freshHistory();

// One answered request or operation, for `history` above. Called from
// proxy()'s finish and receiveOperation() — no Entering/Leaving pair: it is
// on every dispatched request and a debug line each way would double what
// the proxy logs per request for four additions.
function noteAnswered(pool, ms) {
  const h = history[pool] || history[PROTOCOL_POOL];
  const took = ms > 0 ? ms : 0;
  h.answered++;
  h.answerMs += took;
  if (took > h.maxAnswerMs) {
    h.maxAnswerMs = took;
  }
  h.recentMs = h.answered === 1
    ? took : h.recentMs + RECENT_WEIGHT * (took - h.recentMs);
}
// The module a worker runs. Only tests/request_worker_replacement.js changes
// it, to fork a stub that answers the same channel without loading the stack;
// reset() puts it back.
let workerModule = WORKER_MODULE;
let stopped = false;
let starting = null;

// ---------------------------------------------------------------------------
// The configured size and the configured allow-list.
// ---------------------------------------------------------------------------
// `pool` defaults to the protocol pool, which is what every caller written
// before the second pool existed means by "the pool".
/**
 * Reads a pool's configured worker count.
 *
 * @param pool - `SURFACE_POOL`, or anything else for the protocol pool
 * @returns the count; 0 when unset or when there is no configuration
 */
// ONE REQUEST WORKER BY DEFAULT, WHERE THE STORE CAN COORDINATE (#364):
// `processMemory.requestWorkers()` is the rule, and the one place it is
// written, because the heap budget divides by the same count before the
// store is opened.
function size(pool) {
  log.debug('Entering size().');
  const key = pool === SURFACE_POOL ? 'workers.surfaceCount'
                                    : 'workers.requestCount';
  if (pool !== SURFACE_POOL) {
    const wantedWorkers = processMemory.requestWorkers();
    log.debug('Leaving size(). ' + wantedWorkers + '.');
    return wantedWorkers;
  }
  let wanted = 0;
  try {
    wanted = parseInt(config.value(key), 10);
  } catch (e) {
    log.debug("Caught in size(): " + ((e && e.message) || e));
    // A module loaded with no configuration at all — which is how the parent
    // project's in-process jobs and this repository's own npm test load this
    // tree. Handling requests HERE is the right answer for one of those.
    log.debug('Leaving size(). No configuration; 0.');
    return 0;
  }
  if (!(wanted >= 0)) {
    wanted = 0;
  }
  log.debug('Leaving size(). ' + wanted + '.');
  return wanted;
}

// WHETHER THIS IS A FRONT PROCESS THAT HAS REQUEST WORKERS (2026-11-15): one
// whose copy of the store can trail what a worker wrote a moment ago — a
// realm a worker created, which `app.js`'s enterRealm() then catches up on
// before deciding a path names no realm. False in a worker, and where no pool
// is configured.
/**
 * Tells whether this process is a front process with request workers.
 *
 * @returns true in the front process when either pool has a worker
 */
function frontWithWorkers() {
  log.debug("Entering frontWithWorkers().");
  const answer = !IS_REQUEST_WORKER &&
    (size(PROTOCOL_POOL) > 0 || size(SURFACE_POOL) > 0);
  log.debug("Leaving frontWithWorkers(). " + answer);
  return answer;
}

// ---------------------------------------------------------------------------
// ONE LIST OF WHAT IS DISPATCHED, AND IT WAS TWO SETTINGS UNTIL 2026-09-12.
//
// `workers.dispatch` held path prefixes and `workers.operations` held operation
// kinds, and **the distinction between them was artificial**: a dispatched
// thing is a dispatched thing, and an operator naming what should leave the
// front process has no reason to care whether this service reaches it over HTTP
// or over a raw socket. Two settings meant two places to look, two things to
// forget, and a coordination guard that had to remember to check both.
//
// So there is one list, and an entry says what it is BY ITS SHAPE:
//
//   `/scim`, `/admin-api`   a PATH PREFIX — it starts with a slash
//   `ldap`, `ldap.search`   an OPERATION KIND — `family` or `family.operation`
//   `*`                     EVERYTHING, of both kinds
//
// **THE LEADING SLASH IS THE WHOLE DISCRIMINATOR AND IT NEEDED NO MIGRATION.**
// Every value this setting has ever held is a path prefix beginning with `/` or
// the `*` wildcard, so a configuration written before the merge means exactly
// what it used to mean. An operation kind cannot begin with a slash — it is a
// module's own name for a unit of work — and a path prefix cannot not, because
// `matchesAny()` compares it against `req.url`.
//
// **`*` NOW REACHES OPERATIONS TOO, WHICH IS A REAL BEHAVIOUR CHANGE AND IS
// THE POINT RATHER THAN A SIDE EFFECT.** It meant "every path" and means
// "everything"; a wildcard that quietly excluded a whole class of work would be
// the artificial distinction surviving the settings it was named after. An
// operator who wants paths and not operations names the paths, which is what
// the list is for.
// ---------------------------------------------------------------------------
function dispatchList() {
  log.debug("Entering dispatchList().");
  let raw;
  try {
    raw = config.value('workers.dispatch');
  } catch (e) {
    log.debug("Caught in dispatchList(): " + ((e && e.message) || e));
    log.debug("Leaving dispatchList().");
    return [];
  }
  if (!raw) {
    log.debug("Leaving dispatchList().");
    return [];
  }
  const list = Array.isArray(raw) ? raw : String(raw).split(',');
  log.debug("Leaving dispatchList().");
  return list.map(function (one) {
    return String(one).trim();
  }).filter(function (one) {
    return one.length > 0;
  });
}

// An entry that names a URL. `*` is in BOTH halves because it names everything,
// and it has to be in this one for `dispatched()`'s wildcard branch to see it.
/**
 * Returns the path prefixes in `workers.dispatch`, and `*` when present.
 *
 * @returns the prefixes
 */
function dispatchPrefixes() {
  log.debug("Entering dispatchPrefixes().");
  log.debug("Leaving dispatchPrefixes().");
  return dispatchList().filter(function (one) {
    return one === '*' || one.charAt(0) === '/';
  });
}

// ---------------------------------------------------------------------------
// WHICH DISPATCHED PATHS FAN OUT, AND WHY THE LIST IS OF THE EXCEPTIONS.
//
// Everything dispatched holds AFFINITY unless it is named here, and the default
// is the right way round: a protocol subsystem carries a browser flow across
// several requests and belongs on one worker; the four that do not are the
// exception and are short enough to write down.
//
// `/scim/v2`, `/xacml` and `/admin-api` carry their own credential on every
// request and name their own target, so nothing about one request has to be
// remembered to answer the next.
//
// **LDAP IS NOT IN THIS LIST AND CANNOT BE**, which is worth saying because it
// belongs in the same sentence as the other three and behaves the same way. Its
// protocol is raw TCP on 389 and 636 — a socket the front process holds, with
// no HTTP request to route anywhere — and every HTTP view it has is a console
// page under `/admin/ldap/*`, which is the admin UI and therefore holds
// affinity like the rest of the console.
// ---------------------------------------------------------------------------
/**
 * Returns the dispatched path prefixes that fan out rather than hold
 * affinity (`workers.fanout`).
 *
 * @returns the prefixes
 */
function fanoutPrefixes() {
  log.debug("Entering fanoutPrefixes().");
  let raw;
  try {
    raw = config.value('workers.fanout');
  } catch (e) {
    log.debug("Caught in fanoutPrefixes(): " + ((e && e.message) || e));
    log.debug("Leaving fanoutPrefixes().");
    return [];
  }
  if (!raw) {
    log.debug("Leaving fanoutPrefixes().");
    return [];
  }
  const list = Array.isArray(raw) ? raw : String(raw).split(',');
  log.debug("Leaving fanoutPrefixes().");
  return list.map(function (one) {
    return String(one).trim();
  }).filter(function (one) {
    return one.length > 0;
  });
}

function matchesAny(url, prefixes) {
  log.debug("Entering matchesAny().");
  if (!prefixes.length) {
    log.debug("Leaving matchesAny().");
    return false;
  }
  let pathOnly = String(url || '').split('?')[0];
  const realmed = pathOnly.match(/^\/realm\/[^/]+(\/.*)?$/);
  if (realmed) {
    pathOnly = realmed[1] || '/';
  }
  for (let i = 0; i < prefixes.length; i++) {
    const prefix = prefixes[i];
    if (pathOnly === prefix || pathOnly.indexOf(prefix + '/') === 0) {
      log.debug("Leaving matchesAny().");
      return true;
    }
  }
  log.debug("Leaving matchesAny().");
  return false;
}

// Whether this request fans out. A dispatched path that is NOT named fans in —
// it holds affinity — which is the way round the header above argues for.
/**
 * Tells whether a request fans out to the least-loaded worker.
 *
 * @param url - the request URL; a realm prefix is ignored
 * @returns true when a fanout prefix names it
 */
function fansOut(url) {
  log.debug("Entering fansOut().");
  log.debug("Leaving fansOut().");
  return matchesAny(url, fanoutPrefixes());
}

// ---------------------------------------------------------------------------
// THE BATCH LANE (2026-09-14): batch traffic may use a SHARE of a pool's
// workers and a number of requests in flight, and waits in this process for
// the rest.
//
// What it is for, measured: a dispatch run's SCIM bulk load wrote one person at
// a time, and every write emitted two Shared Signals events to forty-two push
// streams — forty of them another realm's receivers by a replication defect
// since fixed, but the shape is what matters — so each create became eighty-
// four pushes, most of them back into this service's own receive endpoints.
// Every worker filled, the read barrier waited on workers that could not
// answer, and nothing at all was answered for fourteen minutes. A batch client
// deserves throughput; it does not deserve every worker.
//
// **TWO LIMITS, BECAUSE ONE CANNOT DO BOTH JOBS.** The SHARE confines batch
// traffic to some workers, so the others are free for everything else — which
// is the whole point with a pool of several. The CONCURRENCY cap bounds how
// much of that share is in flight, which is the whole point with a pool of one
// (the surface pool in the suite's dispatch mode), where the share cannot leave
// anything free.
//
// **A BOUND REQUEST KEEPS ITS WORKER.** `mutationKeyOf()` sends every write to
// one SCIM resource to one worker so two read-modify-writes cannot lose an
// update, and a credential or session binding is locality the caller is
// relying on. The lane decides only where an UNBOUND batch request goes, and
// the cap queues rather than reroutes, so no binding is broken by it.
//
// **WHAT WAITS IS PIPED LATER, NOT BUFFERED.** A queued request's body stays
// in its socket until it is dispatched; what this process holds is a closure.
// The queue is bounded (`workers.batchQueueLimit`) and so is the wait
// (`workers.batchQueueTimeoutS`), and both answer 503 with Retry-After — a
// refusal a batch client is built to handle, where a request held for ever is
// not. A client that goes away while waiting is dropped from the queue.
// ---------------------------------------------------------------------------
function batchPrefixes() {
  log.debug("Entering batchPrefixes().");
  let raw;
  try {
    raw = config.value('workers.batch');
  } catch (e) {
    log.debug("Caught in batchPrefixes(): " + ((e && e.message) || e));
    log.debug("Leaving batchPrefixes().");
    return [];
  }
  const list = Array.isArray(raw) ? raw : String(raw || '').split(',');
  log.debug("Leaving batchPrefixes().");
  return list.map(function (one) {
    return String(one).trim();
  }).filter(function (one) {
    return one.charAt(0) === '/';
  });
}

/**
 * Tells whether a request is batch traffic (`workers.batch`).
 *
 * @param url - the request URL; a realm prefix is ignored
 * @returns true when a batch prefix names it
 */
function isBatch(url) {
  log.debug("Entering isBatch().");
  log.debug("Leaving isBatch().");
  return matchesAny(url, batchPrefixes());
}

function batchNumber(key, fallback) {
  log.debug("Entering batchNumber(). " + key);
  let raw;
  try {
    raw = Number(config.value(key));
  } catch (e) {
    log.debug("Caught in batchNumber(): " + ((e && e.message) || e));
    raw = NaN;
  }
  log.debug("Leaving batchNumber().");
  return Number.isFinite(raw) ? raw : fallback;
}

// How many of `count` workers batch traffic may use. At least one; one fewer
// than the pool unless the pool has one worker or the share is 100.
/**
 * Computes how many of a pool's workers batch traffic may use.
 *
 * @param count - the number of workers
 * @param share - the percentage allowed, defaulting to 50
 * @returns at least one, and fewer than `count` unless the pool has one
 *   worker or the share is 100
 */
function laneSize(count, share) {
  log.debug("Entering laneSize().");
  if (count <= 1) {
    log.debug("Leaving laneSize(). One worker.");
    return count;
  }
  const pct = Math.min(100, Math.max(1, Number(share) || 50));
  // Below 100% the floor is always fewer than `count`, so a worker is left.
  const n = Math.max(1, Math.floor(count * pct / 100));
  log.debug("Leaving laneSize(). " + n + " of " + count + ".");
  return n;
}

// The ready workers of a pool batch traffic may be routed to. The FIRST ones
// by fork order, so the lane is stable across requests and a batch client's
// binding lands on a worker the lane will keep.
/**
 * Picks the workers of the batch lane: the first ones by fork order, so the
 * lane is stable.
 *
 * @param ready - the pool's ready workers
 * @returns the lane's workers
 */
function laneOf(ready) {
  log.debug("Entering laneOf().");
  const live = (ready || []).slice().sort(function (a, b) {
    return (a.startedAt || 0) - (b.startedAt || 0) || a.pid - b.pid;
  });
  const out = live.slice(0, laneSize(live.length,
    batchNumber('workers.batchWorkerShare', 50)));
  log.debug("Leaving laneOf(). " + out.length + ".");
  return out;
}

function laneWorkers(pool) {
  log.debug("Entering laneWorkers().");
  log.debug("Leaving laneWorkers().");
  return laneOf(readyWorkers(pool));
}

// Per pool: how many batch requests are in flight, and who is waiting.
const batchState = new Map();

function batchStateOf(pool) {
  log.debug("Entering batchStateOf().");
  const which = pool || PROTOCOL_POOL;
  if (!batchState.has(which)) {
    batchState.set(which, { inFlight: 0, waiting: [], refused: 0,
                            timedOut: 0, queuedEver: 0 });
  }
  log.debug("Leaving batchStateOf().");
  return batchState.get(which);
}

function batchCap(pool) {
  log.debug("Entering batchCap().");
  const per = batchNumber('workers.batchConcurrency', 8);
  if (!(per > 0)) {
    log.debug("Leaving batchCap(). Uncapped.");
    return 0;
  }
  log.debug("Leaving batchCap().");
  return Math.max(1, laneWorkers(pool).length) * Math.floor(per);
}

function refuseBatch(res, code, why) {
  log.debug("Entering refuseBatch(). " + code);
  if (res.headersSent || res.writableEnded) {
    log.debug("Leaving refuseBatch(). Already answered.");
    return;
  }
  errorCodes.mark(res, code);
  // error-code: none — the caller names STS-WORKER-0040 or -0041, marked above
  res.status(HttpStatus.SERVICE_UNAVAILABLE);
  res.set('Retry-After', '5');
  res.type('text/plain');
  res.send('This service is busy with batch traffic (' + why + '). Try ' +
           'again after the Retry-After interval.\n');
  log.debug("Leaving refuseBatch().");
}

// Run `dispatch(release)` when the pool's lane has room, or queue it. `release`
// must be called exactly once when the dispatched request is finished.
/**
 * Dispatches a batch request now if the pool's lane has room, or queues it.
 *
 * A full queue, or a wait past `workers.batchQueueTimeoutS`, is answered 503
 * with Retry-After.
 * @param pool - the pool name
 * @param req - the request
 * @param res - the response
 * @param dispatch - called with `release`, which must be called exactly once
 *   when the dispatched request finishes
 */
function admitBatch(pool, req, res, dispatch) {
  log.debug("Entering admitBatch().");
  const state = batchStateOf(pool);
  let released = false;
  const release = function () {
    log.debug("Entering release().");
    if (released) {
      log.debug("Leaving release(). Twice.");
      return;
    }
    released = true;
    state.inFlight = Math.max(0, state.inFlight - 1);
    drainBatch(pool);
    log.debug("Leaving release().");
  };
  const cap = batchCap(pool);
  if (!cap || state.inFlight < cap) {
    state.inFlight += 1;
    log.debug("Leaving admitBatch(). Dispatched at once.");
    dispatch(release);
    return;
  }
  const limit = Math.max(1, batchNumber('workers.batchQueueLimit', 5000));
  if (state.waiting.length >= limit) {
    state.refused += 1;
    warnSparingly('STS-WORKER-0040', 'request_pool: the ' + pool + ' pool\'s ' +
                  'batch lane is full — ' + state.inFlight + ' in flight, ' +
                  state.waiting.length + ' waiting (workers.batchQueueLimit=' +
                  limit + ') — so a batch request was answered 503.');
    refuseBatch(res, 'STS-WORKER-0040', state.waiting.length +
                ' batch requests are already waiting');
    log.debug("Leaving admitBatch(). Refused; the queue is full.");
    return;
  }
  const entry = { at: Date.now(), dispatch: dispatch, release: release,
                  gone: false, res: res };
  const timeoutS = Math.max(1, batchNumber('workers.batchQueueTimeoutS', 60));
  entry.timer = setTimeout(function () {
    const at = state.waiting.indexOf(entry);
    if (at < 0) {
      return;
    }
    state.waiting.splice(at, 1);
    state.timedOut += 1;
    warnSparingly('STS-WORKER-0041', 'request_pool: a batch request waited ' +
                  timeoutS + 's for the ' + pool + ' pool\'s batch lane ' +
                  '(workers.batchQueueTimeoutS) and was answered 503; ' +
                  state.waiting.length + ' still waiting.');
    refuseBatch(res, 'STS-WORKER-0041', 'it waited ' + timeoutS + 's');
  }, timeoutS * 1000);
  if (entry.timer.unref) {
    entry.timer.unref();
  }
  // A client that goes away while waiting leaves the queue.
  res.on('close', function () {
    if (!res.writableEnded && state.waiting.indexOf(entry) >= 0) {
      state.waiting.splice(state.waiting.indexOf(entry), 1);
      clearTimeout(entry.timer);
    }
  });
  state.waiting.push(entry);
  state.queuedEver += 1;
  log.debug("Leaving admitBatch(). Queued behind " +
            (state.waiting.length - 1) + ".");
}

function drainBatch(pool) {
  log.debug("Entering drainBatch().");
  const state = batchStateOf(pool);
  let started = 0;
  while (state.waiting.length) {
    const cap = batchCap(pool);
    if (cap && state.inFlight >= cap) {
      break;
    }
    const next = state.waiting.shift();
    clearTimeout(next.timer);
    if (next.res.writableEnded || next.res.destroyed) {
      continue;
    }
    state.inFlight += 1;
    started += 1;
    next.dispatch(next.release);
  }
  log.debug("Leaving drainBatch(). " + started + " started.");
}

// For stats(): each pool's lane, as numbers.
/**
 * Reports each pool's batch lane.
 *
 * @returns per pool: `inFlight`, `waiting`, `cap`, `laneWorkers`,
 *   `queuedEver`, `refused` and `timedOut`
 */
function batchStats() {
  log.debug("Entering batchStats().");
  const out = {};
  [PROTOCOL_POOL, SURFACE_POOL].forEach(function (pool) {
    const state = batchStateOf(pool);
    out[pool] = { inFlight: state.inFlight, waiting: state.waiting.length,
      cap: batchCap(pool), laneWorkers: laneWorkers(pool).map(function (one) {
        return one.pid;
      }), queuedEver: state.queuedEver, refused: state.refused,
      timedOut: state.timedOut };
  });
  log.debug("Leaving batchStats().");
  return out;
}

// The prefixes the hosted-surface pool answers. Read the way the fanout list
// is, for the same reasons; see the `workers.surfaces` row for why the default
// stops at `/admin` and `/portal` and does not take `/admin-api`.
/**
 * Returns the path prefixes the hosted-surface pool answers
 * (`workers.surfaces`).
 *
 * @returns the prefixes
 */
function surfacePrefixes() {
  log.debug("Entering surfacePrefixes().");
  let raw;
  try {
    raw = config.value('workers.surfaces');
  } catch (e) {
    log.debug("Caught in surfacePrefixes(): " + ((e && e.message) || e));
    log.debug("Leaving surfacePrefixes().");
    return [];
  }
  if (!raw) {
    log.debug("Leaving surfacePrefixes().");
    return [];
  }
  const list = Array.isArray(raw) ? raw : String(raw).split(',');
  log.debug("Leaving surfacePrefixes().");
  return list.map(function (one) {
    return String(one).trim();
  }).filter(function (one) {
    return one.charAt(0) === '/';
  });
}

// ---------------------------------------------------------------------------
// WHICH POOL A DISPATCHED REQUEST GOES TO.
//
// A question asked only AFTER `dispatched()` has said yes: the one list still
// decides whether a path leaves the front process, and this decides where it
// lands. The same `matchesAny()` as every other prefix here, so the realm
// segment is removed and a prefix ends at a segment boundary — `/admin` does
// not take `/admin-api`, which is the bug `tests/request_routing.js` was
// written for, met a second time in a second list.
//
// **A POOL OF NONE IS NOT A POOL.** With `workers.surfaceCount` at 0 the
// surfaces go to the protocol pool, which is where they always went. And a
// surface pool that GAVE UP — workers that could not start — hands them back
// to the protocol pool too, rather than refusing them while it is given up.
// The give-up is logged at `STS-WORKER-0023` and the routing stays on that
// answer until a worker actually comes up (`armGiveUpRetry()`, #333), so it
// is not the timing-dependent half-dispatch the header at the top of this
// file refuses: a cool-down try forks while the pool is still given up, and
// the paths move only when that worker reports ready.
// ---------------------------------------------------------------------------
/**
 * Chooses the pool a dispatched request goes to.
 *
 * The protocol pool unless the surface pool has workers, has not given up,
 * and one of its prefixes names the path.
 * @param url - the request URL
 * @returns `PROTOCOL_POOL` or `SURFACE_POOL`
 */
function poolFor(url) {
  log.debug("Entering poolFor().");
  if (size(SURFACE_POOL) > 0 && !givenUp[SURFACE_POOL] &&
      matchesAny(url, surfacePrefixes())) {
    log.debug("Leaving poolFor(). " + SURFACE_POOL);
    return SURFACE_POOL;
  }
  log.debug("Leaving poolFor(). " + PROTOCOL_POOL);
  return PROTOCOL_POOL;
}

// Whether this request is one the pool handles. The REALM PREFIX is stripped
// before the comparison, because a prefix names a protocol surface and
// `/realm/acme/scim/v2` is the same surface as `/scim/v2` — the whole point of
// the realm design is that no route registration carries a realm, and a
// dispatch list that had to name every realm would be the first thing in this
// service that did.
// ---------------------------------------------------------------------------
// `*` MEANS EVERY PATH, and it is how "all protocol requests are processed in
// the worker pool" is actually said.
//
// Naming the families instead was the first version and it is a list that goes
// stale by construction: a protocol family added later would keep running in
// the front process until somebody remembered this setting, and nothing would
// report it. `*` inverts that — everything is dispatched, and what stays behind
// is the short list below, which is short because it is the things that CANNOT
// move rather than the things nobody got round to.
//
// **WHAT CANNOT MOVE, AND WHY EACH ONE.**
//
//   * `/tls` — its whole content is what the SERVER saw of the connection the
//     request arrived on. Proxied, it would report the unix socket between the
//     front process and a worker, which is not a fact about the caller at all.
//     The client certificate is forwarded and that is a different thing: it is
//     what the CLIENT presented, and the surfaces that read it are asking about
//     the client. `/tls` is asking about the socket.
//
// Nothing else is excluded for this reason — the truststore's two doors and
// the debugger's status pages are pinned for the socket reason argued below —
// and in particular the mTLS surfaces are NOT: the certificate travels in a
// header and is put back on the request before the app sees it, so `mtls.js`,
// `scim_auth.js` and `/xacml/pep/*` behave in a worker exactly as they do
// here.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// SPIFFE WAS ON THIS LIST FOR AN HOUR AND IS NOT ANY MORE (2026-09-08), and
// the round trip is worth recording because it is the difference between
// routing around a problem and fixing one.
//
// The problem was real: SPIFFE's four sockets are bound by the front process
// alone, its X.509 SVIDs are signed by the authority that process built, and
// that authority was two module ARRAYS — so a worker answering `GET /spiffe`
// published keys that verified none of the SVIDs actually issued, and
// `/admin/spiffe`'s Rotate button rotated a CA that signs nothing.
//
// Pinning the three prefixes here fixed the symptom by sending those requests
// to the process that happened to hold the state. What it did not fix is that
// the state was private at all, and the cost was a feature serialised through
// one process for no reason anybody would find in the specification.
//
// `spiffe_ca.js` shares the authority now — `certificateDer` base64 on the
// way into the journal — so every process answers the same bundle and a
// rotation from any of them is the service's. (It said "one trust domain for
// the service" here; since 2026-09-12 there is one per trust realm, each
// shared the same way — `spiffe/CLAUDE.md`.)
// The pins came off with it. `tests/request_routing.js` asserts they are off
// and `tests/spiffe_authority.js` asserts the sharing that replaced them.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// AND THE CLIENT-CERTIFICATE TRUSTSTORE'S TWO GATED DOORS ARE (2026-09-12):
// `/admin/tls/trust` and `/admin-api/tls/trust`.
//
// **THIS IS THE SOCKET ARGUMENT A THIRD TIME AND NOT SPIFFE'S ROUTE AROUND
// ONE**, and the difference is the whole of why the pin is right here when
// SPIFFE's came off after an hour. SPIFFE's authority was STATE that happened
// to be private — two module arrays — and the fix was to make it a row every
// process shares. The truststore is not state in that sense. It is the
// CONFIGURATION OF A LISTENER: the `ca` half of the secure context LDAPS 636
// and the main port were created with, applied by
// `setSecureContext()` on server objects only the front process holds. A
// worker has the same module loaded and its own copy of the array, and
// changing that copy changes nothing any handshake reads — so an add answered
// there would report success about a listener nothing is listening on, and a
// read answered there would list an array no connection is verified against.
//
// **SHARING IT WOULD NOT HAVE FIXED THAT, WHICH IS WHY IT IS PINNED AND NOT A
// ROW.** `tls/tls_server.js`'s note above `anchors` records that it WAS briefly
// a shared, persisted store, and that it implied a sharing that did not happen:
// even with every process holding the same list, the list only matters in the
// one process that can apply it, and that process is where the request has to
// be answered. It is the shape the listener CERTIFICATE took beside it
// (`reconcileTheListener()` below): the decision is the front process's alone.
//
// Both paths, and only those two. `/admin/tls` beside them is the listeners'
// SETTINGS page, which is ordinary configuration read out of the store and is
// dispatched with the rest of the console; `matchesAny()` stops at a segment
// boundary, so neither `/admin/tls` nor `/admin-api/tlsx` is caught by these,
// and the realm prefix and the query string are stripped before the compare.
// What it costs is that those two pages take the front process's affinity
// rather than the console's: their session is read out of the store, where a
// console session minted by a worker arrives by replication.
//
// **THE EMBEDDED DEBUGGER'S STATUS IS THE SAME SHAPE OF FACT (2026-09-13).**
// Its listener and its api child are held by the front process only
// (`debugger/debugger_api_process.ts`), so `/admin/debugger` and
// `GET /admin-api/debugger` answered by a worker would report a listener that
// never bound and a child that was never forked. Pinned for that reason; the
// settings drawn on that page are ordinary configuration either way.
//
// **AND THE SPIFFE BROKER ENDPOINTS' LISTENERS (2026-09-23, #170).** A realm's
// Broker API socket is bound by the front process, like every SPIFFE socket,
// and `/admin/spiffe/brokers` and `GET /admin-api/spiffe/brokers` report
// whether it is listening — so answered by a worker they said `listeners: []`
// about a socket that was bound (`sts_spiffe_broker`, single-node). The
// brokers they list are ordinary configuration either way. Only these two:
// `/admin/spiffe` and `/admin-api/spiffe` stay dispatched, for the authority
// argument above, and `matchesAny()` stops at the segment boundary.
//
// **AND THE WORKER POOLS' OWN PAGE (#327, 2026-09-28).** Both request pools
// are this module's table, and only the front process has one: a worker's
// copy of this module forked nothing. `/admin/worker-pools` and
// `GET /admin-api/worker-pools` answered by a worker would report every pool
// off on a service running eight workers — the debugger's shape again, and
// pinned for its reason.
//
// **AND NODE HEALTH'S (#329, 2026-09-28)**, for the same reason: it lists
// every process of the node, and only the front process knows the workers and
// can ask them. A worker drawing it would list itself alone.
//
// **AND THE SCHEDULER'S (#617, 2026-10-14).** `/admin/scheduler` and
// `GET /admin-api/scheduler` (with its `/run` and `/step-down` acts) are
// answered from the run store, and a request worker no longer reads that
// store back at its start: it was 42,740 of the 52,234 rows each of 8081's
// processes restored, for a page only an administrator opens. So the page is
// the front process's, which catches up (the barrier below) before it
// answers. Since #883 that front restores the rows with no expiry and asks
// the store for a bounded newest window; it does not hold the finished
// interval history. `cluster/scheduler.ts` and `common/realms.js`
// (`restoreInWorkers`, `restoreExpiring`) carry the rest.
//
// **AND MONITORING → TLS CONNECTION'S (#597, 2026-10-12)**, `/tls`'s own
// argument moved with the view `GET /tls` and `GET /tls/forwarded` drew:
// what the SERVER saw of the connection the request arrived on. Answered
// by a worker it would describe the unix socket from the front process.
// ---------------------------------------------------------------------------
const NEVER_DISPATCHED = ['/tls', '/admin/tls/trust', '/admin-api/tls/trust',
                          '/admin/tls-connection',
                          '/admin-api/tls-connection',
                          '/admin/debugger', '/admin-api/debugger',
                          '/admin/spiffe/brokers',
                          '/admin-api/spiffe/brokers',
                          '/admin/worker-pools', '/admin-api/worker-pools',
                          '/admin/node-health', '/admin-api/node-health',
                          '/admin/listeners', '/admin-api/listeners',
                          '/admin/scheduler', '/admin-api/scheduler',
                          // #1651: one run of that store, for the caller
                          // that asked for it.
                          '/admin-api/pki/run',
                          // #2164: the counts and the per-address limit are
                          // the front's, so a report and the read of them
                          // land in this process (`common/csp_reports.ts`).
                          '/web/csp-report', '/admin-api/csp-reports',
                          // #2220: every listener's socket is the front's,
                          // and so are the key-exchange counts
                          // (`tls/key_exchange.ts`).
                          '/admin-api/tls/key-exchange'];

// ---------------------------------------------------------------------------
// THE LIVENESS PROBE IS ANSWERED HERE, AT ONCE, AND WAITS FOR NOTHING (#624,
// 2026-10-14).
//
// `GET /healthcheck` was dispatched like any other path (`workers.dispatch`
// defaults to `*`), so a probe paid everything a dispatched read pays before
// a worker even saw it: the ticket wait (awaitCommitConfirmations(), 2,000 ms
// at most), the worker's read barrier (barrier(), 5,000 ms at most), a place
// in that worker's `workers.maxSockets` queue, and whatever the worker's event
// loop was doing. The compose healthcheck gives up at 5 s. Under the 1M → 10M
// LDAP bulk load on 8081 two probes were held about 5 s at the front — worker
// 4 missed a read barrier (STS-WORKER-0027) at the very moment each was
// finally sent — so their clients had gone before proxy() ran, and proxy()'s
// own block on that says what it then cost.
//
// **WHAT THE PATH IS DOCUMENTED TO MEAN DECIDES WHERE IT IS ANSWERED.**
// `sts_metadata.ts` and `docs/v1.3.x/docker-compose.md` both say *liveness
// only*: it answers 200 with a JSON message and reads no state. A question that
// reads no state has nothing to be stale about, so it needs neither barrier,
// and the process that answers it should be the one a restart would replace —
// the one holding the listener. That is this process. So it is never dispatched
// (dispatched() below) and, kept here, it skips the catch-up every other kept
// request runs (middleware()). What it still proves is that this process
// accepts a connection and its event loop turns, which is what liveness is.
//
// **IT DOES NOT REPORT ON THE WORKERS, AND THAT IS DELIBERATE.** A worker that
// dies is replaced by reap(); a pool that has given up refuses its paths with
// STS-WORKER-0028 and says why in the log; a busy one is Monitoring → Node
// Health's business. Restarting the container because one worker was slow is
// the outcome the 10-retry healthcheck exists to avoid.
//
// Matched like every other list here: at a segment boundary, after a realm
// prefix, so `/realm/<id>/healthcheck` is answered the same way. The cluster
// barrier (`cluster/cluster_barrier.js`) is not this file's and still runs.
// ---------------------------------------------------------------------------
const ANSWERED_AT_ONCE = ['/healthcheck'];

// ---------------------------------------------------------------------------
// **AND `OPTIONS *` (#1304, 2026-11-04).** The asterisk form (RFC 9112
// section 3.2.4; `:path: *` in HTTP/2, RFC 9113 section 8.3.1) names no
// resource: it asks about the server as a whole (RFC 9110 section 9.3.7), and
// the answer is the CORS preflight's 204, which reads no state. So it is the
// liveness probe's case — the process holding the listener answers, with no
// catch-up — and no dispatch prefix can name it: `*` in `workers.dispatch`
// means every PATH, and `*` is not one. It was dispatched like any path until
// #1304, which found it paying a worker's barriers for an answer this process
// gives alike. It carries no realm prefix, so it is always the default
// realm's.
// ---------------------------------------------------------------------------
function answeredAtOnce(url) {
  log.debug("Entering answeredAtOnce().");
  const yes = String(url || '') === '*' || matchesAny(url, ANSWERED_AT_ONCE);
  log.debug("Leaving answeredAtOnce().");
  return yes;
}

/**
 * Tells whether a request is handled in a request worker rather than here.
 *
 * Paths in the never-dispatched list, such as `/tls`, always stay in the
 * front process.
 * @param url - the request URL; a realm prefix is ignored
 * @returns true when it is dispatched
 */
function dispatched(url) {
  log.debug("Entering dispatched().");
  // A SEGMENT BOUNDARY RATHER THAN A BARE PREFIX, and the loose version was
  // written first and was wrong: `/admin` as a prefix also matched
  // `/admin-api`, so naming the console would have silently dragged the
  // management API onto the affinity side of the routing with it. `/admin/` and
  // an exact `/admin` are what a path prefix means.
  const prefixes = dispatchPrefixes();
  if (!prefixes.length) {
    log.debug("Leaving dispatched().");
    return false;
  }
  if (matchesAny(url, NEVER_DISPATCHED) || answeredAtOnce(url)) {
    log.debug("Leaving dispatched().");
    return false;
  }
  if (prefixes.indexOf('*') >= 0) {
    log.debug("Leaving dispatched().");
    return true;
  }
  log.debug("Leaving dispatched().");
  return matchesAny(url, prefixes);
}

// ---------------------------------------------------------------------------
// Where the sockets live. One directory per process, owner-only, removed on the
// way out — so two copies of this service on one machine cannot meet, and a
// socket is never left in a place another user can reach.
// ---------------------------------------------------------------------------
function ensureSocketDir() {
  log.debug('Entering ensureSocketDir().');
  if (socketDir) {
    log.debug('Leaving ensureSocketDir(). Already made.');
    return socketDir;
  }
  let base = '';
  try {
    base = String(config.value('workers.socketDir') || '');
  } catch (e) {
    log.debug("Caught in ensureSocketDir(): " + ((e && e.message) || e));
    base = '';
  }
  base = base || os.tmpdir();
  socketDir = fs.mkdtempSync(path.join(base, 'sts-workers-'));
  try {
    fs.chmodSync(socketDir, 0o700);
  } catch (e) {
    // See request_worker.ts: a filesystem that does not carry modes is not a
    // reason to refuse to serve, and the socket itself is narrowed too.
    log.warn(errorCodes.tag('STS-WORKER-0010') +
             'request_pool: could not narrow the mode on ' + socketDir + ': ' +
             e.message);
  }
  log.debug('Leaving ensureSocketDir(). ' + socketDir);
  return socketDir;
}

// ---------------------------------------------------------------------------
// Forking one worker. It answers with `ready` when its socket is up, and this
// promise is what `start()` waits on — a worker that is forked and not yet
// listening must never be routed to.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// THE FRONT PROCESS IS THE KEY REGISTRY, AND FIRST GENERATOR WINS.
//
// A realm created at runtime is generated independently by every process whose
// realm watcher reaches it (helpers.js's warmPqKeys()), so somebody has to
// decide which of N key sets the service actually has. The parent does: it
// keeps the first it is told about, hands it to everybody else, and tells a
// late publisher to throw its own away.
//
// The parent's OWN generation goes through the same door — `setKeyPublisher()`
// below is what helpers.js calls there — so there is one path and not two.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// A WORKER HAS COMMITTED, AND ONLY NOW IS EVERY OTHER WORKER BEHIND
// (2026-09-07).
//
// proxy() used to bump the generation when a write-method request FINISHED, on
// the premise that the write was in the change log by then. It was not:
// `persistence.js` schedules its flush a tick later, so the bump named a write
// that had not landed and a reader was told it was current before it could
// possibly have seen it.
//
// The obvious repair — make the worker flush before answering — was measured
// and rejected: `persistence.flush()` walks the whole directory to diff it, so
// a per-request flush is quadratic over a bulk load (50.9ms per SCIM create at
// the 500th, 75.4ms at the 1,500th, against 3.3ms in one process).
//
// So the worker answers at once and announces the SEQUENCE its flush reached
// when it reaches it. The generation moves then. A reader that arrives in
// between is behind by one generation and waits at the barrier it already
// runs — which is the same wait as before, on the side that was already paying
// it, and no writer blocks on a store.
//
// **THE WORKER THAT WROTE IS MOVED FORWARD WITH IT**, exactly as proxy() did:
// it has the write in its own memory and must not be sent to fetch it.
// ---------------------------------------------------------------------------
/**
 * Handles a worker's announcement that its flush committed: clears the
 * tickets it covered and moves the generation when something was written.
 *
 * @param entry - the announcing worker's table entry
 * @param committed - the worker's announcement
 */
/**
 * A worker's realm or settings save committed: this process's change-log
 * pulls are woken now (SETTINGS_HEADER's block). Coalesced by the pull.
 */
function receiveSettingsCommitted() {
  log.debug("Entering receiveSettingsCommitted().");
  settingsNudges++;
  try {
    require('../persistence/persistence').nudgeSettingsPull();
  } catch (e) {
    // The pull runs at its next nudge or poll, as before.
    log.debug("Caught in receiveSettingsCommitted(): " +
              ((e && e.message) || e));
  }
  log.debug("Leaving receiveSettingsCommitted().");
}

/**
 * One catch-up on the realm and settings logs that starts no earlier than
 * this call, shared. A catch-up already in flight may have begun before the
 * caller's write committed, so a caller arriving while one runs is handed
 * the one queued behind it, made when none is (SETTINGS_HEADER's block).
 *
 * @returns a promise of whether this process caught up; never rejected
 */
function catchUpOnSettings() {
  log.debug("Entering catchUpOnSettings().");
  const run = function () {
    return Promise.resolve().then(function () {
      return require('../persistence/persistence').syncSettingsNow();
    }).then(function (state) {
      return !state || state.caughtUp !== false;
    }, function (e) {
      log.debug("Caught in catchUpOnSettings(): " + ((e && e.message) || e));
      return false;
    });
  };
  if (!settingsCatchUp) {
    settingsCatchUp = run().then(function (caught) {
      settingsCatchUp = null;
      return caught;
    });
    log.debug("Leaving catchUpOnSettings(). Started.");
    return settingsCatchUp;
  }
  if (!settingsCatchUpQueued) {
    settingsCatchUpQueued = settingsCatchUp.then(function () {
      settingsCatchUpQueued = null;
      return catchUpOnSettings();
    });
  }
  log.debug("Leaving catchUpOnSettings(). Queued.");
  return settingsCatchUpQueued;
}

/**
 * Hands a worker's answer on at once, or — where it is marked
 * SETTINGS_HEADER — once this process has caught up on the realm and
 * settings logs, so nothing of it reaches the client first.
 *
 * @param answer - the worker's answer
 * @param onAnswer - what forwards it
 * @param path - the request's path, for the log
 */
function holdForSettings(answer, onAnswer, path) {
  log.debug("Entering holdForSettings().");
  if (!answer || !answer.headers || !answer.headers[SETTINGS_HEADER]) {
    log.debug("Leaving holdForSettings(). Not a settings answer.");
    onAnswer(answer);
    return;
  }
  settingsHolds++;
  catchUpOnSettings().then(function (caught) {
    if (!caught) {
      warnSparingly('STS-WORKER-0058', 'request_pool: the front process ' +
                    'could not catch up on the settings an answer to ' +
                    path + ' wrote before forwarding it; it is forwarded, ' +
                    'and a check this process makes before dispatch meets ' +
                    'the new value at its next change-log pull.');
    }
    onAnswer(answer);
  });
  log.debug("Leaving holdForSettings(). Held.");
}

// One look's step, or `false` once `ms` have passed, whichever is first: a
// timeout within one held answer, cleared when the step settles. A step that
// throws answers false. The step left running is not waited for; what it
// adopts is adopted, as any late read is (keystore.js, applyStoredChange()).
function withinMs(step, ms) {
  log.debug("Entering withinMs().");
  let timer = null;
  const late = new Promise(function (resolve) {
    timer = setTimeout(function () {
      resolve(false);
    }, Math.max(0, ms));
  });
  const done = Promise.resolve().then(step).then(function () {
    return true;
  }, function (e) {
    log.debug("Caught in withinMs(): " + ((e && e.message) || e));
    return false;
  });
  log.debug("Leaving withinMs().");
  return Promise.race([done, late]).then(function (finished) {
    clearTimeout(timer);
    return finished;
  });
}

/**
 * Waits until this process's listener presents a chain under the Root whose
 * SHA-256 fingerprint is `fingerprint`, reading the service and process rows
 * from the store and running a listener pass between looks
 * (LISTENER_ROOT_HEADER's block). Every step of a look is bounded by the time
 * left, so it answers by the deadline whatever the store does.
 *
 * SUPERSEDED (#3103's third review): when, after a look, the Root this
 * process holds is neither `fingerprint` nor the Root the act REPLACED, and
 * the listener chains to it, a later act has replaced the Root this answer
 * was for and the port has converged on that one: the wait ends without a
 * warning. The replaced Root is excluded because the listener chaining to
 * it says nothing. **It is the act's, named by the worker (the fourth
 * review)**, not the Root this process held when the wait began: with two
 * build-roots back to back on two workers, the second's Root can reach this
 * process before the first's wait begins, and excluding THAT one held the
 * first answer the whole budget and warned STS-WORKER-0060 for nothing. The
 * starting Root stands in only when the worker named none.
 *
 * **AND ONLY AGAINST THE STORE'S CURRENT ROOT (the re-review of #3139).**
 * Excluding the two named Roots is not enough: a copy here OLDER than the
 * replaced one passed as "later". A replaced R0 with R1 and B R1 with R2;
 * B's answer came with `R2;R1` while this process still held R0, the look's
 * read of the service row failed or ran out with budget left, and R0 —
 * neither R2 nor R1, and chained to — ended the wait as superseded with the
 * port on R0. So a look judges superseded only when BOTH its store reads
 * succeeded (no error, no write of ours pending, within the time left), and
 * then only when the Root held is the one the service row gave in that
 * look, other than the Root this answer named. A look whose read failed
 * goes on looking.
 *
 * @param fingerprint - the Root's fingerprint, as node spells it
 * @param budgetMs - how long to wait at most
 * @param replacedRoot - optional: the fingerprint of the Root the act
 *   replaced, as the worker named it
 * @returns a promise of `'chains'`, `'superseded'` or `'ran-out'`; never
 *   rejected
 */
async function awaitListenerUnder(fingerprint, budgetMs, replacedRoot) {
  log.debug("Entering awaitListenerUnder().");
  // Lazily, for runListenerPass()'s reason (rule 1): tls_server.js registers
  // routes when it is required.
  const tls = require('../tls/tls_server');
  const pki = require('./pki');
  const deadline = Date.now() + budgetMs;
  const wanted = String(fingerprint).toUpperCase();
  // PER WAIT, not per answer: the wait is shared by the whole header (the
  // new Root and the one it replaced), and the replaced Root is what a later
  // Root is told apart from; the Root held when the wait began only when
  // the worker named none.
  const startRoot = replacedRoot
    ? String(replacedRoot).toUpperCase() : tls.heldRootFingerprint();
  const left = function () {
    return deadline - Date.now();
  };
  // THE ROWS AS THE STORE HOLDS THEM NOW: the worker's broadcast was read
  // before its write committed, and this answer goes out after it. Reading
  // the current row is what makes a late or repeated read safe (keystore.js,
  // applyStoredChange()).
  // What one look learned: whether each store read answered whole, and the
  // Root this process held straight after the service row's.
  let look = null;
  // A store read answered whole: the row was READ (`read: true`), with no
  // error and no write of ours still pending. Where the keystore does not
  // merge the row (development, unless `keys.source` is `persisted`) it
  // reads nothing and says so (`read: false`), and no look is whole.
  const readWhole = function (answer) {
    return !!answer && answer.read === true && !answer.error &&
      !answer.pending;
  };
  const steps = [
    // Each step writes into the look it began in: one left running past
    // its time must not vouch for the next look.
    function () {
      const mine = look;
      return Promise.resolve(
        keystore.applyStoredChange('pki:' + pki.SERVICE_SCOPE))
        .then(function (answer) {
          mine.serviceRead = readWhole(answer);
          mine.storeRoot = mine.serviceRead ? tls.heldRootFingerprint() : '';
        });
    },
    function () {
      const mine = look;
      return Promise.resolve(
        keystore.applyStoredChange('pki:' + pki.PROCESS_SCOPE))
        .then(function (answer) {
          mine.processRead = readWhole(answer);
        });
    },
    function () {
      return reconcileTheListener();
    }
  ];
  try {
    for (;;) {
      look = { serviceRead: false, processRead: false, storeRoot: '',
               inTime: true };
      for (const step of steps) {
        if (!(await withinMs(step, left()))) {
          // Failed or ran out: this look learned nothing it can judge by.
          look.inTime = false;
          if (left() <= 0) {
            log.debug("Leaving awaitListenerUnder(). Ran out inside a look.");
            return tls.listenerChainsTo(fingerprint) ? 'chains' : 'ran-out';
          }
        }
      }
      if (tls.listenerChainsTo(fingerprint)) {
        log.debug("Leaving awaitListenerUnder(). It does.");
        return 'chains';
      }
      const heldNow = tls.heldRootFingerprint();
      const current = look.inTime && look.serviceRead && look.processRead &&
        !!look.storeRoot && heldNow === look.storeRoot;
      if (current && heldNow && heldNow !== wanted && heldNow !== startRoot &&
          tls.listenerChainsTo(heldNow)) {
        log.debug("Leaving awaitListenerUnder(). Superseded: the listener " +
                  "chains to a later Root.");
        return 'superseded';
      }
      if (left() < LISTENER_HOLD_RETRY_MS) {
        log.debug("Leaving awaitListenerUnder(). Ran out.");
        return 'ran-out';
      }
      await new Promise(function (resolve) {
        setTimeout(resolve, LISTENER_HOLD_RETRY_MS);
      });
    }
  } catch (e) {
    log.debug("Caught in awaitListenerUnder(): " + ((e && e.message) || e));
    log.debug("Leaving awaitListenerUnder(). Failed.");
    return 'ran-out';
  }
}

// ONE WAIT PER ROOT, SHARED (the review of #3103): fingerprint -> the
// awaitListenerUnder() promise every answer held for that Root awaits, as
// catchUpOnSettings() shares one catch-up. An answer joining a wait in
// flight shares its deadline: the looks read the store afresh, so a wait
// begun before its write committed still sees it at the next look.
const listenerWaits = new Map();

/**
 * The shared wait for the listener to chain to the Root `fingerprint`: the
 * one in flight, or a new one.
 *
 * @param fingerprint - the Root's fingerprint
 * @param budgetMs - the budget of a new wait
 * @param replacedRoot - optional: the Root the act replaced
 * @returns a promise of the wait's outcome (awaitListenerUnder()); never
 *   rejected
 */
function sharedListenerWait(fingerprint, budgetMs, replacedRoot) {
  log.debug("Entering sharedListenerWait().");
  const key = fingerprint + ';' + (replacedRoot || '');
  const held = listenerWaits.get(key);
  if (held) {
    log.debug("Leaving sharedListenerWait(). Joined the wait in flight.");
    return held;
  }
  listenerWaitsStarted++;
  const wait = awaitListenerUnder(fingerprint, budgetMs, replacedRoot)
    .then(function (outcome) {
      listenerWaits.delete(key);
      return outcome;
    });
  listenerWaits.set(key, wait);
  log.debug("Leaving sharedListenerWait(). Started.");
  return wait;
}

// How many announcements of a worker's writes this process has heard, for
// `writesHeard()`. A worker that is gone counts as one: it may have committed
// something it could no longer announce.
let workerWritesHeard = 0;

/**
 * Tells whether this process's workers wrote something since an earlier call,
 * without asking the store: the same number means that they did not.
 *
 * @returns the number, or null where that is not known here: in a worker,
 *   with the announcements off, or while an answered write is not announced
 */
function writesHeard() {
  log.debug("Entering writesHeard().");
  const known = !IS_REQUEST_WORKER && finishedTickets.size === 0 &&
    (!frontWithWorkers() || readYourWrite());
  log.debug("Leaving writesHeard(). " + known);
  return known ? workerWritesHeard : null;
}

/**
 * Hands a worker's answer on at once, or — where it is marked
 * LISTENER_ROOT_HEADER — once this process's listener presents a chain under
 * the Root the answer names, or the budget runs out, so a client that reads
 * the new Root after the answer can verify the main port.
 *
 * @param answer - the worker's answer
 * @param onAnswer - what forwards it
 * @param path - the request's path, for the log
 * @param testing - optional, for a test: `{ budgetMs }` in place of
 *   LISTENER_HOLD_MS
 */
function holdForListener(answer, onAnswer, path, testing) {
  log.debug("Entering holdForListener().");
  const marked = answer && answer.headers &&
    answer.headers[LISTENER_ROOT_HEADER];
  // `NEW` or `NEW;REPLACED` (request_worker.ts, markListenerAnswer()).
  const parts = String(marked || '').split(';');
  const fingerprint = parts[0];
  const replacedRoot = parts[1] || '';
  if (!fingerprint) {
    log.debug("Leaving holdForListener(). Not a hierarchy answer.");
    onAnswer(answer);
    return;
  }
  listenerHolds++;
  const budget = testing && Number(testing.budgetMs) > 0
    ? Number(testing.budgetMs) : LISTENER_HOLD_MS;
  sharedListenerWait(String(fingerprint), budget, replacedRoot)
    .then(function (outcome) {
      if (outcome === 'superseded') {
        listenerHoldsSuperseded++;
        log.debug('holdForListener(): the Root the answer to ' +
                  require('./audit').loggedPath(path) +
                  ' named has been replaced again, and the listener chains ' +
                  'to the later one; it is forwarded.');
      } else if (outcome !== 'chains') {
        listenerHoldsRunOut++;
        warnSparingly('STS-WORKER-0060', 'request_pool: the answer to ' +
                      path + ' replaced the service Root, and this ' +
                      'process\'s listener did not present a chain under ' +
                      'that Root within ' + (budget / 1000) + 's; it is ' +
                      'forwarded, and the listener is re-issued when the ' +
                      'branch arrives.');
      }
      onAnswer(answer);
    });
  log.debug("Leaving holdForListener(). Held.");
}

function receiveCommitted(entry, committed) {
  log.debug("Entering receiveCommitted().");
  if (!readYourWrite()) {
    log.debug("Leaving receiveCommitted().");
    return;
  }
  // THE GENERATION MOVES ONLY WHEN SOMETHING WAS WRITTEN. Bumping it for a
  // request that wrote nothing marks every other worker stale and sends the
  // next request to each of them through a barrier with nothing to apply —
  // which, once every request began announcing, was nearly every request.
  //
  // **AND THE ANNOUNCER IS MOVED FORWARD ONLY IF IT WAS ALREADY CURRENT
  // (2026-09-13).** It has its OWN write in memory; it does not have a write
  // another worker announced that it was never synced for. Stamping it with the
  // new generation regardless marked it current for those too, so its next
  // read went out without a barrier — and a worker that answers most of the
  // writes (every `/admin-api` call carrying one shared token lands on one)
  // is exactly the worker whose reads were then never synced. Found by the
  // `sts_global_logout` investigation: a sign-out answered by that worker read
  // a session store missing a sign-in another worker had committed.
  if ((committed || {}).wrote) {
    workerWritesHeard++;
    const wasCurrent = entry.generation >= generation;
    generation++;
    if (wasCurrent) {
      entry.generation = generation;
    }
    // THE GENERATION OF THIS WORKER'S LAST WRITE, which the client keys of
    // every ticket it names from now on are held to (#820, noteCommittedFor()).
    entry.wroteGeneration = generation;
    // AND WHAT IT WAS (#626): windowed directory keys a write may be handed
    // in place of the pull, or shared. See staleKeysFor().
    noteWriteKinds(entry.pid, committed.windowedKeys);
  }
  // EVERY TICKET THIS WORKER OWED IS SATISFIED: it has just told us the
  // sequence its flush reached, and its flush covers everything it had
  // answered up to that point.
  // ONLY WHAT THE FLUSH ACTUALLY COVERED. Tickets are taken at DISPATCH, so a
  // worker owes tickets for requests still IN FLIGHT — and clearing those on an
  // earlier request's announcement is the bug this replaces: the write had not
  // happened yet, so a reader was released against a ticket that guaranteed
  // nothing. `through` is the number of responses the worker had finished when
  // its flush started; a ticket numbered at or below it is covered.
  // THE WORKER NAMES THEM. It knows which responses it had finished when its
  // flush started, because each one carried its ticket in a header — so this is
  // an exact set rather than a count compared against an ordinal this process
  // guessed. See ticketFinished() above for what the guess cost.
  // Counted for describeTicket() (#620): an announcement is evidence that
  // this worker is alive and announcing, whatever it names.
  entry.announcements = (entry.announcements || 0) + 1;
  entry.lastAnnouncedAt = Date.now();
  const covered = (committed || {}).tickets;
  if (Array.isArray(covered) && entry.tickets) {
    covered.forEach(function (t) {
      const ticket = Number(t);
      if (!entry.tickets.has(ticket)) {
        return;
      }
      noteCommittedFor(ticket, entry);
      outstanding.delete(ticket);
      finishedTickets.delete(ticket);
      finishedAt.delete(ticket);
      forgetTicket(ticket);
      entry.tickets.delete(ticket);
    });
  }
  releaseTicketWaiters();
  log.debug('receiveCommitted(): worker ' + entry.pid + ' committed at seq ' +
            entry.committedSeq + '; generation is now ' + generation + '.');
  log.debug("Leaving receiveCommitted().");
}

function receivePublishedKeys(entry, published) {
  log.debug("Entering receivePublishedKeys().");
  if (!published || !published.realm || !published.blob) {
    log.debug("Leaving receivePublishedKeys().");
    return;
  }
  const realmId = String(published.realm);
  // AN ENRICHMENT IS ACCEPTED FOR A REALM ALREADY HELD, and is not the race.
  // `pqKeysForAsync()` adds a realm's post-quantum keys after the set was first
  // published, so the second publish carries the SAME certificate and more
  // content. keystore.adoptShared() takes it (publishShared() decides), and it
  // has to be broadcast or only the process that warmed them has them.
  //
  // **THE RULE IS `keystore.enriches()` AND NOT A COPY OF IT (2026-09-12).** It
  // was written out here with one member — the post-quantum count — and the
  // OpenID4VCI request-encryption key joined the set that day, backfilled on a
  // set written before it existed. Two copies of the rule is how the offering
  // process and this one come to disagree about what a race is.
  const heldBlob = keystore.sharedBlobFor(realmId);
  const enriches = keystore.enriches(published.blob, heldBlob);
  // -------------------------------------------------------------------------
  // **A CONFIRMED SET IS THE STORE'S ANSWER AND IS NEVER ARBITRATED HERE
  // (2026-09-14, #46).** Where the keystore persists to a store that can
  // arbitrate, a worker whose write found another set in the row adopts that
  // set and publishes it marked `confirmed`. First-heard-wins below would
  // otherwise tell the process that just adopted the store's set to take the
  // one THIS process heard about first — a set the store has already refused —
  // and the two arbiters would disagree for as long as they kept exchanging
  // it. The store decides for every node; this channel only carries it.
  // -------------------------------------------------------------------------
  // A NEWER KEY GENERATION (2026-09-22, #42) is a rotation of the set
  // already held, not any larger counter (`keystore.supersedes()`). A
  // worker that lost first-generator-wins and then minted `next` keys from
  // its own set publishes that generation marked confirmed
  // (`replaceKeySet()`). Adopting it replaced the winning key pair after a
  // peer had fetched metadata for the winner, and every later SAML response
  // failed to verify (`sts_saml_interop_pysaml2`, single-node, where the
  // store does not arbitrate and this channel is the only agreement).
  //
  // A confirmed publish whose generation is NOT higher still adopts. That
  // is the store's winner replacing a local generation of a set the store
  // refused (`adoptStoredKeys()`). The two messages have the same shape, so
  // a confirmed generation that is lower stays adopted: rolling a held
  // generation back is the store's answer. The front process's own
  // publisher broadcasts what it holds without this check; the mint this
  // refuses is a worker's publish, which is where `signing.rotate` runs.
  const newer = keystore.supersedes(published.blob, heldBlob);
  if (keystore.strangerGeneration(heldBlob, published.blob)) {
    // The refused set may be the only copy of the signer groups. They
    // join the set this process keeps; the rest of the offer does not.
    const joined = offeredSignerGroups(heldBlob, published.blob);
    if (joined) {
      keystore.adoptShared(realmId, joined);
      broadcastKeys(realmId, joined, entry);
    }
    sendKeys(entry, realmId);
    log.warn('request_pool: worker ' + (entry && entry.pid) + ' offered a ' +
             'newer generation of a key set the "' + realmId + '" realm did ' +
             'not choose; this process kept the set it holds and told the ' +
             'worker.');
    log.debug("Leaving receivePublishedKeys().");
    return;
  }
  // NEVER BACKWARDS, WHERE THIS PROCESS IS THE ONLY ARBITER (#1392's
  // review): a worker's confirmed generation that is not above the one held
  // here, and is not it, came from an older copy. The worker is told the
  // set this process holds.
  if (published.confirmed && keystore.rollsBack(heldBlob, published.blob)) {
    sendKeys(entry, realmId);
    log.warn('request_pool: worker ' + (entry && entry.pid) + ' published ' +
             'generation ' + keystore.generationOf(published.blob) + ' of ' +
             'the "' + realmId + '" realm\'s key set over generation ' +
             keystore.generationOf(heldBlob) + '; this process kept the set ' +
             'it holds and told the worker.');
    log.debug("Leaving receivePublishedKeys(). Rolled back: refused.");
    return;
  }
  if (published.confirmed || newer) {
    // What this set has gained since the worker read the row stays in it, and
    // the worker is told, because a broadcast skips the publisher.
    const kept = keystore.withHeldMembers(published.blob, heldBlob);
    keystore.adoptShared(realmId, kept);
    // THE GENERATION, AND WHETHER IT IS A ROTATION (2026-11-23): the line
    // used to say neither, so an hourly `signing.rotate` minting a `next`
    // key read the same as a store's arbitration (GitHub Actions run
    // 45189343764 had both and could not tell them apart).
    log.info('request_pool: the "' + realmId + '" realm\'s key set was ' +
             'confirmed by the store through worker ' + (entry && entry.pid) +
             ' (generation ' + keystore.generationOf(heldBlob) + ' -> ' +
             keystore.generationOf(published.blob) +
             (newer ? ', a new generation of the set held' : '') +
             '); every process here now uses it.');
    broadcastKeys(realmId, kept, entry);
    if (kept !== published.blob) {
      sendKeys(entry, realmId);
    }
    log.debug("Leaving receivePublishedKeys().");
    return;
  }
  if (enriches) {
    keystore.adoptShared(realmId, published.blob);
    log.info('request_pool: the "' + realmId + '" realm\'s key set was ' +
             'enriched by worker ' + (entry && entry.pid) + ' (its ' +
             'post-quantum keys or its request-encryption key); every ' +
             'process here now uses them.');
    broadcastKeys(realmId, published.blob, entry);
    log.debug("Leaving receivePublishedKeys().");
    return;
  }
  const held = heldBlob ? true : false;
  if (!held) {
    keystore.adoptShared(realmId, published.blob);
    log.info('request_pool: worker ' + (entry && entry.pid) + ' generated ' +
             'the ' +
             '"' + realmId + '" realm\'s signing keys; every process here ' +
             'now uses them.');
    broadcastKeys(realmId, published.blob, entry);
    log.debug("Leaving receivePublishedKeys().");
    return;
  }
  // SOMEBODY ELSE GOT THERE FIRST. The publisher is told what the answer is and
  // discards what it made — the microseconds between generating and publishing
  // are the one window in which two processes disagree, and anything signed in
  // it is lost. That is the price of a synchronous property read that cannot
  // await, and it is written down rather than discovered.
  //
  // SIGNER GROUPS ARE THE EXCEPTION (2026-11-01). `joinSignerGroups()`
  // publishes the worker's blob plus the groups it just made. That blob is
  // often a generation behind this one — `signing.rotate` has already
  // minted `next` — so `enriches()` refuses it and the groups never reach
  // the JWKS. `sts_signer_groups` polled for three minutes and saw none,
  // and the realm it left behind still published certificates the CRL had
  // revoked (`sts_pki_distribution_points`). The groups join the set held
  // here. The rest of the offer is still refused, and the worker is sent
  // the set this process kept.
  const joined = offeredSignerGroups(heldBlob, published.blob);
  if (joined) {
    keystore.adoptShared(realmId, joined);
    broadcastKeys(realmId, joined, entry);
  }
  sendKeys(entry, realmId);
  log.debug("Leaving receivePublishedKeys().");
}

// A WORKER'S NEW KEY GENERATION, DECIDED HERE BEFORE ANY PROCESS USES IT
// (#1392's review). Where no store arbitrates, this process is the one
// arbiter of this node's key sets, and a worker minting a set's next key
// asks first (`keystore.proposeKeySet()`): the first offer of a generation
// is taken, and the second — another worker's next key for the same set —
// is told the first. The winner goes to every other worker before the
// answer goes back, so no process is left holding the loser's key, and the
// loser never publishes or certifies its own.
function receiveProposedKeys(entry, proposal) {
  log.debug("Entering receiveProposedKeys().");
  if (!proposal || proposal.realm === undefined || !entry || !entry.child) {
    log.debug("Leaving receiveProposedKeys(). Nothing to decide.");
    return;
  }
  const realmId = String(proposal.realm);
  let decided = null;
  try {
    decided = keystore.arbitrateProposal(realmId, proposal.blob);
  } catch (e) {
    log.error(errorCodes.tag('STS-KEYS-0035') + 'request_pool: worker ' +
              entry.pid + '\'s new key generation for "' + realmId +
              '" could not be decided: ' + ((e && e.message) || e));
    decided = { won: false, blob: null, why: (e && e.message) || String(e) };
  }
  if (decided.won) {
    broadcastKeys(realmId, decided.blob, entry);
  }
  try {
    if (entry.child.connected) {
      // The realm too: a worker that stopped waiting adopts the set from
      // this answer alone (`RequestWorker.settleKeysDecision()`).
      entry.child.send({ keysDecision: { id: proposal.id,
                                         realm: realmId,
                                         won: !!decided.won,
                                         blob: decided.blob || null,
                                         why: decided.why || '' } });
    }
  } catch (e) {
    log.warn(errorCodes.tag('STS-WORKER-0013') + 'request_pool: could not ' +
             'answer worker ' + entry.pid + '\'s key proposal for "' +
             realmId + '": ' + e.message);
  }
  log.debug("Leaving receiveProposedKeys(). " +
            (decided.won ? 'Taken.' : 'Refused.'));
}

// Signer groups carried by a publish this process is not adopting. Null
// when there is nothing to join: no held set, no groups offered, or the
// held set already has its own. The offered groups are keys of their own
// and are copied onto the held blob; nothing else from the offer is.
function offeredSignerGroups(heldBlob, offeredBlob) {
  log.debug("Entering offeredSignerGroups().");
  const offered = offeredBlob && offeredBlob.signerGroups;
  const heldRows = heldBlob && heldBlob.signerGroups;
  if (!heldBlob || !offered || !offered.length ||
      (heldRows && heldRows.length)) {
    log.debug("Leaving offeredSignerGroups(). Nothing to join.");
    return null;
  }
  log.debug("Leaving offeredSignerGroups().");
  return Object.assign({}, heldBlob, { signerGroups: offered });
}

// ---------------------------------------------------------------------------
// THE DIRECTORY HALF OF THE POOL (2026-09-09), AND IT IS TWO WAYS ROUND.
//
// The front process holds the LDAP listeners and therefore every bound
// connection; a request worker holds the session that decides one should end.
// So the LIST goes out to the workers and the INSTRUCTION comes back:
//
//   publishDirectoryConnections()   here → every worker, on every change
//   closeDirectoryConnections()     a worker → here, on the response it rode
//
// `ldap_server.js` IS REQUIRED LAZILY, INSIDE BOTH, and that is a rule rather
// than a convenience: this module is loaded by `server.js` before the protocol
// stack and by `request_worker.ts` as part of it, and a require at the top of
// this file would pull the whole directory — and its eight `/admin/ldap/*`
// console pages — into the router at a point of its own choosing. The same
// lazy-require-inside-the-one-function shape `xacml_admin.js` uses on
// `xacml.js`, for the same reason. By the time either of these runs the module
// is loaded and it is a cache hit.
// ---------------------------------------------------------------------------
function directory() {
  log.debug("Entering directory().");
  log.debug("Leaving directory().");
  return require('../ldap/ldap_server');
}

// THE SPIFFE LISTENERS, THE SAME WAY (#337). The front process binds the
// Workload, Server and Broker API sockets; a worker answering /admin/spiffe
// or /admin-api/spiffe has none, and reported "no listeners". The snapshot is
// sent at fork (`begin`) and after every reconcile, and the worker's
// spiffe_server answers from it. Lazily required for directory()'s reason.
function spiffe() {
  log.debug("Entering spiffe().");
  log.debug("Leaving spiffe().");
  return require('../spiffe/spiffe_server');
}

function spiffeBindingsNow() {
  log.debug("Entering spiffeBindingsNow().");
  try {
    const now = spiffe().bindings();
    log.debug("Leaving spiffeBindingsNow().");
    return now;
  } catch (e) {
    // SPIFFE not loaded in this process (an in-process test of the pool): a
    // worker then reports its own, which is none.
    log.debug("Caught in spiffeBindingsNow(): " + ((e && e.message) || e));
    log.debug("Leaving spiffeBindingsNow(). None.");
    return null;
  }
}

function publishSpiffeBindings(snapshot) {
  log.debug("Entering publishSpiffeBindings().");
  workers.forEach(function (one) {
    if (!one.child || !one.child.connected) {
      return;
    }
    try {
      one.child.send({ spiffeBindings: snapshot || null });
    } catch (e) {
      // A worker on its way out; its replacement is handed the snapshot at
      // fork.
      log.debug('request_pool: could not publish the SPIFFE listeners to ' +
                'worker ' + one.pid + ': ' + e.message);
    }
  });
  log.debug("Leaving publishSpiffeBindings().");
}

function publishDirectoryConnections(rows) {
  log.debug("Entering publishDirectoryConnections().");
  const snapshot = rows || [];
  workers.forEach(function (one) {
    if (!one.child || !one.child.connected) {
      return;
    }
    try {
      one.child.send({ ldapConnections: snapshot });
    } catch (e) {
      // A worker that is on its way out. It will be replaced with a fresh
      // snapshot at fork; what is lost meanwhile is one sign-out's view of the
      // directory in a process that is about to stop answering.
      log.debug('request_pool: could not publish directory connections to ' +
                'worker ' + one.pid + ': ' + e.message);
    }
  });
  log.debug("Leaving publishDirectoryConnections().");
}

// Whom a worker named: `holderNamed()`'s answer as JSON, or a bare identity
// key. Throws on what is not percent-encoding.
function droppedHolder(encoded) {
  log.debug("Entering droppedHolder().");
  const text = decodeURIComponent(encoded.trim());
  let holder = null;
  try {
    holder = JSON.parse(text);
  } catch (e) {
    log.debug("Caught in droppedHolder(): " + ((e && e.message) || e));
  }
  if (!holder || typeof holder !== 'object' ||
      typeof holder.key !== 'string') {
    log.debug("Leaving droppedHolder(). A key.");
    return { key: text, who: text };
  }
  log.debug("Leaving droppedHolder().");
  return { key: holder.key,
           who: Array.isArray(holder.uuids) && Array.isArray(holder.names)
             ? holder : holder.key };
}

// Called with whatever the worker put in the header — one or more people,
// comma separated and percent-encoded, because it holds usernames and a header
// is bytes.
/**
 * Closes the LDAP connections a worker named in `LDAP_DROP_HEADER`.
 *
 * @param header - the header value: whom to sign out, comma separated and
 *   percent-encoded
 */
function closeDirectoryConnections(header) {
  log.debug("Entering closeDirectoryConnections().");
  const raw = String(header || '');
  if (!raw) {
    log.debug("Leaving closeDirectoryConnections().");
    return;
  }
  raw.split(',').forEach(function (encoded) {
    let key = '';
    let who = null;
    try {
      const named = droppedHolder(encoded);
      key = named.key;
      who = named.who;
    } catch (e) {
      // Not percent-encoding. The worker wrote this header, so this is a bug
      // here rather than input from anywhere — said out loud rather than
      // silently closing nothing.
      log.warn(errorCodes.tag('STS-WORKER-0011') +
               'request_pool: a worker asked for a directory sign-out with a ' +
               'key this process could not decode (' + encoded + '): ' +
               e.message);
      return;
    }
    if (!key) {
      return;
    }
    try {
      // LOCAL ONLY (2026-09-14, #46): the worker that answered the sign-out
      // already wrote the instruction every other node acts on, inside the
      // commit its response was held for; writing it again from here would be
      // a second change row outside any request.
      const dropped = directory().dropConnectionsFor(who, { localOnly: true });
      log.info('request_pool: a request worker signed ' + key + ' out of the ' +
               'directory; ' + dropped.length + ' connection(s) closed in ' +
               'this process, which is the one holding them.');
    } catch (e) {
      log.warn(errorCodes.tag('STS-WORKER-0012') +
               'request_pool: could not close the directory connections a ' +
               'worker asked to end for ' + key + ': ' + e.message);
    }
  });
  log.debug("Leaving closeDirectoryConnections().");
}

function broadcastKeys(realmId, blob, except) {
  log.debug("Entering broadcastKeys().");
  workers.forEach(function (other) {
    if (other === except || !other.child || !other.child.connected) {
      return;
    }
    try {
      other.child.send({ adoptKeys: { realm: realmId, blob: blob } });
    } catch (e) {
      log.warn(errorCodes.tag('STS-WORKER-0013') +
               'request_pool: could not hand the "' + realmId + '" realm\'s ' +
               'keys to worker ' + other.pid + ': ' + e.message);
    }
  });
  log.debug("Leaving broadcastKeys().");
}

// ---------------------------------------------------------------------------
// A CERTIFICATE AUTHORITY BUILT SOMEWHERE ELSE IN THIS SERVICE.
//
// **NO ARBITRATION, WHICH IS THE ONE WAY THIS DIFFERS FROM THE KEY CHANNEL
// ABOVE.** `receivePublishedKeys()` decides a RACE — several processes
// generating one realm's signing keys at once, because each one's realm
// watcher reached the realm independently — and first-generator-wins is what
// keeps them agreeing. Nothing races here: a hierarchy exists because an
// operator pressed a button, on one worker, once. So the last write wins and
// every other process adopts it, which is also what makes REBUILDING one work
// — under arbitration the rebuild would lose to the hierarchy it replaced.
//
// `chain` is null for a removal and is forwarded as such: a worker still
// holding a CA that was thrown away would go on issuing certificates that
// chain to nothing anybody here will accept.
// ---------------------------------------------------------------------------
function receivePublishedPki(entry, published) {
  log.debug("Entering receivePublishedPki().");
  if (!published || published.realm === undefined) {
    log.debug("Leaving receivePublishedPki().");
    return;
  }
  const realmId = String(published.realm);
  // A COPY FROM BEFORE A REBUILD is refused (keystore.js, adoptPki()), and is
  // not passed on: this process has asserted what it holds instead.
  if (!keystore.adoptPki(realmId, published.chain || null)) {
    // The tier keys came as bytes (#2361's follow-up): zeroed, not kept.
    keystore.wipePkiPlain(published.chain || null);
    log.debug("Leaving receivePublishedPki(). A stale copy, not forwarded.");
    return;
  }
  log.info('request_pool: the "' + realmId + '" realm\'s certificate ' +
           'authority was ' + (published.chain ? 'built' : 'removed') +
           ' by worker ' + (entry && entry.pid) + '; every process here now ' +
           'agrees.');
  broadcastPki(realmId, published.chain || null, entry);
  // Held here and cloned into every message: the bytes the worker sent are
  // nobody's now, and are zeroed (#2361's follow-up).
  keystore.wipePkiPlain(published.chain || null);
  // -------------------------------------------------------------------------
  // **AND THE SOCKET (2026-09-12). AGREEING ABOUT THE HIERARCHY IS NOT THE
  // SAME AS SERVING A CERTIFICATE THAT CHAINS TO IT.**
  //
  // The line above shares the CA material, which is a row and travels the way
  // every other row does. The TLS listener is not a row — it is a socket this
  // process holds and no worker can reach — so a `build-root` that landed on a
  // worker left the front process presenting a leaf under a Root that no
  // longer exists anywhere in the service. `GET /tls/server-certificate` then
  // publishes no anchor (tls_server.js's trustAnchorPems() refuses to, and is
  // right to), and every client that had fetched one fails with `unable to get
  // local issuer certificate`: on 2026-09-12 that was six jobs of the suite's
  // dispatch mode, none of which names a certificate.
  //
  // This is the same rule the LDAP connection list established and it is the
  // SECOND thing to need it, which the root CLAUDE.md said (the rule is in
  // `common/CLAUDE.md` now) would take the argument being made again rather
  // than the mechanism being copied. The
  // shapes differ accordingly: the directory needed a MIRROR pushed out and an
  // instruction sent back, because the decision is a worker's; here the
  // decision is this process's alone — it owns the certificate — so nothing
  // comes back and what goes out is the result.
  //
  // `reconcileWithHierarchy()` does nothing when the certificate still chains,
  // which is every publish but the rare one.
  // -------------------------------------------------------------------------
  reconcileTheListener();
  log.debug("Leaving receivePublishedPki().");
}

// The asynchronous half of the block above, kept out of it so that
// receivePublishedPki() stays a message handler. Nothing waits for this: the
// hierarchy is already shared, and what this adds is a certificate — a worker
// that is handed the new one a few milliseconds late pins the old one for those
// milliseconds, which is the state it was in before this existed.
//
// ---------------------------------------------------------------------------
// **ONE PASS AT A TIME, AND IT WAITS FOR A BRANCH RATHER THAN BUILDING ONE
// (2026-09-13).** Two things were wrong with calling the reconcile bare on
// every publish, and `tests/listener_branch_adoption.js` pins both.
//
//   * **PASSES OVERLAPPED.** A worker publishes a scope's row once per save —
//     a realm build is a dozen — and each started a pass. A pass issuing from
//     the branch it read while a newer branch was adopted underneath it could
//     finish AFTER the pass for the newer one, and put the older leaf back on
//     the socket with nothing left to trigger another. So a call while a pass
//     is running asks for ONE more after it, which re-reads what is held.
//   * **A ROOT ARRIVES AHEAD OF ITS BRANCHES.** `build-root` on a worker
//     publishes the Root, then rebuilds and publishes each branch. The
//     reconcile used to rebuild the process branch here as soon as the Root
//     landed — the same branch that worker was building — and the service
//     ended up serving one Intermediate CA (Process) and publishing another.
//     So a publish-triggered pass passes `buildBranch: false`, and where the
//     listener is left waiting a FALLBACK pass that may build is armed for
//     `LISTENER_BRANCH_GRACE_MS`, for the case where the branch never comes
//     (a worker whose branch rebuild failed logs `STS-PKI-0104` and moves on).
//     A pass that finds the listener current disarms it.
// ---------------------------------------------------------------------------
// Long enough for a worker to build a branch under the slowest key algorithm
// `/admin/pki` offers, and short next to leaving a listener stale for good.
const LISTENER_BRANCH_GRACE_MS = CommonProperties.LISTENER_BRANCH_GRACE_MS;
let listenerPass = null;          // the pass running now, or null
let listenerPassAgain = null;     // null, or { repair } for the pass after it
let listenerRepairTimer = null;

/**
 * Reconciles the listener certificate with the current hierarchy and hands
 * a re-issued one to every worker; one pass at a time.
 *
 * A call during a pass queues one more pass after it.
 * @param options - optional; `repair: true` lets the pass build the process
 *   branch
 * @returns a promise of the running pass
 */
function reconcileTheListener(options) {
  log.debug("Entering reconcileTheListener().");
  const repair = !!(options && options.repair);
  // THE RENEWAL JOB'S PASS (#2220): the same one pass at a time, so a
  // renewal and a hierarchy reconcile never put two leaves on the socket out
  // of order, and a renewed certificate reaches every worker the same way.
  const renew = !!(options && options.renew);
  if (listenerPass) {
    // A pass is running; one more after it, and a repair or a renewal if
    // either asked.
    listenerPassAgain = { repair: repair ||
                                  !!(listenerPassAgain &&
                                     listenerPassAgain.repair),
                          renew: renew ||
                                 !!(listenerPassAgain &&
                                    listenerPassAgain.renew) };
    log.debug("Leaving reconcileTheListener(). Queued behind the running " +
              "pass.");
    return listenerPass;
  }
  listenerPass = runListenerPass(repair, renew).then(function () {
    listenerPass = null;
    const next = listenerPassAgain;
    listenerPassAgain = null;
    if (next) {
      return reconcileTheListener(next);
    }
    return null;
  });
  log.debug("Leaving reconcileTheListener().");
  return listenerPass;
}

function armListenerRepair(armed) {
  log.debug("Entering armListenerRepair(). " + armed);
  if (!armed) {
    if (listenerRepairTimer) {
      clearTimeout(listenerRepairTimer);
      listenerRepairTimer = null;
    }
    log.debug("Leaving armListenerRepair(). Disarmed.");
    return;
  }
  if (listenerRepairTimer) {
    log.debug("Leaving armListenerRepair(). Already armed.");
    return;
  }
  listenerRepairTimer = setTimeout(function () {
    listenerRepairTimer = null;
    log.warn('request_pool: the process branch under this service\'s Root ' +
             'did not arrive from the process that replaced the Root within ' +
             (LISTENER_BRANCH_GRACE_MS / 1000) + 's, so the listener ' +
             'certificate is repaired here, rebuilding that branch.');
    reconcileTheListener({ repair: true });
  }, LISTENER_BRANCH_GRACE_MS);
  if (typeof listenerRepairTimer.unref === 'function') {
    listenerRepairTimer.unref();
  }
  log.debug("Leaving armListenerRepair(). Armed.");
}

// Whether the fallback above is armed — for the test, which cannot wait for it.
/**
 * Tells whether the fallback pass that may rebuild the branch is armed.
 *
 * @returns true when armed
 */
function listenerRepairArmed() {
  log.debug("Entering listenerRepairArmed().");
  log.debug("Leaving listenerRepairArmed().");
  return !!listenerRepairTimer;
}

function runListenerPass(repair, renew) {
  log.debug("Entering runListenerPass(). repair=" + repair + " renew=" +
            !!renew);
  // **LAZILY, AND THAT IS RULE 1 RATHER THAN TASTE.** `server.js` requires this
  // module well before the protocol stack — `tls/tls_server.js` with it — so a
  // require at the top of this file would register `/tls`'s views from HERE,
  // ahead of every protocol module. Inside a function that
  // cannot run until a worker has published something, it is a cache hit.
  const tls = require('../tls/tls_server');
  log.debug("Leaving runListenerPass().");
  return Promise.resolve()
    .then(function () {
      return tls.reconcileWithHierarchy({ buildBranch: repair });
    })
    .then(function (changed) {
      if (!renew || changed) {
        return changed;
      }
      return tls.renewListenerCertificate().then(function (done) {
        return !!(done && done.renewed);
      });
    })
    .then(function (changed) {
      armListenerRepair(!repair && tls.listenerAwaitsBranch());
      if (!changed) {
        return;
      }
      const bundle = tls.serverCertificateBundle();
      let told = 0;
      workers.forEach(function (other) {
        if (!other.child || !other.child.connected) {
          return;
        }
        try {
          other.child.send({ adoptServerCertificate: bundle });
          told += 1;
        } catch (e) {
          log.warn(errorCodes.tag('STS-WORKER-0014') +
                   'request_pool: could not hand worker ' + other.pid +
                   ' the re-issued server certificate: ' + e.message +
                   '. It goes on pinning the previous one, so its own ' +
                   'OpenID Connect back channel will fail until it is ' +
                   'replaced.');
        }
      });
      log.info('request_pool: the listener certificate was re-issued (' +
               (renew ? 'renewed, or ' : '') + 'under the rebuilt ' +
               'hierarchy) and handed to ' + told + ' worker(s), ' +
               'so every process pins what the socket presents.');
    })
    .catch(function (e) {
      // Reported rather than thrown: this runs off a message handler, where an
      // unhandled rejection would take the front process down and with it
      // every worker — for a certificate that is still being served.
      log.error(errorCodes.tag('STS-WORKER-0015') +
                'request_pool: the listener certificate could not be ' +
                'reconciled with the rebuilt hierarchy: ' + e.message);
    });
}

// ---------------------------------------------------------------------------
// A CERTIFICATE AUTHORITY ANOTHER NODE WROTE WAS ADOPTED FROM THE STORE
// (2026-09-14, #46). `persistence.js` calls this in the process that holds the
// listener; the row itself needs nothing from here, because every process of
// this container reads the change log and adopts it for itself. What only this
// process can do is the socket — `receivePublishedPki()`'s second half, for a
// hierarchy that arrived from another CONTAINER rather than from a worker.
// ---------------------------------------------------------------------------
/**
 * Reconciles the listener after a certificate authority row another node
 * wrote was adopted from the store.
 *
 * Does nothing in a request worker, or until the service or process row and
 * the process branch's TLS Issuing CA are present.
 * @param scopeId - the scope whose row arrived
 * @returns the reconcile's promise, or null
 */
function hierarchyArrived(scopeId) {
  log.debug("Entering hierarchyArrived(). scope=" + scopeId);
  if (process.env.STS_REQUEST_WORKER) {
    log.debug("Leaving hierarchyArrived(). A worker holds no listener.");
    return null;
  }
  // **ONLY THE TWO ROWS THE LISTENER CHAINS THROUGH, AND ONLY ONCE THE BRANCH
  // IS HERE.** A realm's row certifies nothing on these sockets. And on a cold
  // start the Root arrives from the node that built it a moment before that
  // node's process branch does — reconciling on the Root alone asked the
  // process scope for a TLS Issuing CA it did not have yet and logged
  // STS-PKI-0046 and STS-TLS-0026 about a certificate that was re-issued
  // correctly one row later. The branch's own arrival reconciles.
  const pki = require('./pki');
  const processRow = pki.rawRowFor(pki.PROCESS_SCOPE);
  if ((scopeId !== pki.SERVICE_SCOPE && scopeId !== pki.PROCESS_SCOPE) ||
      !(processRow && processRow.issuing && processRow.issuing.tls)) {
    log.debug("Leaving hierarchyArrived(). Nothing the listener chains " +
              "through yet.");
    return null;
  }
  log.debug("Leaving hierarchyArrived().");
  return reconcileTheListener();
}

function broadcastPki(realmId, chain, except) {
  log.debug("Entering broadcastPki().");
  workers.forEach(function (other) {
    if (other === except || !other.child || !other.child.connected) {
      return;
    }
    try {
      other.child.send({ adoptPki: { realm: realmId, chain: chain } });
    } catch (e) {
      log.warn(errorCodes.tag('STS-WORKER-0013') +
               'request_pool: could not hand the "' + realmId + '" realm\'s ' +
               'certificate authority to worker ' + other.pid + ': ' +
               e.message);
    }
  });
  log.debug("Leaving broadcastPki().");
}

function sendKeys(entry, realmId) {
  log.debug("Entering sendKeys().");
  const all = keystore.sharedAll();
  for (let i = 0; i < all.length; i++) {
    if (all[i].realm === realmId && entry.child && entry.child.connected) {
      try {
        entry.child.send({ adoptKeys: all[i] });
      } catch (e) {
        log.warn(errorCodes.tag('STS-WORKER-0013') +
                 'request_pool: could not correct worker ' + entry.pid +
                 '\'s keys for "' + realmId + '": ' + e.message);
      }
      log.debug("Leaving sendKeys().");
      return;
    }
  }
  log.debug("Leaving sendKeys().");
}

// How many connections the front process may have open to ONE worker at once.
// Read at fork, because an agent is made there and a change would not reach an
// agent that exists — which is why `workers.maxSockets` is restart-only.
function maxSocketsPerWorker() {
  log.debug("Entering maxSocketsPerWorker().");
  const n = Number(config.value('workers.maxSockets'));
  log.debug("Leaving maxSocketsPerWorker().");
  return (n > 0) ? n : 64;
}

// ---------------------------------------------------------------------------
// A WORKER THREAD WEARING THE SHAPE A FORKED CHILD HAD (#364, 2026-09-30).
//
// Until #364 each request or surface worker was `child_process.fork()`: a
// whole node runtime per worker. It is a `worker_threads` Worker now — its
// own V8 isolate and event loop inside this process — and this is the one
// function that knows. It answers an EventEmitter with the members the pool
// used of a ChildProcess:
//
//   send(message)   postMessage(); throws once the thread has exited, as
//                   send() on a closed channel did
//   pid             the thread's `threadId`, captured NOW because it reads
//                   -1 after the thread exits. Every thread has this
//                   process's pid, so the id the pool routes, pins and names
//                   workers by is the thread's (WorkerChannel.id() in the
//                   thread says the same number)
//   connected       true until the thread exits
//   exitCode        the thread's exit code once it has exited; signalCode
//                   stays null, because a thread receives no signal
//   kill()          terminate()
//   'message'       each message REVIVED — a Buffer the thread posted
//                   arrives as a Uint8Array and is turned back
//   'error'         an exception the thread did not catch, or
//                   ERR_WORKER_OUT_OF_MEMORY; it is kept for 'exit'
//   'exit'          (code, cause) — `cause` is ERR_WORKER_OUT_OF_MEMORY
//                   when the thread's heap reached its resourceLimits, and
//                   null otherwise; it is what reap() passes to noteExit()
//
// stdout and stderr are the process's own, so a worker's bunyan lines land in
// the same stream as everything else (forwarded through this thread's event
// loop, which is node's design for worker threads).
// ---------------------------------------------------------------------------
// The front process's arbiter of its workers' directory create claims
// (#628). Required at its first use, for the reason every require of a
// protocol module in this file is lazy: this file loads above them.
function createArbiter() {
  log.debug("Entering createArbiter().");
  log.debug("Leaving createArbiter().");
  return require('../ldap/directory_create_arbiter').arbiter;
}

function startThread(file, socket, options) {
  log.debug("Entering startThread().");
  const worker = new workerThreads.Worker(file, {
    argv: [socket],
    env: options.env,
    resourceLimits: options.resourceLimits
  });
  const child = /** @type {any} */ (new EventEmitter());
  child.worker = worker;
  child.pid = worker.threadId;
  child.connected = true;
  child.exitCode = null;
  child.signalCode = null;
  child.lastError = null;
  child.send = function (message) {
    if (!child.connected) {
      throw new Error('request_pool: worker thread ' + child.pid +
                      ' has exited');
    }
    worker.postMessage(message);
    return true;
  };
  child.kill = function () {
    worker.terminate().catch(function (e) {
      log.debug("Caught in startThread(): " + ((e && e.message) || e));
      // A thread that is already gone cannot be ended twice; its 'exit'
      // has fired or is about to.
    });
    return true;
  };
  worker.on('message', function (message) {
    child.emit('message', WorkerChannel.revive(message));
  });
  worker.on('error', function (err) {
    child.lastError = err;
    child.emit('error', err);
  });
  worker.on('exit', function (code) {
    child.connected = false;
    child.exitCode = code;
    const cause = child.lastError &&
      child.lastError.code === 'ERR_WORKER_OUT_OF_MEMORY'
      ? 'ERR_WORKER_OUT_OF_MEMORY' : null;
    child.emit('exit', code, cause);
  });
  log.debug("Leaving startThread(). thread=" + child.pid);
  return child;
}

// `slot` is the worker's position in its pool, handed to it as
// STS_REQUEST_WORKER_SLOT so that its persistence origin is the same one the
// worker in that position had before a restart (2026-09-18, `adoptOrigin()` in
// persistence/persistence_postgres.js).
/**
 * The environment a request worker thread starts with: a copy of this
 * process's, the secrets delivered as files, this start of the node, and
 * the worker's own markers.
 *
 * AND THIS START OF THE NODE (#1590), clustered or not: `cluster.js`'s
 * `startId()` is the front's, so a worker answers the same one, and a
 * record of who is running something reads as alive in every thread of
 * this start. `gate()` puts the node id into `process.env` only when
 * clustered, so this is the one place the start id is handed on.
 *
 * @param which - the pool
 * @param slot - the worker's position in its pool
 * @returns the environment
 */
function threadEnvironment(which, slot, run) {
  log.debug('Entering threadEnvironment(). ' + which);
  // THE MARKER THAT STOPS A WORKER PROXYING TO ITSELF. See the constant at
  // the top of this file for what happens without it. A thread's
  // `process.env` is a COPY of this one taken here, exactly as a forked
  // child's was, so these three are the thread's own.
  //
  // AND WHICH POOL IT IS IN. One thing in a worker reads it: the OpenID
  // Connect back channel in `common/oidc_rp.ts`, which names the worker that
  // should redeem a code and has to know whether that can be itself — see
  // PROTOCOL_WORKER_HEADER.
  //
  // AND THE SECRETS THIS PROCESS WAS DELIVERED AS FILES (#254), which it
  // holds at config.js's environment layer and never in `process.env`: the
  // thread's copy is the one place they become variables, inside this
  // process, where no `/proc/<pid>/environ` shows them.
  const out = Object.assign({}, process.env,
    require('./delivered_secrets').workerEnvironment(),
    require('../cluster/cluster').startEnvironment(),
    // ITS OWN RUN (#2825), which reap() reports when the thread is gone.
    require('../cluster/cluster').threadRunEnvironment(run), {
      STS_REQUEST_WORKER: '1',
      STS_REQUEST_WORKER_POOL: which,
      STS_REQUEST_WORKER_SLOT: typeof slot === 'number'
        ? which + '-' + slot : ''
    });
  log.debug('Leaving threadEnvironment().');
  return out;
}

/**
 * Forks one request worker into a pool and adds it to the worker table.
 *
 * @param pool - the pool name; the protocol pool unless `SURFACE_POOL`
 * @param slot - the worker's position in its pool, which names its
 *   persistence origin
 * @returns the worker's table entry
 */
function fork(pool, slot) {
  log.debug('Entering fork(). pool=' + (pool || PROTOCOL_POOL));
  const which = pool === SURFACE_POOL ? SURFACE_POOL : PROTOCOL_POOL;
  // `s` for a surface worker's socket, so that a directory listing — and the
  // 502 that names a socket path — says which pool a worker was in.
  const socket = path.join(ensureSocketDir(),
                           (which === SURFACE_POOL ? 's' : 'w') +
                           (nextSocket++) + '.sock');
  // A WORKER THREAD SINCE #364, and it was a forked process until then.
  // startThread() gives it the shape the child had — send(), on(), kill(),
  // connected, exitCode — so everything below that speaks to `entry.child`
  // is unchanged.
  // ITS OWN RUN (#2825): a start outlives a thread, so an act a thread was
  // running is known to have stopped only by the thread's own id.
  const threadRun = stsCrypto.randomUuid();
  const child = startThread(workerModule, socket, {
    // Its environment, this start of the node and its run included (#1590).
    env: threadEnvironment(which, slot, threadRun),
    // -------------------------------------------------------------------
    // ITS HEAP LIMIT (#341, #364): every isolate has an old space of its
    // own, so a thread is given the same share of the node's budget a
    // forked process was (`common/process_memory.ts`), as `resourceLimits`
    // where it was a `--max-old-space-size` flag. A thread whose heap
    // reaches it ends with ERR_WORKER_OUT_OF_MEMORY, which reap() reports as
    // STS-WORKER-0046, and the process carries on. No budget (no visible
    // container limit) sets none, which is V8's own default.
    // -------------------------------------------------------------------
    resourceLimits: processMemory.budget().off || !processMemory.budget().mb
      ? undefined
      : { maxOldGenerationSizeMb: processMemory.budget().mb,
          // Its young generation too (#366): part of the same share.
          maxYoungGenerationSizeMb: processMemory.budget().youngMb ||
            undefined }
  });
  const entry = { child: child, pid: child.pid, pool: which, socket: socket,
                  ready: false, threadRun: threadRun,
                  // Its position in the pool, which a replacement takes over
                  // — and with it the persistence origin (see fork()'s
                  // header and replacementFor()).
                  slot: typeof slot === 'number' ? slot : null,
                  // -------------------------------------------------------
                  // ONE AGENT PER WORKER, AND IT IS A BOUND RATHER THAN A
                  // CACHE (2026-09-12).
                  //
                  // Every dispatched request used node's GLOBAL agent, whose
                  // `maxSockets` is Infinity — so nothing limited how many
                  // unix-socket connections the front process could have open
                  // to one worker, and an unbounded proxy in front of a
                  // single-threaded worker is a bug whether or not it has
                  // been observed.
                  //
                  // **IT IS NOT WHAT FIXED THE FAILURE THAT PROMPTED IT, AND
                  // SAYING SO IS THE POINT OF THIS BLOCK.** The measured
                  // failure was `sts_directory_bulk_load_scim` in a
                  // `--modes=dispatch` run — `4999 of 5000 SCIM creates were
                  // accepted`, the one refusal `502 … connect EAGAIN
                  // /tmp/sts-workers-*/w2.sock`, a request that never reached
                  // a worker at all. EAGAIN on an AF_UNIX `connect()` is the
                  // listen backlog being full, and **that job issues its five
                  // thousand creates one at a time** (`for … await`), so a cap
                  // of 64 was never anywhere near being reached by it. What
                  // fixes that failure is the explicit backlog on the worker's
                  // own socket — see `bindSocket()` in
                  // `common/request_worker.ts`. This bounds the OTHER end,
                  // which is real (the suite runs many jobs at once) and is
                  // not the thing that was measured.
                  //
                  // **NOT KEPT ALIVE.** `keepAlive: true` would remove nearly
                  // every connect and is the obvious answer; it was refused
                  // because it trades a rare failure for a nastier one — a
                  // socket reused in the instant the worker closes it, which
                  // arrives as an ECONNRESET on a request that had been
                  // accepted rather than on one that never left.
                  //
                  // **AND `keepAlive: false` ALONE DID NOT MEAN IT (#77).**
                  // With a finite `maxSockets` node still sends
                  // `Connection: keep-alive` and hands a freed socket to the
                  // next queued request. proxy() sends `Connection: close`,
                  // which is what makes this true.
                  //
                  // **THE HAZARD A BOUND CREATES, WRITTEN DOWN BECAUSE IT IS
                  // THE REASON THE NUMBER IS NOT SMALL**: this service makes
                  // requests to ITSELF — `common/oidc_rp.ts`'s back channel
                  // dials the front process, which dispatches again — so a
                  // worker holding N in-flight requests that are each waiting
                  // on a reentrant call needs an N+1th connection to make
                  // progress. At 64 that needs sixty-four simultaneous
                  // sign-ins landing on ONE worker, which is not a load this
                  // service sees; at 4 it would be a deadlock somebody meets.
                  // -------------------------------------------------------
                  agent: new http.Agent({ keepAlive: false,
                                          maxSockets: maxSocketsPerWorker() }),
                  inFlight: 0, served: 0, startedAt: Date.now(),
                  retiring: false,
                  // A FRESH WORKER IS CURRENT: it ran service_state.start(),
                  // which takes the change log's high-water mark, so it has
                  // seen everything committed before it started.
                  generation: generation };
  workers.push(entry);
  history[which].forked++;
  // TELL IT WHAT IT IS. Nothing is loaded in the child until this arrives —
  // see request_worker.ts for why the certificate travels here rather than in
  // the fork's environment.
  // The plain copies (#2361): a held tier's keys are not enumerable, and a
  // message carries only what is — as bytes, zeroed once the message is
  // cloned into the thread's queue (#2361's follow-up).
  const seedPki = keystore.pkiAll({ plain: true, bytes: true });
  try {
    // THE SIGNING KEYS TRAVEL WITH THE CERTIFICATE, for the same reason and on
    // the same channel — see keystore.js's shared-key block. Every realm this
    // process has already generated goes down at fork; realms made later are
    // published the other way and rebroadcast below.
    child.send({ begin: true, socket: socket, tls: tlsMaterial,
                 keys: keystore.sharedAll(),
                 // AND EVERY CERTIFICATE AUTHORITY, on the same channel and
                 // for the same reason: a worker forked after a hierarchy was
                 // built would otherwise have none, and would refuse the
                 // assertions its siblings accept.
                 pki: seedPki,
                 kek: keystore.ephemeralKek(),
                 // WHAT IS BOUND ON THE DIRECTORY RIGHT NOW. A worker that
                 // started with an empty list and was never told otherwise
                 // would answer a sign-out for a connection made before it
                 // existed with "there is nothing to end" — which is the bug
                 // this whole mechanism is about, narrowed to one worker.
                 ldapConnections: directory().connectionSnapshot(),
                 // AND THE SPIFFE LISTENERS THIS PROCESS HOLDS (#337).
                 spiffeBindings: spiffeBindingsNow() });
  } catch (e) {
    log.error(errorCodes.tag('STS-WORKER-0016') +
              'request_pool: could not start worker ' + child.pid + ': ' +
              e.message);
  } finally {
    seedPki.forEach(function (one) {
      keystore.wipePkiPlain(one.chain);
    });
  }

  const settled = new Promise(function (resolve) {
    child.on('message', /** @param {any} message */ function (message) {
      // ---------------------------------------------------------------------
      // A DIRECTORY CREATE'S CLAIM, decided by this process for its own
      // workers (#628): `ldap/directory_create_arbiter.ts`.
      //
      // **FIRST, BEFORE ANY OTHER FIELD IS LOOKED AT (#665, 2026-10-17).**
      // This was below the `committed` test, and a worker's release of a
      // claim whose create SUCCEEDED is `{ createClaim, op: 'release',
      // committed: true }` — so it was taken for a commit announcement,
      // handed to receiveCommitted(), and never reached the arbiter. Every
      // create a worker made kept its name claimed for the claim's whole
      // lifetime (two minutes), and the next create of that name waited five
      // seconds and was refused 409 STS-LDAP-0092: a duplicate the
      // directory should have called "exists" (400), or a console account a
      // second job creates. Only a refused create's release (`committed:
      // false`) got through. A message that names its kind goes to that
      // kind's owner whatever else it carries. The test that drives this
      // handler with the real arbiter and a worker thread is
      // `tests/directory_create_worker_release.js`.
      // ---------------------------------------------------------------------
      if (message && message.createClaim) {
        createArbiter().receive(entry, message);
        return;
      }
      if (message && message.ready) {
        entry.ready = true;
        quickExits[entry.pool] = 0;
        // A GIVE-UP CLEARS WHEN A WORKER IS ACTUALLY UP (#333), not when the
        // cool-down's try is forked: until this line the paths stay on the
        // front process, and the rest of the pool is forked from here.
        if (givenUp[entry.pool]) {
          recoverFromGiveUp(entry.pool);
        }
        log.info('request_pool: ' + entry.pool + ' worker ' + entry.pid +
                 ' is ready on ' + entry.socket + '. ' +
                 readyWorkers(entry.pool).length + ' of ' + size(entry.pool) +
                 ' serving.');
        resolve(entry);
        return;
      }
      // SLOW, NOT FAILED (#820): past `workers.startTimeoutMs` a worker
      // says it is still starting. It is neither ended nor replaced — a
      // `terminate()` mid-restore and a second restore beside it are what
      // ran 8081 out of heap — and the pool stops waiting for it: it joins
      // when it reports ready, through the branch above. A worker that does
      // not come up at all says so later, as a failure, below.
      if (message && message.ready === false && message.slow) {
        entry.slow = true;
        log.warn(errorCodes.tag('STS-WORKER-0051') +
                 'request_pool: ' + entry.pool + ' worker ' + entry.pid +
                 ' is slow to start: ' + message.error + '. It is left to ' +
                 'finish, not replaced, and joins the pool when it is ready.');
        resolve(null);
        return;
      }
      if (message && message.ready === false) {
        log.error(errorCodes.tag('STS-WORKER-0017') +
                  'request_pool: worker ' + entry.pid + ' could not start: ' +
                  message.error);
        // A WORKER THAT COULD NOT START IS ENDED, SO THAT IT IS REPLACED
        // (2026-09-26). It used to stay: alive, never ready, holding its
        // place in the pool, so the pool ran a worker short for the life of
        // the process. Ended, it goes through reap() like any worker that
        // died — counted as a failed start, so a worker that can never start
        // is tried QUICK_EXIT_LIMIT times and then given up on.
        try {
          child.kill();
        } catch (e) {
          log.debug('request_pool: could not end worker ' + entry.pid +
                    ', which could not start: ' + ((e && e.message) || e));
        }
        resolve(null);
        return;
      }
      if (message && message.committed) {
        receiveCommitted(entry, message.committed);
        return;
      }
      if (message && message.publishKeys) {
        receivePublishedKeys(entry, message.publishKeys);
        return;
      }
      if (message && message.proposeKeys) {
        receiveProposedKeys(entry, message.proposeKeys);
        return;
      }
      if (message && message.publishPki) {
        receivePublishedPki(entry, message.publishPki);
        return;
      }
      if (message && message.sync) {
        receiveSync(entry, message);
        return;
      }
      // ITS LATEST MEMORY FIGURES, from its own `process.memory-report` run
      // (#341), kept so that its exit can be reported beside them.
      if (message && message.memoryReport) {
        entry.memory = message.memoryReport;
        return;
      }
      if (message && message.operation) {
        receiveOperation(entry, message);
        return;
      }
      if (message && message.poolStatus) {
        receivePoolStatus(entry, message);
        return;
      }
      // A WORKER'S REALM OR SETTINGS SAVE COMMITTED: this process's pull
      // runs now (SETTINGS_HEADER's block).
      if (message && message.settingsCommitted) {
        receiveSettingsCommitted();
        return;
      }
      // A WORKER WHOSE CHANGE-LOG PULL WAITED OUT ITS OWN FLUSH (#1934):
      // see receiveReplaceWorker().
      if (message && message.replaceWorker) {
        receiveReplaceWorker(entry, message);
        return;
      }
      if (message && message.collectGarbage) {
        receiveCollectGarbage(entry, message);
        return;
      }
      // A CLUSTER JOB'S BODY ANSWERED, ITS LOOP'S DELAY, AND A DIRECTORY
      // SIGN-OUT WITH NO RESPONSE TO RIDE ON (#408): see schedulerRunner().
      if (message && message.schedulerRunDone) {
        receiveSchedulerRunDone(entry, message);
        return;
      }
      if (message && message.loopLag) {
        entry.loopLag = { p99Ms: Number(message.loopLag.p99Ms) || 0,
                          at: Date.now() };
        return;
      }
      if (message && message.ldapDrop) {
        closeDirectoryConnections(message.ldapDrop);
        return;
      }
      if (message && message.status) {
        entry.served = message.served;
      }
    });
    child.on('error', function (err) {
      log.warn(errorCodes.tag('STS-WORKER-0020') +
               'request_pool: the channel to worker ' + entry.pid +
               ' failed: ' + err.message);
      resolve(null);
    });
    child.on('exit', function (code, signal) {
      reap(entry, code, signal);
      resolve(null);
    });
  });
  entry.settled = settled;
  log.debug('Leaving fork(). pid=' + entry.pid);
  return entry;
}

// ---------------------------------------------------------------------------
// A GIVE-UP IS NOT FOR THE LIFE OF THE PROCESS (#333).
//
// Measured on testidp: three request workers each took longer than
// `workers.startTimeoutMs` to restore the store, the pool gave up, and the
// node served on its front process's one thread until somebody restarted
// it. The starts were slow, not broken — the same workers come up once the
// database is warm or the simultaneous restores are done. Forking again at
// once would repeat the storm. Waiting for a restart leaves a healthy node
// single-threaded.
//
// So the give-up arms ONE wait (`workers.giveUpRetryMs`, five minutes,
// doubling up to an hour). When it fires, one worker is tried, and the
// three-failure bound applies to that try alone. Routing does not change
// for the try: `givenUp` stays set, so every dispatched path is still
// answered here, and the try cannot be the half-dispatch the header
// refuses. A worker that reports ready clears the give-up and the rest of
// the pool is forked through the start gate. A try that fails waits longer.
// `0` is the old behaviour: given up until this process restarts.
//
// **A RETRY DELAY, NOT A SCHEDULER JOB.** It is armed when this process's
// pool gives up and cleared when a worker comes up or the process stops.
// Nothing else needs it, it does not repeat on its own, and the scheduler
// cannot fork this process's workers. The same shape as the batch lane's
// wait. The timer is unref'd, so it does not hold a stopping process open.
// ---------------------------------------------------------------------------
function clearGiveUpRetry(pool) {
  log.debug("Entering clearGiveUpRetry().");
  const state = giveUpState[pool];
  if (state && state.timer) {
    clearTimeout(state.timer);
    state.timer = null;
  }
  log.debug("Leaving clearGiveUpRetry().");
}

// The first free slot in the pool, counting workers and forks still queued.
function freeSlot(pool) {
  log.debug("Entering freeSlot().");
  const wanted = size(pool);
  const taken = workers.concat(queuedForks()).filter(function (one) {
    return (one.pool || PROTOCOL_POOL) === pool;
  }).map(function (one) {
    return one.slot;
  });
  let slot = 0;
  const limit = wanted > 0 ? wanted : 1;
  for (let i = 0; i < limit; i++) {
    if (taken.indexOf(i) < 0) {
      slot = i;
      break;
    }
  }
  log.debug("Leaving freeSlot(). " + slot + ".");
  return slot;
}

/**
 * Arms the cool-down before the next give-up retry, or does nothing when
 * `workers.giveUpRetryMs` is 0 or a wait is already armed.
 *
 * @param pool - the pool name
 */
function armGiveUpRetry(pool) {
  log.debug("Entering armGiveUpRetry().");
  // A give-up is what makes the setting matter, so this is where the pool
  // starts listening for it to change (#695) — in the process that runs
  // the pools, whatever started them.
  observeGiveUpRetrySetting();
  const state = giveUpState[pool];
  if (stopped || !givenUp[pool] || !state || state.timer || state.probing) {
    log.debug("Leaving armGiveUpRetry(). Not armed.");
    return;
  }
  const delay = giveUpRetryDelay(state.attempt, giveUpRetryBaseMs());
  if (!(delay > 0)) {
    log.debug("Leaving armGiveUpRetry(). Off.");
    return;
  }
  state.at = Date.now() + delay;
  state.delay = delay;
  // WARN, NOT ERROR (#695): the give-up itself was the error, logged where
  // it happened; this is the scheduled recovery from it.
  log.warn(errorCodes.tag('STS-WORKER-0050') +
    'request_pool: the ' + pool + ' pool will try one worker again in ' +
    Math.round(delay / 1000) + 's (workers.giveUpRetryMs, attempt ' +
    (state.attempt + 1) + '). Until one comes up, ' +
    (pool === SURFACE_POOL
      ? 'the hosted surfaces stay on the protocol workers.'
      : 'every request stays in the process that holds the sockets.'));
  state.timer = setTimeout(function () {
    state.timer = null;
    state.at = 0;
    state.delay = 0;
    if (stopped || !givenUp[pool]) {
      return;
    }
    beginGiveUpRetry(pool);
  }, delay);
  if (state.timer.unref) {
    state.timer.unref();
  }
  log.debug("Leaving armGiveUpRetry(). In " + delay + " ms.");
}

/**
 * Applies a change to `workers.giveUpRetryMs` to the pools that have
 * already given up (#695). The setting is `runtime: true`, but it was read
 * only when a give-up armed a wait, so a pool that gave up while it was 0
 * stayed given up whatever it was changed to. Now a positive value arms
 * the wait such a pool lacks, and 0 cancels a wait that has not fired. A
 * wait already armed keeps its length; the next one reads the new value.
 * A try already under way (`probing`) is left to finish.
 */
function applyGiveUpRetrySetting() {
  log.debug("Entering applyGiveUpRetrySetting().");
  const off = !(giveUpRetryBaseMs() > 0);
  Object.keys(giveUpState).forEach(function (pool) {
    const state = giveUpState[pool];
    if (stopped || !givenUp[pool] || !state || state.probing) {
      return;
    }
    if (off && state.timer) {
      clearTimeout(state.timer);
      state.timer = null;
      state.at = 0;
      state.delay = 0;
      log.warn(errorCodes.tag('STS-WORKER-0050') + 'request_pool: the ' +
               pool + ' pool will not try a worker again: ' +
               'workers.giveUpRetryMs is now 0, so it stays given up ' +
               'until this process restarts.');
    } else if (!off) {
      armGiveUpRetry(pool);
    }
  });
  log.debug("Leaving applyGiveUpRetrySetting().");
}

// Asked once, at the first give-up (armGiveUpRetry()).
let giveUpRetryObserved = false;

function observeGiveUpRetrySetting() {
  log.debug("Entering observeGiveUpRetrySetting().");
  if (giveUpRetryObserved || typeof config.onOverridesChanged !==
      'function') {
    log.debug("Leaving observeGiveUpRetrySetting(). Already, or none.");
    return;
  }
  giveUpRetryObserved = true;
  config.onOverridesChanged(function (keys) {
    if ([].concat(keys || []).indexOf('workers.giveUpRetryMs') >= 0) {
      applyGiveUpRetrySetting();
    }
  });
  log.debug("Leaving observeGiveUpRetrySetting().");
}

// The cool-down has elapsed. One worker, and the three-failure bound
// applies to it and to the replacements reap() forks while `probing`.
function beginGiveUpRetry(pool) {
  log.debug("Entering beginGiveUpRetry().");
  const state = giveUpState[pool];
  if (stopped || !givenUp[pool] || !state) {
    log.debug("Leaving beginGiveUpRetry(). No longer given up.");
    return;
  }
  if (!(size(pool) > 0)) {
    log.debug("Leaving beginGiveUpRetry(). The pool is sized at 0.");
    return;
  }
  state.probing = true;
  quickExits[pool] = 0;
  const slot = freeSlot(pool);
  log.info('request_pool: trying one ' + pool + ' worker again after the ' +
           'give-up, in slot ' + slot + '.');
  queueFork(pool, slot);
  log.debug("Leaving beginGiveUpRetry().");
}

// A worker of a given-up pool reported ready. The paths may move, and the
// slots still empty are forked. The cool-down's backoff goes back to the
// setting: this start succeeded.
function recoverFromGiveUp(pool) {
  log.debug("Entering recoverFromGiveUp().");
  if (!givenUp[pool]) {
    log.debug("Leaving recoverFromGiveUp(). Not given up.");
    return;
  }
  givenUp[pool] = false;
  const state = giveUpState[pool];
  state.probing = false;
  state.attempt = 0;
  state.at = 0;
  clearGiveUpRetry(pool);
  const wanted = size(pool);
  const held = workers.filter(function (one) {
    return (one.pool || PROTOCOL_POOL) === pool;
  }).length + queuedForks().filter(function (one) {
    return one.pool === pool;
  }).length;
  let more = 0;
  for (let i = held; i < wanted; i++) {
    queueFork(pool, freeSlot(pool));
    more++;
  }
  log.info('request_pool: a ' + pool + ' worker came up after the pool had ' +
           'given up, so the pool is forking again' +
           (more ? ' (' + more + ' more).' : '.'));
  log.debug("Leaving recoverFromGiveUp().");
}

// A worker that has gone. Unlike the computation pool there is nothing to
// reject: a request in flight is an open socket, and the proxy below fails it
// when the connection drops, with the pid in the sentence.
function reap(entry, code, reason) {
  log.debug('Entering reap(). pid=' + entry.pid);
  workers = workers.filter(function (one) { return one !== entry; });
  workerWritesHeard++;
  // THE CLUSTER RUNS IT WAS RUNNING FAIL NOW (#408), under their own code,
  // rather than waiting out their time limits for an answer nothing will
  // send. Their claims lapse as any run's does.
  failSchedulerRunsOf(entry, code, reason);
  // ITS DIRECTORY CREATE CLAIMS GO BACK NOW (#628): it will never give them
  // back itself, and a name it held would otherwise wait out the claim's
  // lifetime.
  createArbiter().workerExited(entry);
  // AN ADMINISTRATOR ACT IT WAS RUNNING IS KNOWN TO HAVE STOPPED (#2825):
  // its start lives on in this process, so without this the dual-control
  // job read it as running for up to a day. Reached lazily: the module is
  // built by the composition root long before any worker can exit.
  if (entry.threadRun) {
    try {
      require('../admin-core/dual_control').noteThreadGone(entry.threadRun);
    } catch (e) {
      // SAID OUT LOUD: nothing fails, but an act this worker was running
      // falls back to the job's one-day limit, held approved and unaskable
      // until then.
      log.warn(errorCodes.tag('STS-WORKER-0059') + 'request_pool: worker ' +
               entry.pid + ' was reaped but its thread could not be ' +
               'recorded as gone, so a held act it was running is ended ' +
               'only at the one-day limit: ' + ((e && e.message) || e));
    }
  }
  // ITS AGENT GOES WITH IT. The agent holds sockets to a socket PATH that has
  // just stopped being served, and a worker replaced often enough — a crash
  // loop is the case — would otherwise leave one agent per dead worker for
  // the life of the process. `destroy()` closes what is idle; anything still
  // in flight fails through `proxy()`'s error path, which is what it did
  // before this agent existed.
  if (entry.agent && typeof entry.agent.destroy === 'function') {
    entry.agent.destroy();
  }
  const affinity = affinities[entry.pool] || affinities[PROTOCOL_POOL];
  affinity.forEach(function (pid, session) {
    if (pid === entry.pid) {
      affinity.delete(session);
    }
  });
  // ------------------------------------------------------------------------
  // AND ITS TICKETS ARE RELEASED, because nothing will ever confirm them now.
  //
  // A ticket is cleared when the worker that holds it says its flush covered
  // it. A worker that has died says nothing ever again, so every reader whose
  // barrier includes one of its finished tickets would wait the full bound and
  // then give up — a stale read reported as a timeout, for as long as this
  // process runs.
  //
  // **THIS IS A LOSS AND IT IS SAID OUT LOUD.** What those tickets stood for
  // is writes that were ANSWERED and may not have reached the store: the
  // worker died between the response and its flush. Nothing here can recover
  // them — the memory that held them is gone — so the honest thing is to stop
  // blocking readers over it and to log what may have been lost.
  // ------------------------------------------------------------------------
  if (entry.tickets && entry.tickets.size) {
    let answered = 0;
    entry.tickets.forEach(function (t) {
      if (finishedTickets.has(t)) {
        answered += 1;
      }
      outstanding.delete(t);
      finishedTickets.delete(t);
      finishedAt.delete(t);
      forgetTicket(t);
    });
    entry.tickets.clear();
    if (answered) {
      log.warn(errorCodes.tag('STS-WORKER-0021') +
               'request_pool: worker ' + entry.pid + ' died holding ' +
               answered + ' answered request(s) whose flush it had not ' +
               'reported. Those writes may not have reached the store, and ' +
               'no reader is being made to wait for them any longer.');
    }
    releaseTicketWaiters();
  }
  try {
    fs.unlinkSync(entry.socket);
  } catch (e) {
    // The worker unlinks its own on a clean exit; this is for one that was
    // killed. Already gone is the ordinary case.
    log.debug("Caught in reap(): " + ((e && e.message) || e));
  }
  failOperations(entry);
  // `reason` is startThread()'s exit cause (#364): a thread receives no
  // signal, and the one cause it can name is its heap.
  const how = reason === 'ERR_WORKER_OUT_OF_MEMORY'
    ? 'ran out of heap (ERR_WORKER_OUT_OF_MEMORY)'
    : 'exited with code ' + code;
  // WHY IT DIED, WHERE THIS PROCESS CAN TELL (#341): a heap that reached its
  // limit. See exitCause().
  noteExit(entry, code, reason);
  // A FAILED START: a worker that never became ready, however long it took
  // to fail, or one that went within QUICK_EXIT_MS of being forked having
  // served nothing. A worker that was ready resets the count (fork()), so
  // this counts failed starts IN A ROW.
  const shortLived = (Date.now() - entry.startedAt) < QUICK_EXIT_MS &&
                     entry.served === 0;
  const failedStart = !entry.ready || shortLived;
  const pool = entry.pool || PROTOCOL_POOL;
  if (failedStart && !stopped) {
    quickExits[pool]++;
  }
  // CRASHED OR STOPPED (#327): `stop()` sets both `stopped` and `retiring`
  // before its workers go; any other exit is one nobody asked for.
  const h = history[pool] || history[PROTOCOL_POOL];
  if (stopped || entry.retiring) {
    h.stoppedExits++;
  } else {
    h.crashed++;
    if (failedStart) {
      h.failedStarts++;
    }
  }
  if (entry.inFlight) {
    log.warn(errorCodes.tag('STS-WORKER-0022') +
             'request_pool: ' + pool + ' worker ' + entry.pid + ' ' + how +
             ' with ' + entry.inFlight + ' request(s) in flight; each is ' +
             'answered 502.');
  } else {
    log.info('request_pool: ' + pool + ' worker ' + entry.pid + ' ' + how +
             '.');
  }
  if (quickExits[pool] >= QUICK_EXIT_LIMIT && !stopped) {
    const retry = giveUpState[pool];
    if (!givenUp[pool]) {
      givenUp[pool] = true;
      // WHERE THE WORK GOES NOW IS THE ONE THING THE TWO POOLS SAY
      // DIFFERENTLY: the protocol pool's paths come back to this process,
      // which is what workers.requestCount=0 means; the surface pool's go
      // to the protocol pool, which is what workers.surfaceCount=0 means.
      // See poolFor(). The cool-down (#333) does not move them back until
      // a worker reports ready.
      const again = giveUpRetryDelay(0, giveUpRetryBaseMs());
      log.error(errorCodes.tag('STS-WORKER-0023') +
        'request_pool: ' + quickExits[pool] + ' ' + pool + ' workers in a ' +
        'row failed to start (never ready, or gone within ' + QUICK_EXIT_MS +
        'ms without serving anything), so this service has STOPPED FORKING ' +
        'THEM and ' +
        (pool === SURFACE_POOL
          ? 'is sending the hosted surfaces to the protocol workers — which ' +
            'is what workers.surfaceCount=0 means'
          : 'is handling every request in the process that holds the ' +
            'sockets — which is what workers.requestCount=0 means: correct, ' +
            'and on one thread') +
        (again
          ? '. It tries one worker again after a cool-down, and a worker ' +
            'that comes up clears this'
          : '. workers.giveUpRetryMs is 0, so it stays given up until this ' +
            'process restarts') +
        '. A worker that cannot start is usually a CONFIG_FILE it cannot ' +
        'read, a port a protocol module tried to bind, or a machine out of ' +
        'memory; ' + WORKER_MODULE + ' run by hand with a socket path says ' +
        'which.');
      armGiveUpRetry(pool);
    } else if (retry.probing) {
      // THIS ATTEMPT FAILED TOO. The three tries are spent, so the paths
      // stay where the give-up put them and the next wait is longer.
      retry.probing = false;
      retry.attempt++;
      armGiveUpRetry(pool);
    }
  }
  replaceIfWanted(entry);
  log.debug('Leaving reap().');
}

// ---------------------------------------------------------------------------
// WHY A WORKER DIED, WHERE THE FRONT PROCESS CAN TELL (#341, 2026-09-29).
//
// Since #341 every worker has a heap limit, and a worker that reaches it is
// named as such: `STS-WORKER-0046`. Since #364 a worker is a THREAD, and the
// heap is the one way out of memory the front can see: V8 ends a thread
// whose old space reached its `resourceLimits` with ERR_WORKER_OUT_OF_MEMORY
// and the process carries on (startThread() hands that over as the exit's
// cause). Until #364 it was a SIGABRT of a forked process.
//
// **THE KERNEL'S OOM KILLER NO LONGER HAS A WORKER TO NAME.** When the
// workers were processes it could pick one, and a SIGKILL with the cgroup's
// `oom_kill` count risen was `STS-WORKER-0047`. A thread is not a process
// the kernel can choose, so a container at its limit loses the whole
// process, front included, and nothing is left here to log it —
// `STS-WORKER-0047` is retired. The count is still read, for
// `stats().memory.oomKills`.
//
// Each line carries the worker's last memory report, when it sent one, and
// the latest exits are in `stats().memory.exits`.
// ---------------------------------------------------------------------------
const EXITS_KEPT = CommonProperties.EXITS_KEPT;
let recentExits = [];
// The container's OOM-kill count when last read; null until it is read.
let oomSeen = null;
// The counter reap() reads; only tests/process_memory.js replaces it.
let oomCounter = function () {
  log.debug("Entering oomCounter().");
  log.debug("Leaving oomCounter().");
  return processMemory.oomKillCount();
};

/**
 * Classifies a worker's exit. A decision over its argument.
 *
 * @param cause - the exit's cause as startThread() reports it, or null
 * @returns `STS-WORKER-0046` for a heap that reached its limit, or '' when
 *   nothing can be said
 */
function exitCause(cause) {
  log.debug("Entering exitCause().");
  if (cause === 'ERR_WORKER_OUT_OF_MEMORY') {
    log.debug("Leaving exitCause(). The heap.");
    return 'STS-WORKER-0046';
  }
  log.debug("Leaving exitCause(). Nothing to say.");
  return '';
}

// The last figures a worker reported, as a clause for the lines below.
function lastReport(entry) {
  log.debug("Entering lastReport().");
  const m = entry.memory;
  if (!m) {
    log.debug("Leaving lastReport(). None.");
    return ' It had sent no memory report.';
  }
  log.debug("Leaving lastReport().");
  // Its HEAP figures only: a thread's `rssMb` is the whole process's (#364),
  // and would read as what this worker used.
  return ' Its last memory report, ' +
    Math.round((Date.now() - (m.at || Date.now())) / 1000) + 's before: ' +
    'heap ' + m.heapUsedMb + ' of ' + m.heapTotalMb + ' MiB (limit ' +
    m.heapLimitMb + '), external ' + m.externalMb + ' MiB.';
}

function noteExit(entry, code, reason) {
  log.debug("Entering noteExit(). pid=" + entry.pid);
  const cause = exitCause(reason);
  const pool = entry.pool || PROTOCOL_POOL;
  const budget = processMemory.budget();
  if (cause === 'STS-WORKER-0046') {
    log.error(errorCodes.tag(cause) + 'request_pool: ' + pool + ' worker ' +
              entry.pid + ' ran out of heap (ERR_WORKER_OUT_OF_MEMORY): ' +
              'its heap reached its limit' +
              (budget.mb ? ' of ' + budget.mb + ' MiB (' + budget.source + ')'
                         : ', V8\'s own default') + '.' + lastReport(entry));
  }
  recentExits.push({ pid: entry.pid, pool: pool, code: code,
                     reason: reason || null, cause: cause || null,
                     at: Date.now(), memory: entry.memory || null });
  if (recentExits.length > EXITS_KEPT) {
    recentExits = recentExits.slice(-EXITS_KEPT);
  }
  log.debug("Leaving noteExit().");
}

// For tests/process_memory.js only: the OOM-kill counter reap() reads.
/**
 * Sets the OOM-kill counter reap() reads; for tests. Nothing restores the
 * real one.
 *
 * @param fn - answers the count, or null
 */
function useOomCounter(fn) {
  log.debug("Entering useOomCounter().");
  oomCounter = fn || function () {
    return processMemory.oomKillCount();
  };
  oomSeen = oomCounter();
  log.debug("Leaving useOomCounter().");
}

// ---------------------------------------------------------------------------
// A WORKER THAT DIES IS REPLACED (2026-09-26).
//
// Until this date the pool was forked once, in start(), and a worker that
// exited — a crash, the kernel's OOM killer, a SIGKILL from anybody — was
// reaped and never replaced: the pool ran a worker short for the life of the
// process, and when the last one went, every request was handled on the
// front process's one thread. rcbj met it more than once. reap() now asks
// this, and forks one worker into the dead one's place.
//
// **THE SAME POOL AND THE SAME SLOT.** The slot is what the persistence
// origin is named after (`adoptOrigin()` in persistence_postgres.js), so the
// replacement takes over what its predecessor wrote under that origin. The
// predecessor's claim on it lapses on its own — a dead process renews
// nothing — and adoptOrigin() waits that out (ORIGIN_WAIT_MS in
// persistence.js, inside the worker's own start timeout); a claim somebody
// still holds leaves the replacement on a random origin, and it says so.
//
// **NOT WHILE STOPPING, NOT AFTER GIVING UP, AND NEVER PAST THE CONFIGURED
// SIZE.** stop() sets `stopped` before its workers exit, so a drain forks
// nothing. A pool that has given up (QUICK_EXIT_LIMIT failed starts in a row)
// does not keep forking — a worker that cannot start is a configuration or a
// machine out of memory, and forking it for ever would turn a slow service
// into one that does nothing but fork. It tries again after a cool-down
// (#333, `armGiveUpRetry()`), and only that try (`probing`) may replace a
// worker while the pool is still given up. And a pool already holding
// `size()` workers forks nothing, whatever died.
//
// A decision over its arguments, exported for tests/request_worker_
// replacement.js; `state` defaults to this module's own.
// ---------------------------------------------------------------------------
/**
 * Decides whether a dead worker is replaced, and in which slot.
 *
 * Not while stopping, not after the pool gave up (unless that give-up is
 * in its cool-down try), and never past the configured size.
 * @param dead - the dead worker's entry
 * @param live - the worker table
 * @param state - optional overrides `{ stopped, givenUp, probing, wanted }`,
 *   for tests
 * @returns `{ replace, pool, slot }`, or `{ replace: false, pool, why }`
 */
function replacementFor(dead, live, state) {
  log.debug("Entering replacementFor().");
  const pool = (dead && dead.pool) || PROTOCOL_POOL;
  const s = state || {};
  const isStopped = s.stopped === undefined ? stopped : s.stopped;
  const hasGivenUp = s.givenUp === undefined ? givenUp[pool] : s.givenUp;
  const probing = s.probing === undefined ? giveUpState[pool].probing
                                         : s.probing;
  const wanted = s.wanted === undefined ? size(pool) : s.wanted;
  if (isStopped) {
    log.debug("Leaving replacementFor(). Stopping.");
    return { replace: false, pool: pool, why: 'the pool is stopping' };
  }
  if (hasGivenUp && !probing) {
    log.debug("Leaving replacementFor(). Given up.");
    return { replace: false, pool: pool,
             why: 'the ' + pool + ' pool has given up on its workers' };
  }
  const held = (live || []).filter(function (one) {
    return one !== dead && (one.pool || PROTOCOL_POOL) === pool;
  });
  if (held.length >= wanted) {
    log.debug("Leaving replacementFor(). Full.");
    return { replace: false, pool: pool,
             why: 'the ' + pool + ' pool already holds ' + held.length +
                  ' of ' + wanted + ' worker(s)' };
  }
  const taken = held.map(function (one) { return one.slot; });
  let slot = (dead && typeof dead.slot === 'number' &&
              taken.indexOf(dead.slot) < 0) ? dead.slot : null;
  for (let i = 0; slot === null && i < wanted; i++) {
    if (taken.indexOf(i) < 0) {
      slot = i;
    }
  }
  log.debug("Leaving replacementFor(). Slot " + slot + ".");
  return { replace: true, pool: pool, slot: slot };
}

// For tests/request_worker_replacement.js only: fork a stub in place of
// request_worker.js. reset() restores the real module.
/**
 * Sets the module a forked worker runs; for tests only.
 *
 * @param modulePath - the module, or nothing for the real worker
 */
function useWorkerModule(modulePath) {
  log.debug("Entering useWorkerModule().");
  workerModule = modulePath || WORKER_MODULE;
  log.debug("Leaving useWorkerModule().");
}

// A copy of the worker table, for the same test.
/**
 * Returns a copy of the worker table; for tests.
 *
 * @returns the entries
 */
function workerTable() {
  log.debug("Entering workerTable().");
  log.debug("Leaving workerTable().");
  return workers.slice();
}

// A REPLACEMENT GOES THROUGH THE START GATE (#342), like every fork after
// start(). A crash that takes several workers at once — the kernel's OOM
// killer does exactly that — would otherwise fork all their replacements at
// once, and those restores would repeat the memory peak that killed them. The
// forks still waiting are counted as held, so that two deaths close together
// cannot queue more workers than the pool's size or hand out one slot twice.
/**
 * Queues a replacement for a dead worker, when `replacementFor()` says so.
 *
 * @param dead - the dead worker's entry
 * @returns a promise of the replacement's settled entry, or null when none
 *   is queued
 */
function replaceIfWanted(dead) {
  log.debug("Entering replaceIfWanted().");
  const plan = replacementFor(dead, workers.concat(queuedForks()));
  if (!plan.replace) {
    log.info('request_pool: ' + plan.pool + ' worker ' + dead.pid +
             ' is not replaced: ' + plan.why + '.');
    log.debug("Leaving replaceIfWanted(). Not replaced.");
    return null;
  }
  replaced[plan.pool]++;
  log.warn(errorCodes.tag('STS-WORKER-0043') +
           'request_pool: forking a replacement for ' + plan.pool +
           ' worker ' + dead.pid + ' in slot ' + plan.slot + ' (' +
           replaced[plan.pool] + ' replaced in this pool so far)' +
           (startsInFlight >= startConcurrency()
             ? ', once the ' + startsInFlight + ' worker(s) starting now ' +
               'have settled'
             : '') + '.');
  const next = queueFork(plan.pool, plan.slot);
  log.debug("Leaving replaceIfWanted().");
  return next;
}

// ---------------------------------------------------------------------------
// WORKERS START ONE AT A TIME (#342, 2026-09-29).
//
// A request worker's start restores the WHOLE store into its own heap: the
// directory, the realms and their keys, the minted rows, and the transient
// arrays the restore builds on the way. start() used to fork every worker in
// the same instant, so the node's memory peaked at N restores running at once
// on top of the front process. On testidp's node-a on 2026-09-28 at
// 20:32 UTC, a new task's surface worker and all three protocol workers were
// SIGKILLed within three seconds of each other, twice. That was the Fargate
// task's memory limit, and it was reached only while they were starting.
//
// So every fork after start() goes through this gate, replacements included.
// At most `workers.startConcurrency` workers are between their fork and
// their first answer (1 until #639; the default is now the automatic width
// below, which starts the first alone). The next one is forked when one of
// those settles: it reported ready, it reported that it could not start, its
// channel failed, or it exited. That is `entry.settled`, which fork() already
// resolves in each of those cases.
//
// **ONE COUNT FOR BOTH POOLS, NOT ONE PER POOL.** What this gate limits is the
// memory of the NODE, and a surface worker's start costs the same as a
// protocol worker's: the same stack, and the same restore of the same store.
// A count per pool would still allow two restores at once with the default
// of 1, and the node that died had both pools starting together.
//
// **AND THE LISTENER DOES NOT WAIT FOR ALL OF THEM.** server.js binds when
// start() resolves. start() used to resolve when every worker had settled,
// which with serial forks would be the SUM of the starts: about 4 × 68 s on
// testidp. It now resolves once the FIRST worker of each configured pool has
// settled. The queue is interleaved (protocol 0, surfaces 0, protocol 1, and
// so on) so that both pools have a worker as early as possible. The rest come
// up behind a listener that is already answering, and routing sends requests
// to whichever workers are ready (readyWorkers()), which it has always done
// for a replacement. STS-WORKER-0025 and 0026 are still decided over the
// whole initial set, when its last member settles.
//
// **THE START TIMEOUT IS EACH WORKER'S OWN.** `request_worker.ts` arms it in
// the child after `begin`, so it runs from that worker's own fork and never
// from the pool's. A worker queued behind three others does not use up its
// time while it waits.
//
// A queued fork is dropped when the pool is stopping or its pool has given
// up. By then, forking it would be the fork loop that give-up exists to
// prevent.
// ---------------------------------------------------------------------------
let forkQueue = [];
let startsInFlight = 0;

// ---------------------------------------------------------------------------
// AS MANY AT ONCE AS THE NODE'S MEMORY HOLDS (#639, 2026-10-15).
//
// The gate's reason is memory, and since #613, #617 and #638 a start no
// longer restores the store into the worker's heap: it reads its RESIDENT
// entries and its minted rows (about 1,200 and 11,700 on the 50.2M-entry
// stack), and asks the store for the rest when it is asked. At one at a time
// six workers took 17 of that stack's 23 seconds to all serve, each about
// 2.9 s of which nothing depended on the one before. So the default,
// `workers.startConcurrency` 0, is no longer a guess:
//
//   * **THE FIRST START IS MEASURED.** It goes alone, as it always did (the
//     listener waits for it), and what it added to the PROCESS's resident set
//     — every worker is a thread of it — between its fork and its settling is
//     what one start costs, floored at MIN_START_BYTES.
//   * **THE REST GO AS MANY AT ONCE AS THE ROOM LEFT HOLDS**, each priced at
//     one and a half measured starts for the garbage a start makes and drops:
//     the room is the container's limit (`process_memory.ts`'s budget, the
//     cgroup's or the ECS task's) less what the process holds now and less a
//     reserve of 15% and at least 256 MiB, or, with no limit visible,
//     `process.availableMemory()` less the same reserve. Never fewer than
//     one, never more than START_WIDTH_MAX. Asked again whenever a fork is
//     due, so a node that has filled up narrows the gate itself.
//
// The steady state is the same either way: every worker ends up holding what
// it holds. What the width decides is how many starts' TRANSIENT memory is
// in the air at once, which is #342's failure, and the room is measured
// rather than assumed. A positive setting is a fixed width, as before.
// ---------------------------------------------------------------------------
const MIN_START_BYTES = CommonProperties.MIN_START_BYTES;
const START_WIDTH_MAX = CommonProperties.START_WIDTH_MAX;
const MIB = 1024 * 1024;
// What the first start under the automatic width cost, once measured.
let measuredStartBytes = 0;
// The resident set at the measured start's fork, while it is starting.
let measuringFrom = 0;

/**
 * How many starts fit at once in the room a node has: a decision over its
 * arguments.
 *
 * @param m - `perStartBytes` (what one start added), `limitBytes` (the
 *   container's limit, or 0/null for none), `rssBytes` (the process's
 *   resident set now) and `availableBytes` (`process.availableMemory()`)
 * @returns the width, between 1 and START_WIDTH_MAX
 */
function startWidthFor(m) {
  log.debug("Entering startWidthFor().");
  const per = Math.max(Number(m.perStartBytes) || 0, MIN_START_BYTES) * 1.5;
  const limit = Number(m.limitBytes) || 0;
  const reserve = Math.max(0.15 * (limit || Number(m.availableBytes) || 0),
                           256 * MIB);
  const room = limit > 0
    ? limit - (Number(m.rssBytes) || 0) - reserve
    : (Number(m.availableBytes) || 0) - reserve;
  const width = Math.floor(room / per);
  log.debug("Leaving startWidthFor(). " + width);
  return Math.max(1, Math.min(START_WIDTH_MAX, width));
}

// The automatic width now: one until the first start is measured, then what
// the room holds.
function automaticWidth() {
  log.debug("Entering automaticWidth().");
  if (!measuredStartBytes) {
    log.debug("Leaving automaticWidth(). The first start goes alone.");
    return 1;
  }
  let limit = 0;
  try {
    limit = Number(processMemory.budget().limitBytes) || 0;
  } catch (e) {
    log.debug("Caught in automaticWidth(): " + ((e && e.message) || e));
    // No budget could be derived: the available memory decides.
    limit = 0;
  }
  const available = typeof process.availableMemory === 'function'
    ? process.availableMemory() : os.freemem();
  log.debug("Leaving automaticWidth().");
  return startWidthFor({ perStartBytes: measuredStartBytes,
                         limitBytes: limit,
                         rssBytes: process.memoryUsage().rss,
                         availableBytes: available });
}

/**
 * Reads `workers.startConcurrency`: how many workers of both pools may be
 * starting at once. 0 (the default) is the automatic width above.
 *
 * @returns the count, at least 1; 1 with no configuration
 */
function startConcurrency() {
  log.debug("Entering startConcurrency().");
  let n = 1;
  try {
    n = parseInt(config.value('workers.startConcurrency'), 10);
  } catch (e) {
    log.debug("Caught in startConcurrency(): " + ((e && e.message) || e));
    // No configuration at all (an in-process test): one at a time, which is
    // the conservative answer.
    n = 1;
  }
  if (n === 0) {
    log.debug("Leaving startConcurrency(). Automatic.");
    return automaticWidth();
  }
  log.debug("Leaving startConcurrency().");
  return n >= 1 ? n : 1;
}

// Whether the width is the automatic one (the setting at 0).
function automaticStarts() {
  log.debug("Entering automaticStarts().");
  let n = 1;
  try {
    n = parseInt(config.value('workers.startConcurrency'), 10);
  } catch (e) {
    log.debug("Caught in automaticStarts(): " + ((e && e.message) || e));
    // No configuration: the fixed width of one.
    n = 1;
  }
  log.debug("Leaving automaticStarts().");
  return n === 0;
}

// The forks still waiting, as `{ pool, slot }`, for replacementFor()'s count.
function queuedForks() {
  log.debug("Entering queuedForks().");
  log.debug("Leaving queuedForks().");
  return forkQueue.map(function (one) {
    return { pool: one.pool, slot: one.slot, queued: true };
  });
}

/**
 * Queues one worker's fork behind the start gate.
 *
 * @param pool - the pool name; the protocol pool unless `SURFACE_POOL`
 * @param slot - the worker's position in its pool
 * @returns a promise of the worker's entry once it is ready, or null when
 *   it failed to start or was never forked
 */
function queueFork(pool, slot) {
  log.debug("Entering queueFork(). pool=" + pool + " slot=" + slot);
  const which = pool === SURFACE_POOL ? SURFACE_POOL : PROTOCOL_POOL;
  const settled = new Promise(function (resolve) {
    forkQueue.push({ pool: which, slot: slot, resolve: resolve });
  });
  pumpForks();
  log.debug("Leaving queueFork().");
  return settled;
}

// Forks from the front of the queue while fewer than startConcurrency() are
// starting. Called when a fork is queued and whenever one settles.
function pumpForks() {
  log.debug("Entering pumpForks().");
  while (forkQueue.length && startsInFlight < startConcurrency()) {
    const next = forkQueue.shift();
    // A GIVE-UP'S OWN TRY IS FORKED (#333). Every other queued fork is
    // dropped, so a cool-down cannot drain into a fork storm of whatever
    // was still waiting from the failed start.
    if (stopped || (givenUp[next.pool] && !giveUpState[next.pool].probing)) {
      log.info('request_pool: a queued ' + next.pool + ' worker (slot ' +
               next.slot + ') is not forked: ' +
               (stopped ? 'the pool is stopping'
                        : 'the ' + next.pool + ' pool has given up on its ' +
                          'workers') + '.');
      next.resolve(null);
      continue;
    }
    let entry;
    try {
      entry = fork(next.pool, next.slot);
    } catch (e) {
      log.error(errorCodes.tag('STS-WORKER-0045') +
                'request_pool: could not fork a ' + next.pool + ' worker ' +
                '(slot ' + next.slot + '): ' + ((e && e.message) || e) +
                '. Moving on to the next one queued.');
      next.resolve(null);
      continue;
    }
    startsInFlight++;
    // THE START THAT IS MEASURED (#639): the first under the automatic
    // width, alone by construction (the width is 1 until it is measured).
    const measuring = automaticStarts() && !measuredStartBytes &&
      !measuringFrom && startsInFlight === 1;
    if (measuring) {
      measuringFrom = process.memoryUsage().rss;
    }
    log.info('request_pool: ' + next.pool + ' worker ' + entry.pid +
             ' (slot ' + next.slot + ') forked; ' + startsInFlight +
             ' starting, ' + forkQueue.length + ' queued behind it.');
    entry.settled.then(function (settled) {
      startsInFlight = Math.max(0, startsInFlight - 1);
      if (measuring) {
        const grew = process.memoryUsage().rss - measuringFrom;
        measuringFrom = 0;
        if (settled) {
          measuredStartBytes = Math.max(grew, MIN_START_BYTES);
          log.info('request_pool: a worker\'s start added ' +
                   Math.round(grew / MIB) + ' MiB to this process; the ' +
                   'rest start ' + startConcurrency() + ' at a time ' +
                   '(workers.startConcurrency 0: as many as the node\'s ' +
                   'memory holds, #639).');
        }
      }
      next.resolve(settled);
      pumpForks();
    });
  }
  log.debug("Leaving pumpForks().");
}

// Drops every queued fork, for stop() and reset().
function dropQueuedForks() {
  log.debug("Entering dropQueuedForks().");
  const dropped = forkQueue;
  forkQueue = [];
  dropped.forEach(function (one) {
    one.resolve(null);
  });
  log.debug("Leaving dropQueuedForks(). " + dropped.length + " dropped.");
}

// The ready workers of ONE pool — the protocol pool when none is named. Every
// ROUTING decision goes through here; the broadcasts above walk `workers`
// whole, because agreement is between processes and not between pools.
function readyWorkers(pool) {
  log.debug("Entering readyWorkers().");
  const which = pool || PROTOCOL_POOL;
  log.debug("Leaving readyWorkers().");
  return workers.filter(function (one) {
    return one.ready && !one.retiring && (one.pool || PROTOCOL_POOL) === which;
  });
}

// Fewest in flight, then least served — the same two-part rule the computation
// pool uses, and for the same reason: the first keeps a slow request from being
// queued behind another, and the second stops a burst landing on whichever
// child was forked first.
// `among`, when given, narrows the choice to those workers — the batch lane.
/**
 * Picks the ready worker with the fewest requests in flight, then the
 * fewest served.
 *
 * @param pool - the pool name
 * @param among - optional; the workers to choose from, such as the batch lane
 * @returns the worker's entry, or null when none is ready
 */
function leastLoaded(pool, among) {
  log.debug("Entering leastLoaded().");
  const live = among || readyWorkers(pool);
  if (!live.length) {
    log.debug("Leaving leastLoaded().");
    return null;
  }
  const chosen = live.slice().sort(function (a, b) {
    if (a.inFlight !== b.inFlight) {
      return a.inFlight - b.inFlight;
    }
    return a.served - b.served;
  })[0];
  // THE LOAD VECTOR, not just the answer. A pool that is routing badly looks
  // exactly like a pool that is routing well from the outside — every request
  // is answered correctly either way — so the numbers the decision was made on
  // are logged beside the decision. This is the line that found the fanout
  // sending everything to one worker.
  //
  // Built only when it will be written (#627): this runs for every request
  // and operation the pool routes.
  if (log.debug()) {
    log.debug('leastLoaded(): ' + live.map(function (one) {
      return one.pid + '(' + one.inFlight + '/' + one.served + ')';
    }).join(' ') + ' -> ' + (chosen ? chosen.pid : '(none)'));
  }
  log.debug("Leaving leastLoaded().");
  return chosen;
}

// ---------------------------------------------------------------------------
// WHAT A REQUEST IS STUCK TO, AND IT IS NOT ONLY THE COOKIE.
//
// The session cookie is the obvious key and it is not enough, because **the
// requests that most need affinity are the ones made before there is a session
// at all.** A browser sign-on is a chain of hops that carries its state in the
// URL: `/oauth2/authorize` mints a PENDING AUTHENTICATION RECORD and redirects
// to `/authn/login?authn_id=…`; the consent screen carries a consent id; the
// device flow carries a `device_code`; SAML's Browser/Artifact profile carries
// an `artifact` that the service provider resolves over SOAP. Every one of
// those names a record that lives in the memory of the worker that made it, and
// a second hop routed anywhere else finds nothing.
//
// So the key is the first of these the request carries, in this order. The
// cookie comes first because a request that has both is a browser that is
// already signed in, and the session outlives the flow.
//
// A request carrying NONE of them has nothing to be stuck to yet — the first
// hop of a flow, or a fresh browser — so it fans out, and `learn()` below binds
// whatever that worker mints.
// ---------------------------------------------------------------------------
// THE REAL SPELLINGS, taken from the handlers rather than guessed. The first
// version of this list said `authn_id` and `consent_id`, which are what the
// POST BODIES carry; the redirects carry `authn` and `consent`, so not one key
// was ever extracted and every browser flow fanned out. It was found by
// driving an authorization code flow and reading the Location header.
const FLOW_PARAMS = ['authn', 'consent', 'device_code', 'SAMLart'];

// ---------------------------------------------------------------------------
// THE POOL'S OWN ROUTING COOKIE, WHICH IS WHAT ACTUALLY HOLDS A BROWSER FLOW
// TOGETHER.
//
// Reading flow identifiers out of the URL is necessary and NOT sufficient, and
// the reason is structural rather than a matter of getting the list right: the
// hop that most needs affinity is the FORM POST, and a form post carries its
// identifier in the BODY. The front process does not parse bodies — it pipes
// them, which is the whole reason a dispatched request costs it nothing — so
// the identifier that would pin `/authn/login` is precisely the one it cannot
// see. Enumerating parameter names could never have fixed that.
//
// So the pool sets a cookie of its own on the first dispatched answer to a
// browser that has none, and routes by it afterwards. It is the sticky-session
// cookie every load balancer has, for the same reason every load balancer has
// one, and it has three properties worth stating:
//
//   * **It is opaque and it is not a credential.** It names a worker and
//     nothing else. Anybody may forge one, and the worst they achieve is
//     choosing which worker answers them — which the pool would otherwise
//     choose by load. Nothing is authorized by it.
//   * **It is invisible to the application.** It is added to the response here
//     and stripped from the request before the worker sees it, so no handler
//     can come to depend on it and it cannot collide with an application
//     cookie.
//   * **It survives a worker's death.** The value names a worker that may be
//     gone; `workerFor()` then picks a live one and re-binds, which is the same
//     recovery every other affinity key gets.
// ---------------------------------------------------------------------------
/**
 * The protocol pool's routing cookie: names a worker, not a credential.
 */
const POOL_COOKIE = 'sts_pool';

// AND THE SURFACE POOL'S, a second name for the reason the two-pools block at
// the top of the worker table gives: a value can name a worker in one pool
// only. The protocol pool keeps the old name, so every browser and every
// back channel that already carries `sts_pool` means what it meant.
//
// `tests/protocol/sts_metadata_anonymous.js` reads POOL_COOKIE's spelling out
// of this file to exempt it on metadata documents; this one needs no such
// exemption, because no metadata document is under a surface prefix.
/**
 * The surface pool's routing cookie.
 */
const SURFACE_POOL_COOKIE = 'sts_pool_surfaces';

function poolCookieFor(pool) {
  log.debug("Entering poolCookieFor().");
  log.debug("Leaving poolCookieFor().");
  return pool === SURFACE_POOL ? SURFACE_POOL_COOKIE : POOL_COOKIE;
}

// ---------------------------------------------------------------------------
// A WRITE TO ONE RESOURCE GOES TO ONE WORKER, EVEN ON A FANOUT PATH
// (2026-09-08).
//
// Fanning out is right for a surface whose every request carries its own
// credential and names its own target — `/scim`, `/xacml` and `/admin-api` all
// do. It is NOT right for two writes to the SAME resource, because several of
// those are READ-MODIFY-WRITE: `PATCH /scim/v2/Groups/{id}` reads the group,
// appends a member and writes the whole entry back. Two of those on two workers
// and one member is lost — the second read precedes the first write, and no
// read barrier can help, because the barrier releases a reader that is current
// and both of these are.
//
// It is not hypothetical. A 5,000-membership SCIM bulk load left two groups
// holding 99 of their 100 members, with NO dangling references: the members
// named entries that exist, there were simply fewer of them than were written.
// That is the signature of a lost update rather than a stale read, and it is
// why this is keyed on the resource rather than fixed by waiting longer.
//
// **ONLY WHEN THE PATH NAMES ONE RESOURCE, AND ONLY FOR A WRITE.** Keying every
// fanout write on its path would put every `POST /scim/v2/Users` — a create,
// which names no resource — on a single worker and serialise the whole load
// through it. A collection is fanned out as before; an individual resource is
// pinned by its own identity, which spreads across workers by resource and
// costs nothing.
//
// Reads are untouched: a read that must see a write is what the barrier is for,
// and this is about two writers rather than a writer and a reader.
// ---------------------------------------------------------------------------
const RESOURCE_PATHS = [
  // `/scim/v2/<Type>/<id>` — RFC 7644's resource shape, and the only one in
  // this service whose writes are read-modify-write over a whole entry.
  //
  // THE REALM PREFIX IS OPTIONAL AND MATTERS: this runs on `req.originalUrl`,
  // which app.js deliberately leaves un-stripped, so a realm-scoped SCIM call
  // arrives as `/realm/<id>/scim/v2/Groups/<id>`. Anchoring at `/scim` alone
  // would have matched only the default realm and left every realm racing —
  // which is where the bulk-load jobs run.
  /^(?:\/realm\/[^/]+)?\/scim\/v2\/[A-Za-z]+\/([^/?#]+)/
];

// ---------------------------------------------------------------------------
// A CREDENTIAL IS AN AFFINITY KEY (2026-09-08).
//
// `/scim`, `/xacml` and `/admin-api` fan out because each request carries its
// own credential and names its own target — nothing about them needs the
// previous request's worker. That is true, and it is not the same as saying
// they should be SPREAD: a client that writes and then writes again pays a full
// commit round trip per request when consecutive calls land on different
// workers, because each has to wait for the last one to reach the store.
//
// Measured on SCIM creates, sequential, as a provisioning client actually
// behaves: 16.2ms each with the barrier, 5.1ms with it off. Nearly all of that
// gap is one client waiting for its own previous write — and it disappears if
// the client keeps landing on the worker that already holds it.
//
// So a fanout request with a credential is keyed on THAT, and one without is
// spread as before. It is still only a locality measure: correctness for
// everybody else is unchanged, because a reader on another worker still waits
// for this one's tickets in the ordinary way.
//
// The header is hashed rather than used raw so that a routing key can never be
// a password sitting in a Map — `affinity` is dumped by nothing today, and
// that is not a reason to put a Basic credential in it.
// ---------------------------------------------------------------------------
function credentialKeyOf(req) {
  log.debug("Entering credentialKeyOf().");
  const said = req.headers && req.headers.authorization;
  if (!said) {
    log.debug("Leaving credentialKeyOf().");
    return '';
  }
  log.debug("Leaving credentialKeyOf().");
  return 'c:' + stsCrypto.digest('sha256', String(said), 'base64url')
    .slice(0, 22);
}

// THE READS WHOSE ANSWERS ARE KEPT PER PROCESS, by path, realm prefix and
// all (`/realm/acme/admin-api/users` is that realm's own population).
const KEPT_READ_PATHS = [/(?:^|\/)admin-api\/users$/,
                         /(?:^|\/)admin-api\/mfa$/,
                         /(?:^|\/)admin-api\/status$/];

/**
 * The affinity key of a read whose answer a worker keeps, or ''.
 *
 * @param path - the request path, without its query
 * @returns `k:<path>`, or `''`
 */
function keptReadKeyOf(path) {
  log.debug("Entering keptReadKeyOf().");
  const text = String(path || '');
  for (let i = 0; i < KEPT_READ_PATHS.length; i++) {
    if (KEPT_READ_PATHS[i].test(text)) {
      log.debug("Leaving keptReadKeyOf(). Kept.");
      return 'k:' + text;
    }
  }
  log.debug("Leaving keptReadKeyOf().");
  return '';
}

/**
 * Returns the affinity key for a fanout request: the resource for a write
 * that names one, else a digest of the credential.
 *
 * @param req - the request
 * @param url - the request URL
 * @returns `r:<path>`, `c:<digest>`, or `''` when there is neither
 */
function mutationKeyOf(req, url) {
  log.debug("Entering mutationKeyOf().");
  const path = String(url || '').split('?')[0];
  if (!mayWrite(req.method)) {
    // A READ WHOSE ANSWER A WORKER KEEPS (2026-10-21) goes to the worker
    // keeping it, whoever asks: `/admin-api/users`' population and
    // `/admin-api/status`' totals are built per process (25 s and 20 s on
    // 8081) and kept there, so a console whose token was renewed — a new
    // credential key, maybe a new worker — waited for a second build.
    const kept = keptReadKeyOf(path);
    if (kept) {
      log.debug("Leaving mutationKeyOf(). Kept answer.");
      return kept;
    }
    log.debug("Leaving mutationKeyOf().");
    return credentialKeyOf(req);
  }
  for (let i = 0; i < RESOURCE_PATHS.length; i++) {
    const found = RESOURCE_PATHS[i].exec(path);
    if (found) {
      log.debug("Leaving mutationKeyOf().");
      return 'r:' + found[0];
    }
  }
  log.debug("Leaving mutationKeyOf().");
  return credentialKeyOf(req);
}

// `pool` decides which routing cookie is read — see SURFACE_POOL_COOKIE — and
// defaults to the protocol pool. Everything else about the key is the same in
// both pools: the session cookies are the browser's, and which pool holds a
// binding for them is a question for that pool's map.
// ---------------------------------------------------------------------------
// A SESSION COOKIE IS `<sid>.<handle>` SINCE 2026-09-14, AND AFFINITY IS BOUND
// TO THE SID.
//
// The handle ROTATES — on every re-authentication, and when an arrival session
// becomes a sign-in (`authn/authn.ts`, `mintSessionHandle()`) — and the sid
// does not. Binding `s:<whole value>` would add a binding per rotation and
// leave the old one pointing at a worker for a value no browser will present
// again. The sid is also what the worker's store is keyed by, so it names the
// same thing the binding is about. A value with no dot (an old cookie, or a
// test's) is taken whole, which is what this did before.
// ---------------------------------------------------------------------------
function sidOfCookieValue(value) {
  log.debug("Entering sidOfCookieValue().");
  const text = String(value || '');
  const dot = text.indexOf('.');
  log.debug("Leaving sidOfCookieValue().");
  return dot > 0 ? text.slice(0, dot) : text;
}

/**
 * Returns what a request is stuck to in a pool: its routing cookie, a
 * session cookie's sid, or the flow it carries in the URL.
 *
 * @param req - the request
 * @param pool - the pool, which decides the routing cookie read
 * @returns the key, or `''` when there is none
 */
function affinityKeyOf(req, pool) {
  log.debug("Entering affinityKeyOf().");
  const POOL_COOKIE = poolCookieFor(pool);
  const header = req.headers && req.headers.cookie;
  if (header) {
    const parts = String(header).split(';');
    let pooled = '';
    let session = '';
    let rp = '';
    for (let i = 0; i < parts.length; i++) {
      const bit = parts[i].trim();
      if (bit.indexOf(SESSION_COOKIE + '=') === 0) {
        session = sidOfCookieValue(bit.slice(SESSION_COOKIE.length + 1));
      }
      const named = sessionCookieName(bit);
      if (named && named !== SESSION_COOKIE && !rp) {
        rp = sidOfCookieValue(bit.slice(named.length + 1));
      }
      if (bit.indexOf(POOL_COOKIE + '=') === 0) {
        pooled = bit.slice(POOL_COOKIE.length + 1);
      }
    }
    // THE SIGN-ON SESSION FIRST, and it resolves by LOOKUP rather than by
    // hashing: `learn()` binds `s:<id>` to the worker whose answer set that
    // cookie, so this key names the worker that actually holds the session.
    // The pin is the fallback for a browser whose binding this process has
    // lost — a worker that died, or a pool that restarted.
    if (session) {
      log.debug("Leaving affinityKeyOf().");
      return 's:' + session;
    }
    // THE RELYING-PARTY SESSION SECOND. It is bound the same way — `learn()`
    // remembers whichever of the three cookies an answer set — so this is a
    // lookup and not a hash. It ranks BELOW the sign-on session because a
    // browser holding both is one browser, and the sign-on session is the one
    // the other one dies with.
    if (rp) {
      log.debug("Leaving affinityKeyOf().");
      return 's:' + rp;
    }
    if (pooled) {
      log.debug("Leaving affinityKeyOf().");
      return 'p:' + pooled;
    }
  }
  const url = String(req.originalUrl || req.url || '');
  const q = url.indexOf('?');
  if (q < 0) {
    log.debug("Leaving affinityKeyOf().");
    return '';
  }
  const query = url.slice(q + 1);
  for (let i = 0; i < FLOW_PARAMS.length; i++) {
    const found = flowParam(query, FLOW_PARAMS[i]);
    if (found) {
      log.debug("Leaving affinityKeyOf().");
      return FLOW_PARAMS[i] + ':' + found;
    }
  }
  log.debug("Leaving affinityKeyOf().");
  return '';
}

// One query parameter, without building a URL object. This runs on every
// dispatched request and the whole value of this file is that the front process
// does as little as possible per request.
function flowParam(query, name) {
  log.debug("Entering flowParam().");
  const parts = String(query || '').split('&');
  for (let i = 0; i < parts.length; i++) {
    const bit = parts[i];
    if (bit.indexOf(name + '=') === 0) {
      const raw = bit.slice(name.length + 1);
      try {
        log.debug("Leaving flowParam().");
        return decodeURIComponent(raw);
      } catch (e) {
        log.debug("Caught in flowParam(): " + ((e && e.message) || e));
        log.debug("Leaving flowParam().");
        // A value that is not valid percent-encoding. Used as it arrived: this
        // is a routing key and never a credential, so the only thing that
        // matters is that the same string maps to the same worker.
        return raw;
      }
    }
  }
  log.debug("Leaving flowParam().");
  return '';
}

// ---------------------------------------------------------------------------
// LEARNING THE AFFINITY FROM THE ANSWER, WHICH IS THE HALF THAT MAKES IT WORK.
//
// Reading the key off the REQUEST is only half of it, and on its own it fails
// on the very first hop of every flow: `/oauth2/authorize` arrives with no
// cookie and no flow id, fans out to worker X, and X mints a session and a
// pending record IN ITS OWN MEMORY. The next request carries the cookie, finds
// nothing in the affinity map, and is routed to the least-loaded worker — which
// is not X, and the session does not exist there.
//
// So the answer is read on its way past: a `Set-Cookie` for the session, and a
// `Location` carrying one of the flow parameters. Whatever the worker minted is
// bound to that worker before the client ever presents it back.
//
// It reads two headers and nothing else. The BODY is never inspected — that
// would mean buffering a response the front process is otherwise only piping,
// which is the one thing this file exists not to do.
// ---------------------------------------------------------------------------
function learn(entry, answer) {
  log.debug('Entering learn(). pid=' + entry.pid);
  const setCookie = answer.headers && answer.headers['set-cookie'];
  if (setCookie) {
    const list = Array.isArray(setCookie) ? setCookie : [setCookie];
    for (let i = 0; i < list.length; i++) {
      const bit = String(list[i]).split(';')[0].trim();
      // ALL THREE SESSION COOKIES, under ONE key space. A relying-party session
      // id and a sign-on session id are both ids of rows in `authn.js`'s single
      // session map (rule 3m), so `s:` is the right prefix for both and there
      // is no second namespace to keep in step.
      const named = sessionCookieName(bit);
      if (named) {
        const value = sidOfCookieValue(bit.slice(named.length + 1));
        // An EMPTY value is a sign-out clearing the cookie, not a new session.
        // Binding it would map the empty key to a worker and pin every future
        // signed-out request to it.
        if (value) {
          remember('s:' + value, entry);
        }
      }
    }
  }
  const location = answer.headers && answer.headers.location;
  if (location) {
    const q = String(location).indexOf('?');
    if (q >= 0) {
      const query = String(location).slice(q + 1);
      for (let i = 0; i < FLOW_PARAMS.length; i++) {
        const found = flowParam(query, FLOW_PARAMS[i]);
        if (found) {
          remember(FLOW_PARAMS[i] + ':' + found, entry);
        }
      }
    }
  }
  log.debug('Leaving learn().');
}

// Bound in the map of the pool the worker is IN, which is what keeps one
// browser's two bindings — one per pool — from overwriting each other.
function remember(key, entry) {
  log.debug("Entering remember().");
  const affinity = affinities[entry.pool] || affinities[PROTOCOL_POOL];
  if (affinity.get(key) === entry.pid) {
    log.debug("Leaving remember().");
    return;
  }
  if (affinity.size >= AFFINITY_MAX) {
    affinity.delete(affinity.keys().next().value);
  }
  affinity.delete(key);
  affinity.set(key, entry.pid);
  log.debug('remember(): ' + key.split(':')[0] + ' -> worker ' + entry.pid +
            '. ' + affinity.size + ' affinity/affinities held.');
  log.debug("Leaving remember().");
}

// The worker this request goes to. A session holds affinity; everything else
// fans out. A session whose worker has gone gets a new one, which is the whole
// of the recovery story — see the header on why that is safe.
// `among` narrows a NEW choice to those workers — the batch lane — and never
// overrides a binding the key already holds. See the batch lane's header.
function workerFor(key, pool, among) {
  // Hot (#627): every routed request; the split is built only to be logged.
  if (log.debug()) {
    log.debug('Entering workerFor(). key=' +
              (key ? key.split(':')[0] : '(none)') + ' pool=' +
              (pool || PROTOCOL_POOL));
  }
  const candidates = among && among.length ? among : null;
  if (!key) {
    // Either this path fans out by policy, or it is the first hop of a flow and
    // has nothing to be stuck to yet. Both are the same routing decision, and
    // learn() binds whatever the chosen worker mints.
    const any = leastLoaded(pool, candidates);
    log.debug('Leaving workerFor(). Fanout to ' + (any ? any.pid : '(none)'));
    return any;
  }
  const held = heldWorker(key, pool);
  if (held) {
    log.debug('Leaving workerFor(). Held affinity to ' + held.pid + '.');
    return held;
  }
  const chosen = leastLoaded(pool, candidates);
  if (chosen) {
    // A key we have not seen, or one whose worker has gone. Either way it is
    // bound to whoever answers now — which is the whole of the recovery story,
    // and is safe for the reason the header gives: affinity is locality and
    // never correctness.
    remember(key, chosen);
  }
  log.debug('Leaving workerFor(). New affinity to ' +
            (chosen ? chosen.pid : '(none)') + '.');
  return chosen;
}

// The ready worker of `pool` that `key` is ALREADY bound to, or null — with no
// fallback and nothing remembered. Split out of workerFor() for the one caller
// that must not bind anything: proxy() asking, on a surface request, which
// protocol worker this browser is held by. Binding there would pin a browser to
// a protocol worker chosen by load for a request no protocol worker answers.
function heldWorker(key, pool) {
  log.debug("Entering heldWorker().");
  if (!key) {
    log.debug("Leaving heldWorker(). No key.");
    return null;
  }
  const affinity = affinities[pool] || affinities[PROTOCOL_POOL];
  // ---------------------------------------------------------------------
  // THE POOL COOKIE NAMES ITS WORKER, so it is honoured directly rather than
  // being looked up. The first version bound it in the affinity map when it
  // was SET and looked it up like any other key, and that was wrong in a way
  // the map cannot see: the cookie goes out on a response, the map is in this
  // process, and the two are not the same lifetime — a pool that had evicted
  // the entry, or a front process that restarted while the browser kept its
  // cookie, would route the next request by LOAD to a worker that has none of
  // that browser's flow. Reading the pid out of the value is self-healing:
  // the pin survives anything except the worker itself going away.
  // ---------------------------------------------------------------------
  let pid = affinity.get(key);
  if (!pid && key.indexOf('p:') === 0) {
    const named = parseInt(key.slice(2), 10);
    if (named > 0) {
      pid = named;
    }
  }
  // A pid from the OTHER pool is no worker here, which is what the filter on
  // readyWorkers(pool) says without a second test.
  const held = pid ? readyWorkers(pool).filter(function (one) {
    return one.pid === pid;
  })[0] : null;
  if (held) {
    affinityCount.hit();
  } else {
    affinityCount.miss();
  }
  log.debug("Leaving heldWorker().");
  return held || null;
}

// ---------------------------------------------------------------------------
// WHAT IS WRONG WITH THE SURFACE POOL AS CONFIGURED, OR NULL (2026-09-13).
//
// Two answers, and they are opposite in kind on purpose:
//
//   * **NOTHING IT ANSWERS IS DISPATCHED — A WARNING, AND IT IS NOT FORKED.**
//     `workers.dispatch` is the one list of what leaves this process, so a
//     surface pool whose prefixes it does not name would be workers that load
//     the whole service and receive nothing. That is waste and not wrongness,
//     so it is said out loud and the service starts without them.
//   * **READ-YOUR-WRITE IS OFF — FATAL, ON `start()`'S COORDINATION ARGUMENT.**
//     With one pool a browser's sign-in to the console lands on ONE worker:
//     the arrival session, the authorization code, the sign-on session and the
//     console session are all minted in the process that reads them next.
//     With two, `/admin/callback` is answered in a surface worker and reads a
//     sign-on session a protocol worker minted a few milliseconds earlier; the
//     console session it mints then names that parent, and every later console
//     page checks the parent is alive. Coordination gets those rows there in
//     half a second to a second, and a browser — or the suite — is faster. So
//     the console would fail to sign in, or sign in and then end the session as
//     an orphan, SOMETIMES. The barrier (`workers.readYourWrite`) is what makes
//     a surface worker wait for a write a protocol worker already answered, and
//     without it this is the silent, intermittent wrongness this repository
//     refuses to start with rather than warn about.
//
// Exported for `tests/request_routing.js`: the decision is two settings and a
// list, and reaching it through start() needs a coordinating store first.
// ---------------------------------------------------------------------------
/**
 * Checks the surface pool's configuration.
 *
 * @returns null when there is nothing wrong, else `{ code, fatal, message }`:
 *   not reached by `workers.dispatch` (not fatal), or read-your-write off
 *   (fatal)
 */
function surfacePoolProblem() {
  log.debug("Entering surfacePoolProblem().");
  const count = size(SURFACE_POOL);
  if (!count) {
    log.debug("Leaving surfacePoolProblem(). No surface pool.");
    return null;
  }
  const prefixes = surfacePrefixes();
  // REACHED EITHER WAY ROUND: `/admin` dispatched reaches the `/admin` pool,
  // and so does `/admin/users` dispatched on its own — a surface pool left unforked
  // for that second shape would answer every `/admin/users` request 503.
  const narrower = dispatchPrefixes();
  const reached = prefixes.filter(function (one) {
    return dispatched(one) || narrower.some(function (entry) {
      return entry.indexOf(one + '/') === 0;
    });
  });
  if (!reached.length) {
    log.debug("Leaving surfacePoolProblem(). Nothing reaches it.");
    return { code: 'STS-WORKER-0039', fatal: false,
             message: 'request_pool: workers.surfaceCount is ' + count +
               ' and none of workers.surfaces (' +
               (prefixes.join(', ') || 'empty') + ') is named by ' +
               'workers.dispatch, so no request would ever reach those ' +
               'workers. They are not being started; name the paths in ' +
               'workers.dispatch (or use "*") to give the console and the ' +
               'portal workers of their own.' };
  }
  if (!readYourWrite()) {
    log.debug("Leaving surfacePoolProblem(). No read-your-write.");
    return { code: 'STS-WORKER-0038', fatal: true,
             message: 'request_pool: workers.surfaceCount is ' + count +
               ' and workers.readYourWrite is OFF. Signing in to ' +
               reached.join(' or ') + ' would then cross two processes that ' +
               'only converge — the sign-in minted in a protocol worker, the ' +
               'session that depends on it read in a hosted-surface worker ' +
               'up to a second before it arrives — so those surfaces would ' +
               'fail to sign in, or sign in and lose the session, ' +
               'intermittently. Turn workers.readYourWrite on, or set ' +
               'workers.surfaceCount to 0 to keep those paths with the ' +
               'protocol workers.' };
  }
  log.debug("Leaving surfacePoolProblem(). None.");
  return null;
}

// ---------------------------------------------------------------------------
// Bring the pool up. Called ONCE from server.js before the listener binds,
// rather than lazily on the first request the way the computation pool is.
//
// The two are lazy and eager for opposite reasons and both are right. A
// computation worker is forked when a post-quantum signature is first asked
// for, because a process that never signs one must not pay for a pool — which
// is what keeps `npm test` and the parent project's in-process jobs free of
// children. A REQUEST worker takes seconds to start (it loads the whole
// service, seeds a directory and generates a realm's keys), so forking one on
// the first request would make that request wait for all of it. The front
// process is not answering yet at this point, so the cost is paid where nobody
// is waiting — for each pool's first worker, since #342; the rest start one
// at a time behind the listener (see the start gate above queueFork()).
// ---------------------------------------------------------------------------
// THE ORDER THE INITIAL WORKERS ARE QUEUED IN (#342): interleaved, protocol 0,
// surfaces 0, protocol 1, and so on, so that each pool has its first worker as
// early as possible. start() lists them pool by pool, protocol first, and a
// stable sort by slot interleaves them. Exported for
// tests/request_worker_replacement.js.
/**
 * Sorts start()'s list of initial workers, in place, into the order they
 * are queued.
 *
 * @param forks - `[{ pool, slot }]`, pool by pool, the protocol pool first
 * @returns the same array, interleaved by slot
 */
function startOrder(forks) {
  log.debug("Entering startOrder().");
  forks.sort(function (a, b) {
    return a.slot - b.slot;
  });
  log.debug("Leaving startOrder().");
  return forks;
}

// Set when `start()` was asked early and the coordination check waits for
// `confirmCoordination()`.
let coordinationDeferred = false;

// THE REFUSAL OF DISPATCH WITHOUT COORDINATION, as an Error, or null when
// the store coordinates: `start()`'s check, and `confirmCoordination()`'s
// for a pool started early.
function coordinationRefusal(wants) {
  log.debug("Entering coordinationRefusal().");
  // Required HERE rather than at the top of the file: `persistence` is above
  // every protocol module in the require order and this file is loaded by
  // app.js, so a top-level require would pull the store into the router's
  // position. By the time start() runs, it is a cache hit.
  const persistence = require('../persistence/persistence');
  const state = persistence.status();
  if (!state.coordinates) {
    const why = state.enabled
      ? 'the store is "' + state.mode + '", which this build cannot ' +
        'coordinate through (it needs a change log — see ' +
        'persistence_replication.js\'s supports())'
      : 'nothing is being persisted (persistence.mode is "' + state.mode +
        '")';
    log.debug("Leaving coordinationRefusal(). Refused.");
    return new Error(errorCodes.tag('STS-WORKER-0024') +
      'request_pool: ' + wants.length + ' entry/entries in ' +
      'workers.dispatch are configured to be handled in a request worker (' +
      wants.join(', ') + ') and THIS PROCESS IS NOT COORDINATING: ' + why +
      '. Every worker would hold its own private copy of the directory, ' +
      'the sessions and the settings, and a request answered by one would ' +
      'not see what another had written — which does not fail, it answers ' +
      'wrongly and intermittently. Configure a coordinating store ' +
      '(persistence.mode postgres with persistence.coordinate on), or ' +
      'clear workers.dispatch.');
  }
  log.info('request_pool: coordinating through the ' + state.mode + ' ' +
           'store, so a worker sees what the others write.');
  log.debug("Leaving coordinationRefusal().");
  return null;
}

/**
 * For a pool `start()` was asked to start early: the coordination check it
 * deferred, asked now that this process coordinates. Resolves for a pool
 * started the ordinary way.
 *
 * @returns a promise that rejects with `start()`'s STS-WORKER-0024 refusal
 */
function confirmCoordination() {
  log.debug("Entering confirmCoordination().");
  const wants = dispatchList();
  const refused = coordinationDeferred && wants.length
    ? coordinationRefusal(wants) : null;
  coordinationDeferred = false;
  log.debug("Leaving confirmCoordination().");
  return refused ? Promise.reject(refused) : Promise.resolve();
}

// **SINCE #342 (2026-09-29) THE WORKERS ARE FORKED ONE AT A TIME** through
// the start gate above queueFork(), and the promise resolves once the first
// worker of each pool has settled rather than when all have.
/**
 * Queues both pools' workers behind the start gate and waits for the first
 * worker of each pool to settle; called once from `server.js` before the
 * listener binds.
 *
 * Rejects when anything is dispatched while the store does not coordinate,
 * or when the surface pool's configuration is fatal.
 * @param opts - optional; `early: true` when the front process starts the
 *   pool before its own minted restore (2026-10-21), which defers the
 *   coordination check to `confirmCoordination()`
 * @returns a promise of `{ started, wanted, pending, all, pools }`:
 *   `started` workers ready so far, `pending` of the initial set not yet
 *   settled, and `all` a promise of `{ started, wanted, pools }` once every
 *   one of the initial set has
 */
function start(opts) {
  log.debug('Entering start().');
  if (starting) {
    log.debug('Leaving start(). Already starting.');
    return starting;
  }
  if (IS_REQUEST_WORKER) {
    // Belt to the middleware's braces. A worker never calls this — it does not
    // run server.js — but a worker that forked a pool of its own would fork
    // one per worker per generation, and that is a fork bomb rather than a bug.
    log.debug('Leaving start(). This process is a request worker.');
    starting = Promise.resolve({ started: 0, wanted: 0 });
    log.debug("Leaving start().");
    return starting;
  }
  // BOTH POOLS COUNT. A service with no protocol workers and a surface pool is
  // a supported shape — the console and the portal off the front process, every
  // protocol still on it — so neither size alone decides whether to go on.
  // Its refusal is raised BELOW the coordination guard, not here: a service
  // that is not coordinating at all has the more fundamental problem, and the
  // message an operator reads first should be about that one.
  const surfaceCheck = surfacePoolProblem();
  if (surfaceCheck && !surfaceCheck.fatal) {
    log.warn(errorCodes.tag(surfaceCheck.code) + surfaceCheck.message);
  }
  const wantedByPool = {};
  wantedByPool[PROTOCOL_POOL] = size(PROTOCOL_POOL);
  // A FATAL check still counts its workers as wanted, or a service configured
  // with a surface pool and no protocol pool would take the early return below
  // and never reach the refusal.
  wantedByPool[SURFACE_POOL] = (surfaceCheck && !surfaceCheck.fatal)
    ? 0 : size(SURFACE_POOL);
  const wanted = wantedByPool[PROTOCOL_POOL] + wantedByPool[SURFACE_POOL];
  if (!wanted) {
    log.debug('Leaving start(). No request workers are configured.');
    starting = Promise.resolve({ started: 0, wanted: 0 });
    log.debug("Leaving start().");
    return starting;
  }

  // ---------------------------------------------------------------------
  // NOTHING MAY BE DISPATCHED WITHOUT COORDINATION, AND THIS REFUSES TO START
  // RATHER THAN WARNING ABOUT IT.
  //
  // A worker holds its OWN copy of every store this service keeps — the
  // directory, the sessions, the token registry, the realm table, the
  // settings. `persistence.coordinate()` is what makes another process's write
  // arrive in this one's memory, and with it off, dispatching is not slower or
  // partial: it is WRONG, silently and intermittently. It was measured before
  // this guard existed — `/admin-api` across three workers, one setting
  // written, six reads, and the fifth read returned the value from before the
  // write. Nothing errored and nothing logged.
  //
  // **FATAL RATHER THAN A WARNING, and that is the one call here worth
  // arguing.** Everything else in this file degrades: no pool means the front
  // process does the work, a dead worker means a 502, a pool that gave up
  // means every request is handled here. All of those leave a service that is
  // CORRECT and slow. This one leaves a service that answers wrongly, and this
  // repository's rule for a misconfiguration that produces silent wrongness is
  // to refuse — the same argument `persistence.start()` makes about a store it
  // was told to use and cannot open, and `keystore.start()` about a signing
  // key it cannot read.
  //
  // The way out is to configure a coordinating store, or to empty
  // `workers.dispatch`, which is named in the message because a refusal that
  // does not say what to do instead is a refusal somebody works around.
  //
  // **IT READS ONE SETTING AND USED TO READ TWO.** The list it checks is the
  // whole of `workers.dispatch` — paths and operation kinds alike — which is
  // what merging the two settings bought here: a guard that had to remember to
  // concatenate a second list is a guard that would have been half a guard the
  // first time somebody added a third kind of dispatchable thing.
  // ---------------------------------------------------------------------
  const wants = dispatchList();
  // **STARTED EARLY, THE CHECK WAITS (2026-10-21).** The front process may
  // start the pool while it restores what it minted (`server.js`), so that
  // the first worker's restore runs beside its own rather than after it:
  // two restores of 2.1 million rows on 8081, 34 s and then 32 s, made a
  // start 75 s long. Coordination begins only after the front's restore, so
  // it cannot be asked yet; `confirmCoordination()` asks it once the front
  // is coordinating, before anything is dispatched or bound, and refuses
  // the start with the same error.
  if (wants.length && opts && opts.early) {
    coordinationDeferred = true;
    log.info('request_pool: started beside this process\'s own restore; ' +
             'the store\'s coordination is confirmed before the listener ' +
             'binds.');
  } else if (wants.length) {
    const refused = coordinationRefusal(wants);
    if (refused) {
      starting = Promise.reject(refused);
      log.debug("Leaving start().");
      return starting;
    }
  }
  // THE SURFACE POOL'S OWN REFUSAL, for the same class of reason and in the
  // same shape. See surfacePoolProblem().
  if (surfaceCheck && surfaceCheck.fatal) {
    starting = Promise.reject(new Error(errorCodes.tag(surfaceCheck.code) +
                                        surfaceCheck.message));
    log.debug("Leaving start(). The surface pool is refused.");
    return starting;
  }
  // ---------------------------------------------------------------------
  // THE EPHEMERAL KEY-ENCRYPTION KEY, WITHOUT WHICH NOTHING MINTED IS SHARED.
  //
  // The store coordinates and the signing keys are shared, and neither reaches
  // sessions, tokens, codes or revoked jtis: those live in `sts_minted`, whose
  // rows are sealed, and development mode has no KEK to seal them with. So one
  // is generated here and handed to every worker with everything else.
  //
  // In PRODUCT mode — anywhere the keystore persists — nothing is offered: the
  // operator's KEK is already in place and the store is meant to outlive the
  // process. See keystore.js.
  // ---------------------------------------------------------------------
  // (THE OID4VCI REQUEST-ENCRYPTION KEY WAS GENERATED HERE until 2026-09-12 —
  // one key for the whole process, handed to every worker in the environment,
  // shared by every trust realm. It is a member of each realm's key set now, so
  // the key channel installed below carries it per realm and the keystore
  // writes it down in product mode; nothing about it happens in this file.)
  // NOT WHERE THE KEYSTORE PERSISTS (#357): `useEphemeralKek()` refuses there,
  // and the refusal is an ERROR (STS-KEYS-0038) that every product start logged
  // for a key nobody needed — the operator's KEK is already in place.
  if (!keystore.hasEphemeralKek() && !keystore.persists()) {
    const generated = stsCrypto.randomBytes(32).toString('hex');
    if (keystore.useEphemeralKek(generated)) {
      log.info('request_pool: a per-run key-encryption key was generated, so ' +
               'every worker seals and opens the same minted rows. Nothing ' +
               'minted survives a restart, which is unchanged.');
    }
  }

  // THE CONTAINER'S OOM-KILL COUNT BEFORE ANY WORKER EXISTS (#341), so that
  // the first SIGKILL can be told apart. See exitCause().
  oomSeen = oomCounter();

  // THE PARENT'S OWN KEY GENERATION JOINS THE REGISTRY. Installed before the
  // first fork so that a realm generated here on the way up is already in
  // `sharedAll()` when the workers are handed their seed.
  keystore.setKeyPublisher(function (realmId, blob) {
    broadcastKeys(realmId, blob, null);
  });

  // AND THE PARENT'S OWN CERTIFICATE AUTHORITY WORK, for the same reason and
  // installed at the same point. `/admin` holds affinity, so the console's
  // build normally lands on one worker — but `/admin-api` FANS OUT and the
  // front process itself restores hierarchies from the store at startup, so
  // both directions have to be covered.
  keystore.setPkiPublisher(function (realmId, chain) {
    broadcastPki(realmId, chain || null, null);
  });

  // AND THE DIRECTORY'S CONNECTION LIST, for the same reason and installed at
  // the same point: a client can be bound on 389 before the first worker is
  // ready — the listeners start from `listen()` in server.js and nothing waits
  // for this pool — and a worker forked afterwards is handed the current
  // snapshot at `begin`. So the two paths together cover every ordering. See
  // publishDirectoryConnections().
  directory().setConnectionWatcher(function (rows) {
    publishDirectoryConnections(rows);
  });
  // AND THE SPIFFE LISTENERS (#337): told after every reconcile, which is
  // after `listen()` binds them — later than this pool's fork.
  try {
    spiffe().setBindingsWatcher(publishSpiffeBindings);
  } catch (e) {
    log.debug('request_pool: no SPIFFE listeners to watch: ' +
              ((e && e.message) || e));
  }
  log.info('request_pool: starting ' + wanted + ' request worker(s) — ' +
           wantedByPool[PROTOCOL_POOL] + ' for the protocols and ' +
           wantedByPool[SURFACE_POOL] + ' for the hosted surfaces (' +
           (wantedByPool[SURFACE_POOL] ? surfacePrefixes().join(', ')
                                       : 'none') + '). Each ' +
           'loads the whole protocol stack and binds no protocol port.');
  const forks = [];
  POOLS.forEach(function (pool) {
    // The pool's initial size, for Monitoring → Worker Pools (#327).
    history[pool].initial = wantedByPool[pool];
    history[pool].startedAt = Date.now();
    for (let i = 0; i < wantedByPool[pool]; i++) {
      forks.push({ pool: pool, slot: i });
    }
  });
  startOrder(forks);
  forks.forEach(function (one) {
    one.settled = queueFork(one.pool, one.slot).then(function (entry) {
      one.done = true;
      return entry;
    });
  });
  // THE LISTENER WAITS FOR EACH POOL'S FIRST WORKER ONLY, and the rest come
  // up behind it; `pending` is how many of the initial set had not settled.
  const firsts = forks.filter(function (one) {
    return one.slot === 0;
  });
  const all = Promise.all(forks.map(function (one) {
    return one.settled;
  })).then(function (settled) {
    const up = settled.filter(Boolean).length;
    const upByPool = {};
    POOLS.forEach(function (pool) {
      upByPool[pool] = settled.filter(function (one) {
        return one && one.pool === pool;
      }).length;
    });
    if (!up) {
      // EVERY worker failed. Reported loudly and NOT fatal: the front process
      // can still serve every request itself, which is what
      // `workers.requestCount = 0` means. A service that refused to start
      // because its workers did would be a worse outcome than a slow one.
      log.error(errorCodes.tag('STS-WORKER-0025') +
        'request_pool: not one of ' + wanted + ' request worker(s) ' +
        'started, so every request is being handled in the process that ' +
        'holds the sockets. The reason is in the lines above this one.');
    } else if (up < wanted) {
      log.warn(errorCodes.tag('STS-WORKER-0026') +
               'request_pool: ' + up + ' of ' + wanted + ' request worker(s) ' +
               'started (' + upByPool[PROTOCOL_POOL] + ' of ' +
               wantedByPool[PROTOCOL_POOL] + ' protocol, ' +
               upByPool[SURFACE_POOL] + ' of ' + wantedByPool[SURFACE_POOL] +
               ' hosted-surface).');
    }
    return { started: up, wanted: wanted,
             pools: POOLS.map(function (pool) {
               return { pool: pool, started: upByPool[pool],
                        wanted: wantedByPool[pool] };
             }) };
  });
  // What server.js is told once each pool's first worker has settled: how
  // many are serving so far and how many of the initial set are still to
  // come. `all` is the whole initial set's outcome, as start() used to
  // report it, for a caller that wants to wait for it (the tests do).
  starting = Promise.all(firsts.map(function (one) {
    return one.settled;
  })).then(function () {
    const pending = forks.filter(function (one) {
      return !one.done;
    }).length;
    return { started: readyWorkers(PROTOCOL_POOL).length +
                      readyWorkers(SURFACE_POOL).length,
             wanted: wanted, pending: pending, all: all,
             pools: POOLS.map(function (pool) {
               return { pool: pool, started: readyWorkers(pool).length,
                        wanted: wantedByPool[pool] };
             }) };
  });
  log.debug('Leaving start().');
  return starting;
}

// ---------------------------------------------------------------------------
// READ-YOUR-WRITE ACROSS WORKERS (2026-09-07).
//
// Coordination makes workers CONVERGE, and convergence is not read-your-write:
// measured at 0.5 to 1.0 seconds, a client that wrote through one worker and
// read through another could be answered by a worker that had not caught up.
// Within one worker a write is instant; across the pool it was not, and for
// `/scim/v2`, `/xacml` and `/admin-api` — which fan out precisely so that
// consecutive requests land anywhere — that is the shape a caller notices.
//
// ---------------------------------------------------------------------------
// THE DESIGN, AND THE ONE THAT WAS REJECTED FIRST.
//
// The obvious fix is to make the WRITE wait: on a mutating request, wake every
// worker and hold the response until they all confirm. It is simple and it
// puts the cost in the wrong place — every write pays for every worker, on
// every write, whether or not anybody was ever going to read it from
// elsewhere. A bulk load of five thousand entries would pay it five thousand
// times to serve a read-back that happens once.
//
// So the cost is paid by the READER that needs it. The pool keeps a
// GENERATION: a counter bumped when a request that may have written completes.
// Each worker remembers the generation it has caught up to. Before a worker
// serves, if its generation is behind, it is asked to catch up and the request
// waits for that — one barrier per worker per write-burst, and none at all
// while nothing is being written.
//
// **WHAT COUNTS AS A WRITE IS THE METHOD AND NOT THE HANDLER**, which is
// conservative on purpose. The front process is proxying bytes and does not
// know whether a POST changed anything; treating every non-idempotent method
// as a write costs an occasional unnecessary pull and cannot miss one. Reading
// the handler's mind — or the store's dirty flag, which lives in the WORKER —
// would be the version of this that is wrong in the direction that matters.
//
// ---------------------------------------------------------------------------
// WHAT IT DOES AND DOES NOT PROMISE.
//
// It gives **read-your-write and monotonic reads across the pool**: no worker
// serves a request having seen less than what the pool had already answered
// for. It is deliberately GLOBAL rather than per-client — a per-client version
// token would be tighter, and it would mean inventing a client identity for
// surfaces that authenticate per call and have none. The cost of the wider
// scope is one extra pull, on workers that were behind anyway.
//
// It says nothing about the KDC replay caches or the DPoP jti sets, which
// converge and are documented as converging — see replication.status()'s own
// note. A barrier in front of a request cannot fix a window inside a protocol.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// AND IT IS OFF BY DEFAULT, which is a policy choice rather than a doubt about
// the mechanism.
//
// What it costs is real and is paid on the READ side: after any write, the
// next request on each worker that is behind waits for that worker to pull —
// milliseconds against a healthy store, and a wait that did not exist before.
// A service whose callers never write and immediately read from a different
// connection pays it for nothing.
//
// What it buys is a guarantee that the fanout subsystems otherwise do not
// make. Turning it on is therefore a decision about the CALLERS rather than
// about the pool, and only an operator knows which they have — so the default
// is the behaviour that existed before it, and the setting is the way to ask
// for more.
// ---------------------------------------------------------------------------
/**
 * Tells whether the read barrier is on (`workers.readYourWrite`), in either
 * of its two modes.
 *
 * @returns true for `session` and `global`; false for off or with no
 *   configuration
 */
function readYourWrite() {
  log.debug("Entering readYourWrite().");
  log.debug("Leaving readYourWrite().");
  return readYourWriteMode() !== 'off';
}

// ---------------------------------------------------------------------------
// THE SETTING IS A MODE SINCE 2026-10-22 (#820), AND ITS OLD TWO VALUES KEEP
// THEIR MEANING. `session` (the default) and `global` are the two barriers
// (see SESSION READ-YOUR-WRITE, above dispatchTicket()); `off` is none. A
// boolean `true` — a stored override, an appconfig file, a test's stub — is
// `session`, and `false` is `off`, so nothing written before the mode existed
// has to be rewritten. Anything else is `session`, the value that cannot
// serve a caller its own write stale.
// ---------------------------------------------------------------------------
/**
 * Answers the read-your-write mode in force.
 *
 * @returns `'session'`, `'global'` or `'off'`; `'off'` with no configuration
 */
function readYourWriteMode() {
  log.debug("Entering readYourWriteMode().");
  let raw;
  try {
    raw = config.value('workers.readYourWrite');
  } catch (e) {
    log.debug("Caught in readYourWriteMode(): " + ((e && e.message) || e));
    log.debug("Leaving readYourWriteMode().");
    // No configuration at all — the parent project's in-process jobs, npm
    // test. Off is the answer that changes nothing.
    return 'off';
  }
  log.debug("Leaving readYourWriteMode().");
  return readYourWriteModeOf(raw);
}

/**
 * Reads a value of `workers.readYourWrite` as a mode.
 *
 * @param raw - the setting's value: a mode, a boolean, or its text
 * @returns `'session'`, `'global'` or `'off'`
 */
function readYourWriteModeOf(raw) {
  log.debug("Entering readYourWriteModeOf().");
  if (raw === undefined || raw === null || raw === false) {
    log.debug("Leaving readYourWriteModeOf().");
    return 'off';
  }
  const text = String(raw).trim().toLowerCase();
  if (/^(off|false|no|0|)$/.test(text)) {
    log.debug("Leaving readYourWriteModeOf().");
    return 'off';
  }
  log.debug("Leaving readYourWriteModeOf().");
  return text === 'global' ? 'global' : 'session';
}

// Bumped when a request that may have written completes. Workers carry the
// generation they have caught up to; a worker at the current one needs no
// barrier.
let generation = 0;

// ---------------------------------------------------------------------------
// AND BUMPED WHEN **THIS** PROCESS WRITES, WHICH IT DOES MORE THAN IT LOOKS
// (2026-09-09).
//
// The generation moved only in receiveCommitted(), on a WORKER's announcement.
// That is the whole story for anything that arrives over the dispatched HTTP
// port — and this process answers on three more socket families that are never
// dispatched at all, because they are not `app`: the directory has its own
// protocol, and so do the KDC and SPIFFE's gRPC pair. `/tls` IS on `app` and
// is still answered here, by `NEVER_DISPATCHED` above, because what it reads
// is the connection. Every session, principal and entry minted there is
// written by THIS process, and no worker was ever told.
//
// **THE SYMPTOM WAS A SIGN-OUT THAT LEFT A SESSION BEHIND.** A verified client
// certificate starts a sign-on session (2026-09-05, and at GET /tls/sign-in on
// the main port since 2026-09-16, which is why that path is never dispatched);
// the session is minted here, `/logout` is answered by a worker, and the
// worker's own copy of
// the session store had never heard of it — so a global sign-out reported
// ending everything and left a live way in. It is intermittent by nature: the
// worker gets there eventually on the replication poll, so the failure depends
// on how long the run takes to reach the sign-out.
//
// **THE COUNTER IS THE SIGNAL AND IT IS THE RIGHT ONE.**
// `persistence.changeRowsWritten()` counts rows COMMITTED to the change log,
// so it moves when there is something a worker can actually pull — never
// merely when this process changed its own memory. Bumping on that is the same
// contract receiveCommitted() keeps for a worker: the generation moves once
// the write is fetchable, and the barrier does the waiting.
//
// It is sampled at DISPATCH rather than pushed from the writer, and that is
// deliberate: the alternative is every one of those socket families
// learning about this pool, which is the coupling `worker.js` and the
// request-worker design have avoided from the start. A comparison of two
// integers on a request that was about to cross a process boundary anyway is
// not a cost worth avoiding.
//
// The FIRST sample bumps nothing. This process writes plenty on the way up —
// seeding the directory, the realm registry, the applications — and all of it
// is in the store before a worker forks, so a bump there would send every
// worker through a barrier to fetch what it already had.
// ---------------------------------------------------------------------------
let localWritesSeen = -1;

/**
 * Moves the generation when this process has committed change rows of its
 * own since the last sample, so every worker catches up.
 *
 * The first sample only sets the baseline.
 * @param written - this process's committed change-row count
 * @param kinds - optional; `localWriteKinds()`'s answer, saying whether
 *   those rows were only windowed directory rows (#626) — absent is
 *   "shared", which sends the next write through the whole barrier
 * @returns true when the generation moved
 */
function noteLocalWrites(written, kinds) {
  log.debug("Entering noteLocalWrites().");
  if (!readYourWrite()) {
    log.debug("Leaving noteLocalWrites().");
    return false;
  }
  const count = Number(written) || 0;
  if (localWritesSeen < 0) {
    localWritesSeen = count;
    log.debug("Leaving noteLocalWrites().");
    return false;
  }
  if (count <= localWritesSeen) {
    log.debug("Leaving noteLocalWrites().");
    return false;
  }
  // The delta is read BEFORE the baseline moves, which is the ordinary shape
  // of this mistake and prints "0 change row(s)" for ever when it is got wrong.
  const added = count - localWritesSeen;
  localWritesSeen = count;
  generation++;
  // EVERYBODY'S (#820): the front process's own writes carry no ticket and
  // so no client key, so a keyed request waits for them as every request did.
  frontGeneration = generation;
  // WHAT THEY WERE (#626): this process's own rows are named like a
  // worker's, under no worker's pid, so every worker is handed them.
  noteWriteKinds(null, kinds && kinds.windowedKeys);
  log.debug('noteLocalWrites(): this process committed ' + added +
            ' change row(s) of its own; the generation is now ' + generation +
            ', so every worker catches up before it answers again.');
  log.debug("Leaving noteLocalWrites().");
  return true;
}

// What this process has committed, asked of the store rather than remembered.
// `persistence` is required HERE for the reason every other require in this
// file is lazy: it sits above the protocol modules in the require order and a
// top-level require would pull it into the router's position.
function localWriteCount() {
  log.debug("Entering localWriteCount().");
  try {
    log.debug("Leaving localWriteCount().");
    return require('../persistence/persistence').changeRowsWritten();
  } catch (e) {
    log.debug("Caught in localWriteCount(): " + ((e && e.message) || e));
    log.debug("Leaving localWriteCount().");
    // No store, or none that counts. Nothing to notice, which is the honest
    // answer for a process that cannot have written a change row.
    return 0;
  }
}

// ---------------------------------------------------------------------------
// A DISPATCHED LDAP WRITE SKIPS THE CHANGE-LOG PULL WHERE THE PULL COULD NOT
// CHANGE ITS ANSWER (#626, 2026-10-14).
//
// runOperation() sent every operation through the read barrier: the ticket
// wait, then — when the worker was behind the generation — a `syncNow()` in
// that worker, a change-log pull, before the handler ran. Under a bulk add
// from several connections spread over several workers every add finds the
// others ahead, so every add paid a pull first: two channel hops and two
// or more store round trips, more with more workers.
//
// What those other workers wrote was, almost always, PEOPLE — rows of a
// WINDOWED directory key (`ldap/directory_window.ts`: strictly under a
// realm's `ou=users` or `ou=devices`). A worker reads such a key from the
// store whenever it does not hold it, and since #351 a write is answered
// only after its commit, so a key not held is never stale. The pull matters
// for a key the worker DOES hold — its LRU, a copy handed out, an absence
// it remembered — which may be older than the store. And for anything
// that is not a windowed row at all: a group, a policy, a role, a realm, a
// setting, a key set, a minted session, all of which a worker holds whole
// and learns of only from the pull.
//
// So the barrier is narrowed, for a write, to exactly that:
//
//   * EVERY ANNOUNCEMENT SAYS WHAT IT COMMITTED (`commit_announcer.ts`,
//     `windowedKeys`): the realm and key of each windowed directory row,
//     when that is all it committed bar the per-process tallies the barrier
//     never waited for (`minted-own`). Anything else — or an announcement
//     that does not say — is SHARED and moves `lastSharedGeneration`. This
//     process's own writes are classified the same way (`localWriteKinds()`).
//   * THE KEYS ARE KEPT, a record per announcement (`keyLog`), until every
//     protocol worker is past them; bounded, and a worker whose position
//     has fallen off the front (`keyLogFloor`) is sent through the barrier.
//   * A WRITE IN `BARRIER_FREE_WRITES` sent to a worker that is behind only
//     on such rows — nothing shared since it last synced — is sent WITHOUT
//     the pull, carrying the keys written by every OTHER process since it
//     last synced or was last handed keys (`staleKeys`). The worker applies
//     them before the handler runs (`persistence.applyStaleKeys()`): each
//     row read by key and the held copy forgotten, or marked stale when it
//     is busy there, with the directory's indexes told — the windowed branch
//     of the pull's own applier, key for key. Where it cannot (no window, a
//     store it cannot read) it pulls after all. Every operation that reaches
//     the worker after that one waits for the keys (`request_worker.ts`).
//   * EVERYTHING ELSE IS UNCHANGED. A read — search, compare, bind — takes
//     the barrier as before; so does a write to a worker behind on anything
//     shared, or with more than OPERATION_KEYS_LIMIT keys to apply. The
//     ticket wait still runs first for a write: a ticket answered and not
//     yet announced is a write whose kind nobody has been told. (An LDAP
//     operation's announcement is sent before its answer on one ordered
//     channel, so under an LDAP load nothing blocks and it does not wait.)
//
// **WHY THE ANSWER CANNOT DIFFER FROM THE BARRIER'S.** After the keys are
// applied, the worker holds, for every row this node's processes announced
// up to the generation the write was sent at, what the pull would have left
// it holding: a windowed key it held is gone (or marked stale, exactly as
// the pull marks a busy one), read from the store when next asked for, and
// every other row is one it had already synced. What the pull would have
// applied beyond that is another NODE's rows, which the generation never
// covered (`cluster/CLAUDE.md`'s barrier is that one), and the per-process
// tallies, which it never waited for. The uniqueness refusal is unchanged
// on top of that: `claimingTheAdd()` still holds the DN and the names across
// processes in the front process, and catches the front up after the claim.
//
// The worker is NOT counted as synced (`entry.generation` stays where it
// was): it has applied keys, not the log, and an HTTP request answered there
// is not gated behind them. `entry.keysThrough` records how far its keys go,
// so the next write is handed only what is new.
// ---------------------------------------------------------------------------
const BARRIER_FREE_WRITES = { 'ldap.add': true, 'ldap.modify': true,
                              'ldap.del': true, 'ldap.modifyDN': true };
// The keys kept, at most; past it the oldest records go and the floor rises.
const KEY_LOG_LIMIT = CommonProperties.KEY_LOG_LIMIT;
// The keys one write may be handed; past it the pull is the cheaper catch-up.
const OPERATION_KEYS_LIMIT = CommonProperties.OPERATION_KEYS_LIMIT;
// The generation of the latest announced write that was not only windowed
// directory rows.
let lastSharedGeneration = 0;
// `{ gen, pid, keys: [[realm, key], ...] }`, in generation order; `pid` is
// the announcing worker's, or null for this process.
let keyLog = [];
let keyLogSize = 0;
// No record at or below this generation is kept any longer.
let keyLogFloor = 0;
// How each write was sent (#626), for stats(): current, keyed or synced.
let writeBarriers = { current: 0, keyed: 0, synced: 0, keysSent: 0 };
// Sync rounds started, every kind of caller, for stats().
let syncRounds = 0;
// Readers that waited on a ticket at all (#626), for stats().
let ticketWaits = 0;
// Where this process's own committed rows were last classified up to.
let localChangeMark = null;
let localChangeMarked = false;

/**
 * Records what an announced write committed (#626): its windowed directory
 * keys, or — for anything else, or an announcement that does not say —
 * that it was shared. Called just after the generation moved for it.
 *
 * @param pid - the announcing worker's pid, or null for this process
 * @param keys - `[{ realm, key }]`, or anything else for "shared"
 */
function noteWriteKinds(pid, keys) {
  log.debug("Entering noteWriteKinds().");
  if (!Array.isArray(keys)) {
    lastSharedGeneration = generation;
    log.debug("Leaving noteWriteKinds(). Shared at " + generation + ".");
    return;
  }
  const list = [];
  keys.forEach(function (one) {
    if (one && one.realm !== undefined && one.key) {
      list.push([String(one.realm), String(one.key)]);
    }
  });
  if (list.length) {
    keyLog.push({ gen: generation, pid: pid, keys: list });
    keyLogSize += list.length;
    trimKeyLog();
  }
  log.debug("Leaving noteWriteKinds(). " + list.length + " key(s) at " +
            generation + ".");
}

// How far a worker's windowed keys are current: synced, or handed keys.
function keyPositionOf(entry) {
  log.debug("Entering keyPositionOf().");
  log.debug("Leaving keyPositionOf().");
  return Math.max(Number(entry.generation) || 0,
                  Number(entry.keysThrough) || 0);
}

// Drops the records every protocol worker is past, then the oldest past the
// bound, raising the floor over each: a worker not past a dropped record
// can no longer be handed it, and goes through the barrier.
function trimKeyLog() {
  log.debug("Entering trimKeyLog().");
  let low = generation;
  readyWorkers(PROTOCOL_POOL).forEach(function (one) {
    low = Math.min(low, keyPositionOf(one));
  });
  while (keyLog.length &&
         (keyLog[0].gen <= low || keyLogSize > KEY_LOG_LIMIT)) {
    const gone = keyLog.shift();
    keyLogSize -= gone.keys.length;
    keyLogFloor = Math.max(keyLogFloor, gone.gen);
  }
  log.debug("Leaving trimKeyLog(). " + keyLog.length + " record(s).");
}

/**
 * The keys a write may be sent with in place of the pull, or null when it
 * must take the barrier (#626): a kind not in BARRIER_FREE_WRITES, a shared
 * write since the worker last synced, a key log that no longer reaches
 * back to where the worker is, or too many keys.
 *
 * @param entry - the worker's table entry
 * @param kind - the operation kind
 * @param wanted - the generation the write is sent at
 * @returns `[{ realm, key }]` (possibly empty), or null
 */
function staleKeysFor(entry, kind, wanted) {
  log.debug("Entering staleKeysFor(). kind=" + kind);
  if (!BARRIER_FREE_WRITES[kind]) {
    log.debug("Leaving staleKeysFor(). Not a write that may skip it.");
    return null;
  }
  if (lastSharedGeneration > (Number(entry.generation) || 0)) {
    log.debug("Leaving staleKeysFor(). Behind on a shared write.");
    return null;
  }
  const from = keyPositionOf(entry);
  if (keyLogFloor > from) {
    log.debug("Leaving staleKeysFor(). The key log no longer reaches back.");
    return null;
  }
  const seen = new Set();
  const keys = [];
  for (let i = 0; i < keyLog.length; i++) {
    const record = keyLog[i];
    // ITS OWN WRITES are in its memory already — the exemption
    // blockedBelow() and receiveCommitted() make for the worker that wrote.
    if (record.gen <= from || record.gen > wanted ||
        record.pid === entry.pid) {
      continue;
    }
    for (let k = 0; k < record.keys.length; k++) {
      const ck = record.keys[k][0] + '\n' + record.keys[k][1];
      if (!seen.has(ck)) {
        seen.add(ck);
        keys.push({ realm: record.keys[k][0], key: record.keys[k][1] });
      }
    }
    if (keys.length > OPERATION_KEYS_LIMIT) {
      log.debug("Leaving staleKeysFor(). Too many keys; the pull it is.");
      return null;
    }
  }
  log.debug("Leaving staleKeysFor(). " + keys.length + " key(s).");
  return keys;
}

// What this process committed since it last asked, by kind (#626): the
// first ask only sets the mark, as noteLocalWrites()'s first sample does.
// Null — "shared" — when the store says nothing.
function localWriteKinds() {
  log.debug("Entering localWriteKinds().");
  try {
    const persistence = require('../persistence/persistence');
    if (!localChangeMarked) {
      localChangeMarked = true;
      localChangeMark = persistence.committedChangeMark();
      log.debug("Leaving localWriteKinds(). The mark is set.");
      return { windowedKeys: [] };
    }
    const since = persistence.committedChangesSince(localChangeMark);
    localChangeMark = since.mark;
    log.debug("Leaving localWriteKinds().");
    return since;
  } catch (e) {
    log.debug("Caught in localWriteKinds(): " + ((e && e.message) || e));
    log.debug("Leaving localWriteKinds(). Unknown.");
    // No store that classifies: anything this process wrote is shared.
    return null;
  }
}

// Methods that may write. HEAD and GET are the whole of the other list, and
// OPTIONS is a preflight — anything else is treated as a write.
const READ_ONLY_METHODS = { GET: true, HEAD: true, OPTIONS: true };

function mayWrite(method) {
  log.debug("Entering mayWrite().");
  log.debug("Leaving mayWrite().");
  return !READ_ONLY_METHODS[String(method || '').toUpperCase()];
}

// ---------------------------------------------------------------------------
// A BARRIER THAT RUNS OUT IS A REFUSAL, NEVER A STALE ANSWER (2026-11-14).
//
// Until this date a reader gave up at a hard-coded 5,000 ms and was SERVED
// "from what that worker has", on the argument that reaching the bound meant
// the store was unwell rather than that more time was needed. The run that
// disproved it (GitHub Actions 43622250478, single-node, a runner slower than
// the laptop): one worker spent 7 to 22 s applying a global logout's 8,000
// minted rows, missed fifteen barriers (STS-WORKER-0027) in two minutes, and
// two protocol jobs got WRONG answers — `sts_realm_administrators` a 404 from
// `/realm/<a realm created a moment before>/oauth2/authorize`, and
// `sts_scope_policy` a SCIM 403 for a scope declared through `/admin-api` a
// moment before. The store was well; the worker was merely behind. That is
// the case this file's own rule names: dispatch without coordination answers
// WRONGLY rather than slowly, so it is refused.
//
// **AND A SECOND PATH SERVED STALE WITHOUT A WORD.** The worker's answer to a
// sync round is `persistence.syncNow()`'s, which gives up at its own 4,600 ms
// deadline and says `caughtUp: false` — and the front read only `ok`, which
// is true for that answer too. So a worker whose pull outlasted the deadline
// but whose loop was free to answer was STAMPED CURRENT at the generation the
// reader wanted: no STS-WORKER-0027, the request served stale, and every
// later reader at that generation sent there without a barrier at all. A
// round counts now only when the worker says it caught up (or that its store
// does not coordinate, where there is nothing to catch up with).
//
// WHAT A RUN-OUT BARRIER DOES INSTEAD, and the two alternatives weighed:
//
//   * **IT KEEPS ASKING**, a round at a time (one round per worker still
//     shared by every reader it covers, below), for up to
//     `workers.readBarrierTimeoutMs` in all — 30 s by default, past the 22 s
//     the slowest apply of that run took. A worker that is applying a burst
//     answers its next round once the pull that began after the round
//     finishes, and the request is then served CURRENT.
//   * **THEN IT IS REFUSED**: HTTP 503 with `Retry-After`, STS-WORKER-0053,
//     the ticket dropped (no byte reached a worker, so nothing was written —
//     ticketAbandoned()'s argument); a dispatched operation is rejected with
//     the same code, and its caller already answers LDAP_UNAVAILABLE or
//     KDC_ERR_SVC_UNAVAILABLE for a rejection.
//   * **NOT SENT TO ANOTHER WORKER THAT IS CURRENT.** It reads well and it
//     breaks two things. A request's worker is chosen by its affinity, and a
//     pin is honoured because worker-local state rides on it (`oidc_rp.ts`'s
//     back channel pins to the worker holding a code another client wrote);
//     and the ticket wait exempts a worker's OWN answered writes, which are in
//     its memory — a different worker would owe a different, stricter wait
//     that this request has not done. And when one worker is behind on a
//     burst, the others are applying the same burst.
//   * **NOT A LARGER CONSTANT.** A bound is a deployment's choice between
//     waiting and refusing, so it is a setting (`common/config.js`), read per
//     request; `0` is not legal, because "never wait" is the stale answer.
//
// What stays a constant is the ROUND: how long the front waits for one reply
// before it asks again, which decides no answer any more — a missed round is
// counted (STS-WORKER-0027) and the reader stays. It stays above
// `persistence_replication.js`'s 4,600 ms SYNC_DEADLINE_MS so a worker that
// can answer answers inside it.
// ---------------------------------------------------------------------------
const BARRIER_ROUND_MS = CommonProperties.BARRIER_ROUND_MS;
// The least time between two rounds one reader starts, so that a worker whose
// store answers "not caught up" at once (a read that failed) is not asked in
// a tight loop for thirty seconds.
const BARRIER_ROUND_SPACING_MS = CommonProperties.BARRIER_ROUND_SPACING_MS;
// The row's default, for a process with no configuration at all (an
// in-process job that loaded this module on its own).
const READ_BARRIER_TIMEOUT_DEFAULT_MS =
  CommonProperties.READ_BARRIER_TIMEOUT_DEFAULT_MS;

// Readers a run-out barrier refused (STS-WORKER-0053, STS-WORKER-0054) and
// rounds that came back without the worker caught up, for stats().
let barrierRefusals = 0;
let barrierRoundsMissed = 0;

/**
 * How long, in all, a read barrier may hold one request before it is
 * refused: `workers.readBarrierTimeoutMs`, read per request.
 *
 * @returns milliseconds, at least one
 */
function readBarrierTimeoutMs() {
  log.debug("Entering readBarrierTimeoutMs().");
  let n = READ_BARRIER_TIMEOUT_DEFAULT_MS;
  try {
    n = Number(config.value('workers.readBarrierTimeoutMs'));
  } catch (e) {
    log.debug("Caught in readBarrierTimeoutMs(): " +
              ((e && e.message) || e));
    // No configuration at all: the row's own default.
    n = READ_BARRIER_TIMEOUT_DEFAULT_MS;
  }
  if (!(n >= 1)) {
    n = READ_BARRIER_TIMEOUT_DEFAULT_MS;
  }
  log.debug("Leaving readBarrierTimeoutMs(). " + n + ".");
  return n;
}

/**
 * Whether a worker's answer to a sync round says it caught up: `ok`, and not
 * `caughtUp: false` from a store that coordinates.
 *
 * @param message - the worker's answer
 * @returns true when the round may stamp the worker current
 */
function roundCaughtUp(message) {
  log.debug("Entering roundCaughtUp().");
  const caught = !!(message && message.ok) &&
    (message.caughtUp !== false || message.coordinating === false);
  log.debug("Leaving roundCaughtUp(). " + caught + ".");
  return caught;
}

let nextSyncId = 1;
const pendingSyncs = new Map();

// Ask one worker to catch up, and resolve when it has. Resolves rather than
// rejects on every path: the caller is about to serve a request.
//
// ---------------------------------------------------------------------------
// ONE SYNC PER WORKER AT A TIME, SHARED BY EVERY READER IT COVERS (2026-09-13).
//
// Every reader used to send a sync message of its own. Each one is a
// `persistence.syncNow()` in the worker, which reads the change log's target
// and pulls — a database round trip or two per READER. Under the loopback
// storm a session sweep sets off that was 5,759 syncs outstanding at one
// worker inside a minute, every one of them timing out at the 5,000ms bound,
// and a pool whose connections were all held by them: the same run logged
// `Connection terminated due to connection timeout` for a minted flush.
//
// **SHARING IS SOUND IN ONE DIRECTION ONLY, AND THE RULE IS `wanted`.** A
// round started for generation W was started after W had been announced, so
// the target it reads covers every write that moved the generation to W or
// below — a reader wanting W or less may take its answer. A reader wanting MORE
// may not: that write can have committed after the round read its target. So
// it waits for ONE queued round, started when the running one settles, for the
// highest generation asked for in between. Two syncs per worker at most,
// however many readers.
//
// A round has a bound of its own (BARRIER_ROUND_MS), so a worker that never
// answers costs one round rather than wedging every later reader behind a
// sync that will not come back; a reader whose round ran out asks again, for
// up to `workers.readBarrierTimeoutMs` in all (see A BARRIER THAT RUNS OUT IS
// A REFUSAL, above).
// ---------------------------------------------------------------------------
/**
 * Waits for a worker to catch up to a generation, sharing one sync round
 * per worker among readers, round after round, until it has or
 * `workers.readBarrierTimeoutMs` has passed.
 *
 * Resolves on every path and never rejects. `false` means the worker is
 * still behind: the caller REFUSES the request (STS-WORKER-0053) and does not
 * serve it from what that worker has.
 * @param entry - the worker's table entry
 * @param wanted - the generation it must reach
 * @param stillWanted - optional; asked between rounds, and a false answer
 *   (the client went away) ends the wait at once, resolving false
 * @returns a promise of whether it caught up
 */
function barrier(entry, wanted, stillWanted) {
  log.debug('Entering barrier(). pid=' + entry.pid + ' want=' + wanted);
  if (entry.generation >= wanted) {
    log.debug('Leaving barrier(). Already current.');
    return Promise.resolve(true);
  }
  const bound = readBarrierTimeoutMs();
  const deadline = Date.now() + bound;
  log.debug("Leaving barrier().");
  // A LOOP, NOT A CHAIN (tests/no_periodic_timers.js): the rounds are retries
  // within one request's wait, bounded by its deadline.
  return (async function () {
    let missed = 0;
    for (;;) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        break;
      }
      const began = Date.now();
      const caught = await roundWithin(entry, wanted,
                                       Math.min(remaining, BARRIER_ROUND_MS));
      if (caught || entry.generation >= wanted) {
        return true;
      }
      missed += 1;
      barrierRoundsMissed += 1;
      if (stillWanted && !stillWanted()) {
        return false;
      }
      warnSparingly('STS-WORKER-0027',
                    'request_pool: worker ' + entry.pid + ' had not caught ' +
                    'up after read-barrier round ' + missed + ' (it did not ' +
                    'answer within ' + BARRIER_ROUND_MS + 'ms, or answered ' +
                    'that its pull is still running); the request keeps ' +
                    'waiting, for up to ' + bound + 'ms in all ' +
                    '(workers.readBarrierTimeoutMs), and is refused rather ' +
                    'than served from what that worker has.');
      const spent = Date.now() - began;
      const pause = Math.min(BARRIER_ROUND_SPACING_MS - spent,
                             deadline - Date.now());
      if (pause > 0) {
        await new Promise(function (resolve) {
          setTimeout(resolve, pause);
        });
      }
    }
    return entry.generation >= wanted;
  })();
}

// One round's answer for one reader, or false once `ms` has passed: the
// round itself goes on for the other readers that share it.
function roundWithin(entry, wanted, ms) {
  log.debug('Entering roundWithin(). pid=' + entry.pid + ' ms=' + ms);
  log.debug("Leaving roundWithin().");
  return new Promise(function (resolve) {
    let done = false;
    const timer = setTimeout(function () {
      if (!done) {
        done = true;
        resolve(false);
      }
    }, ms);
    syncRoundFor(entry, wanted).then(function (ok) {
      if (!done) {
        done = true;
        clearTimeout(timer);
        resolve(!!ok);
      }
    });
  });
}

/**
 * Refuses a dispatched request whose worker did not catch up within
 * `workers.readBarrierTimeoutMs` (STS-WORKER-0053): a 503 with Retry-After,
 * and its ticket dropped, since no byte of it reached a worker.
 *
 * @param entry - the worker's table entry
 * @param req - the request
 * @param res - the response
 * @param ticket - the request's read-barrier ticket, or 0
 * @param waitedMs - how long it waited
 */
function refuseBehind(entry, req, res, ticket, waitedMs) {
  log.debug('Entering refuseBehind(). pid=' + entry.pid);
  if (ticket) {
    ticketAbandoned(entry, ticket);
  }
  barrierRefusals += 1;
  warnSparingly('STS-WORKER-0053',
                'request_pool: ' + req.method + ' ' +
                require('./audit').requestPath(req) +
                ' was REFUSED with a 503: worker ' + entry.pid + ' had not ' +
                'caught up with the writes answered before it after ' +
                waitedMs + 'ms (workers.readBarrierTimeoutMs), and serving ' +
                'it from what that worker has could answer wrongly. The ' +
                'worker\'s own STS-STORE-0039 line says where its pull\'s ' +
                'time is going.');
  errorCodes.mark(res, 'STS-WORKER-0053');
  res.status(HttpStatus.SERVICE_UNAVAILABLE);
  res.set('Retry-After', '5');
  res.type('text/plain');
  res.send('The request worker that must answer this request has not yet ' +
           'caught up with writes answered before it, so it was refused ' +
           'rather than answered from a copy that may be stale. Try again ' +
           'shortly; the service log says why.\n');
  log.debug("Leaving refuseBehind().");
}

/**
 * Proxies a dispatched request once its worker has caught up, and refuses
 * it once `workers.readBarrierTimeoutMs` has passed without (#2026-11-14's
 * change: never served from what a behind worker has). A client that went
 * away while it waited is handed to proxy(), which drops its ticket.
 *
 * @param entry - the worker's table entry
 * @param req - the request
 * @param res - the response
 * @param wanted - the generation the worker must reach
 * @param ticket - the request's read-barrier ticket
 * @param timing - optional; the request's phase stamps (#820)
 * @param body - optional; what was read of the body already (#820)
 * @returns a promise that settles once the request was proxied or refused
 */
function proxyAfterBarrier(entry, req, res, wanted, ticket, timing, body) {
  log.debug('Entering proxyAfterBarrier(). pid=' + entry.pid);
  const began = Date.now();
  const gone = function () {
    return !!(res.destroyed || res.closed || res.writableEnded);
  };
  log.debug("Leaving proxyAfterBarrier().");
  return barrier(entry, wanted, function () {
    return !gone();
  }).then(function (caught) {
    if (timing) {
      timing.barrierDone = Date.now();
    }
    if (!caught && !gone()) {
      refuseBehind(entry, req, res, ticket, Date.now() - began);
      return;
    }
    proxy(entry, req, res, wanted, ticket, timing, body);
  });
}

// The round a reader wanting `wanted` may take its answer from: the running
// one if it covers that generation, otherwise the one queued behind it.
function syncRoundFor(entry, wanted) {
  log.debug('Entering syncRoundFor(). pid=' + entry.pid + ' want=' + wanted);
  const running = entry.syncing;
  if (!running || running.settled) {
    log.debug("Leaving syncRoundFor(). A new round.");
    return startSyncRound(entry, wanted).promise;
  }
  if (running.wanted >= wanted) {
    log.debug("Leaving syncRoundFor(). The running round covers it.");
    return running.promise;
  }
  if (entry.syncQueued) {
    // RAISED, NOT REPLACED: everybody already waiting on the queued round
    // still wants no more than it did, and the round reads `wanted` only when
    // it starts.
    if (entry.syncQueued.wanted < wanted) {
      entry.syncQueued.wanted = wanted;
    }
    log.debug("Leaving syncRoundFor(). Joined the queued round.");
    return entry.syncQueued.promise;
  }
  const queued = { wanted: wanted, promise: null };
  queued.promise = running.promise.then(function () {
    if (entry.syncQueued === queued) {
      entry.syncQueued = null;
    }
    // Another round may have covered it while this one waited.
    if (entry.generation >= queued.wanted) {
      return true;
    }
    return startSyncRound(entry, queued.wanted).promise;
  });
  entry.syncQueued = queued;
  log.debug("Leaving syncRoundFor(). Queued a round behind the running one.");
  return queued.promise;
}

// One sync message to one worker, settled by its answer, by the bound, or by a
// channel that would not take the message. Resolves `ok` and never rejects.
function startSyncRound(entry, wanted) {
  log.debug('Entering startSyncRound(). pid=' + entry.pid + ' want=' +
            wanted);
  const id = nextSyncId++;
  syncRounds++;
  // WHAT THE ROUND COVERS IS THE GENERATION NOW, not only what was asked for
  // (#820): a round started now reads a target covering every write already
  // announced — the sharing rule above. A session-mode reader asks for less
  // than the generation, and stamping only that would leave the worker looking
  // behind to the next global reader for writes this round already pulled.
  const round = { wanted: Math.max(wanted, generation), settled: false,
                  promise: null };
  // SET BEFORE THE MESSAGE IS SENT, because a channel that refuses it settles
  // the round synchronously below, and a round recorded after it had settled
  // would read as running to every reader after it.
  entry.syncing = round;
  let settle = null;
  round.promise = new Promise(function (resolve) {
    settle = resolve;
  });
  let timer = null;
  const finish = function (message) {
    log.debug("Entering finish().");
    if (round.settled) {
      log.debug("Leaving finish(). Already settled.");
      return;
    }
    round.settled = true;
    if (timer) {
      clearTimeout(timer);
    }
    pendingSyncs.delete(id);
    // STAMPED WITH THE GENERATION THAT WAS ASKED FOR, not the one now: a
    // write that landed while this barrier ran bumps the counter again and
    // must make this worker stale again. Stamping `generation` here would
    // mark it current for a write it has not seen. And NEVER BACKWARDS: two
    // rounds can settle out of order, and the earlier one's generation is
    // the smaller.
    // AND ONLY WHEN IT SAYS IT CAUGHT UP (2026-11-14): `ok` with
    // `caughtUp: false` is a worker whose syncNow() gave up at its own
    // deadline, still behind. See A BARRIER THAT RUNS OUT IS A REFUSAL.
    const caught = roundCaughtUp(message);
    if (caught && !(entry.generation >= round.wanted)) {
      entry.generation = round.wanted;
    }
    if (entry.syncing === round) {
      entry.syncing = null;
    }
    settle(caught);
    log.debug("Leaving finish().");
  };
  timer = setTimeout(function () {
    finish({ ok: false });
  }, BARRIER_ROUND_MS);
  pendingSyncs.set(id, finish);
  try {
    entry.child.send({ sync: true, id: id });
  } catch (e) {
    log.debug("Caught in startSyncRound(): " + ((e && e.message) || e));
    finish({ ok: false });
  }
  log.debug('Leaving startSyncRound(). id=' + id);
  return round;
}

/**
 * Delivers a worker's answer to a sync round.
 *
 * @param entry - the worker's table entry
 * @param message - the worker's message, carrying the round's `id`
 */
function receiveSync(entry, message) {
  log.debug("Entering receiveSync().");
  const waiter = pendingSyncs.get(message.id);
  if (!waiter) {
    log.debug("Leaving receiveSync().");
    return;
  }
  pendingSyncs.delete(message.id);
  waiter(message);
  log.debug("Leaving receiveSync().");
}

/**
 * The front process's own read barrier for a request it keeps: syncNow()
 * again and again until it says it caught up (or that the store does not
 * coordinate), for up to `workers.readBarrierTimeoutMs`.
 *
 * @param persistence - the persistence module
 * @param stillWanted - asked between attempts; false (the client went)
 *   ends the wait, resolving false
 * @returns a promise of whether this process caught up
 */
function catchUpHere(persistence, stillWanted) {
  log.debug("Entering catchUpHere().");
  const deadline = Date.now() + readBarrierTimeoutMs();
  log.debug("Leaving catchUpHere().");
  // A LOOP, NOT A CHAIN (tests/no_periodic_timers.js), as in barrier().
  return (async function () {
    for (;;) {
      const began = Date.now();
      const state = await persistence.syncNow();
      if (!state || state.caughtUp !== false ||
          state.coordinating === false) {
        return true;
      }
      barrierRoundsMissed += 1;
      if (Date.now() >= deadline || (stillWanted && !stillWanted())) {
        return false;
      }
      const pause = Math.min(BARRIER_ROUND_SPACING_MS - (Date.now() - began),
                             deadline - Date.now());
      if (pause > 0) {
        await new Promise(function (resolve) {
          setTimeout(resolve, pause);
        });
      }
    }
  })();
}

/**
 * Refuses a request the front process keeps when it could not catch up
 * within `workers.readBarrierTimeoutMs` (STS-WORKER-0054).
 *
 * @param req - the request
 * @param res - the response
 * @param waitedMs - how long it waited
 */
function refuseBehindHere(req, res, waitedMs) {
  log.debug("Entering refuseBehindHere().");
  barrierRefusals += 1;
  warnSparingly('STS-WORKER-0054',
                'request_pool: ' + req.method + ' ' +
                require('./audit').requestPath(req) +
                ' was REFUSED with a 503: the front process had not caught ' +
                'up with the change log after ' + waitedMs + 'ms ' +
                '(workers.readBarrierTimeoutMs), and answering from its own ' +
                'copy could answer wrongly. Its STS-STORE-0039 line says ' +
                'where the pull\'s time is going.');
  errorCodes.mark(res, 'STS-WORKER-0054');
  res.status(HttpStatus.SERVICE_UNAVAILABLE);
  res.set('Retry-After', '5');
  res.type('text/plain');
  res.send('This service has not yet caught up with writes answered before ' +
           'this request, so it was refused rather than answered from a ' +
           'copy that may be stale. Try again shortly; the service log says ' +
           'why.\n');
  log.debug("Leaving refuseBehindHere().");
}

// ---------------------------------------------------------------------------
// THE MIDDLEWARE. Everything above exists for these forty lines.
//
// It is installed in app.js ABOVE every route and BELOW the realm middleware —
// above, because a dispatched request must not be handled here; below, because
// the realm is what the worker has to be told and app.js's first middleware is
// what works it out.
// ---------------------------------------------------------------------------
/**
 * Builds the dispatch middleware that streams a dispatched request to a
 * worker and its answer back.
 *
 * In a request worker it is a pass-through. A request kept here runs the
 * read barrier for this process first.
 * @param options - optional; `enterRealm` is app.js's realm middleware
 * @returns the express middleware
 */
function middleware(options) {
  log.debug("Entering middleware().");
  // `enterRealm` is app.js's realm middleware, asked once more for a request
  // kept here that it could not place in a realm before the catch-up below.
  const enterRealm = options && typeof options.enterRealm === 'function'
    ? options.enterRealm : null;
  if (IS_REQUEST_WORKER) {
    // A worker HANDLES requests; it does not dispatch them. Returning a bare
    // pass-through rather than checking on every request keeps the hot path in
    // a worker free of a test whose answer cannot change.
    log.debug('request_pool: this process is a request worker, so the ' +
              'dispatch middleware is a pass-through.');
    log.debug("Leaving middleware().");
    return function (req, res, next) { next(); };
  }
  log.debug("Leaving middleware().");
  return function (req, res, next) {
    if (!dispatched(req.originalUrl || req.url)) {
      // ---------------------------------------------------------------------
      // KEPT HERE — AND THIS PROCESS CATCHES UP FIRST (2026-09-08).
      //
      // The front process was the ONE participant in this service that never
      // ran a read barrier. Every dispatched request gets one before it
      // reaches a worker; a request kept here got none, so this process
      // answered from whatever it had last pulled on its timer.
      //
      // `/tls` does not need it — its whole content is the connection in front
      // of it. **The two truststore doors DO (2026-09-12)**: they are a console
      // page behind a session and an API behind a token, answered by a process
      // that did not mint either, which is exactly the case the next sentence
      // describes. It was written for the next entry, and it is here rather
      // than in a comment because the list is exactly where somebody adds a
      // path without thinking about staleness. It was written when
      // `/admin/spiffe` was briefly on the list: a console page behind a
      // session, answered by a process that could not yet see the session a
      // worker had just minted. That path is dispatched again — `spiffe_ca.js`
      // shares the authority now — and the lesson it taught is worth keeping.
      //
      // `syncNow()` rather than the generation check, because the generation
      // is a property of the WORKERS and this process is not one of them; and
      // it resolves rather than rejects on a store that cannot be read, so
      // the request is answered from what this process has — which is what
      // every other caller of it already does.
      // ---------------------------------------------------------------------
      if (!readYourWrite()) {
        next();
        return;
      }
      // THE LIVENESS PROBE CATCHES UP ON NOTHING (#624): it reads no state,
      // and the wait below is up to 2,000 ms plus a store round trip, which a
      // probe with a 5 s timeout cannot afford on a busy node. See
      // ANSWERED_AT_ONCE, and `OPTIONS *` beside it (answeredAtOnce()).
      if (answeredAtOnce(req.originalUrl || req.url)) {
        next();
        return;
      }
      // Required HERE rather than at the top of the file, for the reason
      // start() gives below: this file is loaded by app.js, above every
      // protocol module, so a top-level require would pull the store into the
      // router's position. By now it is a cache hit.
      const persistence = require('../persistence/persistence');
      // **AND IT WAITS FOR WHAT A WORKER HAS ANSWERED FIRST (2026-09-14).**
      // `syncNow()` pulls what is COMMITTED, and a write a worker answered a
      // moment ago may not be yet — that is exactly the window the tickets
      // exist for, and a dispatched reader waits them out below. This process
      // did not: a console sign-in finished on a surface worker and the very
      // next request, to `/admin/tls/trust`, was answered here 30ms later with
      // a 401, because the session was answered and not committed.
      // `sts_realm_administrators` failed on it in `dispatch` mode. No worker
      // answers this request, so none is exempted (`servedBy` null).
      // **AND A CATCH-UP THAT RUNS OUT IS A REFUSAL HERE TOO (2026-11-14)**,
      // for the reason above barrier(): syncNow() gives up at its own
      // deadline and says so (`caughtUp: false`), and answering then was
      // answering from a copy it had just said was behind.
      const keptSince = Date.now();
      awaitCommitConfirmations(null).then(function () {
        return catchUpHere(persistence, function () {
          return !(res.destroyed || res.closed || res.writableEnded);
        });
      }).catch(function (e) {
        log.debug('request_pool: the front process could not catch up before ' +
                  'answering ' + require('./audit')
                    .requestPath(req) + ': ' +
                  e.message);
        return true;
      }).then(function (caught) {
        if (caught === false) {
          if (!(res.destroyed || res.closed || res.writableEnded)) {
            refuseBehindHere(req, res, Date.now() - keptSince);
          }
          return;
        }
        // **AND A REALM THE CATCH-UP BROUGHT IS ENTERED NOW (2026-09-15).**
        // app.js placed this request in a realm before the wait above, so a
        // realm a worker created a moment ago was unknown then and the
        // `/realm/<id>` prefix was left on the path — which the router answers
        // `Cannot POST`. A request already in a realm is not asked again;
        // `enterRealm` calls `next()` itself whether or not it matches now.
        if (!req.realm && enterRealm) {
          enterRealm(req, res, next);
          return;
        }
        next();
      });
      return;
    }
    // THE ROUTING POLICY, IN ONE LINE. A path named in `workers.fanout` goes to
    // the least-loaded worker whatever it carries; everything else dispatched
    // is stuck to the session or flow it belongs to. See fanoutPrefixes().
    const url = req.originalUrl || req.url;
    // AND WHICH POOL FIRST — the hosted surfaces have workers of their own when
    // `workers.surfaceCount` says so. Everything below is the same in either
    // pool; see the two-pools block above the worker table.
    const pool = poolFor(url);
    const key = fansOut(url) ? mutationKeyOf(req, url)
                             : affinityKeyOf(req, pool);
    // BATCH TRAFFIC WAITS FOR ITS LANE FIRST (2026-09-14) — see the batch
    // lane's header. Only where the pool has workers to protect: a pool that
    // is empty, gave up or is stopping is answered below exactly as before.
    if (isBatch(url) && size(pool) && !givenUp[pool] && !stopped &&
        readyWorkers(pool).length) {
      admitBatch(pool, req, res, function (release) {
        res.on('finish', release);
        res.on('close', release);
        route(laneWorkers(pool));
      });
      return;
    }
    route(null);
    // THE ROUTING AND THE BARRIER, as a function so that a batch request can
    // run it when its lane has room. A HOT PATH — every dispatched request
    // passes through it — so no Entering/Leaving pair, for the reason the
    // middleware around it has none: it would drown the log.
    function route(among) {
      const entry = workerFor(key, pool, among);
      if (!entry) {
        if (!size(pool) || givenUp[pool] || stopped) {
          // No pool is configured, or it gave up, or we are shutting down.
          // Handled here, which is the supported configuration rather than a
          // degraded one. (A SURFACE pool that is configured never reaches
          // this with `size(pool)` zero or given up — poolFor() has already
          // sent the request to the protocol pool — so this is the protocol
          // pool's line.)
          next();
          return;
        }
        // A pool IS configured and has no worker to give. Refused rather than
        // handled here — see the header: the same path served from two
        // processes depending on timing is the bug this is avoiding.
        log.error(errorCodes.tag('STS-WORKER-0028') +
          'request_pool: ' + req.method + ' ' +
          require('./audit').requestPath(req) + ' matched the ' +
          'dispatch list and no ' + pool + ' worker is serving, so it is ' +
          'refused. Handling ' +
          'it here instead would mean this path is answered by whichever ' +
          'process happened to be available, out of two that do not share ' +
          'state.');
        errorCodes.mark(res, 'STS-WORKER-0028');
        res.status(HttpStatus.SERVICE_UNAVAILABLE);
        res.set('Retry-After', '5');
        res.type('text/plain');
        res.send('No request worker is available. This path is dispatched to ' +
                 'the worker pool (workers.dispatch) and the pool is empty; ' +
                 'the service log says why.\n');
        return;
      }
      // ---------------------------------------------------------------------
      // THE BARRIER, BEFORE THE REQUEST IS SENT AND NOT AFTER.
      //
      // The generation is read HERE and carried into the proxy, so a write that
      // lands while this request is in flight does not retroactively make this
      // worker look current for it. A request only waits when the worker chosen
      // for it is actually behind, which after a quiet second is never.
      // ---------------------------------------------------------------------
      // ANSWERED-BUT-UNCOMMITTED WRITES FIRST, and only then the generation.
      // The two are different questions: this one is "has everything that has
      // been answered actually landed in the store", which no generation can
      // express because the generation does not move until it has. Without it a
      // reader that arrives inside that window never waits at all — measured as
      // stale reads with zero barrier timeouts.
      // WHEN IT ARRIVED, for where its time goes (#820): the waits below
      // and the worker's answer are measured from here.
      const timing = { arrived: Date.now(), ticketDone: 0, barrierDone: 0 };
      if (!readYourWrite()) {
        timing.ticketDone = timing.barrierDone = timing.arrived;
        proxy(entry, req, res, generation, undefined, timing);
        return;
      }
      // ONE TICKET PER DISPATCHED REQUEST, TAKEN BEFORE IT IS SENT. Anything
      // that arrives after this line necessarily sees this request
      // outstanding, which is the property taking it on `finish` could not
      // give.
      // **WAIT FIRST, THEN TAKE THE TICKET.** The other order deadlocks: the
      // request would be waiting for a ticket it holds itself, which nothing
      // can confirm until it has finished. So this waits for everything
      // dispatched BEFORE it, and only then registers itself as outstanding
      // for everything that comes after.
      // SESSION OR GLOBAL (#820): a request carrying client keys waits for
      // its own client's writes only — see SESSION READ-YOUR-WRITE, above
      // dispatchTicket(). `keys` null is today's global wait, unchanged.
      const session = readYourWriteMode() === 'session';
      const keys = session ? sessionKeysFor(req, pool, entry) : null;
      if (keys) {
        sessionDispatches++;
        pruneClientStates();
        // A token request a browser's cookie keys (the console's and the
        // portal's own refreshes) waits for REVOKE_KEY too. See THE WRITES
        // A REFRESH MUST NOT ANSWER AHEAD OF.
        waitThenProxy(keys, null, false, tokenRequest(req));
        return;
      }
      // A CODE EXCHANGE IS READ BEFORE IT WAITS (#820): keyed by its code
      // when the pool knows the code, global otherwise. See THE CODE
      // EXCHANGE, KEYED BY ITS CODE, above. The body read goes into the
      // ticket phase of `timing`, which starts at arrival.
      if (session && codeExchangeCandidate(req)) {
        readCodeExchangeBody(req, res, function (body) {
          if (!body) {
            // The client went away, or its request failed, before the body
            // was in. Nothing was dispatched and no ticket was taken.
            log.debug('request_pool: ' + req.method + ' ' +
                      require('./audit').requestPath(req) +
                      ' was not sent to a worker: its body did not arrive.');
            if (!res.destroyed && !res.writableEnded) {
              res.destroy();
            }
            return;
          }
          const codeKeys = codeKeysOf(body);
          if (codeKeys) {
            codeKeyedDispatches++;
            pruneClientStates();
            // A code redemption is still a back channel's write: filed
            // under SHARED_KEY as well as its code. It waits for REVOKE_KEY:
            // a code minted from a session signed out since is not redeemed
            // ahead of the sign-out.
            waitThenProxy(codeKeys, body, true, true);
            return;
          }
          const refreshKeys = refreshKeysOf(body);
          if (refreshKeys) {
            refreshKeyedDispatches++;
            pruneClientStates();
            // NOT filed under SHARED_KEY. It waits for that key, so an
            // issuance this process could not read still holds it, and
            // the next refresh of another token does not wait for this
            // one. See THE REFRESH GRANT, KEYED BY ITS TOKEN. It waits for
            // REVOKE_KEY: a sign-out, a revocation or a disabled account
            // answered before it is not answered ahead of (the review of
            // #879).
            waitThenProxy(refreshKeys, body, false, true);
            return;
          }
          globalDispatches++;
          waitThenProxy(null, body, true, false);
        });
        return;
      }
      globalDispatches++;
      waitThenProxy(null, null, true, false);

      // THE WAITS AND THE DISPATCH, for keys already decided (null: global)
      // and a body already read (null: streamed from `req`). `shared`: this
      // request's write is a back channel's — no browser's own — and is
      // filed under SHARED_KEY too, so every keyed request waits for it.
      // `revokeWait`: a keyed token request, which waits for REVOKE_KEY as
      // well. A request that may end what a refresh token rests on is filed
      // under REVOKE_KEY (revokingRequest()); its answer may file it there
      // too (REVOKING_HEADER, in proxy()). A HOT PATH, for route()'s reason.
      function waitThenProxy(keys, body, shared, revokeWait) {
        // A keyed request waits for its keys AND for SHARED_KEY: the
        // writes of requests no browser made (see SHARED_KEY).
        let waitKeys = keys ? keys.concat([SHARED_KEY]) : null;
        if (waitKeys && revokeWait) {
          waitKeys.push(REVOKE_KEY);
          revokeWaits++;
        }
        let fileKeys = shared ? (keys || []).concat([SHARED_KEY]) : keys;
        if (session && revokingRequest(req)) {
          fileKeys = (fileKeys || []).concat([REVOKE_KEY]);
          revokingDispatches++;
        }
        awaitCommitConfirmations(entry, waitKeys).then(function () {
          timing.ticketDone = Date.now();
          const ticket = dispatchTicket(entry, req.method + ' ' +
            String(req.originalUrl || req.url || '').split('?')[0],
            fileKeys);
          // WHAT THIS PROCESS ITSELF HAS WRITTEN SINCE THE LAST REQUEST,
          // before the generation is read — a bump after this line would be
          // a bump this request does not wait for. See noteLocalWrites().
          noteLocalWrites(localWriteCount(), localWriteKinds());
          const wanted = waitKeys ? sessionWanted(waitKeys, entry)
            : generation;
          if (entry.generation >= wanted) {
            timing.barrierDone = timing.ticketDone;
            proxy(entry, req, res, wanted, ticket, timing, body);
            return;
          }
          // CAUGHT UP, OR REFUSED — never served behind (2026-11-14).
          return proxyAfterBarrier(entry, req, res, wanted, ticket, timing,
                                   body);
        });
      }
    }
  };
}

// One request, streamed to a worker and streamed back. The front process copies
// no body into memory and parses nothing: `req` is piped in and the answer is
// piped out.
// Above this declared body size a proxied request's headers are sent to its
// worker at once; see the block above the body's `data` handler in proxy(). The
// body parsers' own limit (`common/app.js`), which is the size past which a
// body is either refused on its headers or streamed.
const PROMPT_HEADERS_BYTES = CommonProperties.PROMPT_HEADERS_BYTES;

// The largest body proxy() keeps a copy of, so that a request none of whose
// bytes reached its worker can be sent again (#77). Every body the service
// accepts in JSON, a form or a SCIM call is far below it; a dataset upload is
// above it and is simply never repeated.
const REPLAY_BODY_BYTES = CommonProperties.REPLAY_BODY_BYTES;

// The largest header block proxy() reads back from a worker's ANSWER (#1225).
// Node's HTTP parser refuses a block past 16 KiB by default, and on this hop
// that refusal was a 502 naming STS-WORKER-0030 — "the request worker went
// away" — for an answer the worker had produced correctly: on 8081 a SAML 2.0
// Response on the Redirect binding, signed and with its assertion encrypted,
// is 19,633 characters in its `Location`. The hop is between this process and
// its own thread, so it must not be what decides how large an answer's
// headers may be; with no request workers the same answer is delivered.
// A MEBIBYTE, NOT A SETTING: it bounds memory on a trusted hop rather than
// anything a client sends (the listener's own limit on REQUEST headers is
// unchanged), and nothing this service builds comes near it — a Redirect
// message is warned about from saml2.redirectWarnLength (8000) on.
const WORKER_ANSWER_MAX_HEADER_BYTES =
  CommonProperties.WORKER_ANSWER_MAX_HEADER_BYTES;

// How many requests were sent again that way, for stats().
let replayCount = 0;

// One answered request's phases, to `request_phases.js` (#820, #887): the
// front's ticket and barrier, how long it waited to be given a socket, and
// from that socket until the worker's middleware — what one `queue` number
// used to cover. The worker reports the rest. Hot path: every dispatched
// request. No Entering/Leaving pair.
function notePhases(req, timing, answeredAt, worker, socketAt, askedAt) {
  const waits = requestPhases.connectionWaits(askedAt, socketAt,
    worker && worker.arrived);
  requestPhases.record(requestPhases.routeOf(req.method,
                                             req.originalUrl || req.url), {
    ticket: timing.ticketDone - timing.arrived,
    barrier: timing.barrierDone - timing.ticketDone,
    connect: waits.connect,
    loop: waits.loop,
    handler: worker ? worker.handler : undefined,
    commit: worker ? worker.commit : undefined,
    bridge: worker ? worker.bridge : undefined,
    total: answeredAt - timing.arrived
  });
}

/**
 * Streams one request to a worker and the answer back, copying no body.
 *
 * @param entry - the worker's table entry
 * @param req - the request
 * @param res - the response
 * @param atGeneration - the generation the worker was brought to
 * @param ticket - the request's read-barrier ticket
 * @param timing - when it arrived and its waits ended, for
 *   `request_phases.js` (#820); optional
 * @param body - optional; what readCodeExchangeBody() already read of the
 *   request's body, `{ chunks, ended }`, written to the worker first and
 *   unchanged, with the rest (when not ended) streamed from `req` (#820)
 */
function proxy(entry, req, res, atGeneration, ticket, timing, body) {
  log.debug('Entering proxy(). pid=' + entry.pid + ' ' + req.method + ' ' +
            require('./audit').requestPath(req));
  // -------------------------------------------------------------------------
  // A CLIENT THAT LEFT WHILE THE REQUEST WAITED IS NOT SENT TO THE WORKER AT
  // ALL (#624, 2026-10-14).
  //
  // The middleware holds a request for the ticket wait and the read barrier
  // BEFORE calling this — up to 2,000 ms and 5,000 ms — and the handlers at
  // the foot of this function, which are what notice a client going away,
  // are hung only here. A client that left during the wait had already
  // emitted every event they listen for: the response's `close`, and the
  // request's `end`, which a destroyed request never emits (measured on node
  // 22: a GET whose client left before anything read it is `destroyed` and
  // `complete`, and `end` never comes). So, before this check:
  //
  //   * `upstream.end()` was never called, and node sends a client request's
  //     headers only with its first write or its end — the worker was handed
  //     a connection with NOTHING on it;
  //   * the worker's HTTP parser, not its app, answered it: a 408 when
  //     `headersTimeout` (70 s, request_worker.ts) ran out, noticed on node's
  //     30 s connection check — so 70 to 100 s later, holding one of the
  //     worker's `workers.maxSockets` places and an `inFlight` all that time;
  //   * that 408 arrived here as an answer, so finish() ARMED the ticket — and
  //     the worker, which never saw a request, never ran a handler and had no
  //     `finish` or `close` to announce it from, never named it.
  //
  // That is exactly the pair STS-WORKER-0008 reported twice on 8081 under the
  // 10M LDAP load (#624): `GET /healthcheck … answered 31.0s ago (dispatched
  // 132.0s ago); that worker has announced 6 commit(s) since without naming
  // it: LOST`, each dispatched as worker 4 missed a read barrier, answered
  // 93 to 96 s after it was finally sent, and every read on the other worker
  // paying the 2,000 ms bound until it was dropped thirty seconds later.
  //
  // **A REQUEST NOBODY IS WAITING FOR IS ONE NOBODY IS OWED**, which is
  // ticketAbandoned()'s argument and why the ticket is dropped rather than
  // armed: no byte of it reaches a worker, so no handler runs and nothing can
  // have been written. `res.destroyed` and `res.closed` are what node sets
  // when the client's socket went; a response this process already ended is
  // not proxied either.
  // -------------------------------------------------------------------------
  if (res.destroyed || res.closed || res.writableEnded) {
    if (ticket) {
      ticketAbandoned(entry, ticket);
    }
    log.debug('request_pool: ' + req.method + ' ' +
              require('./audit').requestPath(req) + ' was not ' +
              'sent to worker ' + entry.pid + ': its client went away while ' +
              'it waited for the read barrier.');
    log.debug('Leaving proxy(). The client had gone.');
    return;
  }
  entry.inFlight++;
  // For the pool's response time (#327); see noteAnswered().
  const dispatchedAt = Date.now();
  let done = false;
  // WHETHER THE WORKER EVER GOT AS FAR AS AN ANSWER. It decides which of the
  // two ticket endings this request has — see ticketAbandoned(), which is the
  // one for a request the client was handed a 502 for.
  let answered = false;
  // WHETHER THIS PROCESS ENDED THE UPSTREAM REQUEST ITSELF, because the client
  // went away first. See the response's `close` handler at the foot.
  let clientGone = false;
  // When the worker's answer arrived, and the phases it reported (#820).
  let answeredAt = 0;
  let workerPhases = null;
  // When the front asked the agent for a socket, and when the agent gave
  // it one (#887). A request past `workers.maxSockets` waits in the agent
  // between the two. The first ask stands; a retry's later socket replaces
  // the first, so the wait runs until the connection that answered.
  let askedAt = 0;
  let socketAt = 0;
  const finish = function (lost) {
    log.debug("Entering finish().");
    if (!done) {
      done = true;
      entry.inFlight--;
      entry.served++;
      if (!lost) {
        noteAnswered(entry.pool, Date.now() - dispatchedAt);
        if (timing && answeredAt) {
          notePhases(req, timing, answeredAt, workerPhases, socketAt, askedAt);
        }
      }
      // THE TICKET IS TAKEN AT DISPATCH NOW, NOT HERE — see dispatchTicket().
      // Taking it on `finish` left a window the client could drive straight
      // through: `finish` fires after the response has been flushed, so a
      // client that sends its next request the moment it has the answer
      // arrived before its ticket existed, waited for nothing, and was served
      // by a worker that had not seen the write. Measured exactly: register a
      // client then immediately ask for a token and the registration is
      // overwritten by the stale reader; put four seconds between them and it
      // survives.
      if (ticket) {
        // A REQUEST THE WORKER NEVER ANSWERED RELEASES ITS TICKET INSTEAD OF
        // ARMING IT. `ticketFinished()` is what makes a ticket block readers,
        // and the worker only announces tickets for responses IT completed —
        // so arming one the worker never saw is a ticket nothing will ever
        // clear. That is the wedge ticketAbandoned() documents.
        if (lost) {
          ticketAbandoned(entry, ticket);
        } else {
          ticketFinished(entry, ticket);
        }
      }
      // ----------------------------------------------------------------
      // NEITHER A SECOND TICKET NOR A GENERATION BUMP IS TAKEN HERE, and both
      // were tried (2026-09-07).
      //
      // A SECOND TICKET, marked synchronously on `finish` so that a reader
      // arriving before the announcement could see something in flight: it was
      // redundant once the ticket moved to DISPATCH, because the dispatched
      // ticket already covers that window and is not cleared until the worker
      // says its flush covered it.
      //
      // A GENERATION BUMP on a write-method request finishing: it named a
      // write that had not landed. `persistence.js` schedules its flush a tick
      // after the response, so a reader released on that bump was told it was
      // current before the change log could possibly have held the row. The
      // bump is in receiveCommitted() now, on the worker's own `wrote` flag,
      // which is the only thing that knows whether anything was actually
      // written — and gates it, so a request that wrote nothing does not make
      // every other worker stale for no reason.
      // ----------------------------------------------------------------
    }
    log.debug("Leaving finish().");
  };

  const headers = Object.assign({}, req.headers);
  // AN HTTP/2 REQUEST'S AUTHORITY IS ITS HOST, AND THE TWO MAY NOT DISAGREE
  // (#407; RFC 9113 section 8.3.1). The app's own `init` has already applied
  // this (common/http2_express.ts), so a request refused here is one that
  // reached the pool some other way; the rule is asked again rather than
  // trusted, because the worker believes the `host` this process sends it.
  if (Http2Express.hostProblem(headers)) {
    if (ticket) {
      ticketAbandoned(entry, ticket);
    }
    Http2Express.refuseHostMismatch(res);
    log.debug('Leaving proxy(). :authority and host disagree.');
    return;
  }
  // AN HTTP/2 REQUEST'S PSEUDO-HEADERS STAY ON ITS HOP (#407). Node hands
  // `:method`, `:path`, `:scheme` and `:authority` over in `req.headers`, and
  // a name starting with a colon is not an HTTP/1.1 field name: node's
  // client throws ERR_INVALID_HTTP_TOKEN on it, so every HTTP/2 request a
  // worker would have answered failed here. The method and path go on the
  // request line below; the authority went into `host` above.
  Object.keys(headers).forEach(function (name) {
    if (name.charAt(0) === ':') {
      delete headers[name];
    }
  });

  // ---------------------------------------------------------------------
  // THE CLIENT'S HOP-BY-HOP HEADERS STAY ON THE CLIENT'S HOP, AND THIS HOP
  // SAYS `Connection: close` (#77, 2026-09-26).
  //
  // The answer's hop-by-hop headers were dropped below and the request's
  // were not, so a client's `Connection: keep-alive` reached the worker as
  // if this process had said it (RFC 9110 section 7.6.1: a proxy removes
  // them, and every header the Connection field names).
  //
  // **AND WITHOUT THE `close` THE AGENT'S `keepAlive: false` WAS NOT WHAT IT
  // SAID.** Node's client sends `Connection: keep-alive` from any agent whose
  // `maxSockets` is finite — `workers.maxSockets` is — and when a request is
  // queued behind that cap, the agent hands it the socket the previous
  // answer just freed. Measured with this agent: 336 of 400 requests
  // written on a reused connection. So the race the agent's own comment
  // refuses keep-alive to avoid — a request written onto a connection the
  // worker is closing — was open exactly when the pool was busiest. With
  // `close` the worker ends the connection after its answer, node's client
  // sees it in the answer and never frees the socket for reuse, and every
  // dispatched request has a connection of its own.
  //
  // The framing headers are kept even when the Connection field names them:
  // they describe the body this process is about to send.
  // ---------------------------------------------------------------------
  String(headers.connection || '').split(',').forEach(function (named) {
    const name = named.trim().toLowerCase();
    if (name && name !== 'content-length' && name !== 'transfer-encoding') {
      delete headers[name];
    }
  });
  delete headers['keep-alive'];
  delete headers['proxy-connection'];
  headers.connection = 'close';

  // ---------------------------------------------------------------------
  // THE CLIENT CERTIFICATE, AND THE HEADERS A CLIENT MAY NOT SET.
  //
  // Several surfaces here decide on the TLS CONNECTION rather than on the
  // request: RFC 8705 binds an access token to the certificate that completed
  // the handshake, SCIM offers a client-certificate scheme, and `/xacml/pep/*`
  // admits a remote PEP only on a certificate this service VERIFIED whose DN
  // resolves to a directory entry holding `REMOTE_PEPS`. A proxied request
  // arrives in the worker on a unix socket, which has no peer certificate at
  // all — so without this, dispatching would silently turn every one of those
  // into "no certificate presented".
  //
  // **STRIPPED FIRST, ALWAYS.** These headers are how the worker learns the
  // certificate, so a client that could set them itself could claim a verified
  // certificate for any subject — which on `/xacml/pep/*` is the difference
  // between a gate and a doorway. They are deleted from what the client sent
  // BEFORE the real values are written, so a forged one cannot survive even if
  // this process later decides there is no certificate to forward.
  // ---------------------------------------------------------------------
  delete headers[PEER_CERT_HEADER];
  delete headers[PEER_AUTHORIZED_HEADER];
  delete headers[LISTENER_HEADER];
  headers[LISTENER_HEADER] = listenerMap.listenerOf(req);
  // THE CLIENT'S JA4 FINGERPRINT (#62 P0), for the same reason as the
  // certificate: a client that could set it could claim any TLS stack.
  const helloModule = clientHelloModule();
  delete headers[helloModule.FORWARD_HEADER];
  // Nothing a client says about whose directory connections should close may be
  // believed. See LDAP_DROP_HEADER.
  delete headers[LDAP_DROP_HEADER];
  // THE THREE ANSWER MARKS A WORKER SETS FOR THIS PROCESS (REVOKING_HEADER,
  // SETTINGS_HEADER, LISTENER_ROOT_HEADER) are read only off a worker's
  // answer, never off a request, so a caller's copy decides nothing today.
  // It is deleted anyway, as every other `x-sts-` name is: a handler that
  // ever reflected a request header onto its answer would otherwise let a
  // client make this process hold an answer for a settings catch-up or a
  // listener, or read it as revoking.
  delete headers[REVOKING_HEADER];
  delete headers[SETTINGS_HEADER];
  delete headers[LISTENER_ROOT_HEADER];
  // THE COOKIE HEADER AS THE BROWSER SENT IT, AND THAT IT CAME OVER TLS, so
  // that the worker translates the names by ITS view of the realm's mode
  // (`common/cookie_wire.ts`, A REQUEST A WORKER ANSWERS; GitHub Actions run
  // 43884417831). This process translated by its own view, which lags a
  // worker's `config/set global.mode` by up to a second. Both headers are
  // stripped from what the client sent first, as the certificate's are: a
  // client that could set the flag could have a cleartext request read as
  // TLS. A relayed request carries neither, and goes as translated.
  const wire = cookieWireModule();
  delete headers[wire.TLS_HEADER];
  delete headers[wire.PREFIX_HEADER];
  if (req.stsWireTls) {
    headers[wire.TLS_HEADER] = '1';
    if (req.stsWireCookie) {
      headers.cookie = req.stsWireCookie;
    } else {
      delete headers.cookie;
    }
  }
  // THE POOL'S OWN COOKIE IS THE POOL'S. Removed from what the worker sees so
  // that no handler can come to depend on a routing detail, and so that it
  // cannot be confused with an application cookie by anything that enumerates
  // them — `/admin/logout` draws a list of cookies, and a routing token in it
  // would be a question nobody can answer.
  // BOTH pools' cookies, whichever pool this request is going to: a surface
  // worker has no more business seeing the protocol pool's pin than its own.
  if (headers.cookie) {
    const kept = String(headers.cookie).split(';').filter(function (bit) {
      // Under its wire name too, now that the header may be the raw one.
      const trimmed = bit.trim().replace(/^__(?:Host|Secure)-/, '');
      return trimmed.indexOf(POOL_COOKIE + '=') !== 0 &&
             trimmed.indexOf(SURFACE_POOL_COOKIE + '=') !== 0;
    });
    if (kept.length) {
      headers.cookie = kept.join(';');
    } else {
      delete headers.cookie;
    }
  }
  const peer = peerOf(req);
  if (peer) {
    headers[PEER_CERT_HEADER] = peer.cert;
    headers[PEER_AUTHORIZED_HEADER] = peer.authorized ? 'yes' : 'no';
  }
  // What this process read off the connection's ClientHello, which the
  // worker's unix socket cannot see — tls/client_hello.ts.
  const hello = helloModule.encodeForward(req);
  if (hello) {
    headers[helloModule.FORWARD_HEADER] = hello;
  }
  // WHERE ITS TIME GOES (#820): asked of the worker by this process only.
  delete headers[requestPhases.ASK_HEADER];
  if (timing) {
    headers[requestPhases.ASK_HEADER] = '1';
  }
  delete headers[POOL_TICKET_HEADER];
  if (ticket) {
    headers[POOL_TICKET_HEADER] = String(ticket);
  }
  // WHICH PROTOCOL WORKER THIS BROWSER IS HELD BY, told to a SURFACE worker
  // only — see PROTOCOL_WORKER_HEADER. Asked with heldWorker() and not
  // workerFor(), so that nothing is bound by asking; a browser the protocol
  // pool holds no binding for gets no header, and its back channel is routed by
  // load exactly as a cookie-less request is.
  delete headers[PROTOCOL_WORKER_HEADER];
  if (entry.pool === SURFACE_POOL) {
    const holder = heldWorker(affinityKeyOf(req, PROTOCOL_POOL),
                              PROTOCOL_POOL);
    if (holder) {
      headers[PROTOCOL_WORKER_HEADER] = String(holder.pid);
    }
  }
  // ---------------------------------------------------------------------
  // THE REALM IS NOT TOLD TO THE WORKER; THE WORKER WORKS IT OUT.
  //
  // `req.originalUrl` still carries the `/realm/<id>` prefix — app.js's first
  // middleware strips `req.url` and deliberately leaves the original alone —
  // so sending THAT gives the worker the path the client actually asked for,
  // and the worker's own copy of that same middleware derives the same realm
  // by the same rule.
  //
  // A header carrying the realm id was written first and thrown away: it would
  // have been a SECOND mechanism for deciding which realm a request is in,
  // and the two would disagree the first time somebody changed
  // `realms.matchPath()`. One rule, run twice, cannot.
  // ---------------------------------------------------------------------
  //
  // The address the request came from, for the rate limiter and the audit log.
  // Without it every request in a worker appears to come from a unix socket —
  // which would put the whole service in ONE rate-limit bucket, and that is
  // not a subtle failure: `tests/CLAUDE.md` records the suite tripping the
  // per-address limiter when it was one address.
  //
  // **THE CLIENT AS RESOLVED HERE, AND ONE ADDRESS (2026-09-14, #46).** This
  // wrote `req.ip`, which in this process is the socket's peer — behind a load
  // balancer, the balancer, so every caller shared one bucket — and the worker
  // read it only when `global.trustProxy` was on, answering `unknown` (a unix
  // socket has no peer address) for everybody otherwise. It is now
  // `client_address.js`'s answer: the peer, or with `global.trustedProxies`
  // set the right-most forwarded hop that is not one of them, and the worker
  // believes it because nothing but this process reaches its socket. A
  // forwarded host from a peer that may not forward is dropped, so the worker
  // cannot believe what this process would not have. **Behind an L4 balancer
  // with `global.proxyProtocol` on, the peer IS the client**:
  // `common/proxy_protocol.ts` put the header's address on the socket before
  // this request was parsed, so what is written here is that address and the
  // balancer never appears (`tests/proxy_protocol.js` 3a).
  headers['x-forwarded-for'] = clientAddress.clientAddressOf(req) ||
    req.ip || (req.connection && req.connection.remoteAddress) || '';
  if (!clientAddress.forwardedBelieved(req)) {
    delete headers['x-forwarded-host'];
  }
  headers['x-forwarded-proto'] = req.protocol || 'https';
  if (req.headers && req.headers.host) {
    headers.host = req.headers.host;
  }

  // -------------------------------------------------------------------------
  // WHETHER ANY BYTE OF THIS REQUEST HAS REACHED THE WORKER, AND A COPY OF
  // THE BODY UNTIL ONE HAS (#77, 2026-09-26).
  //
  // A dispatched request failed as `write EPIPE` with nothing answered: the
  // kernel refused this process's write because the worker's end of the
  // connection was already closed. What closed it was not found — the
  // worker went on serving and logged nothing — but what it MEANS is
  // exact: a write the kernel refuses delivers nothing, so if no write of
  // this request was ever accepted, the worker never saw one byte of it,
  // never ran a handler for it, and sending it again on a new connection
  // cannot do anything twice. The 502 that said "it can simply be made
  // again" was right, and this process can make it again itself.
  // (The EPIPE that comes AFTER the request was delivered was found on
  // 2026-11-15, and is not resent: see THE LAST CHUNK IS HELD BACK, below.)
  //
  // `delivered` is set by a write callback, which node calls only once the
  // kernel has taken the bytes — from that moment the worker can read them,
  // and nothing about this request is repeated whatever fails later. The
  // copy is dropped then too, and it is not kept for a body over
  // REPLAY_BODY_BYTES, which is sent exactly as it was and not repeated.
  // -------------------------------------------------------------------------
  let upstream = null;
  let delivered = false;
  let replayed = false;
  let ended = false;
  // A connection that has failed is written to no more, and an early
  // answer (#215) stops the body being forwarded; see the `data` handler.
  let failed = false;
  let detached = false;
  const replay = { chunks: [], bytes: 0, kept: true };
  const dropReplay = function () {
    log.debug("Entering dropReplay().");
    replay.kept = false;
    replay.chunks = [];
    log.debug("Leaving dropReplay().");
  };
  // One per connection, so that a late callback from a connection that has
  // been given up says nothing about the one replacing it.
  const wroteOn = function (one) {
    log.debug("Entering wroteOn().");
    log.debug("Leaving wroteOn().");
    return function (err) {
      if (!err && one === upstream && !delivered) {
        delivered = true;
        dropReplay();
      }
    };
  };

  const onAnswer = function (answer) {
    log.debug("Entering onAnswer().");
    // **AND NOT ALONGSIDE A SESSION COOKIE (2026-09-07).** The pin is APPENDED
    // to `set-cookie`, and a client that keeps only the last one it is sent —
    // which several of this repository's own test browsers do, on the premise
    // that "this service sets exactly one cookie", true until this pool existed
    // — then keeps the pin and DROPS the session. The service is handed a
    // request with no session cookie and answers "nobody is signed in", which
    // is what sts_consent, sts_portal_sessions, sts_global_logout and sts_roles
    // were all measuring.
    //
    // Nothing is lost by skipping it here: `learn()` below binds `s:<id>` from
    // this very response, so the session cookie routes to this worker by lookup
    // on the next request. The pin is for the hops a session id cannot cover.
    const setsSession = (function () {
      const set = answer.headers && answer.headers['set-cookie'];
      if (!set) { return false; }
      const list = Array.isArray(set) ? set : [set];
      return list.some(function (one) {
          const bit = String(one).split(';')[0].trim();
        const named = sessionCookieName(bit);
        return !!named && bit.length > named.length + 1;
      });
    })();
    if (!fansOut(req.originalUrl || req.url) &&
        !affinityKeyOf(req, entry.pool) && !setsSession) {
      // ------------------------------------------------------------------
      // PIN THIS BROWSER TO THIS WORKER. Only on an affinity path, and only
      // when the request ARRIVED WITH NO AFFINITY OF ITS OWN — a fanout caller
      // is routed by load on purpose, and re-pinning an already-pinned browser
      // on every answer would be a Set-Cookie on every response for no change.
      //
      // THE TEST IS `affinityKeyOf()` AND NOT "did it already carry a pin",
      // AND THAT IS THE WHOLE OF A BUG THAT COST A DAY. A request carrying a
      // SESSION
      // cookie already resolves to a worker — `learn()` bound that id to the
      // worker that minted it — so a pin adds nothing, and adding it is not
      // free: this service sets ONE cookie per response and every client in
      // the suite was written against that, keeping only the last `Set-Cookie`
      // it is handed. So a second cookie on a response does not join the jar,
      // it REPLACES what was in it. `GET /authn/login` answers with no session
      // cookie of its own, so a pin appended there wiped the session cookie
      // the browser had, and the login POST one hop later arrived carrying
      // nothing at all — `arrivalSessionOf()` returning null on the worker
      // that held the very session it was looking for. The pin is for a
      // request with NO other way to be routed; that is now what it says.
      //
      // `setsSession` stays beside it for the same reason read the other way:
      // a response that is MINTING a session must not have that cookie
      // displaced by a pin appended after it.
      //
      // `SameSite=Lax` rather than Strict: a SAML or WS-Federation sign-in
      // comes BACK to this service as a cross-site POST from the service
      // provider, and Strict would drop the cookie on exactly the hop the pin
      // exists for. Not `Secure` unconditionally, because this service
      // supports a plain-HTTP listener and a Secure cookie would simply never
      // be sent there — it is set when the request arrived over TLS.
      // ------------------------------------------------------------------
      // In the name of the pool the worker is in — see SURFACE_POOL_COOKIE.
      const pin = poolCookieFor(entry.pool) + '=' + entry.pid +
        '; Path=/; HttpOnly; ' +
        'SameSite=Lax' + (req.secure ? '; Secure' : '');
      const already = answer.headers['set-cookie'];
      const list = already
        ? (Array.isArray(already) ? already.slice(0) : [already])
        : [];
      list.push(pin);
      answer.headers['set-cookie'] = list;
    }
    if (!fansOut(req.originalUrl || req.url)) {
      // NOT for a fanout path. `/admin-api` and SCIM both mint sessions of
      // their own — an API session keyed on the credential — and binding those
      // would pin a caller that was deliberately routed by load, for a session
      // it never presents back on a browser cookie.
      learn(entry, answer);
    }
    // AND THE CLIENT KEYS IT HANDS OUT ARE THIS TICKET'S TOO (#820), on every
    // path: the sign-in that mints a session is that session's write. See
    // SESSION READ-YOUR-WRITE, above dispatchTicket().
    if (ticket && readYourWriteMode() === 'session') {
      learnTicketKeys(ticket, answer);
    }
    // A refresh token named in this answer is filed under its key BEFORE
    // the client is sent the bytes, so the refresh that follows them waits
    // for this ticket (#879). The read is below, after the status and the
    // headers: a body already buffered emits `data` and `end` in the turn
    // the listener is attached, and ending the response first would answer
    // with no status and never arm the ticket.
    let refreshLearnt = false;
    const learnRefresh = ticket && readYourWriteMode() === 'session' &&
      refreshAnswerCandidate(req, answer);
    // ------------------------------------------------------------------
    // THE SOCKETS THIS ANSWER SAYS TO CLOSE, CLOSED BEFORE IT GOES OUT.
    //
    // BEFORE `res.status()` and not after the pipe: everything below writes to
    // the client, and the promise this mechanism makes is that a sign-out which
    // says a directory connection ended is answering about a socket that is
    // already gone. See LDAP_DROP_HEADER.
    // ------------------------------------------------------------------
    closeDirectoryConnections(answer.headers[LDAP_DROP_HEADER]);
    // AN ANSWER THAT ENDED WHAT A REFRESH TOKEN RESTS ON is filed under
    // REVOKE_KEY here, before a byte of it reaches the client, so a refresh
    // grant sent after the client has it waits for it (the review of #879,
    // THE WRITES A REFRESH MUST NOT ANSWER AHEAD OF).
    if (ticket && answer.headers[REVOKING_HEADER] &&
        readYourWriteMode() === 'session') {
      fileTicketUnder(ticket, [REVOKE_KEY]);
      revokingAnswers++;
    }
    answeredAt = Date.now();
    workerPhases = requestPhases.decode(
      answer.headers[requestPhases.PHASES_HEADER]);
    // FROM HERE THE WORKER HAS ANSWERED: it ran the handler, so it will
    // announce this ticket on its own `finish` or `close` whatever happens to
    // the pipe from now on. See ticketAbandoned().
    answered = true;
    res.status(answer.statusCode);
    // **EACH HEADER GOES OUT UNDER THE NAME THE WORKER SPELLED IT WITH
    // (2026-09-26, #209).** `answer.headers` is keyed in lower case, and
    // setting it back by those keys sent `content-type:` where the process
    // answering by itself sends `Content-Type:`. RFC 9110 section 5.1 makes
    // a field name case-insensitive, and libest's estclient — Cisco's
    // reference EST client — compares it byte for byte: every EST request a
    // dispatched service answered failed "Missing HTTP content type header",
    // and only on the modes that dispatch. The spelling comes from
    // `rawHeaders`; the values are still `answer.headers`', merged as
    // before. A name the worker did not send (the pin's `set-cookie` on an
    // answer that set none) keeps its lower-case key.
    // THE HEADERS THIS PROCESS WROTE BEFORE DISPATCHING ARE THE WORKER'S TO
    // DECIDE (2026-11-10). `app.js`'s enterRealm() writes the early security
    // headers on every response before anything else runs, so they are on
    // this `res` already; the worker ran the same middleware and its answer
    // carries what the route decided. A header the route REMOVED was absent
    // from the answer and so stayed here: the OP iframe answered
    // `X-Frame-Options: DENY` in every dispatching mode, overruling the
    // narrower `frame-ancestors` it had chosen. Cleared, then the answer's.
    WORKER_DECIDES.forEach(function (name) {
      res.removeHeader(name);
    });
    const spelled = {};
    const raw = answer.rawHeaders || [];
    for (let i = 0; i + 1 < raw.length; i += 2) {
      spelled[String(raw[i]).toLowerCase()] = String(raw[i]);
    }
    // WHETHER THE WORKER'S COOKIES TAKE THE PREFIX, which the worker decided
    // by its view of the realm's mode; `common/cookie_wire.ts` wraps them at
    // the flush as told. Believed only where this process asked.
    const wirePrefix = answer.headers[wire.PREFIX_HEADER];
    if (req.stsWireTls && (wirePrefix === '1' || wirePrefix === '0')) {
      res.stsWirePrefix = wirePrefix === '1';
    }
    Object.keys(answer.headers).forEach(function (name) {
      // The worker's instruction to this process, and no business of the
      // client's — for the reason the hop-by-hop headers below are dropped, and
      // because a header naming an identity key has no place on a page.
      if (name === LDAP_DROP_HEADER || name === requestPhases.PHASES_HEADER ||
          name === REVOKING_HEADER || name === wire.PREFIX_HEADER ||
          name === SETTINGS_HEADER || name === LISTENER_ROOT_HEADER) {
        return;
      }
      // Hop-by-hop headers belong to the connection this process made and not
      // to the one the client made. Passing them on is how a proxy breaks
      // keep-alive for its own clients.
      if (name === 'connection' || name === 'keep-alive' ||
          name === 'transfer-encoding') {
        return;
      }
      res.setHeader(spelled[name] || name, answer.headers[name]);
    });
    // AN ANSWER BEFORE THE REQUEST'S BODY HAD ALL ARRIVED (#215) is a
    // refusal made on the headers — a dataset upload over its cap, or with
    // no room for it — and the worker has closed its end. The client's
    // connection is closed after this answer too, and what is still coming
    // is drained rather than written to a worker that stopped reading, so
    // the client is told once and cleanly instead of being reset
    // mid-upload. Every other request has been read in full by the time it
    // is answered, and is untouched.
    //
    // AND THE CLOSE LINGERS (2026-09-26). Node closes a `Connection: close`
    // socket the moment the answer is flushed, and a socket closed with the
    // client's unread upload in its buffer sends a RESET — which makes the
    // client's kernel throw away the answer it had not yet read, so the
    // person saw a connection error instead of the refusal.
    // `lingeringClose.arm()` half-closes and discards what is still
    // arriving instead (common/lingering_close.js). The connection to the
    // worker is closed from THIS end once its answer is read in full: the
    // worker lingers too, waiting for a body this process stopped sending.
    if (!req.complete) {
      lingeringClose.arm(req, res);
      detached = true;
      req.resume();
      answer.on('end', function () {
        upstream.destroy();
      });
    }
    // Before the body is read. A token response that fails before its
    // refresh token is learnt is filed under SHARED_KEY, so the next
    // refresh still waits for it (#879).
    answer.on('error', function (err) {
      if (learnRefresh && !refreshLearnt) {
        noteUnlearntRefresh(ticket);
      }
      if (clientGone) {
        // Ended by this process for a client that had gone. Not a fault.
        log.debug('request_pool: an answer from worker ' + entry.pid +
                  ' was cut off after its client went away: ' + err.message);
      } else {
        log.warn(errorCodes.tag('STS-WORKER-0029') +
                 'request_pool: the answer from worker ' + entry.pid +
                 ' failed mid-flight: ' + err.message);
      }
      finish();
      res.destroy();
    });
    if (learnRefresh) {
      // Learns the token, arms the ticket, then sends the same bytes. When
      // the body is already buffered all three happen before this turn
      // yields, which is when the next refresh can follow the bytes.
      bufferRefreshAnswer(answer, res, function (buf) {
        if (buf && learnRefreshToken(ticket, buf)) {
          refreshLearnt = true;
        } else {
          noteUnlearntRefresh(ticket);
        }
        finish();
      });
    } else {
      require('./grpc_trailers').relay(answer, res);
      answer.pipe(res);
      answer.on('end', finish);
    }
    log.debug("Leaving onAnswer().");
  };

  // -------------------------------------------------------------------------
  // AN ANSWER HELD BEFORE IT IS FORWARDED (#3102's fourth review). The
  // settings catch-up first, then the listener: a build-root answer is held
  // for both, an ordinary one for neither and is forwarded in this turn, as
  // it always was. While one is held, three things can happen to it, and
  // each was unhandled until this:
  //
  // * ITS OWN STREAM FAILS (the worker's connection cut while the answer
  //   waits). Node emits an IncomingMessage's `error` only when it has a
  //   listener, so the failure was dropped, and the hold then piped a
  //   destroyed stream that never ends: the client waited for nothing and
  //   this request never finished. A listener is attached before the hold,
  //   and a failed answer is ended as a truncation (STS-WORKER-0029).
  // * THE UPSTREAM REQUEST FAILS. The worker HAS answered — it ran the act,
  //   and a build-root replaced the Root — so it is `answered` from here:
  //   it is never sent again, its ticket is the worker's to announce, and
  //   no 502 says it went away (a client told that would build a third
  //   Root). The answer's own stream reports what was lost.
  // * THE CLIENT GOES. The `close` handler finishes the request; the hold
  //   then forwards nothing.
  // -------------------------------------------------------------------------
  let holding = false;
  const receive = function (answer) {
    log.debug("Entering receive().");
    const path = req.originalUrl || req.url;
    const headers = (answer && answer.headers) || {};
    if (!headers[SETTINGS_HEADER] && !headers[LISTENER_ROOT_HEADER]) {
      onAnswer(answer);
      log.debug("Leaving receive(). Forwarded at once.");
      return;
    }
    answered = true;
    holding = true;
    let heldFailure = null;
    const onHeldError = function (err) {
      heldFailure = err;
    };
    answer.on('error', onHeldError);
    const release = function (held) {
      log.debug("Entering release().");
      holding = false;
      answer.removeListener('error', onHeldError);
      if (done || clientGone || res.headersSent || res.destroyed) {
        // Nobody to answer, or somebody already did.
        answer.resume();
        finish();
        log.debug("Leaving release(). Nobody is waiting.");
        return;
      }
      const failure = heldFailure || answer.errored;
      if (failure) {
        log.warn(errorCodes.tag('STS-WORKER-0029') +
                 'request_pool: the answer from worker ' + entry.pid +
                 ' to ' + require('./audit').requestPath(req) +
                 ' failed while it was held: ' +
                 ((failure && failure.message) || failure));
        finish();
        res.destroy();
        log.debug("Leaving release(). The answer failed while held.");
        return;
      }
      try {
        onAnswer(held);
      } catch (e) {
        // Inside a promise's continuation: a throw here would be an
        // unhandled rejection and the client would wait for nothing.
        log.warn(errorCodes.tag('STS-WORKER-0029') +
                 'request_pool: the held answer from worker ' + entry.pid +
                 ' to ' + require('./audit').requestPath(req) +
                 ' could not be forwarded: ' +
                 ((e && e.message) || e));
        finish();
        res.destroy();
      }
      log.debug("Leaving release().");
    };
    holdForSettings(answer, function (settled) {
      holdForListener(settled, release, path);
    }, path);
    log.debug("Leaving receive(). Held.");
  };

  const open = function () {
    log.debug("Entering open().");
    if (!askedAt) {
      askedAt = Date.now();
    }
    const one = http.request({
      socketPath: entry.socket,
      path: req.originalUrl || req.url,
      method: req.method,
      headers: headers,
      // THIS WORKER'S OWN AGENT, which is what bounds how many connections
      // the front process may have open to it at once. See the block where
      // it is made: without it this used the global agent, `maxSockets:
      // Infinity`, and a bulk load answered one request in five thousand
      // with a 502 that named `connect EAGAIN`.
      agent: entry.agent,
      // A worker's answer may carry headers past node's 16 KiB default
      // (#1225); see WORKER_ANSWER_MAX_HEADER_BYTES.
      maxHeaderSize: WORKER_ANSWER_MAX_HEADER_BYTES
    }, function (answer) {
      receive(answer);
    });
    // The `socket` event is when the agent hands one over. Measured on
    // node 22, it is not emitted inside `http.request()`, so the listener
    // sees it; `one.socket` covers a node that emits it during construction.
    if (one.socket) {
      socketAt = Date.now();
    }
    one.on('socket', function () {
      socketAt = Date.now();
    });
    one.on('error', onUpstreamError);
    log.debug("Leaving open().");
    return one;
  };

  // Sent again on a new connection to the SAME worker: its ticket, its
  // `inFlight` and the barrier it was held for all belong to that worker,
  // and a worker that has really gone refuses the new connection, which
  // ends in the 502 below as it always did.
  const sendAgain = function (err) {
    log.debug("Entering sendAgain().");
    if (clientGone || done) {
      // The client left while the body was still arriving; its `close`
      // handler has already let the request go.
      log.debug("Leaving sendAgain(). Nobody is waiting.");
      return;
    }
    if (!replay.kept) {
      // The body went on arriving after the connection failed, and passed
      // REPLAY_BODY_BYTES: there is no whole copy to send, so this is the
      // failure it would have been.
      gaveUp(err);
      log.debug("Leaving sendAgain(). No copy of the body.");
      return;
    }
    replayCount++;
    warnSparingly('STS-WORKER-0042',
                  'request_pool: the connection to worker ' + entry.pid +
                  ' failed before any of ' + req.method + ' ' +
                  require('./audit').requestPath(req) +
                  ' reached it (' + err.message + '), so it was sent again ' +
                  'on a new connection.');
    const chunks = replay.chunks;
    dropReplay();
    failed = false;
    upstream = open();
    // Written and ended in the same turn as open(), before the agent hands
    // the request a socket, so node queues all of it and flushes it as one
    // write: there is no write after the last byte here, which is the
    // hazard endBody() avoids (see THE LAST CHUNK IS HELD BACK, below).
    chunks.forEach(function (chunk) {
      upstream.write(chunk, wroteOn(upstream));
    });
    upstream.end(wroteOn(upstream));
    log.debug("Leaving sendAgain().");
  };

  const onUpstreamError = function (err) {
    log.debug("Entering onUpstreamError().");
    // Nothing more is written to a connection that has failed — see the
    // body's `data` handler below.
    failed = true;
    if (holding) {
      // A HELD ANSWER (receive(), above): the worker answered, and the
      // answer's own stream says whether anything of it was lost. Not sent
      // again, and no 502.
      log.debug('request_pool: the connection to worker ' + entry.pid +
                ' for a held answer to ' + req.method + ' ' +
                require('./audit').requestPath(req) +
                ' ended: ' + err.message);
      log.debug("Leaving onUpstreamError(). A held answer.");
      return;
    }
    if (detached && answered) {
      // AN EARLY ANSWER'S CONNECTION ENDING (#215, 2026-09-26). The worker
      // answered before the body had all arrived and this process stopped
      // forwarding it; the connection going away after that is the
      // expected end of it, not a worker that could not answer. The answer
      // itself is piped on its own stream, whose `error` handler reports a
      // truncation if there was one.
      log.debug('request_pool: the connection to worker ' + entry.pid +
                ' for an early answer to ' + req.method + ' ' +
                require('./audit').requestPath(req) +
                ' ended: ' + err.message);
      log.debug("Leaving onUpstreamError(). An early answer.");
      return;
    }
    if (!replayed && !answered && !delivered && !clientGone && replay.kept &&
        !res.headersSent) {
      replayed = true;
      if (ended) {
        sendAgain(err);
      } else {
        // The rest of the body is still arriving from the client; it is
        // copied as it comes, and sent once it is all here.
        req.once('end', function () {
          sendAgain(err);
        });
        // A client paused for a drain that will now never come.
        req.resume();
      }
      log.debug("Leaving onUpstreamError(). Sending it again.");
      return;
    }
    gaveUp(err);
    log.debug("Leaving onUpstreamError().");
  };

  // The request is not going to be answered by the worker: its ticket, the
  // log line and the 502.
  const gaveUp = function (err) {
    log.debug("Entering gaveUp().");
    // `!answered` IS THE WHOLE OF THE ARGUMENT: the worker never ran the
    // handler (or died before a byte of the answer left it), so there is
    // nothing for it to announce and nothing a reader is owed.
    finish(!answered);
    if (clientGone) {
      // THIS PROCESS DESTROYED IT, because the client had already gone — see
      // the `close` handler below. Nobody is waiting for a 502 and the worker
      // did nothing wrong, so it is not an error line.
      log.debug('request_pool: ' + req.method + ' ' +
                require('./audit').requestPath(req) + ' was ' +
                'abandoned on worker ' + entry.pid + ' after its client ' +
                'went away: ' + err.message);
      log.debug("Leaving gaveUp(). The client had gone.");
      return;
    }
    log.error(errorCodes.tag('STS-WORKER-0030') +
              'request_pool: worker ' + entry.pid + ' could not answer ' +
              req.method + ' ' + require('./audit').requestPath(req) +
              ': ' + err.message);
    if (res.headersSent) {
      // Already streaming. There is no status left to send, so the connection
      // is destroyed — which is what a truncated answer has to look like.
      res.destroy();
      log.debug("Leaving gaveUp(). Already streaming.");
      return;
    }
    errorCodes.mark(res, 'STS-WORKER-0030');
    res.status(HttpStatus.BAD_GATEWAY);
    res.type('text/plain');
    res.send('The request worker handling this request went away' +
             (require('./mode').hidesFailureDetail() ? '' :
              ' (' + err.message + ')') +
             '. A worker holds no state of its own that this ' +
             'request needed, so it can simply be made again.\n');
    log.debug("Leaving gaveUp().");
  };

  upstream = open();

  // -------------------------------------------------------------------------
  // A LARGE BODY'S HEADERS GO TO THE WORKER BEFORE ITS FIRST BYTE (#215,
  // 2026-09-24).
  //
  // Node sends a client request's headers with its first write, so a
  // request whose body had not begun to arrive reached the worker as
  // NOTHING: a dataset upload declaring more than `risk.uploadMaxBytes`,
  // which the upload refuses on its headers alone, sat here until the
  // client's first chunk — or, from a client that waits to be told (an
  // `Expect: 100-continue` it does not get, or a test sending headers
  // only), until the request timed out as a 408. Flushed only where the
  // body is large enough for that to matter — declared over what the body
  // parsers would take at all, or of no declared length — so every
  // ordinary request is sent exactly as it was, headers and body together.
  const declared = Number((req.headers || {})['content-length']);
  if ((isFinite(declared) && declared > PROMPT_HEADERS_BYTES) ||
      (req.headers && req.headers['transfer-encoding'])) {
    upstream.flushHeaders();
    // Written with no callback to say whether they arrived, so the worker
    // may have them, and may already be answering: not sent again (#77).
    dropReplay();
  }
  // -------------------------------------------------------------------------
  // THE BODY IS WRITTEN HERE RATHER THAN PIPED (#77), because a pipe writes
  // with no callback and the callback is the only thing that says a byte
  // reached the worker. The pipe's back-pressure is kept: a write the
  // connection cannot take yet pauses the client until it drains.
  // -------------------------------------------------------------------------
  // -------------------------------------------------------------------------
  // THE LAST CHUNK IS HELD BACK AND SENT WITH THE END (2026-11-15), BECAUSE
  // NOTHING MAY BE WRITTEN TO THE WORKER AFTER THE BYTE IT ANSWERS ON.
  //
  // This is what the `write EPIPE` above and the 502 in
  // `tests/request_ryw_session.js` (R15, R16, GitHub Actions run
  // 43672106260) were. Node's `ClientRequest.end()` with no chunk writes an
  // EMPTY string when anything is still queued on its socket — the socket
  // still connecting, as it is when a body arrives a tick after open() —
  // and that empty write is a SEPARATE write, issued after the one that
  // carries the last body byte. A worker answers the moment that byte is
  // in, and with `Connection: close` (above) it then closes the
  // connection. Closing a unix socket marks this end SEND_SHUTDOWN, so the
  // empty write fails EPIPE: the request is answered and recorded by the
  // worker, and this process tells the client 502. It needs this thread to
  // be preempted between two writes long enough for the worker thread to
  // read, answer and close — rare alone, and three runs in five of the unit
  // pool on a two-CPU runner. A worker that answered is not resent to (a
  // POST is not idempotent, and `delivered` is true), so nothing above
  // could recover it; the only fix is not to make the write.
  //
  // `end(chunk)` corks the socket and writes the chunk and node's trailing
  // empty write as ONE writev, so the worker cannot have the last byte
  // without the rest. `tests/request_proxy_last_write.js` delays every
  // write after the first and fails without this.
  // -------------------------------------------------------------------------
  // One chunk of the body, kept for a resend; the one before it is written
  // to the worker. A HOT PATH — every chunk of every dispatched body — so
  // no Entering/Leaving pair, for route()'s reason.
  let draining = false;
  let held = null;
  const forward = function (chunk) {
    if (replay.kept && !delivered) {
      replay.bytes += chunk.length;
      if (replay.bytes > REPLAY_BODY_BYTES) {
        dropReplay();
      } else {
        replay.chunks.push(chunk);
      }
    }
    // An early answer's drain (#215) and a failed connection take nothing
    // more: the one stopped reading, the other cannot be written to.
    if (detached || failed) {
      held = null;
      return;
    }
    const previous = held;
    held = chunk;
    if (!previous) {
      return;
    }
    const writing = upstream;
    if (!writing.write(previous, wroteOn(writing))) {
      req.pause();
      draining = true;
      writing.once('drain', function () {
        draining = false;
        req.resume();
      });
    }
  };
  const endBody = function () {
    log.debug("Entering endBody().");
    ended = true;
    const last = held;
    held = null;
    if (!detached && !failed) {
      if (last) {
        upstream.end(last, wroteOn(upstream));
      } else {
        upstream.end(wroteOn(upstream));
      }
    }
    log.debug("Leaving endBody().");
  };
  // -------------------------------------------------------------------------
  // A BODY ALREADY READ IS WRITTEN FIRST, AS IT ARRIVED (#820). A code
  // exchange is read before the barrier, to find its code; its chunks go to
  // the worker here in the same order and the same bytes, through the same
  // copy for a resend (it is far under REPLAY_BODY_BYTES), so a signature
  // over the body (#178, DPoP, client authentication) still verifies. Read
  // whole, the request has ended and nothing more will arrive on it. Read in
  // part (over CODE_BODY_MAX), it was paused with the rest unread: the
  // handlers below take the rest, and it is resumed only once the worker's
  // connection has room for it.
  // -------------------------------------------------------------------------
  if (body) {
    body.chunks.forEach(forward);
  }
  if (body && body.ended) {
    endBody();
  } else {
    req.on('data', forward);
    req.on('end', endBody);
    if (body && !draining) {
      req.resume();
    }
  }
  req.on('aborted', function () {
    upstream.destroy();
    // THE CLIENT WENT AWAY. If the worker had already begun answering it will
    // announce this ticket itself; if it had not, `upstream.destroy()` means it
    // never will, and holding the ticket would block every reader for ever.
    finish(!answered);
  });
  // -------------------------------------------------------------------------
  // AND THE CLIENT GOING AWAY AFTER IT HAD SENT EVERYTHING (2026-09-13).
  //
  // `aborted` above is emitted only for a request whose BODY was cut short. A
  // client that sent a whole request and then gave up waiting — a timeout, a
  // closed tab, a loopback SSF push reaching `ssf.pushTimeoutMs` — emits
  // nothing on `req` at all, only `close` on the response with nothing
  // written. Measured on node 22: `req end`, `req close`, `res close,
  // writableFinished=false`, and no `aborted`.
  //
  // So until this handler the request went on holding its place: queued in
  // this worker's agent behind the `workers.maxSockets` cap, counted in
  // `inFlight` so that leastLoaded() steered around a worker for work nobody
  // wanted, and delivered minutes later to a handler whose answer went
  // nowhere. On the 2026-09-13 dispatch run 6,479 pushes their sender had
  // stopped waiting for were still queued that way when the server's own 300s
  // request timeout finally ended them.
  //
  // The ticket goes the way `aborted`'s does, and for its reason.
  // -------------------------------------------------------------------------
  res.on('close', function () {
    if (done || res.writableFinished) {
      return;
    }
    clientGone = true;
    upstream.destroy();
    finish(!answered);
  });
  log.debug('Leaving proxy().');
}

// ---------------------------------------------------------------------------
// OPERATIONS, WHICH ARE HOW A NON-HTTP FRONT END REACHES THE POOL.
//
// Everything above this line is about the express app, and it would be a
// mistake to read the pool as being about HTTP. **The front process owns
// every listener family and only the main port's HTTP is dispatched as
// requests**: the Kerberos KDC on TCP and UDP 88 (and the Kerberos service
// on 8888, until #595 moved it to the development companion), the LDAP
// directory on 389 and 636, and SPIFFE's gRPC surfaces are the
// others that carry protocol work (the debugger listener and the plain-HTTP
// PKI listener are HTTP too, and are not dispatched). The work those do has
// exactly the same reason to leave the front process as a `/scim/v2` POST
// does, and the transport they arrive on is not a reason to keep it there.
//
// So an OPERATION is the protocol-independent half: a `{ kind, args }` pair the
// front process sends to a worker and gets a result back from. The front
// process keeps the socket and the framing — it accepts the LDAP connection,
// decodes the BER, and writes the reply — and the worker does the operation.
//
// **IT GOES OVER THE IPC CHANNEL RATHER THAN THE UNIX SOCKET, and that is the
// one decision here worth arguing.** The HTTP path above uses the socket
// because a request IS HTTP and node's own parser at both ends is what makes a
// handler behave identically in a worker. An LDAP search is not HTTP and
// wrapping it in an HTTP request would be inventing a second encoding for it,
// with a URL space that then has to be kept unreachable from the outside. The
// IPC channel carries a structured clone, which takes a Buffer whole — and
// `worker_pool.js` already established that shape for the computation jobs.
//
// **THIS BLOCK SAID THE STORE WAS NOT SHARED, AND THAT STOPPED BEING TRUE
// BEFORE IT WAS WRITTEN (corrected 2026-09-12).** It read: *A worker's
// directory is ITS OWN. An LDAP `add` dispatched to a worker writes an entry
// the front process cannot see and the next worker has never heard of… So
// `ldap.*` operations are NOT dispatched by default and must not be until the
// store behind them is shared. The mechanism is here; the switch is
// deliberately not thrown.*
//
// It was the pre-coordination argument — `request_worker.js`'s "the state
// problem is real and it is not solved here", which was honest on the day it
// was written — carried forward into a file whose HTTP half had since been
// rebuilt around the change log. Three things make it false:
//
//   * **Directory changes ARE change-log rows.** `persistence.js` registers
//     `applyDirectoryChange`, which calls `directory.applyEntry(realm, key,
//     entry)` and `removeEntry()` in every other process. An entry written in
//     a worker reaches the front process and every sibling the same way a
//     realm or a setting does.
//   * **The configuration it warned about cannot be reached.** `start()`
//     refuses to bring the pool up unless the store coordinates, and the list
//     it checks is `dispatchPrefixes().concat(operationKinds())` — operations
//     are inside that guard. Naming `ldap` with a memory store does not fork
//     the directory N ways; it stops the service, naming the setting.
//   * **The same store is already written from a worker over HTTP.** `/scim/v2`
//     is a fanout prefix and SCIM has no store of its own — it writes this
//     directory entry for entry. A SCIM POST creating a person and an LDAP
//     `add` creating the same person are one mutation through one path.
//
// **WHAT IS ACTUALLY PARTICULAR TO LDAP IS THE CONNECTION, AND IT IS WHY THESE
// HOLD AFFINITY WHERE THE COMMENT BELOW USED TO SAY THEY FAN OUT.** RFC 4511
// section 4.2: the connection carries the authorization state and a client may
// have several operations outstanding on it at once. Two consequences neither
// the change log nor a credential-per-call covers:
//
//   * **A client reads its own writes on its own connection.** Over HTTP a
//     caller is a series of independent requests and `workers.readYourWrite` is
//     a question about that caller's expectations. On one socket an `ldapadd`
//     followed by an `ldapsearch` is not two callers, and answering the search
//     from a worker that has not caught up is a directory contradicting itself
//     within one conversation.
//   * **Order within a connection is the client's to rely on.** Fanned out,
//     two operations sent back to back can be answered by two workers in either
//     order.
//
// Affinity is still **a locality measure and never a correctness one** — the
// rule at the top of this file is unchanged and must stay unchanged. What
// makes a dispatched LDAP write safe to read back is the barrier below, the
// same one the HTTP path uses; affinity is what keeps the common case from
// needing it. `opts.affinity` carries the CONNECTION id for exactly that
// reason, and an operation arriving without one still fans out.
// ---------------------------------------------------------------------------

let nextOperationId = 1;
const pendingOperations = new Map();

// The other half of the SAME list — the entries that do not name a URL. See
// `dispatchList()`: the leading slash is what tells the two apart, and `*` is
// in both halves because it names everything.
/**
 * Returns the operation kinds in `workers.dispatch`: the entries without a
 * leading slash, and `*`.
 *
 * @returns the kinds
 */
function operationKinds() {
  log.debug("Entering operationKinds().");
  log.debug("Leaving operationKinds().");
  return dispatchList().filter(function (one) {
    return one === '*' || one.charAt(0) !== '/';
  });
}

// Whether this operation is dispatched. A kind is `family.operation`, and a
// list entry may name the whole family (`ldap`), one of its operations
// (`ldap.search`), or everything (`*`) — so a family can be moved a piece at a
// time, which is how a store this size has any chance of being moved safely.
/**
 * Tells whether an operation is dispatched: its kind, its family or `*` is
 * listed.
 *
 * @param kind - `family.operation`
 * @returns true when dispatched
 */
function operationDispatched(kind) {
  log.debug("Entering operationDispatched().");
  const kinds = operationKinds();
  if (!kinds.length) {
    log.debug("Leaving operationDispatched().");
    return false;
  }
  const family = String(kind || '').split('.')[0];
  for (let i = 0; i < kinds.length; i++) {
    if (kinds[i] === '*' || kinds[i] === kind || kinds[i] === family) {
      log.debug("Leaving operationDispatched().");
      return true;
    }
  }
  log.debug("Leaving operationDispatched().");
  return false;
}

// ---------------------------------------------------------------------------
// RUN ONE OPERATION IN A WORKER.
//
// `opts.affinity` names something to be stuck to, exactly as a session cookie
// does for a request; an operation with none FANS OUT. **LDAP passes the
// CONNECTION** — see the block above for why a connection-oriented protocol is
// different here from a credential-per-call one, and why that is a locality
// argument rather than a correctness one.
//
// It resolves `{ dispatched: false }` rather than rejecting when there is no
// pool, so a caller is written one way and the front process does the work
// itself — which is what `workers.requestCount = 0` means and is a supported
// configuration rather than a degraded one.
//
// **IT GOES THROUGH THE READ BARRIER, WHICH IT DID NOT UNTIL 2026-09-12.** The
// barrier was built for the HTTP path and nothing took an operation through
// it, so a dispatched operation was outside read-your-write entirely: a write
// through one worker moved no generation anybody waited on, and a read through
// another was never held for it. That is invisible while nothing is dispatched
// and is the whole of the guarantee the moment something is — so the three
// steps below are `dispatch()`'s, in `dispatch()`'s order, for `dispatch()`'s
// reasons. **WAIT, THEN TAKE THE TICKET**: the other order deadlocks on a
// ticket the waiter holds itself.
// ---------------------------------------------------------------------------
/**
 * Runs one operation in a protocol worker, through the read barrier.
 *
 * Resolves `{ dispatched: false }` when it is not dispatched or no worker
 * is ready, so the caller does the work itself.
 * @param kind - `family.operation`
 * @param args - the operation's arguments
 * @param opts - optional; `affinity` names what to stick to, such as an LDAP
 *   connection id; `onPartial(part)` is handed each part of the answer the
 *   worker sends ahead of it (#616)
 * @returns a promise of `{ dispatched, result }`
 */
function runOperation(kind, args, opts) {
  log.debug('Entering runOperation(). kind=' + kind);
  const options = opts || {};
  if (IS_REQUEST_WORKER || !operationDispatched(kind)) {
    log.debug('Leaving runOperation(). Not dispatched.');
    return Promise.resolve({ dispatched: false });
  }
  // THE PROTOCOL POOL, ALWAYS. An operation is the work behind a protocol
  // socket — LDAP, SPIFFE's gRPC — and never a hosted surface's, so the surface
  // workers are not asked even when the protocol pool is empty; the caller then
  // does it here, as it does with no pool at all.
  const entry = workerFor(options.affinity ? 'op:' + options.affinity : '',
                          PROTOCOL_POOL);
  if (!entry) {
    // Unlike a dispatched PATH, this is not refused. A path named in the
    // dispatch list has an HTTP answer to give and a 503 is one; an operation
    // has a caller in this process that can simply do the work, and failing it
    // would take a protocol listener down for a pool that is a performance
    // measure.
    log.debug('Leaving runOperation(). No worker; the caller does it here.');
    return Promise.resolve({ dispatched: false });
  }
  if (!readYourWrite()) {
    log.debug('Leaving runOperation(). Sent without a barrier.');
    return sendOperation(entry, kind, args, 0, options.onPartial);
  }
  log.debug("Leaving runOperation().");
  return awaitCommitConfirmations(entry).then(function () {
    // A dispatched operation (LDAP, SPIFFE) is a write no browser made, so
    // every keyed request waits for it (SHARED_KEY).
    const ticket = dispatchTicket(entry, 'operation ' + kind, [SHARED_KEY]);
    // WHAT THIS PROCESS ITSELF HAS WRITTEN SINCE THE LAST ONE, before the
    // generation is read. It matters more here than on the HTTP path, not
    // less: the front process is the one that holds every socket this service
    // has, so it is the process that mints a session at /tls/sign-in and
    // writes the Kerberos replay cache — and an LDAP operation is very often
    // the next thing that has to see it.
    noteLocalWrites(localWriteCount(), localWriteKinds());
    const wanted = generation;
    const write = !!BARRIER_FREE_WRITES[kind];
    if (entry.generation >= wanted) {
      if (write) {
        writeBarriers.current++;
      }
      return sendOperation(entry, kind, args, ticket, options.onPartial);
    }
    // A WRITE BEHIND ONLY ON WINDOWED ROWS IS HANDED THEIR KEYS AND NOT
    // SENT THROUGH THE PULL (#626). See staleKeysFor()'s header.
    const keys = staleKeysFor(entry, kind, wanted);
    if (keys) {
      writeBarriers.keyed++;
      writeBarriers.keysSent += keys.length;
      return sendOperation(entry, kind, args, ticket, options.onPartial,
                           { keys: keys, through: wanted });
    }
    if (write) {
      writeBarriers.synced++;
    }
    return barrier(entry, wanted).then(function (caught) {
      if (!caught) {
        // REFUSED, NOT SENT BEHIND (2026-11-14): the caller answers its
        // protocol's unavailable reply for a rejection. Nothing reached the
        // worker, so the ticket goes (ticketAbandoned()'s argument).
        ticketAbandoned(entry, ticket);
        barrierRefusals += 1;
        warnSparingly('STS-WORKER-0053',
                      'request_pool: the ' + kind + ' operation was ' +
                      'REFUSED: worker ' + entry.pid + ' had not caught up ' +
                      'with the writes answered before it within ' +
                      'workers.readBarrierTimeoutMs, and running it there ' +
                      'could answer wrongly.');
        const refusal = new Error('the request worker had not caught up ' +
                                  'with earlier writes in time');
        errorCodes.mark(refusal, 'STS-WORKER-0053');
        throw refusal;
      }
      return sendOperation(entry, kind, args, ticket, options.onPartial);
    });
  });
}

// The send itself, split out so that the three paths above share one copy of
// the bookkeeping. A ticket of 0 means read-your-write is off and there is
// none. `stale`, for a write sent without the pull (#626), is the keys it
// carries and the generation they bring the worker to — recorded only once
// the message has gone, since a worker that never got them has applied
// nothing.
function sendOperation(entry, kind, args, ticket, onPartial, stale) {
  log.debug('Entering sendOperation(). kind=' + kind + ' pid=' + entry.pid);
  const id = nextOperationId++;
  const promise = new Promise(function (resolve, reject) {
    pendingOperations.set(id, { resolve: resolve, reject: reject, kind: kind,
                                pid: entry.pid, ticket: ticket,
                                // A part of the answer sent ahead of it
                                // (#616), or null to ignore any.
                                onPartial: typeof onPartial === 'function'
                                  ? onPartial : null,
                                // For the pool's response time (#327).
                                sentAt: Date.now() });
  });
  entry.inFlight++;
  try {
    /** @type {any} */
    const message = { operation: true, id: id, kind: kind, args: args,
                      ticket: ticket };
    if (stale && stale.keys.length) {
      message.staleKeys = stale.keys;
    }
    entry.child.send(message);
    if (stale) {
      entry.keysThrough = Math.max(Number(entry.keysThrough) || 0,
                                   stale.through);
      trimKeyLog();
    }
  } catch (e) {
    log.debug("Caught in sendOperation(): " + ((e && e.message) || e));
    const pending = pendingOperations.get(id);
    pendingOperations.delete(id);
    entry.inFlight--;
    // THE TICKET IS RELEASED AND NOT ARMED. The worker never got the message,
    // so it will never announce it — an armed ticket here is one nothing can
    // ever clear, which is the wedge ticketAbandoned() was written for.
    ticketAbandoned(entry, ticket);
    if (pending) {
      pending.resolve({ dispatched: false });
    }
  }
  log.debug('Leaving sendOperation(). id=' + id + ' on worker ' + entry.pid);
  return promise;
}

// One worker's answer to an operation. Called from the message handler in
// fork(); a reply for an operation this process has given up on is dropped
// rather than settling a promise twice.
function receiveOperation(entry, message) {
  log.debug('Entering receiveOperation(). id=' + message.id);
  const pending = pendingOperations.get(message.id);
  if (!pending) {
    log.debug('Leaving receiveOperation(). Nothing is waiting for that id.');
    return;
  }
  // A PART OF THE ANSWER, AHEAD OF IT (#616): handed on, and the operation
  // stays pending — the answer is still to come, last, on the same channel.
  // A caller that asked for none ignores it.
  if (message.partial) {
    if (pending.onPartial) {
      try {
        pending.onPartial(message.result);
      } catch (e) {
        log.error(errorCodes.tag('STS-WORKER-0049') + 'request_pool: a part ' +
                  'of the ' + pending.kind + ' operation\'s answer could ' +
                  'not be delivered: ' + ((e && e.message) || e));
      }
    }
    log.debug('Leaving receiveOperation(). A part.');
    return;
  }
  pendingOperations.delete(message.id);
  entry.inFlight--;
  entry.served++;
  noteAnswered(entry.pool, Date.now() - (pending.sentAt || Date.now()));
  // ---------------------------------------------------------------------
  // THE TICKET, AND THE TWO ENDINGS ARE THE ONES proxy() HAS.
  //
  // `ran` says whether the worker got as far as the handler. If it did, the
  // ticket is ARMED — it may now block a reader, and the worker's own
  // announcement is what will clear it. If it did not — an operation kind this
  // worker does not answer to — nothing was written and nothing will ever be
  // announced, so the ticket is RELEASED. Arming one the worker never saw is
  // the wedge that cost a 2,000ms wait on every read for the life of a
  // process; see ticketAbandoned().
  //
  // An older worker predates the `ran` field and sends neither value.
  // `message.ran !== false` reads that as "it ran", which is the safe side:
  // arming a ticket the worker will announce costs nothing, and releasing one
  // it does announce would release a reader early.
  // ---------------------------------------------------------------------
  if (pending.ticket) {
    if (message.ran === false) {
      ticketAbandoned(entry, pending.ticket);
    } else {
      ticketFinished(entry, pending.ticket);
    }
  }
  if (message.ok) {
    pending.resolve({ dispatched: true, result: message.result });
    log.debug('Leaving receiveOperation(). Resolved.');
    return;
  }
  const err = new Error(message.error);
  err.name = message.errorName || 'Error';
  pending.reject(err);
  log.debug('Leaving receiveOperation(). Rejected.');
}

// Everything a dead worker was carrying. Rejected HERE, because a promise
// nobody settles is a protocol operation that hangs — and on a raw socket that
// is a client waiting for ever, which is the failure `ldap/CLAUDE.md` records
// having already had once from a missing result message.
function failOperations(entry) {
  log.debug("Entering failOperations().");
  pendingOperations.forEach(function (pending, id) {
    if (pending.pid !== entry.pid) {
      return;
    }
    pendingOperations.delete(id);
    // ITS TICKET GOES WITH IT, RELEASED RATHER THAN ARMED. The worker is gone,
    // so it will never announce a flush covering this — and a ticket nothing
    // can clear makes every later read wait the full barrier bound and then
    // serve stale anyway. That is the wedge ticketAbandoned() was written for,
    // reached here by a worker dying rather than by a 502.
    ticketAbandoned(entry, pending.ticket);
    pending.reject(new Error('the worker process running this ' + pending.kind +
      ' operation went away before it answered. A worker holds no state that ' +
      'this operation needed, so it can simply be tried again.'));
  });
  log.debug("Leaving failOperations().");
}

// ---------------------------------------------------------------------------
// DRAIN, for shutdown. Every worker is asked to stop, given time to finish what
// it is holding, and killed if it will not. Resolves rather than rejects for
// the reason worker_pool.js gives: this is called from the SIGTERM handler,
// where a rejection would replace the sentence saying what was flushed.
// ---------------------------------------------------------------------------
/**
 * Drains every worker for shutdown, killing any that does not finish in
 * time. Never rejects.
 *
 * @param timeoutMs - how long to wait, 8000 by default
 * @returns a promise of `{ stopped, killed }`
 */
function stop(timeoutMs) {
  log.debug('Entering stop().');
  stopped = true;
  // A COOL-DOWN MUST NOT FORK DURING THE DRAIN (#333). Cleared before any
  // worker exits, so its callback sees `stopped`, and a timer still armed
  // never fires into the next test's reset().
  POOLS.forEach(function (pool) {
    const state = giveUpState[pool];
    if (!state) {
      return;
    }
    state.probing = false;
    state.at = 0;
    clearGiveUpRetry(pool);
  });
  // A worker still waiting behind the start gate is never forked (#342).
  dropQueuedForks();
  const limit = timeoutMs === undefined ? 8000 : timeoutMs;
  const going = workers.slice();
  if (!going.length) {
    removeSocketDir();
    log.debug('Leaving stop(). Nothing was running.');
    return Promise.resolve({ stopped: 0, killed: 0 });
  }
  log.info('request_pool: draining ' + going.length + ' request worker(s).');
  log.debug("Leaving stop().");
  return new Promise(function (resolve) {
    let killed = 0;
    let left = going.length;
    const timer = setTimeout(function () {
      going.forEach(function (entry) {
        if (entry.child.exitCode === null && entry.child.signalCode === null) {
          killed++;
          log.warn(errorCodes.tag('STS-WORKER-0031') +
                   'request_pool: worker ' + entry.pid + ' did not finish ' +
                   'within ' + limit + 'ms and was killed.');
          entry.child.kill();
        }
      });
      done();
    }, limit);
    function done() {
      log.debug("Entering done().");
      left = 0;
      clearTimeout(timer);
      // AND EVERY AGENT, for `reap()`'s reason: `stop()` is what a test calls
      // between cases, so an agent left holding sockets to a removed socket
      // directory is a handle the next `start()` has no way to reach.
      workers.forEach(function (one) {
        if (one.agent && typeof one.agent.destroy === 'function') {
          one.agent.destroy();
        }
        // A CLUSTER RUN A STOPPED WORKER WAS DOING FAILS NOW (#408), as
        // `reap()` makes it fail: nothing else would answer it before its
        // time limit.
        failSchedulerRunsOf(one, 'stop', 'the pool stopped');
      });
      workers = [];
      POOLS.forEach(function (pool) {
        affinities[pool].clear();
      });
      removeSocketDir();
      log.debug('Leaving stop().');
      resolve({ stopped: going.length - killed, killed: killed });
      log.debug("Leaving done().");
    }
    going.forEach(function (entry) {
      entry.retiring = true;
      entry.child.on('exit', function () {
        left--;
        if (left === 0) {
          done();
        }
      });
      try {
        entry.child.send({ stop: true });
      } catch (e) {
        // The channel has already gone; the exit handler above covers it.
        log.debug("Caught in a callback in stop(): " + ((e && e.message) || e));
      }
    });
  });
}

function removeSocketDir() {
  log.debug("Entering removeSocketDir().");
  if (!socketDir) {
    log.debug("Leaving removeSocketDir().");
    return;
  }
  try {
    fs.rmSync(socketDir, { recursive: true, force: true });
  } catch (e) {
    // Reported at debug and no further: a leftover directory in the system
    // temporary directory is untidy and is not a fault worth a line at exit.
    log.debug('request_pool: could not remove ' + socketDir + ': ' + e.message);
  }
  socketDir = '';
  log.debug("Leaving removeSocketDir().");
}

// ---------------------------------------------------------------------------
// EACH WORKER'S OWN MEMORY AND CPU TIME, ASKED FOR (#327, #329).
//
// Monitoring → Worker Pools and Node Health ask for what only a worker can
// read about itself through the channel every other exchange here uses: one
// `{ poolStatus }` message to each ready worker, answered with its
// `process.memoryUsage()` and `process.cpuUsage()`, the answers awaited for at
// most `timeoutMs`. (Until #363 the answer also carried each worker's own
// post-quantum pool, which is gone.) A worker that does not answer in time is
// reported as not having answered, and the page is drawn without it rather
// than waiting — a worker busy for seconds is exactly the one whose numbers
// would say why, and a page that hung on it would say nothing.
//
// NOT SIGUSR2, which `request_worker.ts` also answers with a status: a signal
// to a worker that has not installed its handler yet ends it, and its reply
// overwrites `served` with the worker's own count.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// A CLUSTER JOB'S BODY, RUN IN A REQUEST WORKER (#408).
//
// The scheduler's leader is this process, and it keeps everything that
// decides a run — the lease, the claim, the fence, the time limit, the row —
// and hands the job's `run()` to a ready PROTOCOL worker, because sixteen jobs
// did synchronous work for tens of milliseconds to minutes on the thread that
// answers every listener. `cluster/scheduler.ts`'s *WHERE A CLUSTER RUN RUNS*
// argues it; this is the transport, in the shape of the operation channel:
//
//   front -> worker   { schedulerRun, runId, jobId, realm, trigger, params,
//                       clockOffsetMs, deadlineMs, grantUntilMs }
//   worker -> front   { schedulerRunDone, runId, ok, result | error, code,
//                       why, answer }
//                     or { schedulerRunDone, runId, unknownJob }
//   front -> worker   { schedulerFence, runId }   (time limit, lost lease,
//                                                   removed realm, a row
//                                                   taken over)
//   front -> worker   { schedulerRenew, runId, untilMs, off }  (#1305: the
//                       leader still owns the run; the body's grant runs to
//                       `untilMs`, and `off` is why its job was switched off)
//
// A run's answer is resolved ONCE: the answer, the fence (the leader stopped
// waiting) or the worker's exit (STS-SCHED-0019), whichever comes first. A
// worker's load is its requests in flight and the event-loop delay its own
// `persistence.event-loop-lag` run last reported (`{ loopLag }`, every ten
// seconds); a report older than three windows is no report.
// ---------------------------------------------------------------------------
const schedulerRuns = new Map();
const LOOP_LAG_FRESH_MS = CommonProperties.LOOP_LAG_FRESH_MS;

/**
 * What the scheduler's leader hands a cluster job's body to (#408).
 *
 * @returns `{ workers(), run(workerId, request), fence(runId),
 *   renew(runId, untilMs, off) }`
 */
function schedulerRunner() {
  log.debug("Entering schedulerRunner().");
  log.debug("Leaving schedulerRunner().");
  return {
    workers: schedulerWorkers,
    run: runSchedulerJob,
    fence: fenceSchedulerJob,
    renew: renewSchedulerJob
  };
}

// The ready protocol-pool workers with their load. A pool that gave up has
// none to offer: its paths are answered here, and so are its runs.
function schedulerWorkers() {
  log.debug("Entering schedulerWorkers().");
  if (givenUp[PROTOCOL_POOL]) {
    log.debug("Leaving schedulerWorkers(). The pool gave up.");
    return [];
  }
  const now = Date.now();
  // THE RUNS A WORKER IS ALREADY DOING COUNT AS ITS LOAD: a body is not a
  // request, so `inFlight` does not see it, and two long runs would
  // otherwise both go to the worker that looked idle.
  const running = new Map();
  schedulerRuns.forEach(function (held) {
    running.set(held.entry, (running.get(held.entry) || 0) + 1);
  });
  const out = readyWorkers(PROTOCOL_POOL).filter(function (one) {
    return one.child && one.child.connected !== false;
  }).map(function (one) {
    const lag = one.loopLag && now - one.loopLag.at <= LOOP_LAG_FRESH_MS
      ? one.loopLag.p99Ms : null;
    return { id: one.pid,
             inFlight: (Number(one.inFlight) || 0) + (running.get(one) || 0),
             lagMs: lag,
             // The name the scheduler's run lines give it (#2614), the one
             // the worker gives itself (`thread_activity.ts`'s label()).
             name: threadActivity.workerLabel(PROTOCOL_POOL, one.slot,
                                              one.pid) };
  });
  log.debug("Leaving schedulerWorkers(). " + out.length + ".");
  return out;
}

/**
 * Runs one cluster job's body in a worker.
 *
 * @param workerId - the worker's id (its threadId)
 * @param request - `{ runId, jobId, realm, trigger, params, clockOffsetMs }`
 * @returns a promise of the worker's answer; never rejects
 */
function runSchedulerJob(workerId, request) {
  log.debug("Entering runSchedulerJob(). " + (request && request.runId));
  const runId = String((request || {}).runId || '');
  const entry = workers.filter(function (one) {
    return one.pid === workerId && one.ready;
  })[0];
  if (!entry) {
    log.debug("Leaving runSchedulerJob(). No such worker.");
    return Promise.resolve({ ok: false, code: 'STS-SCHED-0019',
                             error: 'request worker ' + workerId + ' is not ' +
                                    'ready to run it' });
  }
  log.debug("Leaving runSchedulerJob().");
  return new Promise(function (resolve) {
    schedulerRuns.set(runId, { entry: entry, resolve: resolve });
    try {
      entry.child.send(Object.assign({}, request, { schedulerRun: true }));
    } catch (e) {
      log.debug("Caught in runSchedulerJob(): " + ((e && e.message) || e));
      schedulerRuns.delete(runId);
      resolve({ ok: false, code: 'STS-SCHED-0019',
                error: 'request worker ' + workerId + ' could not be ' +
                       'reached: ' + ((e && e.message) || e) });
    }
  });
}

/**
 * Tells the worker running a cluster run that the leader no longer waits for
 * it, and stops waiting.
 *
 * @param runId - the run
 */
function fenceSchedulerJob(runId) {
  log.debug("Entering fenceSchedulerJob(). " + runId);
  const held = schedulerRuns.get(String(runId || ''));
  if (!held) {
    log.debug("Leaving fenceSchedulerJob(). Not running.");
    return;
  }
  schedulerRuns.delete(String(runId));
  try {
    held.entry.child.send({ schedulerFence: true, runId: String(runId) });
  } catch (e) {
    // A worker that cannot be reached is going, and its run with it.
    log.debug("Caught in fenceSchedulerJob(): " + ((e && e.message) || e));
  }
  held.resolve({ ok: false, fenced: true,
                 error: 'the leader stopped waiting for it' });
  log.debug("Leaving fenceSchedulerJob().");
}

/**
 * Renews the grant of the worker running a cluster run (#1305): the leader
 * still owns the run, and keeps waiting for its answer.
 *
 * @param runId - the run
 * @param untilMs - the grant's end, on this process's clock
 * @param off - why the run's job was switched off, or ''
 */
function renewSchedulerJob(runId, untilMs, off) {
  log.debug("Entering renewSchedulerJob(). " + runId);
  const held = schedulerRuns.get(String(runId || ''));
  if (!held) {
    log.debug("Leaving renewSchedulerJob(). Not running.");
    return;
  }
  try {
    held.entry.child.send({ schedulerRenew: true, runId: String(runId),
                            untilMs: Number(untilMs) || 0,
                            off: String(off || '') });
  } catch (e) {
    // A worker that cannot be reached is going, and its run with it; a
    // grant not renewed runs out there by itself.
    log.debug("Caught in renewSchedulerJob(): " + ((e && e.message) || e));
  }
  log.debug("Leaving renewSchedulerJob().");
}

function receiveSchedulerRunDone(entry, message) {
  log.debug("Entering receiveSchedulerRunDone(). " + message.runId);
  const runId = String(message.runId || '');
  const held = schedulerRuns.get(runId);
  if (!held || held.entry !== entry) {
    log.debug("Leaving receiveSchedulerRunDone(). Nobody is waiting.");
    return;
  }
  schedulerRuns.delete(runId);
  held.resolve({ ok: !!message.ok, unknownJob: !!message.unknownJob,
                 unknownRealm: !!message.unknownRealm,
                 result: message.result === undefined ? null
                   : message.result,
                 error: message.error || '', code: message.code || '',
                 // A success's own why (#1313), beside its summary.
                 why: typeof message.why === 'string' ? message.why : '',
                 // The whole answer of a job that keeps it (#1651).
                 answer: message.answer || null });
  log.debug("Leaving receiveSchedulerRunDone().");
}

// Every run a worker that ended was running fails, under STS-SCHED-0019.
function failSchedulerRunsOf(entry, code, reason) {
  log.debug("Entering failSchedulerRunsOf(). pid=" + entry.pid);
  Array.from(schedulerRuns.entries()).forEach(function (pair) {
    if (pair[1].entry !== entry) {
      return;
    }
    schedulerRuns.delete(pair[0]);
    pair[1].resolve({ ok: false, code: 'STS-SCHED-0019',
                      error: 'request worker ' + entry.pid + ' ended (' +
                             (reason || code) + ') before it answered' });
  });
  log.debug("Leaving failSchedulerRunsOf().");
}

// ---------------------------------------------------------------------------
// A WORKER THAT ASKS TO BE REPLACED IS RETIRED AND REPLACED (#1934).
//
// A request worker whose change-log pull has waited on its OWN flush past
// `workers.readBarrierTimeoutMs` (`persistence.js`, `waitForOwnFlush()`)
// has refused every read-your-write request for that long and will go on
// refusing them for as long as the flush stays out: in run #551 that was 44
// minutes, until a restart. It says so once, `{ replaceWorker: { code,
// reason } }`, and this retires it the way a drain does — `retiring`, so no
// request, session pin or scheduler run is routed to it from here
// (`readyWorkers()`), then `stop` — and `reap()` forks the replacement into
// its slot when it exits, as for any worker that goes (`replaceIfWanted()`).
// Nothing it could not apply is lost: those are committed rows, and the
// replacement restores from the store and follows the log from there. What
// may be lost is what its wedged flush never wrote, and `reap()` already
// says that out loud (STS-WORKER-0021).
//
// **BOUNDED LIKE A SHUTDOWN'S DRAIN**: a wedged worker's requests in flight
// may be waiting on the very commit that never comes, so its drain may never
// finish on its own. Past RETIRE_DRAIN_MS — `stop()`'s default bound, 8000
// ms — it is ended (STS-WORKER-0056). A one-shot timer within one
// retirement.
//
// **BUT NOT WHILE ITS OWN FLUSH IS OUT** (#1934's follow-up). The worker
// asks only once that flush has been out four bounds of
// `workers.readBarrierTimeoutMs` (`persistence.js`, `ownFlushWedged()`),
// and its ask carries `flushing: { since, giveUpAt }`. Ending it 8 s later
// ended a statement that may only have been slow, and with it the worker's
// unflushed writes — a revocation among them, which rcbj's rule says is
// never lost. So the kill waits until RETIRE_DRAIN_MS past `giveUpAt` (ten
// bounds after the flush began, 5 minutes by default): the worker's own
// drain waits for the flush to land or fail first (`request_worker.ts`,
// `releaseThenExit()`), and exits itself as soon as it has, which clears
// this timer. Ended past that, it is STS-WORKER-0057 and not 0056: the
// flush was given up on, and the writes in it may not have reached the
// store. STS-WORKER-0021 at `reap()` still counts the answered requests it
// held, as for any worker that dies.
//
// NOT when the pool is stopping or has given up, or for a worker already
// retiring: `replacementFor()` decides as it does for a death, and a worker
// it would not replace is left serving, wedged, with the line saying why.
// ---------------------------------------------------------------------------
const RETIRE_DRAIN_MS = CommonProperties.RETIRE_DRAIN_MS;

/**
 * Retires a worker that reported its change-log pull wedged on its own
 * flush, so that `reap()` replaces it. See the block above.
 *
 * @param entry - the worker's entry
 * @param message - `{ replaceWorker: { code, reason } }`
 */
function receiveReplaceWorker(entry, message) {
  log.debug("Entering receiveReplaceWorker(). pid=" + entry.pid);
  const ask = message.replaceWorker || {};
  const pool = entry.pool || PROTOCOL_POOL;
  if (entry.retiring) {
    log.debug("Leaving receiveReplaceWorker(). Already retiring.");
    return;
  }
  const plan = replacementFor(entry, workers.concat(queuedForks()));
  log.error(errorCodes.tag('STS-WORKER-0055') +
            'request_pool: ' + pool + ' worker ' + entry.pid + ' reported ' +
            'that its change-log pull is wedged on its own flush (' +
            String(ask.code || 'no code') + ': ' +
            String(ask.reason || 'no reason given') + ')' +
            (plan.replace
              ? ', so it is retired and replaced: nothing more is routed to ' +
                'it, it is drained, and a replacement is forked into slot ' +
                plan.slot + ' once it exits.'
              : '; it is NOT replaced, because ' + plan.why + ', and it ' +
                'goes on serving with the pull failing a bound at a time.'));
  if (!plan.replace) {
    log.debug("Leaving receiveReplaceWorker(). Not replaced.");
    return;
  }
  entry.retiring = true;
  const flushing = ask.flushing || null;
  const giveUpAt = flushing ? Number(flushing.giveUpAt) : NaN;
  const waitMs = giveUpAt > 0
    ? Math.max(RETIRE_DRAIN_MS, giveUpAt + RETIRE_DRAIN_MS - Date.now())
    : RETIRE_DRAIN_MS;
  if (giveUpAt > 0) {
    log.info('request_pool: retired ' + pool + ' worker ' + entry.pid +
             ' has its own flush out since ' +
             new Date(Number(flushing.since) || giveUpAt).toISOString() +
             '; its drain waits for it to settle, and it is ended only if ' +
             'it has not exited ' + waitMs + ' ms from now.');
  }
  const timer = setTimeout(function () {
    if (entry.child.exitCode === null && entry.child.signalCode === null) {
      if (giveUpAt > 0) {
        log.error(errorCodes.tag('STS-WORKER-0057') +
                  'request_pool: retired ' + pool + ' worker ' + entry.pid +
                  ' still had not exited ' + waitMs + ' ms after it asked, ' +
                  'its own flush given up on at ' +
                  new Date(giveUpAt).toISOString() + ', and was ended; ' +
                  'the writes in that flush may not have reached the ' +
                  'store. Its replacement follows.');
      } else {
        log.warn(errorCodes.tag('STS-WORKER-0056') +
                 'request_pool: retired ' + pool + ' worker ' + entry.pid +
                 ' did not finish draining within ' + RETIRE_DRAIN_MS +
                 ' ms and was ended; its replacement follows.');
      }
      try {
        entry.child.kill();
      } catch (e) {
        log.debug("Caught in receiveReplaceWorker(): " +
                  ((e && e.message) || e));
      }
    }
  }, waitMs);
  if (timer && typeof timer.unref === 'function') {
    timer.unref();
  }
  entry.child.on('exit', function () {
    clearTimeout(timer);
  });
  try {
    entry.child.send({ stop: true });
  } catch (e) {
    // The channel has already gone; the exit is reap()'s, and the timer
    // above is cleared by it.
    log.debug("Caught in receiveReplaceWorker(): " + ((e && e.message) || e));
  }
  log.debug("Leaving receiveReplaceWorker().");
}

let nextPoolStatusId = 1;
const poolStatusWaiters = new Map();

function receivePoolStatus(entry, message) {
  log.debug("Entering receivePoolStatus(). pid=" + entry.pid);
  const waiter = poolStatusWaiters.get(message.id);
  if (!waiter || waiter.answers[entry.pid]) {
    log.debug("Leaving receivePoolStatus(). Nobody is waiting.");
    return;
  }
  // `memory`, `cpu` and `uptimeS` for Monitoring → Node Health (#329): the
  // worker's own `process.memoryUsage()` and `process.cpuUsage()`.
  waiter.answers[entry.pid] = { error: message.error || null,
                                memory: message.memory || null,
                                cpu: message.cpu || null,
                                uptimeS: message.uptimeS === undefined
                                  ? null : message.uptimeS };
  waiter.left--;
  if (waiter.left <= 0) {
    waiter.finish();
  }
  log.debug("Leaving receivePoolStatus().");
}

/**
 * Asks every ready request worker for its own memory and CPU time.
 *
 * @param timeoutMs - how long to wait for the answers; 1000 when omitted
 * @returns a promise of `{ [pid]: { error, memory, cpu, uptimeS } }`; a
 *   worker that did not answer in time is absent
 */
function askWorkerPoolStatus(timeoutMs) {
  log.debug("Entering askWorkerPoolStatus().");
  const asked = workers.filter(function (one) {
    return one.ready && one.child && one.child.connected;
  });
  if (!asked.length) {
    log.debug("Leaving askWorkerPoolStatus(). No worker to ask.");
    return Promise.resolve({});
  }
  const id = nextPoolStatusId++;
  const limit = timeoutMs === undefined ? 1000 : timeoutMs;
  log.debug("Leaving askWorkerPoolStatus(). Asked " + asked.length + ".");
  return new Promise(function (resolve) {
    const waiter = { answers: {}, left: asked.length,
                     finish: function () {} };
    // Unreferenced, as every timer of this pool that is not a drain is: it
    // may not hold the process open for a page nobody is waiting on.
    const timer = setTimeout(function () {
      waiter.finish();
    }, limit);
    if (timer.unref) {
      timer.unref();
    }
    waiter.finish = function () {
      log.debug("Entering finish().");
      clearTimeout(timer);
      poolStatusWaiters.delete(id);
      resolve(waiter.answers);
      log.debug("Leaving finish().");
    };
    poolStatusWaiters.set(id, waiter);
    asked.forEach(function (one) {
      try {
        one.child.send({ poolStatus: true, id: id });
      } catch (e) {
        log.debug("Caught in askWorkerPoolStatus(): " +
                  ((e && e.message) || e));
        // A channel that closed between the filter and the send: that
        // worker is going, and is simply not waited for.
        waiter.left--;
      }
    });
    if (waiter.left <= 0) {
      waiter.finish();
    }
  });
}

// ---------------------------------------------------------------------------
// A FULL GARBAGE COLLECTION IN EACH WORKER THREAD, ASKED FOR (#611).
//
// Monitoring → Node Health's Collect buttons (`admin-ui/node_health_admin.ts`)
// over the same channel and in the same shape as `{ poolStatus }` above: one
// `{ collectGarbage }` message to each ready worker named (or to every ready
// worker), answered with what `common/heap_collector.ts` measured in that
// worker's own isolate — a worker THREAD is an isolate of its own, so only it
// can collect its heap. A worker that does not answer within `timeoutMs` is
// absent from the answers and the caller says so; a collection of a large
// heap takes a while, which is why the caller's bound is longer than the
// status question's second.
// ---------------------------------------------------------------------------
let nextCollectId = 1;
const collectWaiters = new Map();

function receiveCollectGarbage(entry, message) {
  log.debug("Entering receiveCollectGarbage(). pid=" + entry.pid);
  const waiter = collectWaiters.get(message.id);
  if (!waiter || waiter.answers[entry.pid]) {
    log.debug("Leaving receiveCollectGarbage(). Nobody is waiting.");
    return;
  }
  waiter.answers[entry.pid] = message.collection ||
    { ok: false, error: 'it answered without a collection' };
  waiter.left--;
  if (waiter.left <= 0) {
    waiter.finish();
  }
  log.debug("Leaving receiveCollectGarbage().");
}

/**
 * Asks ready request and hosted-surface worker threads to run a full garbage
 * collection of their own isolate, and waits for what each measured.
 *
 * @param ids - the threadIds (the pool's `pid` for a worker) to ask, or
 *   null for every ready worker
 * @param timeoutMs - how long to wait for the answers
 * @returns a promise of `{ asked, answers }`: `asked` the threadIds the
 *   question went to, `answers` `{ [threadId]: collection }`, a worker that
 *   did not answer in time absent
 */
function collectWorkerGarbage(ids, timeoutMs) {
  log.debug("Entering collectWorkerGarbage().");
  const wanted = ids ? ids.map(String) : null;
  const asked = workers.filter(function (one) {
    return one.ready && one.child && one.child.connected &&
           (!wanted || wanted.indexOf(String(one.pid)) >= 0);
  });
  if (!asked.length) {
    log.debug("Leaving collectWorkerGarbage(). No worker to ask.");
    return Promise.resolve({ asked: [], answers: {} });
  }
  const id = nextCollectId++;
  log.debug("Leaving collectWorkerGarbage(). Asked " + asked.length + ".");
  return new Promise(function (resolve) {
    const sent = [];
    const waiter = { answers: {}, left: asked.length,
                     finish: function () {} };
    // Unreferenced, for `askWorkerPoolStatus()`'s reason.
    const timer = setTimeout(function () {
      waiter.finish();
    }, timeoutMs);
    if (timer.unref) {
      timer.unref();
    }
    waiter.finish = function () {
      log.debug("Entering finish().");
      clearTimeout(timer);
      collectWaiters.delete(id);
      resolve({ asked: sent, answers: waiter.answers });
      log.debug("Leaving finish().");
    };
    collectWaiters.set(id, waiter);
    asked.forEach(function (one) {
      try {
        one.child.send({ collectGarbage: true, id: id });
        sent.push(one.pid);
      } catch (e) {
        log.debug("Caught in collectWorkerGarbage(): " +
                  ((e && e.message) || e));
        // A channel that closed between the filter and the send: that
        // worker is going, was not asked, and is not waited for.
        waiter.left--;
      }
    });
    if (waiter.left <= 0) {
      waiter.finish();
    }
  });
}

// What the pool is doing, for `/admin` and for the tests. A copy, so a reader
// cannot reach into the live entries.
/**
 * Reports what both pools are doing, as a copy.
 *
 * @returns the protocol pool's counts at the top level, and `pools`,
 *   `batch`, `tickets`, `workers` and the barrier's generation
 */
function stats() {
  log.debug("Entering stats().");
  log.debug("Leaving stats().");
  // THE TOP-LEVEL COUNTS ARE THE PROTOCOL POOL'S, which is what they meant
  // before there was a second one; `running` is every worker of both, and
  // `pools` breaks both down.
  return {
    // Where dispatched requests' time went in the last closed window (#820).
    phases: requestPhases.stats(),
    configured: size(PROTOCOL_POOL),
    running: workers.length,
    ready: readyWorkers(PROTOCOL_POOL).length,
    inProcess: readyWorkers(PROTOCOL_POOL).length === 0,
    gaveUp: givenUp[PROTOCOL_POOL],
    pools: POOLS.map(function (pool) {
      const ready = readyWorkers(pool);
      const busy = ready.filter(function (one) {
        return one.inFlight > 0;
      }).length;
      const h = history[pool];
      // THE COOL-DOWN (#333), for Monitoring → Worker Pools.
      // `giveUpRetryLeftMs` is what is left of the wait and
      // `giveUpRetryArmedMs` how long it was armed for, both 0 when none is
      // armed; `giveUpProbing` is the try itself, while routing still says
      // given up. (One field, `giveUpRetryMs`, held the time left until
      // #695, under the setting's own name.)
      const retry = giveUpState[pool];
      const retryMs = retry && retry.timer
        ? Math.max(0, retry.at - Date.now()) : 0;
      const armedMs = retry && retry.timer ? Number(retry.delay) || 0 : 0;
      return { pool: pool, configured: size(pool),
               running: workers.filter(function (one) {
                 return (one.pool || PROTOCOL_POOL) === pool;
               }).length,
               ready: ready.length, gaveUp: givenUp[pool],
               giveUpRetryLeftMs: retryMs,
               giveUpRetryArmedMs: armedMs,
               giveUpProbing: !!(retry && retry.probing),
               giveUpAttempt: retry ? retry.attempt : 0,
               replaced: replaced[pool],
               affinities: affinities[pool].size,
               prefixes: pool === SURFACE_POOL ? surfacePrefixes() : [],
               // #327: busy and free among the ready workers, and the
               // pool's history (see `history`).
               busy: busy, free: ready.length - busy,
               history: Object.assign({}, h),
               averageMs: h.answered ? Math.round(h.answerMs / h.answered)
                                     : null,
               recentAverageMs: h.answered ? Math.round(h.recentMs) : null };
    }),
    readYourWrite: readYourWrite(),
    generation: generation,
    // SYNC ROUNDS STARTED, every caller (the change-log pulls the barrier
    // asked workers for), and HOW EACH WRITE WAS SENT (#626): `current`
    // (nothing to catch up on), `keyed` (handed `keysSent` keys in place of
    // the pull) or `synced` (the barrier, as every write before #626).
    syncRounds: syncRounds,
    // READERS A RUN-OUT BARRIER REFUSED (2026-11-14), and rounds that came
    // back with the worker (or this process) still behind.
    barrier: { refused: barrierRefusals, roundsMissed: barrierRoundsMissed,
               timeoutMs: readBarrierTimeoutMs() },
    writes: { current: writeBarriers.current, keyed: writeBarriers.keyed,
              synced: writeBarriers.synced, keysSent: writeBarriers.keysSent,
              lastSharedGeneration: lastSharedGeneration,
              keyLog: { records: keyLog.length, keys: keyLogSize,
                        floor: keyLogFloor } },
    // THE BATCH LANE per pool: in flight, waiting, the cap, which workers are
    // in the lane, and how many were ever queued, refused or timed out.
    batch: batchStats(),
    // Requests sent again because none of their bytes had reached the worker
    // when its connection failed (#77, STS-WORKER-0042). See proxy().
    replayed: replayCount,
    // THE START GATE (#342): how many workers may start at once, how many
    // are starting, and how many wait behind them.
    // And whether the width is the automatic one, and what a start was
    // measured to cost (#639).
    starts: { concurrency: startConcurrency(), starting: startsInFlight,
              queued: forkQueue.length, automatic: automaticStarts(),
              measuredStartMb: Math.round(measuredStartBytes / MIB) },
    // EVERY PROCESS'S HEAP BUDGET AND THE LATEST EXITS (#341): the limit a
    // worker is forked with and where it came from, the container's
    // OOM-kill count when last read, and each exit with its cause.
    memory: { heapLimitMb: processMemory.budget().mb,
              source: processMemory.budget().source,
              oomKills: oomSeen,
              exits: recentExits.slice() },
    // THE BARRIER'S OWN BOOKKEEPING, reported because the failure it can have
    // is invisible from outside: a ticket nothing will ever clear makes this
    // service answer correctly and 2,000ms slower per read, for ever. See
    // ticketAbandoned(). `reaped` being anything but zero means a worker has
    // lost an announcement and the safety net caught it.
    tickets: { outstanding: outstanding.size, finished: finishedTickets.size,
               reaped: reaped,
               // READERS HELD RIGHT NOW. A number that stays large once
               // nothing is being written is the waiter leak
               // releaseTicketWaiters() describes, come back.
               waiters: ticketWaiters.length - settledWaiters,
               // READERS THAT WAITED AT ALL, ever (#626): a reader with
               // nothing blocking it is not counted.
               waited: ticketWaits },
    // SESSION READ-YOUR-WRITE (#820): the mode, how many dispatches were
    // keyed and how many waited globally, and the client-key table. A
    // `spilled` that is not zero means keys were evicted while they still
    // mattered, and every keyed request waits for what they held.
    // `codeKeyed` counts code exchanges keyed by their code, `codesLearnt`
    // authorization code redirects learnt, and `settledCodes` the names kept
    // of code keys pruned once settled (THE CODE EXCHANGE, KEYED BY ITS
    // CODE). `refreshKeyed` counts refresh grants keyed by their token, and
    // `refreshLearnt` token responses whose refresh token was filed (THE
    // REFRESH GRANT, KEYED BY ITS TOKEN, #879). `revokingDispatched` and
    // `revokingAnswered` count tickets filed under REVOKE_KEY by their path
    // and by their answer, and `revokeWaits` the token requests that waited
    // for it (THE WRITES A REFRESH MUST NOT ANSWER AHEAD OF).
    sessionBarrier: { mode: readYourWriteMode(), session: sessionDispatches,
                     global: globalDispatches,
                     codeKeyed: codeKeyedDispatches,
                     codesLearnt: codeKeysLearnt,
                     settledCodes: settledCodes.size,
                     refreshKeyed: refreshKeyedDispatches,
                     refreshLearnt: refreshKeysLearnt,
                     revokingDispatched: revokingDispatches,
                     revokingAnswered: revokingAnswers,
                     revokeWaits: revokeWaits,
                     keys: clientStates.size,
                     evicted: clientEvictions,
                     spilled: spilledTickets.size,
                     spilledGeneration: spilledGeneration,
                     frontGeneration: frontGeneration },
    dispatch: dispatchPrefixes(),
    affinities: affinities[PROTOCOL_POOL].size,
    socketDir: socketDir,
    workers: workers.map(function (one) {
      return { pid: one.pid, pool: one.pool, ready: one.ready,
               inFlight: one.inFlight,
               served: one.served, socket: one.socket,
               generation: one.generation, slot: one.slot,
               startedAt: one.startedAt, retiring: !!one.retiring };
    })
  };
}

// For the tests, which have to drive the give-up path and then keep going.
/**
 * Clears the pool's bookkeeping; for tests.
 */
function reset() {
  log.debug("Entering reset().");
  generation = 0;
  pendingSyncs.clear();
  POOLS.forEach(function (pool) {
    givenUp[pool] = false;
    quickExits[pool] = 0;
    replaced[pool] = 0;
    history[pool] = freshHistory();
    const state = giveUpState[pool];
    if (state) {
      clearGiveUpRetry(pool);
      state.probing = false;
      state.attempt = 0;
      state.at = 0;
    }
  });
  workerModule = WORKER_MODULE;
  stopped = false;
  starting = null;
  // And the start gate (#342): nothing queued, nothing counted as starting.
  dropQueuedForks();
  startsInFlight = 0;
  // And the automatic width's measurement (#639): the next start is the
  // first again.
  measuredStartBytes = 0;
  measuringFrom = 0;
  // And the memory bookkeeping (#341): the budget is read again, the real
  // OOM-kill counter is back, and no exit is remembered.
  processMemory.resetBudget();
  recentExits = [];
  oomSeen = null;
  oomCounter = function () {
    return processMemory.oomKillCount();
  };
  // AND THE BARRIER, because it is process-wide module state exactly as the
  // generation is: a test that armed a ticket and left it would make every
  // later file in the same run wait the full bound.
  issuedTickets = 0;
  outstanding.clear();
  finishedTickets.clear();
  finishedAt.clear();
  ticketInfo.clear();
  ticketWaiters = [];
  settledWaiters = 0;
  // And the client keys session mode keeps (#820).
  clientStates.clear();
  spilledTickets.clear();
  spilledGeneration = 0;
  frontGeneration = 0;
  clientEvictions = 0;
  sessionDispatches = 0;
  globalDispatches = 0;
  settledCodes.clear();
  codeKeyedDispatches = 0;
  codeKeysLearnt = 0;
  refreshKeyedDispatches = 0;
  refreshKeysLearnt = 0;
  revokingDispatches = 0;
  revokingAnswers = 0;
  revokeWaits = 0;
  reaped = 0;
  // And what each write was and how it was sent (#626).
  lastSharedGeneration = 0;
  keyLog = [];
  keyLogSize = 0;
  keyLogFloor = 0;
  writeBarriers = { current: 0, keyed: 0, synced: 0, keysSent: 0 };
  syncRounds = 0;
  barrierRefusals = 0;
  barrierRoundsMissed = 0;
  ticketWaits = 0;
  localChangeMark = null;
  localChangeMarked = false;
  // And the batch lane's counts and queue, for the same reason.
  batchState.forEach(function (state) {
    state.waiting.forEach(function (entry) { clearTimeout(entry.timer); });
  });
  batchState.clear();
  log.debug("Leaving reset().");
}

/**
 * The front process's end of the request workers: fork, route, proxy,
 * drain.
 *
 * Routes dispatched paths to workers by affinity or fanout, keeps the read
 * barrier that gives read-your-write across workers, and hands the
 * listener certificate to every worker.
 * @namespace
 */
module.exports = {
  // The environment a worker thread starts with (#1590's start id).
  threadEnvironment: threadEnvironment,
  // Where the scheduler's leader runs a cluster job's body (#408).
  schedulerRunner: schedulerRunner,
  size: size,
  // Whether app.js's realm middleware catches up on an unknown realm here.
  frontWithWorkers: frontWithWorkers,
  writesHeard: writesHeard,
  start: start,
  confirmCoordination: confirmCoordination,
  stop: stop,
  stats: stats,
  // Each ready worker's memory and CPU time, asked for over the channel
  // (#327, #329). Until #363 the answer also carried that worker's
  // post-quantum pool.
  askWorkerPoolStatus: askWorkerPoolStatus,
  // Monitoring → Node Health's Collect buttons (#611): a full garbage
  // collection in each worker thread, asked for over the channel.
  collectWorkerGarbage: collectWorkerGarbage,
  reset: reset,
  middleware: middleware,
  setServerCertificate: setServerCertificate,
  runOperation: runOperation,
  operationDispatched: operationDispatched,
  operationKinds: operationKinds,
  dispatched: dispatched,
  fansOut: fansOut,
  readYourWrite: readYourWrite,
  readYourWriteMode: readYourWriteMode,
  readYourWriteModeOf: readYourWriteModeOf,
  clientKeysOf: clientKeysOf,
  codeExchangeCandidate: codeExchangeCandidate,
  // THE WRITES A REFRESH MUST NOT ANSWER AHEAD OF, and the refresh token's
  // key (the review of #879), for tests/request_ryw_session.js: which
  // requests are filed under REVOKE_KEY by their path, and that a key is a
  // digest. `clientKeyNames()` is the table's keys, never its tickets.
  revokingRequest: revokingRequest,
  refreshKeyOf: refreshKeyOf,
  REVOKE_KEY: REVOKE_KEY,
  clientKeyNames: clientKeyNames,
  dispatchPrefixes: dispatchPrefixes,
  fanoutPrefixes: fanoutPrefixes,
  affinityKeyOf: affinityKeyOf,
  // THE SECOND POOL (2026-09-13), exported for tests/request_routing.js: which
  // pool a path goes to, what it answers, and what refuses or idles it are
  // decisions over settings and a list, asserted without forking anything.
  poolFor: poolFor,
  surfacePrefixes: surfacePrefixes,
  surfacePoolProblem: surfacePoolProblem,
  PROTOCOL_POOL: PROTOCOL_POOL,
  SURFACE_POOL: SURFACE_POOL,
  SURFACE_POOL_COOKIE: SURFACE_POOL_COOKIE,
  // The spelling both ends of the back-channel hint must agree on, exported to
  // be compared with the worker's, as LDAP_DROP_HEADER is.
  PROTOCOL_WORKER_HEADER: PROTOCOL_WORKER_HEADER,
  SESSION_COOKIE: SESSION_COOKIE,
  POOL_COOKIE: POOL_COOKIE,
  PEER_CERT_HEADER: PEER_CERT_HEADER,
  // WHAT A WORKER IS HANDED OF A CLIENT CERTIFICATE, exported for
  // tests/revocation_status.js (2026-09-12): the issuer chain it now carries is
  // what lets a worker verify a foreign CRL, and a real socket is the only
  // honest input to the function that reads one.
  peerOf: peerOf,
  // THE SPELLING, EXPORTED SO THAT IT CAN BE COMPARED WITH THE WORKER'S. Both
  // ends name this header and neither can read the other's constant at
  // runtime — the two processes share no memory — so the only thing that can
  // catch a rename is a test holding them side by side. tests/ldap_logout.js
  // does exactly that.
  LDAP_DROP_HEADER: LDAP_DROP_HEADER,
  // And the revoking answer's (the review of #879), for
  // tests/revoking_writes.js.
  REVOKING_HEADER: REVOKING_HEADER,
  // And the settings answer's, for tests/front_settings_catch_up.js, with
  // the two halves of the front's catch-up and its counts.
  SETTINGS_HEADER: SETTINGS_HEADER,
  holdForSettings: holdForSettings,
  catchUpOnSettings: catchUpOnSettings,
  receiveSettingsCommitted: receiveSettingsCommitted,
  // And the listener's hold (#3102), for tests/front_listener_hold.js.
  LISTENER_ROOT_HEADER: LISTENER_ROOT_HEADER,
  holdForListener: holdForListener,
  awaitListenerUnder: awaitListenerUnder,
  listenerHoldCounts: function () {
    log.debug("Entering listenerHoldCounts().");
    log.debug("Leaving listenerHoldCounts().");
    return { holds: listenerHolds, runOut: listenerHoldsRunOut,
             waits: listenerWaitsStarted,
             superseded: listenerHoldsSuperseded };
  },
  settingsCatchUpCounts: function () {
    log.debug("Entering settingsCatchUpCounts().");
    log.debug("Leaving settingsCatchUpCounts().");
    return { holds: settingsHolds, nudges: settingsNudges };
  },
  WORKER_DECIDES: WORKER_DECIDES,
  // THIS PROCESS'S OWN WRITES MOVING THE GENERATION, exported so that
  // tests/front_process_writes.js can drive it without a store, a fork or a
  // socket: it takes the count rather than reading it, precisely so that the
  // decision is testable apart from the thing that counts.
  noteLocalWrites: noteLocalWrites,
  // The two halves of the directory mirror, exported for that same test: what
  // this process does with the header a worker sent, without a worker.
  closeDirectoryConnections: closeDirectoryConnections,
  // ---------------------------------------------------------------------
  // THE READ BARRIER, EXPORTED FOR tests/request_barrier.js, on
  // noteLocalWrites()'s argument: the decision is bookkeeping over integers
  // and is testable with no store, no fork and no socket — and the bookkeeping
  // is the part that was wrong. A pool started for real would test node's
  // unix-socket proxying, which is not what wedged.
  //
  // `ticketAbandoned` is the one that matters: it is the difference between a
  // 502 releasing its ticket and a 502 holding every reader for the life of
  // the process.
  // ---------------------------------------------------------------------
  dispatchTicket: dispatchTicket,
  ticketFinished: ticketFinished,
  ticketAbandoned: ticketAbandoned,
  reapStuckTickets: reapStuckTickets,
  // What STS-WORKER-0008 says about one ticket (#620), exported so that
  // `tests/request_ticket_announce.js` can hold the two causes apart.
  describeTicket: describeTicket,
  awaitCommitConfirmations: awaitCommitConfirmations,
  receiveCommitted: receiveCommitted,
  // What a write may be handed in place of the pull (#626), for
  // tests/request_write_barrier.js.
  staleKeysFor: staleKeysFor,
  BARRIER_FREE_WRITES: BARRIER_FREE_WRITES,
  // THE SYNC HALF OF THE BARRIER AND THE PROXY, exported for the same file
  // (2026-09-13): that one sync round per worker is shared by every reader it
  // covers is a decision about promises and an IPC `send`, and that a client
  // leaving releases its place needs a real socket and nothing else.
  barrier: barrier,
  receiveSync: receiveSync,
  // And the 2026-11-14 change's two halves: a run-out barrier refuses, and
  // the front's own catch-up loops, for tests/read_barrier_slow_apply.js.
  proxyAfterBarrier: proxyAfterBarrier,
  catchUpHere: catchUpHere,
  roundCaughtUp: roundCaughtUp,
  proxy: proxy,
  WORKER_ANSWER_MAX_HEADER_BYTES: WORKER_ANSWER_MAX_HEADER_BYTES,
  // THE LISTENER'S RECONCILE, exported for tests/listener_branch_adoption.js
  // (2026-09-13): that one pass runs at a time and that a pass left waiting
  // for a branch arms the fallback are decisions about promises and a timer,
  // asserted without a worker.
  reconcileTheListener: reconcileTheListener,
  listenerRepairArmed: listenerRepairArmed,
  // A hierarchy adopted from the store (#46), for persistence.js.
  hierarchyArrived: hierarchyArrived,
  // For tests/request_routing.js — the routing decisions are pure functions and
  // are asserted directly rather than by starting a pool.
  mutationKeyOf: mutationKeyOf,
  // THE BATCH LANE (2026-09-14), for tests/request_batch_lane.js: which paths
  // are batch, how many workers a lane is, which ones, and the admission queue
  // — bookkeeping over settings and closures, asserted with no worker.
  isBatch: isBatch,
  laneSize: laneSize,
  laneOf: laneOf,
  admitBatch: admitBatch,
  batchStats: batchStats,
  leastLoaded: leastLoaded,
  // A DEAD WORKER'S REPLACEMENT (2026-09-26), for
  // tests/request_worker_replacement.js: the decision, and — to drive the
  // real fork() and reap() with a stub worker — the module a worker runs
  // and fork() itself.
  replacementFor: replacementFor,
  // The cool-down's doubling (#333), for tests/request_worker_replacement.js.
  giveUpRetryDelay: giveUpRetryDelay,
  useWorkerModule: useWorkerModule,
  fork: fork,
  // THE START GATE (#342), for the same file: a fork queued behind it, as
  // start() and a replacement queue theirs.
  queueFork: queueFork,
  // The automatic start width as a decision over its inputs (#639), for its
  // test.
  startWidthFor: startWidthFor,
  startOrder: startOrder,
  // WHY A WORKER DIED (#341), for tests/process_memory.js: the decision, and
  // the OOM-kill counter reap() reads.
  exitCause: exitCause,
  useOomCounter: useOomCounter,
  workerTable: workerTable,
  PEER_AUTHORIZED_HEADER: PEER_AUTHORIZED_HEADER
};
