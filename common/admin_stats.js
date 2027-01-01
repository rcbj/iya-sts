// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: admin_stats.js
//
// ---------------------------------------------------------------------------
// What this service has done since it started, and the two things an operator
// of it can change: which tokens are invalid, and what custom claims every new
// token carries.
//
// It is a LIBRARY, not a protocol module — like dpop.js it registers no route,
// so its position in the require order does not matter and it cannot be the
// reason a route is missing. The console (`admin-ui/`, `admin-core/`) renders
// what is in here; this file holds the state and none of the HTML, which is
// the split that lets the counters be read by a test over JSON without going
// near a page.
//
// It requires only helpers.js and a handful of libraries that never require it
// back — realms, config, audit, the error-code table, the replication fan-in,
// the application registry, the federation release filter and roles — each
// argued where it is required below, and deliberately: it is called from
// app.js's call log, from helpers.js's signJwt(), from both
// assertion builders, from the KDC and from the credential issuer, which
// between them are most of the service. Anything it required, all of those
// would then require transitively, and the cycles rule 2 of the architecture
// exists to avoid would be one careless import away.
//
// Three things are worth knowing before reading further.
//
// **In development mode everything here is in memory and dies with the
// process.** That is the same choice the signing key makes there (regenerated
// on every start) and for the same reason: a statistics file that outlived the
// key that signed the tokens it describes would be actively misleading. Where
// the key persists — product mode on a postgres store — the stores declared
// `persist` below are written down with the rest of the minted state
// (persistence/CLAUDE.md).
//
// **The registries are bounded.** A long-running instance issuing tokens in a
// loop must not become a memory leak, so the token, assertion, ticket and
// credential registries have caps and drop their oldest entries. What was
// dropped is COUNTED and shown on the page: a silent truncation would turn "12
// tokens issued" into a number that quietly means something else.
//
// **Revocation lives here rather than in oauth2.js, where it was written.** The
// admin console revokes tokens and so does RFC 7009's /oauth2/revoke, and two
// sets of revoked jtis would each look correct alone and never see each other —
// the same failure the single session store exists to prevent. There is one
// set, and introspection, UserInfo, the refresh grant and this console all
// consult it.
// ---------------------------------------------------------------------------

const { log, setJwtRecorder, nameForSubject, subjectForName,
        subjectForNameOrThrow,
        personKeyOf, principalNameOf,
        namesForSubjects, namesForSubjectsAsync, subjectsForNamesAsync,
        namesFellBack,
        LEGACY_SUBJECT_PREFIX } = require('./helpers');
// TRUST REALMS: the stores below are partitioned by realm. It requires
// config.js and the error-code table and nothing else here, so it cannot join a
// cycle and it registers no route, so its position is not a position at all.
const realms = require('./realms');
// A LEAF: the call counters are written outside a request's unit of work
// (#1590 P1).
const writeScope = require('../persistence/write_scope');
// WHAT OTHER PROCESSES COUNTED, for the fan-in in snapshot(). A LIBRARY
// (rule 3): it registers no route and requires only `config` and `realms`, so
// requiring it here closes no cycle and moves nothing. With one process it
// answers an empty array and every number this file reports is unchanged.
const replication = require('../persistence/persistence_replication');
// The audit log. A one-way require and it must stay one: audit.js requires
// helpers.js, config.js, realms.js, the error-code table and the replication
// fan-in and nothing else in this repository, precisely so that this file —
// which most of the service already requires — can call it without dragging a
// graph behind it.
//
// Accepted credentials are recorded from ONE place, recordAuthentication()
// below: that function is already the single funnel every one of the sixteen
// protocol families passes through at the moment a credential is accepted, so
// the audit log gets those events from one line rather than from sixteen
// call sites. recordRefusedAuthentication() is the other line, and it is not
// a second funnel: a refusal increments nothing and creates no user, because
// putting it inside the acceptance would count an attempt that was turned
// away. Both normalise the identity here, which is what lets an audit row
// and a /admin/users row name the same person.
const audit = require('./audit');
// The registry of failure codes, a LEAF. The wrapped calls below that swallow a
// throw log it with one; a refused claim-set change carries its code on the
// audit row and, NON-ENUMERABLY, on the result a caller serialises.
const errorCodes = require('./error_codes');
// THE ONE CRYPTO MODULE, for one digest: a Kerberos PAC claim's id (#493,
// pacClaimId()). A LEAF that `helpers.js` above has already loaded, so this
// line adds no file to anything's closure and cannot close a cycle.
const stsCrypto = require('./crypto');
// Which attributes a claim may carry out (#94). A leaf.
const SourcedAttributes = require('./sourced_attributes');
// The agents' counters (#3028), which `snapshot()` answers with its own.
const agentMetrics = require('./agent_metrics');
// Where a revocation is SAID, so a refresh grant waits for it (the review of
// #879). A leaf over `helpers.js`, which this file already requires.
const RevokingWrites = require('./revoking_writes');
// THE FEDERATION RELEASE FILTER, and it is a plain require in the ordinary
// direction rather than a hook. Rule 3e's test both ways round: that module
// registers no route, and it requires only helpers.js, config.js, realms.js,
// audit.js, the error-code table and applications.js — none of which requires
// this file — so nothing about requiring it from here closes a cycle or moves
// a route, and a slot would cost a reader an indirection for nothing. It is the
// same argument applications.js is required under, a few lines below.
const federation = require('./../federation/federation');
// For one value: `oauth2.clockSkewS`, the allowance the OAuth endpoints apply
// when they read back a token this service signed. It is read HERE so that the
// state a console screen reports is the state the endpoints will act on — a
// page saying "valid" about a token /oauth2/introspect calls inactive (or the
// reverse) is worse than a page with no state column at all, because it is
// believed. config.js requires nothing from this repository, so this is a plain
// require in the ordinary direction and closes no cycle (rule 3b).
const config = require('./config');
// The application registry — what was on the OTHER side of an authentication.
// See the note where it is called, below, for why this is a plain require and
// not the fifth inverted hook on this module.
const applications = require('./applications');

// When this process started answering. Everything on the metrics page is
// "since" this instant, and the page prints it, because a rate with no window
// is a number with no meaning.
/**
 * When this process started answering, in milliseconds; every figure on the
 * metrics page is since this instant.
 */
const STARTED_AT = Date.now();

// ---------------------------------------------------------------------------
// The caps.
//
// Chosen to be far above any interactive or test use of this service and far
// below anything that would trouble a node heap. Each registry counts what it
// dropped so the page can say "5,000 shown, 812 forgotten" instead of implying
// 5,000 is all there ever were.
// ---------------------------------------------------------------------------
/**
 * The most token records the register keeps; beyond it the oldest are forgotten
 * and counted.
 */
const CommonProperties = require('./properties');
const loopSlices = require('./loop_slices');
const MAX_TOKENS = CommonProperties.MAX_TOKENS;
const SIGNED_HEADER_MAX = CommonProperties.SIGNED_HEADER_MAX;
const SIGNED_KID_MAX = CommonProperties.SIGNED_KID_MAX;
/**
 * The most non-JWT artifact records (assertions, tickets, SVIDs, credentials)
 * the register keeps.
 */
const MAX_ARTIFACTS = CommonProperties.MAX_ARTIFACTS;
const MAX_CALL_PATHS = CommonProperties.MAX_CALL_PATHS;
/**
 * The most identities the user register keeps.
 */
const MAX_USERS = CommonProperties.MAX_USERS;

// How many authentication events one user keeps. The users page shows a
// person's history and a person signing in repeatedly is the normal case here —
// a test loop can sign the same name in a thousand times — so the events are
// capped per user rather than in total, and what was dropped is counted on the
// record so the page can say "the most recent 50 of 1,204" instead of implying
// there were 50.
/**
 * How many authentication events one identity keeps; older ones are dropped and
 * counted.
 */
const MAX_EVENTS_PER_USER = CommonProperties.MAX_EVENTS_PER_USER;

// ---------------------------------------------------------------------------
// Endpoint call statistics.
//
// Keyed by METHOD and the ROUTE PATTERN Express matched
// ("/oauth2/register/:client_id"), not by the URL that was requested —
// otherwise every registered client id would get a row of its own and the table
// would be unbounded and unreadable. A request that matched no route has no
// pattern, so its path is used as-is; that IS unbounded (anyone can request any
// path), which is what MAX_CALL_PATHS bounds.
// ---------------------------------------------------------------------------
// PER TRUST REALM. `realms.map()` is a Map that holds a separate one for each
// realm and hands out the ambient realm's — so every reader below is
// unchanged and every one of them is now realm-correct. In the default realm,
// and in a service with no realms defined, there is exactly one partition and
// this behaves as the plain Map it replaced. See common/realms.js.
// "GET /path" -> the row below
const calls = realms.map({ persist: 'admin_stats.calls', merge: 'own' });

// ---------------------------------------------------------------------
// THE COUNTERS THAT ARE NOT IN THE MAPS, PER TRUST REALM.
//
// The tables above are realm-partitioned; these five numbers describe them, and
// a counter left process-wide would count every realm's calls beside a list
// holding one realm's rows. The metrics page shows both, and the two would
// disagree by however many realms are running — which reads as a bug in the
// page rather than as what it is.
//
// `realms.obj(factory)` is a plain object per realm, so `nums.callTotal++`
// works exactly as the bindings it replaced did.
//
// **`usersForgotten` IS IN HERE AS OF 2026-08-25, AND IT DELIBERATELY WAS NOT
// UNTIL THEN.** The argument for leaving it out was that the identity register
// below mirrors the embedded directory, and the directory was shared by every
// realm — so a per-realm counter would have described a per-realm list that did
// not exist. **The directory became a SUBTREE PER REALM on 2026-08-25**
// (`ldap/CLAUDE.md`), which retired the premise rather than the reasoning: the
// register follows the directory, so both it and the counter describing it are
// partitioned now. This is the shape to look for anywhere else something was
// left process-wide "because the directory is shared" — that sentence was true
// for one day.
// ---------------------------------------------------------------------
const nums = realms.obj(function () {
  return { callTotal: 0, callPathsDropped: 0, tokensForgotten: 0,
           tokensWithoutJti: 0, artifactsForgotten: 0, usersForgotten: 0,
           // How many artifacts this realm has EVER recorded, which is not
           // `artifacts.length` and must not be confused with it: the array is
           // capped and shifts from the front, so its length falls back. This
           // only ever rises, and it is what gives every artifact a key of its
           // own — see recordArtifact(). A Kerberos ticket carries no
           // identifier anybody can quote, so without this there would be
           // nothing to address the row by, and /admin/tokens/set could not
           // open one.
           artifactsRecorded: 0,
           // Successful liveness probes (#312): counted here and NOWHERE
           // else — not in `callTotal`, not in the call table. See
           // recordCall().
           healthProbes: 0 };
// `independent`, as the calls, the artifact ring and the account counts below
// are (#1590): one row every request of a realm writes, so counted in the
// request's unit one that failed rolled back the others in flight. What is
// counted or listed here happened, whatever became of the request.
}, { persist: 'admin_stats.nums', merge: 'own',
     independent: 'a count is of what was done, whatever became of the ' +
                  'request' });



const UNMATCHED_BUCKET = '(other unmatched paths)';

function callRow(method, path) {
  log.debug("Entering callRow().");
  const key = method + ' ' + path;
  let row = calls.get(key);
  if (row) {
    log.debug("Leaving callRow().");
    return row;
  }
  row = { method: method, path: path, count: 0, totalMs: 0, maxMs: 0,
          statuses: {}, lastAt: 0, lastStatus: 0, matched: true };
  calls.set(key, row);
  log.debug("Leaving callRow().");
  return row;
}

// Called from app.js's call log, once per answered request. `matched` says
// whether Express found a route: an unmatched path is a 404 and is interesting
// exactly once, which is why it is the one that gets collapsed when the table
// is full.
/**
 * Records one answered request in the per-route call table; called by
 * `app.js`'s call log.
 *
 * @param call - `method`, `path` (the route pattern), `status`, `matched` and
 *   the duration
 */
function recordCall(call) {
  log.debug("Entering recordCall(). " + call.method + " " + call.path + " -> " +
            call.status);
  // -------------------------------------------------------------------------
  // A LIVENESS PROBE THAT SUCCEEDED IS NOT A CALL (#312, 2026-10-13).
  //
  // Behind a load balancer it is most of them. On testidp the NLB's two HTTP
  // target groups (8081 and the revocation listener's 8082) asked each of
  // three nodes every ten seconds from each of three zones — over a hundred a
  // minute before the compose healthcheck and the launchers — and the metrics
  // page reported 18,000 calls in a few hours, nearly all `/healthcheck`.
  // Every number an operator opened the page for was a rounding error beside
  // it.
  //
  // THE RULE IS THE AUDIT LOG'S, READ FROM THERE: `audit.quietWhenOk()` and
  // its `QUIET_WHEN_OK`, so the two cannot drift into disagreeing about which
  // paths are probes. A probe answered anything but 200 is still a call — it
  // is a node saying it is unhealthy, which is exactly what should show —
  // and so is a `POST`, which Express refuses.
  //
  // COUNTED, NOT DROPPED: `healthProbes` is one number of its own, summed
  // across processes like `callTotal`, and the page shows it beside the
  // totals rather than inside them. Every process and every listener comes
  // through here — the front, both worker pools, and `pki_service.ts`'s
  // plain-HTTP listener, which hands the path to the same app.
  // -------------------------------------------------------------------------
  if (audit.quietWhenOk(call.method, call.path, call.status)) {
    nums.healthProbes++;
    log.debug("Leaving recordCall(). A successful liveness probe; counted " +
              "apart from the calls.");
    return;
  }
  let path = call.path;
  let matched = !!call.matched;
  if (!matched && calls.size >= MAX_CALL_PATHS) {
    // Collapse rather than grow without limit. Counted, and named on the page,
    // so the collapse is visible rather than a table that mysteriously stops
    // growing.
    nums.callPathsDropped++;
    path = UNMATCHED_BUCKET;
  }
  const row = callRow(call.method, path);
  row.matched = row.matched && matched;
  row.count++;
  row.totalMs += call.durationMs || 0;
  if ((call.durationMs || 0) > row.maxMs) row.maxMs = call.durationMs || 0;
  const bucket = String(Math.floor((call.status || 0) / 100)) + 'xx';
  row.statuses[bucket] = (row.statuses[bucket] || 0) + 1;
  row.lastAt = Date.now();
  row.lastStatus = call.status || 0;
  nums.callTotal++;
  // -------------------------------------------------------------------------
  // PUT THE ROW BACK, AND IT IS NOT A NO-OP (2026-09-09).
  //
  // `callRow()` calls `calls.set()` only when a path is FIRST SEEN. Every
  // increment above mutates the object it handed back, and a mutation is
  // invisible to the journalling view `realms.map()` returns for a store with a
  // persist handle — so nothing is marked dirty, no flush is scheduled, and the
  // row in `sts_changes` keeps the count it had when the path was created.
  //
  // With one process that was harmless: the map IS the answer, and the store
  // only had to survive a restart. With request workers it is not, because
  // `/admin/metrics` sums this process's rows with what the OTHERS wrote — and
  // what they wrote was one row each, at count 0. Every worker's traffic after
  // the first call on a path was invisible to every other worker, for ever.
  //
  // Measured: three probes of `/healthcheck` across three workers, and the
  // metrics page still reporting the count from before them 45 seconds later.
  // It looked like a convergence lag and no amount of waiting would have fixed
  // it — there was nothing on its way.
  //
  // **THE COST IS A SCHEDULED FLUSH PER REQUEST AND IT IS BOUNDED BY THE
  // SCHEDULER RATHER THAN BY THIS LINE.** `schedule()` starts a timer only when
  // none is pending and `flush()` runs one at a time, so a burst of requests
  // coalesces into one write of the handful of rows that actually moved. A
  // service already writing (a bulk load, a sign-in) pays nothing extra — the
  // flush was happening anyway and carries a few more rows.
  // -------------------------------------------------------------------------
  calls.set(call.method + ' ' + path, row);
  log.debug("Leaving recordCall(). " + nums.callTotal + " call(s) recorded " +
                                                        "in total.");
}

// ---------------------------------------------------------------------------
// The tokens.
//
// Every JWT this service signs through helpers.signJwt() lands here — access
// tokens, id_tokens, refresh tokens, the signed UserInfo response and the
// OID4VP Request Object — because that function is the single place they are
// minted. The credential formats sign directly with jsonwebtoken and are
// recorded separately (recordCredential below); WS-Trust's JWT does the same.
//
// The record deliberately keeps the CLAIMS and not the token: the console lists
// what was issued to whom and until when, and a page holding thousands of
// signed bearer credentials in a form a browser will render is a page that
// leaks them. The jti is what the console acts on, and the jti is enough.
// ---------------------------------------------------------------------------
// PER TRUST REALM. `realms.map()` is a Map that holds a separate one for each
// realm and hands out the ambient realm's — so every reader below is
// unchanged and every one of them is now realm-correct. In the default realm,
// and in a service with no realms defined, there is exactly one partition and
// this behaves as the plain Map it replaced. See common/realms.js.
// jti (or a synthetic key) -> the record below
// `expiresAt` (#333): the purge's own rule — a record is kept
// `oauth2.expiredTokenRetentionS` past its `exp` (epoch seconds, plus the
// clock skew) so /admin/tokens can show it expired, and then goes. A token
// with no `exp` (0) never expires.
// ---------------------------------------------------------------------------
// EVERY IDENTITY A TOKEN WAS ISSUED TO, ONE SMALL ROW EACH (#820, rcbj's
// choice): what `/admin/users` lists beside the register and the directory.
// With the register on demand a process holds only the recent tokens, and
// the people known only from older ones fell off the list — 130,000 rows
// became 17,000 on 8081. This keeps them: keyed by the holder's identity
// key, written when a token is recorded and only when that holder is new or
// the token outlives the row by an hour, so a person signing in again and
// again does not write a row each time. It expires with the holder's last
// token, as the register's records do. A row's token COUNTS are the
// index's, read for the rows a page shows (`userRow()`).
//
// **ON DEMAND, KEYS RESIDENT (2026-10-22, #820).** Held whole it was read
// back by every process at every start — 562,120 rows on 8081, and a
// request worker's start went from 16 s to 52 s. So a process holds the
// rows it was asked about (`maxEntries`) and the KEY COLUMN of every row:
// `has()` and `size` answer from the keys with no read, which is what the
// console's synchronous readers ask ("is this name a known identity?",
// "how many are there?"), and a start loads the keys without opening one
// body. The cost is a digest per holder per process — about 45 MB at
// 562,000 — against the rows held whole before.
//
// **A WRITE NEVER WAITS ON A READ.** `noteTokenHolder()` runs for every JWT,
// so a holder this process does not hold is written BLINDLY (`peek()`, no
// `get()`), and `mergeRow` combines the blind row with the stored one at
// the flush, under the row's lock: the earliest `firstAt`, the latest
// `lastExp`, and a client once a client. The doors that know their holder
// before they sign (a refresh, a code redemption) warm the row first
// (`warmTokenHolders()`), so the blind write is the rare case.
// ---------------------------------------------------------------------------
const tokenHolders = realms.map({
  persist: 'admin_stats.tokenHolders',
  onDemand: { maxEntries: 20000, keysResident: true },
  // Pure and convergent (realms.js's rule for `mergeRow`): the minimum of
  // the positive first sightings, the maximum `lastExp`, and the OR of
  // `isClient` — each a lattice join, so merging again changes nothing.
  // A hot path (every row a flush writes for this store): no
  // Entering/Leaving pair.
  mergeRow: function (mine, theirs) {
    const a = mine || {};
    const b = theirs || {};
    const firsts = [Number(a.firstAt) || 0, Number(b.firstAt) || 0]
      .filter(function (n) {
        return n > 0;
      });
    return { firstAt: firsts.length ? Math.min.apply(null, firsts) : 0,
             lastExp: Math.max(Number(a.lastExp) || 0,
                               Number(b.lastExp) || 0),
             isClient: !!(a.isClient || b.isClient) };
  },
  // THE CLIENTS AMONG THEM, KEPT BY THE PARTITION (2026-10-22, #820), so
  // Monitoring → Metrics counts the client holders without walking one row
  // per person (`userCountsResolved()`). The IndexedMap re-files a row on
  // every `set`, so a holder that becomes a client is filed when its row is
  // written again.
  indexBy: function (row) {
    return row && row.isClient ? ['client'] : [];
  },
  // A hot path (every row a flush writes): no Entering/Leaving pair.
  expiresAt: function (row) {
    const exp = Number(row && row.lastExp);
    const skewS = Number(config.value('oauth2.clockSkewS'));
    const keepS = Number(config.value('oauth2.expiredTokenRetentionS'));
    return exp > 0 && isFinite(skewS) && isFinite(keepS)
      ? (exp + Math.max(0, skewS) + Math.max(0, keepS)) * 1000 : null;
  }
});

// HOW FAR PAST ITS TOKEN A HOLDER'S ROW IS WRITTEN TO LIVE (seconds), so a
// row is written again only once a token outlives it. It was an hour, and a
// row was written at the token's own `exp`: every refresh more than an hour
// after the last rewrote it — one row per refresh on 8081, where people
// refresh every 9.6 hours (#820, 2026-10-22). With a day of headroom a
// person refreshing that often writes it about once a day. The cost is that
// a row outlives its holder's last token by up to a day, which no reader
// minds: the row's token COUNTS are the index's (`userRow()`), and
// `lastExp` decides nothing but when the row expires.
const HOLDER_HEADROOM_S = CommonProperties.HOLDER_HEADROOM_S;

/**
 * Notes the holder of a token just recorded, when that holder is new or the
 * token outlives their row, which is written `HOLDER_HEADROOM_S` past the
 * token. A hot path (every JWT signed): no Entering/Leaving pair.
 *
 * @param record - the token record
 */
function noteTokenHolder(record) {
  // BY NAME ONLY. A record with only a `sub` is keyed through the directory
  // (`holderKeyOf()` resolves the entry), two synchronous reads of the store
  // each: the first run of the backfill on 8081 did that for every refresh
  // token of 546,000 and held the front process for its whole walk, every
  // request waiting behind it. A person's access and ID tokens carry the
  // name, so their row comes from those, and nothing here asks the
  // directory.
  if (!record.username) {
    return;
  }
  const key = wholeIdentityOf(record.username).key;
  if (!key) {
    return;
  }
  // WHAT IS HELD, NEVER A READ (#820): on demand `get()` of a holder this
  // process does not hold is a synchronous read of the store, on the path
  // of every token. Not held, the row is written blindly — `firstAt` now,
  // `lastExp` this token's plus the headroom — and the store's `mergeRow`
  // keeps the earlier `firstAt` and the later `lastExp` of the two.
  const held = tokenHolders.peek(key);
  const exp = Number(record.exp) || 0;
  const lastExp = held ? Number(held.lastExp) || 0 : 0;
  const client = record.grant === 'client_credentials';
  if (held && exp <= lastExp && (!client || held.isClient)) {
    return;
  }
  tokenHolders.set(key, { firstAt: held ? held.firstAt : Date.now(),
                          lastExp: exp > 0
                            ? Math.max(exp + HOLDER_HEADROOM_S, lastExp)
                            : lastExp,
                          isClient: client || !!(held && held.isClient) });
}

// **ON DEMAND (#820 part 3)**: 546,000 records on 8081, read back by every
// process at every start. A process holds the recent ones it was asked
// about; a token is read by its jti when it is asked for; what has to find
// every token of a session, a client, a person or a key asks the index
// (`revokeWhere()`'s `candidates`, `lookup()`). THE CONSOLE'S LISTS AND
// COUNTS ARE OF WHAT THIS PROCESS HOLDS — the recent issuances, which is
// what `MAX_TOKENS` always made this register — and say so (rcbj's
// decision on #820: the hybrid). The cap is the cache's business on demand.
const tokens = realms.map({
  persist: 'admin_stats.tokens',
  onDemand: { maxEntries: 20000 },
  // FILED BY PERSON (#766): `holdsLiveIssuance()` asks, before every CAEP
  // token-claims-change, whether a person holds a live token, and walked the
  // whole register to answer — 9% of a request worker under a password-write
  // load. Both names a record can be found by, and neither changes on a
  // record once written (`realms.map()`'s rule for an index).
  //
  // And since #820 part 3, where `revokeWhere()`'s callers find their
  // tokens: the session (`sid:`, every sign-out), the client (`c:`, consent
  // withdrawn), and the key it is bound to (`jkt:`, `x5t:`, `spki:`, a
  // device marked compromised). None changes on a record once written.
  indexBy: function (record) {
    const out = [];
    if (record && record.username) {
      out.push('u:' + String(record.username));
    }
    if (record && record.sub) {
      out.push('s:' + String(record.sub));
    }
    if (record && record.person) {
      out.push('s:' + String(record.person));
    }
    if (record && record.sessionId) {
      out.push('sid:' + String(record.sessionId));
    }
    if (record && record.client_id) {
      out.push('c:' + String(record.client_id));
      // And folded, where it is not lower-case already: the directory finds
      // a client whatever the case of its client_id, and an application's
      // end reaches every spelling (`applications.js`'s endKeyOf()).
      const folded = String(record.client_id).toLowerCase();
      if (folded !== String(record.client_id)) {
        out.push('cl:' + folded);
      }
    }
    if (record && record.jkt) {
      out.push('jkt:' + String(record.jkt));
    }
    if (record && record.x5t) {
      out.push('x5t:' + String(record.x5t));
    }
    if (record && record.x5tSpki) {
      out.push('spki:' + String(record.x5tSpki));
    }
    // THE SIGNING KEY THAT SIGNED IT (#1392, rcbj's D4): a revoked signer
    // withdrawn — at once for keyCompromise, at its grace limit otherwise —
    // finds the tokens it signed, and their sessions, by this key and not
    // by a walk. A key id is not a secret, and no token is kept.
    if (record && record.kid) {
      out.push('k:' + String(record.kid));
    }
    // THE REPLY IT CAME BACK IN (2026-10-22, #820): Monitoring → Tokens
    // opens one issuance by its `set:<id>`, and on demand the members of a
    // set are found by this key rather than by walking what is held. The
    // issuer states the set id once, at issuance, so it never changes.
    if (record && record.setId) {
      out.push('set:' + String(record.setId));
    }
    // WHAT A CLIENT'S TOKEN CARRIES (ASVS 5.0.0 8.3.2, rcbj on #2372): a
    // role taken from a conferring client or an application, and a
    // permission or a scope taken from a client, find exactly the tokens of
    // that client that carry it — `cr:<client> <role>`, `cs:<client>
    // <scope value>` — and never every token the client was ever issued.
    // At most `CARRIED_MAX` of each; a token carrying more is found by the
    // first ones only. Neither changes on a record once written.
    if (record && record.client_id) {
      const client = String(record.client_id);
      (Array.isArray(record.roles) ? record.roles : [])
        .slice(0, CARRIED_MAX).forEach(function (role) {
          out.push(carriedKey('role', client, role));
        });
      String(record.scope || '').split(/\s+/).filter(Boolean)
        .slice(0, CARRIED_MAX).forEach(function (one) {
          out.push(carriedKey('scope', client, one));
        });
    }
    // WHAT A POLICY WRITE GOVERNS (ASVS 5.0.0 8.3.2, #2321's policy half):
    // a role's eligibility policy finds the tokens carrying the role, an
    // application's fine-grained policy the tokens carrying a detail of a
    // type it declares — `r:<role>`, `ad:<type>`, at most CARRIED_MAX of
    // each. Neither changes on a record once written.
    (Array.isArray(record && record.roles) ? record.roles : [])
      .slice(0, CARRIED_MAX).forEach(function (role) {
        out.push(governedKey('role', role));
      });
    // Filed by the TYPES the token carries, which are kept whether or not
    // the details themselves were (`detailTypes`), so an FGA policy write
    // still finds a token whose details were too large to keep.
    detailTypesOf(record).forEach(function (type) {
      const key = governedKey('type', type);
      if (out.indexOf(key) < 0) {
        out.push(key);
      }
    });
    return out;
  },
  // NEWEST FIRST BY WHEN IT WAS ISSUED (2026-10-22, #820): Monitoring →
  // Tokens lists the store's newest records, and `minted.newest` walks
  // this value's index row (`sts_minted_index_sort`) rather than sorting
  // 1.7M rows by `written_at`, which has only a BRIN. Milliseconds, so two
  // tokens of one second keep their order; a record with neither field has
  // no sort row and is not in that list. It never changes on a record once
  // written, so a revocation's rewrite files the row where it was.
  // A hot path (every row a flush writes): no Entering/Leaving pair.
  sortBy: function (record) {
    const ms = Number(record && record.issuedAt);
    if (ms > 0) {
      return ms;
    }
    const iat = Number(record && record.iat);
    return iat > 0 ? iat * 1000 : null;
  },
  // A hot path (every row a flush writes): no Entering/Leaving pair.
  expiresAt: function (record) {
    const exp = Number(record && record.exp);
    const skewS = Number(config.value('oauth2.clockSkewS'));
    const keepS = Number(config.value('oauth2.expiredTokenRetentionS'));
    return exp > 0 && isFinite(skewS) && isFinite(keepS)
      ? (exp + Math.max(0, skewS) + Math.max(0, keepS)) * 1000 : null;
  }
});



// What `typ` means, in the vocabulary the console and RFC 7009 use. Every token
// this server issues is a JWT signed with the realm's own keys, so `typ` is
// what tells them apart — the same fact UserInfo relies on. An ID Token is
// not in it: it carries no `typ` claim since #118 (2026-09-22), and names its
// kind in the signing context instead (recordJwt()).
const KIND_BY_TYP = {
  'Bearer': 'access_token',
  'Refresh': 'refresh_token',
  'UserInfo': 'userinfo_response',
  'oauth-authz-req+jwt': 'request_object',
  // A GNAP access token in either JWT format (RFC 9767), signed through
  // signJwt() like every other token here so it is counted and revocable.
  'GNAP': 'gnap_access_token'
};

// The three the console offers to invalidate, which are the three the user of
// this service can actually present again. A signed UserInfo response is a
// reply, not a credential, and revoking one would mean nothing.
/**
 * The token kinds the console offers to revoke.
 */
const REVOCABLE_KINDS = ['access_token', 'id_token', 'refresh_token',
                         'gnap_access_token'];

// Every kind a JWT can be recorded under, read off the table above rather than
// written out again — the tokens page's filter offers exactly these, and a
// filter listing a kind that can no longer be issued (or missing one that can)
// is a filter that quietly returns nothing.
// `id_token` is the one kind that no `typ` names (see above).
/**
 * Every kind a JWT can be recorded under, read off the `typ` table.
 */
const TOKEN_KINDS = ['id_token'].concat(Object.keys(KIND_BY_TYP)
  .map(function (typ) { return KIND_BY_TYP[typ]; }));

function kindOfTyp(typ) {
  log.debug("Entering kindOfTyp().");
  log.debug("Leaving kindOfTyp().");
  return KIND_BY_TYP[String(typ || '')] ||
         ('other (typ=' + (typ || 'none') + ')');
}

// Installed into helpers.js at require time — see the comment on setJwtRecorder
// there for why the direction is inverted. The signed token is passed in and
// deliberately not kept.
//
// `context` is the third parameter signJwt() offers and is what ties a token to
// the browser session it was issued under. That sign-on id is not read off
// the payload. OIDC's `sid` is front-channel logout, and treating it as this
// session would file the token under a session the issuer did not state.
// An agent execution session is a different claim, `sessionId` (#3028). It
// is kept as `agentSessionId` and does not become the sign-on session.
// A caller that says nothing leaves both sign-on fields empty, which the
// users page reports as "not through a browser session" rather than unknown.
// A claim as text for a register row, or ''. These rows hold what an UNVERIFIED
// token said in development mode (token exchange, the Credential Endpoint), so
// a `sub` of any JSON type reached them and made the tokens page or a person's
// page unanswerable (#1353). Called for every token this service issues, so no
// Entering/Leaving pair, which would drown the log on a path this hot.
function claimText(value) {
  if (typeof value === 'string') {
    return value;
  }
  return typeof value === 'number' || typeof value === 'boolean'
    ? String(value) : '';
}

// THE ONE SPELLING OF A `cr:`/`cs:` INDEX KEY (#2372's review), used where a
// record is filed and where `authorization_revocation.ts` looks one up, so
// the two cannot disagree. A ROLE is compared without case everywhere in
// this service (`roles.js`), so its key is lower-cased: the roles are upper
// case (`REPORT_USE`) and the directory hands a name as it is stored. A
// SCOPE value is case-sensitive (RFC 6749 section 3.3), so it is kept as
// written. Called per index key of every token record, so no
// Entering/Leaving pair, which would drown the log.
function carriedKey(kind, client, value) {
  const text = String(value == null ? '' : value).trim();
  return kind === 'role'
    ? 'cr:' + String(client) + ' ' + text.toLowerCase()
    : 'cs:' + String(client) + ' ' + text;
}

// THE ONE SPELLING OF THE TWO KEYS A POLICY WRITE LOOKS TOKENS UP BY (ASVS
// 5.0.0 8.3.2, #2321's policy half): `r:<role>`, every token carrying a role
// whatever its client — what a role's eligibility policy governs — and
// `ad:<type>`, every token carrying an RFC 9396 detail of a type — what the
// fine-grained policy of the application declaring the type governs. A role
// lower-cased as in `carriedKey()`; a type as written (RFC 9396 section 2
// compares it exactly). Per index key of every token record: no
// Entering/Leaving pair.
function governedKey(kind, value) {
  const text = String(value == null ? '' : value).trim();
  return kind === 'role' ? 'r:' + text.toLowerCase() : 'ad:' + text;
}

// The largest `authorization_details` a record keeps for the re-decision,
// as JSON: 2 KiB, so the register's 20 000 records hold at most about 40 MB
// of details (8 KiB was about 160 MB; the merger's review of #2387). A token
// carrying more keeps only its TYPES (`detailTypes`), the DIGEST of the
// details (`detailsDigest`) and the mark `detailsUnknown`.
// `token_redecision.ts` does NOT decide such a token in a walk or on an FGA
// write (#2393: blind, it revoked a legitimately large grant on every
// policy edit, and a revoked refresh token cannot recover): its next
// REFRESH decides it, where the refresh token carries the whole details and
// `tokenSet()` asks the current FGA policy of each.
const DETAILS_MAX_BYTES = CommonProperties.DETAILS_MAX_BYTES;

// The SHA-256 of a token's `authorization_details` as it was signed,
// base64url: which grant a record is, whether or not the details were kept,
// so two records of different large grants are never one question
// (`token_redecision.ts`'s memo). Per token issued: no Entering/Leaving.
function detailsDigestOf(value) {
  if (!Array.isArray(value) || !value.length) {
    return '';
  }
  try {
    return stsCrypto.digest('sha256', JSON.stringify(value), 'base64url');
  } catch {
    // A value that will not serialise has no digest; the record says the
    // details are unknown, and nothing reads a digest to grant anything.
    // No logger line on this hot path.
    return '';
  }
}

// The `type` of each RFC 9396 detail a token carries, at most CARRIED_MAX,
// each a string of at most 512 characters, kept whether or not the details
// are. Per token issued and per index key: no Entering/Leaving pair.
function detailTypesOf(record) {
  if (record && Array.isArray(record.detailTypes)) {
    return record.detailTypes;
  }
  const details = record && (Array.isArray(record.authorizationDetails)
    ? record.authorizationDetails : record.authorization_details);
  const out = [];
  (Array.isArray(details) ? details : []).forEach(function (detail) {
    const type = detail && detail.type;
    if (typeof type === 'string' && type && type.length <= 512 &&
        out.indexOf(type) < 0 && out.length < CARRIED_MAX) {
      out.push(type);
    }
  });
  return out;
}

// What a record keeps of a token's `authorization_details`: the array where
// it is small enough to keep, else null. Per token issued: no
// Entering/Leaving pair.
function detailsKept(value) {
  if (!Array.isArray(value) || !value.length) {
    return null;
  }
  let text = '';
  try {
    text = JSON.stringify(value);
  } catch {
    // A value that will not serialise cannot be kept, and is said so by
    // `detailsUnknown` on the record; no logger line on this hot path.
    text = '';
  }
  return text && text.length <= DETAILS_MAX_BYTES ? JSON.parse(text) : null;
}

// A claim's values as a bounded list of strings, for `recordJwt()`: an
// array, a space-separated string, or nothing. Called for every token this
// service issues, so no Entering/Leaving pair.
const CARRIED_MAX = CommonProperties.CARRIED_MAX;

function claimNames(value) {
  const list = Array.isArray(value) ? value
    : (typeof value === 'string' ? value.split(/\s+/) : []);
  return list.filter(function (one) {
    return typeof one === 'string' && one.length > 0 && one.length <= 512;
  }).slice(0, CARRIED_MAX);
}

// Whether a claim's names could not all be kept: more than CARRIED_MAX, or
// moved to a distributed claim. Per token issued, so no Entering/Leaving.
function claimOverflows(payload, name) {
  const value = payload[name];
  if (Array.isArray(value)) {
    return value.length > CARRIED_MAX;
  }
  if (typeof value === 'string') {
    return value.split(/\s+/).filter(Boolean).length > CARRIED_MAX;
  }
  const names = payload._claim_names;
  return !!(names && typeof names === 'object' &&
            Object.prototype.hasOwnProperty.call(names, name));
}

// The instant a token's claims were resolved, for `claimsAt`: its `iat`
// (seconds, set before the claims were read), else now. Per token issued,
// so no Entering/Leaving pair.
function claimsInstantOf(payload) {
  const iat = Number(payload.iat);
  const now = Date.now();
  return iat > 0 ? Math.min(iat * 1000, now) : now;
}

// A TOKEN RECORD AS A VIEW MAY SHOW IT: AN ALLOW-LIST, READ FROM THE MODEL
// (#2372's follow-up, #2392; ASVS 5.0.0 8.3.2, #2321). The register keeps
// members no page and no API answer draws: what a change is matched against
// (`roles`, `groups`, their overflow flags, `claimsAt`) and what a policy is
// decided again on (`authorizationDetails`, `detailsUnknown`, `acr`, `amr`).
// The Management API's models of a token row hold no member for them, and
// every answer is held to its model, so one copied into an answer made every
// person's page and the issued list a 500 (STS-API-0139). A deny-list of
// those members was the first fix; it would have leaked the next member the
// register gained the same way, so the copy a view is handed is built from
// what the MODEL says a row has, and nothing else:
//
//   * `issued` — `IssuedRecord`'s properties and pattern properties
//     (`GET /admin-api/tokens`' `issued`, and a set's `members`);
//   * `holding` — the item of `UserDetail`'s `tokensWithNoSession`, found by
//     that path through its `$ref` (`/admin-api/users`' session tokens, and
//     the sign-out inventory, which reads them through `IssuedToken`), so a
//     renamed component is followed rather than guessed.
//
// Read once per process from `models/generated/openapi.management.json`
// (`model_tables`, required lazily: a leaf, and only a view asks). Where that
// file cannot be read (a process that is not a compiled tree) the FALLBACK
// lists answer, and `tests/token_record_views.js` holds them equal to the
// model's, so neither drifts from the other unnoticed.
const TOKEN_VIEW_FALLBACK = {
  issued: ['family', 'kind', 'state', 'jti', 'sub', 'username', 'typ',
    'issuedAt', 'expiresAtMs', 'revocable', 'revoked', 'revokedAt',
    'revokedVia', 'sessionId', 'setId', 'jkt', 'grant', 'client_id', 'scope',
    'identifier', 'length', 'key', 'iat', 'nbf', 'exp', 'iss', 'audience',
    'x5t', 'x5tSpki', 'sessionAuthenticated', 'grantId', 'grantRefresh',
    'originGrant', 'order', 'revocationReach', 'expiresAt', 'subject', 'id',
    'signed', 'realm', 'service', 'etype', 'claimSet', 'pacClaims', 'entryId',
    'serial', 'hint', 'person', 'configId'],
  holding: ['state', 'key', 'jti', 'kind', 'typ', 'revocable', 'sub', 'iss',
    'username', 'client_id', 'audience', 'scope', 'jkt', 'x5t', 'x5tSpki',
    'iat', 'nbf', 'exp', 'sessionId', 'sessionAuthenticated', 'setId',
    'grant', 'grantId', 'grantRefresh', 'originGrant', 'issuedAt', 'revoked',
    'revokedAt', 'revokedVia', 'length']
};

// The members each view may carry, once read: { issued, holding, source }.
let tokenViewMembers = null;

// A schema's member names: its properties and its pattern properties of the
// form `^name$`, through one `$ref` into `components.schemas`.
function schemaMemberNames(doc, schema) {
  log.debug("Entering schemaMemberNames().");
  let held = schema || {};
  if (held.$ref) {
    const name = String(held.$ref).split('/').pop();
    held = ((doc.components || {}).schemas || {})[name] || {};
  }
  const out = Object.keys(held.properties || {});
  Object.keys(held.patternProperties || {}).forEach(function (pattern) {
    const one = /^\^([A-Za-z0-9_$]+)\$$/.exec(pattern);
    if (one && out.indexOf(one[1]) < 0) {
      out.push(one[1]);
    }
  });
  log.debug("Leaving schemaMemberNames(). " + out.length);
  return out;
}

/**
 * The members a view of a token record may carry, read from the Management
 * API's model once per process (the fallback lists where it cannot be read).
 *
 * @returns `{ issued, holding, source }`, `source` `model` or `fallback`
 */
function tokenViewAllowed() {
  log.debug("Entering tokenViewAllowed().");
  if (tokenViewMembers) {
    log.debug("Leaving tokenViewAllowed(). Held.");
    return tokenViewMembers;
  }
  let read = null;
  try {
    const doc = require('./model_tables').file('openapi.management.json');
    const schemas = (doc.components || {}).schemas || {};
    const user = schemas.UserDetail || {};
    const holding = schemaMemberNames(doc, ((user.properties || {})
      .tokensWithNoSession || {}).items);
    const issued = schemaMemberNames(doc, schemas.IssuedRecord);
    if (holding.length && issued.length) {
      read = { issued: issued, holding: holding, source: 'model' };
    }
  } catch (e) {
    log.debug("Caught in tokenViewAllowed(): " + ((e && e.message) || e));
    // Not a compiled tree (a unit test loading this module alone): the
    // fallback lists answer, held to the model by their own test.
    read = null;
  }
  tokenViewMembers = read || { issued: TOKEN_VIEW_FALLBACK.issued.slice(),
                               holding: TOKEN_VIEW_FALLBACK.holding.slice(),
                               source: 'fallback' };
  log.debug("Leaving tokenViewAllowed(). " + tokenViewMembers.source);
  return tokenViewMembers;
}

// A token record as a view may show it: a copy holding only the members the
// view's model names. Per row of a list, so no Entering/Leaving pair.
function viewOfTokenRecord(record, view) {
  const allowed = tokenViewAllowed()[view === 'holding' ? 'holding'
                                                        : 'issued'];
  const out = {};
  allowed.forEach(function (name) {
    if (record && Object.prototype.hasOwnProperty.call(record, name)) {
      out[name] = record[name];
    }
  });
  return out;
}

// The `kid` of a compact JWS's protected header, or '' for anything else: a
// JWE (whose `kid` names an encryption key, not the signer), no header, or
// one that does not parse. Read once per token issued. A HOT PATH (every
// token issued): no Entering/Leaving pair, which would drown the log.
function signingKidOf(signed) {
  const text = String(signed || '');
  const dot = text.indexOf('.');
  if (dot <= 0 || dot > SIGNED_HEADER_MAX) {
    return '';
  }
  let header = null;
  try {
    header = JSON.parse(Buffer.from(text.slice(0, dot), 'base64url')
      .toString('utf8'));
  } catch (e) {
    log.debug("Caught in signingKidOf(): " + ((e && e.message) || e));
    return '';
  }
  if (!header || typeof header !== 'object' || header.enc ||
      typeof header.kid !== 'string') {
    return '';
  }
  return header.kid.slice(0, SIGNED_KID_MAX);
}

function recordJwt(payload, signed, context) {
  log.debug("Entering recordJwt(). typ=" + (payload.typ || '(none)'));
  const rolesClaim = String(config.value('roles.claimName') || 'roles');
  const groupsClaim = String(config.value('groups.claimName') || 'groups');
  const issuedUnder = context || {};
  // THE ISSUER'S WORD FIRST, then `typ` (#118, 2026-09-22). An ID Token
  // carries no `typ` claim since that date — `typ: 'ID'` was defined by no
  // specification — so `oauth2.ts`'s idToken() states the kind in `context`,
  // and only a kind this table knows is taken from it.
  const kind = TOKEN_KINDS.indexOf(String(issuedUnder.kind || '')) >= 0
    ? String(issuedUnder.kind) : kindOfTyp(payload.typ);
  // A token with no jti cannot be revoked and cannot be looked up, so it gets a
  // synthetic key that sorts with the others and is marked unrevocable on the
  // page. The signed UserInfo response is the one that arrives this way.
  let key = payload.jti;
  if (!key) {
    nums.tokensWithoutJti++;
    key = 'no-jti-' + nums.tokensWithoutJti;
  }
  // THE SAME TOKEN ANSWERED AGAIN (#3028): an approved transaction's one
  // token, handed back to a repeat of its exchange, is the token the
  // register already holds, and is not issued a second time.
  if (issuedUnder.answeredAgain === true && tokens.has(key)) {
    log.debug("Leaving recordJwt(). Already held.");
    return;
  }
  const record = {
    key: key,
    jti: payload.jti || '',
    kind: kind,
    typ: payload.typ || '',
    revocable: !!payload.jti && REVOCABLE_KINDS.indexOf(kind) >= 0,
    sub: claimText(payload.sub),
    // WHO SAID IT, which is this service under whichever base URL the request
    // arrived on — `oauth2.issuer` is empty by default precisely so that one
    // process answers correctly as localhost, as `sts` on a compose network and
    // through a published port. It is kept because it is the only thing in this
    // record that can tell an audience naming a PARTY from one naming this
    // service itself: a refresh token is addressed to the token endpoint and an
    // access token nobody named a resource for carries `<base>/resource`, and
    // `user_graph.js` would otherwise draw a box for each of them. Nothing can
    // be derived here instead — the base is a property of the REQUEST, and by
    // the time a page reads this record there is no request to ask.
    iss: payload.iss || '',
    // `username` on an access or refresh token, `preferred_username` on an ID
    // Token: the two carry the same person under different names because that
    // is what their respective specifications call the claim, and a console
    // column that read only one of them would show a dash for every ID Token.
    // A client_credentials access token carries no `username` since #93 (it
    // is about no person), and is filed under its CLIENT, as it was when the
    // claim carried the client_id: /admin/users lists the client flagged as
    // one, and a disabled or deleted application's tokens are found by name.
    username: payload.username || payload.preferred_username ||
              (issuedUnder.grant === 'client_credentials'
                ? String(payload.client_id || '') : ''),
    // ONE STRING, ALWAYS (rcbj on #1579, 2026-11-11): with no client_id and
    // no azp the fallback is the audience, and an array `aud` (RFC 7519
    // section 4.1.3) gives its FIRST member. Until then the array itself was
    // stored, which the model's IssuedToken.clientId (a string) does not
    // read: the sign-out page showed "no client" and OpenID Provider
    // Commands skipped the row. `audience` below keeps every member.
    client_id: String(payload.client_id || payload.azp ||
                      (Array.isArray(payload.aud) ? payload.aud[0]
                                                  : payload.aud) || ''),
    // WHAT THIS TOKEN IS ADDRESSED TO, as its own fact. `client_id` above falls
    // back to the `aud` when nothing better names the client, which is right
    // for the tokens page's one party column and loses the audience entirely on
    // every token that DOES name its client — which is every token an RFC 8693
    // exchange issues, where the audience is the whole point.
    // `credential_graph.js` draws the resource a credential was issued to
    // reach, so it needs the audience whether or not a client_id sits beside
    // it. An array is joined rather than kept: `aud` may be one or several (RFC
    // 7519 section 4.1.3) and one string is what every reader of this record
    // already expects.
    audience: Array.isArray(payload.aud) ? payload.aud.join(' ')
                                         : String(payload.aud || ''),
    scope: payload.scope || '',
    // jkt rather than the whole cnf: the thumbprint is the binding, and it is
    // what makes a row on the page say "DPoP" honestly rather than by guessing.
    jkt: (payload.cnf && payload.cnf.jkt) || '',
    // AND THE CERTIFICATE BINDING (#432 follow-up): RFC 8705's x5t#S256, for
    // a token bound to a client certificate by mutual TLS. Recorded beside
    // `jkt` for the same reason — it IS the binding — and so a device marked
    // compromised can revoke the tokens bound to a certificate it holds
    // (`common/devices.ts`, endGrantsBoundTo()).
    x5t: (payload.cnf && payload.cnf['x5t#S256']) || '',
    // AND THE KEY UNDER THAT CERTIFICATE: its SubjectPublicKeyInfo SHA-256,
    // stated by the issuer out of band (no claim carries it), and kept only
    // for a token that IS certificate-bound. `x5t` names the certificate,
    // which changes when the key is re-certified or certified elsewhere; this
    // names the key a device holds.
    x5tSpki: payload.cnf && payload.cnf['x5t#S256']
      ? String(issuedUnder.certSpki || '') : '',
    iat: payload.iat || 0,
    nbf: payload.nbf || 0,
    exp: payload.exp || 0,
    // The browser sign-on session this token was issued under, and the grant
    // that issued it. Empty for everything that had no session behind it — the
    // two direct grants, the pre-authorized code, a token exchange — which is a
    // fact about the token rather than a gap in the recording.
    sessionId: issuedUnder.sessionId || '',
    // AND WHETHER ANYBODY AUTHENTICATED FOR THAT SESSION (2026-09-05), beside
    // it and for exactly the reason it is here: the REFRESH grant has no
    // session and no cookie, so what it can say about the person is what this
    // registry remembers. Without it the second generation of a token issued
    // on an unauthenticated session would be judged as though somebody had
    // signed in, which is the one way this feature could quietly leak.
    //
    // `!== false` at the write as well as at the read, so a caller that says
    // nothing means "authenticated" — which is what every caller that existed
    // before this field meant.
    sessionAuthenticated: issuedUnder.sessionAuthenticated !== false,
    // WHICH TOKEN RESPONSE THIS CAME BACK IN (2026-09-05), and it is the reason
    // /admin/tokens lists SETS rather than credentials. OAuth 2.0 and OIDC are
    // the only families here that hand back several credentials at once — an
    // access token, an ID Token and a refresh token out of one code redemption,
    // an access token and an ID Token out of one implicit response — and until
    // this field existed there was nothing joining the three but a timestamp
    // three rows apart. Every other family issues one thing per act, so a row
    // with no set id is a set of one, which is the honest shape rather than a
    // gap.
    //
    // It CANNOT be derived, and that is why it is stated out of band exactly as
    // `sessionId` above is. Two clients redeeming two codes for the same person
    // at the same client in the same millisecond produce six tokens that agree
    // on every field this record holds; a heuristic over sub/client/issuedAt
    // would merge them, and the page would report a set that was never issued.
    // The two OAuth issuance sites mint one id and pass it to every token they
    // produce — see oauth2.js's tokenSet() and issueAuthorizationResponse() —
    // so the grouping is a FACT the issuer stated rather than a guess this file
    // made.
    //
    // A REFRESH PRODUCES A NEW SET, not a bigger one. What a set is is one
    // RESPONSE, so the second generation of a grant is its own row with its own
    // issued instant and its own expiries; what joins the generations is the
    // refresh lineage oauth2_bcp.js keeps and /admin/tokens/credential draws,
    // which is a different relation and is drawn as one.
    setId: issuedUnder.setId || '',
    grant: issuedUnder.grant || '',
    // THE OAUTH GRANT THIS TOKEN BELONGS TO (#239, 2026-09-26), stated by the
    // issuer out of band exactly as `setId` is: the Grant Management
    // `grant_id` where one was named, else the refresh-token family, else the
    // token response. `grantRefresh` says whether that grant holds a refresh
    // token — without one, revoking its access token IS the grant's end. What
    // a revocation of it SAYS over CAEP is `oauth-oidc/oauth_grant_signals.ts`.
    grantId: issuedUnder.grantId || '',
    grantRefresh: issuedUnder.grantRefresh === true,
    // THE ROLES AND GROUPS THE TOKEN CARRIES (ASVS 5.0.0 8.3.2, rcbj on
    // #2372), off its own claims under the names configured when it was
    // signed: what an authorization taken away is matched against, so only
    // the tokens that carry it are revoked. A token whose claims name none
    // (a refresh token, which mints its claims afresh at every refresh)
    // records none.
    roles: claimNames(payload[rolesClaim]),
    groups: claimNames(payload[groupsClaim]),
    // WHAT CANNOT BE MATCHED IS SAID (#2372's review): more names than
    // `claimNames()` keeps (past CARRIED_MAX), or a groups claim moved to a
    // distributed claim because it outgrew `groups.claimMaxBytes`
    // (`_claim_names`, no `groups` member at all). Such a token is treated
    // as carrying any role, or any group, by the person's own revocation —
    // revoked rather than kept on a guess, since what it carries is
    // unknown. (A client's `cr:` rows still name only the first CARRIED_MAX
    // roles; that limit is in `authorization_revocation.ts`'s header.)
    rolesUnknown: claimOverflows(payload, rolesClaim),
    groupsUnknown: claimOverflows(payload, groupsClaim),
    // WHEN THE CLAIMS WERE RESOLVED (#2372's review): the payload's `iat`,
    // stamped when the token was built and BEFORE its claims were read and
    // it was signed (possibly off the event loop), so it is never later
    // than the claims; to the second, which errs early, which is the side
    // a revocation should err on. `issuedAt` below is when it was RECORDED,
    // after signing, and is not what a change is compared with.
    claimsAt: claimsInstantOf(payload),
    // WHAT A POLICY IS ASKED ABOUT AGAIN (ASVS 5.0.0 8.3.2, #2321's policy
    // half): the RFC 9396 details the token carries, which an application's
    // fine-grained policy decides, and the authentication its claims state,
    // which a dynamic role's eligibility policy reads. `token_redecision.ts`
    // re-decides the token on them when a policy or a person's attribute
    // changes. Details too large to keep are said to be unknown, and are
    // re-decided on nothing.
    authorizationDetails: detailsKept(payload.authorization_details),
    detailTypes: detailTypesOf(payload),
    detailsDigest: detailsDigestOf(payload.authorization_details),
    detailsUnknown: Array.isArray(payload.authorization_details) &&
      payload.authorization_details.length > 0 &&
      !detailsKept(payload.authorization_details),
    acr: typeof payload.acr === 'string' ? payload.acr.slice(0, 512) : '',
    amr: claimNames(payload.amr),
    // THE KEY THAT SIGNED IT (#1392, rcbj's D4), off the JWS's own
    // protected header: what a revoked signing key's withdrawal finds the
    // token by (`recordsSignedBy()`). The key id, never the token.
    kid: signingKidOf(signed),
    issuedAt: Date.now(),
    revoked: false,
    revokedAt: 0,
    revokedVia: '',
    // Recorded because it decides what the "sessions" figure means; see
    // sessionsFromArtifacts().
    length: String(signed || '').length
  };
  // THE AGENT EXECUTION SESSION (#3028). `sessionId` above is the
  // browser sign-on session from the issuance context. A token
  // exchange often has none. The claim is the agent execution
  // session, a different value, and it is not `sid`. A non-empty
  // string is kept exactly, whitespace included and not trimmed.
  // Anything else sets no key, so a token without the claim stays
  // the shape it always was. The Management API view does not name
  // the member, so it stays on the register record only.
  if (typeof payload.sessionId === 'string' && payload.sessionId) {
    record.agentSessionId = payload.sessionId;
    require('./agent_correlation').append(payload.sessionId, 'issuance',
                                          record.jti);
  }
  // WHERE A REFRESH CAME FROM (#1072): the grant the refreshed chain
  // descends from, its refresh token's `grant_type`, stated by the issuer.
  // Only on a refresh, so every other row is the shape it always was;
  // `grantOfJti()` answers it in place of `refresh_token`.
  if (issuedUnder.originGrant) {
    record.originGrant = String(issuedUnder.originGrant);
  }
  // WHOM ANOTHER ISSUER SAID IT IS ABOUT (#3028), stated by the issuer when
  // it redeemed that assertion. Only then, as above. No claim carries it.
  if (issuedUnder.assertedBy) {
    record.assertedBy = issuedUnder.assertedBy;
  }
  // WHOM IT IS ABOUT, where its `sub` is not that person's own: a client
  // told a pairwise or an ephemeral subject. The person's public subject,
  // stated by the issuer. The token does not say it, and no client is told.
  if (issuedUnder.person && String(issuedUnder.person) !== record.sub) {
    record.person = String(issuedUnder.person);
  }
  // THE HOP OF A CONTINUATION CHAIN IT WAS ISSUED FOR (#3513,
  // `continuation_assertion_issuer.ts`), the same way.
  if (issuedUnder.continuation) {
    record.continuation = issuedUnder.continuation;
  }
  // THE GATEWAYS THAT STOOD IN (rcbj, 2026-12-29): `{ sub, relationshipId }`
  // of each application that stood in for an agent on this token's lineage,
  // as this realm issued them, for the `act` of a token issued from it
  // (`agent_act_chain.ts`, `standInsFor()`). Only then, as above.
  if (Array.isArray(issuedUnder.standIns) && issuedUnder.standIns.length) {
    record.standIns = issuedUnder.standIns.map(function (one) {
      return { sub: String((one && one.sub) || ''),
               relationshipId: String((one && one.relationshipId) || '') };
    });
  }
  // On demand (#820 part 3) the bound is the cache's: every record stays in
  // the store until its own expiry, and `revokeWhere()` must still find it.
  if (!tokens.onDemandLive() && tokens.size >= MAX_TOKENS) {
    // Map iterates in insertion order, so the first key is the oldest.
    const oldest = tokens.keys().next().value;
    tokens.delete(oldest);
    nums.tokensForgotten++;
  }
  tokens.set(key, record);
  noteTokenHolder(record);
  ensureTokenPurgeJob();
  log.debug("Leaving recordJwt(). " + tokens.size + " token(s) held, " +
      nums.tokensForgotten + " " +
      "forgotten.");
}

// ---------------------------------------------------------------------------
// CLEARING THE TRACKED TOKENS (#49 P5, the ticket's "cache clearing jobs
// (tracked sessions, tracked tokens)"): `oauth2.expired-token-purge`, a
// CLUSTER job every hour — the register is one replicated store — that
// deletes, in every realm:
//
//   * a token record past its `exp`, the clock skew and
//     `oauth2.expiredTokenRetentionS` — kept that long so /admin/tokens can
//     still show a token as EXPIRED, which an operator asks about; and
//   * a revoked jti whose token has expired: a revocation of a token that no
//     verifier would accept anyway protects nothing. **Since #345 the
//     revocation carries its token's `exp` itself** (see `revokedJtis`), so
//     one whose record the register's cap (MAX_TOKENS, 5,000) has already
//     forgotten is dropped at its expiry too — until then it was kept for
//     ever, and nothing removed it. A revocation whose `exp` nobody stated
//     and whose record is gone is still kept, and since #2372 the size cap
//     at insert (`oauth2.maxRevokedJtis`, `makeRoomForRevocation()`) never
//     forgets it either: it says the register is over its cap instead.
//
// **A CLUSTER JOB, NOT A PER-PROCESS ONE, AND THE REVOKED JTIS STAY IN IT
// (#345).** The ticket asked for a per-process job, and the root rule says
// which: a per-process job is for state "reachable from no other process".
// `revokedJtis` is `realms.map({persist})` — REPLICATED through the change
// log — so a delete on the leader reaches every process's copy, and a
// per-process job would journal the same delete once per process. This job
// already walked the revocations for the half of them it could date.
//
// Registered at the first recording, lazily: the scheduler loads after this.
// A record with no `exp` is a token that never expires and is never purged —
// the size cap (MAX_TOKENS) still bounds the register.
// ---------------------------------------------------------------------------
const TOKEN_PURGE_JOB = 'oauth2.expired-token-purge';
let tokenPurgeRegistered = false;

// **IN SLICES, AND LINEAR (#704).** The dead jtis were an array searched with
// `indexOf()` for every dated revocation — quadratic in the revocations of a
// realm — and both walks ran in one turn of the event loop. They are a Set
// now, and each walk gives the loop a turn every PURGE_SLICE entries; the
// deletes happen after the walks, so a walk never sees the Map it is
// emptying. Everything a slice decides is decided inside its realm, read
// again in each slice (`realms.run()`), because a turn of the loop ends the
// ambient realm.
/** Entries of the token register walked between two turns of the loop. */
const PURGE_SLICE = CommonProperties.PURGE_SLICE;

// Walks a Map PURGE_SLICE entries at a time, each slice inside `realm`, a
// turn of the event loop between slices.
async function walkInSlices(realm, map, visit) {
  log.debug("Entering walkInSlices().");
  const it = map.entries();
  let done = false;
  while (!done) {
    realms.run(realm, function () {
      for (let i = 0; i < PURGE_SLICE; i++) {
        const step = it.next();
        if (step.done) {
          done = true;
          return;
        }
        visit(step.value[1], step.value[0]);
      }
    });
    if (!done) {
      await new Promise(function (resolve) {
        setImmediate(resolve);
      });
    }
  }
  log.debug("Leaving walkInSlices().");
}

/**
 * Deletes, in every realm, token records past their expiry and retention, and
 * revoked jtis whose tokens have expired; the `oauth2.expired-token-purge`
 * scheduler job.
 *
 * @param nowMs - the time in milliseconds; now when omitted
 * @returns a promise of how many records and revocations were deleted
 */
async function purgeExpiredTokens(nowMs) {
  log.debug("Entering purgeExpiredTokens().");
  const now = Number(nowMs) || Date.now();
  const out = { records: 0, revocations: 0, assertions: 0 };
  for (const r of realms.list()) {
    const setting = realms.run(r, function () {
      return {
        skewMs: Number(config.value('oauth2.clockSkewS')) * 1000,
        keepMs: Number(config.value('oauth2.expiredTokenRetentionS')) * 1000
      };
    });
    const skewMs = setting.skewMs;
    const keepMs = setting.keepMs;
    const map = tokens.realmMap(r.id);
    const revoked = revokedJtis.realmMap(r.id);
    // ON DEMAND (#820 part 2) the revocations are the store's: each row
    // carries its expiry, and the minted expiry purge deletes it. A walk
    // here would see only what is held, and a `has()` per record would be
    // a read of the store for every revoked one.
    const revokedHere = !revokedJtis.onDemandLive();
    const deadJtis = new Set();
    const gone = [];
    // On demand (#820 part 3) the register's expired records are the
    // store's expiry purge's: each carries its `expiresAt`. A walk here
    // would see only what is held.
    const recordsHere = !tokens.onDemandLive();
    if (recordsHere) {
      await walkInSlices(r, map, function (record, key) {
        if (!record || !record.exp) {
          return;
        }
        const deadAt = record.exp * 1000 + skewMs;
        if (revokedHere && deadAt <= now && record.jti &&
            revoked.has(record.jti)) {
          deadJtis.add(record.jti);
        }
        if (deadAt + keepMs <= now) {
          gone.push(key);
        }
      });
    }
    // AND THE REVOCATIONS THAT DATE THEMSELVES (#345), whether or not the
    // register still holds their record.
    if (revokedHere) {
      await walkInSlices(r, revoked, function (value, jti) {
        const exp = revokedExpOf(value);
        if (exp && exp * 1000 + skewMs <= now) {
          deadJtis.add(jti);
        }
      });
    }
    // AND THE REVOCATIONS BY ASSERTION ID whose assertions have expired:
    // the store's own purge deletes the stored row at its `expiresAt`, and
    // this drops the copy every process holds of it.
    const byId = revokedAssertionIds.realmMap(r.id);
    const deadIds = [];
    await walkInSlices(r, byId, function (value, key) {
      const at = Number(value && value.expiresAt);
      if (at > 0 && at <= now) {
        deadIds.push(key);
      }
    });
    realms.run(r, function () {
      deadIds.forEach(function (key) {
        byId.delete(key);
      });
      deadJtis.forEach(function (jti) {
        revoked.delete(jti);
      });
      gone.forEach(function (key) {
        map.delete(key);
      });
    });
    out.records += gone.length;
    out.revocations += deadJtis.size;
    out.assertions += deadIds.length;
  }
  log.debug("Leaving purgeExpiredTokens(). " + JSON.stringify(out));
  return out;
}

function ensureTokenPurgeJob(schedulerInstance) {
  log.debug("Entering ensureTokenPurgeJob().");
  if (tokenPurgeRegistered) {
    log.debug("Leaving ensureTokenPurgeJob(). Registered.");
    return;
  }
  // **REGISTERED AT START-UP IN EVERY PROCESS TOO (2026-09-28)**, by
  // `common/protocol_stack.ts` with the scheduler it hands in — the fix
  // `cluster/scheduler.ts` made for the three shared-table sweeps on
  // 2026-09-22, which this CLUSTER job missed. Registered only at a process's
  // first recorded JWT, it was a job of whichever processes had signed
  // something: with every path dispatched, the leader's FRONT process often
  // had not, so the hourly purge ran only where the leader happened to sign
  // a token, a node taking the lease over need not know the job at all, and
  // `/admin/scheduler` and `GET /admin-api/scheduler` — answered by
  // different workers on different nodes — listed different jobs
  // (`sts_scheduler`, cluster mode, CI run 36380417724). The call at the
  // first recording stays, for a process that loaded this file alone.
  let scheduler = schedulerInstance || null;
  if (!scheduler) {
    try {
      scheduler = require('../cluster/scheduler');
    } catch (e) {
      // A process without the scheduler — the parent project's in-process
      // Kerberos tests load this file alone — keeps the size cap only.
      log.debug("Caught in ensureTokenPurgeJob(): " +
                ((e && e.message) || e));
      log.debug("Leaving ensureTokenPurgeJob(). No scheduler.");
      return;
    }
  }
  // NOT LATCHED BEFORE THE REGISTRATION HAPPENS: a half-built scheduler
  // reached through the require above would otherwise mark the job
  // registered while registering nothing (`used_assertions.js`'s guard).
  if (!scheduler || typeof scheduler.register !== 'function') {
    log.debug("Leaving ensureTokenPurgeJob(). No scheduler yet.");
    return;
  }
  tokenPurgeRegistered = true;
  if (scheduler.job(TOKEN_PURGE_JOB)) {
    log.debug("Leaving ensureTokenPurgeJob(). Registered elsewhere.");
    return;
  }
  scheduler.register({
    id: TOKEN_PURGE_JOB,
    title: 'Expired tracked tokens purge',
    describe: 'Deletes the token records past their expiry and ' +
              'oauth2.expiredTokenRetentionS, and the revocations of tokens ' +
              'that have expired.',
    owner: 'common/admin_stats.js',
    everyMs: function () {
      return 3600000;
    },
    run: function (ctx) {
      return purgeExpiredTokens(ctx.nowMs());
    }
  });
  log.debug("Leaving ensureTokenPurgeJob().");
}

setJwtRecorder(recordJwt);

// ---------------------------------------------------------------------------
// Revocation, for the whole service.
//
// The set holds jtis rather than token records because a jti can be revoked
// whose record has already been forgotten to the cap, and because RFC 7009 lets
// a caller revoke a token this registry never saw (one issued before a restart,
// say). It is the set that is authoritative; the record's `revoked` flag is a
// convenience for the page and is kept in step here.
//
// PER TRUST REALM since 2026-08-25, and it read "for the whole service" until
// then. Two things were wrong with one set. The metrics page prints
// `tokens.revoked` beside `tokens.held`, which comes from a per-realm map, so
// one realm's revocation count appeared under every realm — the exact
// disagreement the counters block near the top of this file exists to prevent.
// And `POST /oauth2/revoke` under one realm could kill a jti issued by another,
// which is a cross-realm WRITE in the one family whose realm support is
// documented as `full`. Nothing legitimate crossed: a jti only ever appears in
// the realm whose signing key minted it, so within a realm every read and write
// here answers exactly as it did.
//
// A Set has no facade in `realms.js` — `map()`, `arr()` and `obj()` are the
// three — so this is `keyed()`, the general case, and the reads below are
// spelled `revokedJtis` because of it.
// ---------------------------------------------------------------------------
// A MAP AND NOT A SET, AND ONLY BECAUSE A SET CANNOT BE PERSISTED (2026-09-07).
// The value is always `true` and nothing reads it — what this holds is
// membership. It was `realms.keyed(() => new Set())`, which meant a revocation
// never left the process that made it: with a request worker pool, a token
// revoked through /admin-api introspected as ACTIVE on any other worker,
// because that worker had never been told. `realms.map({persist})` is the
// declaration that makes a store replicate, and a Set has no such declaration.
//
// **THE VALUE IS `{ exp }` SINCE #345** — the revoked token's own `exp`, in
// epoch seconds, or 0 where nobody stated it — because a revocation is worth
// keeping only until its token would have expired anyway: after that no
// verifier accepts it on `exp` alone. The hourly purge above drops it then.
// A row written before #345 holds `true`, which `revokedExpOf()` reads as
// "not stated", the same as a token with no `exp`: kept until the cap.
//
// **ITS EXPIRY IS ITS TOKEN'S** (`expiresAt`, #333's hook, #820 part 2):
// `revokedExpOf()` plus the clock skew, so a start does not read a
// revocation past it and the store's expiry purge deletes it. One with no
// stated `exp` has none, and is kept.
//
// **KEY-RESIDENT ON DEMAND (#820 part 2)**: 331,000 live revocations on 8081
// — refresh tokens ended at sign-out — read back by every process at every
// start. The question asked of it on every token check is membership, for a
// token that is almost never revoked, so a read of the store per question
// would be a read per request. A process holds the key column of every live
// revocation (a keyed digest, loaded without opening a body) and answers
// "not revoked" from it; only a digest it holds is read. See `keysResident`
// in `realms.map()`. The cap and the purge's walk below are the store's
// business then, as the refresh tokens' cap is (`onDemandLive()`).
const revokedJtis = realms.map({
  persist: 'admin_stats.revokedJtis',
  // #1590 P2: a revocation stands whatever else the operation did.
  independent: 'a revoked token stays revoked',
  onDemand: { maxEntries: 20000, keysResident: true },
  // TWO NODES' REVOCATIONS OF ONE TOKEN ARE MERGED (#1590): a grant's
  // revocation at one node and an administrator's at another, before either
  // has heard of the other, would otherwise leave whichever flushed last, and
  // the later plain one would take the grant's `byGrant` off the revocation
  // every cell reads. Merged on apply as well, so a plain row arriving does
  // not take it off the copy held here.
  mergeRow: function (mine, theirs) {
    return mergeRevocations(mine, theirs);
  },
  mergeOnApply: true,
  // A hot path (every row a flush writes): no Entering/Leaving pair.
  expiresAt: function (value) {
    const exp = revokedExpOf(value);
    const skewS = Number(config.value('oauth2.clockSkewS'));
    return exp > 0 && isFinite(skewS)
      ? (exp + Math.max(0, skewS)) * 1000 : null;
  }
});

/**
 * Reads the token expiry a revocation carries.
 *
 * @param value - a `revokedJtis` value: `{ exp }`, or `true` from before #345
 * @returns the expiry in epoch seconds, or 0 when none was stated
 */
function revokedExpOf(value) {
  // A HOT PATH: called for every revocation the purge and the cap walk, so
  // no Entering/Leaving pair — one would drown the log.
  const exp = Number(value && typeof value === 'object' ? value.exp : 0);
  return isFinite(exp) && exp > 0 ? exp : 0;
}

/**
 * Merges two copies of one token's revocation: the later `exp`, and
 * `byGrant` when either says it. Pure, and the same from either side.
 *
 * @param mine - this process's copy
 * @param theirs - the stored copy
 * @returns the revocation both make
 */
function mergeRevocations(mine, theirs) {
  // A HOT PATH (every flush of a revocation): no Entering/Leaving pair.
  const exp = Math.max(revokedExpOf(mine), revokedExpOf(theirs));
  return revokedByGrantOf(mine) || revokedByGrantOf(theirs)
    ? { exp: exp, byGrant: true } : { exp: exp };
}

/**
 * Reads whether a revocation says its token's OAuth grant was revoked.
 *
 * @param value - a `revokedJtis` value
 * @returns true when it does
 */
function revokedByGrantOf(value) {
  // A HOT PATH beside revokedExpOf(): no Entering/Leaving pair.
  return !!(value && typeof value === 'object' && value.byGrant === true);
}

// ---------------------------------------------------------------------------
// THE SIZE CAP (#345), `oauth2.maxRevokedJtis`, checked AT INSERT because a
// bound cannot wait for a timer (root CLAUDE.md, *Anything periodic*).
//
// **AN UNEXPIRED REVOCATION IS NEVER FORGOTTEN (ASVS 5.0.0 8.3.2, rcbj on
// #2372).** Until then the cap forgot the revocation whose token expired
// soonest, so a mass revocation (a role taken from a large group) could
// silently make earlier revoked tokens valid again. At the cap the
// revocations whose tokens have EXPIRED are dropped — free, since no
// verifier accepts those tokens — and if that leaves no room the register
// grows past the cap and says so (`STS-OAUTH-1024`, at most once a minute
// per process): a revocation is about a hundred bytes, and every one goes
// at its token's expiry through the hourly `oauth2.expired-token-purge` —
// except one whose expiry nobody stated, which that purge keeps too, so
// nothing here may drop it either. `tests/revoked_jti_expiry.js` section C
// holds it (mutants: the walk unthrottled, unexpired ones dropped).
//
// **THE WALK IS NOT PER REVOCATION.** Dropping the expired ones reads the
// whole register, so at the cap it is done at most once a minute per realm
// and process (`RECLAIM_EVERY_MS`); the inserts between cost nothing.
// `revocationReclaims()` counts the walks. `STS-OAUTH-0787` (a revocation
// forgotten) is retired with it.
// ---------------------------------------------------------------------------
const RECLAIM_EVERY_MS = CommonProperties.RECLAIM_EVERY_MS;
const reclaimedAt = new Map();
let revocationReclaimWalks = 0;
let revocationsOverCapLoggedAt = 0;

function makeRoomForRevocation() {
  log.debug("Entering makeRoomForRevocation().");
  const cap = Number(config.value('oauth2.maxRevokedJtis'));
  if (!(cap > 0) || revokedJtis.size < cap) {
    log.debug("Leaving makeRoomForRevocation(). Room.");
    return 0;
  }
  // ON DEMAND (#820 part 2) THERE IS NOTHING TO MAKE ROOM IN: a process
  // holds a digest per revocation and a bounded cache of rows, and every
  // revocation stays in the store until its token's expiry.
  if (revokedJtis.onDemandLive()) {
    log.debug("Leaving makeRoomForRevocation(). On demand.");
    return 0;
  }
  const now = Date.now();
  const realmId = realms.currentId();
  let dropped = 0;
  if (now - (reclaimedAt.get(realmId) || 0) >= RECLAIM_EVERY_MS) {
    reclaimedAt.set(realmId, now);
    revocationReclaimWalks++;
    const skewMs = Number(config.value('oauth2.clockSkewS')) * 1000;
    const dead = [];
    revokedJtis.forEach(function (value, jti) {
      const exp = revokedExpOf(value);
      if (exp && exp * 1000 + skewMs <= now) {
        dead.push(jti);
      }
    });
    dead.forEach(function (jti) {
      revokedJtis.delete(jti);
    });
    dropped = dead.length;
  }
  if (revokedJtis.size >= cap &&
      now - revocationsOverCapLoggedAt >= 60000) {
    revocationsOverCapLoggedAt = now;
    log.warn(errorCodes.tag('STS-OAUTH-1024') + 'admin: the revoked-token ' +
             'register of realm "' + realmId + '" holds ' +
             revokedJtis.size + ' revocations, over oauth2.maxRevokedJtis (' +
             cap + '), with no expired one to drop. Nothing is forgotten: ' +
             'each goes when its token expires. Raise the setting.');
  }
  log.debug("Leaving makeRoomForRevocation(). " + dropped +
            " expired dropped.");
  return dropped;
}

/**
 * How many times the cap has walked a register to drop expired
 * revocations (for a test: at most once a minute per realm).
 *
 * @returns the count
 */
function revocationReclaims() {
  log.debug("Entering revocationReclaims().");
  log.debug("Leaving revocationReclaims().");
  return revocationReclaimWalks;
}

// ---------------------------------------------------------------------------
// WHO IS TOLD THAT A TOKEN WAS REVOKED (#239, 2026-09-26): an INVERTED HOOK,
// filled by `oauth-oidc/oauth_grant_signals.ts`, which turns the revocation
// of an OAuth grant into CAEP's `session-revoked` about it — GNAP's shape
// (`gnap/gnap_signals.ts`) for the other family whose grants are delegated
// sessions.
//
// HERE, in the ONE revocation set, because every door that revokes an OAuth
// token already comes through `revoke()` or `revokeWhere()` —
// `/oauth2/revoke`, Grant Management's DELETE, a refresh-token replay, a
// consent withdrawn, `/admin/tokens`, `/logout`, a sign-out's refresh tokens
// — and an observer at seven call sites is seven that remember and an eighth
// added later that does not.
//
// A SLOT AND NOT A REQUIRE, argued both ways round (rule 3e): the observer
// delivers through `ssf/ssf.ts`, which requires this file at its load, so a
// load-time require from here closes that cycle; and a LAZY one would have
// put `oauth-oidc/` and `ssf/` in the parent project's Kerberos COPY closure,
// which reached this file (an obligation until #1280; the slot stands). The
// observer is told only of a jti NEWLY revoked, is called for its side
// effect, and can never fail a revocation: what it throws is logged and
// dropped.
//
// `how` is the door's own statement of the act, passed through untouched:
// `{ initiatingEntity, superseded, replay }` — see the observer's file.
// ---------------------------------------------------------------------------
let revocationObserver = null;

/**
 * Installs the function told of every newly revoked token; filled by
 * `oauth-oidc/oauth_grant_signals.ts`.
 *
 * @param fn - the observer, called with the record, the door and the door's
 *   `how`; anything else clears it
 */
function setRevocationObserver(fn) {
  log.debug("Entering setRevocationObserver().");
  revocationObserver = typeof fn === 'function' ? fn : null;
  log.debug("Leaving setRevocationObserver(). " +
            (revocationObserver ? "Installed." : "Cleared."));
}

// ---------------------------------------------------------------------------
// THE STATUS MARKER (#820 part 3), a slot (rule 3e) filled by
// `oauth-oidc/access_token_status.ts`. Its access-token status list is built,
// on demand, from a small store of the bits that are revoked, so it has to
// hear of every revocation and every un-revocation — `revoke()` and
// `restore()` below. It cannot be required from here: that module requires
// this one (`isRevoked()`), and the require would close a cycle. Called with
// `(jti, revoked, kind)`; a throw is logged and never undoes the revocation.
// ---------------------------------------------------------------------------
let statusMarker = null;

function setStatusMarker(fn) {
  log.debug("Entering setStatusMarker().");
  statusMarker = typeof fn === 'function' ? fn : null;
  log.debug("Leaving setStatusMarker(). " +
            (statusMarker ? "Installed." : "Cleared."));
}

// ---------------------------------------------------------------------------
// A TOKEN WHOSE GRANT WAS REVOKED (#1590), a slot (rule 3e) filled by
// `oauth-oidc/grant_management.ts`, which requires this module. Asked by
// `isRevoked()`, so every door that refuses a revoked token refuses every
// token of a revoked grant, recorded as revoked itself or not. Called with
// the jti, answering true only for a grant known to be revoked. UNFILLED, IT
// WOULD ACCEPT THEM IN SILENCE, so the composition root does not start
// without it (`hasEndedGrantCheck()`).
// ---------------------------------------------------------------------------
let endedGrantCheck = null;

/**
 * Installs the question whether a token's grant was revoked.
 *
 * @param fn - called with a jti; anything that is not a function clears it
 */
function setEndedGrantCheck(fn) {
  log.debug("Entering setEndedGrantCheck().");
  endedGrantCheck = typeof fn === 'function' ? fn : null;
  log.debug("Leaving setEndedGrantCheck().");
}

/**
 * Tells whether `setEndedGrantCheck()` has been called with a function.
 *
 * @returns true when it has
 */
function hasEndedGrantCheck() {
  log.debug("Entering hasEndedGrantCheck().");
  log.debug("Leaving hasEndedGrantCheck().");
  return !!endedGrantCheck;
}

// ---------------------------------------------------------------------------
// A TOKEN OF A SESSION THAT "END EVERY SESSION" ENDED, a slot (rule 3e)
// filled by `authn/authn.ts`, which requires this module. That act records
// one instant, so which tokens it ended is a question about the token's
// record, asked by `isRevoked()` as the grant's is. Unfilled, it would
// accept them in silence, so the composition root does not start without it.
// ---------------------------------------------------------------------------
let endedSessionCheck = null;

/**
 * Installs the question whether a token's sign-on session was ended with
 * every other.
 *
 * @param fn - called with a token's record; anything that is not a function
 *   clears it
 */
function setEndedSessionCheck(fn) {
  log.debug("Entering setEndedSessionCheck().");
  endedSessionCheck = typeof fn === 'function' ? fn : null;
  log.debug("Leaving setEndedSessionCheck().");
}

/**
 * Tells whether `setEndedSessionCheck()` has been called with a function.
 *
 * @returns true when it has
 */
function hasEndedSessionCheck() {
  log.debug("Entering hasEndedSessionCheck().");
  log.debug("Leaving hasEndedSessionCheck().");
  return !!endedSessionCheck;
}

// The instant is read first, so a realm that never ended every session pays
// no read of the token's record; one that has pays one keyed read for each
// token, from then on. A RECORD THAT CANNOT BE READ IS ANSWERED AS ENDED:
// nothing is recorded by that, so the next request asks again. A hot path
// (every token presented): no Entering/Leaving pair.
function endedWithEverySession(jti) {
  if (!endedSessionCheck ||
      !(config.laterOfRealmAndProcess('authn.sessionsEndedBefore') > 0)) {
    return false;
  }
  let record;
  try {
    record = tokens.getOrThrow(String(jti));
  } catch (e) {
    log.debug("Caught in endedWithEverySession(): " +
              ((e && e.message) || e));
    return true;
  }
  return !!(record && endedSessionCheck(record));
}

function tellStatusMarker(jti, revoked, record) {
  log.debug("Entering tellStatusMarker().");
  if (statusMarker) {
    try {
      statusMarker(String(jti), !!revoked, record ? record.kind : '');
    } catch (e) {
      log.warn(errorCodes.tag('STS-OAUTH-0978') + 'admin: the access-token ' +
               'status list could not be told that jti ' + jti + ' is ' +
               (revoked ? 'revoked' : 'no longer revoked') + ': ' +
               ((e && e.message) || e));
    }
  }
  log.debug("Leaving tellStatusMarker().");
}

function tellRevocationObserver(jti, record, via, how) {
  log.debug("Entering tellRevocationObserver().");
  if (!revocationObserver) {
    log.debug("Leaving tellRevocationObserver(). Nobody is listening.");
    return;
  }
  try {
    revocationObserver(Object.assign({ jti: jti }, record || {}),
                       via || 'unstated', how || {});
  } catch (e) {
    log.debug("Caught in tellRevocationObserver(): " +
              ((e && e.message) || e));
    // The revocation has happened and is authoritative; a signal that could
    // not be composed must not undo it or fail its caller.
    log.warn('admin: the revocation of jti ' + jti + ' could not be ' +
             'reported: ' + ((e && e.message) || e));
  }
  log.debug("Leaving tellRevocationObserver().");
}

/**
 * Revokes a token by jti, whether or not this register holds its record.
 *
 * The revocation observer is told the first time only, and cannot fail the
 * revocation.
 *
 * @param jti - the token's jti
 * @param via - which door revoked it, for the record and the log
 * @param how - the door's statement of the act, passed to the observer
 * @param expSec - the token's `exp`, in epoch seconds, where the door has
 *   it; otherwise the register's record's, and 0 (kept until the cap) where
 *   neither knows (#345)
 * @param byGrant - true when the token is revoked because its OAuth grant
 *   was: recorded on the revocation itself, which every cell reads, so no
 *   cell can restore it (`restore()`)
 * @returns true when the jti was newly revoked, false when it was already
 *   revoked or empty
 */
function revoke(jti, via, how, expSec, byGrant) {
  log.debug("Entering revoke(). jti=" + jti);
  if (!jti) {
    log.debug("Leaving revoke(). There was no jti to revoke.");
    return false;
  }
  const record = tokens.get(jti);
  const first = !revokedJtis.has(jti);
  if (first) {
    makeRoomForRevocation();
  }
  // The latest of what anybody stated: one jti is one token with one `exp`,
  // and a later door that knows it dates a revocation an earlier one could
  // not.
  const prior = first ? null : revokedJtis.get(jti);
  const exp = Math.max(revokedExpOf({ exp: expSec }),
                       revokedExpOf(record),
                       revokedExpOf(prior));
  // WHY IT WAS REVOKED TRAVELS WITH THE REVOCATION (#1590): the revocation
  // is global and the grant's mark is its cell's, so only this tells a
  // restore in another cell that the grant was revoked. Once said it stays.
  const fromGrant = !!byGrant || revokedByGrantOf(prior);
  revokedJtis.set(jti, fromGrant ? { exp: exp, byGrant: true }
                                 : { exp: exp });
  // A TOKEN SUPERSEDED BY ITS SUCCESSOR — a refresh token rotated on use —
  // is not written back to the register (2026-10-22, #820). It was one of a
  // refresh's 13.6 writes, every process applying it, for a fact
  // `revokedJtis` above already holds and is what enforces it; the
  // register's readers ask both (`tokenStateOf()`, and `tokenList()`'s
  // `revoked` for the console). Every other revocation still writes it.
  const superseded = !!(how && how.superseded);
  // ENDED, NOT SUPERSEDED: a refresh grant must not answer ahead of it (the
  // review of #879). A token rotated on use ends nothing — its successor
  // carries the grant on — and is every refresh's own write, so marking it
  // would make each refresh wait for every other.
  if (!superseded) {
    RevokingWrites.note('a token revoked (' + (via || 'unstated') + ')');
  }
  if (record && !superseded) {
    record.revoked = true;
    record.revokedAt = record.revokedAt || Date.now();
    record.revokedVia = record.revokedVia || (via || 'unstated');
    // THROUGH THE STORE. `revokedJtis` above is what ENFORCES the revocation
    // and it is journalled by its own `set()`; this record is what the console
    // and `/admin-api/tokens` DRAW, and a field stamped in place never leaves
    // this process — so the token would read as revoked on one worker and live
    // on the next, which is the one report an operator must be able to trust.
    tokens.set(jti, record);
  }
  // A revocation may be performed while an SSF receiver is acting inside a
  // scheduler job. Its routine info lines are demoted unless they carry an
  // STS code (`common/job_log.ts`), so keep this operator-visible event at
  // info in both request and job contexts.
  log.info(errorCodes.tag('STS-ADMIN-0612') +
           'admin: the token with jti ' + jti + ' is revoked (' +
           (via || 'unstated') + '). ' +
           revokedJtis.size + ' revoked in total.');
  if (first) {
    tellStatusMarker(jti, true, record);
    tellRevocationObserver(jti, record, via, how);
  }
  log.debug("Leaving revoke(). " + (first ? "It is newly revoked." : "It was " +
      "already revoked."));
  return first;
}

// Un-revoking is NOT something an authorization server can do — RFC 7009 has no
// such operation and a real deployment could not offer one, because a resource
// server may already have cached the refusal. It is here because this service
// exists to be experimented with, and having to restart it to get back to a
// working token turns a two-second test into a two-minute one. The console
// labels it NON-SPEC for exactly that reason.
/**
 * Un-revokes a token: a non-standard operation, offered for experimenting.
 *
 * @param jti - the token's jti
 * @returns true when it had been revoked
 */
function restore(jti) {
  log.debug("Entering restore(). jti=" + jti);
  // A token of a REVOKED GRANT stays refused while its grant's mark is kept
  // (`revokedByGrant()`), so taking it off the list would change nothing in
  // this cell and would let every other cell, which reads only the list,
  // accept it again (#1590). The callers say why; this keeps it whoever asks.
  if (revokedByGrant(jti)) {
    log.debug("Leaving restore(). Its grant was revoked.");
    return false;
  }
  // Nor does one that ended with every session: `isRevoked()` answers by the
  // instant, whatever the list says.
  if (endedWithEverySession(jti)) {
    log.debug("Leaving restore(). Its session was ended with every other.");
    return false;
  }
  const was = revokedJtis.delete(jti);
  const record = tokens.get(jti);
  if (was) {
    tellStatusMarker(jti, false, record);
  }
  if (record) {
    record.revoked = false;
    record.revokedAt = 0;
    record.revokedVia = '';
    // Through the store, for revoke()'s reason above and in this direction too.
    tokens.set(jti, record);
  }
  log.info('admin: the token with jti ' + jti + ' is no longer revoked ' +
                                                '(NON-SPEC).');
  log.debug("Leaving restore(). " + (was ? "It had been revoked." : "It had " +
      "not been revoked."));
  return was;
}

/**
 * Says whether a token was minted under an OAuth grant that was revoked:
 * by the grant's mark, which only the grant's own cell holds, or by what the
 * revocation itself recorded, which every cell reads (#1590).
 *
 * @param jti - the token's jti
 * @returns true when its grant was revoked
 */
function revokedByGrant(jti) {
  log.debug("Entering revokedByGrant().");
  const out = !!jti &&
    (!!(endedGrantCheck && endedGrantCheck(String(jti))) ||
     revokedByGrantOf(revokedJtis.get(String(jti))));
  log.debug("Leaving revokedByGrant(). " + out);
  return out;
}

/**
 * Says whether a jti is on the list of revoked tokens itself, which is what
 * the status list and every other cell read: unlike `isRevoked()`, a token
 * refused only because its grant was revoked is not.
 *
 * @param jti - the token's jti
 * @returns true when listed
 */
// A hot path (every token row a sweep walks): no Entering/Leaving pair.
function onRevokedList(jti) {
  return !!jti && revokedJtis.has(String(jti));
}

/**
 * Says whether a jti was revoked itself or with its grant, and never reads
 * the token's record: for the status list, whose every entry is asked on each
 * build. A token of a session that ended with every other is on the list
 * because that act put it there.
 *
 * @param jti - the token's jti
 * @returns true when revoked
 */
// A hot path (every entry of the status list): no Entering/Leaving pair.
function isRevokedByRecord(jti) {
  return !!jti && (revokedJtis.has(jti) ||
                   !!(endedGrantCheck && endedGrantCheck(String(jti))));
}

/**
 * Says whether a jti is revoked.
 *
 * @param jti - the token's jti
 * @returns true when revoked
 */
function isRevoked(jti) {
  log.debug("Entering isRevoked().");
  log.debug("Leaving isRevoked().");
  return isRevokedByRecord(jti) || (!!jti && endedWithEverySession(jti));
}

/**
 * Returns how many jtis are revoked in the ambient realm.
 *
 * @returns the count
 */
function revokedCount() {
  log.debug("Entering revokedCount().");
  log.debug("Leaving revokedCount().");
  return revokedJtis.size;
}

// ---------------------------------------------------------------------------
// The artifacts that are not JWTs: assertions, tickets and credentials.
//
// One shape for all three, because the metrics page asks the same three
// questions of each — how many, how many still valid, and whose. `expiresAt` is
// a millisecond epoch or 0 for "no expiry was stated", which is the honest
// answer for a couple of them rather than pretending to an expiry of now.
// ---------------------------------------------------------------------------
// PER TRUST REALM. `realms.arr()` is a array that holds a separate one for each
// realm and hands out the ambient realm's — so every reader below is
// unchanged and every one of them is now realm-correct. In the default realm,
// and in a service with no realms defined, there is exactly one partition and
// this behaves as the plain array it replaced. See common/realms.js.
// `independent` (#1590): see `nums`. A ring has no undo image in any case.
const artifacts = realms.arr({ persist: 'admin_stats.artifacts',
                               merge: 'own',
                               independent: 'an artifact listed was made, ' +
                                 'whatever became of the request' });

// ---------------------------------------------------------------------------
// THE ARTIFACT KEY CARRIES THE PROCESS THAT MINTED IT (2026-09-08).
//
// `key` used to be `artifact-<n>` off `nums.artifactsRecorded`, and that
// counter is `merge: 'own'` — one per process. So two processes both mint
// `artifact-3`, and once the issued list fans in (see allArtifacts()) the
// merged table holds two different credentials under one handle:
// `artifactByKey()` returns whichever comes first, and the Revoke button on
// one row acts on the other. A per-process tag makes the handle mean one row
// again. It is opaque to every caller — nothing parses it, and the console and
// the management API both take it from the list they were given.
//
// **THE TAG'S TAIL IS RANDOM SINCE #65 (2026-09-23).** It was the last four
// base-36 digits of the start time, and in a cluster every container's node
// tends to have the same pid — so two nodes started a multiple of about
// twenty-eight minutes apart minted one tag. Four random bytes make that a
// one-in-four-billion coincidence instead. `crypto.js` is a leaf, so this
// require closes no cycle.
// ---------------------------------------------------------------------------
const ARTIFACT_TAG = process.pid.toString(36) +
                     require('./crypto').randomBytes(4).toString('hex');

// ---------------------------------------------------------------------------
// AND A REGISTER OF WHAT HAS BEEN REVOKED, WHICH THE COMMENT BELOW USED TO
// ARGUE AGAINST (2026-09-08).
//
// That argument was right and its premise expired. It ran: nothing ever asks
// this service about an artifact, so a set outliving the record would answer a
// question nobody can ask, and the flag ON the record is enough. What it took
// for granted is that the record is HERE — and with request workers it very
// often is not. `artifacts` is `merge: 'own'`, so the row a console shows may
// belong to another process's segment and be a COPY; marking that copy revoked
// changed nothing anybody would ever read again, and the register went on
// reporting the credential valid. `sts_admin_api_operations` caught it exactly:
// "the register should now report the assertion revoked; it reads valid".
//
// It is a plain `realms.map` — `replace` merge, not `own` — because a
// revocation is a whole-valued fact about one credential rather than an
// accumulator, so the later write winning is exactly right.
// ---------------------------------------------------------------------------
const revokedArtifacts =
    realms.map({ persist: 'admin_stats.revokedArtifacts',
                 // #1590 P2: a revocation stands, whatever else the
                 // operation did.
                 independent: 'a revoked artifact stays revoked' });

// ---------------------------------------------------------------------------
// AND THE SAME REVOCATIONS BY ASSERTION ID, FOR THE ONE QUESTION THAT IS
// ASKED OF A PRESENTED ASSERTION: is this one revoked?
//
// `revokedArtifacts` above is keyed by the handle the issued list gave a
// record, which a presented assertion does not carry; what it carries is its
// ID. Answering from the issued list meant walking up to MAX_ARTIFACTS rows
// per process and every other process's copy, sorted, on every request — and
// a revocation whose record that list had forgotten, or that another node
// made, answered "not revoked". So the mark is also written here, keyed by
// the kind and the ID (`'SAML 2.0 ' + id`), and read with one `get()`.
//
// Persisted and replicated like `revokedArtifacts`, so every process and
// every node reads one answer. **ITS EXPIRY IS ITS ASSERTION'S**
// (`expiresAt`): after it no door accepts the assertion on its Conditions
// alone, so the minted expiry purge deletes the row, and
// `purgeExpiredTokens()` drops this process's copy of it. The row's own
// `expiresAt` is the assertion's plus `oauth2.clockSkewS`, the tolerance
// every door reads an assertion's Conditions with. Written only for
// an artifact with an ID of a kind a request can present: SAML 2.0 and 1.1.
// ---------------------------------------------------------------------------
const revokedAssertionIds =
    realms.map({ persist: 'admin_stats.revokedAssertionIds',
                 // #1590 P2: a revocation stands, whatever else the
                 // operation did.
                 independent: 'a revoked assertion stays revoked',
                 expiresAt: realms.expiryField('expiresAt', 1) });

const ASSERTION_KINDS = ['SAML 2.0', 'SAML 1.1'];

// Writes or clears one artifact's mark in the index by assertion ID; nothing
// for an artifact no request can present.
function indexAssertionRevocation(record, revoked) {
  log.debug("Entering indexAssertionRevocation().");
  if (!record || !record.id ||
      ASSERTION_KINDS.indexOf(String(record.kind || '')) < 0) {
    log.debug("Leaving indexAssertionRevocation(). Not an assertion.");
    return;
  }
  const key = String(record.kind) + ' ' + String(record.id);
  if (revoked) {
    // Kept until the assertion stops being accepted, which is its own
    // expiry plus the clock skew every door allows it (`oauth2.clockSkewS`).
    const expires = Number(record.expiresAt) || 0;
    const skewS = Number(config.value('oauth2.clockSkewS'));
    revokedAssertionIds.set(key, {
      revoked: true, at: Number(record.revokedAt) || Date.now(),
      expiresAt: expires > 0
        ? expires + Math.max(0, isFinite(skewS) ? skewS : 0) * 1000 : 0 });
  } else {
    revokedAssertionIds.delete(key);
  }
  log.debug("Leaving indexAssertionRevocation(). " +
            (revoked ? "Marked." : "Cleared."));
}

/**
 * Says whether an administrator revoked the SAML assertion of this kind and
 * ID in the ambient realm: one read of the index by assertion ID.
 *
 * @param kind - 'SAML 2.0' or 'SAML 1.1'
 * @param id - the assertion's ID (AssertionID in SAML 1.1)
 * @returns true when it is revoked
 */
function isAssertionRevoked(kind, id) {
  log.debug("Entering isAssertionRevoked().");
  const row = id ? revokedAssertionIds.get(String(kind) + ' ' + String(id))
    : null;
  const revoked = !!(row && row.revoked === true);
  log.debug("Leaving isAssertionRevoked(). " + revoked + ".");
  return revoked;
}

// The mark on one artifact, wherever it was made. `null` when nothing has
// revoked it.
function artifactRevocation(record) {
  log.debug("Entering artifactRevocation().");
  if (!record || !record.key) {
    log.debug("Leaving artifactRevocation().");
    return null;
  }
  log.debug("Leaving artifactRevocation().");
  // THE REGISTER IS THE ONLY SOURCE, and it was a SECOND source for an hour —
  // which resurrected revocations that had been undone. The flag on a record is
  // this process's own copy of the answer: the worker that revoked an artifact
  // has `revoked: true` in its own `merge: 'own'` segment for ever, and that
  // segment is what the fan-in serves to everybody. So a restore made on any
  // OTHER worker deleted the shared row and cleared its own copy, and the
  // original worker's row then answered "revoked" again through the fallback.
  // `sts_admin_api_operations` reported it exactly: "after both restores the
  // assertion should be valid again; it reads revoked."
  //
  // There is no mode in which this loses anything: `revokeArtifact()` writes
  // the register on every path, and `realms.map()` is an ordinary in-process
  // Map when nothing is being persisted.
  return revokedArtifacts.get(record.key) || null;
}

// THE MARK BY HANDLE ALONE (2026-09-17, #38), for a caller that kept the
// handle an artifact was recorded under and not the record: the OpenID4VP
// sign-in register (`oid4vc/vc_issued.ts`) asks it whether an administrator
// disowned the credential a presentation carries, and the status lists
// (`oid4vc/vc_status.ts`) ask it which bit to publish. The record may have
// been forgotten to MAX_ARTIFACTS since; the register keeps the mark, and
// that is the only half this question needs.
/**
 * Returns the revocation mark of an artifact by the handle it was recorded
 * under, even after its record was forgotten.
 *
 * @param key - the artifact's handle
 * @returns the mark (when and by what), or null
 */
function artifactRevokedByKey(key) {
  log.debug("Entering artifactRevokedByKey().");
  const mark = key ? artifactRevocation({ key: String(key) }) : null;
  log.debug("Leaving artifactRevokedByKey(). " + (mark ? "Revoked." :
                                                  "Not revoked."));
  return mark;
}

// EVERY HANDLE THE REGISTER MARKS REVOKED (2026-10-22, #820), for
// Monitoring → Verifiable Credentials' counts: `vc_status.ts` joins these to
// its entries through its `a:` index instead of asking every entry whether
// its artifact is revoked. It walks the revocations, which grow with what an
// administrator revoked and not with the population.
/**
 * Lists the handles of every artifact the register marks revoked in the
 * ambient realm.
 *
 * @returns the handles
 */
function revokedArtifactKeys() {
  log.debug("Entering revokedArtifactKeys().");
  const out = [];
  revokedArtifacts.forEach(function (mark, key) {
    if (mark) {
      out.push(String(key));
    }
  });
  log.debug("Leaving revokedArtifactKeys(). " + out.length + ".");
  return out;
}

// One artifact with the revocation overlaid, so that a row from another
// process's segment says who revoked it and when rather than only that it is
// in the revoked state.
function withRevocation(record) {
  log.debug("Entering withRevocation().");
  const mark = artifactRevocation(record);
  if (!mark) {
    if (!record || !record.revoked) {
      log.debug("Leaving withRevocation().");
      return record;
    }
    log.debug("Leaving withRevocation().");
    // ITS OWN FLAG SAYS REVOKED AND THE REGISTER DOES NOT, which means another
    // process has since restored it. The register wins — see
    // artifactRevocation() — and the row is drawn without the stale mark so
    // that the state and the "revoked by" line cannot disagree.
    return Object.assign({}, record,
                         { revoked: false, revokedAt: 0, revokedVia: '' });
  }
  log.debug("Leaving withRevocation().");
  return Object.assign({}, record, { revoked: true, revokedAt: mark.at,
                                     revokedVia: mark.via });
}


function recordArtifact(kind, detail) {
  log.debug("Entering recordArtifact().");
  nums.artifactsRecorded += 1;
  // `key` is THIS SERVICE'S handle on the row and never the protocol's — the
  // protocol's is `id`, and a Kerberos ticket has none at all. The two are kept
  // apart deliberately: `identifier` is what somebody can quote back at this
  // service (a jti, an AssertionID) and is what /admin/tokens/credential looks
  // a lineage up by, while this is only ever a way of naming ONE ROW of the
  // issued register — which is what /admin/tokens/set needs to open a set of
  // one. It matches the shape the token store already had, where the key is the
  // jti or a synthetic `no-jti-N`, so both halves of the merged list are
  // addressable the same way.
  const record = Object.assign({ kind: kind, issuedAt: Date.now(), expiresAt: 0,
                                 subject: '',
                                 key: 'artifact-' + ARTIFACT_TAG + '-' +
                                      nums.artifactsRecorded }, detail);
  artifacts.push(record);
  if (artifacts.length > MAX_ARTIFACTS) {
    artifacts.shift();
    nums.artifactsForgotten++;
  }
  log.debug("Leaving recordArtifact().");
  return record;
}

// A SAML assertion, 2.0 or 1.1. Called from the two builders rather than from
// their callers: WS-Trust, WS-Federation and anything added later all go
// through them, so this counts every assertion instead of every assertion
// somebody remembered to count.
/**
 * Records a SAML assertion; called by the two assertion builders.
 *
 * @param version - `2.0` or `1.1`
 * @param detail - `id`, `subject`, `audience`, `expiresAt` and `signed`
 * @returns the record
 */
function recordAssertion(version, detail) {
  log.debug("Entering recordAssertion(). version=" + version + ", subject=" +
            (detail.subject || '?'));
  const record = recordArtifact('SAML ' + version, {
    id: detail.id || '',
    subject: detail.subject || '',
    audience: detail.audience || '',
    expiresAt: detail.expiresAt || 0,
    signed: detail.signed !== false
  });
  log.debug("Leaving recordAssertion(). " + artifacts.length + " artifact(s) " +
      "held.");
  return record;
}

// A Kerberos ticket. `kind` is 'TGT' or 'service ticket' — the distinction the
// metrics page makes, because a TGT IS the Kerberos session and a service
// ticket is one use of it, so counting them together would report the wrong
// thing twice.
/**
 * Records a Kerberos ticket.
 *
 * @param kind - `TGT` or `service ticket`
 * @param detail - `client`, `realm`, `service`, `etype` and `expiresAt`;
 *   `claimSet`, `username` and `pacClaims` when its PAC carried claims
 * @returns the record
 */
function recordTicket(kind, detail) {
  log.debug("Entering recordTicket(). kind=" + kind + ", client=" +
            (detail.client || '?'));
  const fields = {
    subject: detail.client || '',
    realm: detail.realm || '',
    service: detail.service || '',
    etype: detail.etype || '',
    expiresAt: detail.expiresAt || 0
  };
  // A ticket whose PAC carried claims from the PAC set (#493) names the set
  // and the person, so a change to that set reaches its holder as CAEP
  // token-claims-change (liveClaimBearers()); `pacClaims` counts them.
  if (detail.claimSet) {
    fields.claimSet = String(detail.claimSet);
    fields.username = String(detail.username || '');
    fields.pacClaims = Number(detail.pacClaims || 0);
  }
  const record = recordArtifact('Kerberos ' + kind, fields);
  log.debug("Leaving recordTicket(). " + artifacts.length +
            " artifact(s) held.");
  return record;
}

// A SPIFFE SVID, X.509 or JWT.
//
// A FOURTH artifact family rather than rows under `token`, and the distinction
// is not cosmetic. A JWT-SVID is a JWS and would sit perfectly well among the
// JWTs — but an X509-SVID is a certificate, the two are issued by the same act
// against the same registration entry, and splitting them would put one half of
// SPIFFE on the tokens page and the other half nowhere. More to the point:
// **neither is revocable here**, where every kind under `token` is. `signJwt()`
// is not the funnel for a JWT-SVID either, and cannot be — it signs with the
// STS key, and a JWT-SVID is signed by the trust domain's JWT authority — so
// this is the funnel, called from spiffe_workload.js and spiffe_api.js at the
// moment each SVID is minted.
/**
 * Records a SPIFFE SVID at the moment it is minted; SVIDs are listed but not
 * revocable here.
 *
 * @param kind - `X.509` or `JWT`
 * @param detail - `subject`, `entryId`, `audiences`, `serial`, `hint` and
 *   `expiresAt`
 * @returns the record
 */
function recordSvid(kind, detail) {
  log.debug("Entering recordSvid(). kind=" + kind + ", subject=" +
            (detail.subject || '?'));
  const record = recordArtifact('SVID (' + kind + ')', {
    subject: detail.subject || '',
    entryId: detail.entryId || '',
    audience: (detail.audiences || []).join(' '),
    serial: detail.serial || '',
    hint: detail.hint || '',
    expiresAt: detail.expiresAt || 0
  });
  // -----------------------------------------------------------------------
  // AND THE DIRECTORY, FOR AN X509-SVID. See noteCertificateIssued() below for
  // why an ISSUANCE reaches the observer at all, given that being issued a
  // credential is not authenticating with one.
  // -----------------------------------------------------------------------
  if (kind === 'X.509' && detail.certificate) {
    noteCertificateIssued(detail.subject, detail.certificate, detail);
  }
  log.debug("Leaving recordSvid(). " + artifacts.length + " artifact(s) held.");
  return record;
}

// ---------------------------------------------------------------------------
// AN ISSUED CERTIFICATE IS AN IDENTITY IN THE DIRECTORY, WHICH IS A DIFFERENT
// CLAIM FROM "IT AUTHENTICATED" AND THE TWO MUST NOT MERGE.
//
// Until now the directory grew an entry for a SPIFFE identity at exactly three
// points, all of them an acceptance: an X509-SVID over mutual TLS at the SPIRE
// Server API, an agent attesting, and a JWT-SVID verified at ValidateJWTSVID.
// Being ISSUED an SVID was deliberately not one of them, and the argument was
// sound as far as it went — a workload that collects a certificate has proved
// nothing, and /admin/users answers "who has authenticated here".
//
// What it left out is that this trust domain's whole output is CERTIFICATES,
// and a directory that could not say which identities hold one — nor what the
// current one is, nor whether the identity has since been shut off — could not
// answer the question somebody points an LDAP client at a SPIFFE mock to ask.
// So an issuance now reaches the observer too, and it is told which of the two
// it is:
//
//   * `event: 'authentication'` — a credential was ACCEPTED. Counted on this
//     page, an audit row, the whole existing path, unchanged.
//   * `event: 'issuance'` — a certificate was MINTED for this identity. It
//     creates or updates the directory entry and writes the certificate onto
//     it, and it does NOTHING ELSE: no `authentications` count, no audit
//     `authentication` row, and no protocol row. An issuance that inflated the
//     authentication count would make /admin/users's central number mean two
//     things at once, and an agent holding a stream open re-mints every
//     half-lifetime — so a workload left running overnight would read as having
//     authenticated four hundred times. What the identity DOES get on that page
//     is the row `recordArtifact()` above already gives it: an SVID with no
//     authentication behind it, which the page counts under "seen only as a
//     subject" and which is the honest answer.
//
// THE FUNNEL IS recordSvid() ABOVE, which the five X509-SVID mints already
// call, and that is the same argument recordAuthentication() makes for itself:
// one place rather than five, and a sixth mint added later that forgets to call
// it is a mint with no artifact row either — so the omission shows on
// /admin/metrics rather than being silent in the directory alone.
//
// WHAT IS NOT COVERED, and each is a decision rather than a gap:
//
//   * A JWT-SVID. It is not a certificate; it has no subject, issuer, serial or
//     validity in the sense these attributes hold, and the identity behind one
//     reaches the directory anyway when it is VALIDATED at ValidateJWTSVID,
//     which is an acceptance.
//   * The SPIRE Server API's OWN server SVID, minted in spiffe_grpc.js to bind
//     the mutual-TLS port. It never reaches this function because that call
//     site records no artifact either, and it must not: filing this service's
//     own listener among the people is the mistake didPlan() already refused
//     for this service's own did:web.
//   * A downstream CA from NewDownstreamX509CA. It is an intermediate belonging
//     to whoever asked for it, not an identity in this trust domain, and
//     spiffe_ca.js deliberately does not add it to this service's authorities
//     either.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// A SECURITY KEY WAS ENROLLED FOR SOMEBODY (2026-09-06).
//
// The FOURTH kind of event `setUserObserver()` carries, beside
// `authentication`, `issuance` and `credential-status` — and it is here for the
// reason the second one is: **being given a credential is not authenticating
// with one**, and the directory has to know about the person either way.
//
// Before this, a WebAuthn key enrolled for somebody who had never signed in
// left this service holding a working credential for a person it could not
// list. For a PASSWORDLESS key that is the whole account, because the key is
// the only credential it will ever have.
//
// **IT COUNTS NO AUTHENTICATION**, exactly as `issuance` does not. Nobody
// authenticated by enrolling a key, and counting it would inflate the one
// number /admin/users is about. What the person gets is an entry and a row
// marked as seen without having authenticated, which is the honest answer.
// ---------------------------------------------------------------------------
// IS THERE ALREADY AN IDENTITY BY THIS NAME? Asked by the WebAuthn enrolment
// door in product mode, which must not enrol a key for somebody who does not
// exist — that would create them, and creating objects because something
// referenced them is exactly what product mode removes.
//
// It answers about THIS REGISTER rather than about the directory, and the two
// can differ: a person seeded into the directory who has never authenticated is
// not here. That is the conservative direction for this caller — it refuses an
// enrolment it could have allowed, rather than allowing one that creates
// somebody — and the refusal names the fix.
//
// **SINCE #613 THE DOOR ASKS THE DIRECTORY AS WELL** (`authn.ts`'s
// `knownPerson()`): the restore no longer puts every restored person here, and
// a register capped at `MAX_USERS` never held a large directory's people
// anyway, so this answer alone refused most of them.
/**
 * Says whether this register already holds an identity by a name; asked by the
 * WebAuthn enrolment door in product mode.
 *
 * @param username - the name as presented
 * @returns true when the identity is known
 */
function knownUser(username) {
  log.debug("Entering knownUser().");
  const identity = presentedIdentityOf({ presented: username });
  if (!identity.key) {
    log.debug("Leaving knownUser().");
    return false;
  }
  // Another node, or this one before a restart, may be the process that saw
  // them — see everyUserRecord().
  log.debug("Leaving knownUser().");
  // One person's rows, never every record built to find them (#1001).
  return !!users.get(identity.key) ||
         everyUserRecord(identity.key).has(identity.key);
}

/**
 * Tells the user observer a security key was enrolled for somebody, so the
 * directory knows about them; counts no authentication.
 *
 * @param username - the name as presented
 */
function noteWebauthnEnrolled(username) {
  log.debug("Entering noteWebauthnEnrolled(). username=" + (username || '?'));
  const identity = presentedIdentityOf({ presented: username });
  if (!identity.key || !userObserver) {
    log.debug("Leaving noteWebauthnEnrolled(). " +
              (identity.key ? "There is no directory." :
               "There is no identity."));
    return;
  }
  try {
    userObserver({
      event: 'enrolment',
      key: identity.key, name: identity.name, realm: identity.realm,
      presented: identity.form,
      protocol: 'WebAuthn',
      method: 'security key enrolled',
      isClient: false, sub: '',
      amr: [], acr: '',
      linkedTo: ''
    });
  } catch (e) {
    // The tail must not wag the dog — the same rule signJwt()'s recorder
    // follows. An enrolment that succeeded must not be undone because the
    // directory could not be told about it.
    log.error(errorCodes.tag('STS-REG-0039') +
              'admin: the directory could not be told that a security key ' +
              'was enrolled for ' + identity.key + ': ' + e.message);
  }
  log.debug("Leaving noteWebauthnEnrolled().");
}

function noteCertificateIssued(subject, certificate, detail) {
  log.debug("Entering noteCertificateIssued(). subject=" + (subject || '?'));
  const identity = presentedIdentityOf({ presented: subject });
  if (!identity.key || !userObserver) {
    log.debug("Leaving noteCertificateIssued(). " +
              (identity.key ? "There is no directory." :
               "There is no identity."));
    return;
  }
  const info = detail || {};
  try {
    userObserver({
      event: 'issuance',
      key: identity.key, name: identity.name, realm: identity.realm,
      presented: identity.form,
      protocol: 'SPIFFE',
      method: 'X509-SVID issued',
      isClient: false, sub: '',
      amr: [], acr: '',
      // NOT `certificate`, which the observer already reads as "the identity IS
      // this DN" and routes to certificatePlan(). Every SVID this trust domain
      // mints carries the SAME subject — `spiffe.svidSubject`, `C=US,O=SPIRE` —
      // so that route would fold every workload in the domain onto one entry
      // named for `O=SPIRE`. The identity here is the SPIFFE ID; the
      // certificate is a FACT ABOUT it, which is what the different key says.
      issuedCertificate: certificate,
      entryId: info.entryId || '',
      hint: info.hint || '',
      linkedTo: ''
    });
  } catch (e) {
    // The same rule the observer call in recordAuthentication() follows, and
    // here it matters more: this runs inside a gRPC handler that has already
    // minted a certificate the caller is owed, and a throw would turn a
    // successful issuance into an Unknown status.
    log.error(errorCodes.tag('STS-REG-0039') +
              'the user observer threw on an issuance and was ignored; the ' +
              'SVID itself is unaffected: ' + e.message);
  }
  log.debug("Leaving noteCertificateIssued().");
}

// ---------------------------------------------------------------------------
// AND THE OTHER END OF IT: AN IDENTITY WHOSE CREDENTIALS HAVE BEEN SHUT OFF.
//
// SPIFFE HAS NO REVOCATION and this does not invent one — `GET /spiffe` says so
// outright and the Workload API's `crl` field stays empty because empty is the
// conforming value. What this records is the three things in the registry that
// DO end an identity's ability to hold a credential here, which is the honest
// nearest thing: a registration entry deleted, an agent banned, an agent
// deleted. `spiffe_registry.js` is what calls it, at the point each of those
// happens, and the directory writes a status onto the entry rather than
// removing it — the record of an identity that USED to be issued certificates
// is the whole reason somebody would look.
//
// It goes through the observer for the reason everything else here does: this
// file cannot require ldap_server.js (that module requires this one, and a
// cycle in node hands back exports that are undefined), and a second slot for
// three calls would cost a reader an indirection that rule 3e says to spend
// only where a require would close a cycle or move a route. This one is the
// SAME slot with a third `event`.
// ---------------------------------------------------------------------------
/**
 * Tells the user observer an identity's ability to hold a SPIFFE credential
 * changed (an entry deleted, an agent banned or deleted).
 *
 * @param subject - the identity
 * @param status - the new status
 * @param detail - `reason`
 */
function recordCredentialStatus(subject, status, detail) {
  log.debug("Entering recordCredentialStatus(). subject=" + (subject || '?') +
            ", status=" + status);
  const identity = presentedIdentityOf({ presented: subject });
  if (!identity.key || !userObserver) {
    log.debug("Leaving recordCredentialStatus(). " +
              (identity.key ? "There is no directory." :
               "There is no identity."));
    return;
  }
  const info = detail || {};
  try {
    userObserver({
      event: 'credential-status',
      key: identity.key, name: identity.name, realm: identity.realm,
      presented: identity.form,
      protocol: 'SPIFFE',
      method: String(status),
      credentialStatus: String(status),
      // Why, in the words the page prints. It is written as a sentence rather
      // than as a code because it is the only thing on the entry that explains
      // a status a reader did not expect, and "entry-deleted" would need a
      // table nobody has.
      credentialStatusReason: String(info.reason || ''),
      isClient: false, sub: '', amr: [], acr: '', linkedTo: ''
    });
  } catch (e) {
    // As above: a ban or a delete has already happened and must not be undone
    // by a directory that could not write it down.
    log.error(errorCodes.tag('STS-REG-0039') +
              'the user observer threw on a credential status change and was ' +
              'ignored; the change itself stands: ' + e.message);
  }
  log.debug("Leaving recordCredentialStatus().");
}

// A verifiable credential, in whichever of the three formats was asked for.
/**
 * Records a verifiable credential issued in one of the three formats.
 *
 * @param format - the credential format
 * @param detail - `subject`, `person`, `configId` and `expiresAt`
 * @returns the record
 */
function recordCredential(format, detail) {
  log.debug("Entering recordCredential(). format=" + format);
  const record = recordArtifact('Credential (' + format + ')', {
    subject: claimText(detail.subject),
    // THE PERSON IT WAS ISSUED FOR, when that is not its subject (#38). An
    // ldp_vc names its HOLDER KEY as a did:jwk and says nothing about whose
    // wallet that is, so without this the credential was nobody's on
    // /admin/users and beyond the reach of a sign-out that ends the issued
    // row — an administrator's global sign-out, or the row ticked. The
    // person's own Global logout at /logout leaves the row.
    // Set only where the issuer verified the access token that named them.
    person: detail.person || '',
    configId: detail.configId || '',
    expiresAt: detail.expiresAt || 0
  });
  log.debug("Leaving recordCredential(). " + artifacts.length + " " +
      "artifact(s) held.");
  return record;
}

// ---------------------------------------------------------------------------
// SCIM, WHICH IS COUNTED HERE AND NOT ON /admin/metrics.
//
// Every other family in this service is counted twice on purpose and in two
// different senses: an endpoint CALL (app.js's log, by matched route) and an
// ARTIFACT (a token, an assertion, a ticket). SCIM produces no artifact — a
// provisioned person is an LDAP entry and the directory already reports those —
// so what is worth counting is the SHAPE of what a provisioning client did:
// which operation, on which resource type, and whether it was refused.
//
// **It is deliberately NOT folded into snapshot().** The /scim routes are
// already in that reply, counted by path like every other endpoint, and a
// second total beside them would be one act counted twice in one document — the
// same mistake rule 3c warns about for audit rows. So this is its own reply,
// read by /admin/scim and by GET /admin-api/scim, and /admin/metrics is
// untouched.
//
// **THE VOCABULARY IS A TABLE**, the way audit.js's CATEGORIES and ACTIONS are,
// and for the same reason: the console's breakdown and the management API's
// `operations` member are both built from it, so an operation cannot be
// performed and go unreported, nor be reported and never occur. A new operation
// is a row here and a `recordScim()` call, and nothing else.
// ---------------------------------------------------------------------------
/**
 * The SCIM operations the monitor counts, each with its label, method and a
 * sentence on what it is.
 */
const SCIM_OPERATIONS = [
  { operation: 'create', label: 'Create', method: 'POST',
    what: 'A resource was created (RFC 7644 section 3.3).' },
  { operation: 'list', label: 'List', method: 'GET',
    what:
      'A collection was queried (section 3.4.2), with or without a filter.' },
  { operation: 'read', label: 'Read', method: 'GET',
    what: 'One resource was retrieved by id (section 3.4.1).' },
  { operation: 'search', label: 'Search', method: 'POST',
    what: 'A query sent as a POST to .search (section 3.4.3), which is what ' +
          'a client uses when its filter is too long for a URL.' },
  { operation: 'replace', label: 'Replace', method: 'PUT',
    what: 'A whole resource was replaced (section 3.5.1).' },
  { operation: 'modify', label: 'Modify', method: 'PATCH',
    what: 'A PATCH was applied (section 3.5.2). The operation a provisioning ' +
          'client uses most, and the one whose path grammar is hardest to ' +
          'get right — which is why this service does not implement it ' +
          'itself.' },
  { operation: 'delete', label: 'Delete', method: 'DELETE',
    what: 'A resource was deleted (section 3.6).' },
  { operation: 'bulk', label: 'Bulk', method: 'POST',
    what: 'A BulkRequest was applied (section 3.7). The operations INSIDE it ' +
          'are counted individually as well, so one bulk of five creates is ' +
          'one bulk row and five create rows — which is the honest reading ' +
          'and is said on the page, because a reader adding the column up ' +
          'will otherwise find it does not tally.' },
  { operation: 'discovery', label: 'Discovery', method: 'GET',
    what: 'ServiceProviderConfig, ResourceTypes or Schemas (section 4). What ' +
          'a client reads before it does anything else, and the one thing ' +
          'here that touches no directory entry.' },
  { operation: 'unknown', label: 'Unknown path', method: '',
    what: 'A request to a path under /scim/v2 that names no endpoint, ' +
          'answered 404 in the SCIM Error schema (RFC 7644 section 3.12) ' +
          'rather than by express as an HTML page (#206).' }
];

// What the monitor says of an operation SCIM_OPERATIONS does not list, so
// that the prose catalog can carry it (#543 phase 2b).
const SCIM_UNLISTED_OPERATION = 'Counted under a name admin_stats.js\'s ' +
  'SCIM_OPERATIONS does not list. It is shown rather than dropped, because ' +
  'a table that quietly discarded it would make the column stop adding up ' +
  'with no way to find out why.';

// The routes whose answers carry this module's prose (#543): the SCIM
// operations' sentences, in the scim namespace. A route is listed only
// where this module's sentences reach its answer.
const PROSE_ROUTES = ['/admin-api/scim', '/admin-api/scim/monitor'];

/**
 * The SCIM resource types the monitor counts.
 */
const SCIM_RESOURCE_TYPES = ['User', 'Group', 'Agent', 'Bulk',
                             'ServiceProviderConfig', 'ResourceType', 'Schema',
                             'Self', 'None'];

// ---------------------------------------------------------------------------
// THE COUNTERS ARE PER TRUST REALM, AND THEY WERE NOT UNTIL 2026-09-06.
//
// This was a plain object beside a file in which everything else — the endpoint
// calls, the token registry, the artifact list, the identity register, the
// revocation set, the claim sets — is declared `realms.map()`, `realms.arr()`
// or `realms.obj()`. It was the third store found process-wide for a reason
// that had stopped being true, and `tests/realm_isolation.js`'s header says
// that a third one belongs in that file rather than in one of its own, so the
// guard is there beside the other two.
//
// What being process-wide produced was not an error. `/scim/v2` is realm-
// prefixed like every other endpoint here and writes into a directory that has
// been a SUBTREE PER REALM since 2026-08-25, so a provisioning client working
// in `/realm/acme` created entries in acme and was counted in the default
// realm's totals — a page under one realm reporting traffic that happened in
// another, beside a directory count that was correctly partitioned. Exactly
// the shape of disagreement that test was written about.
//
// `realms.obj(factory)` rather than `realms.map()` because this is a record of
// SCALARS and dictionaries read by name (`scimCounts.total++`), which is the
// case that facade's own comment describes.
// ---------------------------------------------------------------------------

// HOW MANY REQUESTS THE MONITOR REMEMBERS INDIVIDUALLY. The tallies are
// unbounded — they are integers — but the `recent` ring is one object per
// request and would otherwise grow without limit on a service being load
// tested. Fifty because the question it answers is "what just happened", which
// nobody asks about the four-hundredth-most-recent call; the durable record of
// anything older is the audit log, which has a settable cap of its own.
/**
 * How many SCIM requests the monitor remembers individually.
 */
const SCIM_RECENT = CommonProperties.SCIM_RECENT;

// HOW MANY DISTINCT CALLERS ARE REMEMBERED. A cap for the same reason and a
// sharper one: the principal is whatever the caller typed — Basic here accepts
// any username — so an unbounded table is a store somebody else decides the
// size of. Past the cap the tallies still count every call; it is only the
// per-client BREAKDOWN that stops growing, and the page says so rather than
// quietly under-reporting.
/**
 * How many distinct SCIM callers the monitor's per-client breakdown remembers.
 */
const SCIM_MAX_CLIENTS = CommonProperties.SCIM_MAX_CLIENTS;

function freshScimCounts() {
  log.debug("Entering freshScimCounts().");
  log.debug("Leaving freshScimCounts().");
  return {
    total: 0,
    ok: 0,
    failed: 0,
    firstAt: 0,
    lastAt: 0,
    byOperation: {},
    byResourceType: {},
    byStatus: {},
    // The status CLASS as well as the code, because "how much of this is 4xx"
    // is the question somebody actually arrives with and summing a table of
    // eleven codes in their head is how they get it wrong.
    byStatusClass: {},
    // Keyed by the `scimType` from RFC 7644 section 3.12, with '(none)' for a
    // refusal that carried no such code — a 404 has none, and a table that
    // silently dropped those would report far fewer failures than there were.
    byScimType: {},
    // WHICH AUTHENTICATION SCHEME GOT IN. Keyed by scim_auth.js's scheme ids,
    // plus `anonymous` for a request nothing authenticated (a discovery call
    // with `scim.authDiscovery` off) and `refused` for one that never got past
    // the gate. The VOCABULARY is not here, deliberately:
    // it belongs to scim_auth.js, this module cannot require that one (it
    // requires this), and the console draws the full list of schemes from the
    // surface description it already reads. So this is a plain tally and the
    // zeroes are supplied by the page — which is the same division /admin/scim
    // already has between the counters and the surface.
    byAuthScheme: {},
    // ONE ROW PER OPERATION, which is the breakdown `byOperation` cannot be.
    // That table is a single integer per operation and answers "how many
    // PATCHes"; this one answers "how many of them worked, and how long did
    // they take" — and those are the two halves of the question somebody has
    // when a provisioning client is slow or is failing on one verb only.
    detail: {},
    // WHO IS CALLING. Keyed by the authenticated principal, which is
    // scim_auth.js's `principal` — a username for the five user-bearing
    // schemes, a `client_id` for a Bearer token minted for an application, and
    // an RFC 4514 subject DN for a client certificate. A caller nothing
    // authenticated has no row here at all and is counted in `anonymous`;
    // one the gate turned away is counted in `refused`, because attributing a
    // refusal to a name the caller merely CLAIMED would be this page asserting
    // an identity the service declined to believe.
    clients: {},
    // Set when the client table stopped growing at SCIM_MAX_CLIENTS. Reported
    // rather than hidden: a truncated breakdown that does not say it is
    // truncated is a breakdown somebody will read as the whole list.
    clientsCapped: false,
    anonymous: 0,
    refused: 0,
    // Latency and response size, in aggregate. `ms` is a SUM and is divided by
    // `total` when it is drawn — kept as a sum because a running mean loses the
    // ability to answer any other question about the same numbers.
    ms: 0,
    maxMs: 0,
    bytes: 0,
    // THE LAST FEW REQUESTS, INDIVIDUALLY. Newest first. Everything else here
    // is an aggregate, and an aggregate cannot answer "what did the call that
    // just failed actually look like" — which is the first thing anybody asks.
    recent: []
  };
}

const scimCounts = realms.obj(freshScimCounts,
                              { persist: 'admin_stats.scimCounts',
                                merge: 'own' });

function bump(table, key) {
  log.debug("Entering bump().");
  const name = String(key || '(none)');
  table[name] = (table[name] || 0) + 1;
  log.debug("Leaving bump().");
}

// The per-operation row, created on first use. Not pre-seeded from
// SCIM_OPERATIONS because the ZEROES are supplied by the reader out of that
// same table — which is how an operation that has never been called still
// appears on the page, and how one that is called under a name the table has
// not heard of appears too rather than being dropped.
function scimDetailRow(table, operation) {
  log.debug("Entering scimDetailRow().");
  const name = String(operation || '(none)');
  if (!table[name]) {
    table[name] = { calls: 0, ok: 0, failed: 0, ms: 0, maxMs: 0, bytes: 0 };
  }
  log.debug("Leaving scimDetailRow().");
  return table[name];
}

// ---------------------------------------------------------------------------
// One SCIM request, recorded where it is ANSWERED rather than where it arrives
// — the same rule recordAuthentication() follows about a credential being
// accepted. A request that never reached a handler is an endpoint call and is
// counted as one by app.js; a request this module counts is one the SCIM
// implementation had an opinion about.
//
// It cannot throw. It is called from inside request handlers whose failure mode
// would otherwise be a provisioning client seeing a 500 because a counter was
// unhappy, which is the same guarantee audit() gives and for the same reason.
//
// **EVERYTHING IS READ BEFORE ANYTHING IS WRITTEN**, which is the rule
// `xacml/xacml_monitor.ts`'s `record()` states at length and had to learn the
// hard way: a caller whose object throws on a property access — a getter, a
// Proxy, a half-built object — otherwise leaves the row with the call counted
// and no bucket, and the page's own arithmetic stops reconciling permanently
// with nothing to say why. Half a count is worse than no count, because it is
// indistinguishable from a real request.
// ---------------------------------------------------------------------------
/**
 * Records one SCIM request where it is answered. Never throws.
 *
 * Everything is read from `detail` before anything is written, so a half-built
 * object leaves no half-counted row.
 *
 * @param detail - `operation`, `resourceType`, `status`, `ok`, `scimType`,
 *   `authScheme`, `ms`, `bytes`, `principal` and `isClient`
 */
// A CALL IS A FACT (#1590 P1): the SCIM monitor's row is written outside
// the request's unit of work, so a request rolled back keeps its count.
function recordScim(detail) {
  log.debug("Entering recordScim().");
  log.debug("Leaving recordScim().");
  return writeScope.independent(function () {
    return recordScimNow(detail);
  });
}

function recordScimNow(detail) {
  log.debug("Entering recordScimNow().");
  try {
    const info = detail || {};
    const now = Date.now();

    // --- read ------------------------------------------------------------
    const operation = String(info.operation || '(none)');
    const resourceType = String(info.resourceType || '(none)');
    const status = String(info.status || '(none)');
    const statusClass = /^[1-5]/.test(status) ? status.charAt(0) + 'xx' :
                        '(none)';
    const ok = !!info.ok;
    const scimType = String(info.scimType || '');
    const scheme = String(info.authScheme || 'anonymous');
    // A duration this module did not measure is ABSENT rather than zero. A
    // call site that forgot to stamp the request would otherwise pull the mean
    // down towards nothing, which is the one way a latency figure can be wrong
    // and look healthy.
    const ms = Number.isFinite(Number(info.ms)) && Number(info.ms) >= 0
      ? Number(info.ms) : null;
    const bytes = Number.isFinite(Number(info.bytes)) && Number(info.bytes) >= 0
      ? Number(info.bytes) : 0;
    const principal = String(info.principal || '').trim();
    const isClient = !!info.isClient;
    const method = String(info.method || '');
    const path = String(info.path || '');
    // `refused` is scim.js's word for a caller the GATE turned away, and it is
    // the one case where there is a name on the request and this page must not
    // use it. See the comment on `clients` above.
    const wasRefusedAtTheGate = scheme === 'refused';
    const named = !!principal && !wasRefusedAtTheGate && scheme !== 'anonymous';

    // --- write -----------------------------------------------------------
    scimCounts.total++;
    if (ok) {
      scimCounts.ok++;
    } else {
      scimCounts.failed++;
    }
    if (!scimCounts.firstAt) {
      scimCounts.firstAt = now;
    }
    scimCounts.lastAt = now;
    bump(scimCounts.byOperation, operation);
    bump(scimCounts.byResourceType, resourceType);
    bump(scimCounts.byStatus, status);
    bump(scimCounts.byStatusClass, statusClass);
    bump(scimCounts.byAuthScheme, scheme);
    if (!ok) {
      bump(scimCounts.byScimType, scimType);
    }
    if (wasRefusedAtTheGate) {
      scimCounts.refused++;
    } else if (!named) {
      scimCounts.anonymous++;
    }

    const row = scimDetailRow(scimCounts.detail, operation);
    row.calls += 1;
    if (ok) {
      row.ok += 1;
    } else {
      row.failed += 1;
    }
    row.bytes += bytes;
    scimCounts.bytes += bytes;
    if (ms !== null) {
      row.ms += ms;
      scimCounts.ms += ms;
      if (ms > row.maxMs) {
        row.maxMs = ms;
      }
      if (ms > scimCounts.maxMs) {
        scimCounts.maxMs = ms;
      }
    }

    if (named) {
      const clients = scimCounts.clients;
      let client = clients[principal];
      if (!client && Object.keys(clients).length >= SCIM_MAX_CLIENTS) {
        // THE TALLIES ABOVE ARE ALREADY COUNTED. Only the breakdown stops, and
        // the flag is what stops the page claiming this is everybody.
        scimCounts.clientsCapped = true;
      } else {
        if (!client) {
          client = { principal: principal,
                     // 'application' when the credential named a client_id and
                     // no user — scim_auth.js's own `isClient`, carried here
                     // rather than guessed at from the shape of the name.
                     kind: isClient ? 'application' : 'identity',
                     schemes: {}, resourceTypes: {},
                     calls: 0, ok: 0, failed: 0,
                     firstAt: now, lastAt: now,
                     lastOperation: '', lastStatus: '' };
          clients[principal] = client;
        }
        client.calls += 1;
        if (ok) {
          client.ok += 1;
        } else {
          client.failed += 1;
        }
        bump(client.schemes, scheme);
        bump(client.resourceTypes, resourceType);
        client.lastAt = now;
        client.lastOperation = operation;
        client.lastStatus = status;
        // A caller that authenticated as an application ONCE is an
        // application, and the last answer wins rather than the first: an
        // entry that changed kind is a name being used two ways, and the
        // recent reading is the one that explains what is happening now.
        client.kind = isClient ? 'application' : 'identity';
      }
    }

    scimCounts.recent.unshift({
      at: now, operation: operation, resourceType: resourceType,
      status: status, ok: ok, scimType: scimType, scheme: scheme,
      principal: named ? principal : '', ms: ms, bytes: bytes,
      method: method, path: path });
    if (scimCounts.recent.length > SCIM_RECENT) {
      scimCounts.recent.length = SCIM_RECENT;
    }
  } catch (e) {
    // Swallowed on purpose: a counter must never be able to fail a provisioning
    // request. Logged rather than ignored, because a counter that stopped
    // counting silently would make this page quietly wrong.
    log.warn(errorCodes.tag('STS-REG-0040') + 'scim: a request could not be ' +
                                              'counted: ' + e.message);
  }
  log.debug("Leaving recordScimNow().");
}

// The counters, with the two vocabularies beside them so that a caller can draw
// every row — including the ones at zero, which are the interesting ones for
// somebody asking "does this server support PATCH".
//
// THIS IS THE SUMMARY AND `scimMonitorSnapshot()` BELOW IS THE WHOLE THING.
// Two views over ONE store rather than two stores: `/admin/scim` is about the
// SURFACE — what SCIM here is, what it will and will not do, which LDAP
// attribute each member is — and carries the headline counts because a surface
// page with no evidence that anything ever called it is a page about a
// hypothesis. `/admin/scim/monitor` is about the TRAFFIC. Neither can disagree
// with the other, because there is one set of numbers underneath both.
// ---------------------------------------------------------------------------
// EVERY PROCESS'S SCIM COUNTS, NOT ONLY THIS ONE'S (2026-09-18).
//
// `scimCounts` is `merge: 'own'`: each process writes its own tally, and what
// another process counted — another node, a request worker, or this node
// before a restart that could not take its old origin back — reaches this one
// as a CONTRIBUTION (persistence_replication.js). The other accumulators were
// fanned in where they are reported; this one was not, so after a redeploy the
// SCIM pages started again from zero while the counts sat in the store.
//
// ONE DEEP MERGE, because the object is one shape: numbers add — except the
// three that are extremes (`firstAt` the earliest non-zero, `lastAt` and
// `maxMs` the largest) — a flag is true if any process's is, nested tables
// merge the same way at every level, and `recent` keeps the newest
// SCIM_RECENT across all of them. Nothing in the result is written back.
// ---------------------------------------------------------------------------
function mergeScimValue(key, mine, theirs) {
  log.debug("Entering mergeScimValue().");
  let out;
  if (typeof mine === 'number' && typeof theirs === 'number') {
    if (key === 'firstAt') {
      out = !mine ? theirs : (!theirs ? mine : Math.min(mine, theirs));
    } else if (key === 'lastAt' || key === 'maxMs') {
      out = Math.max(mine, theirs);
    } else {
      out = mine + theirs;
    }
  } else if (typeof mine === 'boolean' || typeof theirs === 'boolean') {
    out = !!mine || !!theirs;
  } else if (Array.isArray(mine) || Array.isArray(theirs)) {
    out = [].concat(mine || [], theirs || []);
  } else if (mine && typeof mine === 'object' && theirs &&
             typeof theirs === 'object') {
    out = Object.assign({}, mine);
    Object.keys(theirs).forEach(function (k) {
      out[k] = Object.prototype.hasOwnProperty.call(out, k)
        ? mergeScimValue(k, out[k], theirs[k]) : theirs[k];
    });
  } else {
    out = mine === undefined || mine === null ? theirs : mine;
  }
  log.debug("Leaving mergeScimValue().");
  return out;
}

function scimCountsAll() {
  log.debug("Entering scimCountsAll().");
  let merged = JSON.parse(JSON.stringify(scimCounts));
  replication.remoteRows('admin_stats.scimCounts', undefined, '')
    .forEach(function (theirs) {
      if (theirs && typeof theirs === 'object') {
        merged = mergeScimValue('', merged, theirs);
      }
    });
  merged.recent = (merged.recent || []).slice().sort(function (a, b) {
    return (Number(b && b.at) || 0) - (Number(a && a.at) || 0);
  }).slice(0, SCIM_RECENT);
  log.debug("Leaving scimCountsAll().");
  return merged;
}

// ---------------------------------------------------------------------------
// SEVERAL SIGNED-IN ACCOUNTS IN ONE BROWSER (#561): what the account sets
// did, counted per realm — selections made, requests that could not tell
// which account they were for (`ambiguous`), selections refused, accounts
// added, forgotten and expired (a signed-out account dropped at
// `authn.rememberedAccountDays`). The plan's TR-3: an operator asking "is
// the picker being shown more than it should be" reads `ambiguous` beside
// `selected`.
//
// `merge: 'own'` for the reason `scimCounts` is: a count is an INCREMENT, so
// each process keeps its own row and `accountChoiceCounts()` adds them up.
// Written only by `recordAccountChoice()`, which cannot throw.
// ---------------------------------------------------------------------------
const ACCOUNT_CHOICE_KINDS = ['selected', 'ambiguous', 'selectFailed',
                              'added', 'forgotten', 'expired', 'switched'];

const accountCounts = realms.obj(function () {
  const out = {};
  ACCOUNT_CHOICE_KINDS.forEach(function (kind) {
    out[kind] = 0;
  });
  return out;
}, { persist: 'admin_stats.accountCounts', merge: 'own',
     independent: 'a count is of what was done, whatever became of the ' +
                  'request' });

/**
 * Counts one thing a browser's account set did (#561). Never throws.
 *
 * @param kind - one of `selected`, `ambiguous`, `selectFailed`, `added`,
 *   `forgotten`, `expired`, `switched`
 * @param n - how many; 1 by default
 */
function recordAccountChoice(kind, n) {
  log.debug("Entering recordAccountChoice(). " + kind);
  try {
    const name = String(kind || '');
    if (ACCOUNT_CHOICE_KINDS.indexOf(name) < 0) {
      log.debug("Leaving recordAccountChoice(). Not a kind.");
      return;
    }
    const by = Math.max(1, Math.floor(Number(n) || 1));
    accountCounts[name] = (Number(accountCounts[name]) || 0) + by;
  } catch (e) {
    // A counter must never fail the sign-in it counts.
    log.debug("Caught in recordAccountChoice(): " + ((e && e.message) || e));
  }
  log.debug("Leaving recordAccountChoice().");
}

/**
 * Every process's account-set counts for the ambient realm, added up.
 *
 * @returns kind → count
 */
function accountChoiceCounts() {
  log.debug("Entering accountChoiceCounts().");
  const out = {};
  ACCOUNT_CHOICE_KINDS.forEach(function (kind) {
    out[kind] = Number(accountCounts[kind]) || 0;
  });
  try {
    replication.remoteRows('admin_stats.accountCounts', undefined, '')
      .forEach(function (theirs) {
        if (!theirs || typeof theirs !== 'object') {
          return;
        }
        ACCOUNT_CHOICE_KINDS.forEach(function (kind) {
          out[kind] += Number(theirs[kind]) || 0;
        });
      });
  } catch (e) {
    // Another process's rows are a refinement; this one's are the answer.
    log.debug("Caught in accountChoiceCounts(): " + ((e && e.message) || e));
  }
  log.debug("Leaving accountChoiceCounts().");
  return out;
}

/**
 * Summarises the SCIM traffic for `/admin/scim` and `GET /admin-api/scim`.
 *
 * @returns the totals, and the counts per operation and resource type
 */
function scimSnapshot() {
  log.debug("Entering scimSnapshot().");
  // Every process's counts (see scimCountsAll()), under the name the rest of
  // this function reads.
  const scimCounts = scimCountsAll();
  const operations = SCIM_OPERATIONS.map(function (row) {
    return { operation: row.operation, label: row.label, method: row.method,
             what: row.what,
             count: scimCounts.byOperation[row.operation] || 0 };
  });
  const resourceTypes = SCIM_RESOURCE_TYPES.map(function (name) {
    return { resourceType: name, count: scimCounts.byResourceType[name] || 0 };
  });
  const out = {
    total: scimCounts.total,
    ok: scimCounts.ok,
    failed: scimCounts.failed,
    firstAt: scimCounts.firstAt,
    lastAt: scimCounts.lastAt,
    operations: operations,
    resourceTypes: resourceTypes,
    byStatus: Object.assign({}, scimCounts.byStatus),
    byScimType: Object.assign({}, scimCounts.byScimType),
    byAuthScheme: Object.assign({}, scimCounts.byAuthScheme)
  };
  log.debug("Leaving scimSnapshot(). " + out.total + " request(s) counted.");
  return out;
}

// ---------------------------------------------------------------------------
// EVERYTHING /admin/scim/monitor AND GET /admin-api/scim/monitor DRAW, out of
// ONE call so that the page and the JSON cannot disagree — the rule every view
// in this console follows.
//
// Three things in here are worth knowing before reading a number off it.
//
//   * **A CLIENT IS AN AUTHENTICATED PRINCIPAL AND NOT A CONNECTION.** SCIM is
//     stateless HTTP: there is no session, no registration and nothing to be
//     "connected". So `clients.distinct` is how many different names have
//     successfully authenticated since this process started, which is the only
//     honest reading of "how many clients" here. It never goes down, because a
//     provisioning client that has stopped calling is indistinguishable from
//     one that is between calls.
//   * **A REFUSED CALLER IS NOT A CLIENT.** The gate's refusals are counted in
//     `authentication.refused` and appear in no client row, even when the
//     credential carried a name. Attributing traffic to an identity this
//     service declined to believe is the one mistake a page like this can make
//     that would matter.
//   * **THE OPERATION TABLE DOES NOT TALLY WITH `calls`, ON PURPOSE.** One
//     `POST /scim/v2/Bulk` carrying five creates is one `bulk` row AND five
//     `create` rows, because each of the five really is performed. The page
//     says so where a reader would otherwise add the column up.
// ---------------------------------------------------------------------------
/**
 * Summarises the SCIM traffic for the monitoring page: per operation, resource
 * type, status and client, with the recent requests.
 *
 * @returns the monitor's view
 */
function scimMonitorSnapshot() {
  log.debug("Entering scimMonitorSnapshot().");
  // Every process's counts (see scimCountsAll()), under the name the rest of
  // this function reads.
  const scimCounts = scimCountsAll();
  const detail = scimCounts.detail;

  // Every operation this server implements, with the ones nothing has called
  // at zero — SCIM_OPERATIONS is the vocabulary, exactly as it is for
  // scimSnapshot() — and then anything counted under a name that table has not
  // heard of, which is how a new operation becomes VISIBLE rather than being
  // silently dropped.
  const known = {};
  const operations = SCIM_OPERATIONS.map(function (row) {
    known[row.operation] = true;
    return scimOperationRow(row.operation, row.label, row.method, row.what,
                            detail[row.operation]);
  });
  Object.keys(detail).sort().forEach(function (name) {
    if (!known[name]) {
      operations.push(scimOperationRow(name, name, '',
                                       SCIM_UNLISTED_OPERATION, detail[name]));
    }
  });

  const resourceTypes = SCIM_RESOURCE_TYPES.map(function (name) {
    return { resourceType: name,
             count: scimCounts.byResourceType[name] || 0 };
  });
  Object.keys(scimCounts.byResourceType).sort().forEach(function (name) {
    if (SCIM_RESOURCE_TYPES.indexOf(name) < 0) {
      resourceTypes.push({ resourceType: name,
                           count: scimCounts.byResourceType[name] });
    }
  });

  const clientRows = Object.keys(scimCounts.clients).map(function (name) {
    const row = scimCounts.clients[name];
    return { principal: row.principal, kind: row.kind,
             calls: row.calls, ok: row.ok, failed: row.failed,
             schemes: Object.keys(row.schemes).sort(),
             resourceTypes: Object.keys(row.resourceTypes).sort(),
             firstAt: row.firstAt, lastAt: row.lastAt,
             lastOperation: row.lastOperation, lastStatus: row.lastStatus };
  }).sort(function (a, b) {
    // Busiest first, and most recent as the tie-break: the two orders somebody
    // reading a traffic page wants, and neither of them is alphabetical.
    return b.calls - a.calls || b.lastAt - a.lastAt;
  });

  const applications = clientRows.filter(function (row) {
    return row.kind === 'application';
  }).length;

  const out = {
    // THE HEADLINE FIGURES. `calls` is every request the SCIM implementation
    // had an opinion about, which INCLUDES the ones its own gate refused — a
    // 401 is a call this service answered, and a "requests" figure that
    // omitted them would be smaller than the access log for no stated reason.
    calls: scimCounts.total,
    ok: scimCounts.ok,
    failed: scimCounts.failed,
    // Percent, to one decimal, and NULL rather than 100 when nothing has been
    // called. A success rate of 100% on zero requests is the most misleading
    // number this page could print.
    successRate: scimCounts.total
      ? Math.round((scimCounts.ok / scimCounts.total) * 1000) / 10 : null,
    firstAt: scimCounts.firstAt,
    lastAt: scimCounts.lastAt,
    // WHEN THE COUNTING STARTED, which is when this process did. A count with
    // no epoch on it is a count somebody will read as all-time.
    since: STARTED_AT,
    latency: {
      // The SUM is kept and the mean is derived, so that a caller can compute
      // anything else it wants from the same two numbers.
      totalMs: scimCounts.ms,
      averageMs: scimCounts.total
        ? Math.round((scimCounts.ms / scimCounts.total) * 10) / 10 : null,
      maxMs: scimCounts.maxMs
    },
    // What went back over the wire, in bytes. Useful for exactly one question
    // and it is a common one: whether a client is listing the whole directory
    // on every poll.
    bytesOut: scimCounts.bytes,
    authentication: {
      // AUTHENTICATED PRINCIPALS, not connections. See the header.
      distinct: clientRows.length,
      applications: applications,
      identities: clientRows.length - applications,
      // Calls nothing authenticated: the discovery endpoints, which are open
      // unless `scim.authDiscovery` says otherwise.
      anonymous: scimCounts.anonymous,
      // Calls the gate turned away. Deliberately not attributed to a client.
      refused: scimCounts.refused,
      capped: !!scimCounts.clientsCapped,
      cap: SCIM_MAX_CLIENTS,
      byScheme: Object.assign({}, scimCounts.byAuthScheme)
    },
    operations: operations,
    resourceTypes: resourceTypes,
    byStatus: Object.assign({}, scimCounts.byStatus),
    byStatusClass: Object.assign({}, scimCounts.byStatusClass),
    byScimType: Object.assign({}, scimCounts.byScimType),
    clients: clientRows,
    recent: scimCounts.recent.slice(),
    recentCap: SCIM_RECENT,
    // The trust realm these counters are for. They are PER REALM, like the
    // directory SCIM writes into.
    realm: { id: realms.currentId(),
             name: realms.current() ? realms.current().name : '' }
  };
  log.debug("Leaving scimMonitorSnapshot(). " + out.calls + " request(s), " +
            clientRows.length + " client(s).");
  return out;
}

function scimOperationRow(operation, label, method, what, counted) {
  log.debug("Entering scimOperationRow().");
  const row = counted ||
              { calls: 0, ok: 0, failed: 0, ms: 0, maxMs: 0, bytes: 0 };
  log.debug("Leaving scimOperationRow().");
  return {
    operation: operation, label: label, method: method, what: what,
    count: row.calls, ok: row.ok, failed: row.failed,
    // NULL rather than 0 when nothing has been called, for the reason
    // `successRate` is: an average over no samples is not zero, it is absent,
    // and a table of 0.0ms rows would read as a service answering instantly.
    averageMs: row.calls ? Math.round((row.ms / row.calls) * 10) / 10 : null,
    maxMs: row.calls ? row.maxMs : null,
    bytes: row.bytes
  };
}

// FOR THE TESTS, and named so that it cannot be mistaken for an operator
// control. There is deliberately no button on the console that calls it, for
// the reason `xacml_monitor.js` gives about its own: a console that could zero
// its own monitoring would make every number on the page a number somebody
// might have reset, and the audit log — which is the durable record of what
// SCIM was asked to do — cannot be reset either.
//
// It clears THIS REALM'S counters and not every realm's, because that is what
// a `realms.obj()` store means: a test asserting a count runs inside the realm
// it made the calls in, and one that reached across realms would be able to
// pass while the isolation was broken.
/**
 * Clears this realm's SCIM counters; for the tests only.
 */
function resetScimForTests() {
  log.debug("Entering resetScimForTests().");
  const fresh = freshScimCounts();
  Object.keys(fresh).forEach(function (key) {
    scimCounts[key] = fresh[key];
  });
  log.debug("Leaving resetScimForTests().");
}

// ---------------------------------------------------------------------------
// The people this service has authenticated.
//
// Every userid presented to it as part of a correct protocol interaction lands
// here: the name typed at either sign-in screen, the one on a password grant,
// the subject of a UsernameToken, the client principal in a Kerberos AS-REQ or
// an accepted AP-REQ, and the subject of an exchanged token. "Correct" is doing
// work in that sentence — a request that was refused records nothing, so this
// registry is a list of identities that got somewhere rather than of names that
// were tried. The one deliberate inclusion that is not a person is
// `client_credentials`, which is recorded and flagged as a CLIENT: it produces
// tokens with a subject and no human, and leaving it out would make the users
// page disagree with the tokens page.
//
// **Identity is keyed on the LOCAL NAME, and that is a decision with a visible
// consequence.** The same person reaches this service under four spellings —
// `alice` at the login screen, `urn:uuid:<entryUUID>` as the `sub` of every
// token, `alice` as a SAML subject, `alice@STS.MOCK` as a Kerberos principal —
// and a page showing four rows for one name would be a worse answer than one
// row, since the whole premise of this mock is that the name you type is who
// you are in every protocol at once. So the prefix and the realm are stripped
// for the key and KEPT on the record, and every form seen is listed on the
// page. What that costs: two genuinely different people called `alice` in two
// Kerberos realms are one row here. The realms column is what makes that
// visible rather than silent, and no such collapse happens across case —
// `Alice` and `alice` stay two, because nothing in this service treats them as
// one.
//
// Persisted and dropped exactly as the other stores here are — see the header.
// ---------------------------------------------------------------------------

// The subject form this service issued until 2026-09-14, still READ — a
// refresh token, a stored record or another instance's token carries it — and
// never written. It was derived from `userFor()` so that a change there could
// not leave this file stripping a prefix nothing produces; that change has now
// happened, and the form this file has to go on recognising is written down in
// `helpers.js` beside the function that stopped producing it.
//
// **A `urn:uuid:` SUBJECT IS RESOLVED RATHER THAN STRIPPED**: it is a
// directory entry's `entryUUID`, and `helpers.nameForSubject()` asks the
// directory whose it is. One that names nobody here — another instance's, a
// deleted person's — is kept whole as its own key, and `ldap_server.js`
// refuses to create an entry named after it.
const SUBJECT_PREFIX = LEGACY_SUBJECT_PREFIX;

// PER TRUST REALM, since 2026-08-25 and for the reason the counters block above
// gives: this register is the list of people a realm has SEEN, and the people a
// realm HOLDS are its own subtree of the directory. While it was one Map every
// realm's console listed every other realm's users — `/admin/users` under
// `/realm/acme` showed somebody who had only ever signed in to the default
// realm — and that realm's own directory reader then reported their entry as
// missing, because in that realm it genuinely was. Two pages of one console
// disagreeing, which is the failure this file's comments warn about twice.
//
// **THE CAP IS NOW PER REALM**, in the same one line, the way `tokens` and
// `artifacts` already were: MAX_USERS identities in each. Deliberate, and the
// opposite of the choice `ldap_server.js` makes for `ldap.maxEntries`, which
// stays process-wide — there the cap protects ONE store every realm writes
// into, and here each realm has a store of its own, so a shared cap would let a
// busy realm evict a quiet realm's people.
// local name -> the record below
//
// **READ FROM THE STORE, NOT FROM A 2,000-RECORD WINDOW (#1001, 2026-10-27;
// rcbj: "It has to be able to go back to the database and pull the
// original / permanent data").** Until #1001 this Map was the register: capped
// at `MAX_USERS` identities per realm and process, evicting the FIRST SEEN,
// and the eviction was a journalled DELETE, so the row left the store too and
// a person who signed in again started at one. On 8081 a million load people
// had cycled through the 2,000 slots and every real person's count was
// whatever had happened since their record was last made. Now the store is
// `onDemand` (#820's machinery): the 2,000 is the bound of an in-memory
// CACHE, nothing is deleted on eviction, and a record not held is read back
// from `sts_minted` when the person next signs in (`userRecord()` →
// `users.get()`) or a page asks (`everyUserRecord()` → `lookupEntries()`).
// Filed under the person's key (`indexBy`), so one lookup answers EVERY
// origin's row for them — each process's share, and each restart's — and
// sorted by `lastAt`. Still `merge: 'own'`: a write here is an increment,
// which is `persistence/CLAUDE.md`'s test for a per-origin row; what #1001
// taught the on-demand reader about per-origin rows is argued in
// `persistence_minted.js` (*A PER-ORIGIN ROW ON DEMAND*).
//
// What stays bounded: the events on a row (`MAX_EVENTS_PER_USER`, the 50
// most recent per origin — the audit log is the history, #955), and what a
// WHOLE-register reader sees on demand, which is what this process holds
// (`userRows()`, `userCountsResolved()`, `collectUserKeys()` — the hybrid
// rcbj chose for the token register on #820, said with `heldOnly`). In
// memory mode, development, and until the index backfill has marked the
// store complete, it is an ordinary Map with the old cap, as before.
const users = realms.map({
  persist: 'admin_stats.users', merge: 'own',
  onDemand: { maxEntries: MAX_USERS },
  // The person's key, which never changes on a record once written
  // (`realms.map()`'s rule for an index; a rename makes a new record).
  // A hot path (every row a flush writes for this store): no
  // Entering/Leaving pair.
  indexBy: function (record, key) {
    return key === undefined || key === null || key === '' ? []
      : [String(key)];
  },
  // A hot path, as above.
  sortBy: function (record) {
    const at = record ? Number(record.lastAt || record.firstAt) : 0;
    return at > 0 ? at : null;
  }
});

// Does this identity begin `<attributetype>=`? That is the one shape
// identityOf() below must not split at an '@'. Deliberately strict — a type is
// a letter followed by letters, digits and hyphens, which is what RFC 4512
// allows — so that it cannot match a name somebody typed at a sign-in screen.
const DN_SHAPED = /^[A-Za-z][A-Za-z0-9-]*=/;

// And is it a DECENTRALIZED IDENTIFIER? The same question as the one above,
// asked for the same reason and about a different shape:
// `did:web:sts.example.com%3A8443` and `did:jwk:eyJrdHkiOi…` are single opaque
// identifiers, and the ':' separators are part of the syntax rather than a name
// and a realm. Splitting one at an '@' would be splitting inside a
// method-specific id — a did:web whose domain carries a userinfo component, or
// a base64url payload that happens to decode with one — and the part before it
// names nothing.
//
// It matters here because the Decentralized Identity endpoints present
// identities of exactly this shape: an ldp_vc names its subject `did:jwk:…`,
// and the OID4VP Verifier reports whatever DID presented to it. RFC 3986 says the method name is lowercase ALPHA and DIGIT; the
// `i` flag is here because this test is deciding how to file a person and not
// validating a DID.
const DID_SHAPED = /^did:[a-z0-9]+:/i;

// ---------------------------------------------------------------------------
// THE SUBJECTS OF EVERY HELD TOKEN AND ARTIFACT, RESOLVED TOGETHER
// (2026-10-14).
//
// `userKeys()`, `buildUserRows()` and `holdingsOf()` file every token and
// artifact under its holder, and a `urn:uuid:` subject is resolved through the
// directory to do it — `nameForSubject()`, one lookup per record. In a process
// holding the whole directory that is an index read; in one whose directory is
// a WINDOW onto the store (#320's `ldap.workerDirectory=auto`, every request
// worker and the front on postgres) a person is not resident, so each was a
// synchronous `byUuid` round trip, and one naming nobody — a person a test
// deleted, whose tokens are still held — was asked again on every call. With
// thousands of records `GET /admin-api/audit` (whose `knownUserKeys()` is
// `userKeys()`) took over a second, and `sts_admin_closed_sets`, asking it
// once per audit category and action, was killed by its watchdog in the
// postgres modes.
//
// So each of the three asks `helpers.namesForSubjects()` once for every
// subject it will meet — one statement per batch — and `identityOf()` reads
// the answer while the walk runs. The answers are the ones each lookup would
// have given; a subject not gathered (nothing should be) is still looked up
// alone. Synchronous, so nothing else runs while the answer is held, and it
// is dropped when the walk ends: a later call asks again.
// ---------------------------------------------------------------------------
let resolvedSubjects = null;

// Hot path: called for every token and artifact on every users page view,
// as identityOf() is, so no Entering/Leaving pair would drown the log.
function subjectNameOf(subject) {
  if (resolvedSubjects) {
    const held = resolvedSubjects.get(subject.toLowerCase());
    if (held !== undefined) {
      return held;
    }
  }
  return nameForSubject(subject);
}

/**
 * Runs `fn` with the `urn:uuid:` subject of every held token and artifact
 * resolved in one question to the directory, which `identityOf()` reads.
 *
 * @param fn - the walk
 * @returns what `fn` returns
 */
function withSubjectsResolved(fn) {
  log.debug("Entering withSubjectsResolved().");
  if (resolvedSubjects) {
    // Already inside one: the subjects are resolved.
    const inner = fn();
    log.debug("Leaving withSubjectsResolved(). Nested.");
    return inner;
  }
  const subjects = new Set();
  const note = function (value) {
    let text = String(value == null ? '' : value).trim();
    if (text.indexOf(SUBJECT_PREFIX) === 0) {
      text = text.slice(SUBJECT_PREFIX.length);
    }
    if (/^urn:uuid:/i.test(text)) {
      subjects.add(text);
    }
  };
  tokens.forEach(function (record) {
    note(record.sub);
    note(record.person);
  });
  allArtifacts().forEach(function (record) {
    note(record.subject);
    note(record.person);
  });
  resolvedSubjects = subjects.size
    ? namesForSubjects(Array.from(subjects)) : null;
  let value;
  try {
    value = fn();
  } finally {
    resolvedSubjects = null;
  }
  log.debug("Leaving withSubjectsResolved(). " + subjects.size +
            " subject(s).");
  return value;
}

// ---------------------------------------------------------------------------
// THE SAME, WITH THE SUBJECTS ASKED ASYNCHRONOUSLY (#790). The subjects are
// gathered exactly as `withSubjectsResolved()` gathers them and resolved
// through `namesForSubjectsAsync()`, which waits on the store without holding
// the event loop; `fn` then runs synchronously against them, as it does
// there. For the Users page, whose register on 8081 held ~228,000 subjects.
// ---------------------------------------------------------------------------
//
// **AND WHAT WAS ASKED LAST TIME IS NOT ASKED AGAIN (#790, 2026-11-20).**
// Every rebuild of the Users page's population asked the name of every held
// subject — up to the 20,000 tokens a process holds on demand (#820), and
// every artifact — to draw fifty rows. A subject is an `entryUUID`, so its
// name changes only when the entry is renamed or deleted; the answers of the
// last build are worth keeping. A caller that rebuilds (`admin_views.ts`'s
// kept population) hands in `memo`, an object it owns, and this:
//
//   * reads a subject's name from `memo.names` when the memo is current, and
//     asks the directory only for the subjects it does not hold;
//   * leaves in `memo.names` exactly this walk's subjects, so the memo is
//     never larger than one walk — a bound by structure, not by a cap;
//   * treats the memo as current for SUBJECT_NAMES_KEPT_MS from the walk that
//     asked every subject, and while `subjectNamesGeneration` has not moved.
//
// The page cannot be bounded to its fifty rows instead (rcbj's decision on
// #790, 2026-11-20): it is sorted by name over every source, and a token
// filed under a `urn:uuid:` subject has no name until it is resolved, so
// every held subject has to be resolved before the fifty rows are known.
//
// WHAT IT COSTS: a rename or a delete applied by ANOTHER process is seen
// here up to SUBJECT_NAMES_KEPT_MS late — the staleness an unfiltered Users
// page already accepts (`USERS_POPULATION_STALE_MS`). One made by this
// process moves the generation (`renameIdentity()`, `forgetIdentity()`) and
// the next walk asks everything.
//
// **ONLY A NAME IS KEPT (#1952).** A subject that named nobody was
// remembered as naming nobody, on the argument that an `entryUUID` is never
// given to a second entry. But '' is also the answer for an entry this
// process cannot see YET — made on another node a moment ago — and for every
// subject of a walk whose asynchronous door threw, whose fallback answers
// were given while the store was failing. Kept, either drew the person as a
// bare `urn:uuid:` for two minutes. So '' is never kept, and nothing from a
// fallback walk is: those subjects are asked again by the next walk, which
// costs the tokens of deleted people one question a walk.
// ---------------------------------------------------------------------------
// How long a memo's answers are used from the walk that asked them all.
const SUBJECT_NAMES_KEPT_MS = CommonProperties.SUBJECT_NAMES_KEPT_MS;
// Moved by every rename and delete of a person this process makes.
let subjectNamesGeneration = 0;

/**
 * Runs `fn` with every subject of the register resolved, asked of the
 * directory asynchronously.
 *
 * @param fn - what to run
 * @param alsoSubjects - optional; subjects of records `fn` will meet that
 *   this process does not hold (#820: a shown row's tokens, read from the
 *   store's index)
 * @param memo - optional; `{ names, at, generation }`, owned by a caller
 *   that walks again: the names an earlier walk asked, read and refilled
 *   here (#790)
 * @returns a promise of what `fn` returns
 */
async function withSubjectsResolvedAsync(fn, alsoSubjects, memo) {
  log.debug("Entering withSubjectsResolvedAsync().");
  if (resolvedSubjects) {
    const inner = fn();
    log.debug("Leaving withSubjectsResolvedAsync(). Nested.");
    return inner;
  }
  const subjects = new Set();
  const note = function (value) {
    let text = String(value == null ? '' : value).trim();
    if (text.indexOf(SUBJECT_PREFIX) === 0) {
      text = text.slice(SUBJECT_PREFIX.length);
    }
    if (/^urn:uuid:/i.test(text)) {
      subjects.add(text);
    }
  };
  tokens.forEach(function (record) {
    note(record.sub);
    note(record.person);
  });
  allArtifacts().forEach(function (record) {
    note(record.subject);
    note(record.person);
  });
  (alsoSubjects || []).forEach(note);
  const resolved = subjects.size
    ? await resolveSubjectsAsync(Array.from(subjects), memo) : null;
  // Set only now, across a synchronous call: nothing else can run inside it.
  resolvedSubjects = resolved;
  let value;
  try {
    value = fn();
  } finally {
    resolvedSubjects = null;
  }
  log.debug("Leaving withSubjectsResolvedAsync(). " + subjects.size +
            " subject(s).");
  return value;
}

// `namesForSubjectsAsync()`, reading what `memo` holds and asking only the
// rest (#790; see above). Without a memo, every subject is asked.
async function resolveSubjectsAsync(list, memo) {
  log.debug("Entering resolveSubjectsAsync(). " + list.length +
            " subject(s).");
  if (!memo) {
    const all = await namesForSubjectsAsync(list);
    log.debug("Leaving resolveSubjectsAsync(). No memo.");
    return all;
  }
  const nowMs = Date.now();
  const current = memo.names instanceof Map &&
    memo.generation === subjectNamesGeneration &&
    nowMs - Number(memo.at || 0) <= SUBJECT_NAMES_KEPT_MS;
  const held = current ? memo.names : null;
  // Read before the question: a rename made while it is asked moves it, and
  // what that question answered is then not kept as current.
  const generation = subjectNamesGeneration;
  const out = new Map();
  const ask = [];
  list.forEach(function (subject) {
    const key = String(subject).toLowerCase();
    if (held && held.has(key)) {
      out.set(key, held.get(key));
    } else {
      ask.push(subject);
    }
  });
  // What the memo keeps: names, never '' and never a fallback's (#1952).
  const keep = new Map();
  out.forEach(function (name, key) {
    if (name) {
      keep.set(key, name);
    }
  });
  if (ask.length) {
    const named = await namesForSubjectsAsync(ask);
    const fellBack = namesFellBack(named);
    named.forEach(function (name, key) {
      out.set(key, name);
      if (name && !fellBack) {
        keep.set(key, name);
      }
    });
  }
  // This walk's named subjects and nothing else; the clock restarts only
  // when every one of them was asked.
  memo.names = keep;
  memo.generation = generation;
  if (!current) {
    memo.at = nowMs;
  }
  log.debug("Leaving resolveSubjectsAsync(). " + ask.length + " asked, " +
            (list.length - ask.length) + " remembered.");
  return out;
}

/**
 * `userRows()`, with every subject resolved asynchronously (#790).
 *
 * @returns a promise of the rows `userRows()` answers
 */
function userRowsAsync() {
  log.debug("Entering userRowsAsync().");
  log.debug("Leaving userRowsAsync().");
  return withSubjectsResolvedAsync(function () {
    return buildUserRowsResolved(undefined);
  });
}

// ---------------------------------------------------------------------------
// THE USER COUNTS, WITHOUT A ROW PER PERSON (2026-10-22, #820).
//
// Monitoring → Metrics and the console's dashboard read four numbers off the
// users list — how many identities are known, how many signed in here, how
// many are clients, and how many authentications there were — and built
// `userRowsAsync()` to get them: a row for every person, about 470,000 on
// 8081, every one copied, counted and sorted on the event loop, to keep four
// integers.
//
// The four come from the same sources the rows are built from, by the same
// rules (`buildUserRowsResolved()`), and only one source grows with the
// population: on demand, the token holders, one small row per person, held
// whole. That one is never walked here. Its size is the Map's own, and its
// CLIENTS are the `client` index the partition keeps on every `set`
// (`tokenHolders`' `indexBy`) — a count maintained as the rows are written,
// in every process, replication included, because every way a row enters or
// leaves the Map ends in the partition's `set` and `delete`. What is walked
// is bounded: the register's records (capped per process), the tokens this
// process holds (the cache's 20,000) and the artifacts, each asked only
// whether the holders already count it.
//
// The rejected alternatives: a counter `nums` would keep (a write per new
// holder, a fan-in, and one more number to drift from the Map it counts),
// and a scheduler job computing the rows off the request path (the same
// O(people) walk, every few minutes, in every process).
// ---------------------------------------------------------------------------
/**
 * Counts the users the users list would hold, without building its rows.
 *
 * @returns the counts `snapshot().users` reports: `known`,
 *   `authenticatedHere`, `clients` and `authentications`
 */
function userCountsResolved(holderClients) {
  log.debug("Entering userCountsResolved().");
  const keys = new Set();
  const clients = new Set();
  let authenticatedHere = 0;
  let authentications = 0;
  everyUserRecord().forEach(function (record) {
    keys.add(record.key);
    if (!record.knownBy) {
      authenticatedHere++;
    }
    authentications += Number(record.authentications) || 0;
    if (record.isClient) {
      clients.add(record.key);
    }
  });
  tokens.forEach(function (record) {
    const key = holderOfRecord(record);
    if (!key) {
      return;
    }
    keys.add(key);
    if (record.grant === 'client_credentials') {
      clients.add(key);
    }
  });
  allArtifacts().forEach(function (record) {
    const key = artifactIdentityOf(record).key;
    if (key) {
      keys.add(key);
    }
  });
  let known = keys.size;
  if (tokens.onDemandLive()) {
    // Every holder is a row; a key another source named is counted again
    // only when the holders do not already count it. `size` and `has()`
    // answer from the keys every process holds (`keysResident`), with no
    // read of the store.
    const holders = tokenHolders.size;
    let beyond = 0;
    keys.forEach(function (key) {
      if (!tokenHolders.has(key)) {
        beyond++;
      }
    });
    known = holders + beyond;
    // The client holders, read asynchronously by `userCountsAsync()` from
    // the store's `client` index; synchronously only what is held (a
    // `lookup()` on demand would be a blocking read of the store).
    (holderClients || []).forEach(function (key) {
      clients.add(key);
    });
    if (!holderClients) {
      tokenHolders.forEach(function (row, key) {
        if (row && row.isClient) {
          clients.add(key);
        }
      });
    }
  }
  log.debug("Leaving userCountsResolved(). " + known + " known.");
  return { known: known, authenticatedHere: authenticatedHere,
           clients: clients.size, authentications: authentications };
}

/**
 * `userCountsResolved()`, with the held tokens' and artifacts' subjects
 * asked of the directory asynchronously, as `userRowsAsync()` asks them.
 *
 * @returns a promise of the counts
 */
async function userCountsAsync() {
  log.debug("Entering userCountsAsync().");
  let holderClients = null;
  if (tokens.onDemandLive()) {
    try {
      holderClients = (await tokenHolders.lookupEntriesAsync('client'))
        .map(function (entry) {
          return entry.key;
        });
    } catch (e) {
      log.debug("Caught in userCountsAsync(): " + ((e && e.message) || e));
      log.warn(errorCodes.tag('STS-ADMIN-0895') + 'admin: the client ' +
               'token holders could not be read from the store (' +
               ((e && e.message) || e) + '); the clients counted are the ' +
               'ones this process holds.');
      holderClients = null;
    }
  }
  const counts = await withSubjectsResolvedAsync(function () {
    return userCountsResolved(holderClients);
  });
  log.debug("Leaving userCountsAsync().");
  return counts;
}


// A presented identity, split into the part that identifies a person here and
// the parts that merely say where it was presented.
/**
 * Splits a presented identity, for a page and for counting; it decides
 * nothing (#3215).
 *
 * A `urn:uuid:` subject resolves to the person's name, and a Kerberos
 * principal of this realm's own Kerberos realm keeps that realm apart. Every
 * other name is itself.
 *
 * **NOT FOR ANYTHING THAT DECIDES, OR READS OR WRITES A PERSON'S ENTRY.** It
 * asks no directory, so it cannot tell a principal from a person whose name
 * is spelt the same way. Such a caller asks `helpers.personKeyOf()`, whose
 * header says which question is whose;
 * `tests/person_name_resolution.js` lists who may ask this one.
 *
 * @param value - the identity as presented
 * @returns `key`, `name`, `realm` and `form` (as presented), and `unresolved`
 *   for a subject naming nobody
 */
function identityOf(value) {
  log.debug("Entering identityOf().");
  log.debug("Leaving identityOf().");
  return wholeIdentityOf(value, true);
}

/**
 * Splits an identity whose kind the caller knows. Asks the directory about a
 * `urn:uuid:` subject only, so it may be asked once per record of a walk.
 *
 * @param value - the identity as presented
 * @param principal - true only for a Kerberos principal, whose realm comes
 *   off where it is this realm's own
 * @returns what `identityOf()` does
 */
function wholeIdentityOf(value, principal) {
  // A hot path (every token and artifact of a users page): no
  // Entering/Leaving pair.
  const text = String(value == null ? '' : value).trim();
  if (!text) {
    return { key: '', name: '', realm: '', form: '' };
  }
  let rest = text;
  let realm = '';
  if (rest.indexOf(SUBJECT_PREFIX) === 0) {
    rest = rest.slice(SUBJECT_PREFIX.length);
  }
  if (/^urn:uuid:/i.test(rest)) {
    // A sign-out that could not read this holder keeps the subject. Its
    // filing name is not asked for here.
    const inHand = holdersNow && holdersNow.byKey.get(rest);
    if (inHand && inHand.unread) {
      return { key: rest, name: rest, realm: '', form: text };
    }
    const named = (holdersNow && holdersNow.subjects.get(rest.toLowerCase())) ||
      subjectNameOf(rest);
    if (!named) {
      return { key: rest, name: rest, realm: '', form: text,
               unresolved: true };
    }
    // THE NAME THE DIRECTORY HOLDS IS THE KEY, and it is not split again: it
    // is already what `autoCreateUser()` filed the person under, a DN or a
    // DID included.
    return { key: named, name: named, realm: '', form: text };
  }
  // A PERSON'S NAME MAY CONTAIN AN '@' (#3215): an email uid, a federated
  // `<relationship>~<subject>`, another Kerberos realm's principal. Each is a
  // name of its own and stays whole. Only a principal of this realm's own
  // Kerberos realm names the person before the '@'; the LAST '@' splits it,
  // because a principal name may itself contain one and the realm never does.
  // A DN and a DID are never principals (`emailAddress=alice@example.com`,
  // and DID_SHAPED above).
  if (principal && !DN_SHAPED.test(rest) && !DID_SHAPED.test(rest)) {
    const local = principalNameOf(rest);
    if (local !== rest) {
      realm = rest.slice(local.length + 1);
      rest = local;
    }
  }
  return { key: rest, name: rest, realm: realm, form: text };
}

// Whose an artifact is: a ticket names a Kerberos principal, and every other
// kind the name or subject the person is filed under.
function artifactIdentityOf(record) {
  // A hot path (every artifact of a users page): no Entering/Leaving pair.
  const ticket = /^Kerberos /.test(String(record.kind || ''));
  const identity = wholeIdentityOf(record.subject, ticket);
  if (ticket) {
    identity.key = heldUnder(identity.key);
  }
  return identity;
}

/**
 * Splits an identity that arrived at a door, for the record of it: the
 * person whose entry answers to the whole name, and otherwise the name.
 *
 * @param info - the act's detail: `presented`, `protocol`, and `principal`
 *   where another protocol carried a Kerberos principal
 * @returns what `identityOf()` does
 */
function presentedIdentityOf(info) {
  log.debug("Entering presentedIdentityOf().");
  const identity = wholeIdentityOf(info.presented, info.principal === true ||
                                   /^Kerberos/.test(info.protocol || ''));
  if (!identity.unresolved) {
    identity.key = personKeyOf(identity.key);
    identity.name = identity.key;
  }
  log.debug("Leaving presentedIdentityOf().");
  return identity;
}

// Just the key, for the many places that only need to ask "is this the same
// person".
/**
 * Returns the key of a presented identity, for asking whether two names are one
 * person.
 *
 * @param value - the identity as presented
 * @returns the key
 */
function identityKeyOf(value) {
  log.debug("Entering identityKeyOf().");
  log.debug("Leaving identityKeyOf().");
  return identityOf(value).key;
}

// ---------------------------------------------------------------------------
// THE KEY OF A RECORD THAT CARRIES A NAME AND A SUBJECT (2026-09-14).
//
// A token record, a session and a pre-authorized code each keep the NAME the
// person had when it was made and — for a person — their `urn:uuid:` subject.
// Filed by the name, a rename split one person into two rows: everything made
// before it under the old name, which no longer names anybody, and everything
// after under the new one. The subject names the ENTRY, so where it resolves
// it decides; a subject naming nobody (the entry is gone) and a record with
// none fall back to the name, which is all such a record ever had.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// THE PEOPLE A SIGN-OUT IS ABOUT, while it runs (`ldap_server.js`'s
// `holderNamed()` makes them). A record is filed by its subject, and by the
// name it was made under where that says nobody: a deleted person's no longer
// does, and a person may have been known by a name that is not the one they are
// filed under. Inside `withHolders()` both are theirs. It lasts for one
// synchronous call, so nothing else is read by it.
// ---------------------------------------------------------------------------
let holdersNow = null;

/**
 * Runs `fn` with what people hold filed under them whatever name of theirs a
 * record carries, and after their entry is gone.
 *
 * @param holders - `{ key, uuids, names }` for each person
 * @param fn - the synchronous work
 * @returns what `fn` returns
 */
function withHolders(holders, fn) {
  log.debug("Entering withHolders(). " + (holders || []).length + ".");
  const outer = holdersNow;
  const now = { subjects: new Map(), names: new Map(), byKey: new Map() };
  (holders || []).forEach(function (holder) {
    if (!holder || !holder.key) {
      return;
    }
    const same = now.byKey.get(holder.key);
    now.byKey.set(holder.key, same
      ? { key: holder.key, uuids: same.uuids.concat(holder.uuids),
          names: same.names.concat(holder.names) } : holder);
    (holder.uuids || []).forEach(function (uuid) {
      now.subjects.set('urn:uuid:' + String(uuid).toLowerCase(), holder.key);
    });
    (holder.names || []).forEach(function (name) {
      now.names.set(String(name).toLowerCase(), holder.key);
    });
  });
  holdersNow = now;
  try {
    const out = fn();
    log.debug("Leaving withHolders().");
    return out;
  } catch (e) {
    // The caller's unread path. Said here, then raised again.
    log.debug("Caught in withHolders(): " + ((e && e.message) || e));
    log.debug("Leaving withHolders().");
    throw e;
  } finally {
    holdersNow = outer;
  }
}

/**
 * Returns the person a sign-out in progress files under a key.
 *
 * @param key - the identity key
 * @returns `{ key, uuids, names }`, or null
 */
function holderInHand(key) {
  log.debug("Entering holderInHand().");
  log.debug("Leaving holderInHand().");
  return (holdersNow && holdersNow.byKey.get(String(key || ''))) || null;
}

// The key a PERSON's name is filed under: theirs, where a sign-out is about
// whoever has it.
function heldUnder(key) {
  // A hot path (once per record of a walk): no Entering/Leaving pair.
  return (holdersNow && holdersNow.names.get(key.toLowerCase())) || key;
}

/**
 * Returns the key of a record that carries a name and a subject: the subject's
 * when it resolves, else the name's.
 *
 * @param username - the name the record was made under
 * @param sub - the person's subject, if any
 * @returns the key
 */
function holderKeyOf(username, sub) {
  log.debug("Entering holderKeyOf().");
  const subject = String(sub || '');
  if (/^urn:uuid:/i.test(subject)) {
    const identity = wholeIdentityOf(subject);
    if (identity.key && !identity.unresolved) {
      log.debug("Leaving holderKeyOf(). By subject.");
      return identity.key;
    }
  }
  log.debug("Leaving holderKeyOf(). By name.");
  // With no username the subject may be an application's, and is itself.
  return username ? heldUnder(wholeIdentityOf(username).key)
    : wholeIdentityOf(subject).key;
}

/**
 * Returns the key of the person a token record is about: the register's own
 * word (`person`) where the token's `sub` is one only its client is told.
 *
 * @param record - the token record
 * @returns the key
 */
function holderOfRecord(record) {
  // A hot path (once per token read): no Entering/Leaving pair.
  return holderKeyOf(record.username, record.person || record.sub);
}

/**
 * Returns the username a token record is about: its own, or the name of the
 * person the register says it is about.
 *
 * @param record - the token record
 * @returns the username, or ''
 */
function personNameOf(record) {
  log.debug("Entering personNameOf().");
  log.debug("Leaving personNameOf().");
  return String(record.username ||
                (record.person ? nameForSubject(record.person) : '') || '');
}

// ---------------------------------------------------------------------------
// A RENAMED PERSON KEEPS THEIR ROW (2026-09-14). The register is keyed by the
// name, so `ldap_server.js`'s rename moves the record from the old key to the
// new one, merged into a row the new name may already have. Called by the
// directory's modifyDN handler for a person entry, and a no-op for anything
// this register never saw.
// ---------------------------------------------------------------------------
/**
 * Moves a renamed person's record to the new name, merged into any row the new
 * name has; called by the directory's modifyDN.
 *
 * @param from - the old name
 * @param to - the new name
 * @returns true when something was moved or nothing needed to be
 */
function renameIdentity(from, to) {
  log.debug("Entering renameIdentity().");
  // Whatever the register holds: the subject now names somebody else (#790).
  subjectNamesGeneration++;
  const oldKey = wholeIdentityOf(from).key;
  const newKey = wholeIdentityOf(to).key;
  const moved = oldKey && newKey && oldKey !== newKey ? users.get(oldKey)
                                                      : null;
  if (!moved) {
    log.debug("Leaving renameIdentity(). Nothing to move.");
    return false;
  }
  const existing = users.get(newKey);
  users.delete(oldKey);
  if (!existing) {
    moved.key = newKey;
    moved.name = newKey;
    users.set(newKey, moved);
    log.debug("Leaving renameIdentity(). Moved.");
    return true;
  }
  foldUserRecord(existing, moved);
  users.set(newKey, existing);
  log.debug("Leaving renameIdentity(). Merged.");
  return true;
}

// ---------------------------------------------------------------------------
// A DELETED PERSON'S ROW GOES WITH THEM (2026-11-16, rcbj's rule on #1612: a
// person deleted and made again under the same name inherits nothing). Both
// stores are keyed by the NAME, so /admin/users drew the new person's row
// with the deleted one's sign-ins, counts and first-seen time. Called by the
// directory's one person delete (`removePersonEntry()`); never by a
// re-homing, and a rename moves the row instead (renameIdentity()).
//
// One key each, blind: a delete of a key this process does not hold is
// still written (`realms.map()`'s delete). WHAT IT CANNOT REACH: another
// process's own row of `admin_stats.users` (`merge: 'own'`, one row per
// origin, `persistence/CLAUDE.md`), which only that process writes. Those
// rows are display only — what the console counts, never a decision — and
// they are what an earlier start or another node saw of the deleted
// person, until their own retention ends them.
// ---------------------------------------------------------------------------
/**
 * Forgets a deleted person's register row and token-holder row.
 *
 * @param username - the deleted person's name
 * @returns true when either was held
 */
function forgetIdentity(username) {
  log.debug("Entering forgetIdentity().");
  // The deleted person's subject now names nobody (#790).
  subjectNamesGeneration++;
  const key = wholeIdentityOf(username).key;
  if (!key) {
    log.debug("Leaving forgetIdentity(). Nobody named.");
    return false;
  }
  const held = users.delete(key);
  const holder = tokenHolders.delete(key);
  log.debug("Leaving forgetIdentity(). " + (held || holder));
  return !!(held || holder);
}

// ---------------------------------------------------------------------------
// ONE RECORD FOLDED INTO ANOTHER — a rename's two rows, and the fan-in below.
//
// Counts are SUMMED, first and last seen are the earliest and latest, the
// events are merged in time order and trimmed to MAX_EVENTS_PER_USER, and
// `isClient` is true if either side says so. A protocol family is folded
// member by member: until 2026-09-19 a rename kept the survivor's family
// object whole and dropped the moved side's count for any family both held.
//
// `knownBy` survives only when BOTH sides carry it: a record without it got
// here by authenticating, and one authentication anywhere makes the merged
// row an authenticated one.
// ---------------------------------------------------------------------------
function foldUserRecord(into, from) {
  log.debug("Entering foldUserRecord().");
  ['forms', 'realms'].forEach(function (member) {
    into[member] = into[member] || {};
    Object.keys((from && from[member]) || {}).forEach(function (name) {
      into[member][name] = (into[member][name] || 0) +
                           (Number(from[member][name]) || 0);
    });
  });
  into.protocols = into.protocols || {};
  Object.keys((from && from.protocols) || {}).forEach(function (name) {
    const theirs = from.protocols[name] || {};
    const mine = into.protocols[name];
    if (!mine) {
      into.protocols[name] = {
        protocol: theirs.protocol || name, count: Number(theirs.count) || 0,
        methods: Object.assign({}, theirs.methods || {}),
        firstAt: Number(theirs.firstAt) || 0,
        lastAt: Number(theirs.lastAt) || 0
      };
      return;
    }
    mine.count = (Number(mine.count) || 0) + (Number(theirs.count) || 0);
    mine.methods = mine.methods || {};
    Object.keys(theirs.methods || {}).forEach(function (method) {
      mine.methods[method] = (mine.methods[method] || 0) +
                             (Number(theirs.methods[method]) || 0);
    });
    const firsts = [mine.firstAt, theirs.firstAt].map(Number)
      .filter(function (at) { return at > 0; });
    mine.firstAt = firsts.length ? Math.min.apply(null, firsts) : 0;
    mine.lastAt = Math.max(Number(mine.lastAt) || 0,
                           Number(theirs.lastAt) || 0);
  });
  into.authentications = (Number(into.authentications) || 0) +
                         (Number(from.authentications) || 0);
  const firsts = [into.firstAt, from.firstAt].map(Number)
    .filter(function (at) { return at > 0; });
  into.firstAt = firsts.length ? Math.min.apply(null, firsts) : 0;
  into.lastAt = Math.max(Number(into.lastAt) || 0, Number(from.lastAt) || 0);
  into.events = (into.events || []).concat(from.events || [])
    .sort(function (a, b) { return (a.at || 0) - (b.at || 0); });
  into.eventsForgotten = (Number(into.eventsForgotten) || 0) +
                         (Number(from.eventsForgotten) || 0);
  while (into.events.length > MAX_EVENTS_PER_USER) {
    into.events.shift();
    into.eventsForgotten++;
  }
  into.isClient = !!(into.isClient || from.isClient);
  if (!(into.knownBy && from.knownBy)) {
    delete into.knownBy;
  }
  log.debug("Leaving foldUserRecord().");
  return into;
}

// A copy of a record that shares nothing with it, so a fold into the copy
// cannot edit the register or another process's contribution.
function copyOfUserRecord(record) {
  log.debug("Entering copyOfUserRecord().");
  const copy = { key: record.key, name: record.name, forms: {}, realms: {},
                 protocols: {}, events: [], eventsForgotten: 0,
                 authentications: 0, firstAt: 0, lastAt: 0,
                 isClient: false, knownBy: record.knownBy };
  foldUserRecord(copy, record);
  if (record.knownBy) {
    copy.knownBy = record.knownBy;
  }
  log.debug("Leaving copyOfUserRecord().");
  return copy;
}

// ---------------------------------------------------------------------------
// EVERY PROCESS'S RECORDS, NOT ONLY THIS ONE'S (2026-09-19).
//
// `users` is `merge: 'own'`: each process writes the authentications IT saw,
// and what another process wrote — another node, a request worker, or THIS
// node before its last restart, which comes back under an origin that is no
// longer its own — is held by `persistence_replication.js` as a contribution
// (persistence_minted.js's restore() argues why). `nums`, `calls` and
// `artifacts` were fanned in where they are reported; this register was not,
// so after a redeploy of the three-node testidp cluster `/admin/users` held
// ONE authenticated row out of 423 and every client_credentials client showed
// as a person with no directory entry — its `isClient` was on a row nobody
// read. Keyed by identity key, in the ambient realm, as copies.
// ---------------------------------------------------------------------------
//
// `onlyKey` (#352) keeps one identity's record and copies nobody else's —
// `userRow()`'s question, which built every copy to keep one. The fold is the
// same fold, so the record it keeps is the one the whole map would have held.
function everyUserRecord(onlyKey) {
  log.debug("Entering everyUserRecord().");
  const merged = new Map();
  const wanted = onlyKey === undefined ? null : String(onlyKey);
  // ON DEMAND (#1001): one person's rows — this process's and every other
  // origin's — come from the index, and nothing is fanned in to memory; the
  // whole register is what this process holds.
  if (users.onDemandLive()) {
    if (wanted === null) {
      users.forEach(function (record) {
        merged.set(record.key, copyOfUserRecord(record));
      });
      log.debug("Leaving everyUserRecord(). " + merged.size +
                " held record(s).");
      return merged;
    }
    // The users page read its shown rows' entries together, off the event
    // loop (`userRowsOfAsync()`); a request path asks the bridge.
    const entries = preloadedUserEntries && preloadedUserEntries.has(wanted)
      ? preloadedUserEntries.get(wanted) : users.lookupEntries(wanted);
    entries.forEach(function (entry) {
      const value = entry.value;
      if (!value || typeof value !== 'object') {
        return;
      }
      const theirs = Object.assign({}, value, { key: wanted,
                                                name: value.name || wanted });
      const mine = merged.get(wanted);
      if (mine) {
        foldUserRecord(mine, theirs);
      } else {
        merged.set(wanted, copyOfUserRecord(theirs));
      }
    });
    log.debug("Leaving everyUserRecord(). " + merged.size +
              " record(s) from the index.");
    return merged;
  }
  users.forEach(function (record) {
    if (wanted !== null && record.key !== wanted) {
      return;
    }
    merged.set(record.key, copyOfUserRecord(record));
  });
  replication.remoteKeys('admin_stats.users').forEach(function (key) {
    replication.remoteRows('admin_stats.users', undefined, key)
      .forEach(function (value) {
        if (!value || typeof value !== 'object') {
          return;
        }
        if (wanted !== null && (value.key || key) !== wanted) {
          return;
        }
        const theirs = Object.assign({}, value, { key: value.key || key,
                                                  name: value.name || key });
        const mine = merged.get(theirs.key);
        if (mine) {
          foldUserRecord(mine, theirs);
        } else {
          merged.set(theirs.key, copyOfUserRecord(theirs));
        }
      });
  });
  log.debug("Leaving everyUserRecord(). " + merged.size + " record(s).");
  return merged;
}

// ---------------------------------------------------------------------------
// The one hook ldap_server.js needs, and the reason it is a hook rather than a
// require.
//
// The embedded LDAP directory grows an entry for every person who authenticates
// to this service, through any of the protocol families —
// recordAuthentication() below is the single funnel all of them already go
// through at the moment the credential is ACCEPTED, so one observer here is one
// place and not one per family.
//
// But ldap_server.js requires THIS file (it needs identityOf's normalisation,
// so that `alice`, `urn:uuid:<entryUUID>` and `alice@REALM` seed one entry and
// not three), so this file cannot require it back: a cycle in node hands back a
// half-initialised module whose exports are undefined, and the symptom arrives
// later as something that is not a function. So the direction is inverted, the
// same way helpers.js's setJwtRecorder is — this file offers a slot, and
// ldap_server.js installs itself in it at ITS require time.
//
// The observer is called for its side effect only and its return value is
// ignored: a directory must never be able to stop an authentication being
// recorded, still less to fail the authentication itself.
// ---------------------------------------------------------------------------
let userObserver = null;

/**
 * Installs the observer told of every identity event (authentication, issuance,
 * enrolment, credential status); filled by the directory.
 *
 * @param fn - the observer, called for its side effect only
 */
function setUserObserver(fn) {
  log.debug("Entering setUserObserver().");
  userObserver = fn;
  log.debug("A user observer was installed; every identity that " +
            "authenticates will now be offered to it.");
  log.debug("Leaving setUserObserver().");
}

function userRecord(identity) {
  log.debug("Entering userRecord().");
  let record = users.get(identity.key);
  if (record) {
    log.debug("Leaving userRecord().");
    return record;
  }
  // ON DEMAND (#1001) the cache evicts and deletes nothing: the record is
  // in the store and comes back when asked for. The eviction below is the
  // held-whole register's, memory mode's and development's.
  if (!users.onDemandLive() && users.size >= MAX_USERS) {
    // Map iterates in insertion order, so the first key is the least recently
    // FIRST SEEN — not the least recently active. Chosen because it needs no
    // sweep and because a registry of 2,000 distinct usernames on a mock is
    // already a load generator rather than a person, and the page says how many
    // went.
    const oldest = users.keys().next().value;
    users.delete(oldest);
    nums.usersForgotten++;
  }
  record = {
    key: identity.key, name: identity.name,
    forms: {}, realms: {}, protocols: {},
    events: [], eventsForgotten: 0,
    authentications: 0, firstAt: 0, lastAt: 0,
    // Set by the one call site that knows it is not a person; see the note
    // above.
    isClient: false
  };
  users.set(identity.key, record);
  log.debug("Leaving userRecord().");
  return record;
}

// ---------------------------------------------------------------------------
// AN EDIT IN PLACE REACHES THE JOURNAL ONLY IF THE KEY IS SET AGAIN (#999,
// 2026-10-27).
//
// `users` is `realms.map({ persist })`, and that facade journals a `set()`, a
// `delete()` and a `clear()` — nothing else. A record here is MUTATED where it
// stands: `recordAuthentication()` increments `authentications`, pushes the
// event, moves `lastAt` and bumps the protocol and method counts, and
// `noteKnownIdentity()` writes `knownBy`. Until #999 the only `set()` was the
// one in `userRecord()` at creation, so the row the store held was the record
// as it stood at the first flush after that — one authentication — and it was
// never rewritten. On 8081 (product, postgres, two request workers) an account
// with sixty-two accepted credentials read `authentications: 1` with
// `firstAt === lastAt`, twelve days old; the audit rows' `authenticationsSoFar`
// climbed within each worker's life and read 2 again after every restart,
// because the restart restored the frozen row, and the OTHER worker read the
// same frozen row through the fan-in (`everyUserRecord()`). `sts_changes` held
// six rows for this store in two days, all creations. Development mode on the
// memory store never restarts and never persists, which is why #672's tests
// passed while the deployed portal still said 1.
//
// This is persistence/CLAUDE.md's mutable-row rule, which `ssf/caep.ts` and
// `ssf/risc.ts` answer with a `touch()`: re-set the key after the edit, so the
// journal names it and the next flush writes the record as it NOW stands. One
// call per sign-in rather than one per field, because the flush reads the
// value when it takes the journal and every edit above has happened by then.
// The cost is one `minted-own` change row per sign-in — a row the read barrier
// never waits on (persistence_postgres.js, *What a reader actually has to
// wait for*) and that #618 phase 2's accounting already prices; what it buys
// is a count that survives a restart and reaches the other workers.
//
// The eviction past `MAX_USERS` is unchanged: a record evicted and made again
// starts at one, and the row written then says so.
// ---------------------------------------------------------------------------
function touchUserRecord(record) {
  log.debug("Entering touchUserRecord().");
  users.set(record.key, record);
  log.debug("Leaving touchUserRecord().");
}

// ---------------------------------------------------------------------------
// SOMEBODY WHO EXISTS AND HAS NOT AUTHENTICATED HERE, ADDED 2026-08-27 FOR
// PERSISTENCE, AND THE DISTINCTION IT DRAWS IS THE WHOLE POINT OF IT.
//
// Until the directory could be written down, everybody in this register got
// here by authenticating, and `/admin/users` could say "these are the people
// this service knows" and "these are the people who signed in" with one list.
// A RESTORED DIRECTORY BREAKS THAT. Its people exist — they are entries, they
// are searchable over 389, SCIM will read them, a token issued to them carries
// their attributes — and not one of them has authenticated in THIS process.
//
// The bug this fixes was found by restarting: the directory came back with
// twenty entries and `/admin/users` reported `known: 0`, because that page has
// never read the directory. It reads THIS register. So a restore has to fill
// it, and the sentence it fills it with has to be the true one:
//
//   `authentications: 0`, `restored: true`, and `authenticated` FALSE on the
//   row — which is what keeps `authenticatedHere` counting sign-ins rather
//   than people.
//
// **THE COUNTS ARE DELIBERATELY NOT RESTORED**, and that is not an omission to
// be tidied up later. How many times somebody signed in, when they first did,
// which protocols they used and every event in their drill-down are STATISTICS
// about a process, and this service's statistics have always been per process —
// `/admin/metrics` starts at zero on every start and is documented as doing so.
// What persists is what somebody typed; what resets is what this process
// counted. Restoring the counts would make `/admin/metrics` disagree with
// `/admin/users` about how many authentications this process has seen.
//
// **AND SINCE #613 (2026-10-13) THE RESTORE CALLS THIS FOR NOBODY.** Filling
// the register with every restored person was one synchronous pass per
// process, linear in the directory — 16 s of blocked event loop per process
// at 131,546 people — and every note and every eviction past `MAX_USERS` was
// journalled into this minted store, so each start then wrote ~131K rows to
// the store and the change log. `/admin/users` has read the DIRECTORY's
// people itself since #610 (`peopleRows()`), so a restored person is listed
// as `directory` without a record here. What calls this now is a door that
// CREATED somebody, and nothing else. `restored` is still understood: a
// record persisted by an earlier build carries it.
//
// **AND SINCE #618 PHASE 2 (2026-10-14) NOT THE APPLIERS OF ANOTHER
// PROCESS'S CREATE EITHER.** `ldap_server.js`'s `applyEntry()` and
// `forgetEntry()` noted every replicated person here, in every process, so
// one add cost every OTHER process a journalled note and, past `MAX_USERS`,
// a journalled eviction and a `usersForgotten` bump — about four of the 9.7
// change rows each LDAP add wrote on 8081. The creating process's own record
// reaches every other process through the fan-in (`everyUserRecord()`), so
// `knownBy` reads the same whichever process answers, and
// `tests/change_rows_per_add.js` holds the bound.
// ---------------------------------------------------------------------------
/**
 * Adds a person who exists but has not authenticated in this process, such as
 * one restored from the store.
 *
 * @param name - the person's name
 * @param how - `restored`, or anything else for a person created by hand
 * @returns the record, or null for an empty name
 */
function noteKnownIdentity(name, how) {
  log.debug("Entering noteKnownIdentity(). how=" + how);
  const identity = wholeIdentityOf(name);
  if (!identity.key) {
    log.debug("Leaving noteKnownIdentity(). There was no identity in it.");
    return null;
  }
  if (users.has(identity.key)) {
    // Already here, which means they have authenticated — during this process's
    // startup, or just now. **THIS EARLY RETURN IS LOAD-BEARING ON THE
    // AUTHENTICATION PATH**: `recordAuthentication()` builds the record before
    // it calls the user observer, and that observer reaches `createUser()`,
    // which calls this. Without the check, somebody signing in for the first
    // time would be marked as not having signed in. The live record is always
    // the better one and must never be overwritten with a blank.
    log.debug("Leaving noteKnownIdentity(). Already known.");
    return users.get(identity.key);
  }
  const record = userRecord(identity);
  // WHY this record exists without a sign-in behind it: `restored` off a
  // persistent store, `created` because somebody made the person by hand.
  // userRows() reads it and nothing else does.
  record.knownBy = how === 'restored' ? 'restored' : 'created';
  touchUserRecord(record);
  log.debug("Leaving noteKnownIdentity().");
  return record;
}

// A person's sign-in told to the account review index (ASVS 5.0.0 14.2.7),
// when it is loaded: recordAuthentication() below, and the refresh grant and
// a sign-on session used again (`noteActivityForReview`). Never throws.
function noteSignInForReview(username, subject) {
  log.debug("Entering noteSignInForReview().");
  try {
    const loaded = require.cache[require.resolve('./account_review')];
    const review = loaded && loaded.exports;
    if (review && typeof review.noteSignIn === 'function') {
      review.noteActivity(username, subject);
    }
  } catch (e) {
    log.debug("Caught in noteSignInForReview(): " +
              ((e && e.message) || e));
  }
  log.debug("Leaving noteSignInForReview().");
}

// One successful authentication. `detail` says what happened in the vocabulary
// the page prints:
//
//   presented   the identity exactly as it arrived (the key is derived from it)
//   protocol    the family, which is what the page groups by
//   method      how, within that family — "the sign-in screen (password + a
//               security key)", "AS-REQ with PA-ENC-TIMESTAMP", "UsernameToken"
//   sessionId   the browser sign-on session this created or ran on, when there is
//               one. It is what lets the drill-down put tokens under a session.
//   amr/acr, client_id, note, isClient — all optional, all shown where present.
//               amr and acr are also handed to the user observer, which is how
//               the directory comes to know that a sign-in had two factors.
//
// It returns the record so a caller can log what it now knows, and it NEVER
// throws on a missing field: a statistics call that could fail an
// authentication would be the tail wagging the dog, the same rule signJwt()'s
// recorder follows.
/**
 * Records one successful authentication; the funnel every protocol family goes
 * through when a credential is accepted. Never throws.
 *
 * The user observer is told, which is how the directory learns of the person.
 *
 * @param detail - `presented`, `protocol`, `method`, `sessionId`, and
 *   optionally `amr`, `acr`, `client_id`, `application`, `note`, `isClient`
 *   and `sub`
 * @returns the record, or null for an empty identity
 */
// AN ACCEPTED CREDENTIAL IS A FACT (#1590 P1, full run 48882837985): its
// record is written outside the request's unit of work, as the call log's
// and the SCIM monitor's are. Every authenticated request writes this
// person's row, the family's counters and the application's, so two
// requests at once — the console's GET /admin-api/me beside GET
// /admin-api/console on one token, a SCIM client's GET beside its PUT,
// the internal SSF poll beside anybody's sign-in in its realm — each wrote
// on top of the other between two awaits and closed a cycle: one of them
// answered 503 (STS-STORE-0195) for a counter. A request rolled back
// still had its credential accepted, and the row says so.
function recordAuthentication(detail) {
  log.debug("Entering recordAuthentication().");
  log.debug("Leaving recordAuthentication().");
  return writeScope.independent(function () {
    return recordAuthenticationNow(detail);
  });
}

function recordAuthenticationNow(detail) {
  log.debug("Entering recordAuthenticationNow().");
  const info = detail || {};
  log.debug("Entering recordAuthenticationNow(). protocol=" +
            (info.protocol || '?') +
            ", presented=" + (info.presented || '?'));
  const identity = presentedIdentityOf(info);
  if (!identity.key) {
    log.debug("Leaving recordAuthenticationNow(). There was no identity to " +
              "record.");
    log.debug("Leaving recordAuthenticationNow().");
    return null;
  }
  // A LIVE PSEUDONYM IS THIS PERSON (#644), one without an '@' and another
  // case of a name included, which `personKeyOf()` answers without asking.
  // ldap_server.js requires this file while it is still loading, so the
  // directory is asked only when it is already loaded. A hit replaces the
  // name with the one the entry is filed under, so a sign-in of an alias
  // does not create a second person and does not issue the alias as the
  // username. A miss leaves the whole name.
  try {
    const resolved = require.resolve('../ldap/ldap_server');
    const loaded = require.cache[resolved];
    const directory = loaded && loaded.exports;
    const presented = String(identity.key || '');
    if (directory && typeof directory.existingUserEntry === 'function' &&
        presented) {
      const hit = directory.existingUserEntry(presented);
      const filed = hit && typeof directory.personNameOf === 'function'
        ? String(directory.personNameOf(hit) || '') : '';
      if (filed) {
        identity.key = filed;
        identity.name = filed;
      }
    }
  } catch (e) {
    // The authentication stands on the whole name. A directory that cannot be
    // asked is the same outcome as a name it does not hold.
    log.debug('Caught in recordAuthenticationNow(): ' +
              ((e && e.message) || e));
  }
  const now = Date.now();
  const record = userRecord(identity);
  record.forms[identity.form] = (record.forms[identity.form] || 0) + 1;
  if (identity.realm) record.realms[identity.realm] =
      (record.realms[identity.realm] || 0) + 1;
  if (info.isClient) record.isClient = true;
  const protocol = String(info.protocol || 'unstated');
  if (!record.protocols[protocol]) {
    record.protocols[protocol] = { protocol: protocol, count: 0, methods: {},
                                   firstAt: now, lastAt: 0 };
  }
  const family = record.protocols[protocol];
  const method = String(info.method || 'unstated');
  // The embedded LDAP directory, if it is loaded. Wrapped for the same reason
  // the JWT recorder is: a throw out here would fail the request that was
  // accepting a credential, which is the tail wagging the dog. It is given the
  // NORMALISED identity rather than `presented`, so that the spellings of one
  // person seed one entry.
  // **THE DIRECTORY IS TOLD FIRST (2026-09-14)**, before the event and the
  // audit row below, where it used to be told last. A person's `sub` is their
  // entry's `entryUUID` now, so the entry an authentication creates has to
  // exist before anything here writes the subject down — and before
  // `authn.startSession()` asks for it. The observer still cannot fail the
  // authentication: it is caught exactly as it was.
  if (userObserver) {
    try {
      userObserver({
        // WHICH OF THE THREE THINGS HAPPENED. The observer used to be offered
        // one kind of event and needed no discriminator; it is now offered
        // three (see noteCertificateIssued() above), and an absent `event` has
        // to keep meaning this one — an older copy of ldap_server.js that does
        // not read the field must go on behaving exactly as it did.
        event: 'authentication',
        key: identity.key, name: identity.name, realm: identity.realm,
        presented: identity.form, protocol: protocol, method: method,
        isClient: record.isClient, sub: info.sub || '',
        // Named by a token nobody verified, and known by nothing else
        // (#3711): an entry made for it says so.
        toldOnly: info.toldOnly === true,
        // HOW they authenticated, in RFC 8176's vocabulary, passed through
        // untouched for the same reason `certificate` is: this file counts and
        // the directory decides what to do about it. It is what lets an entry
        // record that a second factor was used — a WebAuthn ceremony after a
        // password arrives here as ["pwd","hwk"], and the same ceremony used as
        // the PRIMARY credential arrives as ["hwk"] alone, which is one factor
        // and must not be flagged as two. Most families set neither: a Kerberos
        // AS-REQ and a UsernameToken have no amr to state, and an entry with no
        // factors recorded is the honest answer for them rather than a default.
        amr: info.amr || [], acr: info.acr || '',
        // Passed through untouched, and only `tls/tls_server.js` sets it, and
        // only for a leaf this realm issued. The actor is the mapped
        // username; this object is the certificate facts the directory
        // merges onto that person (`certificatePlan()` folds a CN it already
        // holds). An outside certificate is not passed: its subject is a
        // name another authority chose, and filing it seeded an entry.
        // It rides on the observer rather than on a second hook because
        // this is already the funnel, and a second call at the certificate
        // sighting would be a second thing to keep right. Nothing here reads
        // it.
        certificate: info.certificate || null,
        // WHOSE identity this one belongs to, where the caller knows and only
        // where it does. It exists for one shape: a DECENTRALIZED IDENTIFIER,
        // which names nobody by itself, arriving from the Credential Endpoint
        // where the access token has already said who the credential is about.
        // The directory folds such a DID onto that person's entry instead of
        // creating a second one named by a digest of it.
        //
        // NORMALISED like `key` is, and through the same function: the caller
        // has whatever the token carried — `alice` or `urn:uuid:<entryUUID>`
        // — and passing it through raw would link the DID to a person filed
        // under a name nothing else here uses, which is the split this whole
        // funnel exists to prevent.
        //
        // Empty for every other family, and that is not an omission to fill in
        // later: a name-shaped identity IS the person, so a link from it to
        // itself would say nothing.
        linkedTo: info.linkedTo ? personKeyOf(info.linkedTo) : '',
        // WHAT A FOREIGN IDENTITY PROVIDER SAID ABOUT THEM, where a federated
        // sign-in is what brought us here. Only `federation/federation_sp.ts`
        // sets it, and it is passed through UNTOUCHED for exactly the reason
        // `certificate` above is: this file counts, and the directory decides
        // what to do about it. Nothing here reads it.
        //
        // It is a FIELD ON THIS PAYLOAD rather than a fourth `event` or a sixth
        // slot, and that is rule 3e's test applied rather than skipped. A new
        // event would be wrong on its own terms — this IS an authentication,
        // and filing it as something else would take a federated sign-in off
        // /admin/users, which is precisely where somebody looks for one. A new
        // slot would be an indirection bought for nothing: `certificate` and
        // `linkedTo` already established that a family with an extra fact about
        // the identity puts it here, and this is the third.
        //
        // The attributes inside it are ALREADY MAPPED to this directory's own
        // names — federation_map.js owns that vocabulary — so nothing here or
        // in ldap_server.js has to know what a `urn:oid:` name is.
        federation: info.federation || null,
        // THE APPLICATION THE SIGN-IN WAS FOR (#539): an OAuth client_id or a
        // relationship's application, where the door named one. A person
        // this sign-in creates is given the locale policy's language for it.
        application: String(info.application || '')
      });
    } catch (e) {
      log.error(errorCodes.tag('STS-REG-0039') +
                'the user observer threw and was ignored; the authentication ' +
                'itself is unaffected: ' + e.message);
    }
  }
  // The subject, now that the entry exists: the caller's where it gave one, and
  // otherwise the directory's — '' for a client, for somebody the directory
  // declined to create, and in a process with no directory.
  const subject = claimText(info.sub) ||
    (record.isClient ? '' : subjectForName(identity.key));
  // THE LAST SIGN-IN, FOR THE DORMANT ACCOUNT LIST (ASVS 5.0.0 14.2.7):
  // `common/account_review.ts` keeps it per person, at most a write a day.
  // Read out of `require.cache` and never required — it is loaded with the
  // stack, long after this file — so a process without it records nothing
  // there. Never in the way of the authentication.
  if (!record.isClient && subject) {
    noteSignInForReview(identity.key, subject);
  }
  family.count++;
  family.methods[method] = (family.methods[method] || 0) + 1;
  family.lastAt = now;
  record.authentications++;
  record.firstAt = record.firstAt || now;
  record.lastAt = now;
  // WHERE IT CAME FROM (2026-09-19): the caller's `address` where it named
  // one, and otherwise the audit log's ambient source — the same answer the
  // `authentication` row below gets, from one place. '' for an act nobody
  // sent over a socket.
  const address = info.address ? String(info.address) :
    audit.currentAddress();
  record.events.push({
    at: now, protocol: protocol, method: method, presented: identity.form,
    realm: identity.realm || '', sub: subject, address: address,
    client_id: claimText(info.client_id),
    amr: (info.amr || []).join(', '), acr: claimText(info.acr),
    sessionId: claimText(info.sessionId), note: claimText(info.note)
  });
  if (record.events.length > MAX_EVENTS_PER_USER) {
    record.events.shift();
    record.eventsForgotten++;
  }
  // Every edit above happened in place; this is what reaches the store
  // (#999, `touchUserRecord()`).
  touchUserRecord(record);
  // AT info ON THE FIRST AUTHENTICATION AND EVERY HUNDREDTH (2026-09-21),
  // at debug otherwise. It was info on every one, and a SCIM caller
  // authenticates on every request: a bulk load of five thousand people wrote
  // ten thousand of these lines into a CI log already too large to read. A
  // new identity is a state change and the count is the summary; the rest is
  // in the audit log and at debug.
  const authLine = 'admin: ' + identity.key + ' authenticated through ' +
                   protocol + ' (' + method + '). ' +
                   record.authentications + ' time(s) so far; ' +
                   users.size + ' user(s) known.';
  if (record.authentications === 1 || record.authentications % 100 === 0) {
    log.info(authLine);
  } else {
    log.debug(authLine);
  }
  // The audit log's authentication event. Here rather than at every call site
  // for the reason given at the require above, and here rather than at
  // the TOP of this function because the row must mean "a credential was
  // accepted" — an identity that could not be read is not an authentication and
  // gets no row, which is the early return above.
  //
  // audit.audit() cannot throw; see its header. Nothing about recording an
  // authentication may be able to fail one.
  audit.audit({
    action: 'authentication',
    actor: identity.key,
    actorForm: identity.form,
    protocol: protocol,
    channel: 'internal',
    address: address,
    target: info.sessionId || '',
    summary: identity.key + ' authenticated through ' + protocol + ' (' +
             method + ')',
    detail: {
      method: method,
      presented: identity.form,
      realm: identity.realm || '',
      sub: subject,
      client_id: info.client_id || '',
      // THE APPLICATION THE DOOR NAMED (#954), beside client_id. An
      // authorization-code sign-in authenticates in authn, which passes
      // `application` and not `client_id`, so a row without this field does
      // not name the application the person was signing in to. Empty is
      // dropped by detailOf(). It is the twelfth key, which is the cap, so
      // nothing further is added here. It is NOT handed to
      // applications.recordAuthentication() below: that call counts, and
      // the protocols that already know the identifier call seen()
      // themselves. Counting this name as well would count one sign-in twice.
      application: String(info.application || ''),
      amr: (info.amr || []).join(', '),
      acr: info.acr || '',
      sessionId: info.sessionId || '',
      isClient: !!record.isClient,
      authenticationsSoFar: record.authentications,
      note: info.note || ''
    }
  });
  // THE APPLICATION on the other side of this authentication, where the caller
  // named one. A plain require in the ordinary direction rather than a fifth
  // hook (rule 3e): applications.js registers no route and requires only
  // libraries that never require this file (helpers, config, audit, realms,
  // roles, keystore and the like), so nothing about requiring it from here
  // closes a cycle or moves a route, and a slot would cost a reader an
  // indirection for nothing.
  //
  // This covers the grants where a client_id rides on the authentication —
  // client_credentials, the password grant, token exchange. It does NOT cover
  // the authorization code flow, and it cannot: the person is authenticated in
  // authn.js, which knows nothing about OAuth by design, so the client_id is
  // never in scope at this funnel. Those protocols call applications.seen()
  // where their own identifier is accepted; the header of that function says
  // so.
  //
  // Wrapped like the observer below and for the same reason.
  try {
    applications.recordAuthentication({
      client_id: info.client_id || '',
      protocol: protocol,
      sessionId: info.sessionId || '',
      user: identity.key,
      applicationKind: info.applicationKind || '',
      note: info.isClient
        ? 'authenticated as itself (the client IS the identity)'
        : 'a credential was accepted for this application'
    });
  } catch (e) {
    log.error(errorCodes.tag('STS-REG-0041') +
              'the application registry threw and was ignored; the ' +
              'authentication itself stands: ' + e.message);
  }
  log.debug("Leaving recordAuthenticationNow(). " + users.size +
            " user(s) known.");
  log.debug("Leaving recordAuthenticationNow().");
  return record;
}

// ---------------------------------------------------------------------------
// A CREDENTIAL THAT WAS REFUSED (#954).
//
// The acceptance above is "a credential was accepted", and it counts. A
// wrong password, a rate limit and a second factor that did not verify are
// attempts too, and they are not acceptances: recording them there would
// put a refusal on /admin/users as a sign-in and increment the application's
// authentication counter. This writes the audit row and nothing else. No
// user record is created, so a name that has never signed in does not appear
// on /admin/users because somebody guessed at it.
//
// The note is a reason token (`wrong-password`), never the credential. The
// caller is responsible for that; this function copies `note` and does not
// read a password field because it is not given one.
// ---------------------------------------------------------------------------
/**
 * Records that a presented credential was refused. Increments nothing.
 *
 * @param detail - `presented`, `protocol`, `method`, `errorCode`, and
 *   optionally `codedElsewhere`, `client_id`, `application`, `amr`, `acr`, `sessionId`,
 *   `isClient`, `sub`, `note`, `channel` and `address`
 * @returns the audit row, or null when there was no identity
 */
function recordRefusedAuthentication(detail) {
  log.debug("Entering recordRefusedAuthentication().");
  const info = detail || {};
  const identity = presentedIdentityOf(info);
  if (!identity.key) {
    log.debug("Leaving recordRefusedAuthentication(). No identity.");
    return null;
  }
  const protocol = String(info.protocol || 'unstated');
  const method = String(info.method || 'unstated');
  // A lookup, not a create: subjectForName returns '' when the directory
  // holds nobody of this name, and it does not write an entry.
  const subject = info.sub ||
    (info.isClient ? '' : subjectForName(identity.key));
  // An empty address is omitted so the audit row takes the ambient source,
  // the same way an acceptance with no address does.
  const address = info.address ? String(info.address) : '';
  const row = audit.audit({
    action: 'authentication.refused',
    // error-code: none — the caller names the code; this row copies it
    outcome: 'refused',
    // ONE FAILURE, ONE CODED ROW (`tests/protocol/sts_service_accounts.js`'s
    // refusedWith()). A door that already records its refusal's code on a
    // row of its own — the token endpoint, WS-Trust, the KDC, the directory,
    // SPNEGO, /tls/sign-in, each since 2026-11-16 — passes `codedElsewhere`,
    // and this row carries the code in its detail only, so a count of the
    // code's rows does not see one failure twice.
    errorCode: info.codedElsewhere ? '' : (info.errorCode || ''),
    actor: identity.key,
    actorForm: identity.form,
    protocol: protocol,
    channel: info.channel || 'http',
    address: address,
    target: info.sessionId || '',
    summary: identity.key + ' was refused through ' + protocol + ' (' +
             method + ')',
    detail: {
      method: method,
      presented: identity.form,
      realm: identity.realm || '',
      sub: subject,
      client_id: info.client_id || '',
      application: String(info.application || ''),
      amr: Array.isArray(info.amr) ? info.amr.join(', ') :
                                     String(info.amr || ''),
      acr: info.acr || '',
      sessionId: info.sessionId || '',
      isClient: !!info.isClient,
      note: info.note || '',
      code: info.codedElsewhere ? String(info.errorCode || '') : ''
    }
  });
  log.debug("Leaving recordRefusedAuthentication().");
  return row;
}

// ---------------------------------------------------------------------------
// Custom claims.
//
// FIVE sets since 2026-08-26, one per place a claim can be put, because the
// five are genuinely different vocabularies and a single list would have to
// guess:
//
//   access_token   members of the OAuth 2.0 access token's claim set
//   id_token       members of the OIDC ID Token's claim set
//   userinfo       members of the OIDC UserInfo response (Core 5.3.2)
//   saml2          <saml:Attribute Name="..." NameFormat="...">
//   saml11         <saml:Attribute AttributeName="..." AttributeNamespace="...">
//
// ONE STORE, THREE PAGES. The first two are configured on /admin/claims, the
// third on /admin/userinfo-claims and the last two on /admin/saml-attributes,
// and that split is a fact about the CONSOLE rather than about this file:
// setClaimSet() is the one door onto all five, so a set is changed the same way
// and audited the same way whichever page or API operation reached it.
// JWT_CLAIM_SET_IDS, USERINFO_CLAIM_SET_IDS and SAML_CLAIM_SET_IDS below are
// what each page filters by, derived from `kind`.
//
// **THE THIRD IS THE ONE THAT IS NOT ISSUED.** An access token, an ID Token and
// both assertions are minted once and are then signed documents nothing here
// can reach inside. The UserInfo response is BUILT ON EVERY CALL, so a change
// to that set is visible to a client already holding a token — which is the one
// thing on this page that does not carry the "nothing already issued changes"
// warning, and is why it is worth having separately from the ID Token that
// carries the same person's claims.
//
// They are ADDITIVE. A configured claim is added to what the protocol already
// puts in the token; it never replaces one, and the reserved list below is what
// enforces that. The reason is that every reserved name is load-bearing
// somewhere in this service — an `exp` a person could set from a web form would
// produce tokens that fail to verify with no error message pointing back here,
// and a settable `scope` would silently change what UserInfo answers.
// ---------------------------------------------------------------------------
/**
 * The claim names a JWT or UserInfo claim set may not configure, because this
 * service sets them itself.
 */
const RESERVED_JWT_CLAIMS = [
  'iss', 'sub', 'aud', 'exp', 'nbf', 'iat', 'jti', 'typ', 'cnf',
  'scope', 'client_id', 'azp', 'nonce', 'at_hash', 'c_hash', 's_hash',
  'auth_time',
  'amr', 'acr', 'username', 'authorization_details', 'act',
  // OIDC Core 5.5's claims request, as the authorization endpoint understood
  // it. It rides in the access token for the reason `authorization_details`
  // does — the UserInfo endpoint has to know what the client asked for, and a
  // signed token is the one thing that reaches it — so a settable `claims`
  // would let a web form decide what a request asked for. See oauth2.js.
  'claims',
  // draft-ietf-oauth-status-list section 6.1's reference (#432): where a
  // resource server checking an access token on its own reads whether it was
  // revoked. A settable one would point every token at a list somebody chose.
  'status'
];

// WHAT ONLY THIS SERVICE SAYS OF AN AGENT'S TOKEN (#3028): which agent, the
// delegation it acts on with those above it, its execution session, what it
// may do, and who the work began with at another issuer. A token that carries
// one of the first three is decided again as an agent's at every use, so one
// from a claim set would refuse a person's token or describe it as something
// it is not. A name an operator configured before there were agents is left
// off a token when it is minted (`withoutAgentClaims()`) and refused when the
// set is next saved. UserInfo is no token and keeps it. `subject` and `actor`
// are not here: nothing decides on them, and this service's own win.
const AGENT_TOKEN_CLAIMS = [
  'sts_agent', 'relationshipId', 'relationshipAncestors', 'sessionId',
  'situation', 'operations', 'sts_origin',
  // And the clients a token descends from (#3426), which every token is
  // ended by: one from a claim set would say what a token ends with.
  'sts_oc', 'sts_origin_clients'
];

// Several times a token, so no Entering/Leaving pair: the hot-path exception.
// Its callers bracket it.
/**
 * Takes the names only this service states about an agent off configured
 * claims, before the protocol's own are put over them.
 *
 * @param claims - the configured claims; changed in place
 * @returns the same object
 */
function withoutAgentClaims(claims) {
  AGENT_TOKEN_CLAIMS.forEach(function (name) {
    if (Object.prototype.hasOwnProperty.call(claims, name)) {
      log.debug("withoutAgentClaims(): " + name + " is not configurable.");
      delete claims[name];
    }
  });
  return claims;
}

// Names a GNAP access-token JWT sets itself, beside the JWT list (#1250).
// RFC 9635 section 3.2.1 leaves the token opaque to the client; the payload
// a resource server verifies already carries these, and a configured row of
// the same name would be overwritten at the mint or, worse, read as the
// access rights. `username` is already on the JWT list. `uid` is not.
const GNAP_RESERVED_CLAIMS = ['access', 'flags', 'label', 'grant_id'];

// PER TRUST REALM, AND IT WAS NOT UNTIL 2026-08-28.
//
// `realms.obj(factory)` builds one of these per realm, so `CLAIM_SETS[id]` is
// the ambient realm's table and every one of the readers below is unchanged
// and now realm-correct — the shape CLAUDE.md's realm rule 2 asks for: *a
// store becomes per realm at its declaration and nowhere else*.
//
// **IT WAS A PLAIN OBJECT, AND THAT WAS A LEAK RATHER THAN A SIMPLIFICATION.**
// A custom claim added at `/realm/acme/admin/claims` was added to the ONE
// table, so it was carried by every access token this process minted — the
// DEFAULT realm's included, and every other realm's — while each realm's
// console showed it as though it were that realm's own configuration. The
// other half of the same claim set was already per realm
// (`common/claim_attributes.ts` holds the DIRECTORY ATTRIBUTES a set carries),
// so one set disagreed with itself about whether it belonged to a realm.
//
// The LABEL and the KIND are constants and are duplicated into every
// partition, which costs one string per set per realm and keeps the table one
// shape: splitting the metadata from the state would have been two tables to
// keep in step, and the thing that goes wrong with two tables is a set in one
// and not the other.
//
// `CLAIM_SET_IDS` below reads `Object.keys()` off this, which the proxy
// answers from the ambient realm's partition — every partition carries the
// same ids, because they come from this one factory. A row persisted before
// a set existed is merged over the factory (`realms.obj()`'s restore), so
// the new set keeps its empty list rather than disappearing.
function freshClaimSets() {
  log.debug("Entering freshClaimSets().");
  log.debug("Leaving freshClaimSets().");
  return {
    access_token: { label: 'OAuth 2.0 access token', kind: 'jwt', claims: [] },
    id_token: { label: 'OIDC ID Token', kind: 'jwt', claims: [] },
    userinfo: { label: 'OIDC UserInfo response', kind: 'userinfo', claims: [] },
    saml2: { label: 'SAML 2.0 Attribute', kind: 'saml2', claims: [] },
    saml11: { label: 'SAML 1.1 Attribute (WS-Federation)', kind: 'saml11',
              claims: [] },
    // THE SIXTH SET (#493, 2026-10-06): the claims a Kerberos ticket's PAC
    // carries in PAC_CLIENT_CLAIMS_INFO ([MS-PAC] 2.11). Its own `kind`, so it
    // is on none of the three pages above — it is configured under Protocols
    // → Kerberos (`/admin/kerberos/claims`) — and its rows carry a TYPE of
    // the four a PAC claim can have. See KERBEROS PAC CLAIMS below.
    'kerberos-pac': { label: 'Kerberos PAC claims', kind: 'kerberos',
                      claims: [] },
    // THE SEVENTH SET (#1250): the claims a GNAP access-token JWT carries
    // besides the protocol's own. Kind `gnap`, so it is on none of the pages
    // above — an application's GNAP configuration tab draws it
    // (`gnapClaimsAccessToken`) — and `reservedNames()` refuses the JWT list
    // plus `GNAP_RESERVED_CLAIMS`. Groups, roles and the ticked catalogue are
    // not part of it: `configuredJwtClaims()` reads the rows only.
    gnap_access_token: { label: 'GNAP access token', kind: 'gnap',
                         claims: [] }
  };
}

/**
 * The seven custom claim sets, per realm: the access token, ID Token,
 * UserInfo, SAML 2.0, SAML 1.1, Kerberos PAC and GNAP access-token sets.
 */
const CLAIM_SETS = realms.obj(freshClaimSets,
                              { persist: 'admin_stats.claimSets' });

// The prose that used to sit on the members of the literal above, kept because
// it is the reasoning for what is in the table rather than for how it is held:
//
//   `userinfo` IS THE FIFTH SET AND IT IS NOT A JWT SET even though its
//   content is JSON and its signed form is a JWT. `kind` answers one question
//   only: WHICH CONSOLE PAGE AND WHICH /admin-api RESOURCE CARRIES THIS SET.
//   The UserInfo response has a page of its own — /admin/userinfo-claims —
//   because the thing it configures is a different artefact from either token:
//   it is fetched rather than issued, it is re-read on every call so a change
//   is visible without a new sign-in, and OIDC Core 5.4 makes a SCOPE decide
//   half of what is in it, which is true of nothing else on this list. Giving
//   it `kind: 'jwt'` would have put it on /admin/claims automatically, which
//   is exactly the accident JWT_CLAIM_SET_IDS being DERIVED is meant to make
//   impossible in the other direction.
//
//   What it DOES share with a JWT set is the RESERVED LIST — see
//   setClaimSet(), which checks `reservedNames()` rather than `kind === 'jwt'`.
//   A UserInfo response carries `sub` (5.3.2, and a client MUST check it), and
//   when the client registered a `userinfo_signed_response_alg` the whole
//   thing is a JWT carrying `iss` and `aud` as well. Every name on that list is
//   load-bearing in at least one of the two shapes, so the list applies whole.
/**
 * The ids of the seven claim sets.
 */
const CLAIM_SET_IDS = Object.keys(CLAIM_SETS);

// THE FIVE SETS ARE ONE STORE AND THREE CONSOLE PAGES, and these lists are
// what says which page a set is on: /admin/claims configures the two JWT sets,
// /admin/userinfo-claims the UserInfo one and /admin/saml-attributes the two
// SAML ones (the SAML split is 2026-08-24; before that, one page carried all
// four and a reader configuring an assertion had to read past two token sets
// to reach it).
//
// DERIVED FROM `kind` rather than typed out, for the reason NAV is derived from
// SECTIONS in admin-ui/admin.ts: a set added to CLAIM_SETS and forgotten in a
// hand-written list would be a set with a store, an issuance path and no page
// to configure it on, and nothing would fail. `jwt` is the OAuth/OIDC half;
// everything else is an assertion. The STORE did not split and must not — one
// object, one setClaimSet(), one audit row per change, however many pages reach
// it.
/**
 * The ids of the JWT claim sets, configured on /admin/claims.
 */
const JWT_CLAIM_SET_IDS = CLAIM_SET_IDS.filter(function (id) {
  return CLAIM_SETS[id].kind === 'jwt';
});
// THE SAML LIST IS NOW A POSITIVE TEST AND IT HAD TO BECOME ONE. It was
// `kind !== 'jwt'` while there were exactly two kinds, and the day a third
// arrived that spelling would have swept the UserInfo set onto
// /admin/saml-attributes — a set with a page, a store and an issuance path,
// configured on a page about assertions, and nothing anywhere failing. A list
// derived by exclusion is only derived from what exists at the moment it is
// written; this one is derived from what the sets ARE.
/**
 * The ids of the SAML claim sets, configured on /admin/saml-attributes.
 */
const SAML_CLAIM_SET_IDS = CLAIM_SET_IDS.filter(function (id) {
  return CLAIM_SETS[id].kind === 'saml2' || CLAIM_SETS[id].kind === 'saml11';
});
/**
 * The id of the UserInfo claim set, configured on /admin/userinfo-claims.
 */
const USERINFO_CLAIM_SET_IDS = CLAIM_SET_IDS.filter(function (id) {
  return CLAIM_SETS[id].kind === 'userinfo';
});
/**
 * The id of the Kerberos PAC claim set, configured on
 * /admin/kerberos/claims (#493).
 */
const KERBEROS_CLAIM_SET_IDS = CLAIM_SET_IDS.filter(function (id) {
  return CLAIM_SETS[id].kind === 'kerberos';
});

// The default namespace a SAML 1.1 attribute gets when the admin does not name
// one. It is the claim namespace every WS-Federation relying party already
// reads, which makes an attribute configured with just a name arrive somewhere
// useful instead of in a namespace nothing looks in.
const DEFAULT_SAML11_NAMESPACE =
    'http://schemas.xmlsoap.org/ws/2005/05/identity/claims';

// ---------------------------------------------------------------------------
// THE OTHER HALF OF A CLAIM SET, AND WHY IT ARRIVES THROUGH A SLOT.
//
// The claim-set pages offer two things per set: the typed claims below, and a
// SELECTION of LDAP attribute types whose values are read off the person's
// entry under ou=users. The selection and the reading live in
// claim_attributes.js, which cannot be required from here — it requires
// vc_claims.js, vc_claims.js requires THIS file, and the loop would hand back a
// half-initialised module whose exports are undefined. That is the cycle rule 2
// of the architecture exists for, and the symptom arrives later as something
// that is not a function.
//
// So the direction is inverted the same way setUserObserver() above and
// helpers.js's setJwtRecorder() are: this file offers the slot and
// claim_attributes.js fills it at ITS require time. What that buys is the whole
// point of doing it this way — NO ISSUANCE SITE CHANGED. oauth2.js's two calls
// to jwtClaims() and the two assertion builders' calls to samlAttributes() are
// the lines they always were, and the attribute claims arrive through them.
// Four edited call sites would have been four that drift and a fifth added
// later that nobody remembers.
//
// It stays null in a process that never loaded that module, and every set is
// then its typed claims alone — a smaller service, not a broken one.
// ---------------------------------------------------------------------------
let attributeResolver = null;

/**
 * Installs the directory-attribute resolver the claim sets read; filled by
 * `claim_attributes.ts`.
 *
 * @param hooks - `jwtClaims(setId, context)`, `samlAttributes(setId,
 *   context)`, `entryAttributes(context)` (#94) and `selectedAttributes(setId)`
 *   (#498, the Kerberos PAC set's ticked catalogue)
 */
function setAttributeResolver(hooks) {
  log.debug("Entering setAttributeResolver().");
  attributeResolver = hooks || null;
  log.debug("A claim-attribute resolver was installed; the four claim sets " +
            "can now carry LDAP attributes read from the directory.");
  log.debug("Leaving setAttributeResolver().");
}

// Both wrapped, and for the reason the user observer is wrapped: a directory
// this service consults must never be able to fail the issuance it was
// consulted during. A token missing a configured claim is a bug somebody can
// see and diagnose; a token endpoint returning 500 because an entry was
// mid-write is a bug that looks like the token endpoint.
//
// Neither has an entering/leaving pair, deliberately: each runs once per token
// inside jwtClaims() or samlAttributes(), whose own pair already brackets it,
// and claim_attributes.js logs what it did on the other side of the call. Three
// pairs around one call would be most of what the log said about issuing a
// token.
function resolvedJwtClaims(id, context) {
  if (!attributeResolver || typeof attributeResolver.jwtClaims !== 'function') {
    return {};
  }
  try {
    return attributeResolver.jwtClaims(id, context) || {};
  } catch (e) {
    log.error(errorCodes.tag('STS-REG-0042') +
              'the claim-attribute resolver threw and was ignored; the token ' +
              'is issued without its attribute claims: ' + e.message);
    return {};
  }
}

// ---------------------------------------------------------------------------
// ATTRIBUTE CLAIMS (#94): a claim-set row whose value is a directory
// attribute of the person the artifact is about. The entry is read through
// the same resolver slot the catalogue's attributes are (`entryAttributes`,
// filled by `claim_attributes.ts`), once per artifact and only when the set
// has such a row, and wrapped for resolvedJwtClaims()'s reason: a directory
// that throws costs the claims and never the issuance.
//
// **ONLY THE DIRECTORY.** No persona is invented for an attribute claim in
// either mode: an attribute the entry lacks is a row that adds nothing, and
// a lower layer (the catalogue's claim of the same name, the groups or roles
// claim) still answers under that name if it has a value.
// ---------------------------------------------------------------------------
function resolvedEntryAttributes(context) {
  log.debug("Entering resolvedEntryAttributes().");
  if (!attributeResolver ||
      typeof attributeResolver.entryAttributes !== 'function') {
    log.debug("Leaving resolvedEntryAttributes(). No resolver.");
    return null;
  }
  try {
    log.debug("Leaving resolvedEntryAttributes().");
    return attributeResolver.entryAttributes(context) || null;
  } catch (e) {
    log.error(errorCodes.tag('STS-REG-0042') +
              'the claim-attribute resolver threw reading the entry and was ' +
              'ignored; the artifact is issued without its attribute ' +
              'claims: ' + e.message);
    log.debug("Leaving resolvedEntryAttributes().");
    return null;
  }
}

// An attribute's values off an entry, as text, empty ones dropped. The entry
// is keyed lower-cased (`vc_claims.entryAttributes()`).
function attributeValuesOf(entry, attribute) {
  log.debug("Entering attributeValuesOf(). " + attribute);
  const held = entry ? entry[String(attribute).toLowerCase()] : null;
  log.debug("Leaving attributeValuesOf().");
  return (Array.isArray(held) ? held : (held == null ? [] : [held]))
    .map(function (one) { return String(one); })
    .filter(function (one) { return one !== ''; });
}

// One value as the row's JSON type; null for a value that is not one (it is
// left out rather than sent as the wrong type). Called once per value while a
// token is built, so no Entering/Leaving pair — the hot-path exception.
function typedAttributeValue(value, type) {
  if (type === 'number') {
    const n = Number(value);
    return value.trim() !== '' && isFinite(n) ? n : null;
  }
  if (type === 'boolean') {
    const lower = value.trim().toLowerCase();
    return lower === 'true' ? true : (lower === 'false' ? false : null);
  }
  if (type === 'json') {
    try {
      return JSON.parse(value);
    } catch (e) {
      log.debug("Caught in typedAttributeValue(): " +
                ((e && e.message) || e));
      // Not JSON: left out, as a number that is not one is.
      return null;
    }
  }
  return value;
}

// A JWT attribute claim's value: every value typed (`multi`), or the first,
// or undefined when the entry has none.
function jwtAttributeClaimValue(entry, claim) {
  log.debug("Entering jwtAttributeClaimValue(). " + claim.name);
  const typed = attributeValuesOf(entry, claim.attribute)
    .map(function (one) {
      return typedAttributeValue(one, claim.type || 'string');
    }).filter(function (one) {
      return one !== null;
    });
  if (!typed.length) {
    log.debug("Leaving jwtAttributeClaimValue(). No value.");
    return undefined;
  }
  log.debug("Leaving jwtAttributeClaimValue().");
  return claim.multi ? typed : typed[0];
}

// Every attribute claim row in the ambient realm's claim sets (#94), for CAEP:
// a directory write that moves one of these attributes moves the claim, as a
// catalogue attribute's write does. One row per claim name and attribute.
/**
 * Lists the attribute claims of every claim set in the ambient realm.
 *
 * @returns `[{ name, attribute, multi, type }]`, one per claim name and
 *   attribute
 */
function attributeClaimRows() {
  log.debug("Entering attributeClaimRows().");
  const out = [];
  const seen = new Set();
  CLAIM_SET_IDS.forEach(function (id) {
    claimSet(id).forEach(function (claim) {
      const key = claim.name + '\n' + String(claim.attribute || '');
      if (claim.attribute && !seen.has(key)) {
        seen.add(key);
        out.push({ name: claim.name, attribute: claim.attribute,
                   multi: !!claim.multi, type: claim.type || 'string' });
      }
    });
  });
  log.debug("Leaving attributeClaimRows(). " + out.length + " row(s).");
  return out;
}

function resolvedSamlAttributes(id, context) {
  log.debug("Entering resolvedSamlAttributes().");
  if (!attributeResolver ||
      typeof attributeResolver.samlAttributes !== 'function') {
    log.debug("Leaving resolvedSamlAttributes().");
    return [];
  }
  try {
    log.debug("Leaving resolvedSamlAttributes().");
    return attributeResolver.samlAttributes(id, context) || [];
  } catch (e) {
    log.error(errorCodes.tag('STS-REG-0042') +
              'the claim-attribute resolver threw and was ignored; the ' +
              'assertion is issued without its attribute claims: ' + e.message);
    log.debug("Leaving resolvedSamlAttributes().");
    return [];
  }
}

// ---------------------------------------------------------------------------
// A SECOND SLOT, AND WHY IT IS NOT A FIFTH HOOK ADDED BY ANALOGY.
//
// CLAUDE.md rule 3e says the hooks on this file are different problems rather
// than a pattern, and that another must not be added by analogy. The test it
// gives is the one that matters — a slot is what you reach
// for when a require would CLOSE A CYCLE or MOVE A ROUTE — and this one fails
// both ways round, which is why it is here:
//
//   * group_claims.js requires THIS file (for the claim-set ids, the reserved
//     names and identityKeyOf()), so a require in the other direction closes a
//     loop and hands back a half-initialised module.
//   * what it needs is the DIRECTORY's group membership, and only
//     ldap_server.js can answer that — required late in
//     `common/protocol_stack.ts` (21), so any require reaching it drags every
//     /ldap route to the front of the express router that
//     /admin/sts-metadata is built by walking.
//
// What it buys is the same thing the attribute resolver above buys: NO
// ISSUANCE SITE CHANGED. oauth2.js's calls to jwtClaims() and the two assertion
// builders' calls to samlAttributes() are the lines they always were.
//
// It stays null in a process that never loaded that module, and every set is
// then its typed claims and its directory attributes alone — a smaller service,
// not a broken one.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// THE ROLES CLAIM, AND WHY IT IS A PLAIN REQUIRE WHERE THE GROUPS CLAIM NEEDED
// A SLOT.
//
// CLAUDE.md rule 3e says the hooks on this file are different problems rather
// than a pattern, that another must not be added by analogy, and that the
// group resolver is the one to check a new proposal
// against — it was added only after showing a require failed BOTH ways round.
//
// THE ROLES CLAIM FAILS NEITHER, so it does not get a slot:
//
//   * `common/roles.js` is a LEAF. It requires `helpers`, `config` and the
//     error-code table and nothing else in this repository, so requiring it
//     here cannot close a cycle — which is the whole of why `group_claims.js`
//     could not be required this way round: that file requires THIS one.
//   * It registers no route, so requiring it moves nothing in the router.
//
// The DIRECTORY still arrives at that module through a slot of its own that
// `ldap_server.js` fills, for the reason it always does — only that module can
// answer what is in `ou=roles`, and it is required late in the protocol stack.
//
// So the rule is honoured by doing the ordinary thing where the ordinary thing
// works, which is what the rule actually asks for. `audit.js` is required here
// the same way and for the same reason.
const roles = require('./roles');

let groupResolver = null;

/**
 * Installs the group-claim resolver the claim sets read; filled by
 * `group_claims.ts`.
 *
 * @param hooks - the resolver's functions
 */
function setGroupResolver(hooks) {
  log.debug("Entering setGroupResolver().");
  groupResolver = hooks || null;
  log.debug("A group-claim resolver was installed; tokens and assertions can " +
            "now carry the directory groups their subject is a member of.");
  log.debug("Leaving setGroupResolver().");
}

// Wrapped for the reason the two above are wrapped: a directory this service
// consults must never be able to fail the issuance it was consulted during.
function resolvedGroupClaims(id, context) {
  log.debug("Entering resolvedGroupClaims().");
  if (!groupResolver || typeof groupResolver.jwtClaims !== 'function') {
    log.debug("Leaving resolvedGroupClaims().");
    return {};
  }
  try {
    log.debug("Leaving resolvedGroupClaims().");
    return groupResolver.jwtClaims(id, context) || {};
  } catch (e) {
    log.error(errorCodes.tag('STS-REG-0043') +
              'the group-claim resolver threw and was ignored; the token is ' +
              'issued without its groups claim: ' + e.message);
    log.debug("Leaving resolvedGroupClaims().");
    return {};
  }
}

// The groups claim's cap (#2247), wrapped for the same reason: a resolver
// that throws leaves the token as the layers built it.
function groupOverage(id, context, out, fromGroups) {
  log.debug("Entering groupOverage().");
  if (!groupResolver || typeof groupResolver.overage !== 'function') {
    log.debug("Leaving groupOverage().");
    return;
  }
  try {
    groupResolver.overage(id, context, out, fromGroups);
  } catch (e) {
    log.error(errorCodes.tag('STS-REG-0043') +
              'the group-claim resolver threw while applying ' +
              'groups.claimMaxBytes and was ignored; the token carries the ' +
              'claim as the layers built it: ' + e.message);
  }
  log.debug("Leaving groupOverage().");
}

// The roles claim, wrapped for the reason every other directory read during an
// issuance is wrapped: a register this service consults must never be able to
// fail the issuance it was consulted during. `roles.js` already swallows its
// own store errors; this is the second net, and it costs nothing.
//
// **WHO THE CLAIM IS ABOUT is the subject of the token**, and where there is no
// person — a client_credentials grant — that is the CLIENT, which is exactly
// the case the role register exists to be able to answer. `authenticated` is
// true here because a token is being minted: whatever door this came through
// let them through it.
// THE APPLICATIONS A TOKEN OR ASSERTION IS FOR (#310): each audience value
// resolved to the registry entry it names — an identifier, a client_id, an
// oauthAudience, a permission base URI, or an AppliesTo / SAML entityID. A
// token for application X carries the roles that belong to X (and every
// realm-wide role), and never another application's (rcbj's decision 3). An
// ID Token's audience is its client; an access token's is its resource, and
// its default audience — this service — is no application at all, so it
// carries realm-wide roles alone.
function claimApplicationsOf(ctx) {
  log.debug("Entering claimApplicationsOf().");
  const out = [];
  // The application a caller resolved (#483), ahead of the audience values.
  if (ctx.application) {
    out.push(String(ctx.application));
  }
  String(ctx.audience || '').split(/\s+/).filter(Boolean)
    .forEach(function (value) {
      let found = null;
      try {
        // A client_id names the entry that answers for it (#3426), and any
        // other audience the entry of that identifier.
        found = (ctx.client_id ? applications.clientOf(value)
                               : applications.get(value)) ||
                applications.forClientId(value) ||
                applications.forAudience(value) ||
                applications.forPermissionBase(value) ||
                applications.forAppliesTo(value);
      } catch (e) {
        // A registry that cannot be read names no application: the token
        // carries its realm-wide roles, which is what it carried before.
        log.debug("Caught in claimApplicationsOf(): " +
                  ((e && e.message) || e));
        found = null;
      }
      if (found && found.identifier &&
          out.indexOf(found.identifier) < 0) {
        out.push(String(found.identifier));
      }
    });
  log.debug("Leaving claimApplicationsOf(). " + out.join(' '));
  return out;
}

function resolvedRoleClaims(context) {
  log.debug("Entering resolvedRoleClaims().");
  const ctx = context || {};
  const username = String(ctx.username || ctx.subject || '');
  try {
    const forApplications = claimApplicationsOf(ctx);
    // THE SESSION'S CHOSEN DYNAMIC ROLES (#1072) ARE FOR THE APPLICATION THE
    // SIGN-IN WAS FOR, and only for it (rcbj's decision 4): the client an
    // OAuth token is issued to — never the resource an access token is FOR,
    // whose own sign-in may have chosen otherwise — and, with no client,
    // the application the caller resolved or the service provider or
    // relying party the assertion is for, which is where a SAML or
    // WS-Federation sign-in signed in to. `role_permissions.ts`'s
    // narrowScope() asks the same question the same way.
    let client = null;
    try {
      client = ctx.client_id
        ? (applications.clientOf(String(ctx.client_id)) ||
           applications.forClientId(String(ctx.client_id))) : null;
    } catch (e) {
      log.debug("Caught in resolvedRoleClaims(): " + ((e && e.message) || e));
      client = null;
    }
    const chosenFor = ctx.client_id
      ? [String((client && client.identifier) || ctx.client_id)]
      : (ctx.application ? [String(ctx.application)] : forApplications);
    log.debug("Leaving resolvedRoleClaims().");
    return roles.claimFor(
      username
        ? { kind: 'user', name: username, authenticated: true,
            applications: forApplications,
            sessionId: String(ctx.session_id || ctx.sessionId || ''),
            selectionApplications: chosenFor }
        : { kind: 'application', name: String(ctx.client_id || ''),
            authenticated: true, applications: forApplications }) || {};
  } catch (e) {
    log.error(errorCodes.tag('STS-REG-0044') +
              'the role register threw and was ignored; the token is issued ' +
              'without its roles claim: ' + e.message);
    log.debug("Leaving resolvedRoleClaims().");
    return {};
  }
}

// The SAML half. ONE <Attribute> with several <AttributeValue> children rather
// than one element per role — the same rule `group_claims.js` states beside its
// own emitter, and the same defect it prevents: several elements with one Name
// is a relying party reading the first and silently seeing one role where the
// person holds four.
function resolvedRoleAttributes(id, context) {
  log.debug("Entering resolvedRoleAttributes().");
  const claim = resolvedRoleClaims(context);
  const names = Object.keys(claim);
  if (!names.length) {
    log.debug("Leaving resolvedRoleAttributes().");
    return [];
  }
  log.debug("Leaving resolvedRoleAttributes().");
  return names.map(function (name) {
    const attribute = { name: name, values: claim[name] };
    if (id === 'saml11') {
      attribute.namespace = DEFAULT_SAML11_NAMESPACE;
    }
    return attribute;
  });
}

function resolvedGroupAttributes(id, context) {
  log.debug("Entering resolvedGroupAttributes().");
  if (!groupResolver || typeof groupResolver.samlAttributes !== 'function') {
    log.debug("Leaving resolvedGroupAttributes().");
    return [];
  }
  try {
    log.debug("Leaving resolvedGroupAttributes().");
    return groupResolver.samlAttributes(id, context) || [];
  } catch (e) {
    log.error(errorCodes.tag('STS-REG-0043') +
              'the group-claim resolver threw and was ignored; the assertion ' +
              'is issued without its groups claim: ' + e.message);
    log.debug("Leaving resolvedGroupAttributes().");
    return [];
  }
}

// ---------------------------------------------------------------------------
// The placeholders a value may contain.
//
// Without them every configured claim would be a constant, and a constant claim
// cannot exercise the thing people actually want to test: that a claim carrying
// the signed-in user's identity reaches the relying party. The syntax is
// ${name} and an unknown name is left ALONE rather than replaced with the empty
// string — a claim that was meant to say "${dept}" and silently became "" is a
// bug that looks like a configuration mistake, and one that still says
// "${dept}" names itself.
// ---------------------------------------------------------------------------
/**
 * The placeholders a configured claim value may contain, as `${name}`.
 */
const PLACEHOLDERS = ['username', 'sub', 'email', 'name', 'given_name',
                      'family_name',
                      'client_id', 'audience', 'now', 'iso'];

// Without entering/leaving logs, like b64u() in helpers.js: this runs once per
// custom claim per token and would drown the log it is supposed to be readable
// in.
/**
 * Expands the `${name}` placeholders in a configured claim value against an
 * issuance's context; an unknown placeholder is left as written.
 *
 * @param value - the configured value
 * @param context - the issuance's context
 * @returns the expanded value
 */
function expandValue(value, context) {
  const ctx = context || {};
  return String(value == null ? '' : value).replace(
      /\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g, function (whole, name) {
    if (Object.prototype.hasOwnProperty.call(ctx, name) &&
        ctx[name] != null) return String(ctx[name]);
    if (name === 'now') return String(Math.floor(Date.now() / 1000));
    if (name === 'iso') return new Date().toISOString();
    // Deliberately unchanged: see the comment above.
    return whole;
  });
}

// ---------------------------------------------------------------------------
// A JWT claim value is not always a string, and a web form only produces
// strings.
//
// So a value is read as JSON when it unambiguously looks like JSON — an object,
// an array, a bare true/false/null, or a number — and as a string otherwise.
// That rule has one consequence worth stating rather than discovering: a claim
// whose value is genuinely the four characters `true` cannot be configured,
// because there is no way to tell the two apart from a text field. Wrapping it
// in quotes (`"true"`) is the escape, since that parses as the JSON string.
//
// SAML attribute values are never typed: the XML content model is text.
// ---------------------------------------------------------------------------
function typedValue(text) {
  log.debug("Entering typedValue().");
  const trimmed = String(text == null ? '' : text).trim();
  if (!/^[{[]|^(true|false|null)$|^-?\d+(\.\d+)?([eE][-+]?\d+)?$/.test(
      trimmed)) {
    log.debug("Leaving typedValue().");
    return text;
  }
  try {
    log.debug("Leaving typedValue().");
    return JSON.parse(trimmed);
  } catch (e) {
    log.debug("Caught in typedValue(): " + ((e && e.message) || e));
    // It looked like JSON and is not — a half-typed array, most likely. The raw
    // text is what the admin typed and is what the claim gets, rather than an
    // error at issuance time in a place nobody is watching.
    log.debug("A claim value looked like JSON and did not parse; it is used " +
              "as text: " + trimmed);
    log.debug("Leaving typedValue().");
    return text;
  }
}

// ---------------------------------------------------------------------------
// The audit row for a typed-claim change, and why it is here rather than in
// admin.js's four action branches.
//
// setClaimSet() is the single funnel all four of them pass through — add,
// remove, clear and replace all end here — so one call is one place, and four
// calls at the branches would be four that drift and a fifth branch added later
// with none. The same rule the authentication funnel follows, for the same
// reason.
//
// It shares the `claims.change` action with the attribute half in
// claim_attributes.js, because they are the same fact about the same page: this
// set changed. What differs is the detail, and `how` is what says which half.
//
// NO CLAIM VALUE IS EVER RECORDED — only names. A value here is whatever
// somebody typed into a web form on a service where people paste JWTs into web
// forms, and audit.js's header states that the log carries no credential. That
// sentence stays true because every call site keeps it, not because something
// central strips it.
// ---------------------------------------------------------------------------
function recordClaimSetChange(id, set, added, removed, count, ok, errors,
                              code) {
  log.debug("Entering recordClaimSetChange(). id=" + id + ", ok=" + ok);
  // No guard: audit.audit() is wrapped over there and cannot throw. A guard
  // would suggest to the next reader that this call is allowed to fail a
  // configuration change, and it is not.
  audit.audit({
    action: 'claims.change',
    outcome: ok ? 'success' : 'refused',
    // The condition a refusal was for; '' on a change that was made.
    errorCode: ok ? '' : (code || ''),
    actor: '',
    target: id,
    channel: 'http',
    summary: ok
      ? 'The ' + set.label + ' set now carries ' + count + ' typed claim(s)' +
        (added.length ? '; added ' + added.join(', ') : '') +
        (removed.length ? '; removed ' + removed.join(', ') : '') + '.'
      : 'A change to the ' + set.label + ' set was refused: ' +
        (errors || []).join(' '),
    detail: {
      set: id,
      how: 'claims',
      added: added.join(', '),
      removed: removed.join(', '),
      claimCount: count
    }
  });
  log.debug("Leaving recordClaimSetChange().");
}

// WHICH NAMES A SET REFUSES, asked of the SET rather than tested against one
// spelling of `kind`.
//
// It was `set.kind === 'jwt'` inline until the UserInfo set arrived, and that
// was a check no reader could add a fourth kind to correctly: the answer is not
// "is this a JWT" but "does this artefact have names this service sets itself".
// A UserInfo response does — `sub` is required by OIDC Core 5.3.2 and a client
// MUST verify it matches the ID Token's, and the signed form of the same
// response is a JWT carrying `iss`, `aud` and `exp` — so it refuses the same
// list. A SAML assertion does NOT: `exp` and `scope` collide with nothing in
// an <Attribute>, and refusing them there would tell a caller their call will
// fail when it will succeed.
/**
 * Returns the names a claim set refuses: the reserved JWT claims for a JWT,
 * UserInfo or GNAP set (and the GNAP payload's own names for a GNAP set),
 * none for a SAML set.
 *
 * @param set - the claim set
 * @returns the reserved names
 */
function reservedNames(set) {
  log.debug("Entering reservedNames().");
  const names = set.kind === 'userinfo' ? RESERVED_JWT_CLAIMS
    : (set.kind === 'jwt' ? RESERVED_JWT_CLAIMS.concat(AGENT_TOKEN_CLAIMS)
      : (set.kind === 'gnap' ? RESERVED_JWT_CLAIMS.concat(AGENT_TOKEN_CLAIMS,
        GNAP_RESERVED_CLAIMS) : []));
  log.debug("Leaving reservedNames().");
  return names;
}

// The JSON types an attribute claim's values become in a JWT (#94). A SAML
// attribute's values are text whatever this says.
const ATTRIBUTE_CLAIM_TYPES = ['string', 'number', 'boolean', 'json'];

// THE FOUR TYPES A PAC CLAIM CAN HAVE ([MS-ADTS] 2.2.18.2's CLAIM_TYPE), as a
// Kerberos PAC row names them (#493). Every row of that set carries one — a
// typed row as well as an attribute row, because a PAC claim's type is part
// of what it IS on the wire rather than a reading of its text.
/**
 * The types a Kerberos PAC claim row may name.
 */
const PAC_CLAIM_TYPES = ['string', 'int64', 'uint64', 'boolean'];

// A PAC claim row's NAME: the `<name>` of `ad://ext/<name>:<hex>`, or a whole
// claim id of that form when the operator wants a claim type an Active
// Directory forest already defines.
const PAC_CLAIM_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const PAC_CLAIM_ID = /^ad:\/\/ext\/[A-Za-z0-9._-]{1,128}:[0-9a-fA-F]{1,32}$/;

// Validate and install a whole set at once. Returns the errors rather than
// throwing, because the caller is a form handler that has to redisplay them.
// THE RULES A CLAIM ROW IS HELD TO, wherever it is configured (2026-10-01):
// lifted out of setClaimSet() when an APPLICATION grew claim sets of its own,
// so the realm's sets and an application's are refused for exactly the
// same reasons — a reserved name, a duplicate, an attribute that may not be
// released, a type that is not one. Returns the cleaned rows; changes
// nothing.
/**
 * Checks a list of claim rows against a claim set's rules.
 *
 * @param id - the claim set id
 * @param entries - the rows: a typed claim is `name` and `value`, an
 *   attribute claim `name` and `attribute`
 * @returns `ok`, the cleaned `claims`, the `errors` and the first refusal's
 *   `code`
 */
function checkClaimEntries(id, entries) {
  log.debug("Entering checkClaimEntries(). id=" + id);
  const set = CLAIM_SETS[id] || freshClaimSets()[id];
  const errors = [];
  const cleaned = [];
  const seen = new Set();
  // The condition the FIRST refusal was for, which is the one shown first.
  let code = '';
  (entries || []).forEach(function (entry, index) {
    const name = String((entry && entry.name) || '').trim();
    if (!name) {
      errors.push('Entry ' + (index + 1) + ' has no name.');
      code = code || 'STS-REG-0036';
      return;
    }
    if (reservedNames(set).indexOf(name) >= 0) {
      errors.push('"' + name + '" is a claim this service sets itself and ' +
                  'cannot be overridden. Custom claims are added to ' +
                  'a ' + (set.kind === 'userinfo' ? 'UserInfo ' +
                      'response' : 'token') +
                  ', never substituted into it.');
      code = code || 'STS-REG-0037';
      return;
    }
    if (seen.has(name)) {
      errors.push('"' + name + '" is configured twice; the later one would ' +
                  'win silently, so both are refused.');
      code = code || 'STS-REG-0038';
      return;
    }
    seen.add(name);
    // A KERBEROS PAC ROW (#493): its name has to make a claim id, and its type
    // is one of the four a PAC claim has.
    const isPac = set.kind === 'kerberos';
    const pacType = String((entry && entry.type) || 'string');
    if (isPac && !PAC_CLAIM_NAME.test(name) && !PAC_CLAIM_ID.test(name)) {
      errors.push('"' + name.slice(0, 140) + '" is not a PAC claim name: ' +
                  'letters, digits, ".", "_" and "-" (it becomes ' +
                  'ad://ext/<name>:<hex>), or a whole ad://ext/<name>:<hex> ' +
                  'claim id.');
      code = code || 'STS-REG-0336';
      return;
    }
    if (isPac && PAC_CLAIM_TYPES.indexOf(pacType) < 0) {
      errors.push('"' + name + '" has type "' + pacType.slice(0, 40) +
                  '", which is not one of ' + PAC_CLAIM_TYPES.join(', ') +
                  ' — the four types a PAC claim can have.');
      code = code || 'STS-REG-0337';
      return;
    }
    // AN ATTRIBUTE CLAIM (#94): the value is a directory attribute of the
    // person the artifact is about, rather than a template. `multi` carries
    // every value; `type` (JWT and UserInfo sets) says what JSON type each
    // becomes. Refused for a secret, a binary value or what this service
    // keeps (`SourcedAttributes.releaseRefusal()`).
    const attribute = String((entry && entry.attribute) || '').trim();
    let claim;
    if (attribute) {
      const problem = !/^[A-Za-z][A-Za-z0-9-]*$/.test(attribute)
        ? '"' + attribute + '" is not an attribute name'
        : SourcedAttributes.releaseRefusal(attribute);
      if (problem) {
        errors.push('"' + name + '" cannot carry an attribute: ' + problem +
                    '.');
        code = code || 'STS-REG-0200';
        return;
      }
      const type = String((entry && entry.type) || 'string');
      if (!isPac && set.kind !== 'saml2' && set.kind !== 'saml11' &&
          ATTRIBUTE_CLAIM_TYPES.indexOf(type) < 0) {
        errors.push('"' + name + '" has type "' + type + '", which is not ' +
                    'one of ' + ATTRIBUTE_CLAIM_TYPES.join(', ') + '.');
        code = code || 'STS-REG-0201';
        return;
      }
      claim = { name: name, attribute: attribute,
                multi: entry.multi === true || entry.multi === 'true' };
      if (set.kind !== 'saml2' && set.kind !== 'saml11') {
        claim.type = type;
      }
    } else {
      claim = { name: name,
                value: String((entry && entry.value) != null ? entry.value :
                              '') };
      // A FIXED PAC value is held to its type now, where a form can say so;
      // one with a ${placeholder} can only be checked when it is expanded,
      // at issuance (`pacClaimValue()`).
      if (isPac) {
        claim.type = pacType;
        if (claim.value.indexOf('${') < 0 &&
            pacClaimValue(claim.value, pacType) === null) {
          errors.push('"' + name + '" has the value "' +
                      claim.value.slice(0, 60) + '", which is not ' +
                      (pacType === 'boolean' ? 'true or false'
                                             : 'a ' + pacType) + '.');
          code = code || 'STS-REG-0338';
          return;
        }
      }
    }
    if (set.kind === 'saml2' &&
        entry.nameFormat) claim.nameFormat = String(entry.nameFormat);
    if (set.kind === 'saml11') claim.namespace = String(
        entry.namespace || DEFAULT_SAML11_NAMESPACE);
    cleaned.push(claim);
  });
  log.debug("Leaving checkClaimEntries(). " + errors.length + " error(s).");
  return { ok: errors.length === 0, errors: errors, claims: cleaned,
           code: code };
}

/**
 * Validates and replaces a whole claim set; audited, and announced to holders
 * of live artifacts built from it.
 *
 * @param id - the claim set id
 * @param entries - the claims: a typed claim is `name` and `value`, an
 *   attribute claim (#94) is `name`, `attribute`, `multi` and `type`
 * @returns `ok`, or `ok: false` with `errors` when the set is unknown or an
 *   entry is invalid
 */
function setClaimSet(id, entries) {
  log.debug("Entering setClaimSet(). id=" + id + ", " + (entries || []).length +
      " " +
      "entry/entries.");
  const set = CLAIM_SETS[id];
  if (!set) {
    log.debug("Leaving setClaimSet(). No such claim set.");
    return errorCodes.mark({ ok: false, errors: ['There is no claim set ' +
                                                 'called "' + id + '". ' +
        'The ' +
                                 CLAIM_SET_IDS.length + ' are: ' +
                                                 CLAIM_SET_IDS.join(', ') +
                                                 '.'] },
                           'STS-REG-0034');
  }
  const checked = checkClaimEntries(id, entries);
  const errors = checked.errors;
  const cleaned = checked.claims;
  const code = checked.code;
  if (errors.length) {
    recordClaimSetChange(id, set, [], [], set.claims.length, false, errors,
                         code);
    log.debug("Leaving setClaimSet(). Refused with " + errors.length + " " +
        "error(s); nothing changed.");
    return errorCodes.mark({ ok: false, errors: errors }, code);
  }
  const beforeNames = set.claims.map(function (claim) { return claim.name; });
  // A claim kept under its name with a different value moved too (#238).
  const beforeValues = {};
  set.claims.forEach(function (claim) {
    beforeValues[claim.name] = JSON.stringify(claim);
  });
  const afterNames = cleaned.map(function (claim) { return claim.name; });
  const added = afterNames.filter(function (name) {
    return beforeNames.indexOf(name) < 0;
  });
  const removed = beforeNames.filter(function (name) {
    return afterNames.indexOf(name) < 0;
  });
  // **ASSIGNED THROUGH THE STORE AND NOT INTO THE OBJECT IT HANDED BACK
  // (2026-09-07).** `CLAIM_SETS` is a `realms.obj()` proxy and it sees
  // TOP-LEVEL property writes; `set` is the inner object it returned, so
  // `set.claims = cleaned` mutated it behind the proxy's back. The store was
  // never marked dirty, so the change was never journalled, never flushed and
  // never replicated: the process that took the call had it and no other did.
  // A dispatched run measured that as a claim reported added and absent from
  // the set on the next read.
  //
  // Writing the whole member back through `CLAIM_SETS[id]` is what the proxy
  // is watching for, and it is the same shape `claim_attributes.js` already
  // uses (`selections[id] = wanted`).
  set.claims = cleaned;
  CLAIM_SETS[id] = set;
  log.info('admin: the ' + set.label + ' claim set now has ' + cleaned.length +
      ' ' +
      'custom claim(s): ' +
           (afterNames.join(', ') || '(none)'));
  recordClaimSetChange(id, set, added, removed, cleaned.length, true, []);
  const moved = added.concat(removed, cleaned.filter(function (claim) {
    return beforeValues[claim.name] !== undefined &&
           beforeValues[claim.name] !== JSON.stringify(claim);
  }).map(function (claim) {
    return claim.name;
  }));
  if (moved.length) {
    announceClaimsReshaped({ sets: [id], names: moved,
      why: 'The ' + set.label + ' claim set changed ' + moved.join(', ') });
  }
  log.debug("Leaving setClaimSet(). Installed " + cleaned.length +
            " claim(s).");
  return { ok: true, errors: [], claims: cleaned };
}

// AN APPLICATION'S OWN CLAIM SETS (rcbj, 2026-10-01). Each set may also be
// configured on an APPLICATION, on the configuration tab of the protocol that
// issues it, as one JSON array of rows on its entry
// (`APP_CLAIM_ATTRIBUTES`). At issuance they are ADDED to the realm's set and
// WIN BY NAME — rcbj's choice: the realm's rows still go out, an
// application's row replaces the realm's row of the same name, and an
// application with none issues exactly what the realm does. The GNAP set
// (#1250) is the same rows on the GNAP tab; its JWT reads them through
// `configuredJwtClaims()`, not `jwtClaims()`.
//
// WHICH APPLICATION: the one the per-application settings already answer
// for (`applications.settingFor()`) — the OAuth `client_id` for the three
// JSON sets and the GNAP client instance identifier for `gnap_access_token`,
// the audience (a service provider's entityID, a WS-Federation
// realm) for the two SAML sets — read by identifier (a client_id by the entry
// that answers for it, #3426), then by client_id or AppliesTo. The rows are
// held to `checkClaimEntries()` at the write; a row stored by hand that fails
// it is dropped here with a warning rather than costing the issuance.
// The sets issued to a client_id, read on the entry that answers for it.
const CLIENT_CLAIM_SETS = ['access_token', 'id_token', 'userinfo'];

const APP_CLAIM_ATTRIBUTES = {
  access_token: 'oauthClaimsAccessToken',
  id_token: 'oauthClaimsIdToken',
  userinfo: 'oauthClaimsUserinfo',
  saml2: 'saml2CustomAttributes',
  saml11: 'saml11CustomAttributes',
  // #493: an application's own PAC claims, added to a SERVICE TICKET issued
  // for one of its krb5ServicePrincipalName values.
  'kerberos-pac': 'krb5ClaimsPac',
  // #1250: an application's own GNAP access-token JWT claims.
  gnap_access_token: 'gnapClaimsAccessToken'
};

/**
 * Finds the application an issuance is for: by identifier, then by OAuth
 * client_id, then by WS-Trust AppliesTo.
 *
 * @param id - the claim set id; an OAuth or OpenID Connect one is asked by
 *   client_id, whose answering entry it is (#3426)
 * @param name - the client_id or the audience
 * @returns the application's view, or null
 */
function applicationForClaims(id, name) {
  log.debug("Entering applicationForClaims().");
  const wanted = String(name || '').trim();
  if (!wanted) {
    log.debug("Leaving applicationForClaims(). Nothing named.");
    return null;
  }
  let found = null;
  try {
    found = (CLIENT_CLAIM_SETS.indexOf(id) >= 0
      ? applications.clientOf(wanted) : applications.get(wanted)) ||
      (typeof applications.forClientId === 'function'
        ? applications.forClientId(wanted) : null) ||
      (typeof applications.forAppliesTo === 'function'
        ? applications.forAppliesTo(wanted) : null) ||
      // A Kerberos service principal name (#493), for the PAC set.
      (typeof applications.forServicePrincipal === 'function'
        ? applications.forServicePrincipal(wanted) : null);
  } catch (e) {
    log.debug("Caught in applicationForClaims(): " + ((e && e.message) || e));
    // A registry that cannot answer costs the application's rows, never the
    // issuance: the realm's set still goes out.
    found = null;
  }
  log.debug("Leaving applicationForClaims(). " + (found ? 'Found.' : 'None.'));
  return found;
}

/**
 * Returns an application's own rows for a claim set, as stored and
 * checked; none for an application with none.
 *
 * @param id - the claim set id
 * @param application - the application's view, or its identifier
 * @returns the rows
 */
function applicationClaimSet(id, application) {
  log.debug("Entering applicationClaimSet(). id=" + id);
  const attribute = APP_CLAIM_ATTRIBUTES[id];
  const view = typeof application === 'string'
    ? applicationForClaims(id, application) : application;
  const raw = attribute && view && view.fields
    ? [].concat(view.fields[attribute] || [])[0] : '';
  if (!raw) {
    log.debug("Leaving applicationClaimSet(). None.");
    return [];
  }
  let rows = null;
  try {
    rows = JSON.parse(String(raw));
  } catch (e) {
    log.debug("Caught in applicationClaimSet(): " + ((e && e.message) || e));
    rows = null;
  }
  if (!Array.isArray(rows)) {
    log.warn(errorCodes.tag('STS-REG-0205') + 'admin: the application "' +
             view.identifier + '" carries ' + attribute + ' that is not a ' +
             'JSON array of claim rows; its own ' + id + ' claims are ' +
             'ignored and the realm\'s are issued.');
    log.debug("Leaving applicationClaimSet(). Not an array.");
    return [];
  }
  const checked = checkClaimEntries(id, rows);
  if (!checked.ok) {
    log.warn(errorCodes.tag('STS-REG-0205') + 'admin: the application "' +
             view.identifier + '" carries ' + attribute + ' rows that are ' +
             'refused (' + checked.errors.join(' ') + '); its own ' + id +
             ' claims are ignored and the realm\'s are issued.');
    log.debug("Leaving applicationClaimSet(). Refused rows.");
    return [];
  }
  log.debug("Leaving applicationClaimSet(). " + checked.claims.length + ".");
  return checked.claims;
}

// WHICH APPLICATION AN ISSUANCE'S CLAIMS ARE FOR, by name: asked by the
// typed rows below and by the directory-attribute selection
// (`claim_attributes.ts`, #495), so the two halves of one claim set cannot
// disagree about whose configuration is in force.
//
// `application` FIRST (#483): a caller that resolved the application an
// issuance is for names it, and the strings below are only how a caller
// that did not is looked up. WS-Trust needs it: its audience is an
// AppliesTo URI, which an OBSERVED entry named by that very URI (the one
// `applications.seen()` files) answers to before `forAppliesTo()` is
// asked — so the registered application's rows were found for the first
// token and never again.
/**
 * Names the application an issuance's claims are for: the resolved
 * application, else the client_id for the JSON sets and the GNAP set, and
 * the audience for the SAML ones.
 *
 * @param id - the claim set id
 * @param context - the issuance's context
 * @returns the name, or '' when the context names none
 */
function claimApplicationNameOf(id, context) {
  log.debug("Entering claimApplicationNameOf(). id=" + id);
  const isSaml = id === 'saml2' || id === 'saml11';
  const name = context
    ? (context.application || (isSaml ? context.audience
                                      : (context.client_id ||
                                         context.clientId)))
    : '';
  log.debug("Leaving claimApplicationNameOf().");
  return name ? String(name) : '';
}

/**
 * Finds the application an issuance's claims are for.
 *
 * @param id - the claim set id
 * @param context - the issuance's context
 * @returns the application's view, or null
 */
function claimApplicationOf(id, context) {
  log.debug("Entering claimApplicationOf(). id=" + id);
  const name = claimApplicationNameOf(id, context);
  const found = name ? applicationForClaims(id, name) : null;
  log.debug("Leaving claimApplicationOf(). " + (found ? 'Found.' : 'None.'));
  return found;
}

/**
 * Returns the claim rows in force for an issuance: the realm's set and the
 * application's own rows, combined as the application's mode for the set
 * says (#395) — unset, its rows are added and win by name.
 *
 * @param id - the claim set id
 * @param context - the issuance's context: `client_id` for the JSON sets,
 *   `audience` for the SAML ones
 * @returns the rows
 */
function effectiveClaimSet(id, context) {
  log.debug("Entering effectiveClaimSet(). id=" + id);
  const realmRows = claimSet(id);
  const name = claimApplicationNameOf(id, context);
  const own = name ? applicationClaimSet(id, name) : [];
  if (!own.length) {
    log.debug("Leaving effectiveClaimSet(). The realm's.");
    return realmRows;
  }
  // HOW THE TWO ARE COMBINED (#395): the application's own choice for this
  // set, `scope_claims.ts`'s four modes over the names, the application's
  // row winning wherever both hold one. Unset is `union`, which is what
  // this function did before the choice existed.
  // REQUIRED HERE, LAZILY: the KDC never reaches this line, so a process
  // that loads this module only for Kerberos never loads it (which kept it
  // out of the parent project's Kerberos COPY closure until #1280).
  const scopeClaims = require('./scope_claims');
  const mode = scopeClaims.realmModeOf(id,
    applicationForClaims(id, name)) || 'union';
  if (mode === 'realm') {
    log.debug("Leaving effectiveClaimSet(). The realm's, as chosen.");
    return realmRows;
  }
  const ownByName = {};
  own.forEach(function (row) { ownByName[row.name] = row; });
  const names = scopeClaims.combineNames(
    realmRows.map(function (row) { return row.name; }),
    own.map(function (row) { return row.name; }), mode);
  const merged = realmRows.filter(function (row) {
    return names.indexOf(row.name) >= 0 && !ownByName[row.name];
  }).concat(own.filter(function (row) {
    return names.indexOf(row.name) >= 0;
  }));
  log.debug("Leaving effectiveClaimSet(). " + mode + ": " + merged.length +
            " row(s) from " + own.length + " of the application's and " +
            realmRows.length + " of the realm's.");
  return merged;
}

/**
 * Returns a copy of a claim set's configured claims.
 *
 * @param id - the claim set id
 * @returns the claims, or none for an unknown set
 */
function claimSet(id) {
  log.debug("Entering claimSet().");
  const set = CLAIM_SETS[id];
  log.debug("Leaving claimSet().");
  return set ? set.claims.slice() : [];
}

// ---------------------------------------------------------------------------
// THE FEDERATION RELEASE POLICY, APPLIED TO AN OBJECT OF CLAIMS.
//
// Lifted out of jwtClaims() on 2026-08-26 rather than written a second time,
// and the reason is the one that lifts anything out of anything here: it now
// has a SECOND caller that is not a claim set. OIDC Core section 5.5's claims
// request reaches the UserInfo endpoint without passing through jwtClaims() at
// all — it is layer 3 of that response and the configured set is layer 1 — so a
// partner with a release list naming `email` could otherwise have ASKED for
// `birthdate` and been given it, which is precisely the hole a release list
// exists to close. The filter belongs to the fact "this audience may see these
// names", not to the mechanism that produced them.
//
// It REMOVES ONLY, and it cannot reach anything not in the object it is handed:
// not `sub`, not `iss`, not `exp`, none of which is an attribute about a person
// and every one of which is what makes the artefact verifiable at all.
// `federation/CLAUDE.md` argues that boundary.
//
// NO POLICY IS NOT AN EMPTY POLICY. `releaseFilterFor()` answers null for a
// partner with no release list, and null changes nothing.
//
// It stays HERE rather than moving to a library of its own because this module
// already requires `federation.js` and three of the four modules allowed to do
// so are named in rule 3o; a fifth requirer for one filter would be a require
// added by analogy, which is exactly what that rule refuses.
// ---------------------------------------------------------------------------
/**
 * Applies a federation partner's release policy to claims about to be issued,
 * removing what the partner may not receive.
 *
 * @param out - the claims, filtered in place
 * @param context - the issuance's context, which names the partner
 * @param what - what is being issued, for the log
 * @returns the claims
 */
function applyClaimRelease(out, context, what) {
  log.debug("Entering applyClaimRelease().");
  const release = federation.releaseFilterFor(context);
  if (!release) {
    log.debug("Leaving applyClaimRelease().");
    return out;
  }
  const before = Object.keys(out);
  before.forEach(function (name) {
    if (!release.names.has(name)) delete out[name];
  });
  const kept = Object.keys(out);
  if (kept.length !== before.length) {
    log.info('admin: the federation relationship "' + release.id +
             '" releases ' +
             kept.length + ' of ' + before.length + ' ' + (what || 'claim(s)') +
             ' to this audience; ' +
             before.filter(function (n) { return !release.names.has(n); })
                   .join(', ') +
             ' withheld. The protocol\'s own claims are untouched.');
  }
  log.debug("Leaving applyClaimRelease().");
  return out;
}

// The configured rows of one set, expanded into an object, with no groups,
// roles or ticked catalogue. Called once per token from jwtClaims() and from
// configuredJwtClaims(), so no Entering/Leaving pair — the hot-path
// exception, stated as it requires. Those two bracket it.
function configuredClaimObject(id, context) {
  const out = {};
  // The realm's set with the application's own rows over it (2026-10-01).
  const configured = effectiveClaimSet(id, context);
  // Read once, and only when a row needs it (#94).
  const entry = configured.some(function (claim) { return !!claim.attribute; })
    ? resolvedEntryAttributes(context) : null;
  configured.forEach(function (claim) {
    if (claim.attribute) {
      const value = jwtAttributeClaimValue(entry, claim);
      if (value !== undefined) {
        out[claim.name] = value;
      }
      return;
    }
    out[claim.name] = typedValue(expandValue(claim.value, context));
  });
  return out;
}

// The configured rows only (#1250). GNAP's two JWT formats call this rather
// than jwtClaims(), so a token does not gain the groups claim, the roles
// claim or the ticked catalogue. Those three belong to the OAuth, OIDC and
// SAML sets their settings name. The release policy still applies: it only
// ever removes.
/**
 * Returns the configured claim rows for a set, expanded and filtered by the
 * release policy, without groups, roles or the directory-attribute catalogue.
 *
 * @param id - the claim set id
 * @param context - the issuance's context
 * @returns the claims, ready to merge under a protocol payload
 */
function configuredJwtClaims(id, context) {
  log.debug("Entering configuredJwtClaims(). id=" + id);
  const out = withoutAgentClaims(configuredClaimObject(id, context));
  applyClaimRelease(out, context, 'custom claim(s)');
  const names = Object.keys(out);
  if (names.length) {
    log.debug("configuredJwtClaims(): " + names.length +
              " configured claim(s) for a " + id + ": " + names.join(', '));
  }
  log.debug("Leaving configuredJwtClaims(). " + names.length + " claim(s).");
  return out;
}

// The custom claims for a JWT, expanded against this token's context and typed.
// Returns a plain object ready to be merged into a payload — and the merge at
// the call site is written so the protocol's own claims win, which is belt as
// well as the braces of the reserved list.
/**
 * Returns the custom claims for a JWT: role, group and directory-attribute
 * claims under the typed ones, expanded and filtered by the release policy.
 *
 * The call site merges them so the protocol's own claims win.
 *
 * @param id - the claim set id
 * @param context - the issuance's context
 * @returns the claims, ready to merge into a payload
 */
function jwtClaims(id, context) {
  log.debug("Entering jwtClaims(). id=" + id);
  // The directory attributes FIRST, so that a claim somebody typed by hand wins
  // over an attribute claim of the same name. Somebody who typed `email =
  // nobody@example.org` on the same page that has `mail` ticked has said
  // something specific, and the specific thing beats the general one. The rule
  // is stated on the page and in the API's reply rather than left to be
  // discovered: the two halves are one screen apart, and a silent precedence
  // rule is the kind of thing that gets diagnosed as a bug in the directory.
  //
  // Neither half can reach a reserved name. The typed ones are refused at
  // configuration time by setClaimSet() below, and the attribute ones cannot
  // collide by construction — no OIDC claim in that catalogue is a name this
  // service sets. The merge at the CALL SITE is the third defence: oauth2.js
  // assigns the protocol's own payload over this object, so a collision that
  // somehow got past both loses there.
  //
  // THREE LAYERS, and the groups claim is the bottom one. A name somebody typed
  // wins over an attribute they ticked, and both win over the groups claim,
  // which is the only one of the three nobody named on a page — it comes from a
  // setting and a directory. So somebody who typed `groups = none` or ticked an
  // attribute called `groups` has said something specific about THIS service,
  // and the specific thing beats the general one. Written as an assignment
  // ORDER here because a JWT payload is an object; samlAttributes() below has
  // to write the same rule as a filter, for the reason stated there.
  //
  // FOUR LAYERS NOW, and the roles claim is UNDER the groups claim rather than
  // beside it. Both come from a setting and a directory rather than from
  // anything somebody named on a page, so the precedence between the two only
  // matters when they are configured to the SAME name — which is a real
  // configuration (`groups.claimName` = `roles` is one of the spellings its own
  // row recommends trying) and therefore needs an answer rather than an
  // accident. The answer is that GROUPS WINS, because that claim has been here
  // longer and a client already parsing it must not have its meaning changed by
  // a feature arriving underneath it.
  const out = resolvedRoleClaims(context);
  const fromGroups = resolvedGroupClaims(id, context);
  Object.assign(out, fromGroups);
  Object.assign(out, resolvedJwtClaims(id, context));
  // The configured rows over the three layers above, so a name somebody
  // typed still wins (configuredClaimObject(), #1250's extraction).
  Object.assign(out, configuredClaimObject(id, context));
  if (id !== 'userinfo') {
    withoutAgentClaims(out);
  }
  // ---------------------------------------------------------------------
  // AND THE FOURTH LAYER, WHICH ONLY EVER REMOVES: the federation release
  // policy for this audience, if there is one.
  //
  // It is LAST because it is a filter rather than a source — the three layers
  // above decide what this service would put in a token for anybody, and this
  // decides which of them a particular federation partner is allowed to see.
  // Applied before the three would mean the precedence rules ran over a list
  // that had already been cut, so a typed claim could lose to an attribute
  // claim purely because the typed one was filtered.
  //
  // WHAT IT CANNOT TOUCH is anything not in `out`: not `sub`, not `iss`, not
  // `exp`, none of which is an attribute about a person and every one of which
  // is what makes the token verifiable at all. `federation/CLAUDE.md` argues
  // that boundary rather than leaving it to be discovered here.
  //
  // NO POLICY IS NOT AN EMPTY POLICY. `releaseFilterFor()` answers null for a
  // partner with no release list, and null changes nothing — see its header,
  // where the difference is the whole point.
  // ---------------------------------------------------------------------
  applyClaimRelease(out, context, 'custom claim(s)');
  // AND THE GROUPS CLAIM'S CAP (#2247), after every layer and the release
  // filter: only the value the groups layer produced, and only while it is
  // still the one in `out`, is replaced by a distributed claim past
  // `groups.claimMaxBytes`. `group_claims.ts` argues it.
  groupOverage(id, context, out, fromGroups);
  const names = Object.keys(out);
  if (names.length) {
    log.debug("jwtClaims(): adding " + names.length + " custom claim(s) to a " +
              id + ": " + names.join(', '));
  }
  log.debug("Leaving jwtClaims(). " + names.length + " claim(s).");
  return out;
}

// The custom attributes for a SAML assertion, in the shape each builder wants:
// saml2.js takes { name, nameFormat, value } and saml11.js takes { name,
// namespace, value }. Two shapes because the two specifications genuinely
// differ — SAML 1.1 splits the claim URI into a namespace and a name — and a
// single shape here would only push that difference into both builders.
/**
 * Returns the custom attributes for a SAML assertion: typed, directory, group
 * and role attributes, filtered by the release policy.
 *
 * @param id - the claim set id
 * @param context - the issuance's context
 * @returns the attributes, each `name` and `value` with the builder's naming
 *   fields
 */
function samlAttributes(id, context) {
  log.debug("Entering samlAttributes(). id=" + id);
  // The realm's set with the application's own rows over it (2026-10-01).
  const configured = effectiveClaimSet(id, context);
  // Read once, and only when a row needs it (#94).
  const entry = configured.some(function (claim) { return !!claim.attribute; })
    ? resolvedEntryAttributes(context) : null;
  const typed = configured.map(function (claim) {
    let attribute;
    if (claim.attribute) {
      // AN ATTRIBUTE CLAIM (#94): one <Attribute> with an <AttributeValue>
      // per value when `multi`, else the first; none when the entry has
      // none, so a lower layer may still answer under the name.
      const values = attributeValuesOf(entry, claim.attribute);
      if (!values.length) {
        return null;
      }
      attribute = { name: claim.name,
                    values: claim.multi ? values : [values[0]] };
    } else {
      attribute = { name: claim.name,
                    value: expandValue(claim.value, context) };
    }
    if (id === 'saml2' &&
        claim.nameFormat) attribute.nameFormat = claim.nameFormat;
    if (id === 'saml11') attribute.namespace = claim.namespace ||
                                               DEFAULT_SAML11_NAMESPACE;
    return attribute;
  }).filter(function (attribute) {
    return attribute !== null;
  });
  // The same precedence jwtClaims() applies, but it has to be written as a
  // FILTER rather than as an assignment order: an assertion is a list of
  // <Attribute> elements and not an object, so a duplicate name would not
  // overwrite anything — it would produce two elements with one name, and a
  // relying party reading the first would silently see whichever the builder
  // happened to emit first.
  const names =
      new Set(typed.map(function (attribute) { return attribute.name; }));
  const fromDirectory = resolvedSamlAttributes(id, context).filter(
      function (attribute) {
    return !names.has(attribute.name);
  });
  // The third layer, filtered against BOTH of the two above it — the same
  // precedence jwtClaims() writes as an assignment order, and it has to be a
  // filter here for the same reason the second layer does: two <Attribute>
  // elements with one Name is not an overwrite, it is a relying party reading
  // whichever the builder happened to emit first.
  fromDirectory.forEach(function (attribute) { names.add(attribute.name); });
  const fromGroups = resolvedGroupAttributes(id, context).filter(
      function (attribute) {
    return !names.has(attribute.name);
  });
  // The FIFTH layer and the lowest, filtered against all three above it, and
  // beneath the groups claim for the reason jwtClaims() gives: the two are the
  // only layers here nobody named on a page, they can be configured to the same
  // name, and the older of the two has to keep its meaning.
  fromGroups.forEach(function (attribute) { names.add(attribute.name); });
  const fromRoles = resolvedRoleAttributes(id, context).filter(
      function (attribute) {
    return !names.has(attribute.name);
  });
  let out = fromRoles.concat(fromGroups, fromDirectory, typed);
  // The same fourth layer jwtClaims() applies, and for the same reason it is
  // last: this decides which of the attributes this service would assert to
  // ANYBODY a particular federation partner is allowed to see. It removes only,
  // and it cannot reach the NameID, the Issuer, the Conditions or the
  // signature — none of which is in this list.
  const release = federation.releaseFilterFor(context);
  if (release) {
    const before = out.length;
    out = out.filter(function (attribute) {
      return release.names.has(attribute.name);
    });
    if (out.length !== before) {
      log.info('admin: the federation relationship "' + release.id + '" ' +
          'releases ' +
               out.length + ' of ' + before + ' custom attribute(s) to this ' +
               'audience. The assertion\'s own elements are untouched.');
    }
  }
  log.debug("Leaving samlAttributes(). " + out.length + " attribute(s), " +
            fromDirectory.length + " of them from the directory and " +
            fromGroups.length + " of them the groups claim.");
  return out;
}

// ---------------------------------------------------------------------------
// Reading the state back.
// ---------------------------------------------------------------------------
// WHAT A TOKEN'S STATE IS, AGAINST THE SAME CLOCK THE ENDPOINTS USE.
//
// `oauth2.clockSkewS` is passed to jwt.verify() as `clockTolerance` at every
// place this service reads back a token it signed — introspection, UserInfo,
// the refresh grant, token exchange, the DPoP-bound access token check — so it
// is applied here too, and for a reason worth stating rather than assuming.
// Without it, a token inside the allowance is REPORTED expired here and
// ACCEPTED there. That is not a cosmetic disagreement: this page is where
// somebody goes to find out why their client was refused, and a state column
// that contradicts the endpoint sends them to debug the wrong half. The
// console does not decide what expired means — `oauth2.js` does, and this
// reads the same setting.
//
// The skew widens the window in both directions, which is what a tolerance is:
// a token is expired only once it is past `exp` PLUS the allowance, and not yet
// valid only while it is before `nbf` MINUS it.
function tokenStateOf(record, nowMs) {
  log.debug("Entering tokenStateOf().");
  if (record.revoked || (record.jti && revokedJtis.has(record.jti))) {
    log.debug("Leaving tokenStateOf().");
    return 'revoked';
  }
  const skewMs = config.value('oauth2.clockSkewS') * 1000;
  if (record.exp && record.exp * 1000 + skewMs <= nowMs) {
    log.debug("Leaving tokenStateOf().");
    return 'expired';
  }
  if (record.nbf && record.nbf * 1000 - skewMs > nowMs) {
    log.debug("Leaving tokenStateOf().");
    return 'not yet valid';
  }
  if (!record.exp) {
    log.debug("Leaving tokenStateOf().");
    return 'no expiry stated';
  }
  log.debug("Leaving tokenStateOf().");
  return 'valid';
}

/**
 * Lists every recorded token with its state against the clock, merged across
 * processes.
 *
 * @returns the token rows
 */
// The token records filed under a person (#820 part 3): by every name they
// were given and by their subject, through the register's index — on demand
// the register is not held whole. Each record once, and only records whose
// holder IS that person (`holderKeyOf()`), so a lookup may be wide.
// `unreadOut`, where given, collects why there may be more than are answered.
function recordsHeldBy(name, unreadOut) {
  log.debug("Entering recordsHeldBy().");
  const wanted = String(name || '');
  const given = holderInHand(wanted);
  const key = given && given.unread ? wanted
    : wholeIdentityOf(wanted).key;
  // READ ALREADY, ASYNCHRONOUSLY (#820): `userRowsOfAsync()` hands in the
  // records its index questions answered, and only the filter is left.
  if (preloadedHeld && preloadedHeld.has(wanted)) {
    const kept = preloadedHeld.get(wanted).filter(function (record) {
      return !!record && holderOfRecord(record) === key;
    });
    log.debug("Leaving recordsHeldBy(). " + kept.length + ", read already.");
    return kept;
  }
  const holder = holderInHand(key);
  const names = Array.from(new Set([wanted, key]
    .concat(holder ? holder.names : []).filter(Boolean)));
  let subject = '';
  // Unread: the name only, unless that name is already a subject. Asking
  // whose it is would file the sign-out under somebody else.
  if (holder && holder.unread) {
    subject = /^urn:uuid:/i.test(key) ? key : '';
  } else if (!(holder && holder.uuids.length)) {
    try {
      subject = String((unreadOut ? subjectForNameOrThrow(key)
        : subjectForName(key)) || '');
    } catch (e) {
      log.debug("Caught in recordsHeldBy(): " + ((e && e.message) || e));
      subject = '';
      if (unreadOut) {
        unreadOut.push(e);
      }
    }
  }
  const keys = new Set();
  names.map(function (one) {
    return 'u:' + one;
  }).concat(subject ? ['s:' + subject] : [],
            (holder ? holder.uuids : []).map(function (uuid) {
              return 's:urn:uuid:' + uuid;
            })).forEach(function (indexKey) {
    let found = [];
    try {
      found = unreadOut ? tokens.lookupOrThrow(indexKey)
        : tokens.lookup(indexKey);
    } catch (e) {
      log.debug("Caught in recordsHeldBy(): " + ((e && e.message) || e));
      if (!unreadOut) {
        throw e;
      }
      unreadOut.push(e);
      found = (e && e.keys) || [];
    }
    found.forEach(function (k) {
      keys.add(k);
    });
  });
  const out = [];
  keys.forEach(function (k) {
    const record = tokens.get(k);
    if (record && holderOfRecord(record) === key) {
      out.push(record);
    }
  });
  log.debug("Leaving recordsHeldBy(). " + out.length);
  return out;
}

// ---------------------------------------------------------------------------
// A PAGE OF PEOPLE'S OWN ROWS, READ TOGETHER (#820, 2026-10-22).
//
// `/admin/users` puts each shown row's own token counts on it while the
// register is on demand, and asked `userRow()` per row: two or three index
// questions and a read per record (`recordsHeldBy()`), and the subjects of
// every held token resolved again, each a SYNCHRONOUS round trip in a
// windowed process — fifty rows' worth charged to one request's store
// budget (STS-LDAP-0175 on 8081, beside the credentials the same rows read).
// This asks the index questions of every row at once on the read pool
// (`lookupEntriesAsync()`, which answers what `lookup()` and `get()`
// would), resolves every subject the answers name in one asynchronous
// question, and then builds the rows as `userRow()` builds one — the same
// builder, handed the records (`preloadedHeld`). The person's OWN subject
// is one `subjectsForNamesAsync()` of the rows' identity keys (#881), not
// `subjectForName()` per row and not a warm of `uid=<name>`: a certificate
// DN, a DID, a SPIFFE ID and a name that is not the uid all miss that warm
// and were still one blocking read each. Held whole, there is no store to
// ask, and only the subjects are asked asynchronously.
// ---------------------------------------------------------------------------
let preloadedHeld = null;
// The users page's register entries per shown key (#1001), the same way.
let preloadedUserEntries = null;

// The candidate records filed under one person by the register's index —
// by each name and by the subject — read asynchronously. Unfiltered: the
// holder test resolves subjects, so it is made where they are resolved.
// `resolvedSubject` is that subject's answer when the caller already asked
// for the page (#881). Undefined keeps today's `subjectForName()`; a
// string, including '', is the answer and is not asked again.
async function recordsHeldByAsync(name, resolvedSubject) {
  log.debug("Entering recordsHeldByAsync().");
  const wanted = String(name || '');
  const key = wholeIdentityOf(wanted).key;
  const indexKeys = Array.from(new Set([wanted, key].filter(Boolean)))
    .map(function (one) {
      return 'u:' + one;
    });
  let subject = '';
  if (resolvedSubject === undefined) {
    try {
      subject = String(subjectForName(key) || '');
    } catch (e) {
      log.debug("Caught in recordsHeldByAsync(): " +
                ((e && e.message) || e));
      subject = '';
    }
  } else {
    subject = String(resolvedSubject || '');
  }
  if (subject) {
    indexKeys.push('s:' + subject);
  }
  const answers = await Promise.all(indexKeys.map(function (indexKey) {
    return tokens.lookupEntriesAsync(indexKey);
  }));
  const byKey = new Map();
  answers.forEach(function (entries) {
    (entries || []).forEach(function (entry) {
      if (entry && entry.value && !byKey.has(entry.key)) {
        byKey.set(entry.key, entry.value);
      }
    });
  });
  log.debug("Leaving recordsHeldByAsync(). " + byKey.size + " candidate(s).");
  return Array.from(byKey.values());
}

/**
 * `userRow()` for several keys at once, the store asked asynchronously.
 *
 * @param keys - identity keys
 * @returns a promise of one row per key, as `userRow()` answers it, or null
 */
async function userRowsOfAsync(keys) {
  log.debug("Entering userRowsOfAsync(). " + (keys || []).length +
            " key(s).");
  const list = (keys || []).map(function (key) {
    return String(key == null ? '' : key);
  });
  let held = null;
  const also = [];
  // THE REGISTER ON DEMAND (#1001): each shown row's register entries —
  // every origin's — read together on the read pool rather than one
  // synchronous index read per row inside the request.
  let entries = null;
  if (users.onDemandLive() && list.length) {
    const answers = await Promise.all(list.map(function (key) {
      return users.lookupEntriesAsync(key).catch(function (e) {
        log.debug("Caught in userRowsOfAsync(): " + ((e && e.message) || e));
        return null;
      });
    }));
    entries = new Map();
    list.forEach(function (key, i) {
      if (answers[i]) {
        entries.set(key, answers[i]);
      }
    });
  }
  if (tokens.onDemandLive() && list.length) {
    // THE ROW'S OWN SUBJECT, ASKED WITH THE OTHERS (#881). The key is the
    // one `userRow()` would hand `subjectForName()` — folded here, because
    // the batch itself tries the whole string first and a page of identity
    // keys has already decided the fold. A failure is still a page: the
    // u: tokens remain and the s: ones are absent for this draw.
    const folded = list.map(function (key) {
      return wholeIdentityOf(key).key;
    });
    let subjects = [];
    try {
      subjects = await subjectsForNamesAsync(folded);
    } catch (e) {
      log.debug("Caught in userRowsOfAsync(): " +
                ((e && e.message) || e));
      subjects = folded.map(function () {
        return '';
      });
    }
    if (!Array.isArray(subjects)) {
      subjects = [];
    }
    const answers = await Promise.all(list.map(function (key, i) {
      const one = subjects.length > i ? subjects[i] : '';
      return recordsHeldByAsync(key, one);
    }));
    held = new Map();
    list.forEach(function (key, i) {
      held.set(key, answers[i]);
      answers[i].forEach(function (record) {
        also.push(record.person || record.sub);
      });
    });
  }
  const rows = await withSubjectsResolvedAsync(function () {
    preloadedHeld = held;
    preloadedUserEntries = entries;
    try {
      return list.map(function (key) {
        return buildUserRowsResolved(key)[0] || null;
      });
    } finally {
      preloadedHeld = null;
      preloadedUserEntries = null;
    }
  }, also);
  log.debug("Leaving userRowsOfAsync().");
  return rows;
}

/**
 * Every token record, newest first, with its state; or, given a person,
 * theirs alone — which, on demand (#820 part 3), is the only complete
 * answer: the whole list is what this process holds.
 *
 * @param holder - a person's name, or nothing for every record held
 * @returns the records
 */
function tokenList(holder) {
  log.debug("Entering tokenList().");
  const nowMs = Date.now();
  const out = [];
  const shape = function (record) {
    const state = tokenStateOf(record, nowMs);
    // Revoked in `revokedJtis` and not in the record: a token superseded on
    // use, which `revoke()` does not write back (#820).
    out.push(Object.assign({ state: state }, record,
                           state === 'revoked' && !record.revoked
                             ? { revoked: true } : {}));
  };
  if (holder) {
    recordsHeldBy(holder).forEach(shape);
  } else {
    tokens.forEach(shape);
  }
  // Newest first: the token somebody is debugging is the one they just got.
  out.sort(function (a, b) { return b.issuedAt - a.issuedAt; });
  log.debug("Leaving tokenList(). " + out.length + " token(s).");
  return out;
}

// ---------------------------------------------------------------------------
// DOES THIS PERSON HOLD ANYTHING LIVE THAT CARRIES THEIR CLAIMS (#145)?
//
// Asked before a CAEP `token-claims-change` is sent: the event says the claims
// in tokens already issued moved, and a person with none has no token whose
// claims could be stale — sending it anyway would be noise every receiver has
// to discard. An access, ID or refresh token that names them (by `username`,
// by `preferred_username` on an older ID Token, or by `sub`) and is still
// valid counts, and so does a SAML assertion whose subject is them and which
// has neither expired nor been disowned. Read from the same register the
// tokens page draws, in the ambient realm.
// ---------------------------------------------------------------------------
const CLAIM_BEARING_KINDS = ['access_token', 'id_token', 'refresh_token'];

/**
 * Says whether a person holds a valid access, ID or refresh token or an
 * unexpired, undisowned SAML assertion; asked before a CAEP token-claims-change
 * is sent.
 *
 * @param username - the person's name
 * @param sub - the person's subject
 * @returns a promise of true when they hold one, or when what they hold could
 *   not all be read: an event about nothing is discarded, one that is not
 *   sent is missed
 */
async function holdsLiveIssuance(username, sub) {
  log.debug("Entering holdsLiveIssuance(). user=" + username);
  const name = String(username || '');
  const subject = String(sub || '');
  if (!name && !subject) {
    log.debug("Leaving holdsLiveIssuance(). Nobody named.");
    return false;
  }
  const nowMs = Date.now();
  let live = false;
  // THE RECORDS FILED UNDER THE PERSON (#766), not the whole register: the
  // index `tokens` declares holds every record by `username` and by `sub`.
  // All of them, until one is live (#3413).
  const done = await walkFiled((name ? ['u:' + name] : [])
    .concat(subject ? ['s:' + subject] : []), '', null, function (entries) {
    live = entries.some(function (entry) {
      const record = entry.value;
      if (!record || CLAIM_BEARING_KINDS.indexOf(record.kind) < 0) {
        return false;
      }
      // An application's own token (#221 P5) is filed under its client_id,
      // and is not a person's of the same name.
      const theirs = !applicationOfToken(record) &&
                     ((name && record.username === name) ||
                      (subject && (record.sub === subject ||
                                  record.person === subject)));
      const state = theirs ? tokenStateOf(record, nowMs) : '';
      return state === 'valid' || state === 'no expiry stated';
    });
    return live;
  });
  if (!live && (done.unread || done.unopened)) {
    log.debug("Leaving holdsLiveIssuance(). Not all read.");
    return true;
  }
  if (!live && name) {
    live = allArtifacts().some(function (one) {
      // recordAssertion()'s kind is 'SAML 2.0' or 'SAML 1.1'.
      if (String(one.kind || '').indexOf('SAML') !== 0) {
        return false;
      }
      if (String(one.subject || '') !== name) {
        return false;
      }
      const state = artifactStateOf(withRevocation(one), nowMs);
      return state !== 'revoked' && state !== 'expired';
    });
  }
  log.debug("Leaving holdsLiveIssuance(). " + live);
  return live;
}

// ---------------------------------------------------------------------------
// KERBEROS PAC CLAIMS (#493, 2026-10-06): the sixth claim set, as the claims
// of a ticket's PAC_CLIENT_CLAIMS_INFO ([MS-PAC] 2.11, [MS-ADTS] 2.2.18).
//
// rcbj's four decisions, and what each means here:
//
//  1. **The claims come from this set**, `kerberos-pac`, configured on its own
//     page under Protocols → Kerberos and held to checkClaimEntries() like the
//     other five. An APPLICATION may add rows of its own (`krb5ClaimsPac`, the
//     2026-10-01 pattern), and those are applied when the KDC builds a
//     SERVICE TICKET for one of its service principal names. A TGT carries the
//     realm's set alone; a service ticket carries what its TGT carried with
//     the application's rows added and winning by name — the KDC does that
//     merge (`kerberos/krb5_kdc.js`, claimsForTicket()), with
//     kerberosApplicationPacClaims() below as its input.
//  2. **The claim id is `ad://ext/<name>:<hex>`**, Active Directory's form for
//     a claim type it defines. AD picks the hex at random when a claim type is
//     created; here it is DERIVED, so every node, every restart and every
//     realm names a claim the same way: the first sixteen hex digits (64
//     bits) of SHA-256 over the UTF-8 name. Realm-independent on purpose — a
//     service reading a PAC re-signed across a trust sees the same id for the
//     same name. A row whose name is ALREADY a whole `ad://ext/…:…` id is used
//     as written, for a claim type a real forest already defines.
//  3. **Roles go as claims only**: the roles claim (`roles.claimName`, the
//     person's realm-wide roles) is a STRING claim under the rows, and nothing
//     is added to the logon information's extraSids.
//  4. **Never compressed** — the codec does not compress at all.
//
// A value that cannot be its row's type at issuance — a `${placeholder}` or a
// directory value that is not an integer — leaves THAT claim out, said once
// at warn with STS-KRB-0200; it never costs the ticket.
//
// **THE TICKED CATALOGUE (#498, 2026-10-06)** is the set's other half, as on
// the other five: `claim_attributes.ts`'s `kerberos-pac` selection, nothing
// ticked on a fresh start, read through this slot's `selectedAttributes`
// member (the cycle rule 2 exists for forbids the require). rcbj's rules:
//
//  * each ticked attribute PRESENT ON THE PERSON'S ENTRY becomes a claim —
//    the directory only, never the persona the JWT sets fall back to, as an
//    attribute row reads it (#94) — named by its canonical catalogue spelling,
//    so its id is `ad://ext/<attribute>:<hex>` derived exactly as a row's;
//  * type STRING, EVERY value of a multi-valued attribute, source type AD;
//  * a set's own ROW, and the roles claim the KDC writes itself, are never
//    shadowed: a ticked attribute whose claim id one of them already holds
//    adds nothing. So the precedence is roles (unless a row of its name
//    replaces it, #493), rows, then the catalogue;
//  * a TGT carries them (kerberosPacClaims()), a service ticket by the KDC's
//    carry and override rules, and they count toward its 64 KiB cap. An
//    application has no selection of its own for this set.
// ---------------------------------------------------------------------------

// One value as a PAC claim of `type`: a string for `string`, a decimal string
// for the two integers (exact beyond 2^53), true/false for `boolean` — or null
// when it is not one. Once per value while a ticket is built: the hot-path
// exception, so no Entering/Leaving pair.
/**
 * Reads one value as a PAC claim value of a type, or null when it is not one.
 *
 * @param value - the value, as configured or read off the directory
 * @param type - `string`, `int64`, `uint64` or `boolean`
 * @returns the value in the codec's form, or null
 */
function pacClaimValue(value, type) {
  const text = String(value == null ? '' : value).trim();
  if (type === 'boolean') {
    const lower = text.toLowerCase();
    return lower === 'true' ? true : (lower === 'false' ? false : null);
  }
  if (type === 'int64' || type === 'uint64') {
    if (!/^-?\d{1,20}$/.test(text)) {
      return null;
    }
    const big = BigInt(text);
    const min = type === 'int64' ? -(BigInt(1) << BigInt(63)) : BigInt(0);
    const max = type === 'int64' ? (BigInt(1) << BigInt(63)) - BigInt(1)
                                 : (BigInt(1) << BigInt(64)) - BigInt(1);
    return big < min || big > max ? null : big.toString();
  }
  // A [string] LPWSTR cannot carry a NUL, and an empty value says nothing.
  const raw = String(value == null ? '' : value);
  return raw === '' || raw.indexOf('\u0000') >= 0 ? null : raw;
}

/**
 * Returns the PAC claim id a row's name stands for: the name itself when it
 * is already an `ad://ext/<name>:<hex>` id, and otherwise
 * `ad://ext/<name>:<hex>` with the hex the first 64 bits of SHA-256 over the
 * UTF-8 name.
 *
 * @param name - the row's name
 * @returns the claim id
 */
function pacClaimId(name) {
  log.debug("Entering pacClaimId().");
  const text = String(name || '');
  if (PAC_CLAIM_ID.test(text)) {
    log.debug("Leaving pacClaimId(). Already an id.");
    return text;
  }
  const hex = stsCrypto.sha256Hex(Buffer.from(text, 'utf8')).slice(0, 16);
  log.debug("Leaving pacClaimId().");
  return 'ad://ext/' + text + ':' + hex;
}

// The rows of the PAC set, turned into claims for one person: each row's
// values typed, the ones that are not their type left out (and named), the
// roles claim under them when `withRoles`. Later rows replace earlier ones of
// the same NAME, which is how an application's rows win when the caller
// passes the merged list.
function pacClaimsFromRows(rows, context, withRoles, attributes) {
  log.debug("Entering pacClaimsFromRows(). " + rows.length + " row(s).");
  const ctx = context || {};
  const ticked = attributes || [];
  const byName = new Map();
  const dropped = [];
  if (withRoles) {
    const roleClaim = resolvedRoleClaims(ctx);
    Object.keys(roleClaim).forEach(function (name) {
      const values = [].concat(roleClaim[name] || []).map(String)
        .filter(function (one) { return one !== ''; });
      if (values.length && (PAC_CLAIM_NAME.test(name) ||
                            PAC_CLAIM_ID.test(name))) {
        byName.set(name, { name: name, id: pacClaimId(name), type: 'string',
                           values: values, from: 'roles' });
      }
    });
  }
  const entry = ticked.length || rows.some(function (row) {
    return !!row.attribute;
  }) ? resolvedEntryAttributes(ctx) : null;
  rows.forEach(function (row) {
    const type = row.type || 'string';
    let raw;
    if (row.attribute) {
      raw = attributeValuesOf(entry, row.attribute);
      if (!row.multi) {
        raw = raw.slice(0, 1);
      }
      if (!raw.length) {
        // The entry has none: the row adds nothing (#94's rule), and a lower
        // layer of the same name still answers.
        return;
      }
    } else {
      raw = [expandValue(row.value, ctx)];
    }
    const values = raw.map(function (one) {
      return pacClaimValue(one, type);
    });
    if (values.some(function (one) { return one === null; })) {
      dropped.push(row.name);
      return;
    }
    byName.set(row.name, { name: row.name, id: pacClaimId(row.name),
                           type: type, values: values,
                           from: row.attribute ? 'attribute' : 'value' });
  });
  // THE TICKED CATALOGUE (#498), UNDER everything above: a claim id a row or
  // the roles claim already holds is theirs (see the header).
  const taken = new Set(Array.from(byName.values()).map(function (claim) {
    return claim.id;
  }));
  ticked.forEach(function (attribute) {
    const claim = pacCatalogueClaim(entry, attribute);
    if (!claim || taken.has(claim.id)) {
      return;
    }
    if (claim.dropped) {
      dropped.push(attribute);
      return;
    }
    taken.add(claim.id);
    byName.set(attribute, claim);
  });
  if (dropped.length) {
    log.warn(errorCodes.tag('STS-KRB-0200') + 'krb5: the PAC claim(s) ' +
             dropped.join(', ') + ' for "' + String(ctx.username || '') +
             '" have a value that is not their type, and are left out of ' +
             'the ticket. The ticket is issued with the rest.');
  }
  const out = Array.from(byName.values());
  log.debug("Leaving pacClaimsFromRows(). " + out.length + " claim(s).");
  return out;
}

// One ticked catalogue attribute as a PAC claim (#498): every value on the
// entry, as STRING; null when the entry has none (it adds nothing), and
// `dropped` when a value cannot be a PAC string (a NUL). Once per ticked
// attribute while a ticket is built: the hot-path exception, so no
// Entering/Leaving pair.
function pacCatalogueClaim(entry, attribute) {
  const name = String(attribute || '');
  if (!PAC_CLAIM_NAME.test(name)) {
    return null;
  }
  const raw = attributeValuesOf(entry, name);
  if (!raw.length) {
    return null;
  }
  const values = raw.map(function (one) {
    return pacClaimValue(one, 'string');
  });
  const claim = { name: name, id: pacClaimId(name), type: 'string',
                  values: values, from: 'catalogue' };
  if (values.some(function (one) { return one === null; })) {
    claim.dropped = true;
  }
  return claim;
}

// The realm's ticked catalogue attributes for a set, through the slot's
// `selectedAttributes` member (#498), canonically spelled; none without a
// resolver. Wrapped for resolvedJwtClaims()'s reason: a selection that cannot
// be read costs those claims, never the ticket.
function resolvedSelection(id) {
  log.debug("Entering resolvedSelection(). " + id);
  if (!attributeResolver ||
      typeof attributeResolver.selectedAttributes !== 'function') {
    log.debug("Leaving resolvedSelection(). No resolver.");
    return [];
  }
  try {
    const names = [].concat(attributeResolver.selectedAttributes(id) || [])
      .map(String);
    log.debug("Leaving resolvedSelection(). " + names.length + ".");
    return names;
  } catch (e) {
    log.error(errorCodes.tag('STS-REG-0042') +
              'the claim-attribute resolver threw reading the ' + id +
              ' selection and was ignored; the artifact is issued without ' +
              'its ticked attributes: ' + e.message);
    log.debug("Leaving resolvedSelection(). Threw.");
    return [];
  }
}

/**
 * Returns what each named catalogue attribute would be as a PAC claim for one
 * person (#498) — the console's and the API's table beside the checkboxes,
 * built by the function a ticket is.
 *
 * @param context - `username`
 * @param names - the catalogue attribute names, canonically spelled
 * @returns `{ entryFound, byLdap: { <lower-cased name>: { claimId, values,
 *   value, source } } }`, an attribute the entry lacks absent
 */
function kerberosPacAttributeValues(context, names) {
  log.debug("Entering kerberosPacAttributeValues().");
  const ctx = Object.assign({}, context || {});
  ctx.subject = ctx.subject || ctx.username;
  const entry = resolvedEntryAttributes(ctx);
  const byLdap = {};
  (names || []).forEach(function (name) {
    const claim = pacCatalogueClaim(entry, name);
    if (claim && !claim.dropped) {
      byLdap[String(name).toLowerCase()] = {
        claimId: claim.id, values: claim.values,
        value: claim.values.join(', '), source: 'directory' };
    }
  });
  log.debug("Leaving kerberosPacAttributeValues(). " +
            Object.keys(byLdap).length + ".");
  return { entryFound: !!entry, byLdap: byLdap };
}

/**
 * Returns the claims a person's TGT carries in its PAC: the realm's
 * `kerberos-pac` set, with the person's realm-wide roles under it as a
 * string claim (rcbj's decision 3 on #493), and the set's ticked catalogue
 * attributes under both (#498).
 *
 * @param context - `username` (the person), and nothing else is needed
 * @returns `[{ name, id, type, values, from }]`, empty for none
 */
function kerberosPacClaims(context) {
  log.debug("Entering kerberosPacClaims().");
  const ctx = Object.assign({}, context || {});
  ctx.subject = ctx.subject || ctx.username;
  // No application: a TGT is for the KDC, and its roles are the realm-wide
  // ones (the roles of one application are not this person's in general).
  delete ctx.application;
  const out = pacClaimsFromRows(claimSet('kerberos-pac'), ctx, true,
                                resolvedSelection('kerberos-pac'));
  log.debug("Leaving kerberosPacClaims(). " + out.length + " claim(s).");
  return out;
}

/**
 * Returns an application's OWN PAC claims for a person — the rows on its
 * `krb5ClaimsPac`, typed — which the KDC adds to a service ticket for one of
 * its service principal names, winning by name over what the TGT carried.
 *
 * @param application - the application's identifier or service principal
 *   name, or its view
 * @param context - `username`
 * @returns `[{ name, id, type, values, from }]`, empty for none
 */
function kerberosApplicationPacClaims(application, context) {
  log.debug("Entering kerberosApplicationPacClaims().");
  const rows = applicationClaimSet('kerberos-pac', application);
  if (!rows.length) {
    log.debug("Leaving kerberosApplicationPacClaims(). None.");
    return [];
  }
  const ctx = Object.assign({}, context || {});
  ctx.subject = ctx.subject || ctx.username;
  const out = pacClaimsFromRows(rows, ctx, false);
  log.debug("Leaving kerberosApplicationPacClaims(). " + out.length + ".");
  return out;
}

// ---------------------------------------------------------------------------
// WHO HOLDS SOMETHING LIVE THAT A CONFIGURATION CHANGE MOVES (#238).
//
// holdsLiveIssuance() above answers the question for ONE person, which is
// what a directory write asks. A change to an application's permissions, a
// claim set, a claim setting or a federation release list moves a claim for
// EVERY holder of a live token or assertion it shaped, and the fan-out in
// `ssf/ssf.ts` needs them listed: each PERSON once, with the newest live
// artifact of theirs that `match` accepts — the one whose claims are read
// back for the event — and the claim set that artifact was built from.
//
// Access and ID Tokens, and SAML assertions: the three kinds whose CLAIMS a
// relying party holds. A refresh token carries none of them — the tokens it
// mints next are built afresh. One walk of each register, in the ambient
// realm.
//
// **AN APPLICATION'S OWN TOKEN IS A HOLDER OF ITS OWN (#221 P5).** A
// client_credentials token has no person behind it, and is recorded under its
// client (recordToken() above files `username` as the client_id). Until #221
// it was listed here as though that client_id were a person, and the fan-out
// sent an `iss_sub` "user" nobody had. It is listed under `application:` and
// the client_id now, with `application` set on the row and on what `match`
// sees, so `ssf.ts` names the application (`applicationClaimsEmit()`).
// ---------------------------------------------------------------------------
const SET_OF_KIND = { access_token: 'access_token', id_token: 'id_token',
                      'SAML 2.0': 'saml2', 'SAML 1.1': 'saml11' };

// The application a token record is an application's OWN token for: the
// client of a client_credentials grant, or '' for a token with a person
// behind it (#221 P5).
/**
 * Returns the application a token is that application's own token for (a
 * client_credentials grant's client), or '' for a person's token.
 *
 * @param record - a token record
 * @returns the client_id, or ''
 */
function applicationOfToken(record) {
  log.debug("Entering applicationOfToken().");
  const one = record || {};
  const out = one.grant === 'client_credentials'
    ? String(one.client_id || one.username || '') : '';
  log.debug("Leaving applicationOfToken(). " + (out || '(a person\'s)'));
  return out;
}

/**
 * Lists every person holding a live access token, ID Token or SAML assertion,
 * each with the newest such artifact and its claim set — and every
 * application holding a live token of its own (client_credentials), as a row
 * with `application` set and no `username`.
 *
 * @param match - a predicate over the artifacts to consider; all when omitted
 * @returns the bearers
 */
function liveClaimBearers(match) {
  log.debug("Entering liveClaimBearers().");
  const accept = typeof match === 'function' ? match : function () {
    return true;
  };
  const nowMs = Date.now();
  const newest = new Map();
  const keep = function (username, sub, record, fromSet, at) {
    const held = newest.get(username);
    if (!held || at > held.at) {
      newest.set(username, { username: username, sub: sub, record: record,
                             claimSet: fromSet, at: at });
    }
  };
  // Keyed apart from every person: a username cannot carry the prefix's
  // NUL, so an application and a person of the same name are two holders.
  const keepApplication = function (application, record, fromSet, at) {
    log.debug("Entering keepApplication(). " + application);
    const key = '\u0000application:' + application;
    const held = newest.get(key);
    if (!held || at > held.at) {
      newest.set(key, { username: '', sub: '', application: application,
                        record: record, claimSet: fromSet, at: at });
    }
    log.debug("Leaving keepApplication().");
  };
  // EVERY RECORD, held or not (#820 part 3): a claim reshaped reaches every
  // live bearer, and on demand `forEach` would see only the recent ones.
  // A walk of the store, for a configuration change, which is rare.
  tokens.scan(function (record) {
    const fromSet = SET_OF_KIND[record.kind];
    if (!fromSet || !record.username) {
      return;
    }
    const state = tokenStateOf(record, nowMs);
    if (state !== 'valid' && state !== 'no expiry stated') {
      return;
    }
    const application = applicationOfToken(record);
    if (!accept(Object.assign({}, record, { claimSet: fromSet,
                                            application: application }))) {
      return;
    }
    if (application) {
      keepApplication(application, record, fromSet,
                      Number(record.iat || 0) * 1000);
      return;
    }
    keep(String(record.username), String(record.sub || ''), record, fromSet,
         Number(record.iat || 0) * 1000);
  });
  allArtifacts().forEach(function (one) {
    // A Kerberos ticket is a holder only when its PAC carried claims from the
    // PAC set (#493): recordTicket() files `claimSet` and the person's
    // `username` (its `subject` is a principal, name@REALM) on that row alone.
    const fromSet = SET_OF_KIND[one.kind] ||
      (one.claimSet === 'kerberos-pac' ? 'kerberos-pac' : '');
    const holder = fromSet === 'kerberos-pac' ? one.username : one.subject;
    if (!fromSet || !holder) {
      return;
    }
    const state = artifactStateOf(withRevocation(one), nowMs);
    if (state === 'revoked' || state === 'expired') {
      return;
    }
    const shaped = { claimSet: fromSet, kind: one.kind,
                     username: String(holder),
                     audience: String(one.audience || one.service || ''),
                     client_id: String(one.audience || ''), scope: '' };
    if (!accept(shaped)) {
      return;
    }
    keep(String(holder), '', shaped, fromSet,
         Number(one.issuedAt || 0));
  });
  const out = Array.from(newest.values());
  log.debug("Leaving liveClaimBearers(). " + out.length + " holder(s).");
  return out;
}

// THE VALUES `names` HAVE NOW in the claim set `setId`, for the holder of
// `record` (a row liveClaimBearers() answered): what jwtClaims() or
// samlAttributes() would build for that person and that audience today, the
// federation release policy included — `null` for a name the artifact would
// no longer carry, which is how CAEP token-claims-change says a claim is
// gone. A SAML attribute's value is its one value, or the list of several.
/**
 * Returns the values some claims would have now, in a claim set, for the holder
 * of an artifact; null for a name the artifact would no longer carry.
 *
 * @param setId - the claim set id
 * @param record - a row `liveClaimBearers()` answered
 * @param names - the claim names
 * @returns the values by name
 */
function claimValuesFor(setId, record, names) {
  log.debug("Entering claimValuesFor(). set=" + setId);
  const held = record || {};
  // An application's own token (#221 P5) is built for no person: its
  // claims are what an issuance with no username would carry — the
  // application's roles among them (resolvedRoleClaims()).
  const person = applicationOfToken(held) ? '' : String(held.username || '');
  const context = { username: person,
                    subject: person,
                    sub: String(held.sub || ''),
                    client_id: String(held.client_id || ''),
                    audience: String(held.audience || '') };
  const out = {};
  if (setId === 'kerberos-pac') {
    // What the person's next TGT would carry (#493): a ticket already issued
    // carries the old claims until it expires, which is what the event says.
    const claims = kerberosPacClaims(context);
    (names || []).forEach(function (name) {
      const found = claims.filter(function (one) {
        return one.name === name;
      })[0];
      out[name] = found ? (found.values.length === 1 ? found.values[0]
                                                     : found.values.slice(0))
                        : null;
    });
  } else if (setId === 'saml2' || setId === 'saml11') {
    const attributes = samlAttributes(setId, context);
    (names || []).forEach(function (name) {
      const found = attributes.filter(function (attribute) {
        return attribute.name === name;
      })[0];
      if (!found) {
        out[name] = null;
        return;
      }
      const values = Array.isArray(found.values) ? found.values
        : [found.value];
      out[name] = values.length === 1 ? values[0] : values.slice(0);
    });
  } else {
    const claims = jwtClaims(setId, context);
    (names || []).forEach(function (name) {
      out[name] = claims[name] !== undefined ? claims[name] : null;
    });
  }
  log.debug("Leaving claimValuesFor(). " + Object.keys(out).length +
            " claim(s).");
  return out;
}

// EVERY CLAIM NAME `setId` WOULD CARRY for `username` with no audience — so
// with no federation release policy applied, which releaseFilterFor() finds
// only by a client or an audience. The candidates a release list can
// withhold (#238, `federation/federation.js`).
/**
 * Returns every claim name a set would carry for a person, with no release
 * policy applied.
 *
 * @param setId - the claim set id
 * @param username - the person
 * @returns the names
 */
function claimNamesFor(setId, username) {
  log.debug("Entering claimNamesFor(). set=" + setId);
  const context = { username: String(username || ''),
                    subject: String(username || '') };
  const out = setId === 'kerberos-pac'
    ? kerberosPacClaims(context).map(function (claim) { return claim.name; })
    : (setId === 'saml2' || setId === 'saml11')
    ? samlAttributes(setId, context).map(function (attribute) {
      return attribute.name;
    })
    : Object.keys(jwtClaims(setId, context));
  log.debug("Leaving claimNamesFor(). " + out.length + " name(s).");
  return out;
}

// ---------------------------------------------------------------------------
// THE CLAIM SETS WERE RESHAPED (#238): CAEP token-claims-change to every
// person holding a live artifact built from one of `sets` (and, where given,
// that `match` accepts — a release list's application), naming `names` — an
// array, or a function of the holder where they differ per holder — with the
// values that artifact would carry now (claimValuesFor()). The doors are
// setClaimSet() below, `claim_attributes.ts`'s setSelection(), a claim
// setting written through `config.js`, and a federation release list. The
// UserInfo set moves no issued claim: it is re-read on every call, and no
// artifact is listed under it.
//
// Through `ssf/account_signals.ts`'s claimsFanOut(), LAZILY required — it is
// SSF's library, and this module is loaded long before — which walks the
// holders in slices after this call has returned, and never throws.
// ---------------------------------------------------------------------------
/**
 * Sends CAEP token-claims-change to every person holding a live artifact built
 * from the changed claim sets. Never throws.
 *
 * @param change - `sets`, `names` (a list, or a function of the holder),
 *   `match`, `protocol` and `why`
 */
function announceClaimsReshaped(change) {
  log.debug("Entering announceClaimsReshaped().");
  const asked = change || {};
  const sets = Array.isArray(asked.sets) ? asked.sets : [];
  if (!sets.length) {
    log.debug("Leaving announceClaimsReshaped(). No set.");
    return;
  }
  try {
    require('../ssf/account_signals').claimsFanOut({
      protocol: String(asked.protocol || 'Claim configuration'),
      initiatingEntity: 'admin',
      reasonAdmin: String(asked.why || 'The claim configuration changed'),
      reasonUser: 'How information about you is put into tokens changed, ' +
                  'and tokens already issued to you carry the old form.',
      match: function (token) {
        return sets.indexOf(token.claimSet) >= 0 &&
               (typeof asked.match !== 'function' || asked.match(token));
      },
      claimsFor: function (bearer) {
        const names = typeof asked.names === 'function'
          ? asked.names(bearer) : asked.names;
        return names && names.length
          ? claimValuesFor(bearer.claimSet, bearer.record, names) : null;
      } });
  } catch (e) {
    log.warn('admin: a token-claims-change for "' + String(asked.why || '') +
             '" could not be started: ' + ((e && e.message) || e));
  }
  log.debug("Leaving announceClaimsReshaped().");
}

// The four sets an issued artifact is built from, which every claim setting
// shapes.
/**
 * The four claim sets an issued artifact is built from.
 */
const ISSUED_CLAIM_SETS = ['access_token', 'id_token', 'saml2', 'saml11'];

// FOUR ANSWERS FOR AN ARTIFACT SINCE 2026-09-05, AND THE FOURTH REVERSED A
// DOCUMENTED DECISION.
//
// This function had three, and said so: "nothing that is not a JWT can be
// revoked here, so 'revoked' is not among them." That was a true statement
// about the WORLD — nothing consults this service when a SAML assertion or a
// Kerberos ticket is presented, so no mark here can stop one working — and it
// was the wrong statement about this REGISTER, which is what the function
// actually reports on.
//
// **WHAT THIS SERVICE KNOWS AND WHAT A RELYING PARTY WILL HONOUR ARE TWO
// DIFFERENT CLAIMS, AND MERGING THEM COST THE ONE THAT COULD BE TRUE.** An
// identity provider that has signed somebody out has a POSITION on every
// credential it issued them, and being unable to enforce it does not make it
// unavailable to say. Three things now depend on its being said:
//
//   * A global logout can report what it invalidated rather than only what it
//     could reach, which is what makes "everything for this person is dead" a
//     checkable claim instead of a hope.
//   * CAEP can carry it. `ssf/caep.ts` transmits a Security Event Token the
//     moment a session is revoked, and a receiver that acts on one has been
//     told about an assertion this service considers dead — which is the
//     channel SAML and Kerberos do not have.
//   * SAML Single Logout can carry it for the assertions that came from a
//     browser profile.
//
// **WHAT HAS NOT CHANGED IS THE ONLY THING THAT MATTERED IN THE OLD
// SENTENCE.** A revoked assertion still verifies. A revoked service ticket
// still decrypts with the key its service holds. A revoked SVID still chains
// to the bundle. This service is not consulted and cannot become consulted, so
// a holder that was not TOLD goes on using it until it expires — and that is
// why `revocationReach` rides on every row of the issued list beside
// `revocable`: the two are different questions and one field answering both is
// how this got merged in the first place.
//
// IT DELIBERATELY DOES NOT APPLY `oauth2.clockSkewS`, and that is not the
// disagreement tokenStateOf() warns about. That setting exists so this page
// agrees with the endpoint that will read the token back, and there is no such
// endpoint for a SAML assertion or a Kerberos ticket: nothing here reads one of
// those back at all, so there is nothing to agree with, and an OAuth allowance
// silently stretching a ticket's lifetime on a page would be this service
// inventing a tolerance that its KDC (which has `krb5.clockSkew`, a different
// setting with a different owner) never applied.
//
// REVOKED BEATS EXPIRED, the way it does for a token: a credential this service
// has disowned is disowned whether or not its window has also closed, and
// reporting the expiry would hide the act.
function artifactStateOf(record, nowMs) {
  log.debug("Entering artifactStateOf().");
  // THE SHARED REGISTER FIRST: the flag on the record is this process's own
  // copy of the answer and is absent on a row that came through the fan-in.
  if (artifactRevocation(record)) {
    log.debug("Leaving artifactStateOf().");
    return 'revoked';
  }
  if (!record.expiresAt) {
    log.debug("Leaving artifactStateOf().");
    return 'no expiry stated';
  }
  log.debug("Leaving artifactStateOf().");
  return record.expiresAt <= nowMs ? 'expired' : 'valid';
}

// ---------------------------------------------------------------------------
// MARKING ONE ARTIFACT — AND THE REGISTER BESIDE THE RECORD THAT THIS COMMENT
// ONCE ARGUED AGAINST.
//
// **SUPERSEDED ON 2026-09-08**: the mark is written to `revokedArtifacts` (see
// the block above that store) as well as to the record, because with request
// workers the record a console acts on is often another process's copy. What
// follows is the original argument, kept because its premise is what expired.
//
// `revoke()` above keeps a per-realm register of revoked jtis as well as the
// flag on the record, and its comment says why: RFC 7009 lets a caller revoke a token
// this registry never saw, and a jti can be revoked whose record has already
// been dropped to `MAX_TOKENS`. The set is authoritative there because
// `/oauth2/introspect` asks it about tokens this file may no longer hold.
//
// **NOTHING EVER ASKS ABOUT AN ARTIFACT.** That is the whole property this
// service cannot change, and here it makes the design simpler rather than
// harder: there is no endpoint that could be handed an AssertionID, so a set
// outliving the record would answer a question nobody can ask. The flag on the
// record is the mark, and when the record is forgotten to `MAX_ARTIFACTS` so is
// the mark — which is correct, because at that point this service has no
// position on that credential to state.
// ---------------------------------------------------------------------------
/**
 * Marks a non-JWT artifact revoked: this service's own position. Its own
 * WS-Trust endpoint refuses a revoked SAML assertion; nothing else consults
 * it when one is presented.
 *
 * @param record - the artifact's record
 * @param via - which door marked it
 * @returns false when there is no record or it is already marked
 */
function revokeArtifact(record, via) {
  log.debug("Entering revokeArtifact(). kind=" + (record && record.kind));
  if (!record || artifactRevocation(record)) {
    // ALREADY REVOKED: indexed by its ID again, so a revocation made before
    // `revokedAssertionIds` existed is enforced once it is revoked again.
    if (record) {
      indexAssertionRevocation(record, true);
    }
    log.debug("Leaving revokeArtifact(). It was already revoked or absent.");
    return false;
  }
  record.revoked = true;
  record.revokedAt = Date.now();
  record.revokedVia = via || 'unstated';
  // AND INTO THE SHARED REGISTER, which is the half that survives this row
  // belonging to another process. See revokedArtifacts above.
  if (record.key) {
    revokedArtifacts.set(record.key,
                         { at: record.revokedAt, via: record.revokedVia });
  }
  indexAssertionRevocation(record, true);
  log.info('admin: the ' + record.kind + ' ' +
           (record.id || '(no identifier)') +
           ' is marked revoked (' + (via || 'unstated') + '). THE HOLDER ' +
           'CANNOT BE TOLD. This service\'s own WS-Trust endpoint refuses ' +
           'a revoked SAML assertion; no other relying party consults this ' +
           'service when one is presented.');
  log.debug("Leaving revokeArtifact(). Marked.");
  return true;
}

/**
 * Clears an artifact's revocation mark.
 *
 * @param record - the artifact's record
 * @returns false when there is no record or it was not marked
 */
function restoreArtifact(record) {
  log.debug("Entering restoreArtifact().");
  if (!record || !artifactRevocation(record)) {
    log.debug("Leaving restoreArtifact(). It was not revoked.");
    return false;
  }
  record.revoked = false;
  record.revokedAt = 0;
  record.revokedVia = '';
  if (record.key) {
    revokedArtifacts.delete(record.key);
  }
  indexAssertionRevocation(record, false);
  log.debug("Leaving restoreArtifact(). Restored.");
  return true;
}

// THE ARTIFACT BY THE HANDLE THE ISSUED LIST GAVE IT. `key` rather than `id`,
// for the reason recordArtifact() gives: a Kerberos ticket has no identifier
// anybody can quote, and a console button has to be able to name every row.
/**
 * Returns an artifact by the handle the issued list gave it.
 *
 * @param key - the handle
 * @returns the record, or null
 */
function artifactByKey(key) {
  log.debug("Entering artifactByKey(). key=" + key);
  const wanted = String(key == null ? '' : key).trim();
  if (!wanted) {
    log.debug("Leaving artifactByKey(). Nothing was asked for.");
    return null;
  }
  // ACROSS EVERY PROCESS'S ROWS. The console offers Revoke on rows it drew
  // from the merged list, so looking the handle up in this process's segment
  // alone would 404 on most of them in a pool — and the key is unique per
  // process now (ARTIFACT_TAG), so a merged search cannot match the wrong one.
  const found = allArtifacts().filter(function (record) {
    return record.key === wanted;
  });
  log.debug("Leaving artifactByKey(). " + found.length + " match(es).");
  return found.length ? found[0] : null;
}

// EVERY ARTIFACT A PREDICATE PICKS, marked in one act — the artifact half of
// revokeWhere(), and separate from it for the reason the two state functions
// are separate: one store each, and a single function walking both would have
// to be told which kind of predicate it was given.
/**
 * Marks every artifact a predicate picks as revoked, in one act.
 *
 * @param predicate - chooses the artifact records to mark
 * @param via - which door marked them
 * @returns how many were newly marked
 */
function revokeArtifactsWhere(predicate, via) {
  log.debug("Entering revokeArtifactsWhere().");
  let count = 0;
  // ACROSS EVERY PROCESS'S ROWS, not only this one's: a bulk revocation that
  // silently skipped the artifacts another worker issued would revoke a
  // different set from the one the caller was shown. `revokeArtifact()` writes
  // the shared register, so a row from the fan-in is marked properly even
  // though the copy it is marked on is thrown away with this list.
  allArtifacts().forEach(function (record) {
    if (artifactRevocation(record)) return;
    if (!predicate(record)) return;
    if (revokeArtifact(record, via)) count += 1;
  });
  log.debug("Leaving revokeArtifactsWhere(). Marked " + count +
            " artifact(s).");
  return count;
}

// ---------------------------------------------------------------------------
// EVERY PROCESS'S ARTIFACTS, IN ONE ARRAY (2026-09-08).
//
// `artifacts` is `merge: 'own'` — an append-only ARRAY, so each process keeps
// its own segment and what another one issued arrives through the replication
// fan-in rather than in this array. `metrics()` had always added the fan-in to
// its COUNT; the two functions that BUILD the list did not, so the number and
// the table disagreed. With request workers the table was simply wrong — a
// WS-Trust assertion issued on one worker was absent from `GET
// /admin-api/tokens` answered by another, which `sts_admin_api_operations`
// reported as an issuance that had left no row.
//
// **IT IS ONE FUNCTION BECAUSE FIXING ONE READER IS HOW THIS HAPPENED.**
// `artifactList()` was fanned in first and `issuedList()` — the one that
// endpoint actually calls — was still walking the bare array, so the failure
// did not move at all. Both go through here now.
//
// THE MUTATING READERS USE IT TOO, AND THAT NEEDED A SECOND CHANGE. A record
// from the fan-in is a COPY of another process's row, so marking it revoked
// here would once have been a no-op that looked like a revocation — which is
// exactly what shipped for a few hours, and what
// `sts_admin_api_operations` caught as "it reads valid". The mark lives in the
// shared `revokedArtifacts` register now rather than only on the record, so
// marking a copy is effective and every process sees it.
// ---------------------------------------------------------------------------
function allArtifacts() {
  log.debug("Entering allArtifacts().");
  let all = artifacts.slice(0);
  const others = replication.remoteRows('admin_stats.artifacts', undefined, '');
  if (!others.length) {
    log.debug("Leaving allArtifacts().");
    // THE ORDINARY CASE — one process — and it costs one array copy.
    return all;
  }
  others.forEach(function (rows) {
    if (Array.isArray(rows)) {
      all = all.concat(rows);
    }
  });
  log.debug("Leaving allArtifacts().");
  return all;
}

/**
 * Lists every recorded non-JWT artifact with its state against the clock,
 * merged across processes.
 *
 * @returns the artifact rows
 */
function artifactList() {
  log.debug("Entering artifactList().");
  const nowMs = Date.now();
  const out = allArtifacts().map(function (one) {
    const record = withRevocation(one);
    return Object.assign({ state: artifactStateOf(record, nowMs) }, record);
  }).sort(function (a, b) { return b.issuedAt - a.issuedAt; });
  log.debug("Leaving artifactList(). " + out.length + " artifact(s), " +
            artifacts.length + " of them this process's own.");
  return out;
}

// ---------------------------------------------------------------------------
// Everything issued, in one list.
//
// The tokens page draws JWTs, SAML assertions and Kerberos tickets in a single
// table, and the merge happens HERE rather than there: which artifact belongs
// beside a token, and what "still valid" means for each, are statements about
// the state this file holds. admin.js renders what it is handed.
//
// The families keep their own fields — a ticket has an enc-type and no scope,
// an assertion has an audience and no client_id — and gain four in common,
// which are the four every row of that table needs whatever it is:
//
//   family        'token', 'assertion' or 'ticket'
//   state         against the same clock, from the two functions above
//   expiresAtMs   MILLISECONDS. A JWT's `exp` is seconds and an artifact's
//                 `expiresAt` is already milliseconds, and a single table cannot
//                 sort or compare two units. Getting this wrong reads as every
//                 token having expired in 1970.
//   identifier    the jti or the AssertionID — and the empty string for a Kerberos
//                 ticket, which genuinely has none to quote; see the page.
//
// OID4VCI credentials are recorded here too and are deliberately NOT in this
// list: they are counted on the metrics page and listed nowhere. That is a gap
// rather than a principle — a credential is as much an issued artifact as an
// assertion is — and closing it means adding a fourth entry to ISSUED_FAMILIES
// below and a column mapping in admin.js, not anything harder.
// ---------------------------------------------------------------------------
/**
 * The families the issued list groups by (tokens, assertions, Kerberos tickets,
 * SVIDs), each with its kinds and a sentence on where they are issued.
 */
const ISSUED_FAMILIES = [
  { family: 'token', label: 'JWTs', kinds: TOKEN_KINDS,
    what: 'every JWT this service signs: access tokens, ID Tokens, refresh ' +
          'tokens, the signed UserInfo response and the OID4VP Request ' +
          'Object' },
  { family: 'assertion', label: 'SAML assertions', kinds: ['SAML 2.0', 'SAML ' +
      '1.1'],
    what: 'issued through WS-Trust (SAML 2.0 and SAML 1.1 token types) and ' +
          'through WS-Federation sign-in' },
  { family: 'ticket', label: 'Kerberos tickets',
    kinds: ['Kerberos TGT', 'Kerberos ' +
      'service ticket'],
    what: 'issued by the KDC over raw TCP and UDP 88 and over MS-KKDCP, and ' +
          'used by the Kerberos-protected service and by SPNEGO' },
  { family: 'svid', label: 'SPIFFE SVIDs',
    kinds: ['SVID (X.509)', 'SVID (JWT)'],
    what: 'issued over the SPIFFE Workload API and by the SPIRE Server ' +
          'API\'s SVID service. NONE OF THEM IS REVOCABLE from ' +
          '/admin/tokens, unlike every kind above it: SPIFFE has no ' +
          'revocation — the answer is a short lifetime and rotation — so a ' +
          'button there would be a lie of exactly the kind this console ' +
          'avoids' }
];

// kind -> family, for the artifacts. One map built from the structure above
// rather than a prefix test on the kind string, so the filter's list of kinds
// and the list this function admits cannot drift apart: a kind the filter
// offers and this map does not know would be a dropdown entry that always
// matches nothing.
const FAMILY_BY_ARTIFACT_KIND = {};
ISSUED_FAMILIES.forEach(function (entry) {
  if (entry.family === 'token') return;
  entry.kinds.forEach(function (kind) {
    FAMILY_BY_ARTIFACT_KIND[kind] = entry.family;
  });
});

/**
 * Lists every issued token and artifact in one table, each with its family,
 * state, expiry in milliseconds and identifier.
 *
 * @returns the rows
 */
function issuedList(onlyTokens, withArtifacts) {
  log.debug("Entering issuedList().");
  const nowMs = Date.now();
  const out = [];
  // `onlyTokens`: these token records alone, as rows, and no artifacts —
  // `issuedById()`'s one jti (#820 part 3). `withArtifacts` (2026-10-22):
  // those artifacts beside them, for the store-backed lists, which read
  // their tokens from the store and the artifacts from every process.
  const artifactRows = withArtifacts !== undefined ? withArtifacts
    : (onlyTokens ? [] : allArtifacts());
  (onlyTokens || tokens).forEach(function (record) {
    out.push(Object.assign(viewOfTokenRecord(record, 'issued'), {
      family: 'token',
      state: tokenStateOf(record, nowMs),
      expiresAtMs: record.exp ? record.exp * 1000 : 0,
      identifier: record.jti || '',
      // See the artifact branch below for what this answers and why it is not
      // `revocable`. A JWT revoked here is refused at /oauth2/introspect,
      // UserInfo and the refresh grant, which is a client-visible fact rather
      // than a note in this register.
      revocationReach: 'protocol'
    }));
  });
  (artifactRows || []).forEach(function (one) {
    const record = withRevocation(one);
    const family = FAMILY_BY_ARTIFACT_KIND[record.kind];
    // A credential, or a kind added to the registry and not to the structure
    // above. Skipped rather than shown under a family nothing can filter by.
    if (!family) return;
    out.push(Object.assign({}, record, {
      family: family,
      state: artifactStateOf(record, nowMs),
      expiresAtMs: record.expiresAt || 0,
      identifier: record.id || '',
      // Stated rather than left undefined, for the reason `revocable` below is:
      // every reader of this list asks the same question of every row, and a
      // member that is absent on three families out of four is a member every
      // one of them has to test for existence before testing for value. No
      // artifact belongs to a token response — OAuth is the only family here
      // that issues several credentials in one act — so the honest answer is
      // the empty one, and issuedSets() reads it as "a set of your own".
      setId: '',
      // REVOCABLE SINCE 2026-09-05, AND IT WAS `false` HERE UNTIL THAT DAY.
      // See artifactStateOf() for the argument. What decides it is whether this
      // service can HOLD A POSITION on the credential, which it can for
      // anything it issued and still remembers — and `revocationReach` below
      // carries the other half of the question, which used to be folded into
      // this one field and is the reason the two got confused.
      //
      // A row whose record has been dropped to `MAX_ARTIFACTS` is not here to
      // be revoked, which is the honest end of it: at that point this service
      // has no position on that credential to state.
      revocable: true,
      // WHAT A REVOCATION HERE ACTUALLY REACHES, and it is the field to read
      // before writing any sentence on any page about what a button does.
      //
      //   'protocol'    the revocation is HONOURED somewhere a client will
      //                 meet it: introspection reports the token inactive,
      //                 UserInfo refuses it, the refresh grant fails. Every
      //                 JWT is this.
      //   'record-only' this service's own position, and NOTHING ELSE. The
      //                 credential still verifies, still decrypts, still
      //                 chains — because nothing consults this service when it
      //                 is presented and nothing can be made to. Every
      //                 assertion, ticket and SVID is this.
      //
      // The second is not a lesser version of the first and must never be
      // drawn as one. It is what a global logout can SAY, what CAEP can
      // TRANSMIT, and what SAML Single Logout can carry for the assertions
      // that came from a browser profile — and for a WS-Trust assertion it is
      // the whole of what exists, because that protocol has no logout at all.
      revocationReach: 'record-only'
    }));
  });
  // THE ORDER THE ROWS WERE RECORDED IN, before the sort below destroys it, and
  // it is not the same thing as `issuedAt`. Both stores keep insertion order —
  // a Map iterates in it and the artifact array is pushed to — but `issuedAt`
  // is a millisecond, and the three tokens of one response are minted well
  // inside one. So sorting by the timestamp alone leaves the members of a set
  // in whatever order the sort happened to be stable in, and the set page would
  // print the refresh token above the access token that was issued before it.
  // issuedSets() sorts its members by this and gets issuance order exactly.
  out.forEach(function (row, index) { row.order = index; });
  // Newest first, across all three families together — the point of one table
  // is that a sign-in which produced an ID Token and a SAML assertion shows
  // both, next to each other, in the order they happened. Ties broken by the
  // ordinal above rather than left to the sort's stability, so two credentials
  // minted in the same millisecond are ALWAYS the later one first.
  out.sort(function (a, b) {
    return (b.issuedAt - a.issuedAt) || (b.order - a.order);
  });
  log.debug("Leaving issuedList(). " + out.length + " row(s) across " +
            ISSUED_FAMILIES.length + " family/families.");
  return out;
}

// ---------------------------------------------------------------------------
// ONE KIND OF ARTIFACT, AS `issuedList()` WOULD LIST IT (#352, 2026-09-29).
//
// `/admin/sessions` (through `logout.liveSessions()`) wanted the Kerberos
// ticket-granting tickets and built `issuedList()` to find them: every token
// copied and given a state, every artifact of every kind given one, all of it
// sorted — up to five thousand tokens on each request, to keep a handful of
// tickets. This walks the artifacts once, keeps the kind asked for, and
// builds each kept row by the artifact branch of `issuedList()` — the same
// members, the same state against the same clock — in the same order that
// list would have put them in: newest first, and among equal instants the one
// recorded later first.
// ---------------------------------------------------------------------------
/**
 * Lists the issued artifacts of one kind, each as `issuedList()` would list
 * it, newest first.
 *
 * @param kind - the artifact kind, such as `Kerberos TGT`
 * @returns the rows
 */
function issuedArtifactsOfKind(kind) {
  log.debug("Entering issuedArtifactsOfKind(). kind=" + kind);
  const nowMs = Date.now();
  const family = FAMILY_BY_ARTIFACT_KIND[kind];
  const out = [];
  if (!family) {
    log.debug("Leaving issuedArtifactsOfKind(). Not a listed kind.");
    return out;
  }
  allArtifacts().forEach(function (one, index) {
    if (!one || one.kind !== kind) {
      return;
    }
    const record = withRevocation(one);
    out.push(Object.assign({}, record, {
      family: family,
      state: artifactStateOf(record, nowMs),
      expiresAtMs: record.expiresAt || 0,
      identifier: record.id || '',
      setId: '',
      revocable: true,
      revocationReach: 'record-only',
      order: index
    }));
  });
  out.sort(function (a, b) {
    return (b.issuedAt - a.issuedAt) || (b.order - a.order);
  });
  log.debug("Leaving issuedArtifactsOfKind(). " + out.length + " row(s).");
  return out;
}

// ---------------------------------------------------------------------------
// THE SAME LIST, GROUPED INTO WHAT WAS ISSUED TOGETHER.
//
// **This is what /admin/tokens draws, and the reason it is a different list
// from the one above.** A person redeeming an authorization code gets back an
// access token, an ID Token and a refresh token in ONE reply, and a table that
// prints them as three rows makes the reader reassemble by eye the one thing
// the protocol handed over whole. OAuth 2.0 and OIDC are the ONLY families here
// that do that: a SAML assertion, a Kerberos ticket and an SVID are each one
// credential from one act, so each is a set of one and says so.
//
// A SET IS ONE RESPONSE AND NOT ONE GRANT. Refreshing produces a new set beside
// the old one rather than a fourth member of it — every credential in a set
// shares an issued instant and a grant, and a set that grew over an afternoon
// could say neither. What joins the generations of a grant is the refresh
// lineage, which is a different relation and is drawn as one at
// /admin/tokens/credential.
//
// THE SET'S OWN FIELDS ARE DERIVED AND THREE OF THEM ARE NOT WHAT A READER
// FIRST EXPECTS:
//
//   state          the state every member shares, or 'mixed'. A set whose
//                  access token has expired while its refresh token is still
//                  valid is neither expired nor valid, and reporting either
//                  would be this list deciding which member matters. `states`
//                  carries the breakdown, and the STATE FILTER matches a set
//                  when ANY member holds the state asked for — so filtering for
//                  'revoked' still finds the set a revoked access token is in,
//                  which is the row somebody looking for it wants.
//   expiresAtMs    the EARLIEST member's, which is when the set starts to come
//                  apart rather than when it is finished. `lastExpiresAtMs` is
//                  the other end. One column cannot carry both and the earlier
//                  one is the one somebody debugging a refused call needs.
//   issuedAt       the earliest member's, which is when the response was
//                  produced. They are within a millisecond of each other in
//                  practice; taking the earliest rather than the latest means
//                  the set sorts where its first credential did.
//
// `setKey` is what a page addresses a set BY, and it is not `setId`: a row with
// no set id is a set of its own and needs a handle too, so it gets `one:` and
// this service's own key for that row (a jti, `no-jti-N`,
// `artifact-<process tag>-N`). Every row therefore has one, including a
// Kerberos ticket, which is the family with no identifier of its own to quote.
// ---------------------------------------------------------------------------
/**
 * Groups the issued list into the sets one response issued together.
 *
 * @returns the sets, each with its key, members, states and kinds
 */
function issuedSets() {
  log.debug("Entering issuedSets().");
  const out = groupIssued(issuedList());
  log.debug("Leaving issuedSets(). " + out.length + " set(s).");
  return out;
}

// The rows of `issuedList()` grouped into sets — the body of `issuedSets()`,
// taken out so that the store-backed lists below (2026-10-22, #820) group
// the rows they read exactly as the held list is grouped.
/**
 * Groups issued rows into the sets one response issued together.
 *
 * @param rows - rows in `issuedList()`'s shape and order
 * @returns the sets
 */
function groupIssued(rows) {
  log.debug("Entering groupIssued().");
  const byKey = new Map();
  const order = [];
  rows.forEach(function (row) {
    const key = row.setId ? 'set:' + row.setId :
                'one:' + (row.key || row.identifier || '');
    let set = byKey.get(key);
    if (!set) {
      set = { setKey: key, setId: row.setId || '', members: [] };
      byKey.set(key, set);
      order.push(set);
    }
    set.members.push(row);
  });
  const out = order.map(function (set) {
    // Issuance order within the set, which is the order the token endpoint
    // minted them in: access token, then refresh token, then ID Token. See the
    // ordinal in issuedList() for why the timestamp cannot do this.
    const members = set.members.slice()
                               .sort(function (a, b) {
                                 return a.order - b.order;
                               });
    const first = members[0];
    const states = {};
    let shared = '';
    let mixed = false;
    let earliestIssued = 0;
    let earliestExpiry = 0;
    let latestExpiry = 0;
    let revocable = 0;
    let revoked = 0;
    members.forEach(function (row) {
      states[row.state] = (states[row.state] || 0) + 1;
      if (!shared) {
        shared = row.state;
      } else if (shared !== row.state) {
        mixed = true;
      }
      if (!earliestIssued ||
          row.issuedAt < earliestIssued) earliestIssued = row.issuedAt;
      // A member with NO expiry stated is skipped on both ends rather than
      // counted as zero: zero would make every set containing one look as
      // though it had already expired in 1970, which is the units bug
      // issuedList()'s `expiresAtMs` comment warns about, arrived at from the
      // other direction.
      if (row.expiresAtMs) {
        if (!earliestExpiry ||
            row.expiresAtMs < earliestExpiry) earliestExpiry = row.expiresAtMs;
        if (row.expiresAtMs > latestExpiry) latestExpiry = row.expiresAtMs;
      }
      if (row.revocable) revocable += 1;
      if (row.state === 'revoked') revoked += 1;
    });
    // The kinds IN ISSUANCE ORDER and de-duplicated. A set never holds two of a
    // kind today — one response carries at most one of each — but a duplicate
    // would print as `access_token + access_token` rather than being noticed,
    // and the check costs one lookup.
    const kinds = [];
    members.forEach(function (row) {
      if (kinds.indexOf(row.kind) < 0) kinds.push(row.kind);
    });
    return {
      setKey: set.setKey,
      setId: set.setId,
      // Whether this is a GROUP or a single credential standing in for one.
      // The page reads it to decide whether to say "3 credentials" or to draw
      // the row as the one thing it is, and a test reads it to assert that
      // nothing outside OAuth ever groups.
      grouped: members.length > 1,
      size: members.length,
      kinds: kinds,
      // The families present. One in every case that can occur — a set id is
      // minted by the OAuth issuance sites and nothing else records one — but
      // derived rather than assumed, so a family that starts grouping later
      // does not silently report itself as `token`.
      families: members.reduce(function (list, row) {
        if (list.indexOf(row.family) < 0) list.push(row.family);
        return list;
      }, []),
      family: first.family,
      state: mixed ? 'mixed' : shared,
      states: states,
      issuedAt: earliestIssued,
      expiresAtMs: earliestExpiry,
      lastExpiresAtMs: latestExpiry,
      // Taken from the FIRST member rather than merged, because every member of
      // a set was issued by one act to one party for one person: the access
      // token and the ID Token of one response disagree about `aud` by design
      // and about nothing else. The ID Token's audience is the client and the
      // access token's is the resource server, which is why the party column
      // reads `client_id` — see partyCell() — and why merging audiences here
      // would produce a party that was never named.
      username: first.username || '',
      sub: first.sub || '',
      client_id: first.client_id || '',
      audience: first.audience || '',
      scope: first.scope || '',
      sessionId: first.sessionId || '',
      sessionAuthenticated: first.sessionAuthenticated !== false,
      grant: first.grant || '',
      revocableCount: revocable,
      revokedCount: revoked,
      members: members
    };
  });
  log.debug("Leaving groupIssued(). " + out.length + " set(s) over " +
      rows.length + " " +
      "row(s).");
  return out;
}

// ONE SET, BY THE KEY THE LIST ABOVE GAVE IT. Null for a key nothing holds,
// which is the ORDINARY answer for a set old enough to have been dropped to
// `MAX_TOKENS` or `MAX_ARTIFACTS` — the caller says so rather than treating it
// as a mistake, exactly as issuedById() does.
/**
 * Returns one issued set by the key the list gave it.
 *
 * @param setKey - the set's key
 * @returns the set, or null when nothing holds that key (the ordinary answer
 *   once it was forgotten to a cap)
 */
function issuedSetByKey(setKey) {
  log.debug("Entering issuedSetByKey(). setKey=" + setKey);
  const wanted = String(setKey == null ? '' : setKey).trim();
  if (!wanted) {
    log.debug("Leaving issuedSetByKey(). Nothing was asked for.");
    return null;
  }
  const found =
      issuedSets().filter(function (set) { return set.setKey === wanted; });
  log.debug("Leaving issuedSetByKey(). " + found.length + " set(s) hold it.");
  return found.length ? found[0] : null;
}

// ---------------------------------------------------------------------------
// THE SAME LISTS, READ FROM THE STORE (2026-10-22, #820).
//
// On demand the register holds at most 20,000 records in each process — the
// recent ones it was asked about — so `issuedSets()` answered with what the
// answering worker happened to hold: two workers drew two different Tokens
// pages, `?session=` found only what was held, and opening a set found it
// only on the worker that had minted it. These read the store, on the
// driver's read pool, and never hold the event loop:
//
//   a session   every record filed under `sid:<id>` (the index #820 part 3
//               added for sign-outs), and the artifacts issued under it;
//   a set       `set:<id>` (the index key added for this), or one record by
//               its key for a `one:` set;
//   the list    the NEWEST `ISSUED_NEWEST` records the store holds, by when
//               each was issued (the store's `sortBy`), with every artifact
//               beside them — a
//               bounded window and NOT the whole register, which the answer
//               says (`coverage`); the total is the store's own count.
//
// Held whole (memory, development, in-process tests) every one answers as
// the synchronous function beside it does, so the small-population
// behaviour is unchanged. A store that cannot be asked falls back to what
// this process holds and says so, rather than drawing an empty list that
// would read as "nothing issued".
// ---------------------------------------------------------------------------
// How many of the newest records the store-backed list reads.
const ISSUED_NEWEST = CommonProperties.ISSUED_NEWEST;

/**
 * Lists the issued sets from the store: one session's, or the newest.
 *
 * @param opts - `session` (an exact session id), optional
 * @returns a promise of `{ sets, coverage, tokenCount }`: `coverage` says
 *   what the list covers (`source` `held` or `store`, `newest`, `session`,
 *   `complete`, `unread`), and `tokenCount` is the store's count of live
 *   token records (null where it could not be counted)
 */
async function issuedSetsAsync(opts) {
  log.debug("Entering issuedSetsAsync().");
  const session = String((opts && opts.session) || '');
  if (!tokens.onDemandLive()) {
    log.debug("Leaving issuedSetsAsync(). Held whole.");
    return { sets: issuedSets(),
             coverage: { source: 'held', complete: true, newest: null,
                         session: session || null, unread: false,
                         countEstimated: false },
             tokenCount: tokens.size };
  }
  let records = null;
  let unread = '';
  try {
    const entries = session
      ? await tokens.lookupEntriesAsync('sid:' + session)
      : await tokens.newestAsync(ISSUED_NEWEST);
    records = (entries || []).map(function (e) {
      return e.value;
    }).filter(Boolean);
  } catch (e) {
    log.debug("Caught in issuedSetsAsync(): " + ((e && e.message) || e));
    unread = String((e && e.message) || e);
  }
  // THE TOTAL IS AN ESTIMATE WHERE THE STORE IS LARGE (2026-10-22, #820).
  // The exact count was a scan of every live token record — 5.7-8.6 s on
  // 8081's 2.4M, on every view of this page. `countEstimateAsync()` answers
  // the planner's estimate for a large store and the exact count for a small
  // one (`persistence_minted.js`); `countEstimated` tells the page and the
  // API which they got, and an estimated total never makes the list
  // "complete".
  let tokenCount = null;
  let countEstimated = false;
  try {
    const counted = await tokens.countEstimateAsync();
    tokenCount = counted.count;
    countEstimated = !counted.exact;
  } catch (e) {
    log.debug("Caught in issuedSetsAsync(), counting: " +
              ((e && e.message) || e));
    tokenCount = null;
  }
  if (records === null) {
    log.warn(errorCodes.tag('STS-ADMIN-0890') + 'admin: the token register ' +
             'could not be read from the store (' + unread + '); the list ' +
             'is what this process holds.');
    log.debug("Leaving issuedSetsAsync(). Unread.");
    return { sets: issuedSets(),
             coverage: { source: 'held', complete: false, newest: null,
                         session: session || null, unread: true,
                         countEstimated: countEstimated },
             tokenCount: tokenCount };
  }
  const every = allArtifacts();
  const artifactRows = session ? every.filter(function (one) {
    return String((one && one.sessionId) || '') === session;
  }) : every;
  const sets = groupIssued(issuedList(records, artifactRows));
  const complete = session ? true
    : (tokenCount !== null && !countEstimated && records.length >= tokenCount);
  log.debug("Leaving issuedSetsAsync(). " + sets.length + " set(s) from " +
            records.length + " record(s).");
  return { sets: sets,
           coverage: { source: 'store', complete: complete,
                       newest: session ? null : ISSUED_NEWEST,
                       session: session || null, unread: false,
                       countEstimated: countEstimated },
           tokenCount: tokenCount };
}

/**
 * Returns one issued set by its key, read from the store on demand.
 *
 * @param setKey - the set's key, `set:<id>` or `one:<key>`
 * @returns a promise of the set, or null
 */
async function issuedSetByKeyAsync(setKey) {
  log.debug("Entering issuedSetByKeyAsync(). setKey=" + setKey);
  const wanted = String(setKey == null ? '' : setKey).trim();
  if (!wanted || !tokens.onDemandLive()) {
    log.debug("Leaving issuedSetByKeyAsync(). Held whole, or nothing asked.");
    return issuedSetByKey(wanted);
  }
  let records = [];
  let artifactRows = [];
  if (wanted.indexOf('set:') === 0) {
    const entries = await tokens.lookupEntriesAsync(wanted);
    records = entries.map(function (e) {
      return e.value;
    }).filter(Boolean);
  } else if (wanted.indexOf('one:') === 0) {
    const key = wanted.slice(4);
    artifactRows = allArtifacts().filter(function (one) {
      return one && String(one.key || one.id || '') === key;
    });
    if (!artifactRows.length && key) {
      // Read off the event loop first, so the `get()` below is a hit.
      await tokens.warm([key]);
      const record = tokens.get(key);
      if (record) {
        records = [record];
      }
    }
  }
  const found = groupIssued(issuedList(records, artifactRows))
    .filter(function (set) {
      return set.setKey === wanted;
    });
  log.debug("Leaving issuedSetByKeyAsync(). " + found.length +
            " set(s) hold it.");
  return found.length ? found[0] : null;
}

// ---------------------------------------------------------------------------
// ONE ROW OF THAT LIST, BY THE IDENTIFIER THE PROTOCOL GAVE IT.
//
// The lookup `credential_graph.js` needs, and the reason it is here rather than
// a `filter()` over there: `issuedList()`'s row shape is this file's — the
// merged `family`, `identifier` and `expiresAtMs` members exist because the
// tokens page needed one table over four registers — and a caller doing its own
// walk would be a second place that decides a token's identifier is its `jti`
// and an artifact's is its `id`.
//
// It walks rather than indexing, and that is a deliberate non-optimisation:
// both stores are capped (`MAX_TOKENS`, `MAX_ARTIFACTS`) and an index would be
// a second copy of a key that is already the only thing joining these records
// to the delegation register. Null for an identifier neither store holds, which
// is the ORDINARY answer for anything old enough to have been dropped to a cap
// — the caller says so rather than treating it as a mistake.
// ---------------------------------------------------------------------------
/**
 * Returns one issued row by its identifier: a jti or an AssertionID.
 *
 * @param identifier - the identifier
 * @returns the row, or null
 */
function issuedById(identifier) {
  log.debug("Entering issuedById(). identifier=" + identifier);
  const wanted = String(identifier == null ? '' : identifier).trim();
  if (!wanted) {
    log.debug("Leaving issuedById(). Nothing was asked for.");
    return null;
  }
  // A token by its jti first (#820 part 3): on demand the list is what
  // this process holds, and the register reads any jti from the store.
  const direct = tokens.get(wanted);
  if (direct && tokens.onDemandLive()) {
    const one = issuedList([direct]).filter(function (row) {
      return String(row.identifier || '') === wanted;
    });
    if (one.length) {
      log.debug("Leaving issuedById(). Read by its jti.");
      return one[0];
    }
  }
  const found = issuedList().filter(function (row) {
    return String(row.identifier || '') === wanted;
  });
  log.debug("Leaving issuedById(). " + found.length + " row(s) hold it.");
  return found.length ? found[0] : null;
}

// ---------------------------------------------------------------------------
// Reading the users back.
//
// The list is built from THREE sources and not one, which is the part worth
// understanding before changing it:
//
//   1. the authentication registry above — everyone who presented a credential;
//   2. every token's `sub`/`username`;
//   3. every artifact's subject.
//
// Sources 2 and 3 exist because an identity can be issued something here
// without ever having authenticated here: a token exchange presents somebody
// else's token, WS-Trust's OnBehalfOf names a delegated subject, and a Kerberos
// S4U2Self ticket is for a user who has not been near this KDC. Building the
// page from source 1 alone would list a subject in the tokens table and deny
// they exist on the users page, which is the kind of disagreement between two
// pages of one console that costs an afternoon. Such a row is marked
// `authenticated: false` and the page says what that means rather than leaving
// the reader to assume the recording is broken.
// ---------------------------------------------------------------------------

// A {name: count} object as the sorted array the page wants, commonest first.
function countedRows(counts, nameKey) {
  log.debug("Entering countedRows().");
  log.debug("Leaving countedRows().");
  return Object.keys(counts || {}).map(function (name) {
    const row = { count: counts[name] };
    row[nameKey] = name;
    return row;
  }).sort(function (a, b) { return b.count - a.count; });
}

// The empty shell every row starts as, whether it came from a real
// authentication or only from something issued. One function so that a row from
// source 2 has exactly the fields a row from source 1 has — a page that reads
// `row.protocols.length` must not have to ask where the row came from first.
function blankUserRow(identity) {
  log.debug("Entering blankUserRow().");
  log.debug("Leaving blankUserRow().");
  return {
    key: identity.key, name: identity.name, forms: {}, realms: {},
    protocols: {},
    authentications: 0, firstAt: 0, lastAt: 0, isClient: false,
    authenticated: false, events: [], eventsForgotten: 0,
    tokens: { issued: 0, valid: 0, expired: 0, revoked: 0, other: 0 },
    artifactKinds: {}, artifacts: 0, lastActivityAt: 0
  };
}

/**
 * Lists every known identity with what they hold, merged across processes; what
 * /admin/users draws.
 *
 * @returns the rows
 */
function userRows() {
  log.debug("Entering userRows().");
  const out = buildUserRows(undefined);
  log.debug("Leaving userRows().");
  return out;
}

// ---------------------------------------------------------------------------
// ONE IDENTITY'S ROW, WITHOUT EVERYBODY ELSE'S (#352, 2026-09-29).
//
// `userDetail()` found its row by building `userRows()` and filtering it —
// every register record copied and folded, every token and artifact walked
// into a row, every row's counted maps turned into sorted arrays, all sorted
// by activity — to keep one. On testidp that is thirteen thousand rows built
// for each click on a name. `buildUserRows()` takes the key and builds only
// that row, through the same code, so the row it answers is the row the
// whole list would have held: the register fold keeps the one record, and
// a token or artifact is counted only if it files under that key.
// ---------------------------------------------------------------------------
/**
 * Returns one identity's row, exactly as `userRows()` would list it.
 *
 * @param key - the identity's key
 * @returns the row, or null when nothing here knows that key
 */
function userRow(key) {
  log.debug("Entering userRow(). key=" + key);
  const rows = buildUserRows(String(key == null ? '' : key));
  log.debug("Leaving userRow(). " + (rows.length ? "Found." : "None."));
  return rows[0] || null;
}

// ---------------------------------------------------------------------------
// EVERY KEY `userRows()` WOULD LIST, AND NOTHING ELSE (#352, 2026-09-29).
//
// Nine console pages asked `userRows()` for a set of keys — "is this member
// somebody the users page knows, so the name can be a link" — and threw the
// rows away. The keys come from the same three sources by the same rules (the
// register's records, `holderKeyOf()` of every token, `identityOf()` of every
// artifact's subject); no row is built, copied or sorted.
// ---------------------------------------------------------------------------
/**
 * Returns the key of every identity `userRows()` would list.
 *
 * @returns a Set of keys
 */
function userKeys() {
  log.debug("Entering userKeys().");
  const keys = withSubjectsResolved(collectUserKeys);
  log.debug("Leaving userKeys().");
  return keys;
}

// ---------------------------------------------------------------------------
// ONE KEY ASKED, NOT EVERY KEY BUILT (2026-10-22, #820). Nine console pages
// asked `userKeys()` only to decide which of the names on the page to draw
// as links — the audit log, a token's lineage, the delegation pictures —
// and on 8081 that walked every user record and every token holder, about
// 940,000 rows, synchronously, per page. This answers the same question for
// one key: a user record (here or in another process), a token holder, or
// an artifact's subject. Null while the register is held whole, where the
// walk is the register's size and `userKeys()` is the answer.
// ---------------------------------------------------------------------------
/**
 * A test of whether one key is one `userKeys()` would answer, or null
 * while the token register is held whole.
 *
 * @returns `(key) => boolean`, or null
 */
function userKeyTest() {
  log.debug("Entering userKeyTest().");
  if (!tokens.onDemandLive() && !users.onDemandLive()) {
    log.debug("Leaving userKeyTest(). Held whole.");
    return null;
  }
  // The artifacts are bounded (`MAX_ARTIFACTS` a process); their subjects
  // are read once, when a key is first asked.
  let artifactKeys = null;
  log.debug("Leaving userKeyTest().");
  return function (key) {
    const k = String(key == null ? '' : key);
    if (!k) {
      return false;
    }
    // `users.has()` reads this process's own row from the store on demand
    // (#1001), and the index answers every other origin's.
    if (users.has(k) || tokenHolders.has(k) ||
        (users.onDemandLive()
          ? users.lookupEntries(k).length
          : replication.remoteRows('admin_stats.users', undefined, k)
              .length)) {
      return true;
    }
    if (artifactKeys === null) {
      artifactKeys = new Set();
      allArtifacts().forEach(function (record) {
        const identity = artifactIdentityOf(record);
        if (identity.key) {
          artifactKeys.add(identity.key);
        }
      });
    }
    return artifactKeys.has(k);
  };
}

// `userKeys()`'s walk, the subjects resolved.
function collectUserKeys() {
  log.debug("Entering collectUserKeys().");
  const keys = new Set();
  users.forEach(function (record) {
    keys.add(record.key);
  });
  // Nothing is fanned in while the register is on demand (#1001): the keys
  // are what this process holds, and `userKeyTest()` answers one key.
  if (!users.onDemandLive()) {
    replication.remoteKeys('admin_stats.users').forEach(function (key) {
      replication.remoteRows('admin_stats.users', undefined, key)
        .forEach(function (value) {
          if (value && typeof value === 'object') {
            keys.add(value.key || key);
          }
        });
    });
  }
  // `rowFor()`'s rule: an empty key files nothing.
  const add = function (key) {
    if (key) {
      keys.add(key);
    }
  };
  tokens.forEach(function (record) {
    add(holderOfRecord(record));
  });
  // On demand (#820), the holders this process HOLDS, not only those of
  // the tokens held. Not every holder: the store's are known only by their
  // keyed digest (`keysResident`), which names nobody, and listing them all
  // would read every row. A caller asking whether ONE key is known asks
  // `userKeyTest()`, which answers for every holder from the digests.
  if (tokens.onDemandLive()) {
    tokenHolders.forEach(function (row, key) {
      add(key);
    });
  }
  allArtifacts().forEach(function (record) {
    add(artifactIdentityOf(record).key);
  });
  log.debug("Leaving collectUserKeys(). " + keys.size + " key(s).");
  return keys;
}

// `userRows()`, or with `onlyKey` the one row it would hold under that key.
function buildUserRows(onlyKey) {
  log.debug("Entering buildUserRows().");
  const rows = withSubjectsResolved(function () {
    return buildUserRowsResolved(onlyKey);
  });
  log.debug("Leaving buildUserRows().");
  return rows;
}

// `buildUserRows()`'s walk, the subjects resolved.
function buildUserRowsResolved(onlyKey) {
  log.debug("Entering buildUserRowsResolved().");
  const wanted = onlyKey === undefined ? null : String(onlyKey);
  const nowMs = Date.now();
  const rows = new Map();
  const rowFor = function (identity) {
    log.debug("Entering rowFor().");
    if (!identity.key || (wanted !== null && identity.key !== wanted)) {
      log.debug("Leaving rowFor().");
      return null;
    }
    if (!rows.has(identity.key)) rows.set(identity.key, blankUserRow(identity));
    const row = rows.get(identity.key);
    row.forms[identity.form] = (row.forms[identity.form] || 0) + 1;
    if (identity.realm) row.realms[identity.realm] =
        (row.realms[identity.realm] || 0) + 1;
    log.debug("Leaving rowFor().");
    return row;
  };

  everyUserRecord(onlyKey).forEach(function (record) {
    const row = blankUserRow(record);
    // The registry's own counts win over anything reconstructed below: they
    // count authentications, and the forms map there was built one presentation
    // at a time.
    row.forms = Object.assign({}, record.forms);
    row.realms = Object.assign({}, record.realms);
    row.protocols = record.protocols;
    row.authentications = record.authentications;
    row.firstAt = record.firstAt;
    row.lastAt = record.lastAt;
    row.isClient = record.isClient;
    // FALSE for a record that got here WITHOUT a sign-in — restored from a
    // persistent store, or created by hand — and true for every record that
    // got here the way records always got here. See noteKnownIdentity() above:
    // such a person EXISTS and has not signed in, and one flag saying both
    // would make `authenticatedHere` count people rather than sign-ins.
    row.authenticated = !record.knownBy;
    row.knownBy = record.knownBy || 'authentication';
    // A copy: the page and the JSON reply both read this, and handing out the
    // live array would let a caller's sort or splice edit the registry.
    row.events = record.events.slice();
    row.eventsForgotten = record.eventsForgotten;
    row.lastActivityAt = record.lastAt;
    rows.set(record.key, row);
  });

  // ONE PERSON'S ROW, ON DEMAND (#820 part 3), is counted from their records
  // through the index, so their page is complete; the whole list counts
  // what this process holds.
  const tokenRecords = wanted !== null && tokens.onDemandLive()
    ? recordsHeldBy(wanted) : tokens;
  tokenRecords.forEach(function (record) {
    const row = rowFor(wholeIdentityOf(holderOfRecord(record)));
    if (!row) return;
    // Both spellings are recorded as forms when they differ, so the page can
    // show that this row's `sub` is what the tokens say.
    if (record.sub && record.username) {
      row.forms[record.sub] = (row.forms[record.sub] || 0) + 1;
    }
    // THE TOKEN SAYS WHETHER ITS HOLDER IS A CLIENT, whatever the register
    // does: a client_credentials token has no person behind it, and a row
    // built from one must not be drawn as a person with no directory entry.
    if (record.grant === 'client_credentials') {
      row.isClient = true;
    }
    row.tokens.issued++;
    const state = tokenStateOf(record, nowMs);
    switch (state) {
      case 'valid':
        row.tokens.valid++;
        break;
      case 'expired':
        row.tokens.expired++;
        break;
      case 'revoked':
        row.tokens.revoked++;
        break;
      default:
        row.tokens.other++;
        break;
    }
    if (record.issuedAt > row.lastActivityAt) row.lastActivityAt =
        record.issuedAt;
  });
  // THE HOLDERS THIS PROCESS HOLDS, ON DEMAND (#820): a row for each, its
  // counts from the tokens held here; a page reads a shown row's own from
  // the index. Not every holder in the store — only their keys are held
  // (`keysResident`), and those are digests — so the list is of the people
  // this process has met recently and the directory's, and the counts
  // (`userCountsAsync()`) are of every holder.
  if (wanted === null && tokens.onDemandLive()) {
    tokenHolders.forEach(function (holder, key) {
      const row = rowFor(wholeIdentityOf(key));
      if (row && holder && holder.isClient) {
        row.isClient = true;
      }
    });
  }

  // EVERY PROCESS'S — see allArtifacts(). A per-user count built from this
  // process's segment alone under-reports every identity another worker served.
  allArtifacts().forEach(function (record) {
    const row = rowFor(artifactIdentityOf(record));
    if (!row) return;
    row.artifacts++;
    row.artifactKinds[record.kind] = (row.artifactKinds[record.kind] || 0) + 1;
    if (record.issuedAt > row.lastActivityAt) row.lastActivityAt =
        record.issuedAt;
  });

  const out = Array.from(rows.values()).map(function (row) {
    return Object.assign({}, row, {
      forms: countedRows(row.forms, 'form'),
      realms: countedRows(row.realms, 'realm'),
      artifactKinds: countedRows(row.artifactKinds, 'kind'),
      protocols: Object.keys(row.protocols).map(function (name) {
        const family = row.protocols[name];
        // `firstAt` as well as `lastAt` since 2026-08-26: `user_graph.js` puts
        // the families of one person in the order they STARTED, so that the
        // sign-in everything else rests on is read before the exchanges that
        // quote it, and `lastAt` orders them by whichever was busiest most
        // recently instead.
        return { protocol: family.protocol, count: family.count,
                 firstAt: family.firstAt, lastAt: family.lastAt,
                 methods: countedRows(family.methods, 'method') };
      }).sort(function (a, b) { return b.lastAt - a.lastAt; })
    });
  });
  // Most recently active first, which on a mock is nearly always the person
  // being debugged right now.
  out.sort(function (a, b) { return b.lastActivityAt - a.lastActivityAt; });
  // A second pass over every row, made only when it will be written (#627).
  if (log.debug()) {
    log.debug("Leaving buildUserRowsResolved(). " + out.length +
              " user(s), " + out.filter(function (r) {
                return r.authenticated;
              }).length + " authenticated here.");
  }
  return out;
}

// One user, with everything issued to them. The tokens keep their session id,
// which is what the drill-down groups by; the artifacts keep their own fields,
// because a ticket has an enc-type and an assertion has an audience and
// flattening the two would lose the half of each that is worth reading.
/**
 * Returns one identity with every token and artifact issued to them.
 *
 * @param key - the identity's key
 * @returns the user row, their tokens and their artifacts, or null
 */
function userDetail(key) {
  log.debug("Entering userDetail(). key=" + key);
  const wanted = String(key || '');
  // `userRow()` and not `userRows()` filtered (#352): the same row, without
  // building everybody else's to find it.
  const row = wanted ? userRow(wanted) : null;
  if (!row) {
    log.debug("Leaving userDetail(). No such user.");
    return null;
  }
  const held = holdingsOf([wanted]).get(wanted);
  log.debug("Leaving userDetail(). " + held.tokens.length + " token(s), " +
            held.artifacts.length + " artifact(s).");
  return { user: row, tokens: held.tokens, artifacts: held.artifacts };
}

// ---------------------------------------------------------------------------
// WHAT SEVERAL IDENTITIES HOLD, FROM ONE PASS OVER EACH REGISTER (#351,
// 2026-09-29).
//
// userDetail() answers one identity and builds EVERY user row to find it,
// then walks every token and every artifact. The sign-out's `token` and
// `issued` families asked it once each per person — four whole folds of this
// register per person deleted, since a delete reads what the person held and
// then ends it — and a SCIM Bulk of a hundred deletes spent most of its time
// here. This is the half of it a sign-out needs: the token and artifact
// records, in userDetail()'s shapes and filtered by its rules, for every key
// asked at once. userDetail() is this with the row beside it, so the two
// cannot disagree about what a person holds.
//
// What it does NOT ask is whether the identity has a row on /admin/users.
// userDetail() answered null without one, and a sign-out read that null as
// "holds nothing"; but every token's holder and every artifact's subject makes
// a row (userRows() is built from exactly these records), so the only thing
// the row ever hid was an artifact filed under somebody by its `person` alone
// — which is theirs to have ended, and is ended now.
// ---------------------------------------------------------------------------
/**
 * Returns what each identity holds: their token records and their artifact
 * records, in userDetail()'s shapes, from one pass over each register.
 *
 * @param keys - the identity keys
 * @returns a Map from each key asked to `{ tokens, artifacts }`, newest
 *   first, with `unread` true where they may hold more tokens than these
 */
function holdingsOf(keys) {
  log.debug("Entering holdingsOf(). " + (keys || []).length + " key(s).");
  const out = new Map();
  (keys || []).forEach(function (key) {
    out.set(String(key || ''), { tokens: [], artifacts: [] });
  });
  if (!out.size) {
    log.debug("Leaving holdingsOf(). Nobody asked.");
    return out;
  }
  withSubjectsResolved(function () {
    fileHoldings(out);
  });
  log.debug("Leaving holdingsOf().");
  return out;
}

// `holdingsOf()`'s walk into `out`, the subjects resolved.
function fileHoldings(out) {
  log.debug("Entering fileHoldings().");
  const nowMs = Date.now();
  const file = function (record) {
    const held = out.get(holderOfRecord(record));
    if (!held) return;
    held.tokens.push(Object.assign({ state: tokenStateOf(record, nowMs) },
                                   viewOfTokenRecord(record, 'holding')));
  };
  // ON DEMAND (#820 part 3), each person's records through the index: what
  // a sign-out ends and the person's page lists has to be everything.
  if (tokens.onDemandLive()) {
    out.forEach(function (held, key) {
      const unread = [];
      recordsHeldBy(key, unread).forEach(file);
      held.unread = unread.length > 0;
    });
  } else {
    tokens.forEach(file);
  }
  // ACROSS EVERY PROCESS'S ROWS — see allArtifacts(). This was the LAST reader
  // still walking the bare array, and it was the one that mattered most: this
  // is what `logout.js`'s `issued` family collects, so a credential another
  // worker issued was not among the things a global sign-out could end. The
  // symptom was one row that would not go away — `sts_global_logout` reported
  // "7 were live and 1 still are", the survivor a Kerberos ticket-granting
  // ticket whose artifact stayed `valid` because nothing had offered it for
  // revocation. The SAML assertions beside it revoked correctly, which is what
  // made it look like a Kerberos problem for a day.
  allArtifacts().forEach(function (one) {
    const bySubject = out.get(artifactIdentityOf(one).key);
    const byPerson = one.person ?
      out.get(wholeIdentityOf(one.person).key) : null;
    if (!bySubject && !byPerson) return;
    const record = withRevocation(one);
    const shaped = Object.assign({ state: artifactStateOf(record, nowMs) },
                                 record);
    if (bySubject) bySubject.artifacts.push(shaped);
    if (byPerson && byPerson !== bySubject) byPerson.artifacts.push(shaped);
  });
  out.forEach(function (held) {
    held.tokens.sort(function (a, b) { return b.issuedAt - a.issuedAt; });
    held.artifacts.sort(function (a, b) { return b.issuedAt - a.issuedAt; });
  });
  log.debug("Leaving fileHoldings().");
}

// The session a token was issued under, by jti. The refresh grant is what needs
// it: a refreshed token belongs to the same sign-on session as the refresh
// token that bought it, and that link exists nowhere on the wire — the refresh
// token carries no session identifier, so without this the second generation of
// every token would appear under "no session" and a session's token list would
// quietly stop growing.
/**
 * Returns the sign-on session a token was issued under, so a refreshed token
 * joins the same session.
 *
 * @param jti - the token's jti
 * @returns the session id, or ''
 */
function sessionIdOfJti(jti) {
  log.debug("Entering sessionIdOfJti().");
  const record = jti ? tokens.get(jti) : null;
  log.debug("Leaving sessionIdOfJti().");
  return (record && record.sessionId) || '';
}

/**
 * The same session, for a door that decides by it: a register that could not
 * be read throws, rather than answering that the token has no session.
 *
 * @param jti - the token's jti
 * @returns the session id, or '' for a token of no session, or one the
 *   register no longer holds
 */
function sessionIdOfJtiOrThrow(jti) {
  log.debug("Entering sessionIdOfJtiOrThrow().");
  const record = jti ? tokens.getOrThrow(jti) : null;
  log.debug("Leaving sessionIdOfJtiOrThrow().");
  return (record && record.sessionId) || '';
}

// AND WHETHER THAT SESSION WAS AUTHENTICATED, by the same jti and for the same
// reason: a refresh is a back-channel request with no cookie, so the only
// record of who was behind the original sign-in is this one. A jti this
// registry has never seen answers `true`, which is the same "an absent answer
// means what it always meant" rule the field itself is written under — and the
// permissive answer is the right default here because the alternative would
// refuse a client holding a perfectly good refresh token from a process that
// restarted.
/**
 * Says whether the session a token was issued under was authenticated.
 *
 * @param jti - the token's jti
 * @returns false only when the record says so; true for a jti this register
 *   never saw
 */
function sessionAuthenticatedOfJti(jti) {
  log.debug("Entering sessionAuthenticatedOfJti().");
  const record = jti ? tokens.get(jti) : null;
  log.debug("Leaving sessionAuthenticatedOfJti().");
  return !record || record.sessionAuthenticated !== false;
}

// AND WHICH GRANT IT DESCENDS FROM, by the same jti (#1072): UserInfo reads
// a session's chosen dynamic roles only for a token of a grant with a
// browser in it, and a refresh is the grant it came from — a device or
// CIBA token refreshed is still a device or CIBA token. '' for a jti this
// register never saw, which reads as it always did.
//
// **A REFRESH WHOSE ORIGIN IS NOT RECORDED ANSWERS `refresh_token`** — a
// row written before `originGrant` existed, or one whose refresh token
// carried no `grant_type`. Its caller treats that as a grant with no
// browser and carries no chosen role: such a token may descend from the
// device grant or CIBA, and guessing "a browser" would widen what UserInfo
// says. What it costs is a code-flow token refreshed before this change
// answering UserInfo without its chosen role until its next refresh, and a
// role left off is never a role granted. (The other reading — a browser
// grant unless shown otherwise — was rejected for that reason.)
/**
 * Returns the grant a token descends from: the grant that issued it, or
 * for a refresh the grant its chain began with, where that was recorded.
 *
 * @param jti - the token's jti
 * @returns the grant's label, `refresh_token` for a refresh whose origin is
 *   not recorded, or ''
 */
function grantOfJti(jti) {
  log.debug("Entering grantOfJti().");
  const record = jti ? tokens.get(jti) : null;
  const grant = (record && record.grant) || '';
  const out = grant === 'refresh_token' && record.originGrant
    ? String(record.originGrant) : grant;
  log.debug("Leaving grantOfJti(). " + (out || '(none)'));
  return out;
}

// Revoke every token matching a predicate, and say how many. Used by the
// console's "revoke every access token" and "revoke everything for this
// subject" buttons, which exist because revoking one jti at a time is not how
// anybody tests a resource server's behaviour when its tokens go bad.
// `how` is passed to `revoke()` for its observer, as the door stated it.
// WHAT COULD NOT BE READ IS NOT "REVOKED NONE". A revocation by index reads
// strictly: every record it can read is revoked, and then it throws, with
// `revoked` saying how many. The caller says the act is not finished, or
// leaves the rest to `oauth-oidc/authorization_revocation.ts`' job.
function revocationUnread(why, revoked) {
  log.debug("Entering revocationUnread().");
  const out = new Error('not every token could be read to be revoked: ' +
                        ((why && why.message) || why));
  log.debug("Leaving revocationUnread().");
  return Object.assign(out, { revoked: revoked, unread: true });
}

// The records filed under index keys, each once, and the first thing that
// could not be read, or null.
function recordsUnder(indexKeys, every) {
  log.debug("Entering recordsUnder().");
  const keys = new Set();
  let unread = null;
  indexKeys.forEach(function (indexKey) {
    let found = [];
    try {
      found = tokens.lookup(String(indexKey), true, every === true);
    } catch (e) {
      log.debug("Caught in recordsUnder(): " + ((e && e.message) || e));
      unread = unread || e;
      found = (e && e.keys) || [];
    }
    found.forEach(function (key) {
      keys.add(key);
    });
  });
  const records = [];
  keys.forEach(function (key) {
    try {
      const record = tokens.getOrThrow(key);
      if (record) {
        records.push(record);
      }
    } catch (e) {
      log.debug("Caught in recordsUnder(): " + ((e && e.message) || e));
      unread = unread || e;
    }
  });
  log.debug("Leaving recordsUnder(). " + records.length + " record(s).");
  return { records: records, unread: unread };
}

/**
 * Revokes every token a predicate picks.
 *
 * @param predicate - chooses the token records to revoke
 * @param via - which door revoked them
 * @param how - the door's statement of the act, passed to `revoke()`
 * @returns how many were newly revoked; throws, with `revoked`, where what
 *   was to be revoked could not all be read
 */
// ---------------------------------------------------------------------------
// ON DEMAND (#820 part 3) THE REGISTER IS NOT HELD WHOLE, so a predicate
// walked over `forEach` would revoke only what this process holds. A caller
// that knows where its tokens are filed passes `candidates` — index keys of
// the register (`indexBy` below: 'sid:', 'c:', 'u:', 's:', 'jkt:', 'x5t:',
// 'spki:') — and only those rows are read and tested; every predicate is
// still applied, so a candidate list may be wider than the predicate. One
// that does not (an administrator's revoke-all, by kind, by user) walks the
// whole store through `scan()`: rare, and it has to see everything.
// ---------------------------------------------------------------------------
function revokeWhere(predicate, via, how, candidates) {
  log.debug("Entering revokeWhere().");
  let count = 0;
  const visit = function (record) {
    if (!record || !record.revocable || record.revoked) return;
    if (!predicate(record)) return;
    if (revoke(record.jti, via, how)) count++;
  };
  if (!tokens.onDemandLive()) {
    tokens.forEach(visit);
  } else if (Array.isArray(candidates)) {
    const under = recordsUnder(candidates);
    under.records.forEach(visit);
    if (under.unread) {
      log.debug("Leaving revokeWhere(). Not all read; thrown.");
      throw revocationUnread(under.unread, count);
    }
  } else {
    // Collected first: revoking writes the register a walk is reading. Each
    // is then held, so `revoke()` does not read it from the store again.
    const found = [];
    tokens.scan(function (record, key) {
      if (record && record.revocable && !record.revoked &&
          predicate(record)) {
        found.push([key, record]);
      }
    });
    const declared = realms.handleFor('admin_stats.tokens');
    const realmId = realms.currentId();
    found.forEach(function (pair) {
      if (declared && !tokens.realmMap().has(pair[0])) {
        declared.restore(realmId, pair[0], pair[1]);
      }
      visit(pair[1]);
    });
  }
  log.debug("Leaving revokeWhere(). Revoked " + count + " token(s).");
  return count;
}

// ---------------------------------------------------------------------------
// THE TOKENS A SIGNING KEY SIGNED (#1392, rcbj's D4). A revoked signer is
// withdrawn — at once for keyCompromise, at its grace limit otherwise
// (`signing_rotation.ts`, `withdrawSigner()`): the records still held for
// tokens it signed are found through the register's `k:` index (or, held
// whole, a walk), and their sessions are the ones ended. Records are kept
// until their own expiry, so what is found is what can still be presented.
// A record made before the key id was recorded carries none and is not
// found; its token expires in its own time.
// ---------------------------------------------------------------------------
/**
 * Lists the token records still held for tokens one signing key signed.
 *
 * @param kid - the signing key's id
 * @returns the records; throws where one could not be read, with `records`,
 *   the ones that could be
 */
function recordsSignedBy(kid) {
  log.debug("Entering recordsSignedBy(). " + kid);
  const wanted = String(kid || '');
  const out = [];
  if (!wanted) {
    log.debug("Leaving recordsSignedBy(). No key named.");
    return out;
  }
  if (!tokens.onDemandLive()) {
    tokens.forEach(function (record) {
      if (record && record.kid === wanted) {
        out.push(record);
      }
    });
  } else {
    const under = recordsUnder(['k:' + wanted]);
    under.records.forEach(function (record) {
      if (record.kid === wanted) {
        out.push(record);
      }
    });
    if (under.unread) {
      log.debug("Leaving recordsSignedBy(). Not all read; thrown.");
      throw Object.assign(revocationUnread(under.unread, 0),
                          { records: out });
    }
  }
  log.debug("Leaving recordsSignedBy(). " + out.length + " record(s).");
  return out;
}

/**
 * Revokes every token one signing key signed that is still held and not
 * revoked, through the one revocation set introspection and every resource
 * server here read.
 *
 * @param kid - the signing key's id
 * @param via - which door revoked them
 * @param how - the door's statement of the act, passed to `revoke()`
 * @returns how many were newly revoked
 */
function revokeSignedBy(kid, via, how) {
  log.debug("Entering revokeSignedBy(). " + kid);
  const wanted = String(kid || '');
  if (!wanted) {
    log.debug("Leaving revokeSignedBy(). No key named.");
    return 0;
  }
  const count = revokeWhere(function (record) {
    return record.kid === wanted;
  }, via, how, ['k:' + wanted]);
  log.debug("Leaving revokeSignedBy(). " + count + " revoked.");
  return count;
}

// How many revocations `revokeWhereAsync()` makes between yields.
const REVOKE_BATCH = CommonProperties.REVOKE_BATCH;

/**
 * `revokeWhere()` with no candidates, for a request that may wait (#820):
 * on demand the store is walked a page at a time and the revocations made
 * a batch at a time, the event loop given back between, so a revoke-all
 * through /admin-api does not hold the process for the whole walk. Held
 * whole, it is `revokeWhere()`.
 *
 * @param predicate - which records to revoke
 * @param via - what the revocation is recorded as coming through
 * @param how - the door's own statement (`initiatingEntity`, …)
 * @returns a promise of how many tokens were newly revoked
 */
async function revokeWhereAsync(predicate, via, how) {
  log.debug("Entering revokeWhereAsync().");
  if (!tokens.onDemandLive()) {
    log.debug("Leaving revokeWhereAsync(). Held whole.");
    return revokeWhere(predicate, via, how);
  }
  const realm = realms.current();
  const found = [];
  await tokens.scanAsync(function (record, key) {
    if (record && record.revocable && !record.revoked &&
        predicate(record)) {
      found.push([key, record]);
    }
  });
  const declared = realms.handleFor('admin_stats.tokens');
  let count = 0;
  for (let i = 0; i < found.length; i += REVOKE_BATCH) {
    realms.run(realm, function () {
      found.slice(i, i + REVOKE_BATCH).forEach(function (pair) {
        if (declared && !tokens.realmMap().has(pair[0])) {
          declared.restore(realm.id, pair[0], pair[1]);
        }
        const record = pair[1];
        if (record && record.revocable && !record.revoked &&
            predicate(record) && revoke(record.jti, via, how)) {
          count++;
        }
      });
    });
    await new Promise(function (resolve) {
      setImmediate(resolve);
    });
  }
  log.debug("Leaving revokeWhereAsync(). Revoked " + count + " token(s).");
  return count;
}

// ---------------------------------------------------------------------------
// THE TOKENS FILED UNDER INDEX KEYS, REVOKED BY A JOB THAT CAN WAIT (#2614,
// rcbj's decision of 2026-12-19). `revokeWhere()` with `candidates` asks the
// store synchronously and opens and tests every row it answers in one turn;
// for a person who holds thousands of tokens that is seconds, per event.
// Here the reads are asynchronous, and the loop is given back between rows
// and between revocations.
//
// `also` is a second index key the tokens are filed under too ('c:<client>'):
// one person's tokens OF ONE CLIENT are read, not all of theirs.
//
// **EVERY TOKEN IS TESTED TWICE, AND THE SECOND TEST DECIDES.** While the
// reads were out an account may have been enabled again or a token revoked,
// so each record is asked for again and put to the predicate in the same
// turn that revokes it: nothing can come between the test and the act. A
// token issued meanwhile is one issued after this began, which is what a
// synchronous walk would have made of it.
//
// A record that has left the register since it was found is revoked by its
// jti all the same. WHAT COULD NOT BE READ IS NOT "NONE": what was read is
// revoked, and then this rejects, with `revoked` and `unread`.
// ---------------------------------------------------------------------------
/**
 * Revokes the tokens filed under any of several index keys that a predicate
 * picks, without holding the event loop.
 *
 * @param indexKeys - the register's index keys ('s:<subject>', …)
 * @param also - one more index key each token must be filed under, or ''
 * @param predicate - chooses the token records to revoke
 * @param via - which door revoked them
 * @param how - the door's statement of the act, passed to `revoke()`
 * @returns a promise of how many were newly revoked; it rejects where not
 *   every token could be read, with `revoked`, `unread` and, where rows were
 *   there and would not open, `unopened`
 */
async function revokeUnderAsync(indexKeys, also, predicate, via, how) {
  log.debug("Entering revokeUnderAsync().");
  let count = 0;
  const picked = function (record) {
    // A hot path (once per token read): no Entering/Leaving pair.
    return !!record && !!record.revocable && !record.revoked &&
      !!predicate(record);
  };
  if (!tokens.onDemandLive()) {
    // Held whole, there is no index: every record is asked, as
    // `revokeWhere()` asks them.
    await loopSlices.walkInSlices(tokens, function (record) {
      if (picked(record) && revoke(record.jti, via, how)) {
        count++;
      }
      return false;
    });
    log.debug("Leaving revokeUnderAsync(). Held whole; revoked " + count +
              ".");
    return count;
  }
  const done = await revokePages(indexKeys, also, predicate, via, how, null);
  log.debug("Leaving revokeUnderAsync(). Revoked " + done.revoked +
            " token(s).");
  return done.revoked;
}

// ---------------------------------------------------------------------------
// EVERY RECORD FILED UNDER SOME INDEX KEYS, FOR A CALLER THAT ACTS ON EACH
// (#3413). The walk goes on from a cursor to the end (`lookupPageAsync()`)
// and passes each row once.
//
// A walk may be cut short: `walk.rows` says after about how many rows, and
// `next` is then where the following call begins (`walk.from`), plain JSON a
// job keeps in its row. It names the index key it had come to; where the keys
// asked are other ones than then, the walk begins again.
//
// What could not be read is carried to the end, over any number of calls: the
// last one says so, and the caller walks it all again.
// ---------------------------------------------------------------------------
// Hands the records to `visit` as they are read; one that answers true ends
// the walk. Answers `next`, null at the end; `rows`, how many were read; and
// `unread` and `unopened`, what was not.
async function walkFiled(indexKeys, also, walk, visit) {
  log.debug("Entering walkFiled().");
  // Each once: where a walk goes on is told by its key.
  const keys = Array.from(new Set(indexKeys.map(String)));
  const all = keys.join(' ');
  const given = (walk && walk.from) || null;
  const at = given && given.of === all ? keys.indexOf(given.key) : -1;
  const from = at < 0 ? {} : given;
  const most = walk && walk.rows > 0 ? walk.rows : Infinity;
  let after = String(from.after || '');
  let unread = String(from.unread || '');
  let unopened = Number(from.unopened) || 0;
  let rows = 0;
  for (let i = Math.max(0, at); i < keys.length;) {
    if (rows >= most) {
      log.debug("Leaving walkFiled(). More to read.");
      return { rows: rows, unread: '', unopened: 0,
               next: { key: keys[i], of: all, after: after,
                       unread: unread, unopened: unopened } };
    }
    let page = null;
    try {
      page = await tokens.lookupPageAsync(keys[i], { also: also || '',
                                                     after: after });
    } catch (e) {
      log.debug("Caught in walkFiled(): " + ((e && e.message) || e));
      unread = unread || String((e && e.message) || e);
      page = { entries: (e && e.entries) || [], next: '', unopened: 0 };
    }
    // A question counts, whatever it answered.
    rows += Math.max(1, page.entries.length);
    unopened += page.unopened;
    if (await visit(page.entries) === true) {
      log.debug("Leaving walkFiled(). Answered.");
      return { rows: rows, unread: unread, unopened: unopened, next: null };
    }
    after = page.next;
    if (!after) {
      i++;
    }
  }
  log.debug("Leaving walkFiled(). " + rows + " row(s).");
  return { rows: rows, unread: unread, unopened: unopened, next: null };
}

// Revokes the records of such a walk that a predicate picks; `seen`, where
// given, is handed the records of each step once its own are. Answers
// `revoked`, `rows` and `next`; rejects at the end of a walk that could not
// read everything, with `revoked`, `rows`, `unread` and `unopened`.
async function revokePages(indexKeys, also, predicate, via, how, walk,
                           seen) {
  log.debug("Entering revokePages().");
  let count = 0;
  const picked = function (record) {
    // A hot path (once per token read): no Entering/Leaving pair.
    return !!record && !!record.revocable && !record.revoked &&
      !!predicate(record);
  };
  const done = await walkFiled(indexKeys, also, walk,
    async function (entries) {
      const found = new Map();
      await loopSlices.eachInTime(entries, function (entry) {
        if (picked(entry.value)) {
          found.set(entry.key, entry.value);
        }
      });
      const keys = Array.from(found.keys());
      for (let i = 0; i < keys.length; i += REVOKE_BATCH) {
        const batch = keys.slice(i, i + REVOKE_BATCH);
        await tokens.warm(batch);
        await loopSlices.eachInTime(batch, function (key) {
          const record = tokens.get(key) || found.get(key);
          if (picked(record) && revoke(record.jti, via, how, record.exp)) {
            count++;
          }
        });
      }
      if (seen) {
        seen(entries);
      }
    });
  if (done.unread || done.unopened) {
    log.debug("Leaving revokePages(). Not all read; thrown.");
    throw Object.assign(
      revocationUnread(done.unread || done.unopened + ' will not open', count),
      { rows: done.rows, unopened: done.unread ? 0 : done.unopened });
  }
  log.debug("Leaving revokePages(). Revoked " + count + " token(s).");
  return { revoked: count, rows: done.rows, next: done.next };
}

/**
 * `revokeSignedBy()` for a job, as far as `walk` says.
 *
 * @param kid - the signing key's id
 * @param via - which door revoked them
 * @param how - the door's statement of the act, passed to `revoke()`
 * @param walk - `{ from, rows }`: where to begin, and after about how many
 *   rows to stop
 * @param seen - given every record the key signed, those revoked before
 *   included, once what was read with them is revoked
 * @returns what `revokeHeldByAsync()` does
 */
async function revokeSignedByAsync(kid, via, how, walk, seen) {
  log.debug("Entering revokeSignedByAsync(). " + kid);
  const signed = function (record) {
    // A hot path (once per token read): no Entering/Leaving pair.
    return !!record && record.kid === kid;
  };
  const done = await revokePages(['k:' + kid], '', signed, via, how, walk,
    function (entries) {
      seen(entries.map(function (entry) {
        return entry.value;
      }).filter(signed));
    });
  log.debug("Leaving revokeSignedByAsync(). " + done.revoked + ".");
  return done;
}

// ---------------------------------------------------------------------------
// A PERSON'S OWN TOKENS, REVOKED THROUGH THE INDEX (ASVS 5.0.0 8.3.2,
// 2026-11-30). `oauth-oidc/authorization_revocation.ts` asks this when a role,
// a role membership or a group membership is taken from somebody: their
// outstanding tokens of the kinds named are revoked through `revoke()`, the
// one revocation set `/oauth2/revoke`, introspection and every resource
// server here read. The records are found as `recordsHeldBy()` finds them —
// the register's `u:` and `s:` index rows, never a walk — so the cost is
// the person's own tokens, whatever the register holds. An application's own
// token (`client_credentials`, filed under its client_id) is not a person's
// and is left alone; so is one already expired, which nothing will accept
// and whose revocation would only take a row of `oauth2.maxRevokedJtis`.
// **ONLY THE TOKENS THE CALLER'S TEST PICKS (rcbj on #2372)**: the ones that
// carry what was taken away — a role or a group in the claims recorded at
// issue (`roles`, `groups`), a permission in the scope — and were issued
// before the change; a token that carries none of it is the person's still.
// ---------------------------------------------------------------------------
/**
 * Revokes a person's own outstanding tokens of the given kinds that a
 * predicate picks, found through the register's index.
 *
 * @param name - the person's name (or subject)
 * @param kinds - the token kinds to revoke
 * @param via - which door revoked them
 * @param how - the door's statement of the act, passed to `revoke()`
 * @param predicate - which of the person's records to revoke; all when
 *   omitted
 * @returns how many were newly revoked; throws, with `revoked`, where one
 *   could not be read
 */
function revokeHeldBy(name, kinds, via, how, predicate) {
  log.debug("Entering revokeHeldBy().");
  const asked = heldBy(name, kinds, predicate);
  // The rows `recordsHeldBy()` answers from, read strictly.
  const under = recordsUnder(asked.keys);
  let count = 0;
  under.records.forEach(function (record) {
    if (record.revocable && !record.revoked && asked.test(record) &&
        revoke(record.jti, via, how, record.exp)) {
      count++;
    }
  });
  const unread = under.unread || asked.unread;
  if (unread) {
    log.debug("Leaving revokeHeldBy(). Not all read; thrown.");
    throw revocationUnread(unread, count);
  }
  log.debug("Leaving revokeHeldBy(). Revoked " + count + " token(s).");
  return count;
}

// Where a person's own tokens are filed, the test of one of them, and why the
// directory could not say all of the first, or null.
function heldBy(name, kinds, predicate) {
  log.debug("Entering heldBy().");
  const wanted = Array.isArray(kinds) ? kinds : [];
  const nowMs = Date.now();
  const given = String(name || '').trim();
  const key = wholeIdentityOf(given).key;
  // A subject is where its tokens are filed, whether or not the directory can
  // say whose it is now; a name's has to be asked.
  let subject = /^urn:uuid:/i.test(given) ? given : '';
  let unread = null;
  try {
    subject = subject || subjectForNameOrThrow(key);
  } catch (e) {
    log.debug("Caught in heldBy(): " + ((e && e.message) || e));
    unread = e || new Error('the directory did not answer');
  }
  const test = function (record) {
    // A hot path (once per token read): no Entering/Leaving pair.
    return (holderOfRecord(record) === key ||
            (!!subject && (record.sub === subject ||
                            record.person === subject))) &&
      wanted.indexOf(record.kind) >= 0 && !applicationOfToken(record) &&
      (typeof predicate !== 'function' || !!predicate(record)) &&
      notEnded(record, nowMs);
  };
  log.debug("Leaving heldBy().");
  return { test: test, unread: unread,
           keys: [given, key].filter(Boolean).map(function (one) {
             return 'u:' + one;
           }).concat(subject ? ['s:' + subject] : []) };
}

// Whether a token can still be presented, now or later. A hot path (once per
// token read): no Entering/Leaving pair.
function notEnded(record, nowMs) {
  const state = tokenStateOf(record, nowMs);
  return state === 'valid' || state === 'no expiry stated' ||
    state === 'not yet valid';
}

/**
 * Whether a token record is one a revocation by predicate would revoke: not
 * revoked, revocable, picked, and still one a verifier would accept.
 *
 * @param record - the record, or nothing
 * @param predicate - chooses the token records
 * @param nowMs - the instant it is judged at
 * @returns true when it is
 */
function outstanding(record, predicate, nowMs) {
  log.debug("Entering outstanding().");
  if (!record || !record.revocable || record.revoked || !predicate(record)) {
    log.debug("Leaving outstanding(). No.");
    return false;
  }
  log.debug("Leaving outstanding().");
  return notEnded(record, nowMs);
}

/**
 * `revokeHeldBy()` for a job, as far as `walk` says.
 *
 * @param name - the person's name (or subject)
 * @param kinds - the token kinds to revoke
 * @param via - which door revoked them
 * @param how - the door's statement of the act, passed to `revoke()`
 * @param predicate - which of the person's records to revoke
 * @param walk - `{ from, rows }`: where to begin, and after about how many
 *   rows to stop
 * @returns a promise of `revoked`, `rows`, and `next`, where the following
 *   call begins, or null; it rejects at the end where not every token could
 *   be read, with `revoked`, `rows` and `unread`
 */
async function revokeHeldByAsync(name, kinds, via, how, predicate, walk) {
  log.debug("Entering revokeHeldByAsync().");
  const asked = heldBy(name, kinds, predicate);
  const done = await revokePages(asked.keys, '', asked.test, via, how, walk);
  if (asked.unread && !done.next) {
    log.debug("Leaving revokeHeldByAsync(). Not all read; thrown.");
    throw Object.assign(revocationUnread(asked.unread, done.revoked),
                        { rows: done.rows });
  }
  log.debug("Leaving revokeHeldByAsync(). " + done.revoked + ".");
  return done;
}

/**
 * `revokeFiledUnder()` for a job, as far as `walk` says.
 *
 * @param indexKeys - the register's index keys
 * @param predicate - chooses the token records to revoke
 * @param via - which door revoked them
 * @param how - the door's statement of the act, passed to `revoke()`
 * @param walk - as `revokeHeldByAsync()` takes it
 * @returns what `revokeHeldByAsync()` does
 */
async function revokeFiledUnderAsync(indexKeys, predicate, via, how, walk) {
  log.debug("Entering revokeFiledUnderAsync().");
  const nowMs = Date.now();
  const done = await revokePages(indexKeys, '', function (record) {
    return !!predicate(record) && notEnded(record, nowMs);
  }, via, how, walk);
  log.debug("Leaving revokeFiledUnderAsync(). " + done.revoked + ".");
  return done;
}

// The same for the records filed under index keys a caller names — the
// `cr:` and `cs:` rows of the authorization a client's tokens carry, for a
// permission or a role taken from a client — asked
// of the index whether or not the register is on demand (`revokeWhere()`
// walks what this process holds when it is not), so the cost is the rows
// filed under those keys and nothing else. Every record is still tested by
// the predicate, so a key may be wider than what is revoked. A store that
// cannot be asked throws (#3028): "revoked none" is what lets a client become
// an agent's, and what ends a job that was to revoke.
/**
 * Revokes the outstanding tokens filed under index keys that a predicate
 * picks.
 *
 * @param indexKeys - the register's index keys ('cr:<client> <role>', …)
 * @param predicate - chooses the token records to revoke
 * @param via - which door revoked them
 * @param how - the door's statement of the act, passed to `revoke()`
 * @param every - read to the end in this call, for a caller that has to know
 *   all are revoked
 * @returns how many were newly revoked; throws, with `revoked`, where one
 *   could not be read
 */
function revokeFiledUnder(indexKeys, predicate, via, how, every) {
  log.debug("Entering revokeFiledUnder().");
  const nowMs = Date.now();
  const under = recordsUnder(Array.isArray(indexKeys) ? indexKeys : [],
                             every);
  let count = 0;
  under.records.forEach(function (record) {
    if (outstanding(record, predicate, nowMs) &&
        revoke(record.jti, via, how, record.exp)) {
      count++;
    }
  });
  if (under.unread) {
    log.debug("Leaving revokeFiledUnder(). Not all read; thrown.");
    throw revocationUnread(under.unread, count);
  }
  log.debug("Leaving revokeFiledUnder(). Revoked " + count + " token(s).");
  return count;
}

// WHAT `revokeFiledUnder()` WOULD REVOKE, COUNTED AND NOT REVOKED (#3028):
// the same index keys, the same predicate and the same `outstanding()`, for a
// console that says so before the act. It is asked off the event loop, and
// at most `limit` rows of each key are read, so `more` says the numbers are
// what was found and not all there is. A store that cannot be asked REJECTS:
// `lookup()` reads as no rows then, which here would say "no tokens".
/**
 * Counts the outstanding tokens filed under index keys that a predicate
 * picks, and the people they are for.
 *
 * @param indexKeys - the register's index keys
 * @param predicate - chooses the token records
 * @param limit - the most rows read for one key
 * @returns a promise of `{ tokens, people, more }`
 */
async function countFiledUnder(indexKeys, predicate, limit) {
  log.debug("Entering countFiledUnder().");
  const nowMs = Date.now();
  const rows = new Map();
  let more = false;
  for (const indexKey of new Set(indexKeys)) {
    const found = await tokens.lookupEntriesAsync(String(indexKey),
                                                  limit + 1);
    more = more || found.length > limit;
    found.slice(0, limit).forEach(function (row) {
      rows.set(row.key, row.value);
    });
  }
  let count = 0;
  const people = new Set();
  rows.forEach(function (record) {
    if (!outstanding(record, predicate, nowMs)) {
      return;
    }
    count++;
    const who = String(record.username || record.sub || '');
    if (who && !applicationOfToken(record)) {
      people.add(who);
    }
  });
  log.debug("Leaving countFiledUnder(). " + count + " token(s).");
  return { tokens: count, people: people.size, more: more };
}

// ---------------------------------------------------------------------------
// ONE RECORD, AND ONE PAGE OF THE REGISTER (ASVS 5.0.0 8.3.2, #2321's policy
// half). `oauth-oidc/token_redecision.ts` reads a token's record by its jti
// at a door (introspection, UserInfo, the API gates) to decide it again
// against the policy as it stands — one keyed read — and a realm-wide
// policy write re-decides the whole register through the
// `oauth2.authorization-revocation` job a PAGE at a time, with a cursor the
// job keeps: never one walk.
// ---------------------------------------------------------------------------
/**
 * Returns a token's record in the ambient realm, or null.
 *
 * @param jti - the token's jti
 * @returns the record, or null
 */
function tokenRecordOf(jti) {
  log.debug("Entering tokenRecordOf().");
  const record = jti ? tokens.get(String(jti)) : null;
  log.debug("Leaving tokenRecordOf(). " + (record ? 'Held.' : 'None.'));
  return record || null;
}

/**
 * What a token rests on, for the token issued from it (#3028): read once, for
 * a door that issues by it. A register that could not be read throws, rather
 * than answering that the token rests on nothing.
 *
 * @param jti - the token's jti
 * @returns `sessionId`, '' for no sign-on session; `sessionAuthenticated`,
 *   as `sessionAuthenticatedOfJti()` says it; and `assertedBy`, the issuer
 *   whose assertion was redeemed for it with that issuer's own subject, or
 *   null; `person`, the public subject of whom it is about where its `sub`
 *   is not that, or ''; `grant`, the grant it descends from, or '';
 *   `continuation`, the hop it was issued for, or null; and `standIns`, the
 *   gateways that stood in on its lineage
 */
function restsOnOrThrow(jti) {
  log.debug("Entering restsOnOrThrow().");
  const record = (jti && tokens.getOrThrow(String(jti))) || {};
  log.debug("Leaving restsOnOrThrow().");
  return { sessionId: String(record.sessionId || ''),
    sessionAuthenticated: record.sessionAuthenticated !== false,
    assertedBy: record.assertedBy || null,
    person: String(record.person || ''),
    grant: String(record.originGrant || record.grant || ''),
    continuation: record.continuation || null,
    standIns: Array.isArray(record.standIns) ? record.standIns : [] };
}

/**
 * Reads one page of the ambient realm's token register after a cursor.
 *
 * @param after - the cursor a previous page answered, or '' for the first
 * @returns `{ rows: [{ key, value }], next }`, `next` '' after the last
 */
function tokensPage(after) {
  log.debug("Entering tokensPage().");
  const page = tokens.pageFrom(String(after || ''));
  log.debug("Leaving tokensPage(). " + page.rows.length + " row(s).");
  return page;
}

/**
 * Whether a token record is still one a verifier would accept by its dates:
 * valid, with no expiry, or not yet valid.
 *
 * @param record - the record
 * @returns true when it is live
 */
function tokenLive(record) {
  log.debug("Entering tokenLive().");
  const state = tokenStateOf(record, Date.now());
  const live = state === 'valid' || state === 'no expiry stated' ||
    state === 'not yet valid';
  log.debug("Leaving tokenLive(). " + live);
  return live;
}

/**
 * Whether the token register is read on demand here (#820), so a walk of
 * it is a walk of the store: what decides whether a revoke-all answers now
 * or with a promise.
 *
 * @returns true when on demand
 */
function tokensOnDemand() {
  log.debug("Entering tokensOnDemand().");
  log.debug("Leaving tokensOnDemand().");
  return tokens.onDemandLive();
}

/**
 * Whether the identity register is read on demand (#1001), so that a page
 * walking `userRows()` sees only what this process holds and has to ask the
 * index for the people it shows (`userRowsOfAsync()`).
 *
 * @returns true while the users store is on demand
 */
function usersOnDemand() {
  log.debug("Entering usersOnDemand().");
  log.debug("Leaving usersOnDemand().");
  return users.onDemandLive();
}

// ---------------------------------------------------------------------------
// Sessions derived from what was issued.
//
// This is a DEFINITION, not a measurement, so it is written down: a subject has
// an artifact-derived session in a protocol family when that family has issued
// it at least one artifact that is still valid — unexpired, and unrevoked where
// revocation exists. It is not the same thing as the browser sign-on session
// the console reports beside it, and the two disagree in both directions on
// purpose:
//
//   * a client_credentials access token has no human and no browser behind it,
//     so it is a session here and nothing at all there;
//   * a signed-in browser that has been issued nothing yet is a session there
//     and nothing here;
//   * a Kerberos client never touches the browser session at all.
//
// A TGT is counted as the Kerberos session and a service ticket is not, because
// that is what they are: the TGT is the credential the session consists of.
// ---------------------------------------------------------------------------
const OAUTH_SESSION_KINDS = ['access_token', 'id_token', 'refresh_token'];

function sessionsFromArtifacts() {
  log.debug("Entering sessionsFromArtifacts().");
  const nowMs = Date.now();
  const families = new Map();
  const add = function (family, subject) {
    log.debug("Entering add().");
    if (!subject) {
      log.debug("Leaving add().");
      return;
    }
    if (!families.has(family)) families.set(family, new Set());
    families.get(family).add(subject);
    log.debug("Leaving add().");
  };
  tokens.forEach(function (record) {
    if (OAUTH_SESSION_KINDS.indexOf(record.kind) < 0) return;
    if (tokenStateOf(record, nowMs) !== 'valid') return;
    add('OAuth 2.0 / OIDC', record.sub || record.username);
  });
  allArtifacts().forEach(function (record) {
    if (record.expiresAt && record.expiresAt <= nowMs) return;
    // A DISOWNED CREDENTIAL IS NOT A LIVE SESSION, which is the claim
    // `logout.js` already makes about the same rows on `/admin/sessions`. It
    // could not be made here until the mark moved into a register every
    // process can see.
    if (artifactRevocation(record)) return;
    if (record.kind === 'SAML 2.0') add('SAML 2.0 (WS-Trust, WS-Federation)',
                                        record.subject);
    else if (record.kind === 'SAML 1.1') add('SAML 1.1 (WS-Federation)',
                                             record.subject);
    else if (record.kind === 'Kerberos TGT') add('Kerberos (a TGT is the ' +
                                                 'session)', record.subject);
    else if (record.kind.indexOf('Credential (') === 0) add('OID4VCI ' +
        'credentials', record.subject);
  });
  const everyone = new Set();
  const rows = [];
  families.forEach(function (subjects, family) {
    subjects.forEach(function (s) { everyone.add(s); });
    rows.push({ family: family, subjects: subjects.size,
                who: Array.from(subjects).sort() });
  });
  rows.sort(function (a, b) { return b.subjects - a.subjects; });
  log.debug("Leaving sessionsFromArtifacts(). " + rows.length + " " +
      "family/families, " +
            everyone.size + " distinct subject(s).");
  return { families: rows, distinctSubjects: everyone.size };
}

// ---------------------------------------------------------------------------
// The whole picture, computed on demand.
//
// On demand rather than kept up to date incrementally, and that is the
// important choice: "valid" and "expired" are functions of the clock, so a
// counter incremented at issuance would be wrong a second later and would need
// a sweeper to stay right. Counting 5,000 records per page view costs nothing.
// ---------------------------------------------------------------------------
/**
 * Computes the metrics picture on demand: calls by route and status, tokens and
 * artifacts by kind and state, and the user counts.
 *
 * @returns the snapshot
 */
function snapshot(opts) {
  log.debug("Entering snapshot().");
  const nowMs = Date.now();

  const byKind = new Map();
  tokens.forEach(function (record) {
    if (!byKind.has(record.kind)) {
      byKind.set(record.kind,
                 { kind: record.kind, issued: 0, valid: 0, expired: 0,
                                revoked: 0, notYetValid: 0, noExpiry: 0, bound:
                                                                           0 });
    }
    const row = byKind.get(record.kind);
    row.issued++;
    if (record.jkt) row.bound++;
    const state = tokenStateOf(record, nowMs);
    switch (state) {
      case 'valid':
        row.valid++;
        break;
      case 'expired':
        row.expired++;
        break;
      case 'revoked':
        row.revoked++;
        break;
      case 'not yet valid':
        row.notYetValid++;
        break;
      default:
        row.noExpiry++;
        break;
    }
  });

  const artifactKinds = new Map();
  // EVERY PROCESS'S, because `metrics()` reports this table beside a `held`
  // count that has been fanned in since the day it was written — so walking
  // the bare array here made the total and its breakdown disagree.
  allArtifacts().forEach(function (record) {
    if (!artifactKinds.has(record.kind)) {
      artifactKinds.set(record.kind,
                        { kind: record.kind, issued: 0, valid: 0, expired: 0,
                          noExpiry: 0 });
    }
    const row = artifactKinds.get(record.kind);
    row.issued++;
    if (!record.expiresAt) row.noExpiry++;
    else if (record.expiresAt > nowMs) row.valid++;
    else row.expired++;
  });

  // THE ROWS MAY BE HANDED IN (2026-10-21): built by `userRowsAsync()`, whose
  // subjects are asked of the directory without holding the event loop. Built
  // here they are every register subject asked synchronously — on 8081 the
  // console's dashboard stood a request worker still for ten seconds.
  //
  // `withoutUsers` (2026-10-22, #820): a caller that reads none of the user
  // counts — the token lifetimes and SAML assertions pages — asks for none,
  // since building them is a row for every person, synchronously.
  //
  // `userCounts` (2026-10-22, #820): the four counts themselves, from
  // `userCountsAsync()`, which builds no row at all — what Monitoring →
  // Metrics and the dashboard hand in now. The rows are built only where
  // neither is handed in and the caller did not decline them.
  const userCounts = opts && opts.userCounts ? opts.userCounts : null;
  const knownUsers = userCounts ? [] : ((opts && opts.knownUsers) ||
    (opts && opts.withoutUsers ? [] : userRows()));

  const callRows = Array.from(calls.values())
                        .sort(function (a, b) { return b.count - a.count; });
  const statusTotals = {};
  callRows.forEach(function (row) {
    Object.keys(row.statuses).forEach(function (bucket) {
      statusTotals[bucket] = (statusTotals[bucket] || 0) + row.statuses[bucket];
    });
  });

  // -------------------------------------------------------------------------
  // AND WHAT THE OTHER PROCESSES COUNTED.
  //
  // These stores are declared `merge: 'own'` — each process writes only its own
  // tally and never adopts another's into memory — because `nums.callTotal++`
  // is an INCREMENT and not an assignment, so a last-writer-wins row would
  // report roughly one process's traffic while looking perfectly plausible.
  // That is the worst kind of wrong number: one nobody has any reason to
  // doubt.
  //
  // So the fan-in is HERE, in the one function that reports any of it, and it
  // is a plain sum. With one process `remoteRows()` answers an empty array and
  // every number below is exactly what it has always been.
  // -------------------------------------------------------------------------
  const theirNums = replication.remoteRows('admin_stats.nums', undefined, '');
  function alsoElsewhere(field) {
    log.debug("Entering alsoElsewhere().");
    log.debug("Leaving alsoElsewhere().");
    return theirNums.reduce(function (n, theirs) {
      return n + Number((theirs || {})[field] || 0);
    }, 0);
  }
  // THE PATHS ANOTHER PROCESS SERVED AND THIS ONE DID NOT. A load balancer
  // sending /oauth2/token to one container and /admin to another would
  // otherwise make each console show half the endpoint list.
  // -------------------------------------------------------------------------
  // AND THE PER-PATH ROWS ARE MERGED TOO, WHICH THEY WERE NOT UNTIL 2026-09-08.
  //
  // The comment below this block used to say the rows stayed this process's:
  // the tiles were summed, the TABLE was not, and `pathsElsewhere` was offered
  // so a reader could tell. That was an argument from EFFORT — "merging
  // per-status histograms per path across processes is real work for a table
  // whose point is what this instance sees" — and it does not survive being
  // read next to the tiles beside it, which have always been service-wide. One
  // page cannot mean two things by "how many".
  //
  // It was measurable rather than theoretical: twelve probes of `/healthcheck`
  // across three request workers moved the table by FOUR, consistently and
  // permanently, while `calls.total` moved by twelve. `admin_api` reported it
  // as "the metrics page counted 3 calls against 1 before 3 were made".
  //
  // The merge is by METHOD AND PATH, which is the key the store already uses,
  // and it sums exactly the fields that are sums. `maxMs` takes the larger and
  // `lastAt`/`lastStatus` the later, because those are not sums and adding
  // them would be a number with no meaning at all.
  // -------------------------------------------------------------------------
  const merged = new Map();
  callRows.forEach(function (row) {
    merged.set(row.method + ' ' + row.path, Object.assign({}, row, {
      statuses: Object.assign({}, row.statuses)
    }));
  });
  const theirPaths = replication.remoteKeys('admin_stats.calls');
  theirPaths.forEach(function (key) {
    replication.remoteRows('admin_stats.calls', undefined, key)
      .forEach(function (theirRow) {
        if (!theirRow || !theirRow.path) {
          return;
        }
        Object.keys(theirRow.statuses || {}).forEach(function (bucket) {
          statusTotals[bucket] = (statusTotals[bucket] || 0) +
                                 theirRow.statuses[bucket];
        });
        const id = (theirRow.method || '') + ' ' + theirRow.path;
        const mine = merged.get(id);
        if (!mine) {
          merged.set(id, Object.assign({}, theirRow, {
            statuses: Object.assign({}, theirRow.statuses)
          }));
          return;
        }
        mine.count += Number(theirRow.count || 0);
        mine.totalMs += Number(theirRow.totalMs || 0);
        mine.maxMs = Math.max(mine.maxMs || 0, Number(theirRow.maxMs || 0));
        if (Number(theirRow.lastAt || 0) > Number(mine.lastAt || 0)) {
          mine.lastAt = theirRow.lastAt;
          mine.lastStatus = theirRow.lastStatus;
        }
        Object.keys(theirRow.statuses || {}).forEach(function (bucket) {
          mine.statuses[bucket] = (mine.statuses[bucket] || 0) +
                                  theirRow.statuses[bucket];
        });
      });
  });
  const mergedRows = Array.from(merged.values()).sort(function (a, b) {
    return b.count - a.count;
  });
  // WHAT THIS PROCESS ALONE SERVED, kept because the two numbers answer
  // different questions and a reader troubleshooting one worker wants the
  // second. `pathsElsewhere` keeps its old meaning: paths nobody here served.
  const extraPaths = mergedRows.filter(function (row) {
    return !callRows.some(function (mine) {
      return mine.method === row.method && mine.path === row.path;
    });
  }).length;

  const result = {
    startedAt: STARTED_AT,
    uptimeMs: nowMs - STARTED_AT,
    now: nowMs,
    calls: { total: nums.callTotal + alsoElsewhere('callTotal'),
             // `paths` counts every path anybody served. THE ROWS ARE MERGED
             // — see the block above — so this table means the same thing as the tiles beside
             // it, which it did not until 2026-09-08. `pathsHere` and
             // `pathsElsewhere` still split the same list, because a reader
             // troubleshooting ONE worker wants to know which of these rows it
             // served itself.
             paths: mergedRows.length,
             pathsHere: callRows.length,
             pathsElsewhere: extraPaths,
             byStatusClass: statusTotals,
             pathsCollapsed: nums.callPathsDropped +
                             alsoElsewhere('callPathsDropped'),
             // NOT in `total` and NOT in `rows` (#312): see recordCall().
             healthProbes: nums.healthProbes +
                           alsoElsewhere('healthProbes'),
             rows: mergedRows },
    // TOKENS ARE `merge: 'replace'` AND ARE THEREFORE ALREADY MERGED — a token
    // is minted by one process and the register is keyed by jti, so the row IS
    // the value and coordination has already put every process's tokens in
    // this map. That is also why a revocation in another process reaches this
    // one: it is a write to the same row rather than a tally of its own.
    // `heldOnly` (#820 part 3): the register is on demand, and `held` is
    // what this process holds — the recent issuances — not every token.
    tokens: { held: tokens.size, heldOnly: tokens.onDemandLive(),
              forgotten: nums.tokensForgotten +
                         alsoElsewhere('tokensForgotten'),
              cap: MAX_TOKENS,
              revoked: revokedJtis.size, byKind: Array.from(byKind.values()) },
    // ARTIFACTS ARE `merge: 'own'`, because the register is an append-only
    // ARRAY rather than a keyed map — so what another process issued is in the
    // fan-in and not in this array.
    artifacts: { held: artifacts.length + replication
                   .remoteRows('admin_stats.artifacts', undefined, '')
                   .reduce(function (n, rows) {
                     return n + (Array.isArray(rows) ? rows.length : 0);
                   }, 0),
                 heldHere: artifacts.length,
                 forgotten: nums.artifactsForgotten +
                            alsoElsewhere('artifactsForgotten'),
                 cap: MAX_ARTIFACTS,
                 byKind: Array.from(artifactKinds.values()) },
    // Counted, not listed: the whole list is what /admin/users is for, and
    // repeating it inside every metrics reply would make the two disagree the
    // first time one of them changed.
    // `heldOnly` (#1001): the register is on demand, and these are the
    // records this process holds; a person's own figure is read from the
    // store by `userDetail()`.
    users: userCounts ? {
             known: userCounts.known, cap: MAX_USERS,
             heldOnly: users.onDemandLive(),
             forgotten: nums.usersForgotten + alsoElsewhere('usersForgotten'),
             authenticatedHere: userCounts.authenticatedHere,
             clients: userCounts.clients,
             authentications: userCounts.authentications } : {
             known: knownUsers.length, cap: MAX_USERS,
             heldOnly: users.onDemandLive(),
             forgotten: nums.usersForgotten + alsoElsewhere('usersForgotten'),
             authenticatedHere: knownUsers.filter(
                 function (r) { return r.authenticated; }).length,
             clients: knownUsers.filter(function (
                 r) { return r.isClient; }).length,
             authentications: knownUsers.reduce(function (n, r) {
               return n + r.authentications;
             }, 0) },
    sessions: sessionsFromArtifacts(),
    agents: agentMetrics.report(),
    claims: CLAIM_SET_IDS.map(function (id) {
      return { id: id, label: CLAIM_SETS[id].label,
               count: CLAIM_SETS[id].claims.length,
               claims: CLAIM_SETS[id].claims.slice() };
    })
  };
  log.debug("Leaving snapshot(). " + result.calls.total + " call(s), " +
            result.tokens.held +
            " token(s), " + result.artifacts.held + " artifact(s).");
  return result;
}

/**
 * Extracts this module's part of the scim namespace (#543 phase 2b): what
 * each SCIM operation is, and what the monitor says of one it does not list.
 * Its labels are not harvested: `Bulk` is also a resource type's NAME in the
 * same answer, and a label translated there would rename the type.
 *
 * @returns key → English
 */
function prose() {
  log.debug("Entering prose().");
  // LAZILY: this module is required early (`app.js` installs its JWT
  // recorder at #2 of the require order), and a require here at load would
  // be the one thing that could make server_prose.ts load before what it
  // requires has finished.
  const serverProse = require('./server_prose');
  // Keyed by `operation`: harvest() would name a row by its `method`, and
  // the methods repeat.
  const byOperation = {};
  SCIM_OPERATIONS.forEach(function (row) {
    byOperation[row.operation] = { what: row.what };
  });
  const out = serverProse.harvest('stats.operations', byOperation, ['what']);
  out['stats.unlistedOperation'] = SCIM_UNLISTED_OPERATION;
  log.debug("Leaving prose(). " + Object.keys(out).length);
  return out;
}

/**
 * What this service has done since it started, and the two things an operator
 * can change: which tokens are invalid, and what custom claims every new token
 * carries.
 *
 * A library with no routes. In development mode it is in memory; in product
 * mode on postgres its `persist` stores are written down.
 *
 * @namespace
 */
module.exports = {
  STARTED_AT: STARTED_AT,
  MAX_TOKENS: MAX_TOKENS,
  MAX_ARTIFACTS: MAX_ARTIFACTS,
  MAX_USERS: MAX_USERS,
  MAX_EVENTS_PER_USER: MAX_EVENTS_PER_USER,
  CLAIM_SET_IDS: CLAIM_SET_IDS,
  JWT_CLAIM_SET_IDS: JWT_CLAIM_SET_IDS,
  SAML_CLAIM_SET_IDS: SAML_CLAIM_SET_IDS,
  USERINFO_CLAIM_SET_IDS: USERINFO_CLAIM_SET_IDS,
  reservedNames: reservedNames,
  CLAIM_SETS: CLAIM_SETS,
  RESERVED_JWT_CLAIMS: RESERVED_JWT_CLAIMS,
  AGENT_TOKEN_CLAIMS: AGENT_TOKEN_CLAIMS,
  withoutAgentClaims: withoutAgentClaims,
  GNAP_RESERVED_CLAIMS: GNAP_RESERVED_CLAIMS,
  PLACEHOLDERS: PLACEHOLDERS,
  DEFAULT_SAML11_NAMESPACE: DEFAULT_SAML11_NAMESPACE,
  REVOCABLE_KINDS: REVOCABLE_KINDS,
  TOKEN_KINDS: TOKEN_KINDS,
  ISSUED_FAMILIES: ISSUED_FAMILIES,
  recordCall: recordCall,
  recordAuthentication: recordAuthentication,
  noteActivityForReview: noteSignInForReview,
  recordRefusedAuthentication: recordRefusedAuthentication,
  // #561: the account sets' counters.
  recordAccountChoice: recordAccountChoice,
  accountChoiceCounts: accountChoiceCounts,
  ACCOUNT_CHOICE_KINDS: ACCOUNT_CHOICE_KINDS,
  noteWebauthnEnrolled: noteWebauthnEnrolled,
  knownUser: knownUser,
  setUserObserver: setUserObserver,
  noteKnownIdentity: noteKnownIdentity,
  identityOf: identityOf,
  identityKeyOf: identityKeyOf,
  // The person a name is (#3215): `helpers.personKeyOf()`, here for the modules
  // that are handed this register.
  personKeyOf: personKeyOf,
  holderKeyOf: holderKeyOf,
  withHolders: withHolders,
  holderInHand: holderInHand,
  holderOfRecord: holderOfRecord,
  personNameOf: personNameOf,
  renameIdentity: renameIdentity,
  forgetIdentity: forgetIdentity,
  userRows: userRows,
  userRowsAsync: userRowsAsync,
  userCountsAsync: userCountsAsync,
  withSubjectsResolvedAsync: withSubjectsResolvedAsync,
  // #352: one row, and the keys alone, without building every row.
  userRow: userRow,
  userRowsOfAsync: userRowsOfAsync,
  // What signing a JWT reports through `helpers.setJwtRecorder()`, for the
  // tests that record one without signing it.
  recordJwt: recordJwt,
  userKeyTest: userKeyTest,
  // The register records of these jtis, read together off the event loop
  // before a request asks for them (#820; `warm()` in common/realms.js).
  warmTokens: function (jtis) {
    log.debug("Entering warmTokens().");
    log.debug("Leaving warmTokens().");
    return tokens.warm(jtis);
  },
  // The token-holder rows of these usernames, read together off the event
  // loop before a token is recorded for them (#820), so that
  // `noteTokenHolder()` finds the row held and does not write blindly.
  warmTokenHolders: function (usernames) {
    log.debug("Entering warmTokenHolders().");
    const keys = (usernames || []).map(function (name) {
      return name ? wholeIdentityOf(name).key : '';
    }).filter(Boolean);
    log.debug("Leaving warmTokenHolders().");
    return tokenHolders.warm(keys);
  },
  userKeys: userKeys,
  issuedArtifactsOfKind: issuedArtifactsOfKind,
  userDetail: userDetail,
  holdingsOf: holdingsOf,
  sessionIdOfJti: sessionIdOfJti,
  sessionIdOfJtiOrThrow: sessionIdOfJtiOrThrow,
  sessionAuthenticatedOfJti: sessionAuthenticatedOfJti,
  grantOfJti: grantOfJti,
  recordAssertion: recordAssertion,
  recordTicket: recordTicket,
  recordCredential: recordCredential,
  recordSvid: recordSvid,
  recordCredentialStatus: recordCredentialStatus,
  SCIM_OPERATIONS: SCIM_OPERATIONS,
  PROSE_ROUTES: PROSE_ROUTES,
  prose: prose,
  SCIM_RESOURCE_TYPES: SCIM_RESOURCE_TYPES,
  recordScim: recordScim,
  scimSnapshot: scimSnapshot,
  // The traffic view over the SAME counters, for /admin/scim/monitor and
  // GET /admin-api/scim/monitor. Two views over one store, which is why
  // the surface page and the monitoring page cannot disagree.
  scimMonitorSnapshot: scimMonitorSnapshot,
  // Exported for the tests only. There is no console control that calls
  // it; see the comment on the function.
  resetScimForTests: resetScimForTests,
  SCIM_RECENT: SCIM_RECENT,
  SCIM_MAX_CLIENTS: SCIM_MAX_CLIENTS,
  revoke: revoke,
  setRevocationObserver: setRevocationObserver,
  restore: restore,
  revokedByGrant: revokedByGrant,
  mergeRevocations: mergeRevocations,
  onRevokedList: onRevokedList,
  isRevokedByRecord: isRevokedByRecord,
  purgeExpiredTokens: purgeExpiredTokens,
  ensureTokenPurgeJob: ensureTokenPurgeJob,
  revokeWhere: revokeWhere,
  recordsSignedBy: recordsSignedBy,
  revokeSignedBy: revokeSignedBy,
  revokeHeldBy: revokeHeldBy,
  revokeFiledUnder: revokeFiledUnder,
  countFiledUnder: countFiledUnder,
  carriedKey: carriedKey,
  governedKey: governedKey,
  tokenRecordOf: tokenRecordOf,
  restsOnOrThrow: restsOnOrThrow,
  viewOfTokenRecord: viewOfTokenRecord,
  tokenViewAllowed: tokenViewAllowed,
  TOKEN_VIEW_FALLBACK: TOKEN_VIEW_FALLBACK,
  tokensPage: tokensPage,
  tokenLive: tokenLive,
  revocationReclaims: revocationReclaims,
  revokeArtifact: revokeArtifact,
  restoreArtifact: restoreArtifact,
  artifactByKey: artifactByKey,
  revokeArtifactsWhere: revokeArtifactsWhere,
  artifactRevokedByKey: artifactRevokedByKey,
  revokedArtifactKeys: revokedArtifactKeys,
  isRevoked: isRevoked,
  isAssertionRevoked: isAssertionRevoked,
  revokedCount: revokedCount,
  claimSet: claimSet,
  attributeClaimRows: attributeClaimRows,
  setClaimSet: setClaimSet,
  checkClaimEntries: checkClaimEntries,
  KERBEROS_CLAIM_SET_IDS: KERBEROS_CLAIM_SET_IDS,
  PAC_CLAIM_TYPES: PAC_CLAIM_TYPES,
  pacClaimId: pacClaimId,
  pacClaimValue: pacClaimValue,
  kerberosPacClaims: kerberosPacClaims,
  kerberosApplicationPacClaims: kerberosApplicationPacClaims,
  kerberosPacAttributeValues: kerberosPacAttributeValues,
  APP_CLAIM_ATTRIBUTES: APP_CLAIM_ATTRIBUTES,
  applicationClaimSet: applicationClaimSet,
  effectiveClaimSet: effectiveClaimSet,
  // The application an issuance's claims are for (#495), asked by
  // claim_attributes.ts for an application's own attribute selection.
  claimApplicationOf: claimApplicationOf,
  // Filled by claim_attributes.js at its require time; see the note above it.
  // The inversion is what keeps the four issuance sites unchanged.
  setAttributeResolver: setAttributeResolver,
  setGroupResolver: setGroupResolver,
  jwtClaims: jwtClaims,
  // The configured rows alone (#1250): GNAP's JWT formats, which must not
  // gain the groups claim, the roles claim or the ticked catalogue.
  configuredJwtClaims: configuredJwtClaims,
  samlAttributes: samlAttributes,
  // The release filter on its own, for the ONE caller that produces claims
  // without going through a claim set — the UserInfo endpoint's answer to a
  // section 5.5 claims request. See the header above it for why that caller
  // must not be exempt.
  applyClaimRelease: applyClaimRelease,
  expandValue: expandValue,
  tokenList: tokenList,
  holdsLiveIssuance: holdsLiveIssuance,
  // The fan-out's two halves (#238): who holds a live artifact a
  // configuration change shaped, and what its claims would say now.
  liveClaimBearers: liveClaimBearers,
  applicationOfToken: applicationOfToken,
  claimValuesFor: claimValuesFor,
  claimNamesFor: claimNamesFor,
  announceClaimsReshaped: announceClaimsReshaped,
  ISSUED_CLAIM_SETS: ISSUED_CLAIM_SETS,
  artifactList: artifactList,
  issuedList: issuedList,
  issuedSets: issuedSets,
  issuedSetsAsync: issuedSetsAsync,
  issuedSetByKeyAsync: issuedSetByKeyAsync,
  ISSUED_NEWEST: ISSUED_NEWEST,
  issuedSetByKey: issuedSetByKey,
  issuedById: issuedById,
  snapshot: snapshot,
  setStatusMarker: setStatusMarker,
  setEndedGrantCheck: setEndedGrantCheck,
  hasEndedGrantCheck: hasEndedGrantCheck,
  setEndedSessionCheck: setEndedSessionCheck,
  hasEndedSessionCheck: hasEndedSessionCheck,
  endedWithEverySession: endedWithEverySession,
  revokeWhereAsync: revokeWhereAsync,
  revokeUnderAsync: revokeUnderAsync,
  revokeHeldByAsync: revokeHeldByAsync,
  revokeFiledUnderAsync: revokeFiledUnderAsync,
  revokeSignedByAsync: revokeSignedByAsync,
  tokensOnDemand: tokensOnDemand,
  usersOnDemand: usersOnDemand
};
