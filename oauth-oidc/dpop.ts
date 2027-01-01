// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: dpop.ts
//
// ---------------------------------------------------------------------------
// The server's half of DPoP — RFC 9449, OAuth 2.0 Demonstrating Proof of
// Possession. This module is the checker; oauth2.ts binds the tokens it issues
// and vc_issuer.js's protected endpoints demand a proof for them.
//
// Requiring this module registers nothing. It is a library, unlike the protocol
// modules beside it — there is no `app.get` here — so its position in the
// require order (`common/protocol_stack.ts`) does not matter. It requires
// `common/` libraries and the other libraries in this directory named at each
// require below, none of which requires it back, so it cannot be part of a
// cycle.
//
// What it is defending against. A Bearer access token (RFC 6750) is a password:
// anything that can read it can spend it, so a token leaked from a log, a
// proxy, a crash dump or an open redirect is a working credential until it
// expires. A DPoP-bound token carries `cnf.jkt`, the RFC 7638 thumbprint of a
// public key, and every request presenting it must also carry a fresh signature
// from the matching private key over that request's method and URI. The stolen
// bytes are then worthless without the key.
//
// RFC 9449 section 4.3 lists twelve checks a receiver MUST make. They are
// implemented here in that order and each is labelled with its number, because
// the ones that are easiest to leave out are the ones that quietly convert this
// from a proof of possession into a decoration:
//
//   * omit the SIGNATURE check (6) and any client can claim any key.
//   * omit `htm`/`htu` (8, 9) and one captured proof works at every endpoint —
//     including the token endpoint proof being replayed at the credential
//     endpoint.
//   * omit `ath` (12) and a proof captured with one token can be presented
//     with another, which is exactly the theft this is supposed to stop.
//   * omit the `cnf.jkt` comparison (12) and the token is not bound to
//     anything: the client simply presents its own key and is believed.
//   * omit `typ` (4) and some other JWT the client signed with the same key —
//     an OID4VCI credential proof of possession, say, which this very workflow
//     also signs — is accepted as a DPoP proof.
//
// Which is why tests/protocol/sts_dpop.js removes each of those checks in turn
// and requires that the suite notices.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape. `Dpop` takes every module it reads through its constructor
// (`DpopDeps`); the REQUIRES are exactly the ones this library always had,
// and no new one, so rule 3's no-cycle argument above is unchanged. The two
// stores (`seenJtis`, `issuedNonces`) stay module-level `realms.map()`s,
// declared at load. Since R2 the composition root builds the instance and
// installs it, and `Dpop.wire()` declares `oauth.dpop-jti` for it — at load
// for a process without the root, as the file always did. The module exports
// every old name — the constants from statics, the functions as FACADES that
// forward to the installed instance.
// ---------------------------------------------------------------------------

// TRUST REALMS: the stores below are partitioned by realm. It requires
// config.js and nothing else here, so it cannot join a cycle and it registers
// no route, so its position is not a position at all.
import realms = require('../common/realms');
// jsonwebtoken and the STS key arrived with presentedAccessToken() below: it
// verifies an access token this service issued before believing its cnf.
// `common/crypto.js` is a leaf and `helpers.js` requires nothing here, so the
// no-cycle property is unchanged. One signer and one verifier for the whole
// service since 2026-08-27.
import stsCrypto = require('../common/crypto');
import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
// The registry of error codes: a leaf. A refusal is MARKED on the response and
// named on the refusal object this module hands back; neither is serialised.
import errorCodes = require('../common/error_codes');
import cacheRegistry = require('../common/cache_registry');
// RFC 8705 — the other sender constraint. A library like this one: it
// registers nothing and requires only helpers.js, config.js and
// common/crypto.js, so requiring it here cannot create a cycle. It is required
// HERE rather than at the protected endpoints because presentedAccessToken()
// below is the single check they share.
import mtls = require('./mtls');
// #34 (2026-09-15) — the two settings that REQUIRE one of those constraints of
// every presented access token, rather than checking the one a token happens
// to carry. A leaf requiring helpers.js, config.js and oauth21.js, so
// requiring it here cannot create a cycle, and it must never require this file
// back. It is required HERE for mtls.js's reason: presentedAccessToken() is
// the single check seven surfaces share.
import senderConstraints = require('./sender_constraints');
// FAPI 2.0's limit on a proof dated in the future (#140). A leaf.
import fapi = require('./fapi');
// RFC 9068 — what an access token's header, issuer and audience must be. A
// library that registers no route and requires only `common/` modules and
// `authorization_servers.ts`, none of which requires this one, so the no-cycle
// property is unchanged. The resource-server check below is its reader.
import jwtAccessToken = require('./jwt_access_token');
// Opaque access tokens (#501). A library that does not require this file.
// Called directly, not through DpopDeps: the check below is the one door
// the protected endpoints share, and a second copy of the dependency would
// be a caller nobody updated.
import opaqueAccessToken = require('./opaque_access_token');
// For one decision: whether to REFUSE an access token in a query string rather
// than merely ignore it (RFC 9700 section 4.3.2). A library that registers no
// route and requires `common/` and `cluster/` libraries, client_auth.js,
// oauth21.js and sender_constraints.js — none of which requires this file — so
// requiring it here cannot create a cycle.
import bcp = require('./oauth2_bcp');
// For one value: `oauth2.clockSkewS`, the allowance applied to `exp` and `nbf`
// wherever this service reads back a token it signed. config.js requires only
// config_file.js and error_codes.js — it is the module helpers.js itself sits
// on top of — so the no-cycle property above is unchanged. It is read here
// rather than passed in because presentedAccessToken() is the single check the
// protected endpoints share: a skew applied at some of them and not another is
// a token that is alive at UserInfo and dead at the credential endpoint, which
// reads as a wallet bug from both sides.
import config = require('../common/config');
// RFC 9470 (2026-09-13): whether the authentication behind a presented token
// meets what the resource requires. A library requiring only `common/`
// modules and `oauth2_monitor.ts`, neither of which requires this file.
import stepUp = require('./step_up');
// SEVERAL NODES AGAINST ONE STORE (2026-09-14, #46): the atomic "once" a
// proof's `jti` is reserved through, and the capability table. Libraries that
// register nothing; `cluster_claims.js` requires `config`, `realms`,
// `error_codes` and the table and `persistence.js` only LAZILY inside its
// calls, so this file still requires no store module at load and joins no
// cycle. `oauth2_bcp.js` above already requires both.
import clusterClaims = require('../cluster/cluster_claims');
import capabilities = require('../cluster/cluster_capabilities');

// A JSON-shaped value: a proof's header and claims, a refusal, a result.
type Json = any;

// ---------------------------------------------------------------------------
// THE ENDED-CLIENT CHECK (#3426), A SLOT (rule 3e). An access token whose
// client's registration was withdrawn or whose entry was deleted after its
// grant, or (in product) whose client is not registered now, is refused by
// every resource server here, so it is asked HERE, at the one check they
// share — UserInfo, the groups endpoint, SCIM, the OpenID4VCI endpoints, the
// VC API, Grant Management and the Shared Signals endpoints — and not beside
// each, where a door nobody updated would still answer it.
//
// WHY A SLOT AND NOT A REQUIRE, BOTH WAYS ROUND. The question is
// `OAuth2Server.endedWithClient()`: `applications.tokensEnded()` and the
// product rule `unregisteredClientRefusal()`, which is the authorization
// server's and must be the same one introspection asks. Requiring
// `oauth2.ts` from here closes a cycle at once, since it requires this file
// at its top. Requiring `common/applications.js` instead would split the
// question in two: the end here and the product rule there, the copy rule 3
// exists to prevent, and it would bring that module's load-time effects
// (its stores and slot fills) to whatever loads this library first. So the
// authorization server, which already requires this file, FILLS it from
// `registerRoutes()` in every process that builds the stack — the front and
// each request worker — and `common/protocol_stack.ts` refuses to start a
// stack in which it is not filled. Unfilled (a library loaded on its own, in
// a test), the question cannot be asked: where only a registered client's
// token is served (product, `mode.issuesToUnregisteredApplications()` false)
// every token is refused (`STS-OAUTH-1062`), because a check that cannot be
// read is not one that passed; in development nothing is refused for it.
//
// The filler answers '' for a token that stands, or the error code it is
// refused under. `kind` is 'id_token' where the caller knows it holds one,
// whose client is its `azp` or its audiences.
// ---------------------------------------------------------------------------
let endedCheck: ((claims: Json, kind?: string) => string) | null = null;

// What the slot answers: the filler's answer, or, unfilled, the refusal in
// product and '' in development.
function askEndedCheck(claims: Json, kind?: string): string {
  helpers.log.debug("Entering askEndedCheck().");
  if (endedCheck) {
    const code = endedCheck(claims, kind);
    helpers.log.debug("Leaving askEndedCheck(). " + (code || 'Stands.'));
    return code;
  }
  const refuses = !require('../common/mode')
    .issuesToUnregisteredApplications();
  helpers.log.debug("Leaving askEndedCheck(). Unfilled; " +
                    (refuses ? 'refused.' : 'development.'));
  return refuses ? 'STS-OAUTH-1062' : '';
}

// The express request and response, as far as this file reads them.
type Req = any;
type Res = any;

interface DpopDeps {
  log: typeof helpers.log;
  b64u: typeof helpers.b64u;
  jsonFromB64u: typeof helpers.jsonFromB64u;
  nowSec: typeof helpers.nowSec;
  randomId: typeof helpers.randomId;
  STS: typeof helpers.STS;
  vciError: typeof helpers.vciError;
  // The one decision about whether a forwarded header is believable, shared
  // with baseUrlOf() so that two functions in this service cannot answer it
  // two ways.
  forwardedFrom: typeof helpers.forwardedFrom;
  trustProxy: typeof helpers.trustProxy;
  baseUrlOf: typeof helpers.baseUrlOf;
  stsCrypto: typeof stsCrypto;
  errorCodes: typeof errorCodes;
  mtls: typeof mtls;
  senderConstraints: typeof senderConstraints;
  jwtAccessToken: typeof jwtAccessToken;
  bcp: typeof bcp;
  config: typeof config;
  stepUp: typeof stepUp;
  clusterClaims: typeof clusterClaims;
  capabilities: typeof capabilities;
  // FAPI 2.0 HTTP Signatures (#178), asked last of an accepted token.
  // Reached LAZILY, so this file stays the leaf rule 3 asks it to be: the
  // profile reads the application register and the client key cache.
  httpSignatures: () => {
    atResource(req: Req, res: Res, presented: Json, where?: string): boolean;
  };
}

const PROOF_TYP = 'dpop+jwt';

// The algorithms this server will check a proof with. RFC 9449 check 5: a
// registered ASYMMETRIC signature algorithm, never `none` and never a MAC. The
// list is deliberately explicit rather than "whatever the JWT library
// accepts": an allow-list is the only thing that stops an `alg` the client
// chose from selecting a verification path the server did not intend.
// THE ALGORITHMS COME FROM `common/crypto.js` AND ARE NOT LISTED AGAIN HERE.
//
// This file used to carry its own nine-row table — the node hash name, key
// type, curve, PSS salt length and `dsaEncoding` for each — beside its own
// `crypto.verify()` call. It was a second implementation of "verify a compact
// JWS with a key somebody handed us", and the cost was not the duplicated
// lines: it was that DPoP silently accepted a DIFFERENT SET of algorithms from
// everything else in this service, so a client whose key was Ed25519 or
// secp256k1 could register it, sign an ID Token request with it, and then
// find its DPoP proof refused with no explanation that named the real reason.
//
// RFC 9449 section 4.2 requires an ASYMMETRIC algorithm — never a MAC, whose
// key both parties would have to know, and never `none` — which is exactly
// what `JWS_ASYMMETRIC_ALGS` is.
//
// EVERY POST-QUANTUM ALGORITHM, SINCE 2026-12-08 (rcbj: "accept all PQC
// algorithms for DPoP proofs"). DPoP binds a token to a key through
// `cnf.jkt`, the RFC 7638 JWK Thumbprint, so an algorithm is usable here only
// where its key type has thumbprint members defined. RFC 9964 defines them
// for `kty: "AKP"` (`alg`, `kty`, `pub`), and every post-quantum JOSE row is
// an AKP key — the three ML-DSA sets, the two SLH-DSA `128s` sets and the six
// composites — so each binds exactly as an EC key does, and an AKP key names
// its one algorithm, which `verifyProof()` holds to the header's `alg`.
//
// #150 admitted the three ML-DSA sets only, because they alone are in the
// JOSE registry: SLH-DSA (draft-ietf-cose-sphincs-plus) and the composites
// (draft-ietf-jose-pq-composite-sigs-03) are signed under DRAFT names, and a
// proof in one binds to a name a later revision may change. That is now the
// stated cost rather than a refusal: the names are the ones the rest of this
// service and the debugger use, and the composite revision is pinned in
// `algorithm_registry.js`. `keys.postQuantumSigning` off and
// `keys.acceptedSigningAlgorithms` still narrow what a proof may use, as for
// every other JWS this realm checks (`common/signature_policy.ts`).
const SIGNING_ALGS: string[] = stsCrypto.JWS_ASYMMETRIC_ALGS.slice(0);

// RFC 9449 section 11.1: the acceptable window for a proof's `iat`. Short,
// because the window is how long a captured proof stays useful for the same
// method and URI; the nonce mechanism below is what shortens it further when a
// deployment cares.
//
// A SETTING SINCE 2026-09-12 (`oauth2.dpopIatSkewS`), read per use for the
// rule `common/CLAUDE.md` gives: a runtime setting captured in a module-level
// const is the one thing a runtime override cannot reach. The export below
// keeps its old name and is now the DEFAULT, for any reader that wanted the
// number; `iatSkewSeconds()` is the live value.
import OauthOidcProperties = require('./properties');
const IAT_SKEW_SECONDS = OauthOidcProperties.IAT_SKEW_SECONDS;

// Replay detection (section 11.1). A `jti` seen once is refused thereafter. In
// a real deployment this is a shared cache with an eviction policy; here it is
// a Map of jti -> the second it was seen, pruned on use, which is all a mock
// needs and is honest about being bounded by the same window as `iat`. PER
// TRUST REALM. `realms.map()` is a Map that holds a separate one for each
// realm and hands out the ambient realm's — so every reader below is
// unchanged and every one of them is now realm-correct. In the default realm,
// and in a service with no realms defined, there is exactly one partition and
// this behaves as the plain Map it replaced. See common/realms.js.
// `expiresAt` (#333): the value is when the jti was SEEN, epoch seconds; the
// prune keeps it twice `oauth2.dpopIatSkewS` (the module's default when that
// is not a positive number, which is what iatSkewSeconds() answers).
const seenJtis = realms.map({
  persist: 'dpop.seenJtis',
  // #1590 P2: a proof's jti is spent by the request that presented it.
  independent: 'a DPoP proof\'s jti is spent when it is presented',
  retain: 'age',
  // A hot path (every row a flush writes): no Entering/Leaving pair.
  expiresAt: function (seenS: unknown): number | null {
    const at = Number(seenS);
    const skew = Number(config.value('oauth2.dpopIatSkewS'));
    return at > 0 && isFinite(skew) && skew > 0
      ? (at + 2 * Math.floor(skew)) * 1000 : null;
  }
});

// ---------------------------------------------------------------------------
// THE REPLAY CHECK ACROSS NODES (2026-09-14, #46).
//
// **WHAT WAS WRONG.** `seenJtis` is a store that converges: a proof accepted
// on node A is written there and reaches node B a moment later, so the same
// proof presented to both at once was accepted by both — `persistence/
// CLAUDE.md` recorded it as the one DPoP gap before the cluster work began.
// Inside one process the check and the set are synchronous, so it was never a
// problem there.
//
// **WHY THE CLAIM IS NOT IN `verifyProof()`.** An atomic "once" in a shared
// store is a round trip, and `verifyProof()` is synchronous with synchronous
// callers: `presentedAccessToken()` answers UserInfo, Grant Management
// and three more families (the credential endpoints, SCIM, Shared Signals),
// each of which reads its return value on the next line. Making it async
// would be a change to every one of those files, and a caller that forgot the
// `await` would be a resource server that silently checks nothing — the
// per-endpoint copy this file's history already warns about.
//
// **SO IT IS CLAIMED AT THE ASYNC BOUNDARY EVERY CALLER SHARES: THE REQUEST'S
// ARRIVAL.** `proofClaims()` is a middleware `oauth2.ts` registers above every
// route that verifies a proof. For a request carrying a `DPoP` header it reads
// the proof's `jti` WITHOUT verifying anything and reserves it through
// `cluster_claims.claim()`; `verifyProof()`, given the request, then refuses a
// proof whose reservation was refused, at the place the local replay check
// already sits (so every check before it keeps its own refusal), and KEEPS
// the reservation when it accepts. A reservation that was not kept — the
// proof was refused for something else, or never verified at all — is given
// back when the response finishes, which is `seenJtis`' rule exactly: only an
// ACCEPTED proof is remembered.
//
// Reading an unverified `jti` is safe for the reason the claims module keys by
// digest: the worst a forged header can do is reserve a value of its own
// making, for one request.
//
// **THE SERVER NONCE NEEDS NOTHING (checked, 2026-09-14).** A nonce is not
// single use: `nonceIsCurrent()` asks only whether this service issued it
// recently. `issuedNonces` is persisted with what is minted, the response that
// carries a new nonce is a writing response the barrier holds until its
// commit lands, and the retry that carries it back — to any node — passes the
// barrier's catch-up first. So a nonce issued on A is current on B by the time
// B can be asked.
// ---------------------------------------------------------------------------
const PROOF_CLAIM = Symbol('sts.dpopProofClaim');

// Server-supplied nonces (sections 8 and 9). OFF by default: the mechanism is
// a second round trip on the first request of every session, so a deployment
// opts in. `nonceModeOn()` is read per request rather than captured at
// require time, so a test can turn it on and off without restarting the
// service. SHARED AND PERSISTED, NOT A MODULE VARIABLE (2026-09-08). It was
// `let nonceMode = false`, which is exactly as much state as it looks like and
// one process's worth of it. `POST /dpop/nonce-mode` was then the only thing
// that wrote it, that path FANS OUT (it carries no session), and the request
// that arms nonce mode therefore armed ONE request worker — after which the
// server demanded a nonce from a third of the callers and accepted anything
// from the rest. `sts_dpop.js` reported it exactly: a nonce the server never
// issued was accepted 200, because the worker answering had never been told
// nonces were required at all.
//
// ~~`sharedMap` and not `realms.obj()`, which is per realm: this switch has
// been service-wide since it was written … and making it per-realm here would
// be a behaviour change smuggled in with a replication fix.~~
//
// **IT IS A SETTING NOW, PER REALM, AND THE PARAGRAPH ABOVE IS WHY IT WAS
// DONE AS ITS OWN CHANGE (2026-09-12).** A switch that one realm flips for
// every realm is a trust-realm leak in the same family as the stores
// `common/CLAUDE.md` lists: a test at /realm/acme/dpop/nonce-mode turned
// nonces on for the default realm's clients, which had asked for nothing. So
// the state is `oauth2.dpopNonceRequired` — a `config.js` row, which is per
// realm by construction (the override lands on the ambient realm), replicated
// to every request worker by the same change log a setting already rides, and
// reachable through /admin/oauth2 and POST /admin-api/config/set behind a
// credential. That last property is the one product mode needed: the
// endpoint that used to be the ONLY way to set it was an unauthenticated test
// control. **SINCE #597 (2026-10-12) THAT ENDPOINT IS GONE** — `GET` and
// `POST /dpop/nonce-mode` were deleted with `setNonceMode()` and
// `forgetProofs()`, which only it called — and the setting is the one door
// in both modes.
//
// The replication property the 2026-09-08 fix bought is kept rather than
// traded: a setting written through one worker is read by the others exactly
// as the shared map's row was.
// PER TRUST REALM. `realms.map()` is a Map that holds a separate one for each
// realm and hands out the ambient realm's — so every reader below is
// unchanged and every one of them is now realm-correct. In the default realm,
// and in a service with no realms defined, there is exactly one partition and
// this behaves as the plain Map it replaced. See common/realms.js.
// `expiresAt` (#333): the value is when the nonce was ISSUED, epoch seconds;
// it lives `oauth2.dpopNonceTtlS`.
// KEYED BY THE NONCE'S DIGEST, NEVER BY THE NONCE (#614,
// `crypto.credentialDigest()`): the store is only ever asked whether a
// presented nonce was issued, so it is hashed as it is issued and as it is
// presented, and a heap snapshot or a replicated row holds no nonce a proof
// could carry.
const issuedNonces = realms.map({
  persist: 'dpop.issuedNonces',
  // #1590 P2: a nonce handed out stays the server's, whatever the answer.
  independent: 'a DPoP nonce stands once it has been handed out',
  retain: 'age',
  // A hot path (every row a flush writes): no Entering/Leaving pair.
  expiresAt: function (issuedS: unknown): number | null {
    const at = Number(issuedS);
    const ttl = Number(config.value('oauth2.dpopNonceTtlS'));
    return at > 0 && isFinite(ttl) && ttl > 0
      ? (at + Math.floor(ttl)) * 1000 : null;
  }
});
// The default of `oauth2.dpopNonceTtlS`, kept under its old name for the same
// reason IAT_SKEW_SECONDS is.
const NONCE_TTL_SECONDS = OauthOidcProperties.NONCE_TTL_SECONDS;

// The two stores above, described to `/admin/caches` (#74, rule 3ap). Both
// values are the SECOND something was seen or issued; the deadline is that
// plus the window, read from the same settings the pruning reads.
function secondsSetting(key: string, dflt: number): number {
  helpers.log.debug("Entering secondsSetting().");
  const seconds = Number(config.value(key));
  helpers.log.debug("Leaving secondsSetting().");
  return isFinite(seconds) && seconds > 0 ? seconds : dflt;
}

const seenJtisCount = cacheRegistry.register({
  name: 'dpop.proof-ids',
  title: 'DPoP proof IDs',
  description: 'The jti of every DPoP proof accepted, so a proof is good ' +
    'for one request (RFC 9449 section 11.1).',
  owner: 'oauth-oidc/dpop.ts',
  scope: 'realm',
  kind: 'replay',
  persisted: true,
  hitMeaning: 'a proof already used, so the request was refused',
  settings: ['oauth2.dpopIatSkewS', 'oauth2.dpopReplayCacheSize'],
  maxEntries: function (): number {
    return Number(config.value('oauth2.dpopReplayCacheSize'));
  },
  bound: 'Enforced: oauth2.dpopReplayCacheSize live IDs per realm. A full ' +
    'history REFUSES the next proof (STS-OAUTH-0554) rather than forget a ' +
    'live one, which would reopen its replay.',
  lifetime: function (): string {
    return 'Twice oauth2.dpopIatSkewS (' +
      2 * secondsSetting('oauth2.dpopIatSkewS', IAT_SKEW_SECONDS) +
      ' s) after the proof was seen.';
  },
  // What `pruneJtis()` drops, in every realm (#49 P5).
  eject: cacheRegistry.realmMapEjector(realms, seenJtis,
    function (seenS: unknown, jti: unknown, now: number): boolean {
      const windowS = 2 * secondsSetting('oauth2.dpopIatSkewS',
                                         IAT_SKEW_SECONDS);
      return Number(seenS) < Math.floor(now / 1000) - windowS;
    }),
  entries: function (): unknown[] {
    const windowS = 2 * secondsSetting('oauth2.dpopIatSkewS',
                                       IAT_SKEW_SECONDS);
    return cacheRegistry.realmMapRows(realms, seenJtis,
      function (seenS: unknown, jti: unknown): Json {
        return { key: String(jti),
                 validUntil: (Number(seenS) + windowS) * 1000 };
      });
  }
});

const issuedNoncesCount = cacheRegistry.register({
  name: 'dpop.nonces',
  title: 'DPoP nonces',
  description: 'Server-issued DPoP nonces (RFC 9449 section 8), so a ' +
    'proof carrying one can be checked against what was handed out.',
  owner: 'oauth-oidc/dpop.ts',
  scope: 'realm',
  kind: 'replay',
  persisted: true,
  hitMeaning: 'a nonce found current, so the proof was accepted',
  settings: ['oauth2.dpopNonceTtlS', 'oauth2.dpopNonceCacheSize'],
  maxEntries: function (): number {
    return Number(config.value('oauth2.dpopNonceCacheSize'));
  },
  bound: 'Enforced: oauth2.dpopNonceCacheSize per realm; the oldest nonce ' +
    'is dropped, and a client presenting it is handed a fresh one.',
  lifetime: function (): string {
    return 'oauth2.dpopNonceTtlS (' +
      secondsSetting('oauth2.dpopNonceTtlS', NONCE_TTL_SECONDS) +
      ' s) after it was issued.';
  },
  // What `pruneNonces()` drops, in every realm (#49 P5).
  eject: cacheRegistry.realmMapEjector(realms, issuedNonces,
    function (issuedS: unknown, nonce: unknown, now: number): boolean {
      const ttlS = secondsSetting('oauth2.dpopNonceTtlS', NONCE_TTL_SECONDS);
      return Number(issuedS) < Math.floor(now / 1000) - ttlS;
    }),
  entries: function (): unknown[] {
    const ttlS = secondsSetting('oauth2.dpopNonceTtlS', NONCE_TTL_SECONDS);
    return cacheRegistry.realmMapRows(realms, issuedNonces,
      function (issuedS: unknown, nonce: unknown): Json {
        return { key: cacheRegistry.digestKey(nonce),
                 validUntil: (Number(issuedS) + ttlS) * 1000 };
      });
  }
});

/**
 * The server's half of RFC 9449 DPoP: the proof check, the nonce, the JWK
 * thumbprint, and the Bearer-or-DPoP check every protected endpoint shares.
 */
class Dpop {
  /**
   * The `typ` header a DPoP proof must carry.
   */
  static readonly PROOF_TYP = PROOF_TYP;
  /**
   * The asymmetric algorithms a proof may be signed with.
   */
  static readonly SIGNING_ALGS = SIGNING_ALGS;
  /**
   * The default allowance, in seconds, between a proof's `iat` and now.
   */
  static readonly IAT_SKEW_SECONDS = IAT_SKEW_SECONDS;

  /**
   * Builds the module from its dependencies.
   *
   * @param deps - the logger, settings, crypto module, base64url and JSON
   *   readers, clock, cluster claims, capability register and the other modules
   *   this class reads
   */
  constructor(private readonly deps: DpopDeps) {
    deps.log.debug("Entering Dpop.constructor().");
    deps.log.debug("Leaving Dpop.constructor().");
  }

  // What the composition root passes: the deps the module built its
  // own instance from before R2, from the same imports.
  /**
   * Returns the dependencies built from this module's own imports.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): DpopDeps {
    helpers.log.debug("Entering Dpop.defaultDeps().");
    helpers.log.debug("Leaving Dpop.defaultDeps().");
    return {
      log: helpers.log,
      b64u: helpers.b64u,
      jsonFromB64u: helpers.jsonFromB64u,
      nowSec: helpers.nowSec,
      randomId: helpers.randomId,
      STS: helpers.STS,
      vciError: helpers.vciError,
      forwardedFrom: helpers.forwardedFrom,
      trustProxy: helpers.trustProxy,
      baseUrlOf: helpers.baseUrlOf,
      stsCrypto: stsCrypto,
      errorCodes: errorCodes,
      mtls: mtls,
      senderConstraints: senderConstraints,
      jwtAccessToken: jwtAccessToken,
      bcp: bcp,
      config: config,
      stepUp: stepUp,
      clusterClaims: clusterClaims,
      capabilities: capabilities,
      httpSignatures: function () {
        return require('./http_signatures');
      }
    };
  }

  // The work loading this module did with its own instance before R2,
  // run once for whichever instance is installed.
  /**
   * Declares the cluster capability this module provides, once for the
   * installed instance.
   *
   * @param instance - the instance installed
   */
  static wire(instance: Dpop): void {
    helpers.log.debug("Entering Dpop.wire().");
    instance.provideCapability();
    helpers.log.debug("Leaving Dpop.wire().");
  }

  iatSkewSeconds(): number {
    const { log, config } = this.deps;
    log.debug("Entering Dpop.iatSkewSeconds().");
    const seconds = Number(config.value('oauth2.dpopIatSkewS'));
    log.debug("Leaving Dpop.iatSkewSeconds().");
    return isFinite(seconds) && seconds > 0 ? Math.floor(seconds) :
           IAT_SKEW_SECONDS;
  }

  // The `jti` of a compact JWS, read without verifying it, or '' where there
  // is none to read. Anything malformed is left to `verifyProof()` to refuse.
  private unverifiedJtiOf(rawHeader: unknown): string {
    const { log, jsonFromB64u } = this.deps;
    log.debug("Entering Dpop.unverifiedJtiOf().");
    const raw = String(rawHeader || '').trim();
    const parts = raw.split('.');
    if (parts.length !== 3 || raw.indexOf(',') >= 0) {
      log.debug("Leaving Dpop.unverifiedJtiOf(). Not a compact JWS.");
      return '';
    }
    let payload: Json = null;
    try {
      payload = jsonFromB64u(parts[1]);
    } catch (e) {
      log.debug("Caught in Dpop.unverifiedJtiOf(): " +
                ((e && e.message) || e));
      payload = null;
    }
    const jti = payload && typeof payload.jti === 'string' ? payload.jti :
      '';
    log.debug("Leaving Dpop.unverifiedJtiOf().");
    return jti;
  }

  /**
   * Returns the middleware that reserves a proof's `jti` across the cluster on
   * arrival, which `verifyProof()` then consults.
   *
   * @returns the express middleware
   */
  proofClaims(): (req: Req, res: Res, next: () => void) => void {
    const { log, clusterClaims } = this.deps;
    const self = this;
    log.debug("Entering Dpop.proofClaims().");
    log.debug("Leaving Dpop.proofClaims().");
    return function dpopProofClaim(req, res, next) {
      log.debug("Entering dpopProofClaim().");
      const jti = req.headers['dpop'] === undefined ? ''
        : self.unverifiedJtiOf(req.headers['dpop']);
      if (!jti) {
        log.debug("Leaving dpopProofClaim(). No proof jti to reserve.");
        next();
        return;
      }
      clusterClaims.claim({
        scope: 'oauth.dpop-jti', value: jti,
        // A proof is refused outside `iat` ± the skew, so twice the skew is
        // every moment it could be presented — `pruneJtis()`'s window.
        ttlMs: self.iatSkewSeconds() * 2 * 1000
      }).then(function (answer: Json) {
        const held = { jti: jti, answer: answer, kept: false };
        req[PROOF_CLAIM] = held;
        if (answer.ok && typeof res.once === 'function') {
          let settled = false;
          const settle = function () {
            log.debug("Entering settle().");
            if (!settled) {
              settled = true;
              if (!held.kept) {
                clusterClaims.release(answer.handle);
              }
            }
            log.debug("Leaving settle().");
          };
          res.once('finish', settle);
          res.once('close', settle);
        }
        log.debug("Leaving dpopProofClaim(). " +
                  (answer.ok ? "Reserved." :
                    "Refused: " + answer.reason + "."));
        next();
      });
    };
  }

  private nonceTtlSeconds(): number {
    const { log, config } = this.deps;
    log.debug("Entering Dpop.nonceTtlSeconds().");
    const seconds = Number(config.value('oauth2.dpopNonceTtlS'));
    log.debug("Leaving Dpop.nonceTtlSeconds().");
    return isFinite(seconds) && seconds > 0 ? Math.floor(seconds) :
           NONCE_TTL_SECONDS;
  }

  /**
   * Tells whether DPoP nonces are required (`oauth2.dpopNonceRequired`).
   *
   * @returns true when they are
   */
  nonceModeOn(): boolean {
    const { log, config } = this.deps;
    log.debug("Entering Dpop.nonceModeOn().");
    log.debug("Leaving Dpop.nonceModeOn().");
    return config.value('oauth2.dpopNonceRequired') === true;
  }

  /**
   * Issues a fresh nonce, evicting the oldest at the cache bound.
   *
   * @returns the nonce
   */
  issueNonce(): string {
    const { log, randomId, nowSec, config } = this.deps;
    log.debug('Entering Dpop.issueNonce().');
    this.pruneNonces();
    const nonce = randomId(16);
    // The bound (oauth2.dpopNonceCacheSize): a nonce is a value this service
    // handed out, so at the bound the oldest goes and its holder is simply
    // asked again — RFC 9449 section 8's use_dpop_nonce.
    cacheRegistry.makeRoom(issuedNonces,
                           Number(config.value('oauth2.dpopNonceCacheSize')),
                           { counter: issuedNoncesCount });
    issuedNonces.set(stsCrypto.credentialDigest(nonce), nowSec());
    log.debug('Leaving Dpop.issueNonce().');
    return nonce;
  }

  private pruneNonces(): void {
    const { log, nowSec } = this.deps;
    log.debug("Entering Dpop.pruneNonces().");
    const cutoff = nowSec() - this.nonceTtlSeconds();
    issuedNonces.forEach(function (issued, nonce) {
      if (issued < cutoff) {
        issuedNonces.delete(nonce);
      }
    });
    log.debug("Leaving Dpop.pruneNonces().");
  }

  /**
   * Tells whether a nonce is one this service issued and has not expired.
   *
   * @param nonce - the proof's `nonce`
   * @returns true when it is current
   */
  nonceIsCurrent(nonce: unknown): boolean {
    const { log } = this.deps;
    log.debug('Entering Dpop.nonceIsCurrent().');
    this.pruneNonces();
    // Hashed as it is presented (#614).
    const ok = !!nonce &&
      issuedNonces.has(stsCrypto.credentialDigest(String(nonce)));
    if (ok) {
      issuedNoncesCount.hit();
    } else {
      issuedNoncesCount.miss();
    }
    log.debug('Leaving Dpop.nonceIsCurrent(). ok=' + ok);
    return ok;
  }

  // -------------------------------------------------------------------------
  // The JWK Thumbprint, RFC 7638 — the value that becomes `cnf.jkt`.
  //
  // Built member by member in the specification's own order rather than by
  // sorting the key's members, so a key carrying a `kid` or Web Crypto's
  // `key_ops`/`ext` hashes to the same value as the same key without them.
  // That is not tidiness: the wallet sends its key in every proof header, and
  // if a stray member changed the digest the token would stop matching its
  // own key.
  // -------------------------------------------------------------------------
  // -------------------------------------------------------------------------
  // THE RFC 7638 MEMBER TABLE AND THE CANONICAL JSON MOVED TO
  // `common/crypto.js` ON 2026-08-27, and the paragraph above is why they had
  // to move rather than be tidied: there were THREE copies of this computation
  // in the service, and the other two derived a `kid` with JSON.stringify over
  // an object literal whose keys happened to be in lexicographic order. All
  // three agreed. RFC 7638 exists so that two implementations agree, and three
  // that agree by coincidence are two bugs waiting for somebody to add a
  // member out of order.
  //
  // **THE `jkt` IS NEVER TRUNCATED AND THAT IS NOT A STYLE CHOICE.** The other
  // two callers shorten theirs, because a `kid` only has to be unique within a
  // JWKS and a short one is readable in a log. This one is compared BYTE FOR
  // BYTE against a value the client computed from the same key, so a
  // truncation here would be a binding that accepts a prefix collision.
  // -------------------------------------------------------------------------
  /**
   * Computes a JWK's RFC 7638 thumbprint, never truncated: the value that
   * becomes `cnf.jkt`.
   *
   * @param jwk - the public key
   * @returns the base64url thumbprint
   */
  thumbprint(jwk: Json): string {
    const { log, stsCrypto } = this.deps;
    log.debug('Entering Dpop.thumbprint().');
    const jkt = stsCrypto.jwkThumbprint(jwk);
    log.debug('Leaving Dpop.thumbprint(). jkt=' + jkt);
    return jkt;
  }

  // `ath`, RFC 9449 section 4.2: base64url(SHA-256(ASCII(access token))).
  /**
   * Computes `ath` (section 4.2): the base64url SHA-256 of an access token.
   *
   * @param accessToken - the access token
   * @returns the `ath` value
   */
  athOf(accessToken: unknown): string {
    const { log, b64u } = this.deps;
    log.debug("Entering Dpop.athOf().");
    log.debug("Leaving Dpop.athOf().");
    // The 'ascii' reading the hash was always fed, kept (#453).
    return b64u(stsCrypto.digest('sha256',
                                 Buffer.from(String(accessToken), 'ascii')));
  }

  // -------------------------------------------------------------------------
  // `htu` — the request's own target URI, without query or fragment,
  // normalized the way section 4.3 asks (RFC 3986 syntax- and scheme-based
  // normalization).
  //
  // Behind a proxy this has to be the URI the CLIENT used, not the one the
  // socket saw: with the api or a CORS proxy in front of this service,
  // `req.protocol` and `req.get('host')` describe the last hop and every proof
  // would be refused for naming the real endpoint.
  //
  // **THE FORWARDED HEADERS ARE HONOURED ONLY WHERE A PROXY IS TRUSTED**, and
  // that is a change — this function used to believe them unconditionally,
  // while `baseUrlOf()` in helpers.js ignored them, so two functions in one
  // service disagreed about whether a forwarded header was believable. They
  // share `forwardedFrom()` now and one setting decides.
  //
  // It is the htu check that makes the setting matter rather than the
  // metadata. `htu` binds a proof to the endpoint it was made for, which is
  // what stops a proof captured at one endpoint being replayed at another —
  // and if a CLIENT can set the expected value with a header, it can name the
  // endpoint it stole the proof from and the binding stops meaning anything.
  // So with `global.trustProxy` off, what the socket saw is what a proof must
  // name; the refusal in check 9 says so, and names the setting, because a
  // proof refused for a reason nobody can see is an afternoon.
  // -------------------------------------------------------------------------
  /**
   * Returns the `htu` a proof sent to this request must name: what the socket
   * saw, or the forwarded address only where `global.trustProxy` is on.
   *
   * @param req - the request
   * @returns the expected `htu`
   */
  htuOf(req: Req): string {
    const { log, forwardedFrom } = this.deps;
    log.debug('Entering Dpop.htuOf().');
    const from: Json = forwardedFrom(req);
    const proto = String(from.proto || 'http').toLowerCase();
    const host = String(from.host || '').trim().toLowerCase();
    // req.originalUrl carries the query; the path alone is what belongs here.
    const path = String(req.originalUrl || req.url || '/').split('?')[0]
      .split('#')[0];
    let hostname = host;
    let port = '';
    const colon = host.lastIndexOf(':');
    if (colon > -1 && host.indexOf(']') < colon) {
      hostname = host.slice(0, colon);
      port = host.slice(colon + 1);
    }
    if ((proto === 'https' && port === '443') ||
        (proto === 'http' && port === '80')) {
      port = '';
    }
    const htu = proto + '://' + hostname + (port ? ':' + port : '') + path;
    log.debug('Leaving Dpop.htuOf(). htu=' + htu);
    return htu;
  }

  /**
   * Normalises an `htu` for comparison, without its query and fragment.
   *
   * @param value - the URL
   * @returns the normalised URL, or the value as text when it does not parse
   */
  normalizeHtu(value: unknown): string {
    const { log } = this.deps;
    log.debug('Entering Dpop.normalizeHtu(). value=' + value);
    let parsed: URL;
    try {
      parsed = new URL(String(value));
    } catch (e) {
      log.debug("Caught in Dpop.normalizeHtu(): " + ((e && e.message) || e));
      // Unparseable, so it cannot match anything. Returned as-is so the
      // caller's comparison fails and says what arrived, rather than
      // throwing.
      log.debug('Leaving Dpop.normalizeHtu(). Not a URL.');
      return String(value || '');
    }
    const scheme = parsed.protocol.toLowerCase();
    let port = parsed.port;
    if ((scheme === 'https:' && port === '443') ||
        (scheme === 'http:' && port === '80')) {
      port = '';
    }
    const out = scheme + '//' + parsed.hostname.toLowerCase() +
                (port ? ':' + port : '') +
                parsed.pathname;
    log.debug('Leaving Dpop.normalizeHtu(). out=' + out);
    return out;
  }

  // -------------------------------------------------------------------------
  // The twelve checks.
  //
  // Returns { ok: true, jkt, jwk, claims } or { ok: false, error,
  // description, needNonce }. It never sends a response: the caller decides
  // the status code and the header shape, because an authorization server
  // says `use_dpop_nonce` in a 400 JSON body while a resource server says it
  // in a 401 WWW-Authenticate, and this module has no business knowing which
  // of the two it is serving.
  // -------------------------------------------------------------------------
  /**
   * Makes the twelve checks of a DPoP proof. It never sends a response: the
   * caller decides how a refusal is answered.
   *
   * @param rawHeader - the `DPoP` header
   * @param opts - `htm`, `htu`, `req`, and where a token is presented,
   *   `accessToken` and `expectedJkt`. With `peek` the proof is checked and
   *   not spent
   * @returns `{ ok: true, jkt, jwk, claims }`, or `{ ok: false, error,
   *   description, needNonce, errorCode }`
   */
  verifyProof(rawHeader: unknown, opts?: Json): Json {
    const { log, jsonFromB64u, stsCrypto, trustProxy, nowSec,
            config } = this.deps;
    log.debug('Entering Dpop.verifyProof(). htm=' + (opts && opts.htm) +
              ', htu=' + (opts && opts.htu));
    const options = opts || {};
    // `code` names the condition for the caller that sends the response; it
    // is never serialised into one.
    const fail = function (code, description, extra?) {
      log.debug("Entering fail().");
      log.debug('Leaving Dpop.verifyProof(). REFUSED: ' + description);
      return Object.assign({ ok: false, errorCode: code,
                             error: 'invalid_dpop_proof',
                             description: description },
                           extra || {});
    };

    // Check 1: not more than one DPoP header field. Express joins repeated
    // header fields with ", " — and a compact JWS contains no comma — so a
    // comma here means two headers arrived, and accepting either of them
    // would let an attacker append their own proof to a captured request.
    if (rawHeader === undefined || rawHeader === null ||
        String(rawHeader).trim() === '') {
      log.debug("Leaving Dpop.verifyProof().");
      return fail('STS-OAUTH-0093', 'No DPoP proof was presented.',
                  { missing: true });
    }
    const raw = String(rawHeader).trim();
    if (raw.indexOf(',') >= 0) {
      log.debug("Leaving Dpop.verifyProof().");
      return fail('STS-OAUTH-0094', 'More than one DPoP header field was ' +
                                    'sent; RFC 9449 permits exactly one.');
    }

    // Check 2: a single well-formed JWT.
    const parts = raw.split('.');
    if (parts.length !== 3) {
      log.debug("Leaving Dpop.verifyProof().");
      return fail('STS-OAUTH-0095', 'The DPoP proof is not a compact JWS ' +
                                    'with three parts.');
    }
    let header: Json;
    let claims: Json;
    try {
      header = jsonFromB64u(parts[0]);
      claims = jsonFromB64u(parts[1]);
    } catch (e) {
      log.debug("Caught in Dpop.verifyProof(): " + ((e && e.message) || e));
      log.debug("Leaving Dpop.verifyProof().");
      return fail('STS-OAUTH-0096',
                  'The DPoP proof could not be decoded: ' + e.message);
    }
    if (!header || typeof header !== 'object' || !claims ||
        typeof claims !== 'object') {
      log.debug("Leaving Dpop.verifyProof().");
      return fail('STS-OAUTH-0097', 'The DPoP proof header or payload is ' +
                                    'not a JSON object.');
    }

    // Check 4: typ. Before the signature, because it costs nothing and it is
    // the check that stops a JWT signed for another purpose being accepted
    // here.
    if (header.typ !== PROOF_TYP) {
      log.debug("Leaving Dpop.verifyProof().");
      return fail('STS-OAUTH-0098',
                  'The DPoP proof must have typ "' + PROOF_TYP + '"; ' +
                  'this one has ' +
                  JSON.stringify(header.typ) + '. Without this check some ' +
                  'other JWT the client signed with the same key would be ' +
                  'accepted as a proof.');
    }

    // Check 5: a supported asymmetric algorithm, not none and not a MAC. The
    // table is common/crypto.js's, so this list and what the verifier below
    // will actually accept cannot drift apart.
    const spec = SIGNING_ALGS.indexOf(header.alg) === -1 ? null
      : stsCrypto.JWS_ALGS[header.alg];
    if (!spec) {
      log.debug("Leaving Dpop.verifyProof().");
      return fail('STS-OAUTH-0099',
                  'The DPoP proof is signed with ' +
                  JSON.stringify(header.alg) +
                  ', which this server does not accept. RFC 9449 requires a ' +
                  'registered asymmetric algorithm, never none and never a ' +
                  'MAC: ' + SIGNING_ALGS.join(', ') + '.');
    }

    // Check 7: the jwk header must carry a public key and no private key.
    // Checked before the signature, because importing a key object that
    // carries private material would let a client hand over a whole key pair
    // and be believed.
    const jwk = header.jwk;
    if (!jwk || typeof jwk !== 'object' || !jwk.kty) {
      log.debug("Leaving Dpop.verifyProof().");
      return fail('STS-OAUTH-0100', 'The DPoP proof header must carry the ' +
                                    'public key as a jwk.');
    }
    // `priv` is an AKP key's private half (RFC 9964), since #150.
    const privateMembers = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'k',
                            'priv'].filter(
      function (m) {
        return jwk[m] !== undefined;
      });
    if (privateMembers.length) {
      log.debug("Leaving Dpop.verifyProof().");
      return fail('STS-OAUTH-0101', 'The DPoP proof header carries private ' +
                                    'key material (' +
                  privateMembers.join(', ') + '), which RFC 9449 forbids.');
    }
    // RFC 9964: an AKP key names its one algorithm, and it is a thumbprint
    // member, so a key for another parameter set is another key (#150).
    if (jwk.kty === 'AKP' && jwk.alg !== header.alg) {
      log.debug("Leaving Dpop.verifyProof().");
      return fail('STS-OAUTH-0102',
                  'The DPoP proof header key is an AKP key for ' +
                  String(jwk.alg) + ', which does not match its alg ' +
                  header.alg + '.');
    }
    // Whether the key can make this alg is common/crypto.js's question,
    // answered from the key (`jwsAlgorithmsForKey()`), and not this file's.
    // It was `kty` and `crv` compared with the JOSE table's row, and that
    // row names ONE curve for EdDSA, Ed25519, although RFC 8037 section 3.1
    // lets the key's curve choose: an Ed448 proof under the advertised
    // EdDSA was refused here and nowhere else (#2708).
    if (stsCrypto.jwsAlgorithmsForKey(jwk).indexOf(header.alg) === -1) {
      log.debug("Leaving Dpop.verifyProof().");
      return fail('STS-OAUTH-0102',
                  'The DPoP proof header key (' + jwk.kty +
                  (jwk.crv ? '/' + jwk.crv : '') +
                  ') does not match its alg ' + header.alg + '.');
    }

    // Check 3: all required claims. Named individually so the client is told
    // which.
    const required = ['jti', 'htm', 'htu', 'iat'];
    const absent = required.filter(function (c) {
      return claims[c] === undefined || claims[c] === null ||
        claims[c] === '';
    });
    if (absent.length) {
      log.debug("Leaving Dpop.verifyProof().");
      return fail('STS-OAUTH-0103',
                  'The DPoP proof is missing ' + absent.join(', ') + '.');
    }

    // Check 6: the signature verifies with the key in the header.
    //
    // Delegated to the one verifier in common/crypto.js. The algorithm list is
    // passed EXPLICITLY — RFC 8725 section 3.1, and doubly so here, because
    // the key being verified against is the one the token itself supplied: a
    // verifier that also took the algorithm from the token would be letting
    // the proof choose both halves.
    try {
      stsCrypto.verifyCompactJws(raw, jwk, { algorithms: SIGNING_ALGS });
    } catch (e) {
      // Everything it throws is a sentence about this proof — a malformed
      // signature, a wrong length, a key that will not load, or a signature
      // that simply does not verify. A malformed one makes node throw rather
      // than return false, and this is what keeps that from becoming a 500.
      log.debug("Caught in Dpop.verifyProof(): " + ((e && e.message) || e));
      log.debug('the DPoP proof did not verify: ' + e.message);
      log.debug("Leaving Dpop.verifyProof().");
      return fail('STS-OAUTH-0104', 'The DPoP proof signature does not ' +
                  'verify with the key in its own header: ' + e.message);
    }

    // Check 8: htm matches this request's method.
    if (String(claims.htm).toUpperCase() !==
        String(options.htm || '').toUpperCase()) {
      log.debug("Leaving Dpop.verifyProof().");
      return fail('STS-OAUTH-0105',
                  'The DPoP proof was made for HTTP ' + claims.htm + ', ' +
                  'but this is a ' +
                  options.htm + ' request.');
    }

    // Check 9: htu matches this request's URI, ignoring query and fragment.
    const presented = this.normalizeHtu(claims.htu);
    const expected = this.normalizeHtu(options.htu);
    if (presented !== expected) {
      log.debug("Leaving Dpop.verifyProof().");
      // The commonest cause of this on a deployment that works everywhere
      // else is a reverse proxy: the client made the request to the proxy's
      // URL, the socket here saw the last hop's, and the two differ in
      // scheme, host or both. So the setting is named rather than left to be
      // discovered — a proof refused for a reason nobody can see is an
      // afternoon, and this refusal would otherwise read as the client's bug.
      return fail('STS-OAUTH-0106',
                  'The DPoP proof was made for ' + claims.htu + ', ' +
                  'but this request went to ' +
                  options.htu + '.' +
                  (trustProxy()
                    ? ''
                    : ' If something is terminating TLS in front of this ' +
                      'service, that is why: global.trustProxy is OFF, so ' +
                      'X-Forwarded-Proto and X-Forwarded-Host are ignored ' +
                      'and this server describes the LAST HOP rather than ' +
                      'the URL the client used. Turn it on where a proxy ' +
                      'really is in front — and leave it off where one is ' +
                      'not, because those are headers any client can set, ' +
                      'and a client that chooses its own htu has unbound ' +
                      'its own proof.'));
    }

    // Check 11: iat within an acceptable window.
    const age = nowSec() - Number(claims.iat);
    const window = this.iatSkewSeconds();
    if (!isFinite(age) || Math.abs(age) > window) {
      log.debug("Leaving Dpop.verifyProof().");
      return fail('STS-OAUTH-0107',
                  'The DPoP proof iat is ' + (isFinite(age) ? age + ' ' +
                  'seconds away' : 'not ' +
                  'a number') +
                  '; this server accepts ' + window + ' seconds either way ' +
                  '(oauth2.dpopIatSkewS).');
    }
    // FAPI 2.0 section 5.3.2.1 item 13 (#140): whatever the window, a proof
    // more than a minute AHEAD is refused under the profile.
    const ahead = fapi.futureTimestampRefusal({ iat: claims.iat },
                                              'the DPoP proof');
    if (ahead) {
      log.debug("Leaving Dpop.verifyProof(). FAPI 2.0: iat in the future.");
      return fail(ahead.errorCode || 'STS-OAUTH-0590', ahead.description);
    }

    // Check 10: the nonce, when this server is asking for one. The order
    // matters: a missing nonce is not a refusal but a REQUEST, answered with a
    // fresh nonce for the client to retry with, so it is reported separately
    // from a wrong one.
    // `peek` (#3257): a gateway asks this service about a request that another
    // server will serve, and that server checks this proof again. So the
    // nonce, which is that server's, is not asked for, and the proof is not
    // remembered here. The caller holds it to one use in a place of its own.
    if (!options.peek && this.nonceModeOn()) {
      if (claims.nonce === undefined) {
        log.debug("Leaving Dpop.verifyProof().");
        return fail('STS-OAUTH-0108', 'This server requires a DPoP nonce.',
                    { needNonce: true });
      }
      if (!this.nonceIsCurrent(claims.nonce)) {
        log.debug("Leaving Dpop.verifyProof().");
        return fail('STS-OAUTH-0109', 'The DPoP proof nonce is not one ' +
                                      'this server issued, or it has ' +
                                      'expired.',
                    { needNonce: true });
      }
    }

    // Section 11.1: replay. A proof is good for one request.
    this.pruneJtis();
    const replayed = seenJtis.has(String(claims.jti));
    if (options.peek) {
      log.debug("Dpop.verifyProof(): asked about, and not spent.");
    } else if (replayed) {
      seenJtisCount.hit();
    } else {
      seenJtisCount.miss();
    }
    if (replayed) {
      log.debug("Leaving Dpop.verifyProof().");
      return fail('STS-OAUTH-0110',
                  'This DPoP proof has already been used (jti ' +
                  claims.jti + '). ' +
                  'A proof is good for one request.');
    }
    // AND ACROSS NODES (#46): the reservation `proofClaims()` made when the
    // request arrived. After the local check, so a replay this process can
    // see keeps its own code.
    const reservation = options.req ? options.req[PROOF_CLAIM] : null;
    const reserved = reservation && reservation.jti === String(claims.jti)
      ? reservation : null;
    if (reserved && !reserved.answer.ok) {
      log.debug("Leaving Dpop.verifyProof().");
      return reserved.answer.reason === 'used'
        ? fail('STS-OAUTH-0519',
               'This DPoP proof has already been used (jti ' + claims.jti +
               ') by another request. A proof is good for one request.')
        : fail('STS-OAUTH-0520',
               'Whether this DPoP proof (jti ' + claims.jti + ') has ' +
               'already been used could not be recorded, so it is ' +
               'refused. Send a fresh proof.');
    }

    // Check 12, first half: ath, when an access token came with the proof.
    const jkt = this.thumbprint(jwk);
    if (options.accessToken) {
      if (claims.ath === undefined) {
        log.debug("Leaving Dpop.verifyProof().");
        return fail('STS-OAUTH-0111', 'The DPoP proof must carry ath when ' +
                    'it accompanies an access token; without it a proof ' +
                    'captured with one token could be presented with ' +
                    'another.');
      }
      if (claims.ath !== this.athOf(options.accessToken)) {
        log.debug("Leaving Dpop.verifyProof().");
        return fail('STS-OAUTH-0112', 'The DPoP proof ath does not match ' +
                                      'the access token presented with it.');
      }
    }

    // Check 12, second half: the token's own binding. This is the comparison
    // that makes the token sender-constrained — without it the client simply
    // presents whichever key it likes and is believed.
    if (options.expectedJkt && options.expectedJkt !== jkt) {
      log.debug("Leaving Dpop.verifyProof().");
      return fail('STS-OAUTH-0113', 'The access token is bound to a ' +
                  'different key than the one that signed this DPoP proof ' +
                  '(cnf.jkt ' + options.expectedJkt + ', proof key ' + jkt +
                  ').');
    }

    if (options.peek) {
      log.debug("Leaving Dpop.verifyProof(). Good, and not spent.");
      return { ok: true, jkt: jkt, jwk: jwk, claims: claims, header: header };
    }

    // The bound (oauth2.dpopReplayCacheSize), asked LAST so every other
    // refusal keeps its own code. This history decides a replay, so a full
    // one refuses rather than forget a live jti — `pruneJtis()` above has
    // already dropped the expired ones.
    const room = cacheRegistry.makeRoom(
      seenJtis, Number(config.value('oauth2.dpopReplayCacheSize')),
      { policy: 'refuse', counter: seenJtisCount, name: 'dpop.proof-ids',
        setting: 'oauth2.dpopReplayCacheSize' });
    if (!room.ok) {
      log.debug("Leaving Dpop.verifyProof(). The replay history is full.");
      return fail('STS-OAUTH-0554',
                  'This server cannot remember another DPoP proof right ' +
                  'now: its replay history for this realm is full of live ' +
                  'proofs, and forgetting one would let it be replayed. ' +
                  'Retry shortly with a fresh proof.');
    }
    seenJtis.set(String(claims.jti), nowSec());
    if (reserved) {
      reserved.kept = true;
    }
    log.debug('Leaving Dpop.verifyProof(). Accepted. jkt=' + jkt);
    return { ok: true, jkt: jkt, jwk: jwk, claims: claims, header: header };
  }

  private pruneJtis(): void {
    const { log, nowSec } = this.deps;
    log.debug("Entering Dpop.pruneJtis().");
    const cutoff = nowSec() - (this.iatSkewSeconds() * 2);
    seenJtis.forEach(function (seen, jti) {
      if (seen < cutoff) {
        seenJtis.delete(jti);
      }
    });
    log.debug("Leaving Dpop.pruneJtis().");
  }

  // The confirmation a token carries, if any. RFC 9449 section 6.1 puts it in
  // `cnf.jkt`; a token without one is a Bearer token and must be presented as
  // one.
  /**
   * Returns the confirmation key thumbprint a token carries in `cnf.jkt`.
   *
   * @param claims - the token's claims
   * @returns the thumbprint, or '' for a Bearer token
   */
  jktOf(claims: Json): string {
    const { log } = this.deps;
    log.debug("Entering Dpop.jktOf().");
    log.debug("Leaving Dpop.jktOf().");
    return (claims && claims.cnf && typeof claims.cnf.jkt === 'string') ?
            claims.cnf.jkt : '';
  }

  // For tests and for /admin/sts-metadata: what this server will accept.
  /**
   * Describes what this server accepts, for tests and `/admin/sts-metadata`.
   *
   * @returns the algorithms, nonce settings and cache sizes
   */
  state(): Json {
    const { log } = this.deps;
    log.debug("Entering Dpop.state().");
    log.debug("Leaving Dpop.state().");
    return {
      signing_alg_values_supported: SIGNING_ALGS,
      nonces_required: this.nonceModeOn(),
      iat_skew_seconds: this.iatSkewSeconds(),
      nonce_ttl_seconds: this.nonceTtlSeconds(),
      proofs_remembered: seenJtis.size,
      nonces_outstanding: issuedNonces.size
    };
  }

  // -------------------------------------------------------------------------
  // The access token on a protected endpoint — Bearer (RFC 6750) or DPoP (RFC
  // 9449 section 7).
  //
  // Three of this service's protected endpoints — Credential, Deferred
  // Credential and Notification — used to carry their own copy of a
  // Bearer-only check. They share this one, because a per-endpoint copy is
  // how one of three ends up not demanding the proof, and the endpoint that
  // forgot is the one an attacker would use.
  //
  // **It lives here rather than in vc_issuer.js, where it was written,
  // because there were four.** /oauth2/userinfo was the fourth, and it is in
  // oauth2.ts — a module vc_issuer.js cannot be required from without either
  // building a cycle or moving OID4VCI ahead of OAuth2 in the route order.
  // Copying the check into the OAuth2 module instead is precisely the mistake
  // the paragraph above records having already been made once. dpop.ts
  // registers no routes and joins no cycle, so it is the one place every
  // caller can reach — seven surfaces since, listed at the #34 check below.
  //
  // It answers the request itself on failure and returns null, so a caller
  // reads:
  //
  //   const presented = dpop.presentedAccessToken(req, res,
  //                                               'the credential endpoint');
  //   if (!presented) return;
  //
  // What it will and will not vouch for. OID4VCI lets the authorization
  // server be somebody else (this suite points the metadata at Keycloak), so
  // a token this issuer cannot verify is still accepted — that is stated at
  // the top of vc_issuer.js and has not changed. The consequence for DPoP is
  // worth being explicit about: `cnf.jkt` is read from a token whose
  // signature may be unverifiable here, so for a foreign token the binding is
  // checked between the proof and a claim anyone could have written. When the
  // token IS one of ours the signature is checked first and the binding is
  // real. A production resource server has no such excuse and must verify
  // the token before trusting its cnf.
  //
  // `verified` in the returned object is how a caller that CANNOT live with
  // that tells the difference: the userinfo endpoint refuses a token it did
  // not issue, because a profile is a statement about somebody this server
  // authenticated, and there is nothing it can honestly say about the subject
  // of a signature it cannot check.
  //
  // **RFC 9470 IS THE LAST QUESTION, ASKED OF A TOKEN THAT PASSED EVERY
  // OTHER** (2026-09-13). Section 3's challenge says "the token is fine and
  // the authentication behind it is not", which would be a lie about a token
  // that is not fine — so it is asked after the binding and the proof, and a
  // client is never sent to step up for a token it would then be refused for
  // anyway. The requirement is `oauth2.stepUpAcrValues` /
  // `oauth2.stepUpMaxAgeS` unless the caller names one.
  //
  // `options`. `audience` and `stepUp` are for a resource server answering
  // for a REGISTERED application: RFC 9470's stand-in resource passed them
  // until #593 (2026-10-12) deleted it — the test peer plays that resource
  // server now — and no route of this service passes them since; they stay
  // because they are the library half of such a resource server, and
  // `tests/rfc9470_step_up.js` serves one on them. `requireVerified` is the
  // OpenID4VCI endpoints' in product mode, and the VC-API's:
  //   audience        `{ names(audiences), label }` — RFC 9068 section 4 step
  //                   4 asked of a registered application instead of this
  //                   service (`jwt_access_token.resourceServerRefusal()`)
  //   requireVerified refuse a token this service cannot verify, rather than
  //                   reading its claims unverified
  //   stepUp          the requirement, in `step_up.ts`'s shape
  //   actsForSubject  refuse, in product, a token whose issuer did not
  //                   verify its subject (`sts_unverified_subject`): what
  //                   the door does or signs is in that person's name
  // -------------------------------------------------------------------------
  /**
   * Checks the access token on a protected endpoint, Bearer or DPoP, and sends
   * the refusal itself when it fails; a step-up challenge is asked last.
   *
   * @param req - the request
   * @param res - the response, which a refusal is sent on
   * @param where - the endpoint, named in the log and refusals
   * @param options - `audience`, `requireVerified` and `stepUp`, for a
   *   resource server answering for a registered application, `formBody`,
   *   which UserInfo passes, and `actsForSubject`
   * @returns `{ accessToken, claims, scheme, jkt, verified, dpop }`, or null
   *   once a refusal has been sent
   */
  presentedAccessToken(req: Req, res: Res, where?: string,
                       options?: Json): Json | null {
    const { log, errorCodes, vciError, jsonFromB64u, jwtAccessToken,
            baseUrlOf, mtls, senderConstraints,
            bcp } = this.deps;
    log.debug("Entering Dpop.presentedAccessToken(). where=" + where);
    const opts = options || {};
    // RFC 9700 section 4.3.2 — an access token MUST NOT travel in a URI query
    // parameter. RFC 6750 section 2.3 defines a form that does, and this
    // service has never read it: the token comes from the Authorization
    // header and nowhere else, so one in the query has always been simply
    // ignored.
    //
    // IGNORED IS NOT THE SAME AS REFUSED, and the difference is what this
    // adds. A client that sends `?access_token=...` gets a 401 saying a token
    // is required — which is true, unhelpful, and sends somebody looking at
    // their credential rather than at where they put it. In RFC 9700 mode the
    // query is looked at ONLY to say so, and the refusal names the reason: a
    // URL goes into browser history, into the address bar, into server logs
    // and into the Referer of anything the page then fetches, and a token in
    // one is a token in all of those.
    //
    // The token itself is never echoed back. It has already been somewhere it
    // should not be; putting it in a response body would be one more place.
    const inQuery = req.query && (req.query.access_token !== undefined ||
                                  req.query.token !== undefined);
    if (inQuery && bcp.enabled()) {
      res.set('WWW-Authenticate', 'Bearer error="invalid_request"');
      log.warn('RFC 9700 section 4.3.2: a request to ' +
               (where || 'a protected endpoint') +
               ' carried an access token in the QUERY STRING. Refused. That ' +
               'URL is now in this client\'s browser history and in ' +
               'whatever logged the request.');
      log.debug("Leaving Dpop.presentedAccessToken(). A token was in the " +
                "query string.");
      errorCodes.mark(res, 'STS-OAUTH-0115');
      vciError(res, 400, 'invalid_request',
        'RFC 9700 section 4.3.2: an access token must not be sent in a URI ' +
        'query parameter. RFC 6750 section 2.3 defines that form and its ' +
        'own specification does not recommend it, because a URL ends up in ' +
        'browser history, in the address bar, in server logs and in the ' +
        'Referer header of anything the page goes on to fetch — so the ' +
        'token is in all of those too. This endpoint reads the ' +
        'Authorization header only, and treat the token you just sent as ' +
        'disclosed.');
      log.debug("Leaving Dpop.presentedAccessToken().");
      return null;
    }
    const auth = String(req.headers['authorization'] || '');
    let match = /^(Bearer|DPoP)\s+(\S+)\s*$/i.exec(auth);
    // -----------------------------------------------------------------------
    // RFC 6750 SECTION 2.2, THE FORM-ENCODED BODY PARAMETER — for a caller that
    // asks for it (`options.formBody`), which is the UserInfo endpoint (#118):
    // OIDC Core section 5.3.1 has it accept the access token "as a Bearer
    // Token, per OAuth 2.0 Bearer Token Usage", and that document defines this
    // form beside the header. Only on a POST whose body is
    // application/x-www-form-urlencoded, and only as a Bearer token. A request
    // that uses the header AND the body is refused: section 2 says a client
    // "MUST NOT use more than one method" in one request.
    // -----------------------------------------------------------------------
    if (opts.formBody && req.method === 'POST' &&
        /^application\/x-www-form-urlencoded/i.test(
          String(req.headers['content-type'] || ''))) {
      const raw = typeof req.body === 'string' ? req.body
        : (Buffer.isBuffer(req.body) ? req.body.toString('utf8') : '');
      const inBody = new URLSearchParams(raw).getAll('access_token');
      if (inBody.length && (auth || inBody.length > 1)) {
        res.set('WWW-Authenticate', 'Bearer error="invalid_request"');
        log.debug("Leaving Dpop.presentedAccessToken(). More than one " +
                  "token.");
        errorCodes.mark(res, 'STS-OAUTH-0571');
        vciError(res, 400, 'invalid_request',
          'The access token was sent ' + (auth ? 'in the Authorization ' +
          'header AND in the body' : 'more than once in the body') + '. RFC ' +
          '6750 section 2: a client MUST NOT use more than one method to ' +
          'send it in one request.');
        log.debug("Leaving Dpop.presentedAccessToken().");
        return null;
      }
      if (inBody.length === 1 && !auth) {
        match = ['Bearer ' + inBody[0], 'Bearer', inBody[0]] as any;
      }
    }
    if (!match) {
      // Both schemes are offered in the challenge, since either is acceptable
      // here; RFC 9449 section 7.1 requires DPoP to appear when the server
      // supports it, or a client has no way to discover that it may use it.
      res.set('WWW-Authenticate', 'DPoP algs="' + SIGNING_ALGS.join(' ') +
              '", Bearer');
      log.debug("Leaving Dpop.presentedAccessToken(). No access token.");
      errorCodes.mark(res, 'STS-OAUTH-0116');
      vciError(res, 401, 'invalid_token',
        'An access token is required, presented as "Bearer <token>" or, ' +
        'when it is DPoP-bound, as "DPoP <token>" with a DPoP proof.');
      log.debug("Leaving Dpop.presentedAccessToken().");
      return null;
    }
    const scheme = match[1].toLowerCase();
    const accessToken = match[2];
    // NEVER A TRANSACTION TOKEN, IN EVERY MODE (#3028;
    // draft-ietf-oauth-transaction-tokens-11 section 13.12), and before the
    // unverified read below, which would take one for a foreign token.
    if (helpers.isTransactionToken(accessToken)) {
      res.set('WWW-Authenticate', 'Bearer error="invalid_token"');
      errorCodes.mark(res, 'STS-AGENT-0657');
      vciError(res, 401, 'invalid_token',
               'A Transaction Token is not an access token.');
      log.debug("Leaving Dpop.presentedAccessToken(). A Transaction Token.");
      return null;
    }

    // What the token says about its own binding. Verified where possible: an
    // unverified token could have a cnf its holder wrote.
    let claims: Json = null;
    let verified = false;
    // #501: a handle has no '.'. resolve() is ambient-only. A miss while
    // this realm issues opaque tokens is a generic invalid_token, and past
    // the address limit a 429. Expired and revoked are refused here because
    // this function does not otherwise check exp. A miss while the realm
    // issues JWTs falls through to the unverified read below.
    let opaqueHit = false;
    if (accessToken.indexOf('.') < 0) {
      const found = opaqueAccessToken.resolve(accessToken, req);
      if (found.kind === 'limited') {
        res.set('Retry-After', String(found.retryAfterS));
        res.set('WWW-Authenticate', 'Bearer error="invalid_token"');
        log.debug("Leaving Dpop.presentedAccessToken(). Too many unknown " +
                  "handles.");
        errorCodes.mark(res, 'STS-OAUTH-0983');
        vciError(res, 429, 'invalid_token',
          'Too many attempts. Wait ' + found.retryAfterS +
          ' seconds and try again.');
        log.debug("Leaving Dpop.presentedAccessToken().");
        return null;
      }
      if (found.kind === 'unknown' && opaqueAccessToken.issuesOpaque()) {
        res.set('WWW-Authenticate', 'Bearer error="invalid_token"');
        log.debug("Leaving Dpop.presentedAccessToken(). Unknown handle.");
        errorCodes.mark(res, 'STS-OAUTH-0980');
        vciError(res, 401, 'invalid_token',
                 'The access token is not valid.');
        log.debug("Leaving Dpop.presentedAccessToken().");
        return null;
      }
      if (found.kind === 'inactive' && found.why === 'expired') {
        const when = found.claims && Number(found.claims.exp) > 0
          ? new Date(Number(found.claims.exp) * 1000).toISOString() : '';
        res.set('WWW-Authenticate', 'Bearer error="invalid_token"');
        log.debug("Leaving Dpop.presentedAccessToken(). Expired handle.");
        errorCodes.mark(res, 'STS-OAUTH-0981');
        vciError(res, 401, 'invalid_token',
          'The access token expired' + (when ? ' at ' + when : '') + '.');
        log.debug("Leaving Dpop.presentedAccessToken().");
        return null;
      }
      if (found.kind === 'inactive' && found.why === 'revoked') {
        res.set('WWW-Authenticate', 'Bearer error="invalid_token"');
        log.debug("Leaving Dpop.presentedAccessToken(). Revoked handle.");
        errorCodes.mark(res, 'STS-OAUTH-0982');
        vciError(res, 401, 'invalid_token',
                 'The access token has been revoked.');
        log.debug("Leaving Dpop.presentedAccessToken().");
        return null;
      }
      if (found.kind === 'active') {
        claims = found.claims;
        verified = true;
        opaqueHit = true;
      }
    }
    if (!opaqueHit) {
      try {
        // Any generation of this realm's key (#42) — helpers.verifyOwnJws().
        claims = helpers.verifyOwnJws(accessToken);
        verified = true;
      } catch (e) {
        log.debug("Caught in Dpop.presentedAccessToken(): " +
                  ((e && e.message) || e));
        log.debug("This access token is not one of ours, so its claims " +
                  "are read unverified: " +
                  e.message);
        try {
          claims = jsonFromB64u(String(accessToken).split('.')[1]) || {};
        } catch (e2) {
          // Not a JWT. A realm that issues opaque tokens already refused
          // a miss above. One that does not still has nothing to read a
          // cnf from, which is the development path for a foreign token.
          log.debug("Caught in Dpop.presentedAccessToken(): " +
                    ((e2 && e2.message) || e2));
          log.debug("...and it is not a JWT either, so there is no cnf " +
                    "to read: " + e2.message);
          claims = {};
        }
      }
    }
    const boundTo = this.jktOf(claims);

    // A resource answering for a registered application accepts only what it
    // can verify: an unverified token's `aud`, `acr` and `auth_time` are
    // strings its holder could have written, and those are exactly what it
    // decides on.
    if (!verified && opts.requireVerified) {
      res.set('WWW-Authenticate', 'Bearer error="invalid_token"');
      log.debug("Leaving Dpop.presentedAccessToken(). Not a token this " +
                "service can verify.");
      errorCodes.mark(res, 'STS-OAUTH-0507');
      vciError(res, 401, 'invalid_token',
        'This resource accepts only access tokens issued by this ' +
        'service\'s authorization servers, and this one did not verify ' +
        'against the realm\'s signing key.');
      log.debug("Leaving Dpop.presentedAccessToken().");
      return null;
    }

    // A DOOR THAT ACTS FOR THE PERSON A TOKEN NAMES takes none, in product,
    // whose issuer says that it did not verify them.
    if (opts.actsForSubject && verified &&
        require('../common/token_standing').unverifiedRefused(claims,
          require('../common/realms').currentId())) {
      res.set('WWW-Authenticate', 'Bearer error="invalid_token"');
      log.debug("Leaving Dpop.presentedAccessToken(). An unverified subject.");
      errorCodes.mark(res, 'STS-OAUTH-1140');
      vciError(res, 401, 'invalid_token',
        'This access token was issued about somebody its issuer did not ' +
        'verify (sts_unverified_subject).');
      return null;
    }

    // A TOKEN WHOSE CLIENT'S TOKENS ENDED (#3426), through the slot above:
    // asked of a token this service verified, before what it is for, as a
    // revocation is.
    const endedCode = verified ? askEndedCheck(claims) : '';
    if (endedCode) {
      res.set('WWW-Authenticate', 'Bearer error="invalid_token"');
      log.debug("Leaving Dpop.presentedAccessToken(). Its client's tokens " +
                "ended.");
      errorCodes.mark(res, endedCode);
      // error-code: none — marked on the line above
      vciError(res, 401, 'invalid_token',
        'This access token was issued to a client whose registration was ' +
        'withdrawn or whose entry was deleted since, or that is not ' +
        'registered.');
      return null;
    }

    // RFC 9068 SECTION 4 — THE TYPE, THE ISSUER AND THE AUDIENCE
    // (2026-09-13), for a token this service VERIFIED, and before anything
    // else is read off it: a token that is not an access token, or not one of
    // this service's authorization servers', or not addressed here, has no
    // binding worth checking. `jwt_access_token.ts` is the one reading of all
    // three, shared with the authorization server that mints the token.
    //
    // It REPLACED `audienceRefusal()`, which lived here and matched the aud's
    // PATH — ending in `/resource` — so that a token minted at localhost and
    // presented at 127.0.0.1 would pass. RFC 9068 does not allow that
    // reading, and it admitted `https://api.partner.example/resource` as
    // well: somebody else's resource server, narrowed to on purpose with RFC
    // 8707. The audience is compared whole now, against the address this
    // request arrived on.
    //
    // ONLY FOR A VERIFIED TOKEN, for the reason given about cnf below: the
    // header, issuer and audience of a token signed by somebody else are
    // strings this service has no configuration to check them against, and
    // the OID4VCI endpoints accept such tokens in DEVELOPMENT mode (product
    // refuses one through `requireVerified` —
    // `mode.acceptsUnverifiedIssuerTokens()`, 2026-09-18).
    if (verified) {
      const profileProblem = jwtAccessToken.resourceServerRefusal(accessToken,
        claims, baseUrlOf(req), { audience: opts.audience || null,
                                  skipTyp: opaqueHit });
      if (profileProblem) {
        res.set('WWW-Authenticate', 'Bearer error="invalid_token"');
        log.debug("Leaving Dpop.presentedAccessToken(). RFC 9068 section 4 " +
                  "refused it.");
        errorCodes.mark(res, errorCodes.codeOf(profileProblem) ||
                             'STS-OAUTH-0114');
        vciError(res, 401, profileProblem.error, profileProblem.description);
        log.debug("Leaving Dpop.presentedAccessToken().");
        return null;
      }
    }

    // AN AGENT'S TOKEN IS READ AGAIN AT EVERY USE (#3028): its delegation,
    // its agent and its execution session, and any other token whether its
    // client has become an agent's. Required here and not at the top: this
    // file may join no cycle.
    const agentUse = verified ? require('./agent_renewal').use(claims) : null;
    const agentCode = agentUse ? agentUse.code : '';
    if (agentCode) {
      res.set('WWW-Authenticate', 'Bearer error="invalid_token"');
      log.debug("Leaving Dpop.presentedAccessToken(). An agent's token whose " +
                "delegation or session has ended.");
      errorCodes.mark(res, agentCode);
      // error-code: none — marked on the line above
      vciError(res, 401, 'invalid_token',
               'The access token is no longer active.');
      return null;
    }
    if (agentUse && claims.scope && agentUse.scope !== claims.scope) {
      claims = Object.assign({}, claims, { scope: agentUse.scope });
    }

    // RFC 8705 section 3.1 — the OTHER sender constraint, checked here for
    // the same reason the DPoP one is: this function is the single check the
    // protected endpoints share, and a second one beside it would be a caller
    // nobody updated. It refuses nothing on a token that carries no
    // certificate confirmation, so a Bearer or DPoP request is untouched.
    const certificateProblem: Json = mtls.checkBinding(claims, req, verified);
    if (certificateProblem) {
      res.set('WWW-Authenticate', 'Bearer error="invalid_token"');
      log.debug("Leaving Dpop.presentedAccessToken(). The certificate " +
                "binding did not hold.");
      errorCodes.mark(res, certificateProblem.errorCode || 'STS-OAUTH-0092');
      vciError(res, 401, certificateProblem.error,
               certificateProblem.description);
      log.debug("Leaving Dpop.presentedAccessToken().");
      return null;
    }

    // A bound token presented as Bearer is a protocol error even though the
    // bytes are the same. Accepting it would throw the binding away silently,
    // which is the single most likely way to implement DPoP and gain nothing.
    if (boundTo && scheme !== 'dpop') {
      res.set('WWW-Authenticate', 'DPoP error="invalid_token", ' +
                                  'error_description="the token is ' +
                                  'DPoP-bound and must be presented with ' +
                                  'the DPoP scheme"');
      log.debug("Leaving Dpop.presentedAccessToken(). A bound token was " +
                "presented as Bearer.");
      errorCodes.mark(res, 'STS-OAUTH-0117');
      vciError(res, 401, 'invalid_token',
        'This access token is DPoP-bound (it carries cnf.jkt), so it must ' +
        'be presented as "Authorization: DPoP <token>" with a DPoP proof — ' +
        'not as a Bearer token.');
      log.debug("Leaving Dpop.presentedAccessToken().");
      return null;
    }

    // #34 (2026-09-15): THE TWO SETTINGS THAT REQUIRE A CONSTRAINT RATHER
    // THAN CHECKING THE ONE A TOKEN HAPPENS TO CARRY.
    //
    // Everything above this point refuses a token whose OWN binding does not
    // hold and passes a token that carries none — which is the right default
    // and exactly what an operator turning `oauth2.accessTokenRequireDpop` or
    // `oauth2.accessTokenRequireMtls` on is asking to change.
    //
    // HERE, so that the seven surfaces sharing this function share the
    // answer: UserInfo, the step-up resource, the three OpenID4VCI endpoints,
    // SCIM and the Shared Signals endpoints. `/admin-api` and the debugger's
    // listener ask `senderConstraints` themselves, because each verifies its
    // own token.
    //
    // A FOREIGN TOKEN IS HELD TO IT TOO. The confirmation a token carries can
    // be READ without trusting the signature, and a token carrying none
    // cannot satisfy a requirement that it be constrained — so unlike the two
    // checks above, this one does not step aside for a token this service
    // cannot verify. The OpenID4VCI endpoints accept such tokens in
    // development mode, and while one of these settings is on they accept
    // constrained ones only.
    const required: Json = senderConstraints.accessTokenRefusal({
      where: where || 'this resource',
      boundJkt: boundTo,
      // Whether a proof came at all. Whether it VERIFIES is decided below, by
      // the same code that decides it for a token that carries its own
      // binding.
      proofOk: req.headers['dpop'] !== undefined,
      boundThumbprint: mtls.boundThumbprintOf(claims),
      certificate: !!mtls.peerCertificate(req),
      // RFC 8705 section 3 binds a token to a certificate, not to a CA, so this
      // is the match alone: `peerVerified()` answers an object, and the term it
      // was here could not fail (#1360).
      certificateMatches: !!mtls.boundThumbprintOf(claims) &&
                          mtls.presentedThumbprint(req) ===
                            mtls.boundThumbprintOf(claims),
      mtlsAvailable: mtls.available()
    });
    if (required) {
      res.set('WWW-Authenticate',
              (senderConstraints.accessTokenDpopRequired() ? 'DPoP' :
                'Bearer') +
              ' error="' + required.error + '"');
      log.debug("Leaving Dpop.presentedAccessToken(). A required sender " +
                "constraint was not met (" + required.setting + ").");
      errorCodes.mark(res, required.errorCode);
      // error-code: none — marked above with the refusal's own code, one of
      // STS-OAUTH-0527 to 0531 or STS-OAUTH-1056.
      vciError(res, 401, required.error, required.description);
      log.debug("Leaving Dpop.presentedAccessToken().");
      return null;
    }

    // No binding and no proof: a plain Bearer request, exactly as before.
    if (!boundTo && req.headers['dpop'] === undefined) {
      if (this.stepUpChallenged(res, claims, 'Bearer', opts, where)) {
        log.debug("Leaving Dpop.presentedAccessToken(). Step-up is " +
                  "required.");
        return null;
      }
      const bearer = { accessToken: accessToken, claims: claims,
                       scheme: scheme, jkt: '', verified: verified };
      if (!this.deps.httpSignatures().atResource(req, res, bearer, where)) {
        log.debug("Leaving Dpop.presentedAccessToken(). FAPI 2.0 HTTP " +
                  "Signatures refused the request.");
        return null;
      }
      log.debug("Leaving Dpop.presentedAccessToken(). A Bearer request. " +
                "verified=" + verified);
      return bearer;
    }

    const checked = this.verifyProof(req.headers['dpop'], {
      htm: req.method,
      htu: this.htuOf(req),
      accessToken: accessToken,
      expectedJkt: boundTo,
      // For the reservation `proofClaims()` made on arrival (#46).
      req: req
    });
    if (!checked.ok) {
      // RFC 9449 section 9: a RESOURCE server asks for a nonce with a 401 and
      // `use_dpop_nonce` in WWW-Authenticate — not with the 400 JSON body an
      // authorization server uses. Getting this shape wrong leaves a
      // conforming wallet unable to proceed, so the two are deliberately not
      // shared.
      if (checked.needNonce) {
        res.set('DPoP-Nonce', this.issueNonce());
        res.set('WWW-Authenticate', 'DPoP error="use_dpop_nonce", ' +
                                    'error_description="Resource server ' +
                                    'requires nonce in DPoP proof"');
        log.debug("Leaving Dpop.presentedAccessToken(). Asking the wallet " +
                  "for a DPoP nonce.");
        errorCodes.mark(res, checked.errorCode || 'STS-OAUTH-0108');
        vciError(res, 401, 'use_dpop_nonce', 'Resource server requires ' +
                                             'nonce in DPoP proof');
        log.debug("Leaving Dpop.presentedAccessToken().");
        return null;
      }
      res.set('WWW-Authenticate', 'DPoP error="invalid_dpop_proof"');
      log.debug("Leaving Dpop.presentedAccessToken(). The DPoP proof was " +
                "refused.");
      errorCodes.mark(res, checked.errorCode || 'STS-OAUTH-0118');
      vciError(res, 401, 'invalid_dpop_proof', checked.description);
      log.debug("Leaving Dpop.presentedAccessToken().");
      return null;
    }
    if (this.stepUpChallenged(res, claims, 'DPoP', opts, where)) {
      log.debug("Leaving Dpop.presentedAccessToken(). Step-up is required.");
      return null;
    }
    const proved = {
      accessToken: accessToken, claims: claims, scheme: scheme,
      jkt: checked.jkt, verified: verified, dpop: checked
    };
    // FAPI 2.0 HTTP SIGNATURES (#178), LAST: a signature is checked only on
    // a request whose token, binding and step-up requirement all held, and
    // the response signer is armed only for a response to one.
    if (!this.deps.httpSignatures().atResource(req, res, proved, where)) {
      log.debug("Leaving Dpop.presentedAccessToken(). FAPI 2.0 HTTP " +
                "Signatures refused the request.");
      return null;
    }
    log.debug("Leaving Dpop.presentedAccessToken(). A valid DPoP request. " +
              "jkt=" + checked.jkt +
              ", token verified=" + verified);
    return proved;
  }

  // RFC 9470 SECTION 3: answer the request with the challenge and return true
  // when the token's authentication does not meet the requirement. The scheme
  // is the one the token was presented under, so a DPoP-bound token is told
  // to come back as DPoP. Counted against the token's client_id.
  private stepUpChallenged(res: Res, claims: Json, scheme: string,
                           opts: Json, where?: string): boolean {
    const { log, stepUp, errorCodes, vciError } = this.deps;
    log.debug("Entering Dpop.stepUpChallenged().");
    const requirement = opts.stepUp || stepUp.ownResourceRequirement();
    const refusal = stepUp.tokenRefusal(requirement, claims);
    if (!refusal) {
      log.debug("Leaving Dpop.stepUpChallenged(). Met, or nothing " +
                "required.");
      return false;
    }
    res.set('WWW-Authenticate', stepUp.challengeHeader(scheme, requirement,
                                                       refusal.description));
    stepUp.record((claims && claims.client_id) || '', 'stepup.challenged',
                  { error: refusal.error });
    log.info('RFC 9470: ' + (where || 'a protected endpoint') +
             ' challenged a token for client "' +
             ((claims && claims.client_id) || '') +
             '" (' + refusal.reason + '): ' + refusal.description);
    errorCodes.mark(res, errorCodes.codeOf(refusal) || 'STS-OAUTH-0503');
    vciError(res, 401, refusal.error, refusal.description);
    log.debug("Leaving Dpop.stepUpChallenged(). Challenged.");
    return true;
  }

  // #46: a proof's jti is reserved across the cluster on arrival and refused
  // by `verifyProof()` when another request holds it; the nonce needs nothing
  // (see above `PROOF_CLAIM`). At require time — see cluster/CLAUDE.md.
  /**
   * Declares the `oauth.dpop-jti` cluster capability.
   */
  provideCapability(): void {
    const { log, capabilities } = this.deps;
    log.debug("Entering Dpop.provideCapability().");
    capabilities.provide('oauth.dpop-jti');
    log.debug("Leaving Dpop.provideCapability().");
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2). This module builds no
// instance of its own: `common/protocol_stack.ts` builds one and calls
// `installInstance()`. The exports below are FACADES that forward to that
// instance, for the JavaScript that still calls this module through
// `require()`; a process that never runs the root gets a default instance,
// built from `defaultDeps()` when this module loads (see
// `common/instance_slot.ts`).
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<Dpop>(
  'oauth-oidc/dpop',
  () => new Dpop(Dpop.defaultDeps()),
  Dpop.wire,
  helpers.log);

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * RFC 9449 DPoP, the server's half.
 *
 * A library that registers no route. The composition root builds the instance;
 * each function here forwards to it.
 *
 * @namespace
 */
export = {
  Dpop: Dpop,
  /**
   * Installs the instance the composition root built, and runs its wiring.
   * Refused once an instance is installed or a default built.
   *
   * @param instance - the instance every facade here forwards to
   */
  installInstance: (instance: Dpop): void => slot.install(instance),
  /**
   * Tells where the instance in use came from.
   *
   * @returns `root`, `default` or `none`
   */
  instanceOrigin: (): string => slot.origin(),
  PROOF_TYP: Dpop.PROOF_TYP,
  SIGNING_ALGS: Dpop.SIGNING_ALGS,
  IAT_SKEW_SECONDS: Dpop.IAT_SKEW_SECONDS,
  // Re-exported so that a caller reaching for the canonical form gets the ONE
  // implementation rather than writing a fourth. Nothing in this repository
  // consumes it today; the parent project's DPoP test computes its own on
  // purpose, so that a shared misunderstanding could not make both ends agree
  // and interoperate with nobody.
  canonicalJwk: stsCrypto.canonicalJwk,
  thumbprint: slot.forward('thumbprint'),
  athOf: slot.forward('athOf'),
  htuOf: slot.forward('htuOf'),
  normalizeHtu: slot.forward('normalizeHtu'),
  verifyProof: slot.forward('verifyProof'),
  // #46: the middleware that reserves a proof's jti across the cluster.
  proofClaims: slot.forward('proofClaims'),
  jktOf: slot.forward('jktOf'),
  iatSkewSeconds: slot.forward('iatSkewSeconds'),
  nonceModeOn: slot.forward('nonceModeOn'),
  issueNonce: slot.forward('issueNonce'),
  nonceIsCurrent: slot.forward('nonceIsCurrent'),
  state: slot.forward('state'),
  presentedAccessToken: slot.forward('presentedAccessToken'),
  /**
   * Fills the ended-client slot (#3426): the authorization server's
   * question, asked of every access token this file accepts.
   *
   * @param check - answers '' for a token that stands, or the code it is
   *   refused under
   */
  setEndedCheck: (check: (claims: Json, kind?: string) => string): void => {
    helpers.log.debug("Entering setEndedCheck().");
    if (typeof check !== 'function') {
      helpers.log.debug("Leaving setEndedCheck(). Not a function.");
      throw new TypeError('setEndedCheck() takes a function');
    }
    endedCheck = check;
    helpers.log.debug("Leaving setEndedCheck().");
  },
  /**
   * Asks the ended-client slot about a token's claims: what a door that
   * reads an access token without `presentedAccessToken()` asks (#3426).
   *
   * @param claims - the token's verified claims
   * @param kind - 'id_token' for an ID Token, whose client is its `azp` or
   *   its audiences
   * @returns '' when it stands, or the code it is refused under
   */
  endedTokenCode: (claims: Json, kind?: string): string => {
    helpers.log.debug("Entering endedTokenCode().");
    const code = askEndedCheck(claims, kind);
    helpers.log.debug("Leaving endedTokenCode().");
    return code;
  },
  /**
   * Whether the ended-client slot is filled: what the composition root
   * asks before it lets a stack start.
   *
   * @returns true once `setEndedCheck()` has run
   */
  hasEndedCheck: (): boolean => {
    helpers.log.debug("Entering hasEndedCheck().");
    helpers.log.debug("Leaving hasEndedCheck().");
    return !!endedCheck;
  }
};
