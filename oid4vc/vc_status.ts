// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: vc_status.ts
//
// ---------------------------------------------------------------------------
// THE STATUS OF EVERY CREDENTIAL THIS ISSUER MINTS (2026-09-17, #38's
// follow-ups).
//
// The issuer published no status mechanism until this file, and `vc_issued.ts`
// said so: its register's expiry and a `forget()` were "the closest thing".
// A disown made here reached this service's own sign-in door and nothing
// else, so a verifier elsewhere went on accepting a credential its issuer had
// taken back. Two specifications close that, one per data model:
//
//   * **Token Status List** (draft-ietf-oauth-status-list-21) for the JOSE
//     formats. An SD-JWT VC and a `jwt_vc_json` credential carry
//     `status.status_list: { idx, uri }` (section 6.2), and the list at `uri`
//     is served as a Status List Token in JWT form (`application/
//     statuslist+jwt`, section 5.1) and CWT form (`application/
//     statuslist+cwt`, section 5.2), chosen by `Accept` (section 8.1). Two
//     bits per credential, so SUSPENDED (0x02) can be said as well as
//     INVALID (0x01). The aggregation endpoint (section 9) lists the one
//     list a realm has.
//   * **W3C Bitstring Status List v1.0** for the W3C formats. A `jwt_vc_json`
//     and an `ldp_vc` credential carry `credentialStatus`, two
//     `BitstringStatusListEntry` objects — one per purpose, `revocation` and
//     `suspension` — naming a `BitstringStatusListCredential` served here,
//     secured as a JWT (`application/vc+jwt`, VC-JOSE-COSE). A `jwt_vc_json`
//     credential is both a JWT and a W3C credential, so it carries both
//     mechanisms and a verifier may use either.
//
// **AN mdoc NAMES A SECOND CWT** (#1862). The index is the one above.
// `/oid4vci/status-lists/mdoc` is that bitstring signed by the document
// signer, `x5chain` its certificate and `sub` that URI. The JOSE list
// and the aggregation document are unchanged: the aggregation still
// names the one JOSE list, and the mdoc names its own URI.
//
// **ONE mdoc LIST PER MSO ALGORITHM (#2687).** An mdoc whose MSO is signed
// with ML-DSA or a composite names `/oid4vci/status-lists/mdoc?alg=<name>`:
// the same bitstring, signed by THAT algorithm's document signer, so a list
// is signed in the algorithm of the mdocs that name it, as the JOSE list is
// in the credentials' (draft-ietf-oauth-status-list section 11.3), and an
// ES256 mdoc's list stays what a stock reader verifies. A query, not a path
// of its own, because it is one list in several signatures and one route.
// It answers only for an algorithm a document signer is held for, or the
// one `oid4vci.mdocSigningAlgorithm` names, so a request cannot mint a key
// (STS-VC-0196 otherwise), and not while the realm may not sign in it.
//
// **ONE INDEX PER CREDENTIAL, THE SAME IN EVERY LIST.** A credential is given
// one random index (draft section 13.2: an index that counts up says how many
// credentials came before), and that index is its position in the Token
// Status List and in both bitstrings. An index is taken through a cluster
// claim that lives as long as the credential, so two nodes cannot hand out
// the same one, and it is free again once the credential has expired
// (section 13.3's double-allocation rule is about live tokens).
//
// **WHAT A BIT SAYS IS COMPUTED, NOT STORED TWICE.** An entry keeps its
// explicit status — what `/admin/vc/monitor` or a disown (`vc_issued.ts`) set
// — and the issued register's handle. The published value is the explicit
// one, or INVALID when an administrator revoked the credential's row on
// `/admin/tokens` (read from `admin_stats.js` by handle, so a restore there
// clears the bit here). One answer to "is this credential still good",
// read by the lists, the Verifier and the sign-in door alike.
//
// **THE VERIFIER CONSULTS IT** (`checkPresented()`): a credential this realm
// signed is looked up here, in the realm's own entries, never fetched — and
// one that carries no reference is refused, because every credential this
// issuer mints carries one. A credential a TRUSTED FOREIGN issuer signed is
// resolved by fetching its list through `federation/federation_http.ts`'s
// `fetchPublished()`, verified against the very certificate that verified the
// credential, cached for its `ttl` (bounded), and refused when no statement
// can be made (section 8.3: "SHOULD be rejected").
//
// **CACHE-CONTROL.** The draft puts the caching instruction IN the token
// (`ttl`, `exp`) and tells a relying party to prefer it over HTTP headers
// (section 8.2), so the response says `max-age` equal to the `ttl` and
// nothing stronger: a list is not a key and the root rule for key documents
// does not apply to it.
//
// A ROUTE MODULE AND A LIBRARY, on the composition root's pattern: the
// issuer, the Verifier and `vc_issued.ts` require it; it requires
// `common/` libraries, `vc_status_codec.ts` and `federation_http.ts`, none
// of which requires anything in this directory.
// ---------------------------------------------------------------------------

import app = require('../common/app');
import helpers = require('../common/helpers');
import config = require('../common/config');
import realms = require('../common/realms');
import stsCrypto = require('../common/crypto');
import errorCodes = require('../common/error_codes');
import stats = require('../common/admin_stats');
import cacheRegistry = require('../common/cache_registry');
import InstanceSlot = require('../common/instance_slot');
import clusterClaims = require('../cluster/cluster_claims');
import writeScope = require('../persistence/write_scope');
import fedHttp = require('../federation/federation_http');
import codec = require('./vc_status_codec');
import algorithmRegistry = require('../common/crypto_impl/algorithm_registry');
// The Data Integrity signer, for the JSON-LD form of the Bitstring Status
// List credential (#197). A library that requires nothing in this directory
// but `vc_jsonld.ts`.
import vcDataIntegrity = require('./vc_data_integrity');
// The wallet compatibility mode (#657).
import VcAlgorithms = require('./vc_algorithms');
import HttpStatus = require('../common/http_status');

type RouteApp = typeof app;

// The number of indexes in a list. The Bitstring Status List's minimum
// (131,072 bits, section 6.1 of that specification, so a list says nothing
// about how many credentials there are) and a Token Status List of the same
// length, so one index is one position in both.
/**
 * The number of indexes in a list: the Bitstring Status List's minimum, and a
 * Token Status List of the same length.
 */
import Oid4vcProperties = require('./properties');
import VcAgent = require('./vc_agent');
const LIST_SIZE = Oid4vcProperties.LIST_SIZE;
const DEFAULT_STATUS_MS = Oid4vcProperties.DEFAULT_STATUS_MS;
// An earlier allocation with no end, in the merge's record of it.
const NEVER_MS = Number.MAX_SAFE_INTEGER;
// Two bits: VALID, INVALID and SUSPENDED all fit (draft section 7.1).
const TSL_BITS = Oid4vcProperties.TSL_BITS;
/**
 * The VALID status value.
 */
const VALID = 0;
/**
 * The INVALID status value, which is final.
 */
const INVALID = 1;
/**
 * The SUSPENDED status value.
 */
const SUSPENDED = Oid4vcProperties.SUSPENDED;
/**
 * Each status value's name.
 */
const STATUS_NAMES = { 0: 'VALID', 1: 'INVALID', 2: 'SUSPENDED' };
// A UTC day, the unit the entries are indexed by (`entries`' `indexBy`).
const DAY_MS = 86400000;
const HOUR_MS = Oid4vcProperties.HOUR_MS;
// How many days back the console's count looks for an entry past its expiry
// and still held: `caches.eject-expired` removes those, so this is a margin
// for a job that was switched off, not a window anything relies on
// (2026-10-22, #820).
const EXPIRED_LOOKBACK_DAYS = Oid4vcProperties.EXPIRED_LOOKBACK_DAYS;
// How many days back a page of the newest entries walks, by allocation day:
// past every credential lifetime this service issues (#820).
const ALLOCATED_LOOKBACK_DAYS = Oid4vcProperties.ALLOCATED_LOOKBACK_DAYS;

// The paths, under a realm's prefix.
/**
 * The path of the realm's Token Status List.
 */
const TSL_PATH = '/oid4vci/status-lists/1';
// The same bitstring, signed by the mdoc document signer (#1862). An
// mdoc's Mobile Security Object names this URI. The JOSE list above is
// unchanged: its signer has no x5chain, and a presented mdoc will not
// accept it.
const MDOC_TSL_PATH = '/oid4vci/status-lists/mdoc';
/**
 * The path of the Status List Aggregation.
 */
const AGGREGATION_PATH = '/oid4vci/status-lists';
/**
 * The path under which each purpose's Bitstring Status List credential is
 * served.
 */
const BITSTRING_PATH = '/oid4vci/status-lists/bitstring';
const PURPOSES = ['revocation', 'suspension'];

/**
 * The media type of a Status List Token in JWT form.
 */
const JWT_TYPE = 'application/statuslist+jwt';
/**
 * The media type of a Status List Token in CWT form.
 */
const CWT_TYPE = 'application/statuslist+cwt';
/**
 * The media type of a Bitstring Status List credential as a JWT.
 */
const VC_JWT_TYPE = 'application/vc+jwt';

// A claim outlives the credential by the skew the other single-use values
// allow.
const CLAIM_SKEW_MS = Oid4vcProperties.CLAIM_SKEW_MS;
// How long a failed fetch is remembered, so a partner that is down is not
// dialled on every presentation.
const NEGATIVE_CACHE_MS = Oid4vcProperties.NEGATIVE_CACHE_MS;
// How many foreign lists one process remembers.
const MAX_FETCHED = Oid4vcProperties.MAX_FETCHED;

// ONE CHANGE FROM ONE STATUS (#1590): the scope of the claim a suspension or
// a reinstatement takes, in the GLOBAL tier as the list is
// (`persistence/tiers.js`), and how long it is held. Every node has the new
// count long before that, so the claim is only for two changes at once.
const CHANGE_SCOPE = 'oid4vci.status-change';
const CHANGE_CLAIM_MS = Oid4vcProperties.STATUS_CHANGE_CLAIM_MS;

// idx -> { status, format, configId, artifactKey, expiresAt, allocatedAt,
//          changedAt, via, gen }
// `gen` counts the changes of `status`; a row without one was written before
// #1590, or was never changed. `earlier` is set only when one index was given
// to two credentials (`mergeEntries()`): per earlier allocation, whether it
// was revoked and when it expires; a revoked one that still lives keeps the
// bit they share INVALID (`revokedUntilOf()`).
// `expiresAt` IS THE CREDENTIAL'S OWN EXPIRY (#1590), whatever its format:
// an entry that ended first let the revoked credential read VALID after it.
// PER TRUST REALM, persisted: every process and node publishes the same list.
//
// INDEXED (2026-10-22, #820), so Monitoring → Verifiable Credentials counts
// and pages without walking every entry: an explicit status that is not
// VALID (`s:<value>`), the issued-register row it is for (`a:<key>`), and
// the UTC day it was allocated (`d:<day>`) and expires (`x:<day>`). The
// partition re-files a row on every `set`, so every change here writes a
// COPY (`setStatus()`, `attach()`): a row mutated in place and set again
// would stay filed under its old values.
const entries = realms.map({
  persist: 'vc_status.entries',
  // ONE INDEX IS CHANGED AT SEVERAL NODES (#1590), so their copies are
  // merged, at the save and at the apply. Hot paths: no debug pair.
  mergeRow: function (mine: any, theirs: any): any {
    return VcStatus.mergeEntries(mine, theirs);
  },
  mergeOnApply: true,
  indexBy: function (row: any): string[] {
    const out: string[] = [];
    if (!row) {
      return out;
    }
    if (row.status !== VALID) {
      out.push('s:' + row.status);
    }
    if (row.artifactKey) {
      out.push('a:' + row.artifactKey);
    }
    if (row.allocatedAt) {
      out.push('d:' + Math.floor(Number(row.allocatedAt) / DAY_MS));
    }
    if (row.expiresAt) {
      out.push('x:' + Math.floor(Number(row.expiresAt) / DAY_MS));
    }
    return out;
  }
});

// uri -> { ok, why, bits, bytes (base64url), kind, fetchedAt, until }
// PER PROCESS: a cache of what trusted foreign issuers published.
const fetched = new Map<string, any>();

// realm|kind -> { digest, token, signedAt }: the last token this process
// signed for a list, re-signed when the bytes change or it is half-way to its
// ttl. PER PROCESS.
const signedTokens = new Map<string, any>();
// A few documents per realm (one per kind of list), so the bound is only ever
// met by a process serving a great many realms; the oldest then goes and is
// signed again when it is next asked for (2026-09-18).
const MAX_SIGNED_TOKENS = Oid4vcProperties.MAX_SIGNED_TOKENS;

const entriesCount = cacheRegistry.register({
  name: 'oid4vci.status-entries',
  title: 'Credential status entries',
  description: 'Each issued credential\'s index in this realm\'s status ' +
    'lists and the status an administrator or a sign-out set for it.',
  owner: 'oid4vc/vc_status.ts',
  scope: 'realm',
  kind: 'replay',
  persisted: true,
  hitMeaning: 'a credential\'s status was found here',
  settings: ['oid4vci.credentialLifetimeS'],
  maxEntries: function (): number {
    return LIST_SIZE;
  },
  bound: 'Enforced: the status list holds ' + LIST_SIZE + ' indexes per ' +
    'realm; a list with no free index REFUSES to issue the credential ' +
    '(STS-VC-0075) rather than reuse a live one.',
  lifetime: function (): string {
    return 'as long as the credential it describes; its index is free ' +
      'again after that.';
  },
  // A credential past its expiry, whose index `allocate()` already treats as
  // free — its bit could be reused, and so changed, at any allocation after
  // that, so ejecting it changes nothing a verifier may rely on (#49 P5).
  eject: cacheRegistry.realmMapEjector(realms, entries,
    function (row: any, idx: unknown, now: number): boolean {
      return !!(row && VcStatus.liveUntil(row) <= now);
    }),
  entries: function (): unknown[] {
    return cacheRegistry.realmMapRows(realms, entries,
      function (row: any, idx: unknown): object {
        return { key: 'idx:' + String(idx),
                 validUntil: Number((row && row.expiresAt) || 0) || null };
      });
  }
});

const fetchedCount = cacheRegistry.register({
  name: 'oid4vp.status-lists-fetched',
  title: 'Fetched status lists',
  description: 'Status List Tokens and Bitstring Status List credentials a ' +
    'trusted foreign issuer published, fetched when one of its credentials ' +
    'was presented to the Verifier.',
  owner: 'oid4vc/vc_status.ts',
  scope: 'process',
  kind: 'cache',
  persisted: false,
  hitMeaning: 'a presented credential\'s status was answered without a ' +
    'fetch',
  settings: ['oid4vp.statusListMaxCacheS', 'federation.outbound'],
  maxEntries: function (): number {
    return MAX_FETCHED;
  },
  bound: 'Enforced: ' + MAX_FETCHED + ' fetched lists for the process, the ' +
    'oldest dropped and fetched again when next needed.',
  lifetime: function (): string {
    return 'the list\'s own ttl (and never past its exp), at most ' +
      'oid4vp.statusListMaxCacheS; a failed fetch 30 seconds.';
  },
  // A fetched list past `until`, which `fetchList()` would fetch again
  // (#49 P5).
  eject: cacheRegistry.mapEjector(fetched,
    function (row: any, uri: unknown, now: number): boolean {
      return !(row && Number(row.until) > now);
    }),
  entries: function (): unknown[] {
    const out: unknown[] = [];
    fetched.forEach(function (row) {
      out.push({ realm: row.realm, key: cacheRegistry.clipKey(row.shown),
                 validUntil: row.until, basis: row.ok ? 'ttl' : 'failure' });
    });
    return out;
  }
});

const signedCount = cacheRegistry.register({
  name: 'oid4vci.status-list-tokens',
  title: 'Signed status lists',
  description: 'The last Status List Token and Bitstring Status List ' +
    'credential this process signed for each realm, reused while the list ' +
    'has not changed.',
  owner: 'oid4vc/vc_status.ts',
  scope: 'process',
  kind: 'cache',
  persisted: false,
  hitMeaning: 'a list was served without signing it again',
  settings: ['oid4vci.statusListTtlS'],
  maxEntries: function (): number {
    return MAX_SIGNED_TOKENS;
  },
  bound: 'Enforced: ' + MAX_SIGNED_TOKENS + ' signed documents for the ' +
    'process, the oldest dropped and signed again when next asked for.',
  lifetime: function (): string {
    return 'until the list changes, or half of oid4vci.statusListTtlS.';
  },
  // A signed list past half its ttl, which `reuse()` would sign again
  // (#49 P5).
  eject: cacheRegistry.mapEjector(signedTokens,
    function (row: any, key: unknown, now: number): boolean {
      return !(row && now - Number(row.signedAt) < Number(row.ttlMs) / 2);
    }),
  entries: function (): unknown[] {
    const out: unknown[] = [];
    signedTokens.forEach(function (row, key) {
      out.push({ realm: String(key).split('|')[0], key: String(key),
                 validUntil: row.signedAt + row.ttlMs / 2 });
    });
    return out;
  }
});

interface VcStatusDeps {
  log: typeof helpers.log;
  config: { value(key: string): any };
  realms: typeof realms;
  stsCrypto: typeof stsCrypto;
  errorCodes: typeof errorCodes;
  artifactRevokedByKey: (key: string) => any;
  // #820: every artifact key the issued register marks revoked.
  revokedArtifactKeys: () => string[];
  signingKeyForAsync: typeof helpers.signingKeyForAsync;
  credentialSignerForAsync: typeof helpers.credentialSignerForAsync;
  publishedKidFor: typeof helpers.publishedKidFor;
  certificateHeaderFor: typeof helpers.certificateHeaderFor;
  STS: typeof helpers.STS;
  baseUrlOf: typeof helpers.baseUrlOf;
  clusterClaims: typeof clusterClaims;
  fetchPublished: (url: string, opts: any) => Promise<any>;
  entries: any;
  now: () => number;
  // #3028: what the agent register says of a credential's subject.
  standingOf: (about: string) => string;
  // #197: the realm's Ed25519 key as a did:key, and the proof it signs.
  realmKeyFor: (curve: string) => any;
  signDocument: (document: any, options: any) => Promise<any>;
}

/**
 * The status of every credential this issuer mints: an index per credential in
 * a Token Status List (for the JOSE formats) and in two Bitstring Status Lists
 * (for the W3C formats), served per realm, and the Verifier's check of a
 * presented credential's status.
 */
class VcStatus {
  /**
   * The number of indexes in a list.
   */
  static readonly LIST_SIZE = LIST_SIZE;
  /**
   * The path of the realm's Token Status List.
   */
  static readonly TSL_PATH = TSL_PATH;
  /**
   * The path of the Status List Aggregation.
   */
  static readonly AGGREGATION_PATH = AGGREGATION_PATH;
  /**
   * The path under which each Bitstring Status List credential is served.
   */
  static readonly BITSTRING_PATH = BITSTRING_PATH;
  /**
   * The VALID status value.
   */
  static readonly VALID = VALID;
  /**
   * The INVALID status value.
   */
  static readonly INVALID = INVALID;
  /**
   * The SUSPENDED status value.
   */
  static readonly SUSPENDED = SUSPENDED;
  /**
   * Each status value's name.
   */
  static readonly STATUS_NAMES = STATUS_NAMES;

  /**
   * Builds the status module from the modules and stores it reads.
   *
   * @param deps - the modules the composition root passes
   */
  constructor(private readonly deps: VcStatusDeps) {
    deps.log.debug("Entering VcStatus.constructor().");
    deps.log.debug("Leaving VcStatus.constructor().");
  }

  /**
   * Returns the dependencies built from the real modules.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): VcStatusDeps {
    helpers.log.debug("Entering VcStatus.defaultDeps().");
    helpers.log.debug("Leaving VcStatus.defaultDeps().");
    return {
      log: helpers.log,
      config: config,
      realms: realms,
      stsCrypto: stsCrypto,
      errorCodes: errorCodes,
      artifactRevokedByKey: stats.artifactRevokedByKey,
      revokedArtifactKeys: stats.revokedArtifactKeys,
      signingKeyForAsync: helpers.signingKeyForAsync,
      credentialSignerForAsync: helpers.credentialSignerForAsync,
      publishedKidFor: helpers.publishedKidFor,
      certificateHeaderFor: helpers.certificateHeaderFor,
      STS: helpers.STS,
      baseUrlOf: helpers.baseUrlOf,
      clusterClaims: clusterClaims,
      fetchPublished: fedHttp.fetchPublished,
      entries: entries,
      now: function now(): number {
        return Date.now();
      },
      standingOf: function standingOf(about: string): string {
        helpers.log.debug("Entering standingOf().");
        const register = new VcAgent(VcAgent.defaultDeps());
        helpers.log.debug("Leaving standingOf().");
        return register.standing(about);
      },
      realmKeyFor: function realmKeyFor(curve: string): any {
        helpers.log.debug("Entering realmKeyFor().");
        helpers.log.debug("Leaving realmKeyFor().");
        return vcDataIntegrity.realmKeyFor(curve);
      },
      signDocument: function signDocument(document: any,
                                          options: any): Promise<any> {
        helpers.log.debug("Entering signDocument().");
        helpers.log.debug("Leaving signDocument().");
        return vcDataIntegrity.signDocument(document, options);
      }
    };
  }

  private ttlSeconds(): number {
    const { log, config } = this.deps;
    log.debug("Entering VcStatus.ttlSeconds().");
    const s = Number(config.value('oid4vci.statusListTtlS'));
    log.debug("Leaving VcStatus.ttlSeconds().");
    return isFinite(s) && s > 0 ? Math.floor(s) : 300;
  }

  private lifetimeSeconds(): number {
    const { log, config } = this.deps;
    log.debug("Entering VcStatus.lifetimeSeconds().");
    const s = Number(config.value('oid4vci.statusListLifetimeS'));
    log.debug("Leaving VcStatus.lifetimeSeconds().");
    return isFinite(s) && s > 0 ? Math.floor(s) : 86400;
  }

  private maxCacheMs(): number {
    const { log, config } = this.deps;
    log.debug("Entering VcStatus.maxCacheMs().");
    const s = Number(config.value('oid4vp.statusListMaxCacheS'));
    log.debug("Leaving VcStatus.maxCacheMs().");
    return (isFinite(s) && s >= 0 ? Math.floor(s) : 3600) * 1000;
  }

  // The URIs a credential issued under `base` (the credential issuer, realm
  // prefix included) names.
  /**
   * Returns the Token Status List URI a credential issued under a base names.
   *
   * @param base - the credential issuer's URL, realm prefix included
   * @returns the URI
   */
  tslUri(base: string): string {
    const { log } = this.deps;
    log.debug("Entering VcStatus.tslUri().");
    log.debug("Leaving VcStatus.tslUri().");
    return String(base).replace(/\/+$/, '') + TSL_PATH;
  }

  /**
   * Returns the mdoc Status List URI a credential issued under a base
   * names (#1862).
   *
   * @param base - the credential issuer's URL, realm prefix included
   * @returns the URI
   */
  tslMdocUri(base: string, alg?: string): string {
    const { log } = this.deps;
    log.debug("Entering VcStatus.tslMdocUri(). " + (alg || 'ES256'));
    const pq = !!alg && alg !== 'ES256' && alg !== 'ESP256';
    log.debug("Leaving VcStatus.tslMdocUri().");
    return String(base).replace(/\/+$/, '') + MDOC_TSL_PATH +
      (pq ? '?alg=' + encodeURIComponent(String(alg)) : '');
  }

  /**
   * Returns the Bitstring Status List credential URI for one purpose.
   *
   * @param base - the credential issuer's URL, realm prefix included
   * @param purpose - `revocation` or `suspension`
   * @returns the URI
   */
  bitstringUri(base: string, purpose: string): string {
    const { log } = this.deps;
    log.debug("Entering VcStatus.bitstringUri().");
    log.debug("Leaving VcStatus.bitstringUri().");
    return String(base).replace(/\/+$/, '') + BITSTRING_PATH + '/' + purpose;
  }

  // ---------------------------------------------------------------------------
  // THE SIGNER, the same key and algorithm a credential is signed with
  // (`oid4vci.credentialSigningAlgorithm`), post-quantum included: a list
  // signed with a different key from the credentials it describes would make
  // a verifier resolve two keys for one issuer (draft section 11.3).
  // `vc_issuer.ts` asks this too, so there is one answer.
  // ---------------------------------------------------------------------------
  /**
   * Returns the key and algorithm the lists are signed with: the same a
   * credential is signed with (`oid4vci.credentialSigningAlgorithm`). A
   * credential whose offer chose another algorithm (2026-10-16,
   * `/portal/wallet`) asks for that one's key; the lists never do.
   *
   * @param chosen - the algorithm a credential's offer chose, or '' for the
   *   configured one
   * @param issuer - the credential's `iss`, where it has one: checked
   *   against what the credential signer's certificate names (#1880)
   * @returns `{ alg, key, kid, headerKid }`
   */
  async signerAsync(chosen?: string, issuer?: string): Promise<{
      alg: string; key: any; kid: string; headerKid: string }> {
    const { log, config, STS, signingKeyForAsync, publishedKidFor,
            credentialSignerForAsync } = this.deps;
    log.debug("Entering VcStatus.signerAsync().");
    const alg = chosen
      ? stsCrypto.signaturePolicy.underPqcOnly(String(chosen))
      : VcAlgorithms.credentialAlg();
    // NOT ONE `keys.signingAlgorithms` LEAVES OUT (#2771): asked here, where
    // every credential and every list signed with it gets its key.
    const refused = VcAlgorithms.credentialRefusal(alg, chosen
      ? 'the offer\'s signingAlg' : 'oid4vci.credentialSigningAlgorithm');
    if (refused) {
      log.debug("Leaving VcStatus.signerAsync(). Not a listed algorithm.");
      throw refused;
    }
    // THE DEDICATED CREDENTIAL SIGNER (#1880), unless the realm asked for
    // 1.0.0's `realm-key`: a key of its own whose certificate names the
    // issuer, for the credentials and the lists alike.
    if (String(config.value('keys.credentialSigner') || 'dedicated') !==
        'realm-key') {
      const own = await credentialSignerForAsync(alg, { issuer: issuer || '' });
      log.debug("Leaving VcStatus.signerAsync(). The credential signer.");
      return { alg: alg, key: own.key, kid: own.kid,
               headerKid: publishedKidFor(own.kid) };
    }
    // THE CREDENTIALS GROUP'S KEY in a hybrid-groups realm (#68) — the list
    // and the credentials it describes are both `vci-credential`, so they
    // still sign with one key — else the per-algorithm key.
    const signer = await signingKeyForAsync(alg, 'vci-credential');
    if (alg === 'RS256' && signer.kid === STS.kid) {
      log.debug("Leaving VcStatus.signerAsync(). RS256.");
      return { alg: 'RS256', key: STS.privateKey, kid: STS.kid,
               headerKid: publishedKidFor(STS.kid) };
    }
    log.debug("Leaving VcStatus.signerAsync(). " + alg + ".");
    return { alg: alg, key: signer.key, kid: signer.kid,
             headerKid: publishedKidFor(signer.kid) };
  }

  // ---------------------------------------------------------------------------
  // ALLOCATE AN INDEX for a credential about to be built, and answer what the
  // credential carries. `base` is the credential issuer's URL.
  // ---------------------------------------------------------------------------
  /**
   * Allocates an index for a credential about to be built, claimed across the
   * cluster, and returns what the credential carries.
   *
   * @param opts - `{ base, format, configId, expiresAt }`, and `about` for a
   *   credential whose status follows the agent register (#3028)
   * @returns `{ key, status, credentialStatus, ... }`: the Token Status List
   *   reference for a JOSE format, the Bitstring entries for a W3C one
   */
  async allocate(opts: { base: string; format: string; configId: string;
                         expiresAt: number; about?: string }):
                         Promise<any> {
    const { log, entries, clusterClaims, errorCodes, now } = this.deps;
    log.debug("Entering VcStatus.allocate(). format=" + opts.format);
    // 0 IS NEVER (#1590): a credential with no end of its own (the VC API's,
    // with no `validUntil`) holds its index for good, so a revocation can
    // never lapse into the bit reading 0. It costs one of LIST_SIZE indexes
    // each, and a list with none free is STS-VC-0075. Absent is a year, as
    // it always was.
    const never = opts.expiresAt === 0;
    const expiresAt = never ? 0
      : Number(opts.expiresAt) || (now() + DEFAULT_STATUS_MS);
    for (let attempt = 0; attempt < 32; attempt++) {
      const idx = stsCrypto.randomInt(0, LIST_SIZE);
      const held = entries.get(String(idx));
      if (held && VcStatus.liveUntil(held) > now()) {
        continue;
      }
      const claimed = await clusterClaims.claim({
        scope: 'oid4vci.status-index', value: String(idx),
        ttlMs: (never ? DEFAULT_STATUS_MS
          : Math.max(0, expiresAt - now())) + CLAIM_SKEW_MS });
      if (!claimed.ok) {
        if (claimed.reason !== 'used') {
          log.error(errorCodes.tag('STS-VC-0075') + 'vc_status: the claim ' +
                    'store could not be asked for a status-list index (' +
                    (claimed.why || 'no reason given') + ').');
          log.debug("Leaving VcStatus.allocate(). The store failed.");
          throw new Error('no status-list index could be allocated: the ' +
                          'claim store could not be asked');
        }
        continue;
      }
      entries.set(String(idx), Object.assign({
        status: VALID, format: String(opts.format || ''),
        configId: String(opts.configId || ''), artifactKey: '',
        expiresAt: expiresAt, allocatedAt: now(), changedAt: 0, via: ''
      }, opts.about ? { about: String(opts.about) } : {}));
      const tslUri = this.tslUri(opts.base);
      const w3c = opts.format === 'jwt_vc_json' || opts.format === 'ldp_vc';
      const jose = opts.format === 'dc+sd-jwt' ||
                   opts.format === 'jwt_vc_json';
      const out = {
        key: String(idx),
        status: jose ? { status_list: { idx: idx, uri: tslUri } } : null,
        credentialStatus: w3c ? PURPOSES.map((purpose) => {
          const listUri = this.bitstringUri(opts.base, purpose);
          return codec.bitstringEntry({
            id: listUri + '#' + idx, statusPurpose: purpose,
            statusListIndex: idx, statusListCredential: listUri });
        }) : null
      };
      log.debug("Leaving VcStatus.allocate(). idx=" + idx + ".");
      return out;
    }
    log.error(errorCodes.tag('STS-VC-0075') + 'vc_status: no free ' +
              'status-list index was found in 32 attempts; the list of ' +
              LIST_SIZE + ' is nearly full.');
    log.debug("Leaving VcStatus.allocate(). Full.");
    throw new Error('no status-list index could be allocated: the list is ' +
                    'full');
  }

  // Records which issued-register row an entry is for, once the artifact
  // exists.
  /**
   * Records which issued-register row an entry is for, once the credential
   * exists.
   *
   * @param key - the entry's key
   * @param artifactKey - the issued-register row's key
   */
  attach(key: string, artifactKey: string, expiresAt?: number): void {
    const { log, entries } = this.deps;
    log.debug("Entering VcStatus.attach().");
    const row = entries.get(String(key));
    if (row) {
      // A copy, so the index files it under its artifact (#820). The entry
      // lasts at least as long as the credential that was signed.
      entries.set(String(key), Object.assign({}, row, {
        artifactKey: String(artifactKey || ''),
        expiresAt: expiresAt === undefined ? row.expiresAt
          : VcStatus.laterExpiry(row.expiresAt, expiresAt) }));
    }
    log.debug("Leaving VcStatus.attach().");
  }

  // THE EFFECTIVE STATUS OF ONE ENTRY: see the header. An unknown index is
  // INVALID — this realm never issued a credential there, or the credential
  // has expired and its index been forgotten.
  /**
   * Returns an entry's effective status; an unknown index is INVALID.
   *
   * @param key - the entry's key
   * @returns the status value
   */
  statusOf(key: unknown): number {
    const { log, entries, artifactRevokedByKey, now } = this.deps;
    log.debug("Entering VcStatus.statusOf().");
    const row = entries.get(String(key));
    if (!row) {
      entriesCount.miss();
      log.debug("Leaving VcStatus.statusOf(). No such entry.");
      return INVALID;
    }
    entriesCount.hit();
    if (VcStatus.liveUntil(row) <= now()) {
      log.debug("Leaving VcStatus.statusOf(). Expired.");
      return INVALID;
    }
    // A revocation, wherever it was made, before a suspension: a verifier
    // that reads only the revocation bits must find it (#1590).
    if (row.artifactKey && artifactRevokedByKey(row.artifactKey)) {
      log.debug("Leaving VcStatus.statusOf(). Revoked in the register.");
      return INVALID;
    }
    if (VcStatus.revokedUntilOf(row) > now()) {
      log.debug("Leaving VcStatus.statusOf(). Shared with a revoked one.");
      return INVALID;
    }
    // AN AGENT'S CREDENTIAL FOLLOWS THE REGISTER (#3028), so that whoever
    // reads the list learns of a suspension or an end nobody set here.
    const standing = row.about ? this.deps.standingOf(row.about) : 'live';
    if (standing === 'ended') {
      log.debug("Leaving VcStatus.statusOf(). Ended in the register.");
      return INVALID;
    }
    if (row.status !== VALID || standing !== 'live') {
      log.debug("Leaving VcStatus.statusOf(). " + row.status + ".");
      return row.status !== VALID ? Number(row.status) : SUSPENDED;
    }
    log.debug("Leaving VcStatus.statusOf(). Valid.");
    return VALID;
  }

  // WHEN AND BY WHAT AN ENTRY WAS LAST SET (#653), for a refusal that has to
  // say why a credential of this realm's stopped being good: `{ status,
  // changedAt, via }`, or null for an entry nobody ever set (one that reads
  // INVALID because it expired, or because this realm never had it).
  /**
   * Returns when and by what an entry's explicit status was last set.
   *
   * @param key - the entry's key
   * @returns `{ status, changedAt, via }`, or null
   */
  changeOf(key: unknown): { status: number; changedAt: number;
                            via: string } | null {
    const { log, entries } = this.deps;
    log.debug("Entering VcStatus.changeOf().");
    const row = entries.get(String(key));
    if (!row || !row.changedAt) {
      log.debug("Leaving VcStatus.changeOf(). Never set.");
      return null;
    }
    log.debug("Leaving VcStatus.changeOf().");
    return { status: Number(row.status), changedAt: Number(row.changedAt),
             via: String(row.via || 'unstated') };
  }

  /**
   * Merges two nodes' copies of one index (#1590). INVALID wins whoever says
   * it and whatever the other copy counts; otherwise the copy that counts
   * more changes does. Pure, and the same whichever copy is given first.
   *
   * @param mine - one copy
   * @param theirs - the other
   * @returns the entry both nodes end with
   */
  // A hot path (every entry a flush or an apply touches): no
  // Entering/Leaving pair.
  static mergeEntries(mine: any, theirs: any): any {
    if (!mine || !theirs) {
      return mine || theirs;
    }
    // NOT THE SAME CREDENTIAL. An index is allocated again only once the
    // credential that had it has expired, and then the later one is kept.
    // When the earlier one still lived — two cells, or two builds, each
    // gave it away — and was revoked, the bit they share stays INVALID
    // until it expires: a verifier cannot tell them apart, and a revoked
    // credential must not read VALID. The expiry is not part of the
    // allocation, because `attach()` raises it.
    const allocated = [mine, theirs].map(function (one: any): string {
      return String(Number(one.allocatedAt) || 0).padStart(16, '0') +
        JSON.stringify([one.format, one.configId]);
    });
    if (allocated[0] !== allocated[1]) {
      const later = allocated[0] > allocated[1] ? mine : theirs;
      const earlier = later === mine ? theirs : mine;
      // Each earlier allocation by its id, merged as one copy is with
      // another: revoked if any copy was, and its latest expiry.
      const own: any = {};
      own[allocated[later === mine ? 1 : 0]] =
        [Number(earlier.status) === INVALID ? 1 : 0,
         Number(earlier.expiresAt) || NEVER_MS];
      const known = VcStatus.mergeEarlier(VcStatus.mergeEarlier(
        later.earlier, earlier.earlier), own);
      const out = Object.assign({}, later, { earlier: known });
      const until = VcStatus.revokedUntilOf(out);
      if (until > Number(later.allocatedAt) &&
          until > VcStatus.revokedUntilOf(later)) {
        helpers.log.error(errorCodes.tag('STS-VC-0199') + 'vc_status: ' +
          'status-list index allocated at ' + earlier.allocatedAt + ' and ' +
          'at ' + later.allocatedAt + ' to two credentials that both live; ' +
          'the first was revoked, so the index reads INVALID for both ' +
          (until >= NEVER_MS ? 'for good'
            : 'until ' + new Date(until).toISOString()) + '.');
      }
      return out;
    }
    const revoked = [mine, theirs].filter(function (one: any): boolean {
      return Number(one.status) === INVALID;
    });
    // The first revocation is the one that says when and by what; of two
    // other changes the later one, by count and never by a clock. A node
    // that counts no change writes its time, which decides between two of
    // one count, and a suspension stands where even that is the same.
    const order = function (one: any): string {
      return [revoked.length ? 0 : Number(one.gen) || 0,
              Number(one.changedAt) || 0, Number(one.status) || 0]
        .map(function (n: number): string {
          return String(n).padStart(16, '0');
        }).join('') + String(one.via || '');
    };
    const sides = (revoked.length ? revoked : [mine, theirs])
      .sort(function (a: any, b: any): number {
        return order(a) < order(b) ? -1 : 1;
      });
    const said = revoked.length ? sides[0] : sides[sides.length - 1];
    const keys = [mine, theirs].map(function (one: any): string {
      return String(one.artifactKey || '');
    }).sort();
    const out = Object.assign({}, said, { artifactKey: keys[1],
      expiresAt: VcStatus.laterExpiry(mine.expiresAt, theirs.expiresAt) });
    const known = VcStatus.mergeEarlier(mine.earlier, theirs.earlier);
    if (known) {
      out.earlier = known;
    } else {
      delete out.earlier;
    }
    const gen = Math.max(Number(mine.gen) || 0, Number(theirs.gen) || 0);
    if (gen) {
      out.gen = gen;
    }
    return out;
  }

  // Until when an entry's index is not free: the credential's own expiry,
  // or that of a revoked credential it shares its index with. An entry made
  // before #1590 holds the plain credential lifetime, which an mdoc and a
  // JWT outlive, so each format's own is read from it: an mdoc's validity
  // from its allocation, a JWT's expiry rounded up to the hour as its `exp`
  // was. A hot path: no debug pair.
  static liveUntil(row: any): number {
    if (!row) {
      return 0;
    }
    const own = Number(row.expiresAt);
    if (!own) {
      return Infinity;
    }
    let until = own;
    if (row.format === 'mso_mdoc') {
      const days = Number(config.value('oid4vci.mdocValidityDays'));
      until = Math.max(until, (Number(row.allocatedAt) || 0) +
        (Number.isFinite(days) && days >= 1 ? Math.floor(days) : 365) *
          DAY_MS);
    } else if (row.format === 'dc+sd-jwt' || row.format === 'jwt_vc_json') {
      // An entry made before the fix holds the credential's expiry before
      // `exp` was rounded up to the hour, and `exp` was taken a moment
      // later: the hour after the rounding covers both.
      until = Math.max(until, Math.ceil(own / HOUR_MS) * HOUR_MS + HOUR_MS);
    }
    return Math.max(until, VcStatus.revokedUntilOf(row));
  }

  // The later of two expiries of one entry, where 0 is never (a credential
  // with no end, #1590): never wins. A hot path.
  static laterExpiry(a: any, b: any): number {
    const x = Number(a) || 0;
    const y = Number(b) || 0;
    return x && y ? Math.max(x, y) : 0;
  }

  // Until when an earlier, revoked credential holds this index INVALID: the
  // latest expiry of the revoked ones `earlier` records, or 0. A hot path.
  static revokedUntilOf(row: any): number {
    let until = 0;
    Object.keys((row && row.earlier) || {}).forEach(function (id: string) {
      const one = row.earlier[id];
      if (one[0]) {
        until = Math.max(until, Number(one[1]) || 0);
      }
    });
    return until;
  }

  // Two records of earlier allocations, id by id. A hot path.
  static mergeEarlier(a: any, b: any): any {
    const ids = Object.keys(a || {}).concat(Object.keys(b || {}));
    if (!ids.length) {
      return undefined;
    }
    const out: any = {};
    ids.sort().forEach(function (id: string) {
      const x = (a && a[id]) || [0, 0];
      const y = (b && b[id]) || [0, 0];
      out[id] = [Math.max(x[0], y[0]), Math.max(x[1], y[1])];
    });
    return out;
  }

  /**
   * Changes an entry's explicit status for somebody who is told whether it
   * was (#1590): of two changes made from one status at the same moment, on
   * any nodes, one is made and the other is refused. A REVOCATION IS NEVER
   * REFUSED FOR ANOTHER CHANGE, nor for a claim store that cannot be asked:
   * it stands whatever else was made (`mergeEntries()`).
   *
   * @param key - the entry's key
   * @param value - the status value
   * @param via - who set it
   * @returns `{ ok: true }` (a revocation of a revoked one included), or
   *   `{ ok: false, reason }`: `unchanged` (no such entry, or the status it
   *   has), `revoked` (a suspension or a reinstatement of a revoked one,
   *   wherever it was revoked), `raced` (another change was first) or
   *   `store` (the claim store could not be asked)
   */
  async changeStatus(key: unknown, value: number, via: string):
    Promise<{ ok: boolean; reason?: string }> {
    const { log, entries, clusterClaims } = this.deps;
    log.debug("Entering VcStatus.changeStatus(). " + key + " -> " + value);
    const before = entries.get(String(key));
    const revoking = Number(value) === INVALID;
    if (before && revoking && Number(before.status) === INVALID) {
      log.debug("Leaving VcStatus.changeStatus(). Revoked already.");
      return { ok: true };
    }
    if (before && !revoking && this.statusOf(key) === INVALID) {
      log.debug("Leaving VcStatus.changeStatus(). Revoked.");
      return { ok: false, reason: 'revoked' };
    }
    if (!before || Number(before.status) === Number(value)) {
      log.debug("Leaving VcStatus.changeStatus(). Nothing to change.");
      return { ok: false, reason: 'unchanged' };
    }
    const claimed: any = await clusterClaims.claim({ scope: CHANGE_SCOPE,
      value: [key, before.allocatedAt, Number(before.gen) || 0].join('|'),
      ttlMs: CHANGE_CLAIM_MS });
    if (!claimed.ok && !revoking) {
      log.debug("Leaving VcStatus.changeStatus(). " + claimed.reason + ".");
      return { ok: false,
               reason: claimed.reason === 'used' ? 'raced' : 'store' };
    }
    const giveBack = function (): Promise<unknown> {
      return Promise.resolve(clusterClaims.release(claimed.handle));
    };
    // What another node changed can have arrived while the claim was asked.
    const now = entries.get(String(key));
    const moved = !now || now.allocatedAt !== before.allocatedAt ||
      (Number(now.gen) || 0) !== (Number(before.gen) || 0) ||
      now.status !== before.status;
    if ((moved && !revoking) || !this.setStatus(key, value, via)) {
      if (claimed.ok) {
        await giveBack();
      }
      log.debug("Leaving VcStatus.changeStatus(). It had changed.");
      return { ok: false, reason: moved && !revoking ? 'raced'
                                                     : 'unchanged' };
    }
    if (claimed.ok && !revoking) {
      // Undone with the operation, the change can be made again.
      writeScope.compensate(giveBack);
    }
    log.debug("Leaving VcStatus.changeStatus(). Changed.");
    return { ok: true };
  }

  // Sets an entry's explicit status. INVALID is final (the draft's "revoked,
  // annulled"); VALID and SUSPENDED move freely between each other.
  /**
   * Sets an entry's explicit status. INVALID is final; VALID and SUSPENDED move
   * freely between each other. A caller that answers somebody whether a
   * suspension or a reinstatement was made uses `changeStatus()`.
   *
   * @param key - the entry's key
   * @param value - the status value
   * @param via - who set it
   * @returns true when it changed
   */
  setStatus(key: unknown, value: number, via: string): boolean {
    const { log, entries, now } = this.deps;
    log.debug("Entering VcStatus.setStatus(). " + key + " -> " + value);
    const row = entries.get(String(key));
    const wanted = Number(value);
    if (!row || [VALID, INVALID, SUSPENDED].indexOf(wanted) < 0) {
      log.debug("Leaving VcStatus.setStatus(). Refused.");
      return false;
    }
    if (row.status === INVALID && wanted !== INVALID) {
      log.debug("Leaving VcStatus.setStatus(). INVALID is final.");
      return false;
    }
    if (row.status === wanted) {
      log.debug("Leaving VcStatus.setStatus(). Unchanged.");
      return false;
    }
    // A copy, so the index files it under its new status (#820).
    const changed = Object.assign({}, row, {
      status: wanted, changedAt: now(), via: String(via || 'unstated'),
      gen: (Number(row.gen) || 0) + 1 });
    if (wanted === INVALID) {
      // A REVOCATION STANDS though the operation that asked for it fails and
      // is rolled back, as a GNAP grant's does: it is only ever the safe
      // answer, and whoever asked may not ask again.
      writeScope.independent(function () {
        entries.set(String(key), changed);
      });
    } else {
      entries.set(String(key), changed);
    }
    log.info('vc_status: status-list index ' + key + ' is now ' +
             STATUS_NAMES[wanted] + ' (' + changed.via + ').');
    log.debug("Leaving VcStatus.setStatus(). Changed.");
    return true;
  }

  // Every live entry of the ambient realm, for the console and the API.
  /**
   * Returns every live entry of the ambient realm.
   *
   * @returns the entries
   */
  rows(): any[] {
    const { log, entries, now } = this.deps;
    log.debug("Entering VcStatus.rows().");
    const out: any[] = [];
    const t = now();
    entries.forEach((row: any, idx: string) => {
      if (VcStatus.liveUntil(row) <= t) {
        return;
      }
      const effective = this.statusOf(idx);
      out.push({ idx: Number(idx), format: row.format,
                 configId: row.configId, artifactKey: row.artifactKey,
                 status: STATUS_NAMES[effective] || String(effective),
                 explicit: STATUS_NAMES[row.status] || String(row.status),
                 expiresAt: row.expiresAt, allocatedAt: row.allocatedAt,
                 changedAt: row.changedAt, via: row.via });
    });
    out.sort(function (a, b) {
      return b.allocatedAt - a.allocatedAt;
    });
    log.debug("Leaving VcStatus.rows(). " + out.length + ".");
    return out;
  }

  // What the console and the API draw: the lists, their sizes and counts.
  /**
   * Returns what the console and the API draw: the lists, their sizes and
   * counts.
   *
   * @param req - the request, for the lists' URLs
   * @returns the summary
   */
  summary(req: any, page?: { offset: number; limit: number }): any {
    const { log, baseUrlOf } = this.deps;
    log.debug("Entering VcStatus.summary().");
    // THE COUNTS FROM THE INDEX AND ONE PAGE OF ROWS (2026-10-22, #820).
    // It built a row for every live entry — up to 131,072 a realm, each
    // asked its effective status — and sorted them all, for four numbers
    // and the one page the console draws. `counts()` asks the index and
    // `newestRows()` walks the allocation days back from today, stopping at
    // the page. Without a `page`, every row, as before.
    const counted = this.counts();
    const rows = page ? this.newestRows(page.offset, page.limit)
      : this.rows();
    const base = baseUrlOf(req);
    log.debug("Leaving VcStatus.summary().");
    return {
      size: LIST_SIZE, bits: TSL_BITS,
      tokenStatusList: this.tslUri(base),
      aggregation: base + AGGREGATION_PATH,
      bitstring: PURPOSES.map((p) => this.bitstringUri(base, p)),
      ttlS: this.ttlSeconds(), lifetimeS: this.lifetimeSeconds(),
      allocated: counted.allocated, valid: counted.valid,
      invalid: counted.invalid, suspended: counted.suspended,
      rows: rows
    };
  }

  // THE FOUR COUNTS, FROM THE INDEX (2026-10-22, #820). An entry's
  // effective status is INVALID past its expiry, else its explicit status
  // where that is not VALID, else INVALID where the issued register revoked
  // its credential, else VALID (`statusOf()`). So: the live entries are the
  // store's size less the held ones past their expiry (the `x:` days up to
  // today); SUSPENDED and the explicit INVALID are the `s:` keys; and the
  // revoked credentials are the register's revocations joined through `a:`.
  // Each step reads only the entries it counts. The store is held whole in
  // every process, so `size` and every `lookup()` are exact.
  /**
   * Counts the ambient realm's live entries by effective status.
   *
   * @returns `{ allocated, valid, invalid, suspended }`
   */
  counts(): { allocated: number; valid: number; invalid: number;
              suspended: number } {
    const { log, entries, revokedArtifactKeys, now } = this.deps;
    log.debug("Entering VcStatus.counts().");
    const t = now();
    const live = function (row: any): boolean {
      return !!row && VcStatus.liveUntil(row) > t;
    };
    const today = Math.floor(t / DAY_MS);
    let expiredHeld = 0;
    for (let d = today - EXPIRED_LOOKBACK_DAYS; d <= today; d++) {
      entries.lookup('x:' + d).forEach(function (idx: string) {
        const row = entries.get(idx);
        if (row && !live(row)) {
          expiredHeld++;
        }
      });
    }
    const liveWith = function (indexKey: string): number {
      return entries.lookup(indexKey).filter(function (idx: string) {
        return live(entries.get(idx));
      }).length;
    };
    let suspended = liveWith('s:' + SUSPENDED);
    let invalid = liveWith('s:' + INVALID);
    // A revocation in the register comes before a suspension (`statusOf()`).
    (revokedArtifactKeys() || []).forEach(function (key: string) {
      entries.lookup('a:' + key).forEach(function (idx: string) {
        const row = entries.get(idx);
        if (live(row) && row.status !== INVALID) {
          invalid++;
          suspended -= row.status === SUSPENDED ? 1 : 0;
        }
      });
    });
    const allocated = Math.max(0, entries.size - expiredHeld);
    log.debug("Leaving VcStatus.counts(). " + allocated + " live.");
    return { allocated: allocated,
             valid: Math.max(0, allocated - invalid - suspended),
             invalid: invalid, suspended: suspended };
  }

  // ONE PAGE OF THE NEWEST LIVE ENTRIES, newest allocated first, in the
  // shape `rows()` answers (2026-10-22, #820): the allocation days are
  // walked back from today, a day's entries sorted, until the page is full.
  // A day wholly before the page is counted and not sorted, and only the
  // page's rows are asked their effective status.
  /**
   * Returns one page of the ambient realm's live entries, newest first.
   *
   * @param offset - how many to skip
   * @param limit - how many to answer
   * @returns the entries
   */
  newestRows(offset: number, limit: number): any[] {
    const { log, entries, now } = this.deps;
    log.debug("Entering VcStatus.newestRows().");
    const t = now();
    const skip = Math.max(0, Number(offset) || 0);
    const want = Math.max(0, Number(limit) || 0);
    const out: any[] = [];
    let seen = 0;
    const today = Math.floor(t / DAY_MS);
    for (let d = today; d >= today - ALLOCATED_LOOKBACK_DAYS &&
         out.length < want; d--) {
      const day = entries.lookup('d:' + d).map(function (idx: string) {
        return { idx: idx, row: entries.get(idx) };
      }).filter(function (e: any) {
        return e.row && VcStatus.liveUntil(e.row) > t;
      });
      if (seen + day.length <= skip) {
        seen += day.length;
        continue;
      }
      day.sort(function (a: any, b: any) {
        return b.row.allocatedAt - a.row.allocatedAt;
      });
      for (const e of day) {
        if (out.length >= want) {
          break;
        }
        if (seen < skip) {
          seen++;
          continue;
        }
        seen++;
        out.push(this.rowOf(e.idx, e.row));
      }
    }
    log.debug("Leaving VcStatus.newestRows(). " + out.length + ".");
    return out;
  }

  // One entry as the console draws it: `rows()`'s shape.
  private rowOf(idx: string, row: any): any {
    const { log } = this.deps;
    log.debug("Entering VcStatus.rowOf().");
    const effective = this.statusOf(idx);
    log.debug("Leaving VcStatus.rowOf().");
    return { idx: Number(idx), format: row.format,
             configId: row.configId, artifactKey: row.artifactKey,
             status: STATUS_NAMES[effective] || String(effective),
             explicit: STATUS_NAMES[row.status] || String(row.status),
             expiresAt: row.expiresAt, allocatedAt: row.allocatedAt,
             changedAt: row.changedAt, via: row.via };
  }

  // The packed values of the ambient realm's list.
  private tslBytes(): Buffer {
    const { log, entries } = this.deps;
    log.debug("Entering VcStatus.tslBytes().");
    const values: number[] = [];
    entries.forEach((row: any, idx: string) => {
      const v = this.statusOf(idx);
      if (v !== VALID) {
        values[Number(idx)] = v;
      }
    });
    const bytes = codec.packTsl(values, TSL_BITS, LIST_SIZE);
    log.debug("Leaving VcStatus.tslBytes().");
    return bytes;
  }

  private bitstringBytes(purpose: string): Buffer {
    const { log, entries } = this.deps;
    log.debug("Entering VcStatus.bitstringBytes(). " + purpose);
    const wanted = purpose === 'suspension' ? SUSPENDED : INVALID;
    const set: number[] = [];
    entries.forEach((row: any, idx: string) => {
      if (this.statusOf(idx) === wanted) {
        set.push(Number(idx));
      }
    });
    const bytes = codec.packBitstring(set, LIST_SIZE);
    log.debug("Leaving VcStatus.bitstringBytes(). " + set.length + " set.");
    return bytes;
  }

  // One cached signed document, or null when it must be signed again.
  private reuse(kind: string, bytes: Buffer): any {
    const { log, realms, now } = this.deps;
    log.debug("Entering VcStatus.reuse(). " + kind);
    const key = realms.currentId() + '|' + kind;
    const digest = stsCrypto.digest('sha256', bytes, 'hex');
    const held = signedTokens.get(key);
    if (held && held.digest === digest &&
        now() - held.signedAt < held.ttlMs / 2) {
      signedCount.hit();
      log.debug("Leaving VcStatus.reuse(). Reused.");
      return held;
    }
    signedCount.miss();
    log.debug("Leaving VcStatus.reuse(). Sign again.");
    return { key: key, digest: digest, token: null };
  }

  private remember(slot: any, token: any): void {
    const { log, now } = this.deps;
    log.debug("Entering VcStatus.remember().");
    if (!signedTokens.has(slot.key)) {
      cacheRegistry.makeRoom(signedTokens, MAX_SIGNED_TOKENS,
                             { counter: signedCount });
    }
    signedTokens.set(slot.key, { digest: slot.digest, token: token,
                                 signedAt: now(),
                                 ttlMs: this.ttlSeconds() * 1000 });
    log.debug("Leaving VcStatus.remember().");
  }

  // The Status List Token, JWT form (section 5.1).
  /**
   * Builds the Status List Token in JWT form (section 5.1).
   *
   * @param req - the request
   * @returns the signed JWT
   */
  async tslJwt(req: any): Promise<string> {
    const { log, stsCrypto, certificateHeaderFor, now } = this.deps;
    log.debug("Entering VcStatus.tslJwt().");
    const bytes = this.tslBytes();
    const slot = this.reuse('tsl-jwt', bytes);
    if (slot.token) {
      log.debug("Leaving VcStatus.tslJwt(). Reused.");
      return slot.token;
    }
    const signer = await this.signerAsync();
    const iat = Math.floor(now() / 1000);
    const payload = codec.statusListJwtPayload({
      sub: this.tslUri(this.deps.baseUrlOf(req)), iat: iat,
      exp: iat + this.lifetimeSeconds(), ttl: this.ttlSeconds(),
      bits: TSL_BITS, bytes: bytes,
      aggregationUri: this.deps.baseUrlOf(req) + AGGREGATION_PATH });
    const token = await stsCrypto.signJwsAsync(payload, signer.key, {
      algorithm: signer.alg,
      header: Object.assign(certificateHeaderFor('vci-credential',
                                                 signer.alg, signer.kid),
                            { alg: signer.alg, typ: 'statuslist+jwt',
                              kid: signer.headerKid })
    });
    this.remember(slot, token);
    log.debug("Leaving VcStatus.tslJwt().");
    return token;
  }

  // The Status List Token, CWT form (section 5.2).
  /**
   * Builds the Status List Token in CWT form (section 5.2).
   *
   * @param req - the request
   * @returns the CWT bytes
   */
  async tslCwt(req: any): Promise<Buffer> {
    const { log, now } = this.deps;
    log.debug("Entering VcStatus.tslCwt().");
    const bytes = this.tslBytes();
    const slot = this.reuse('tsl-cwt', bytes);
    if (slot.token) {
      log.debug("Leaving VcStatus.tslCwt(). Reused.");
      return slot.token;
    }
    const signer = await this.signerAsync();
    const refusal = this.cwtRefusal(signer.alg);
    if (refusal) {
      log.debug("Leaving VcStatus.tslCwt(). Not as a CWT: " + refusal.code);
      // The refusal's own code, marked on the error here and on the
      // response by `failed()`, which answers 406.
      throw errorCodes.mark(Object.assign(new Error(refusal.message),
                                          { notAcceptable: true }),
                            refusal.code);
    }
    const iat = Math.floor(now() / 1000);
    const token = await codec.statusListCwtAsync({
      sub: this.tslUri(this.deps.baseUrlOf(req)), iat: iat,
      exp: iat + this.lifetimeSeconds(), ttl: this.ttlSeconds(),
      bits: TSL_BITS, bytes: bytes,
      aggregationUri: this.deps.baseUrlOf(req) + AGGREGATION_PATH,
      key: signer.key, alg: signer.alg, kid: signer.headerKid,
      signContext: { chosenBy: 'oid4vci.credentialSigningAlgorithm' } });
    this.remember(slot, token);
    log.debug("Leaving VcStatus.tslCwt().");
    return token;
  }

  // ---------------------------------------------------------------------------
  // WHY THE LIST IS NOT PUBLISHED AS A CWT IN THIS REALM (#2686), or null.
  //
  // The CWT is signed with the key and algorithm the credentials are
  // (draft-ietf-oauth-status-list section 11.3, `signerAsync()`). Most of
  // those algorithms have a COSE identifier, the five composites of
  // draft-ietf-jose-pq-composite-sigs-07 among them since #2686, and those
  // sign it. SLH-DSA has none (draft-ietf-cose-sphincs-plus requests one
  // and IANA has assigned none), nor have the two -03 composites, which no
  // COSE draft names. FALLING BACK to another algorithm was considered and
  // refused: the list would then be signed with a key other than the
  // credentials', which is what section 11.3 asks an issuer not to make a
  // verifier resolve, and it would be signed in an algorithm this realm's
  // administrator did not choose. So the CWT form is REFUSED, 406 with the
  // code, and the JWT form, signed in the credentials' algorithm, is what
  // this realm publishes; a verifier of these credentials reads JOSE
  // already. The policy's own refusal (a `cose.algorithms` that names other
  // algorithms, `keys.postQuantumSigning` off) is answered the same way,
  // under the policy's code, rather than as a failure to build the list.
  // ---------------------------------------------------------------------------
  /**
   * Says why the Token Status List is not published as a CWT in the
   * ambient realm, signed in `alg`.
   *
   * @param alg - the algorithm the credentials are signed in
   * @returns `{ code, message }`, or null where the CWT may be signed
   */
  cwtRefusal(alg: string): { code: string; message: string } | null {
    const { log, stsCrypto } = this.deps;
    log.debug("Entering VcStatus.cwtRefusal(). " + alg);
    if (codec.COSE_ALGS[String(alg)] === undefined) {
      log.debug("Leaving VcStatus.cwtRefusal(). No COSE identifier.");
      return { code: 'STS-VC-0189',
               message: 'this realm signs its credentials with ' + alg +
                 ', which has no COSE identifier, so its Token Status List ' +
                 'is published as ' + JWT_TYPE + ' only.' };
    }
    const cause = stsCrypto.signaturePolicy.signCause('cose', String(alg),
      { chosenBy: 'oid4vci.credentialSigningAlgorithm' });
    log.debug("Leaving VcStatus.cwtRefusal(). " +
              (cause ? cause.code : 'Signable.'));
    return cause;
  }

  // The same bitstring, signed by the document signer with its
  // certificate in x5chain (#1862). `sub` is the mdoc list's own URI,
  // which is what a presented mdoc's status reference names.
  /**
   * Builds the mdoc Status List Token: the shared bitstring, COSE_Sign1
   * by the document signer, `x5chain` that certificate.
   *
   * @param req - the request
   * @returns the CWT bytes
   */
  async tslMdocCwt(req: any): Promise<Buffer> {
    const { log, now, baseUrlOf } = this.deps;
    log.debug("Entering VcStatus.tslMdocCwt().");
    const alg = this.mdocListAlg(req);
    const bytes = this.tslBytes();
    const slot = this.reuse('tsl-mdoc-cwt' + (alg ? '|' + alg : ''), bytes);
    if (slot.token) {
      log.debug("Leaving VcStatus.tslMdocCwt(). Reused.");
      return slot.token;
    }
    const authority = require('./mdoc_authority');
    const base = String(baseUrlOf(req) || '').replace(/\/+$/, '');
    const ensured = await authority.ensure(helpers.stsKeysFor(), base,
                                           alg || undefined);
    const iat = Math.floor(now() / 1000);
    const token = await codec.statusListCwtAsync({
      sub: this.tslMdocUri(base, alg), iat: iat,
      exp: iat + this.lifetimeSeconds(), ttl: this.ttlSeconds(),
      bits: TSL_BITS, bytes: bytes,
      aggregationUri: base + AGGREGATION_PATH,
      key: ensured.dsKey, alg: alg || 'ES256', x5chain: ensured.dsDer,
      signContext: { chosenBy: 'oid4vci.mdocSigningAlgorithm' } });
    this.remember(slot, token);
    log.debug("Leaving VcStatus.tslMdocCwt().");
    return token;
  }

  // THE ALGORITHM AN mdoc LIST IS ASKED FOR IN (#2687), '' for the P-256
  // document signer's, or a refusal marked `notServed`: an algorithm that is
  // not a post-quantum mdoc one, one no document signer is held for and the
  // realm's setting does not name (STS-VC-0196), or one the realm may not
  // sign in now (`vc_mdoc_issue.ts`'s refusal, under its own code).
  private mdocListAlg(req: any): string {
    const { log, errorCodes } = this.deps;
    log.debug("Entering VcStatus.mdocListAlg().");
    const asked = req && req.query && req.query.alg !== undefined
      ? String(req.query.alg) : '';
    if (!asked || asked === 'ES256' || asked === 'ESP256') {
      log.debug("Leaving VcStatus.mdocListAlg(). P-256.");
      return '';
    }
    const authority = require('./mdoc_authority');
    const mdocIssue = require('./vc_mdoc_issue');
    const configured = String(this.deps.config.value(
      'oid4vci.mdocSigningAlgorithm') || 'ML-DSA-87');
    if (!authority.isPostQuantum(asked) ||
        (asked !== configured &&
         !authority.holds(helpers.stsKeysFor(), asked))) {
      log.debug("Leaving VcStatus.mdocListAlg(). Not one signed here.");
      throw errorCodes.mark(Object.assign(new Error('no mdoc of this ' +
        'realm is signed with ' + asked.slice(0, 40) + ', so it publishes ' +
        'no status list signed in it.'), { notServed: true }),
        'STS-VC-0196');
    }
    const refused = mdocIssue.signingRefusal(
      mdocIssue.postQuantumAlgs()[asked]);
    if (refused) {
      log.debug("Leaving VcStatus.mdocListAlg(). Refused: " + refused.code);
      throw Object.assign(refused, { notServed: true });
    }
    log.debug("Leaving VcStatus.mdocListAlg(). " + asked);
    return asked;
  }

  // The BitstringStatusListCredential for one purpose, as a VC-JOSE-COSE
  // JWT whose payload is the credential itself.
  /**
   * Builds the Bitstring Status List credential for one purpose, as a
   * VC-JOSE-COSE JWT whose payload is the credential.
   *
   * @param req - the request
   * @param purpose - `revocation` or `suspension`
   * @returns the signed JWT
   */
  async bitstringJwt(req: any, purpose: string): Promise<string> {
    const { log, stsCrypto, certificateHeaderFor, baseUrlOf, now } =
      this.deps;
    log.debug("Entering VcStatus.bitstringJwt(). " + purpose);
    const bytes = this.bitstringBytes(purpose);
    const slot = this.reuse('bsl-' + purpose, bytes);
    if (slot.token) {
      log.debug("Leaving VcStatus.bitstringJwt(). Reused.");
      return slot.token;
    }
    const signer = await this.signerAsync();
    const base = baseUrlOf(req);
    const uri = this.bitstringUri(base, purpose);
    const t = now();
    const credential = {
      '@context': ['https://www.w3.org/ns/credentials/v2'],
      id: uri,
      type: ['VerifiableCredential', 'BitstringStatusListCredential'],
      issuer: base,
      validFrom: new Date(t).toISOString(),
      validUntil: new Date(t + this.lifetimeSeconds() * 1000).toISOString(),
      credentialSubject: codec.bitstringStatusListSubject({
        id: uri + '#list', statusPurpose: purpose,
        encodedList: codec.encodedList(bytes),
        ttl: this.ttlSeconds() * 1000 })
    };
    const token = await stsCrypto.signJwsAsync(
      Object.assign({ iat: Math.floor(t / 1000) }, credential), signer.key, {
        algorithm: signer.alg,
        header: Object.assign(certificateHeaderFor('vci-credential',
                                                   signer.alg, signer.kid),
                              { alg: signer.alg, typ: 'vc+jwt',
                                cty: 'vc', kid: signer.headerKid })
      });
    this.remember(slot, token);
    log.debug("Leaving VcStatus.bitstringJwt().");
    return token;
  }

  // ---------------------------------------------------------------------------
  // THE SAME CREDENTIAL AS JSON-LD, SECURED WITH A DATA INTEGRITY PROOF
  // (#197, 2026-09-26). The Bitstring Status List specification names no
  // securing mechanism, and a credential secured with an EMBEDDED proof —
  // the Data Integrity credentials the VC-API adapter issues, and anybody
  // else's `ldp_vc` world — is naturally checked against a list secured the
  // same way: its verifier reads JSON, and a JWT is a string it cannot. So
  // the list answers in both forms, chosen by `Accept`
  // (`registerRoutes()`): `application/vc+jwt` as before, and this one for a
  // client asking for JSON-LD or JSON.
  //
  // Signed with eddsa-rdfc-2022 by the realm's Ed25519 key, named by its
  // did:key, which is also the credential's `issuer`: the key resolves from
  // the identifier, so a verifier needs to fetch nothing further to check
  // the list it just fetched. The subject is the same `bitstringBytes()` the
  // JWT carries, so the two forms cannot say different things.
  // ---------------------------------------------------------------------------
  /**
   * Builds the Bitstring Status List credential for one purpose with an
   * embedded eddsa-rdfc-2022 proof by the realm's Ed25519 key, for a client
   * asking for JSON-LD.
   *
   * @param req - the request
   * @param purpose - `revocation` or `suspension`
   * @returns the secured credential
   */
  async bitstringLdp(req: any, purpose: string): Promise<any> {
    const { log, baseUrlOf, now, realmKeyFor, signDocument } = this.deps;
    log.debug("Entering VcStatus.bitstringLdp(). " + purpose);
    const bytes = this.bitstringBytes(purpose);
    const slot = this.reuse('bsl-ldp-' + purpose, bytes);
    if (slot.token) {
      log.debug("Leaving VcStatus.bitstringLdp(). Reused.");
      return slot.token;
    }
    const key = realmKeyFor('Ed25519');
    const base = baseUrlOf(req);
    const uri = this.bitstringUri(base, purpose);
    const t = now();
    const credential = {
      '@context': ['https://www.w3.org/ns/credentials/v2'],
      id: uri,
      type: ['VerifiableCredential', 'BitstringStatusListCredential'],
      issuer: key.did,
      validFrom: new Date(t).toISOString().replace(/\.\d{3}Z$/, 'Z'),
      validUntil: new Date(t + this.lifetimeSeconds() * 1000).toISOString()
        .replace(/\.\d{3}Z$/, 'Z'),
      credentialSubject: codec.bitstringStatusListSubject({
        id: uri + '#list', statusPurpose: purpose,
        encodedList: codec.encodedList(bytes),
        ttl: this.ttlSeconds() * 1000 })
    };
    const signed = await signDocument(credential, {
      cryptosuite: 'eddsa-rdfc-2022', publicJwk: key.publicJwk,
      privateKey: key.privateKey, verificationMethod: key.verificationMethod,
      proofPurpose: 'assertionMethod' });
    this.remember(slot, signed);
    log.debug("Leaving VcStatus.bitstringLdp().");
    return signed;
  }

  // ---------------------------------------------------------------------------
  // IS A PRESENTED CREDENTIAL STILL GOOD, BY ITS STATUS?
  //
  //   own      the credential verified against THIS realm's key
  //   format   the format it was presented in
  //   claims   the credential's JWT claims (JOSE formats) — for `ldp_vc` the
  //            caller passes `credentialStatus` entries it read from the
  //            disclosed statements, or none
  //   key      the key that verified a FOREIGN credential; its lists must be
  //            signed by the same one
  //   policy   `oid4vp.requireStatusReference` as the mode lets it be
  //            (`all`, `own-only` or `off`; absent is `all`)
  //   exempt   the foreign issuer's certificate is in
  //            `oid4vp.statusOptionalIssuers`
  //
  // Answers `{ checked, ok, status, detail, errorCode }`. `checked` false
  // means there was nothing to consult and nothing required one; `errorCode`
  // is set only where the refusal has a code of its own (STS-VC-0088: no
  // reference where one is required). It never rejects.
  //
  // A MISSING REFERENCE IS DECIDED BY POLICY (#165). Section 8.3 of the Token
  // Status List draft starts validation from "the existence of a status
  // claim" and leaves its absence to the relying party; the Bitstring Status
  // List does the same for `credentialStatus`. The relying party here
  // requires one by default — a credential with no reference can never be
  // shown to have been revoked — so a FOREIGN credential without one is
  // refused unless the operator relaxed that (`own-only`) or exempted its
  // issuer by certificate; one THIS REALM signed is refused unless the realm
  // is in development with the rule `off`, because every credential this
  // issuer mints carries a reference and its absence means it was removed.
  //
  // AN mdoc'S REFERENCE (#935) is a COSE one, read from its Mobile Security
  // Object by `vc_mdoc.ts` and passed as `coseReference`. Its list is a
  // Status List Token in CWT form, signed by a certificate in the token's
  // own `x5chain` that chains to the mdoc's anchors, so the key is not known
  // until the token is in hand: `cwtKeyFor` finds it.
  //
  // AN mdoc THIS REALM ISSUED IS LOOKED UP, NOT FETCHED (#2716), by the
  // rule in this file's header. `own` does not say so for an mdoc — its
  // MSO is signed by a document signer's certificate, as a foreign one's
  // is — so the Verifier says it separately: `ownCose`, true where the
  // mdoc chained to one of this realm's own IACAs (`vc_verifier.ts`). Its
  // list is the realm's bitstring under another signature, so the index is
  // read from the entries, as `ownTsl()` reads a JOSE one. Until #2716 it
  // was fetched from this realm's own public URL, which refused this
  // realm's mdoc wherever the service does not trust its own listener's
  // certificate or cannot reach its own public name — the first wallet to
  // present one over the wire (`tests/protocol/sts_oid4vp_mdoc_pq.js`) met
  // SELF_SIGNED_CERT_IN_CHAIN.
  // ---------------------------------------------------------------------------
  /**
   * Checks a presented credential's status: this realm's own from its store, a
   * foreign issuer's by fetching its list, signed by the same key. A missing
   * reference is decided by policy. Never rejects.
   *
   * @param opts - `own`, `format`, `claims`, `credentialStatus`, `key`, `algs`,
   *   `policy` (`all`, `own-only` or `off`) and `exempt`; for an mdoc,
   *   `coseReference` (`{ idx, uri }`), `cwtKeyFor`, which answers the
   *   key a fetched CWT is verified with, `cwtAnchorsPem`, the anchors that
   *   key's chain must reach, and `ownCose`, true for an mdoc
   *   that chained to this realm's own IACA, whose index is read here
   * @returns `{ checked, ok, status, detail, errorCode }`
   */
  async checkPresented(opts: { own: boolean; format: string; claims?: any;
                               credentialStatus?: any[]; key?: any;
                               algs?: string[]; policy?: string;
                               exempt?: boolean;
                               coseReference?: { idx: number; uri: string }
                                 | null;
                               cwtKeyFor?: (cwt: Buffer) => Promise<any>;
                               cwtAnchorsPem?: string;
                               ownCose?: boolean
                             }): Promise<any> {
    const { log } = this.deps;
    log.debug("Entering VcStatus.checkPresented(). own=" + opts.own +
              ", format=" + opts.format);
    const claims = opts.claims || {};
    let tsl = null;
    try {
      tsl = codec.referenceOf(claims);
    } catch (e) {
      log.debug("Caught in VcStatus.checkPresented(): " +
                ((e && e.message) || e));
      log.debug("Leaving VcStatus.checkPresented(). Malformed status.");
      return { checked: true, ok: false, status: '',
               detail: 'its status claim is malformed: ' + e.message };
    }
    const bitstrings = [].concat(opts.credentialStatus ||
      (claims.vc && claims.vc.credentialStatus) || [])
      .filter(function (one: any) {
        return !!one && one.type === 'BitstringStatusListEntry';
      });
    const cose = opts.coseReference || null;
    if (!tsl && !bitstrings.length && !cose) {
      const answer = this.noReference(opts);
      log.debug("Leaving VcStatus.checkPresented(). No reference: " +
                (answer.ok ? "accepted." : "refused."));
      return answer;
    }
    const answers: any[] = [];
    if (tsl) {
      answers.push(opts.own ? this.ownTsl(tsl)
                            : await this.foreignTsl(tsl, opts));
    }
    if (cose) {
      answers.push(opts.ownCose ? this.ownCwt(cose)
                                : await this.foreignCwt(cose, opts));
    }
    for (let i = 0; i < bitstrings.length; i++) {
      answers.push(opts.own ? this.ownBitstring(bitstrings[i])
                            : await this.foreignBitstring(bitstrings[i],
                                                          opts));
    }
    const bad = answers.filter(function (a) {
      return !a.ok;
    });
    log.debug("Leaving VcStatus.checkPresented(). " + bad.length +
              " failed of " + answers.length + ".");
    return { checked: true, ok: !bad.length,
             status: bad.length ? bad[0].status : 'VALID',
             detail: answers.map(function (a) {
               return a.detail;
             }).join('; ') };
  }

  // A presented credential that names no status at all: what the policy
  // says about it (see checkPresented()).
  private noReference(opts: { own: boolean; policy?: string;
                              exempt?: boolean }): any {
    const { log } = this.deps;
    log.debug("Entering VcStatus.noReference(). own=" + opts.own +
              ", policy=" + opts.policy);
    const policy = String(opts.policy || 'all');
    if (opts.own) {
      if (policy === 'off') {
        log.debug("Leaving VcStatus.noReference(). Own, and the rule is off.");
        return { checked: false, ok: true, status: '', errorCode: '',
                 detail: 'it carries no status reference, and ' +
                         'oid4vp.requireStatusReference is off (development ' +
                         'only), so none is required' };
      }
      log.debug("Leaving VcStatus.noReference(). Own: refused.");
      return { checked: true, ok: false, status: '',
               errorCode: 'STS-VC-0088',
               detail: 'it carries no status reference, and every ' +
                       'credential this realm issues carries one' };
    }
    if (opts.exempt) {
      log.debug("Leaving VcStatus.noReference(). An exempt issuer.");
      return { checked: false, ok: true, status: '', errorCode: '',
               detail: 'it carries no status reference, and its issuer ' +
                       'certificate is in oid4vp.statusOptionalIssuers' };
    }
    if (policy !== 'all') {
      log.debug("Leaving VcStatus.noReference(). Foreign, and the rule is " +
                policy + ".");
      return { checked: false, ok: true, status: '', errorCode: '',
               detail: 'the issuer publishes no status for it, and ' +
                       'oid4vp.requireStatusReference is ' + policy +
                       ', so none is required of a foreign credential' };
    }
    log.debug("Leaving VcStatus.noReference(). Foreign: refused.");
    return { checked: true, ok: false, status: '', errorCode: 'STS-VC-0088',
             detail: 'it carries no status reference, and ' +
                     'oid4vp.requireStatusReference is all: a credential ' +
                     'that names no status can never be shown to have been ' +
                     'revoked. Exempt its issuer by certificate thumbprint ' +
                     'in oid4vp.statusOptionalIssuers if it publishes none' };
  }

  // A reference to this realm's own list: the path must be this realm's, and
  // the answer is the entry itself.
  private ownPathOk(uri: string, path: string): boolean {
    const { log, realms } = this.deps;
    log.debug("Entering VcStatus.ownPathOk().");
    let pathname = '';
    try {
      pathname = new URL(String(uri)).pathname;
    } catch (e) {
      log.debug("Caught in VcStatus.ownPathOk(): " + ((e && e.message) || e));
      pathname = '';
    }
    log.debug("Leaving VcStatus.ownPathOk().");
    return pathname === realms.currentPrefix() + path;
  }

  private ownTsl(ref: any): any {
    const { log } = this.deps;
    log.debug("Entering VcStatus.ownTsl().");
    if (!this.ownPathOk(ref.uri, TSL_PATH)) {
      log.debug("Leaving VcStatus.ownTsl(). Not this realm's list.");
      return { ok: false, status: '', detail: 'its Token Status List "' +
               ref.uri + '" is not one this realm publishes' };
    }
    const value = this.statusOf(ref.idx);
    const name = STATUS_NAMES[value] || String(value);
    log.debug("Leaving VcStatus.ownTsl(). " + name);
    return { ok: value === VALID, status: name,
             detail: 'Token Status List index ' + ref.idx + ' is ' + name };
  }

  // An mdoc's reference to this realm's own CWT list (#2716): its path
  // must be this realm's mdoc list (the `?alg=` of a post-quantum one is a
  // query, the same bitstring), and the answer is the entry itself.
  private ownCwt(ref: any): any {
    const { log } = this.deps;
    log.debug("Entering VcStatus.ownCwt().");
    if (!this.ownPathOk(ref.uri, MDOC_TSL_PATH)) {
      log.debug("Leaving VcStatus.ownCwt(). Not this realm's list.");
      return { ok: false, status: '', detail: 'its Token Status List "' +
               ref.uri + '" is not one this realm publishes' };
    }
    const value = this.statusOf(ref.idx);
    const name = STATUS_NAMES[value] || String(value);
    log.debug("Leaving VcStatus.ownCwt(). " + name);
    return { ok: value === VALID, status: name,
             detail: 'Token Status List index ' + ref.idx + ' is ' + name };
  }

  private ownBitstring(entry: any): any {
    const { log } = this.deps;
    log.debug("Entering VcStatus.ownBitstring().");
    let read = null;
    try {
      read = codec.readBitstringEntry(entry);
    } catch (e) {
      log.debug("Caught in VcStatus.ownBitstring(): " +
                ((e && e.message) || e));
      log.debug("Leaving VcStatus.ownBitstring(). Malformed.");
      return { ok: false, status: '', detail: 'a credentialStatus entry is ' +
               'malformed: ' + e.message };
    }
    if (!this.ownPathOk(read.credential,
                        BITSTRING_PATH + '/' + read.statusPurpose)) {
      log.debug("Leaving VcStatus.ownBitstring(). Not this realm's list.");
      return { ok: false, status: '', detail: 'its ' + read.statusPurpose +
               ' list "' + read.credential + '" is not one this ' +
               'realm publishes' };
    }
    const value = this.statusOf(read.index);
    const hit = read.statusPurpose === 'suspension' ? value === SUSPENDED
                                                    : value === INVALID;
    log.debug("Leaving VcStatus.ownBitstring(). " + hit);
    // Each purpose answers for its own bit: a suspended credential's
    // revocation bit is clear, and the suspension entry beside it refuses.
    return { ok: !hit,
             status: hit ? (read.statusPurpose === 'suspension' ?
                            'SUSPENDED' : 'INVALID') : 'VALID',
             detail: 'Bitstring ' + read.statusPurpose + ' index ' +
                     read.index + (hit ? ' is set' : ' is clear') };
  }

  // WHAT A FETCHED LIST WAS VERIFIED AGAINST, for the cache's key
  // (2026-12-22): the issuer's key and algorithms, or, for a CWT whose key
  // its own chain names, the anchors that chain must reach. `''` when the
  // caller named neither, and such a list is not kept.
  private verifierOf(opts: any, cwt: boolean): string {
    const { log, stsCrypto } = this.deps;
    log.debug("Entering VcStatus.verifierOf().");
    let said: any = '';
    if (cwt) {
      said = String(opts.cwtAnchorsPem || '');
    } else if (opts.key) {
      // A KeyObject, or an issuer's post-quantum key as its JWK (#657).
      const key = opts.key.kty ? JSON.stringify(opts.key)
                               : stsCrypto.exportSpkiPem(opts.key);
      said = key + ' ' + (opts.algs || []).join(' ');
    }
    log.debug("Leaving VcStatus.verifierOf().");
    return said ? stsCrypto.digest('sha256', said, 'hex') : '';
  }

  // A fetched list, from the cache or the network. `accept` names the form.
  //
  // **KEPT FOR WHAT IT WAS VERIFIED AGAINST, NOT FOR ITS ADDRESS ALONE
  // (2026-12-22).** `parse` verifies the list with THIS credential's issuer
  // key and, for a Bitstring list, its status purpose, and what is kept is
  // that verdict. Under a key of form and URI it answered for another
  // issuer's credential, another realm's and another purpose; and a
  // credential of one issuer naming another's list left a failure there that
  // refused the owner's credentials for `NEGATIVE_CACHE_MS`. So the realm,
  // the verifier and the purpose are part of the key.
  private async fetchList(uri: string, accept: string,
                          against: { verifier: string; purpose?: string },
                          parse: (body: Buffer, contentType: string)
                            => any | Promise<any>): Promise<any> {
    const { log, fetchPublished, now, realms } = this.deps;
    log.debug("Entering VcStatus.fetchList().");
    const realmId = realms.currentId();
    const cacheKey = JSON.stringify([realmId, against.verifier,
                                     against.purpose || '', accept, uri]);
    const held = fetched.get(cacheKey);
    if (held && held.until > now()) {
      fetchedCount.hit();
      log.debug("Leaving VcStatus.fetchList(). Cached.");
      return held;
    }
    fetchedCount.miss();
    const got = await fetchPublished(uri, { accept: accept });
    let row: any;
    if (!got.ok) {
      row = { ok: false, why: got.why || ('it answered ' + got.status),
              until: now() + NEGATIVE_CACHE_MS };
    } else {
      try {
        // AWAITED SINCE #657: a list signed with a post-quantum key is
        // verified on libuv's thread pool.
        const parsed = await parse(got.body, got.contentType);
        const ttlMs = Math.max(0, Number(parsed.ttlMs) || 0);
        let until = now() + Math.min(ttlMs || this.maxCacheMs(),
                                     this.maxCacheMs());
        if (parsed.expMs) {
          until = Math.min(until, parsed.expMs);
        }
        row = Object.assign({ ok: true, why: '', until: until }, parsed);
      } catch (e) {
        log.debug("Caught in VcStatus.fetchList(): " +
                  ((e && e.message) || e));
        row = { ok: false, why: e.message, until: now() + NEGATIVE_CACHE_MS };
      }
    }
    // For the cache's page: the realm, and the form and address alone.
    row.realm = realmId;
    row.shown = accept + ' ' + uri;
    if (against.verifier) {
      if (fetched.size >= MAX_FETCHED) {
        fetched.delete(fetched.keys().next().value);
      }
      fetched.set(cacheKey, row);
    }
    log.debug("Leaving VcStatus.fetchList(). " + (row.ok ? "Fetched." :
                                                  row.why));
    return row;
  }

  private async foreignTsl(ref: any, opts: any): Promise<any> {
    const { log, stsCrypto, now } = this.deps;
    log.debug("Entering VcStatus.foreignTsl().");
    const list = await this.fetchList(ref.uri, JWT_TYPE,
      { verifier: this.verifierOf(opts, false) },
      async function (body: Buffer): Promise<any> {
        const text = body.toString('ascii');
        // Not an algorithm the wallet compatibility mode turns off (#657).
        const refused = VcAlgorithms.acceptanceRefusal(
          VcAlgorithms.algOf(text), 'the Token Status List');
        if (refused) {
          throw refused;
        }
        // Asynchronously (#657): a trusted issuer certificate with an
        // ML-DSA, SLH-DSA or composite key signs its list with it.
        const verified = await stsCrypto.verifyCompactJwsAsync(text,
          opts.key, { algorithms: opts.algs });
        const read = codec.readStatusListJwtPayload(verified.header,
          verified.claims, { now: Math.floor(now() / 1000) });
        if (read.sub !== ref.uri) {
          throw new Error('the list\'s sub is "' + read.sub + '", not "' +
                          ref.uri + '"');
        }
        return { bits: read.bits, bytes: read.bytes,
                 ttlMs: (read.ttl || 0) * 1000,
                 expMs: read.exp ? read.exp * 1000 : 0 };
      });
    if (!list.ok) {
      log.debug("Leaving VcStatus.foreignTsl(). " + list.why);
      return { ok: false, status: '', detail: 'no statement about its ' +
               'status can be made: the Token Status List "' + ref.uri +
               '" could not be used (' + list.why + ')' };
    }
    let value = -1;
    try {
      value = codec.unpackTslValue(list.bytes, list.bits, ref.idx);
    } catch (e) {
      log.debug("Caught in VcStatus.foreignTsl(): " + ((e && e.message) || e));
      value = -1;
    }
    const name = value < 0 ? 'out of bounds' :
                 (STATUS_NAMES[value] || 'status ' + value);
    log.debug("Leaving VcStatus.foreignTsl(). " + name);
    return { ok: value === VALID, status: name,
             detail: 'the issuer\'s Token Status List says index ' + ref.idx +
                     ' is ' + name };
  }

  // The algorithms a fetched Token Status List CWT may be signed in: the
  // status list's own, a post-quantum one — ML-DSA or a provisional
  // composite — only while `keys.postQuantumSigning` is on (#2686). ML-DSA
  // was accepted with the switch off until the review of #2737, while the
  // mdoc that names the list was refused in it (`VcMdoc.coseAlgs()`): the
  // one switch now decides both.
  /**
   * Returns the algorithms a fetched Token Status List CWT may be signed in.
   *
   * @returns the JOSE names
   */
  cwtAlgorithmsAccepted(): string[] {
    const { log, stsCrypto } = this.deps;
    log.debug("Entering VcStatus.cwtAlgorithmsAccepted().");
    const provisional = algorithmRegistry.provisionalCoseIds().ids;
    const pqOn = stsCrypto.signaturePolicy.postQuantumOn();
    const out = Object.keys(codec.COSE_ALGS).filter(function (name) {
      const row = algorithmRegistry.byId(name);
      return pqOn || (provisional[name] === undefined &&
                      !(row && row.pqc !== null && row.pqc !== undefined));
    });
    log.debug("Leaving VcStatus.cwtAlgorithmsAccepted(). " + out.length);
    return out;
  }

  // An mdoc's Token Status List, in CWT form (#935): fetched as
  // `application/statuslist+cwt`, its key the leaf of its own `x5chain`
  // once that chains to the mdoc's anchors (`opts.cwtKeyFor`), and read as
  // the JWT form is — `sub` the URI, the expiry, the index.
  private async foreignCwt(ref: any, opts: any): Promise<any> {
    const { log, now } = this.deps;
    const self = this;
    log.debug("Entering VcStatus.foreignCwt().");
    const list = await this.fetchList(ref.uri, CWT_TYPE,
      { verifier: this.verifierOf(opts, true) },
      async function (body: Buffer): Promise<any> {
        if (typeof opts.cwtKeyFor !== 'function') {
          throw new Error('nothing can name the key a CWT status list is ' +
                          'signed with here');
        }
        const key = await opts.cwtKeyFor(body);
        // A POST-QUANTUM LIST IS ACCEPTED WHILE `keys.postQuantumSigning`
        // IS ON (#2686, "accept on"; ML-DSA too since #2737), as a JWS in
        // one is.
        const read = await codec.readStatusListCwtAsync(body, key,
          { algorithms: self.cwtAlgorithmsAccepted(),
            now: Math.floor(now() / 1000) });
        if (read.sub !== ref.uri) {
          throw new Error('the list\'s sub is "' + read.sub + '", not "' +
                          ref.uri + '"');
        }
        return { bits: read.bits, bytes: read.bytes,
                 ttlMs: (read.ttl || 0) * 1000,
                 expMs: read.exp ? read.exp * 1000 : 0 };
      });
    if (!list.ok) {
      log.debug("Leaving VcStatus.foreignCwt(). " + list.why);
      return { ok: false, status: '', detail: 'no statement about its ' +
               'status can be made: the Token Status List "' + ref.uri +
               '" could not be used (' + list.why + ')' };
    }
    let value = -1;
    try {
      value = codec.unpackTslValue(list.bytes, list.bits, ref.idx);
    } catch (e) {
      log.debug("Caught in VcStatus.foreignCwt(): " + ((e && e.message) || e));
      value = -1;
    }
    const name = value < 0 ? 'out of bounds' :
                 (STATUS_NAMES[value] || 'status ' + value);
    log.debug("Leaving VcStatus.foreignCwt(). " + name);
    return { ok: value === VALID, status: name,
             detail: 'the issuer\'s Token Status List says index ' + ref.idx +
                     ' is ' + name };
  }

  private async foreignBitstring(entry: any, opts: any): Promise<any> {
    const { log, stsCrypto, now } = this.deps;
    log.debug("Entering VcStatus.foreignBitstring().");
    let read = null;
    try {
      read = codec.readBitstringEntry(entry);
    } catch (e) {
      log.debug("Caught in VcStatus.foreignBitstring(): " +
                ((e && e.message) || e));
      log.debug("Leaving VcStatus.foreignBitstring(). Malformed.");
      return { ok: false, status: '', detail: 'a credentialStatus entry is ' +
               'malformed: ' + e.message };
    }
    const list = await this.fetchList(read.credential, VC_JWT_TYPE,
      { verifier: this.verifierOf(opts, false), purpose: read.statusPurpose },
      async function (body: Buffer): Promise<any> {
        const text = body.toString('ascii');
        // See foreignTsl() (#657).
        const refused = VcAlgorithms.acceptanceRefusal(
          VcAlgorithms.algOf(text), 'the status list credential');
        if (refused) {
          throw refused;
        }
        const verified = await stsCrypto.verifyCompactJwsAsync(text,
          opts.key, { algorithms: opts.algs });
        const vc = verified.claims.vc || verified.claims;
        const subject = vc.credentialSubject || {};
        if (subject.type !== 'BitstringStatusList' ||
            subject.statusPurpose !== read.statusPurpose) {
          throw new Error('the list is not a BitstringStatusList for ' +
                          read.statusPurpose);
        }
        const until = Date.parse(vc.validUntil || '') || 0;
        if (until && until <= now()) {
          throw new Error('the status list credential has expired');
        }
        return { bytes: codec.decodeEncodedList(subject.encodedList),
                 ttlMs: Number(subject.ttl) || 0, expMs: until };
      });
    if (!list.ok) {
      log.debug("Leaving VcStatus.foreignBitstring(). " + list.why);
      return { ok: false, status: '', detail: 'no statement about its ' +
               'status can be made: the ' + read.statusPurpose + ' list "' +
               read.credential + '" could not be used (' +
               list.why + ')' };
    }
    let bit = -1;
    try {
      bit = codec.bitstringValue(list.bytes, read.index);
    } catch (e) {
      log.debug("Caught in VcStatus.foreignBitstring(): " +
                ((e && e.message) || e));
      bit = -1;
    }
    log.debug("Leaving VcStatus.foreignBitstring(). " + bit);
    return { ok: bit === 0,
             status: bit === 0 ? 'VALID' : bit < 0 ? 'out of bounds' :
               (read.statusPurpose === 'suspension' ? 'SUSPENDED' :
                'INVALID'),
             detail: 'the issuer\'s ' + read.statusPurpose + ' list has ' +
                     'index ' + read.index +
                     (bit === 0 ? ' clear' : bit < 0 ? ' out of bounds' :
                      ' set') };
  }

  // Forgets the fetched lists, for the console's cache page and the tests.
  /**
   * Forgets the fetched foreign lists.
   *
   * @returns how many were forgotten
   */
  forgetFetched(): number {
    const { log } = this.deps;
    log.debug("Entering VcStatus.forgetFetched().");
    const n = fetched.size;
    fetched.clear();
    log.debug("Leaving VcStatus.forgetFetched(). " + n);
    return n;
  }

  // ---------------------------------------------------------------------------
  // THE ROUTES.
  // ---------------------------------------------------------------------------
  private failed(res: any, e: any): void {
    const { log, errorCodes } = this.deps;
    log.debug("Entering VcStatus.failed().");
    // NOT A FAILURE (#2686): the CWT form asked for, in a realm whose
    // credentials' algorithm cannot sign one (`cwtRefusal()`). 406, the
    // refusal's own code, and where the list is.
    if (e && e.notAcceptable) {
      log.warn(errorCodes.tag(errorCodes.codeOf(e) || 'STS-VC-0189') +
               'vc_status: the Token Status List was asked for as a CWT ' +
               'and is not published as one here: ' + e.message);
      if (!res.headersSent) {
        errorCodes.mark(res, errorCodes.codeOf(e) || 'STS-VC-0189');
        res.status(HttpStatus.NOT_ACCEPTABLE)
          .set('Vary', 'Accept').type('text/plain')
          .send('This issuer publishes its Token Status List as ' +
                JWT_TYPE + ' only: the algorithm its credentials are ' +
                'signed with is not signed as a CWT here.\n');
      }
      log.debug("Leaving VcStatus.failed(). Not acceptable.");
      return;
    }
    // NOT SERVED (#2687): an mdoc list asked for in an algorithm no mdoc
    // here is signed in, or one the realm may not sign in now. 404, the
    // refusal's own code.
    if (e && e.notServed) {
      const code = errorCodes.codeOf(e) || 'STS-VC-0196';
      log.warn(errorCodes.tag(code) + 'vc_status: ' + e.message);
      if (!res.headersSent) {
        errorCodes.mark(res, code);
        res.status(HttpStatus.NOT_FOUND).type('text/plain')
          .send('This issuer publishes no mdoc status list signed in that ' +
                'algorithm.\n');
      }
      log.debug("Leaving VcStatus.failed(). Not served.");
      return;
    }
    // The realm does not sign with the credentials' algorithm (#2771): the
    // same answer, recorded under the refusal's own code.
    const code = e && e.code === 'STS-KEYS-0166' ? e.code : 'STS-VC-0076';
    log.error(errorCodes.tag(code) + 'vc_status: a status list ' +
              'could not be served: ' + ((e && (e.stack || e.message)) || e));
    if (!res.headersSent) {
      errorCodes.mark(res, code);
      res.status(HttpStatus.INTERNAL_SERVER_ERROR).type('text/plain')
        .send('The status list could not ' +
                                              'be built.\n');
    }
    log.debug("Leaving VcStatus.failed().");
  }

  // `time` (section 8.4) asks for a historical list, which this issuer does
  // not keep: 501, as the draft says a server that does not support it
  // SHOULD answer.
  private historical(req: any, res: any): boolean {
    const { log, errorCodes } = this.deps;
    log.debug("Entering VcStatus.historical().");
    if (req.query && req.query.time !== undefined) {
      errorCodes.mark(res, 'STS-VC-0077');
      res.status(HttpStatus.NOT_IMPLEMENTED).type('text/plain')
        .send('This issuer keeps no ' +
        'historical status lists (draft-ietf-oauth-status-list section ' +
        '8.4).\n');
      log.debug("Leaving VcStatus.historical(). Refused.");
      return true;
    }
    log.debug("Leaving VcStatus.historical().");
    return false;
  }

  // Which form of a Bitstring Status List credential an `Accept` asks for:
  // 'jwt', or the JSON-LD media type to answer with. The JWT, the form this
  // list has always had, unless the header names a JSON form and does not
  // name the JWT first. `application/vc` (VCDM 2.0 section 6.3) is answered
  // as itself; `application/ld+json` and `application/json` as
  // `application/ld+json`.
  /**
   * Says which form of a Bitstring Status List credential an `Accept` asks for:
   * `jwt` unless it names a JSON form first.
   *
   * @param accept - the `Accept` header
   * @returns `jwt`, or the JSON-LD media type to answer with
   */
  bitstringFormFor(accept: unknown): string {
    const { log } = this.deps;
    log.debug("Entering VcStatus.bitstringFormFor().");
    const header = String(accept || '').toLowerCase();
    const at = function (type: string): number {
      const i = header.split(',').map(function (one) {
        return one.split(';')[0].trim();
      }).indexOf(type);
      return i < 0 ? Infinity : i;
    };
    const jwt = at(VC_JWT_TYPE);
    const vc = at('application/vc');
    const ld = Math.min(at('application/vc+ld+json'),
                        at('application/ld+json'), at('application/json'));
    let form = 'jwt';
    if (Math.min(vc, ld) < jwt) {
      form = vc <= ld ? 'application/vc' : 'application/ld+json';
    }
    log.debug("Leaving VcStatus.bitstringFormFor(). " + form);
    return form;
  }

  /**
   * Registers the status list routes: the Token Status List, the aggregation
   * and the Bitstring Status List credentials.
   *
   * Called by `common/protocol_stack.ts`, ahead of the issuer.
   *
   * @param app - the shared express application
   */
  registerRoutes(app: RouteApp): void {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering VcStatus.registerRoutes().");
    app.get(TSL_PATH, function (req, res) {
      log.debug('Entering GET ' + TSL_PATH + '.');
      if (self.historical(req, res)) {
        log.debug('Leaving GET ' + TSL_PATH + '. Historical.');
        return;
      }
      const accept = String(req.headers.accept || '');
      const cwt = accept.indexOf(CWT_TYPE) >= 0 &&
        (accept.indexOf(JWT_TYPE) < 0 ||
         accept.indexOf(CWT_TYPE) < accept.indexOf(JWT_TYPE));
      const work = cwt ? self.tslCwt(req) : self.tslJwt(req);
      work.then(function (token: any) {
        res.status(HttpStatus.OK).set('Content-Type', cwt ? CWT_TYPE : JWT_TYPE)
          .set('Cache-Control', 'max-age=' + self.ttlSeconds())
          .set('Vary', 'Accept')
          .send(token);
        log.debug('Leaving GET ' + TSL_PATH + '.');
      }).catch(function (e: any) {
        log.debug("Caught in VcStatus.registerRoutes(): " +
                  ((e && e.message) || e));
        self.failed(res, e);
      });
    });
    app.get(MDOC_TSL_PATH, function (req, res) {
      log.debug('Entering GET ' + MDOC_TSL_PATH + '.');
      if (self.historical(req, res)) {
        log.debug('Leaving GET ' + MDOC_TSL_PATH + '. Historical.');
        return;
      }
      self.tslMdocCwt(req).then(function (token: any) {
        res.status(HttpStatus.OK).set('Content-Type', CWT_TYPE)
          .set('Cache-Control', 'max-age=' + self.ttlSeconds())
          .set('Vary', 'Accept')
          .send(token);
        log.debug('Leaving GET ' + MDOC_TSL_PATH + '.');
      }).catch(function (e: any) {
        log.debug("Caught in VcStatus.registerRoutes(): " +
                  ((e && e.message) || e));
        self.failed(res, e);
      });
    });
    app.get(AGGREGATION_PATH, function (req, res) {
      log.debug('Entering GET ' + AGGREGATION_PATH + '.');
      res.status(HttpStatus.OK).type('application/json')
        .set('Cache-Control', 'max-age=' + self.ttlSeconds())
        .send(JSON.stringify({
          status_lists: [self.tslUri(self.deps.baseUrlOf(req))] }));
      log.debug('Leaving GET ' + AGGREGATION_PATH + '.');
    });
    app.get(BITSTRING_PATH + '/:purpose', function (req, res) {
      log.debug('Entering GET ' + BITSTRING_PATH + '/:purpose.');
      const purpose = String(req.params.purpose || '');
      if (PURPOSES.indexOf(purpose) < 0) {
        self.deps.errorCodes.mark(res, 'STS-VC-0078');
        res.status(HttpStatus.NOT_FOUND).type('text/plain')
          .send('This issuer publishes ' +
          'Bitstring Status Lists for ' + PURPOSES.join(' and ') + '.\n');
        log.debug('Leaving GET ' + BITSTRING_PATH + '/:purpose. Unknown.');
        return;
      }
      // #197: JSON-LD for a client that asks for it and not for the JWT.
      const form = self.bitstringFormFor(req.headers.accept);
      const work: Promise<any> = form === 'jwt'
        ? self.bitstringJwt(req, purpose)
        : self.bitstringLdp(req, purpose);
      work.then(function (body: any) {
        res.status(HttpStatus.OK)
          .set('Content-Type', form === 'jwt' ? VC_JWT_TYPE : form)
          .set('Cache-Control', 'max-age=' + self.ttlSeconds())
          .set('Vary', 'Accept')
          .send(form === 'jwt' ? body : JSON.stringify(body, null, 2));
        log.debug('Leaving GET ' + BITSTRING_PATH + '/:purpose.');
      }).catch(function (e: any) {
        log.debug("Caught in VcStatus.registerRoutes(): " +
                  ((e && e.message) || e));
        self.failed(res, e);
      });
    });
    log.debug("Leaving VcStatus.registerRoutes().");
  }
}

const slot = new InstanceSlot<VcStatus>(
  'oid4vc/vc_status',
  () => new VcStatus(VcStatus.defaultDeps()),
  null,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * The status of every credential this issuer mints: Token Status Lists and
 * Bitstring Status Lists, and the Verifier's check.
 *
 * @namespace
 */
export = {
  VcStatus: VcStatus,
  /**
   * Installs the instance the composition root built (#50, R2).
   *
   * @param instance - the instance the facades forward to
   */
  installInstance: (instance: VcStatus): void => slot.install(instance),
  /**
   * Says where the installed instance came from: `root`, `default`, or `none`.
   *
   * @returns the origin label
   */
  instanceOrigin: (): string => slot.origin(),
  registerRoutes: slot.forward('registerRoutes'),
  bitstringLdp: slot.forward('bitstringLdp'),
  bitstringFormFor: slot.forward('bitstringFormFor'),
  LIST_SIZE: LIST_SIZE,
  TSL_PATH: TSL_PATH,
  MDOC_TSL_PATH: MDOC_TSL_PATH,
  AGGREGATION_PATH: AGGREGATION_PATH,
  BITSTRING_PATH: BITSTRING_PATH,
  VALID: VALID,
  INVALID: INVALID,
  SUSPENDED: SUSPENDED,
  STATUS_NAMES: STATUS_NAMES,
  JWT_TYPE: JWT_TYPE,
  CWT_TYPE: CWT_TYPE,
  VC_JWT_TYPE: VC_JWT_TYPE,
  signerAsync: slot.forward('signerAsync'),
  allocate: slot.forward('allocate'),
  attach: slot.forward('attach'),
  statusOf: slot.forward('statusOf'),
  setStatus: slot.forward('setStatus'),
  changeStatus: slot.forward('changeStatus'),
  mergeEntries: VcStatus.mergeEntries,
  changeOf: slot.forward('changeOf'),
  rows: slot.forward('rows'),
  summary: slot.forward('summary'),
  counts: slot.forward('counts'),
  newestRows: slot.forward('newestRows'),
  tslUri: slot.forward('tslUri'),
  tslMdocUri: slot.forward('tslMdocUri'),
  tslMdocCwt: slot.forward('tslMdocCwt'),
  bitstringUri: slot.forward('bitstringUri'),
  checkPresented: slot.forward('checkPresented'),
  forgetFetched: slot.forward('forgetFetched'),
  cwtRefusal: slot.forward('cwtRefusal'),
  cwtAlgorithmsAccepted: slot.forward('cwtAlgorithmsAccepted')
};
