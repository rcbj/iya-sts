// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: vc_issuer.ts
//
// ===========================================================================
// OpenID for Verifiable Credential Issuance (OID4VCI) — mock Credential Issuer
//
// The bare minimum needed to drive the debugger's SD-JWT VC issuance workflow
// end to end:
//
//   GET  /.well-known/openid-credential-issuer   Credential Issuer Metadata
//   GET  /.well-known/jwt-vc-issuer              JWT VC Issuer Metadata (the
//                                                SD-JWT VC key-resolution
//                                                document: issuer + jwks_uri)
//   POST /oid4vci/nonce                          a fresh c_nonce
//   POST /oid4vci/credential                     the Credential Request; returns
//                                                an SD-JWT VC built per RFC 9901
//
// This is a TEST issuer. It checks that a request carries SOME bearer token but
// cannot validate one issued by the separate authorization server (Keycloak in
// the test suite), so it does not try; what it DOES check properly is the
// wallet's proof of possession, because that is the part the debugger produces
// and therefore the part worth verifying.
//
// The authorization server the metadata advertises is configurable
// (OID4VCI_AUTHORIZATION_SERVER), so the document can point the wallet at the
// real IdP while the credential endpoint stays here.
// ===========================================================================
//
// What lives NEXT DOOR rather than here, and why: the credential configurations
// (vc_configs.ts, read by the authorization server too), the Credential Offer
// and its pre-authorized codes (vc_offers.ts, redeemed at the token endpoint),
// and the issuer's DID documents (vc_did.ts). This module is the part that
// MINTS: the metadata, the nonce, the proof check, the three credential
// builders, the Credential Request in both its plain and encrypted forms,
// deferred issuance and the notification endpoint.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape: `VcIssuer` takes everything it reads through its constructor, as
// `VcIssuerDeps` — the helpers, the crypto module, config, the admin
// register, the three sibling modules' members (under the names this file
// always destructured them by), the cluster claim, and the three stores. The
// stores are still declared at module scope with `realms.map()`, because a
// store becomes per realm at its declaration. `oauth2.js` is still required
// LAZILY, through `VcIssuer.loadOauth2()`, for the cycle the note
// at `sendVciMetadata()` names.
//
// The routes are registered by `registerRoutes(app)`, in the order they
// always had. Since #50's R1 loading the module does not call it: the module
// exports it, and `common/protocol_stack.ts` calls it at
// the point in the route order where requiring this module used to register
// the routes — so `capabilities.provide()`, still run at require time, now
// runs BEFORE the routes are registered rather than after. Since #50's R2
// that root also BUILDS the instance; the module's old exports are FACADES
// forwarding to it, for the unconverted modules and tests that require it,
// and a process without the root builds a default at load. `VcIssuer` is
// exported beside them.
// ---------------------------------------------------------------------------

// TRUST REALMS: the stores below are partitioned by realm. It requires
// config.js and error_codes.js and nothing else here, so it cannot join a
// cycle and it registers no route, so its position is not a position at all.
import realms = require('../common/realms');
// Required, as it always was, although nothing here signs with it directly
// any more; the require keeps the load order of this module unchanged.
// One signer, one verifier and one JWE for the whole service since 2026-08-27.
import stsCrypto = require('../common/crypto');
import ClosedSets = require('../common/closed_sets');
import app = require('../common/app');
import config = require('../common/config');
import helpers = require('../common/helpers');
import HttpStatus = require('../common/http_status');
// THE BBS SUITE, THIS SERVICE'S OWN SINCE #663, REQUIRED AT FIRST USE
// (#348): it requires `jsonld` at its top, and together they are resident
// memory in every request worker that never issues or verifies a BBS
// credential. `common/lazy_module.ts` argues it; `common/helpers.js` defers
// the same file by hand.
type Bbs2023 = typeof import('../common/crypto_impl/bbs2023.js');
const bbs2023: Bbs2023 = stsCrypto.bbs;
import InstanceSlot = require('../common/instance_slot');
import dpop = require('../oauth-oidc/dpop');
import mode = require('../common/mode');
// The error codes (common/error_codes.js). A LEAF that requires nothing; a code
// is marked on the response object and never put in an error_description.
import errorCodes = require('../common/error_codes');
import cacheRegistry = require('../common/cache_registry');
// THE PATH RULES (#201): a key attestation's `x5c` leaf is held to them
// through the one synchronous issuer door. A leaf library that requires
// nothing here.
import CertificateTrust = require('../common/certificate_trust');
import pki = require('../common/pki');
// The register the admin console counts credentials in. The three builders
// below sign with jsonwebtoken (or with BBS) directly rather than through
// helpers.signJwt(), so they are not counted by the recorder that catches every
// OAuth token — buildCredentialFor(), which all three go through, says so
// instead.
import stats = require('../common/admin_stats');
import vcConfigs = require('./vc_configs');
// Which JWS algorithms are offered, signed with and accepted, and the wallet
// compatibility mode (#657).
import VcAlgorithms = require('./vc_algorithms');
import vcDid = require('./vc_did');
// WHICH claims a credential carries, and what each one's value is. A library
// like dpop.js — it registers nothing, so its place in the require order does
// not matter — and it is the single list both the metadata below and the three
// builders read, so an issuer that advertises one claim set and mints another
// is not a state this file can reach. /admin/vc is what changes it.
import vcClaims = require('./vc_claims');
import vcOffers = require('./vc_offers');
// THE REGISTER OF CREDENTIALS ISSUED FOR A DIRECTORY ENTRY (2026-09-17, #38):
// what `/authn/wallet` reads to decide whom a presentation signs in. A
// LIBRARY (rule 3) requiring only `common/` leaves, so this require closes no
// cycle and moves no route. See `rememberIssued()` below.
import vcIssued = require('./vc_issued');
// THE STATUS LISTS (#38's follow-ups): every credential carries a reference
// into them, and they sign with the key a credential is signed with. A
// library and route module requiring only `common/` libraries, its codec and
// the outbound fetcher, none of which requires this file.
import vcStatus = require('./vc_status');
// THE HOLDER'S DATA INTEGRITY PROOF (#38's follow-ups): the did:jwk an ldp_vc
// names its holder by, and which key types a proof can be made with. A pure
// library over `common/` leaves.
import vcDataIntegrity = require('./vc_data_integrity');
// bbs-2023, the W3C cryptosuite every ldp_vc is secured with (#1878).
import vcBbs = require('./vc_bbs');
// DID RESOLUTION (#199) for a proof whose `kid` names a did:jwk or did:key
// (#693 phase 2b): the DID document, so the method is checked against its
// `authentication`. A pure library over `vc_data_integrity` and `vc_did`,
// both already required here.
import vcDidResolver = require('./vc_did_resolver');
// THE CLUSTER CLAIM (2026-09-14, #46): the atomic "once" a c_nonce is spent
// through — see spendProofNonces(). A LIBRARY that registers no route and
// requires persistence lazily, so it moves no route and closes no cycle.
import clusterClaims = require('../cluster/cluster_claims');
import capabilities = require('../cluster/cluster_capabilities');
import truststores = require('../common/truststores');

// THE HOLDER KEYS AN ldp_vc MAY BE BOUND TO (#38's follow-ups): the JOSE
// algorithms whose keys a Data Integrity cryptosuite `vc_data_integrity.ts`
// verifies can prove at presentation — P-256 and P-384 (ecdsa-jcs-2019),
// Ed25519 (eddsa-jcs-2022) and ML-DSA-44 (mldsa44-jcs-2024, the one
// quantum-resistant JCS suite the W3C draft defines). A key of any other kind
// would be bound to a credential it could never present.
const LDP_HOLDER_ALGS = ['ES256', 'ES384', 'EdDSA', 'ML-DSA-44'];

// THE ALGORITHMS A KEY ATTESTATION MAY BE SIGNED WITH: every asymmetric classical
// one, and a post-quantum one only where a configured attester's certificate
// holds such a key (`attestationAlgs()`, #1368), so a realm with none advertises
// exactly what it always did. A post-quantum signer's key comes out of its
// certificate as an AKP JWK, since node reads no composite key into a KeyObject.
const ATTESTATION_ALGS = stsCrypto.JWS_ASYMMETRIC_ALGS.filter(function (alg) {
  return stsCrypto.JWS_ALGS[alg].family !== 'pq';
});

// The express application's route-adding surface, as `registerRoutes()`
// uses it.
type RouteApp = Pick<typeof app, 'get' | 'post'>;

// What an issuer needs from the rest of the service. The names are the ones
// this file has always used for them, so the method bodies read as before.
interface VcIssuerDeps {
  log: typeof helpers.log;
  logArtifact: typeof helpers.logArtifact;
  STS: typeof helpers.STS;
  baseUrlOf: typeof helpers.baseUrlOf;
  b64u: typeof helpers.b64u;
  jsonFromB64u: typeof helpers.jsonFromB64u;
  randomId: typeof helpers.randomId;
  bbsKeyPair: typeof helpers.bbsKeyPair;
  bbsGenerations: typeof helpers.bbsGenerations;
  bbsKidOf: typeof helpers.bbsKidOf;
  vciError: typeof helpers.vciError;
  signingKeyFor: typeof helpers.signingKeyFor;
  requestEncryptionKeyFor: typeof helpers.requestEncryptionKeyFor;
  retiredEncryptionKeysFor: typeof helpers.retiredEncryptionKeysFor;
  certificateHeaderFor: typeof helpers.certificateHeaderFor;
  certificateHeaderForAsync: typeof helpers.certificateHeaderForAsync;
  publishedKidFor: typeof helpers.publishedKidFor;
  stsCrypto: typeof stsCrypto;
  config: typeof config;
  bbs2023: typeof bbs2023;
  vcBbs: typeof vcBbs;
  dpop: typeof dpop;
  mode: typeof mode;
  errorCodes: typeof errorCodes;
  stats: typeof stats;
  vciAuthorizationServer: typeof vcConfigs.vciAuthorizationServer;
  vciBatchSize: typeof vcConfigs.vciBatchSize;
  VCI_CONFIGS: typeof vcConfigs.VCI_CONFIGS;
  VCI_CONFIG_ID: typeof vcConfigs.VCI_CONFIG_ID;
  VCI_JWT_CONFIG_ID: typeof vcConfigs.VCI_JWT_CONFIG_ID;
  VCI_JWT_SCOPE: typeof vcConfigs.VCI_JWT_SCOPE;
  VCI_JWT_TYPES: typeof vcConfigs.VCI_JWT_TYPES;
  VCI_LDP_CONFIG_ID: typeof vcConfigs.VCI_LDP_CONFIG_ID;
  VCI_LDP_SCOPE: typeof vcConfigs.VCI_LDP_SCOPE;
  VCI_SCOPE: typeof vcConfigs.VCI_SCOPE;
  VCI_VCT: typeof vcConfigs.VCI_VCT;
  VC_CONTEXT: typeof vcConfigs.VC_CONTEXT;
  configIdOfIdentifier: typeof vcConfigs.configIdOfIdentifier;
  vciConfigIds: typeof vcConfigs.vciConfigIds;
  vciFormatOf: typeof vcConfigs.vciFormatOf;
  vciUsesIssuerDid: typeof vcConfigs.vciUsesIssuerDid;
  vciSigningAlgsFor: typeof vcConfigs.vciSigningAlgsFor;
  vciHolderBindingOf: typeof vcConfigs.vciHolderBindingOf;
  issuerDidFor: typeof vcDid.issuerDidFor;
  stsDid: typeof vcDid.stsDid;
  vcClaims: typeof vcClaims;
  vcIssued: typeof vcIssued;
  vcStatus: typeof vcStatus;
  vcDataIntegrity: typeof vcDataIntegrity;
  vcDidResolver: typeof vcDidResolver;
  // THE PERSON'S PROVED DIDS, AND WHO HOLDS ONE (#693 phase 2b), from
  // `siop.ts`; whom a `urn:uuid:` subject names, from `helpers.js`; and
  // whether that account is disabled, from `common/account_state.ts` —
  // reached LAZILY, as `siop.ts` reaches the audit log: the account state
  // loads the audit log and the persistence layer behind it.
  provenSubjectsOf: (username: string) => any[];
  enrolledSubjectsOf: (username: string) => any[] | null;
  // A did:web THIS REALM PUBLISHES FOR A PERSON (#1291), from
  // `person_did.ts`: the key a `<did>#<key>` names in the current version,
  // with the versioned DID URL a credential names (`{ jwk, kid, did }`),
  // `{ error }` where it names none, or null for a DID this realm does not
  // publish — and whether the realm publishes them now.
  hostedProofKey: (kid: string) => any;
  personPublishing: () => boolean;
  selfIssuedOwnerOf: (subject: string) => string;
  nameForSubject: (subject: string) => string;
  accountDisabled: (username: string) => boolean;
  deferredIntervalS: typeof vcOffers.deferredIntervalS;
  deferredReadyMs: typeof vcOffers.deferredReadyMs;
  deferredAccessTokens: typeof vcOffers.deferredAccessTokens;
  tokenSigningAlg: typeof vcOffers.tokenSigningAlg;
  deferredTransactions: typeof vcOffers.deferredTransactions;
  offerTtlMs: typeof vcOffers.offerTtlMs;
  clusterClaims: typeof clusterClaims;
  // The three stores declared below.
  vciNonces: typeof vciNonces;
  notificationIds: typeof notificationIds;
  lastCredentialRequestStore: typeof lastCredentialRequestStore;
  // `oauth2.js` itself, for its published-document signer. LAZY: see
  // `sendVciMetadata()`.
  loadOauth2: () => { signPublishedDocument: (...args: any[]) => any;
                      signPublishedDocumentAsync:
                        (...args: any[]) => Promise<any> };
}

// The configuration has no declared field list at these readers.
interface UntypedConfiguration {
  type?: unknown;
  vct?: unknown;
  types?: unknown;
  agentDn?: unknown;
  agentId?: unknown;
  agent?: unknown;
}

// c_nonce values this issuer has handed out and not yet seen used. A nonce is
// single-use (RFC-conformant behaviour, and it makes replay visible in a test).
// PER TRUST REALM. `realms.map()` is a Map that holds a separate one for each
// realm and hands out the ambient realm's — so every reader below is
// unchanged and every one of them is now realm-correct. In the default realm,
// and in a service with no realms defined, there is exactly one partition and
// this behaves as the plain Map it replaced. See common/realms.js.
//
// **KEYED BY THE NONCE'S DIGEST, NEVER THE NONCE (#614)** —
// `VcIssuer.nonceKey()`, at the endpoint that mints one and at every proof
// that quotes one. A c_nonce is a value this issuer only ever looks up and
// spends, and the store is journalled and replicated into every process, so
// it holds `crypto.credentialDigest()` of it. The cluster claim it is spent
// through hashes its own value (`cluster/cluster_claims.js`), so that is
// handed the nonce as it arrived. A row from before #614 is under the raw
// nonce, is never found, and expires on its value.
/**
 * The digests of the `c_nonce` values this issuer has handed out and not yet
 * seen used, per trust realm, each to its expiry; each is single-use.
 */
const vciNonces = realms.map({ persist: 'vc_issuer.vciNonces', retain: 'age',
                               // #1590 P2: issued and spent, never undone.
                               independent: 'a c_nonce stands once issued ' +
                                 'and is spent when a proof quotes it',
                               // #333: the value IS the expiry, ms.
                               expiresAt: realms.expiryField(null, 1) });

// `oid4vci.cNonceTtlS` since 2026-09-12; the constant is its default and keeps
// its exported name.
import Oid4vcProperties = require('./properties');
const VCI_NONCE_TTL_MS = Oid4vcProperties.VCI_NONCE_TTL_MS;

// Described to `/admin/caches` (#74, rule 3ap). The value IS the expiry, in
// milliseconds.
const vciNoncesCount = cacheRegistry.register({
  name: 'oid4vci.nonces',
  title: 'OID4VCI nonces',
  description: 'The c_nonce values handed to wallets, so a credential ' +
    'request\'s proof names one this issuer issued, and uses it once.',
  owner: 'oid4vc/vc_issuer.ts',
  scope: 'realm',
  kind: 'replay',
  persisted: true,
  hitMeaning: 'a nonce this issuer handed out, so the proof was checked',
  settings: ['oid4vci.cNonceTtlS', 'oid4vci.cNonceCacheSize'],
  maxEntries: function (): number {
    return Number(config.value('oid4vci.cNonceCacheSize'));
  },
  bound: 'Enforced: oid4vci.cNonceCacheSize per realm; the oldest nonce is ' +
    'dropped, and a proof quoting it is answered invalid_nonce.',
  lifetime: function (): string {
    return 'oid4vci.cNonceTtlS after it was issued, or when it is used.';
  },
  // What the nonce endpoint drops before it issues one (#49 P5).
  eject: cacheRegistry.realmMapEjector(realms, vciNonces,
    function (expires: unknown, nonce: unknown, now: number): boolean {
      return Number(expires) < now;
    }),
  entries: function (): unknown[] {
    return cacheRegistry.realmMapRows(realms, vciNonces,
      function (expires: unknown, nonce: unknown): object {
        return { key: cacheRegistry.digestKey(nonce),
                 validUntil: Number(expires) };
      });
  }
});

// THE CONTENT ENCRYPTION VALUES A DIRECTION ADVERTISES AND ACCEPTS: the
// setting, intersected with what `common/crypto.js` implements here. A value
// the operator names that is not implemented is WARNED about and dropped
// rather than advertised, and a setting that intersects to nothing falls back
// to the implemented list with an error — an issuer that accepts no `enc` at
// all would refuse every encrypted request while its metadata said nothing
// about why.
const IMPLEMENTED_ENC_VALUES = ['A128GCM', 'A256GCM'];

// How long a spent c_nonce's claim outlives the nonce: see
// spendProofNonces().
const CLAIM_SKEW_MS = Oid4vcProperties.CLAIM_SKEW_MS;
const DAY_MS = Oid4vcProperties.DAY_MS;
const STATUS_SIGNING_SKEW_MS = Oid4vcProperties.STATUS_SIGNING_SKEW_MS;

// ---------------------------------------------------------------------------
// Notification ids (OID4VCI section 11).
//
// The issuer returns one per Credential Response so the wallet can report what
// it did with the credential. Remembering them is what lets the notification
// endpoint tell a real id from an invented one — and section 11.3 defines
// invalid_notification_id precisely so that distinction is made.
// ---------------------------------------------------------------------------
// PER TRUST REALM. `realms.map()` is a Map that holds a separate one for each
// realm and hands out the ambient realm's — so every reader below is
// unchanged and every one of them is now realm-correct. In the default realm,
// and in a service with no realms defined, there is exactly one partition and
// this behaves as the plain Map it replaced. See common/realms.js.
// id -> { expires, event, description, notifiedAt }
//
// THE ID STAYS WHOLE AND THE ACCESS TOKEN IS GONE (#614). The row carried the
// access token the credential was issued on, whole, and nothing ever read it
// back: the notification endpoint checks the token the WALLET presents, and
// the row is found by the id. A `notification_id` is an identifier — like a
// `jti` it names one issuance and authorizes nothing but reporting what the
// wallet did with it, behind a token this issuer signed — so it keys the row
// as it is, and `GET /admin-api/oid4vci/notifications?id=` finds it by the
// same value.
const notificationIds = realms.map({ persist: 'vc_issuer.notificationIds',
                                     // #333: its `expires`, ms.
                                     expiresAt: realms.expiryField('expires',
                                                                   1) });

// ---------------------------------------------------------------------------
// Credential Response encryption (OID4VCI section 10).
//
// The wallet supplies the key and the content encryption algorithm, and gets a
// JWE back instead of JSON. Only what the metadata advertises is accepted —
// advertising an algorithm this then refuses would make the metadata a lie.
// ---------------------------------------------------------------------------
const VCI_ENC_ALG = 'RSA-OAEP-256';
// And ECDH-ES to an EC key (#187): the algorithm HAIP 1.0 asks for
// wherever it names one (section 5, OpenID4VP) and the one the OpenID
// conformance suite's HAIP issuer plan sends a P-256 key for. RSA-OAEP-256
// stays for an RSA key; each is taken only with the key type it fits.
//
// AND THE ML-KEM AND HPKE KEY ENCRYPTION ALGS (#82): a wallet whose
// `credential_response_encryption.jwk` names one of them in its `alg` gets
// the Credential Response encrypted with post-quantum or PQ/T hybrid key
// establishment — ML-KEM-768 for pqc-kem-05, HPKE-10-KE for X-Wing. Not
// HPKE Integrated Encryption: section 10 requires an `enc` and that mode
// has none.
const VCI_KEM_ALGS = stsCrypto.JWE_MLKEM_ALGS.concat(
  stsCrypto.JWE_HPKE_ALGS.filter(function (alg) {
    return !stsCrypto.isIntegratedJweAlg(alg);
  }));
const VCI_ENC_ALGS = [VCI_ENC_ALG, 'ECDH-ES'].concat(VCI_KEM_ALGS);
const VCI_ENC_CURVES = ['P-256', 'P-384', 'P-521'];

// The implemented list, kept under its old name. What is ADVERTISED and
// ACCEPTED is `responseEncValues()` — `oid4vci.responseEncryptionEncValues`
// narrowed to this — since 2026-09-12.
const VCI_ENC_VALUES = IMPLEMENTED_ENC_VALUES;

// ---------------------------------------------------------------------------
// Credential REQUEST encryption (OID4VCI section 10), the other direction.
//
// The response side is the wallet's key travelling in the request. This side is
// the reverse and the asymmetry is the whole reason it needs its own code: the
// ISSUER publishes the key, in credential_request_encryption.jwks, and the
// wallet encrypts to it. Two consequences fall out of section 10 that the
// response side does not have:
//
//   * there is no alg_values_supported for requests. "The `alg` parameter MUST
//     be present [in the JWK]. The JWE `alg` algorithm used MUST be equal to
//     the `alg` value of the chosen JWK" — so the algorithm is a property of
//     the key, not a separate list, and this key therefore carries alg itself;
//   * "Each JWK in the set MUST have a kid (Key ID) parameter that uniquely
//     identifies the key", and a JWE encrypted to a key with a kid MUST repeat
//     it in the JWE header. That is what lets an issuer rotate keys, so the kid
//     is checked on the way in rather than ignored.
//
// The key lives and dies exactly as the signing key does — it is a member of
// the same per-realm key set since 2026-09-12, so it is regenerated per start
// in development and read back from the store in product — and its kid is
// derived from the key material for the same reason: two instances must not
// claim the same kid over different keys, or "decryption failed" looks like a
// corrupt request instead of the wrong issuer.
// ---------------------------------------------------------------------------
// The implemented list, kept under its old name; `requestEncValues()` is what
// is advertised and accepted (`oid4vci.requestEncryptionEncValues`).
const VCI_REQUEST_ENC_VALUES = IMPLEMENTED_ENC_VALUES;

// How the most recent Credential Request actually arrived, readable at
// `GET /admin-api/oid4vci/last-request` (Admin Read, #594; until then the
// non-spec, development-only GET /oid4vci/last_request).
//
// This exists because a wallet's claim to have encrypted something is not
// observable from the wallet. A pane that assembles a perfect JWE, displays it,
// and then posts the plaintext anyway satisfies every client-side assertion —
// and while encryption_required is false the issuer accepts that JSON and
// issues, so even the end-to-end result looks right. Only the issuer knows what
// it received. A mutation test proved the point: dropping the ciphertext at the
// point of sending went completely undetected until this existed.
//
// **PER TRUST REALM SINCE 2026-09-12.** It was one `let` for the process, so
// `/realm/acme/oid4vci/last_request` answered with however the DEFAULT realm's
// last request had arrived — including the `kid` of a key acme does not hold —
// and a wallet under test in one realm could be told it had encrypted by a
// request made in another. It was `realms.keyed()` rather than `realms.obj()`
// because the record is REPLACED whole on every request rather than edited, and
// a holder object was the honest shape for that. ~~In memory and not persisted:
// it describes one request as seen by one process~~ — **PERSISTED SINCE
// 2026-09-14 (#46)**, and the struck sentence is why: behind a balancer the
// wallet's Credential Request is answered by one node and its read-back of
// `/oid4vci/last_request` by another, which answered `seen: false` or an
// older request, so a wallet that DID encrypt was told it had not — the one
// question this endpoint exists to answer truthfully. It is now a
// `realms.map()` with one key, `LAST_REQUEST_KEY`, the record still replaced
// whole (so it owes no `touch()`), and "last" means the last one the SERVICE
// saw, which is what a wallet under test is asking. The record names a media
// type, a kid, an alg and an enc and never the request itself.
const LAST_REQUEST_KEY = 'last';

// `independent` (#1590): every credential request of the realm writes the one
// row, and it is what was asked, whatever became of the request.
const lastCredentialRequestStore = realms.map({
  persist: 'vc_issuer.lastCredentialRequest', retain: 'age',
  independent: 'the last request is the last one asked' });

// The three events the Notification Endpoint accepts (OID4VCI section 11).
const NOTIFICATION_EVENTS = ['credential_accepted', 'credential_failure',
                             'credential_deleted'];

// Agent and delegation credentials (#3028, section 20). The type names
// are exact: a longer name that merely contains one of them is not one.
// The sentences are the ones agent_delegations.ts and agent_projection.ts
// already use for a party that was not named and for an empty
// relationship. They are copied because those modules do not export
// them. A credential of either type confers no authority.
const AGENT_CREDENTIAL = 'AgentCredential';
const DELEGATION_CREDENTIAL = 'DelegationCredential';
const AGENT_PARTY_CODE = 'STS-AGENT-0081';
const AGENT_RELATIONSHIP_CODE = 'STS-AGENT-0106';
const AGENT_NAME_SENTENCE =
  'Name the delegator, the delegate, and the sponsor.';
const AGENT_PARTY_SENTENCE =
  'That party is not a person, a group, an application, or an agent.';
const AGENT_EMPTY_SENTENCE =
  'The intersection of the request and the relationship is empty.';
const AGENT_UUID =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * The OpenID4VCI credential issuer: its metadata, the nonce, credential,
 * deferred and notification endpoints, proof and key attestation checks,
 * request and response encryption, and the three credential formats
 * (`dc+sd-jwt`, `jwt_vc_json` and `ldp_vc`).
 */
class VcIssuer {
  /**
   * The default lifetime of a `c_nonce`, in milliseconds
   * (`oid4vci.cNonceTtlS`).
   */
  static readonly VCI_NONCE_TTL_MS = VCI_NONCE_TTL_MS;
  /**
   * The content encryption algorithms implemented for request and response
   * encryption: `A128GCM` and `A256GCM`.
   */
  static readonly IMPLEMENTED_ENC_VALUES = IMPLEMENTED_ENC_VALUES;
  /**
   * The key management algorithm a response is encrypted to an RSA key with,
   * `RSA-OAEP-256`.
   */
  static readonly VCI_ENC_ALG = VCI_ENC_ALG;
  /**
   * The implemented response `enc` values; what is advertised is the setting
   * narrowed to these.
   */
  static readonly VCI_ENC_VALUES = VCI_ENC_VALUES;
  /**
   * The implemented request `enc` values; what is advertised is the setting
   * narrowed to these.
   */
  static readonly VCI_REQUEST_ENC_VALUES = VCI_REQUEST_ENC_VALUES;
  /**
   * The events the Notification Endpoint accepts (OpenID4VCI section 11).
   */
  static readonly NOTIFICATION_EVENTS = NOTIFICATION_EVENTS;

  /**
   * Builds the issuer from the modules and stores it reads.
   *
   * @param deps - the modules the composition root passes
   */
  constructor(private readonly deps: VcIssuerDeps) {
    deps.log.debug("Entering VcIssuer.constructor().");
    deps.log.debug("Leaving VcIssuer.constructor().");
  }

  // What the composition root passes, from the real modules — what
  // loading this module passed before #50's R2.
  /**
   * Returns the dependencies built from the real modules.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): VcIssuerDeps {
    helpers.log.debug("Entering VcIssuer.defaultDeps().");
    helpers.log.debug("Leaving VcIssuer.defaultDeps().");
    return {
      log: helpers.log,
      logArtifact: helpers.logArtifact,
      STS: helpers.STS,
      baseUrlOf: helpers.baseUrlOf,
      b64u: helpers.b64u,
      jsonFromB64u: helpers.jsonFromB64u,
      randomId: helpers.randomId,
      bbsKeyPair: helpers.bbsKeyPair,
      bbsGenerations: helpers.bbsGenerations,
      bbsKidOf: helpers.bbsKidOf,
      vciError: helpers.vciError,
      signingKeyFor: helpers.signingKeyFor,
      requestEncryptionKeyFor: helpers.requestEncryptionKeyFor,
      retiredEncryptionKeysFor: helpers.retiredEncryptionKeysFor,
      certificateHeaderFor: helpers.certificateHeaderFor,
      certificateHeaderForAsync: helpers.certificateHeaderForAsync,
      publishedKidFor: helpers.publishedKidFor,
      stsCrypto: stsCrypto,
      config: config,
      bbs2023: bbs2023,
      vcBbs: vcBbs,
      dpop: dpop,
      mode: mode,
      errorCodes: errorCodes,
      stats: stats,
      vciAuthorizationServer: vcConfigs.vciAuthorizationServer,
      vciBatchSize: vcConfigs.vciBatchSize,
      VCI_CONFIGS: vcConfigs.VCI_CONFIGS,
      VCI_CONFIG_ID: vcConfigs.VCI_CONFIG_ID,
      VCI_JWT_CONFIG_ID: vcConfigs.VCI_JWT_CONFIG_ID,
      VCI_JWT_SCOPE: vcConfigs.VCI_JWT_SCOPE,
      VCI_JWT_TYPES: vcConfigs.VCI_JWT_TYPES,
      VCI_LDP_CONFIG_ID: vcConfigs.VCI_LDP_CONFIG_ID,
      VCI_LDP_SCOPE: vcConfigs.VCI_LDP_SCOPE,
      VCI_SCOPE: vcConfigs.VCI_SCOPE,
      VCI_VCT: vcConfigs.VCI_VCT,
      VC_CONTEXT: vcConfigs.VC_CONTEXT,
      configIdOfIdentifier: vcConfigs.configIdOfIdentifier,
      vciConfigIds: vcConfigs.vciConfigIds,
      vciFormatOf: vcConfigs.vciFormatOf,
      vciUsesIssuerDid: vcConfigs.vciUsesIssuerDid,
      vciSigningAlgsFor: vcConfigs.vciSigningAlgsFor,
      vciHolderBindingOf: vcConfigs.vciHolderBindingOf,
      issuerDidFor: vcDid.issuerDidFor,
      stsDid: vcDid.stsDid,
      vcClaims: vcClaims,
      vcIssued: vcIssued,
      vcStatus: vcStatus,
      vcDataIntegrity: vcDataIntegrity,
      vcDidResolver: vcDidResolver,
      provenSubjectsOf: function provenSubjectsOf(username: string): any[] {
        helpers.log.debug("Entering provenSubjectsOf().");
        helpers.log.debug("Leaving provenSubjectsOf().");
        return require('./siop').provenSubjectsOf(username);
      },
      // `person_did.ts` LAZILY, for `siop.ts`'s reason.
      hostedProofKey: function hostedProofKey(kid: string): any {
        helpers.log.debug("Entering hostedProofKey().");
        const personDid = require('./person_did');
        const key = personDid.keyOfDidUrl(kid, { current: true });
        helpers.log.debug("Leaving hostedProofKey().");
        return key && !key.error
          ? { jwk: key.jwk, did: key.did,
              kid: personDid.versionedKid(kid) } : key;
      },
      personPublishing: function personPublishing(): boolean {
        helpers.log.debug("Entering personPublishing().");
        helpers.log.debug("Leaving personPublishing().");
        return config.value('did.personPublishing') === true;
      },
      enrolledSubjectsOf: function enrolledSubjectsOf(username: string):
        any[] | null {
        helpers.log.debug("Entering enrolledSubjectsOf().");
        helpers.log.debug("Leaving enrolledSubjectsOf().");
        return require('./siop').list(username);
      },
      selfIssuedOwnerOf: function selfIssuedOwnerOf(subject: string): string {
        helpers.log.debug("Entering selfIssuedOwnerOf().");
        helpers.log.debug("Leaving selfIssuedOwnerOf().");
        return require('./siop').ownerOf(subject);
      },
      nameForSubject: helpers.nameForSubject,
      accountDisabled: function accountDisabled(username: string): boolean {
        helpers.log.debug("Entering accountDisabled().");
        helpers.log.debug("Leaving accountDisabled().");
        return require('../common/account_state').isDisabled(username);
      },
      deferredIntervalS: vcOffers.deferredIntervalS,
      deferredReadyMs: vcOffers.deferredReadyMs,
      deferredAccessTokens: vcOffers.deferredAccessTokens,
      tokenSigningAlg: vcOffers.tokenSigningAlg,
      deferredTransactions: vcOffers.deferredTransactions,
      offerTtlMs: vcOffers.offerTtlMs,
      clusterClaims: clusterClaims,
      vciNonces: vciNonces,
      notificationIds: notificationIds,
      lastCredentialRequestStore: lastCredentialRequestStore,
      loadOauth2: VcIssuer.loadOauth2
    };
  }

  // `oauth2.js`, required LAZILY at the moment its published-document signer
  // is called: it requires this module's siblings for their stores, and a
  // top-level require back would be a cycle (rule 2). The default the
  // composition root passes (`defaultDeps()`).
  /**
   * Requires `oauth2` lazily, when its published-document signer is called,
   * since a top-level require would close a cycle (rule 2).
   *
   * @returns the `oauth2` module
   */
  static loadOauth2() {
    helpers.log.debug("Entering VcIssuer.loadOauth2().");
    helpers.log.debug("Leaving VcIssuer.loadOauth2().");
    return require('../oauth-oidc/oauth2');
  }

  private cNonceTtlMs() {
    const { log, config } = this.deps;
    log.debug("Entering VcIssuer.cNonceTtlMs().");
    const seconds = Number(config.value('oid4vci.cNonceTtlS'));
    log.debug("Leaving VcIssuer.cNonceTtlMs().");
    return isFinite(seconds) && seconds > 0 ? Math.floor(seconds) * 1000 :
           VCI_NONCE_TTL_MS;
  }

  // ---------------------------------------------------------------------------
  // THE NUMBERS AND NAMES A CREDENTIAL IS BUILT WITH, AS SETTINGS (2026-09-12).
  //
  // Each was a literal at its call site — thirty days in three builders, RS256
  // in five places, a six-hundred-second proof window, the issuer's display
  // name — and each is now read per use from `config.js`, whose `dflt` is the
  // literal that was here. One function per value so a builder reads as what it
  // asks.
  // ---------------------------------------------------------------------------
  private credentialLifetimeSeconds() {
    const { log, config } = this.deps;
    log.debug("Entering VcIssuer.credentialLifetimeSeconds().");
    const seconds = Number(config.value('oid4vci.credentialLifetimeS'));
    log.debug("Leaving VcIssuer.credentialLifetimeSeconds().");
    return isFinite(seconds) && seconds > 0 ? Math.floor(seconds) :
           30 * 24 * 3600;
  }

  private proofIatWindowSeconds() {
    const { log, config } = this.deps;
    log.debug("Entering VcIssuer.proofIatWindowSeconds().");
    const seconds = Number(config.value('oid4vci.proofIatWindowS'));
    log.debug("Leaving VcIssuer.proofIatWindowSeconds().");
    return isFinite(seconds) && seconds > 0 ? Math.floor(seconds) : 600;
  }

  // THE ALGORITHM A JOSE CREDENTIAL IS SIGNED WITH, AND THE KEY THAT SIGNS IT.
  //
  // `oid4vci.credentialSigningAlgorithm` names one of the algorithms this realm
  // holds a key for — the RSA key, the curve keys and, since #38's
  // follow-ups, the post-quantum ones (ML-DSA, SLH-DSA and the composites) —
  // and `vc_status.ts`'s `signerAsync()` is the one answer to which key that
  // is: the status lists are signed with the same key as the credentials
  // they describe, so a verifier resolves one key per issuer. It is
  // asynchronous because a post-quantum key set is generated in the worker
  // pool and a post-quantum signature is made there; RS256 takes the exact
  // path it always took (`STS.privateKey`, `STS.kid`).
  //
  // `kid` is the INTERNAL name, which `certificateHeaderFor()` finds the key
  // by; `headerKid` is what the credential's header carries, which
  // `keys.kidFormat` decides (common/jose_kid.js).
  //
  // `chosen` (2026-10-16): the algorithm the credential's offer chose on
  // `/portal/wallet`, or '' for the configured one.
  //
  // `issuer` (#1880): the credential's `iss`, which the credential signer's
  // certificate is checked against (`common/credential_signer.js`).
  private credentialSignerAsync(chosen?: string, issuer?: string) {
    const { log, vcStatus } = this.deps;
    log.debug("Entering VcIssuer.credentialSignerAsync().");
    log.debug("Leaving VcIssuer.credentialSignerAsync().");
    return vcStatus.signerAsync(chosen || '', issuer || '');
  }

  private encValuesFrom(settingKey) {
    const { log, config, errorCodes } = this.deps;
    log.debug("Entering VcIssuer.encValuesFrom(). setting=" + settingKey);
    const named = [].concat(config.value(settingKey) || []);
    const usable = named.filter((one) => {
      return IMPLEMENTED_ENC_VALUES.indexOf(one) >= 0;
    });
    if (usable.length !== named.length) {
      log.warn(settingKey + ' names ' + named.filter((one) => {
        return IMPLEMENTED_ENC_VALUES.indexOf(one) < 0;
      }).join(', ') + ', which this issuer does not implement; only ' +
      IMPLEMENTED_ENC_VALUES.join(' and ') + ' can be advertised.');
    }
    if (!usable.length) {
      log.error(errorCodes.tag('STS-VC-0001') +
                settingKey + ' names no content encryption this issuer ' +
                             'implements, so ' +
                IMPLEMENTED_ENC_VALUES.join(' and ') + ' are used instead.');
      log.debug("Leaving VcIssuer.encValuesFrom(). Fell back to the " +
                "implemented list.");
      return IMPLEMENTED_ENC_VALUES.slice(0);
    }
    log.debug("Leaving VcIssuer.encValuesFrom(). " + usable.join(', '));
    return usable;
  }

  /**
   * Builds the Credential Issuer Metadata for the realm the request arrived on,
   * from the configurations and the claims selection.
   *
   * @param req - the request
   * @returns the metadata
   */
  vciMetadata(req) {
    const { log, baseUrlOf, stsCrypto, config, bbs2023, errorCodes,
            vciAuthorizationServer, vciBatchSize, VCI_CONFIGS,
            VCI_CONFIG_ID, VCI_JWT_CONFIG_ID, VCI_JWT_SCOPE, VCI_JWT_TYPES,
            VCI_LDP_CONFIG_ID, VCI_LDP_SCOPE, VCI_SCOPE, VCI_VCT,
            vciConfigIds, vciUsesIssuerDid, issuerDidFor, stsDid, vcClaims
            } = this.deps;
    log.debug("Entering VcIssuer.vciMetadata().");
    const base = baseUrlOf(req);
    const authServer = vciAuthorizationServer() || base;
    const meta: any = {
      // --- REQUIRED ---
      credential_issuer: base,
      credential_endpoint: base + '/oid4vci/credential',
      credential_configurations_supported: {},
      // --- OPTIONAL ---
      authorization_servers: [authServer],
      nonce_endpoint: base + '/oid4vci/nonce',
      // OPTIONAL, and a wallet must not assume it: an issuer that cannot defer
      // omits it entirely (walt.id's does). Ours can, so it says so.
      deferred_credential_endpoint: base + '/oid4vci/deferred_credential',
      notification_endpoint: base + '/oid4vci/notification',
      batch_credential_issuance: { batch_size: vciBatchSize() },
      // Only what this issuer actually performs. It used to advertise ECDH-ES
      // as well, which nothing implemented — metadata that overstates is worse
      // than metadata that says little.
      credential_response_encryption: {
        // The ML-KEM and HPKE ones only where `keys.offerKemEncryption` is
        // on (helpers.offeredJweAlgs(), 2026-09-28): drafts, and the
        // OpenID4VCI conformance suite refuses the metadata naming them.
        alg_values_supported: helpers.offeredJweAlgs(VCI_ENC_ALGS),
        enc_values_supported: this.responseEncValues(),
        // DEFLATE before encryption (section 8.2's `zip`, #187). Requests
        // are not decompressed — credential_request_encryption says none.
        zip_values_supported: ['DEF'],
        encryption_required:
          config.value('oid4vci.responseEncryptionRequired') === true
      },
      // The other direction (section 10). Note the shape differs from the one
      // above and the difference is normative, not an oversight: requests carry
      // no alg_values_supported, because the JWE alg must equal the alg of the
      // JWK the wallet picked out of jwks.
      credential_request_encryption: this.credentialRequestEncryptionMetadata(),
      display: [{
        name: String(config.value('oid4vci.issuerDisplayName') || ''),
        locale: 'en-US',
        logo: { uri: base + '/images/logo.png', alt_text: 'Iya STS' }
      }]
    };
    meta.credential_configurations_supported[VCI_CONFIG_ID] = {
      format: 'dc+sd-jwt',
      scope: VCI_SCOPE,
      vct: VCI_VCT,
      cryptographic_binding_methods_supported: ['jwk'],
      credential_signing_alg_values_supported:
        this.deps.vciSigningAlgsFor(VCI_CONFIG_ID),
      // `oid4vc.walletCompatibility` narrows it (#657); ldp_vc's holder
      // suites below are not this mode's.
      proof_types_supported:
        this.proofTypesSupported(
          VcAlgorithms.offered(stsCrypto.JWS_ASYMMETRIC_ALGS)),
      display: [{
        name: 'Identity Credential',
        locale: 'en-US',
        background_color: '#12107c',
        text_color: '#FFFFFF'
      }],
      // Built from the configured claim set rather than written out, so that
      // this metadata cannot come to describe a credential this issuer no
      // longer mints. An SD-JWT VC's claims sit at the top level of the
      // payload, so there is no prefix. See /admin/vc. Through
      // advertisedClaims() rather than metadataClaims() directly, because the
      // authorization endpoint validates a wallet's requested claim paths
      // against the SAME list — an issuer that advertised one set of paths and
      // accepted another would make the metadata unusable for exactly the
      // wallet that read it.
      claims: vcClaims.advertisedClaims('dc+sd-jwt')
    };
    // The same facts as a W3C VC secured as a JWT. `credential_definition.type`
    // is what identifies the credential in this format — jwt_vc_json has no vct
    // — and the claim paths are rooted at credentialSubject because that is
    // where a W3C VC keeps them.
    meta.credential_configurations_supported[VCI_JWT_CONFIG_ID] = {
      format: 'jwt_vc_json',
      scope: VCI_JWT_SCOPE,
      credential_definition: { type: VCI_JWT_TYPES },
      cryptographic_binding_methods_supported: ['jwk'],
      credential_signing_alg_values_supported:
        this.deps.vciSigningAlgsFor(VCI_JWT_CONFIG_ID),
      // `oid4vc.walletCompatibility` narrows it (#657); ldp_vc's holder
      // suites below are not this mode's.
      proof_types_supported:
        this.proofTypesSupported(
          VcAlgorithms.offered(stsCrypto.JWS_ASYMMETRIC_ALGS)),
      display: [{
        name: 'Identity Credential (JWT VC, no selective disclosure)',
        locale: 'en-US',
        background_color: '#0b6b4f',
        text_color: '#FFFFFF'
      }],
      claims: vcClaims.advertisedClaims('jwt_vc_json')
    };
    // ldp_vc: the signing "alg" slot holds a CRYPTOSUITE name, not a JOSE alg —
    // which is the visible sign that this format is secured differently.
    meta.credential_configurations_supported[VCI_LDP_CONFIG_ID] = {
      format: 'ldp_vc',
      scope: VCI_LDP_SCOPE,
      credential_definition: {
        '@context': ['https://www.w3.org/ns/credentials/v2',
                     bbs2023.IDENTITY_CONTEXT_URL],
        type: VCI_JWT_TYPES
      },
      // `did:jwk` — what buildLdpVc() names the holder by, and what the
      // holder's Data Integrity proof at sign-in is verified against. It said
      // `did:key` while the credential carried a `did:jwk`.
      cryptographic_binding_methods_supported: ['did:jwk'],
      // `bbs-2023`, or `iya-bbs-2023-legacy` in a realm on the pre-1.1
      // format (#1878) — never the old format under the W3C name.
      credential_signing_alg_values_supported:
        this.deps.vciSigningAlgsFor(VCI_LDP_CONFIG_ID),
      // Only the algorithms a Data Integrity cryptosuite exists for: a key of
      // any other kind could be bound and never proved at presentation, so
      // the credential would verify and never sign its holder in.
      proof_types_supported: this.proofTypesSupported(LDP_HOLDER_ALGS),
      display: [{
        name: 'Identity Credential (ldp_vc, BBS selective disclosure)',
        locale: 'en-US', background_color: '#4a148c', text_color: '#FFFFFF'
      }],
      // NOT the same list as the two above, and the difference is the format's
      // rather than a choice: an ldp_vc credential is signed over canonicalized
      // JSON-LD, so it can only carry terms the identity context defines. The
      // claims a selection asks for and this format cannot express are named on
      // /admin/vc rather than being quietly missing here.
      claims: vcClaims.advertisedClaims('ldp_vc')
    };
    // The DID variants, CLONED from the sibling each is based on rather than
    // written out a fourth and fifth time. Everything about the credential is
    // meant to be identical — the point of the pair is that only the issuer's
    // own name differs — so a claim or proof type added above must not be able
    // to go missing from the DID version.
    vciConfigIds().forEach((id) => {
      const config = VCI_CONFIGS[id];
      if (!config.basedOn) {
        return;
      }
      const sibling =
        meta.credential_configurations_supported[config.basedOn];
      if (!sibling) {
        // Loud, because the symptom otherwise is a configuration this issuer
        // advertises nowhere while still minting credentials for it.
        log.error(errorCodes.tag('STS-VC-0002') +
                  'the ' + id + ' configuration names a sibling ' +
                  config.basedOn +
                  ' that the metadata does not offer; it will not be ' +
                  'advertised.');
        return;
      }
      const entry = JSON.parse(JSON.stringify(sibling));
      entry.scope = config.scope;
      // ITS OWN ALGORITHMS (2026-10-16): a DID-named credential is signed
      // only with a key the DID document publishes (`vc_configs.ts`).
      entry.credential_signing_alg_values_supported =
        this.deps.vciSigningAlgsFor(id);
      if (Array.isArray(entry.display) && entry.display.length) {
        entry.display[0].name = entry.display[0].name +
          ' — issuer named by DID';
      }
      meta.credential_configurations_supported[id] = entry;
    });

    // --- who this issuer says it is (both extensions; see vc_did.ts) ---------
    //
    // OID4VCI registers neither of these members. They are here because without
    // them a wallet that receives a credential whose iss is a did:web has been
    // told about that DID by nothing it fetched: it has to take the
    // credential's word for who issued it, which is the one thing a
    // credential's own contents cannot establish.
    //
    //   issuer_did          the DID this issuer also answers to. Always
    //                       present, because the DID document is always
    //                       served — a wallet can resolve it, and can check
    //                       the domain linkage at
    //                       /.well-known/did-configuration.json, before any
    //                       credential exists.
    //   issuer_identifier   per configuration: the value credentials from THIS
    //                       configuration will carry in iss (dc+sd-jwt) or
    //                       issuer (jwt_vc_json, ldp_vc). Stated per
    //                       configuration because that is the granularity at
    //                       which it varies, and computed from issuerDidFor() —
    //                       the same function the builders use — so the
    //                       advertisement and the credential cannot disagree.
    // AN mdoc (#1862, OpenID4VCI 1.0 Appendix A.2). Written here, not as
    // a clone: it has no sibling to copy, and its signing algorithms are
    // COSE numbers. doctype stays on the configuration; display and
    // claims move into credential_metadata with the others below.
    const mdocIssue = require('./vc_mdoc_issue');
    const mdocId = vcConfigs.VCI_MDOC_CONFIG_ID;
    meta.credential_configurations_supported[mdocId] = {
      format: 'mso_mdoc',
      doctype: String(config.value('oid4vci.mdocDoctype') || ''),
      scope: vcConfigs.VCI_MDOC_SCOPE,
      cryptographic_binding_methods_supported: ['cose_key'],
      credential_signing_alg_values_supported:
        this.deps.vciSigningAlgsFor(mdocId).map(Number),
      // ES256, and the post-quantum proof algorithms an mdoc device key may
      // be (#2687) only once its MSO is itself post-quantum ("offer off"):
      // the issuer ACCEPTS such a key wherever the verifier would
      // (`vc_mdoc_issue.ts`), and says so here only when an administrator
      // chose the post-quantum MSO.
      proof_types_supported: this.proofTypesSupported(
        this.mdocProofAlgs(mdocId)),
      display: [{
        name: 'Identity Credential',
        locale: 'en-US',
        background_color: '#12107c',
        text_color: '#FFFFFF'
      }],
      claims: mdocIssue.claimPaths()
    };
    meta.issuer_did = stsDid(req);
    vciConfigIds().forEach((id) => {
      const entry = meta.credential_configurations_supported[id];
      if (entry) {
        entry.issuer_identifier = issuerDidFor(id, req) || base;
        // BOUND TO THE PERSON'S DID (#693 phase 2b): did:jwk and did:key, the
        // "did:" prefixed method names section 12.2.4 asks for, in place of
        // `jwk` (or the ldp_vc's `did:jwk` of a key) — set here, after the
        // DID variants copied their sibling, because the binding is each
        // configuration's own. `proof_types_supported` is unchanged.
        if (this.deps.vciHolderBindingOf(id) ===
            vcConfigs.HOLDER_BINDING_DID) {
          entry.cryptographic_binding_methods_supported =
            vcConfigs.DID_BINDING_METHODS.slice();
          // AND did:web (#1291), where this realm publishes DIDs for
          // people: one it hosts and the person proved binds a JOSE
          // credential, whose cnf.kid names the version. Not an ldp_vc,
          // which has no cnf to name it.
          if (this.deps.personPublishing() &&
              this.deps.vciFormatOf(id) !== 'ldp_vc') {
            entry.cryptographic_binding_methods_supported.push('did:web');
          }
        }
        // OPENID4VCI 1.0 SECTION 12.2.4 (#187): a configuration's `display`
        // and `claims` are members of its `credential_metadata` object in
        // the final specification, where the drafts had them at the top of
        // the configuration; the OpenID conformance suite's metadata schema
        // flagged them there. Built above at the top level (the DID
        // variants copy their sibling, display name and all) and moved here,
        // once, for every configuration.
        const moved: Record<string, any> = {};
        ['display', 'claims'].forEach(function (name) {
          if (entry[name] !== undefined) {
            moved[name] = entry[name];
            delete entry[name];
          }
        });
        if (Object.keys(moved).length) {
          entry.credential_metadata = moved;
        }
      }
    });
    // `keys.postQuantumSigning` off (2026-10-23): every algorithm list in the
    // document — each configuration's credential_signing_alg_values_supported
    // (#664) and the proof types' proof_signing_alg_values_supported — to the
    // classical algorithms, which are what this realm then signs and
    // verifies. Last, so a list built above cannot be missed.
    helpers.withoutPqSigningAlgs(meta);
    // What a configuration signs with is the sign list's, and what a proof may
    // be signed with is the accept list's (#1368). A name with no JOSE row,
    // bbs-2023 or a COSE identifier, is not a JOSE list's to narrow.
    const policy = stsCrypto.signaturePolicy;
    const signs = 'credential_signing_alg_values_supported';
    policy.narrowAcceptedLists(meta, [signs]);
    Object.keys(meta.credential_configurations_supported).forEach(function (id) {
      const one = meta.credential_configurations_supported[id];
      if (Array.isArray(one[signs])) {
        one[signs] = one[signs].filter(function (alg: unknown) {
          return typeof alg !== 'string' ||
            !stsCrypto.JWS_ALGS[alg] || policy.signCause('jose', alg) === null;
        });
      }
    });

    log.debug("Leaving VcIssuer.vciMetadata(). " +
              Object.keys(meta.credential_configurations_supported).length +
              " credential configuration(s), " +
              vciConfigIds().filter(vciUsesIssuerDid).length + " of them " +
                  "naming the issuer by DID.");
    return meta;
  }

  // OID4VCI adopts RFC 8414's signed_metadata: a JWT of the metadata signed by
  // the issuer. Signed with the same STS key, so the debugger can verify it
  // against /oauth2/jwks exactly as it verifies an RFC 8414 document — and,
  // since 2026-09-12, with the same ALGORITHM,
  // `oauth2.signedMetadataAlgorithm`, through `oauth2.js`'s signer rather than
  // a copy of it. That module is required LAZILY, inside the handler
  // (`VcIssuer.loadOauth2()`): it requires this module's siblings
  // for their stores, and a top-level require back would be a cycle (rule 2).
  // -------------------------------------------------------------------------
  // THE PATH-INSERTED FORM, ANSWERED FOR THE ISSUER WHOSE PATH IT IS (#187).
  // OpenID4VCI 1.0 section 12.2.2 (and draft-ietf-oauth-sd-jwt-vc's
  // jwt-vc-issuer the same way) puts an issuer's document at the well-known
  // path INSERTED between host and path — so a realm's issuer,
  // `https://host/realm/acme`, is discovered at
  // `/.well-known/openid-credential-issuer/realm/acme`. That path answered the
  // DEFAULT realm's document, whose `credential_issuer` then failed section
  // 12.2.3's byte-for-byte comparison in the OpenID conformance suite. The
  // realm is found as SSF finds it (`ssf/ssf.ts`, the inserted-path form): by
  // asking each for its issuer and comparing paths, so an operator's own
  // issuer URL is honoured too. A path no issuer here has is a 404.
  // -------------------------------------------------------------------------
  private inInsertedPathRealm(req: any, res: any, wellKnown: string,
                              issuerOf: (r: any) => string,
                              send: () => any): any {
    const { log, errorCodes } = this.deps;
    log.debug("Entering VcIssuer.inInsertedPathRealm(). " + wellKnown);
    const asked = '/' + String((req.params || {})[0] || '')
      .replace(/^\/+|\/+$/g, '');
    const pathOf = function (issuer: string): string {
      log.debug("Entering pathOf().");
      let path = '';
      try {
        path = new URL(issuer).pathname;
      } catch (e) {
        log.debug("Caught in pathOf(): " + ((e && e.message) || e));
        // Not a URL; it matches nothing.
        path = '';
      }
      log.debug("Leaving pathOf().");
      return path.replace(/\/+$/, '');
    };
    const found = realms.list().filter(function (realm: any): boolean {
      return realms.run(realm, function (): boolean {
        return pathOf(issuerOf(req)) === asked;
      });
    })[0];
    if (!found) {
      errorCodes.mark(res, 'STS-VC-0095');
      res.status(HttpStatus.NOT_FOUND).type('application/json')
         .set('Cache-Control', 'no-store')
         .send(JSON.stringify({ error: 'not_found', error_description:
           // The path as ClosedSets.saidName() says a name (2026-11-10).
           'No credential issuer here has an identifier whose path is ' +
           ClosedSets.saidName(asked) + '. Its document is at ' + wellKnown +
           ' followed by ' +
           'that path (OpenID4VCI 1.0 section 12.2.2); a realm\'s is ' +
           wellKnown + '/realm/<id>.' }));
      log.debug("Leaving VcIssuer.inInsertedPathRealm(). No such issuer.");
      return;
    }
    // RETURNED (#1955 P8 follow-up): a document signed off the event loop
    // answers a promise.
    log.debug("Leaving VcIssuer.inInsertedPathRealm().");
    return realms.run(found, send);
  }

  // -------------------------------------------------------------------------
  // A CREDENTIAL'S TIME CLAIMS, ROUNDED TO THE HOUR (#187). RFC 9901 section
  // 10.1: a precise issuance instant in `nbf` and in an `exp` derived from
  // it lets verifiers correlate the credentials of one batch — every one was
  // issued in the same second — and so link a holder's presentations. `nbf`
  // goes down to the hour and `exp` up to one, so a credential is never
  // valid before it was issued nor for less than its lifetime. The OpenID
  // conformance suite's batch-issuance module failed the precise values.
  // -------------------------------------------------------------------------
  /**
   * Returns a credential's `nbf` rounded down and `exp` rounded up to the hour,
   * so the credentials of one batch cannot be correlated by their instants (RFC
   * 9901 section 10.1).
   *
   * @param nowSec - the issuance time, in seconds
   * @returns `{ nbf, exp }`
   */
  unlinkableTimes(nowSec: number): { nbf: number; exp: number } {
    const { log } = this.deps;
    log.debug("Entering VcIssuer.unlinkableTimes().");
    const hour = 3600;
    const nbf = Math.floor(nowSec / hour) * hour;
    const exp = Math.ceil((nowSec + this.credentialLifetimeSeconds()) /
                          hour) * hour;
    log.debug("Leaving VcIssuer.unlinkableTimes().");
    return { nbf: nbf, exp: exp };
  }

  // How long an mdoc is valid (`oid4vci.mdocValidityDays`).
  private mdocValidityMs(): number {
    const { log } = this.deps;
    log.debug("Entering VcIssuer.mdocValidityMs().");
    const days = Number(config.value('oid4vci.mdocValidityDays'));
    const span = Number.isFinite(days) && days >= 1 ? Math.floor(days)
                                                     : 365;
    log.debug("Leaving VcIssuer.mdocValidityMs().");
    return span * DAY_MS;
  }

  // The latest a credential of a format issued now can expire, and a minute
  // more for the time between this and its signing.
  /**
   * Returns how long the status entry of a credential issued now must last.
   *
   * @param format - the credential format
   * @returns the expiry, in milliseconds since the epoch
   */
  statusExpiryFor(format: string): number {
    const { log } = this.deps;
    log.debug("Entering VcIssuer.statusExpiryFor(). " + format);
    const nowMs = Date.now();
    let until = nowMs + this.credentialLifetimeSeconds() * 1000;
    if (format === 'mso_mdoc') {
      until = nowMs + this.mdocValidityMs();
    } else if (format === 'dc+sd-jwt' || format === 'jwt_vc_json') {
      until = this.unlinkableTimes(Math.floor(nowMs / 1000)).exp * 1000;
    }
    log.debug("Leaving VcIssuer.statusExpiryFor().");
    return until + STATUS_SIGNING_SKEW_MS;
  }

  // An Error the credential endpoint answers with `invalid_nonce` rather
  // than `invalid_proof` (OpenID4VCI 1.0 section 8.3.1.2, #187).
  /**
   * Returns an Error the credential endpoint answers with `invalid_nonce`
   * rather than `invalid_proof` (OpenID4VCI section 8.3.1.2).
   *
   * @param message - the error's message
   * @returns the Error
   */
  static nonceError(message: string): Error {
    helpers.log.debug("Entering VcIssuer.nonceError().");
    const e: any = new Error(message);
    e.vciError = 'invalid_nonce';
    helpers.log.debug("Leaving VcIssuer.nonceError().");
    return e;
  }

  // An Error the credential endpoint answers with `invalid_proof` AND the
  // code it is recorded under (#693): a refusal of a proof's DID that an
  // operator needs told apart from the rest of STS-VC-0019.
  /**
   * Returns an Error the credential endpoint answers with `invalid_proof`,
   * carrying the error code it is recorded under.
   *
   * @param code - the error code
   * @param message - the error's message
   * @returns the Error
   */
  static proofError(code: string, message: string): Error {
    helpers.log.debug("Entering VcIssuer.proofError(). " + code);
    const e: any = new Error(message);
    e.errorCode = code;
    helpers.log.debug("Leaving VcIssuer.proofError().");
    return e;
  }

  // The key a c_nonce is stored under in `vciNonces` (#614): its digest,
  // so the store never holds a nonce a wallet could quote.
  /**
   * Returns the key a `c_nonce` is stored under: its credential digest.
   *
   * @param nonce - the nonce, as handed out or as a proof quotes it
   * @returns its SHA-256, base64url
   */
  static nonceKey(nonce: unknown): string {
    helpers.log.debug("Entering VcIssuer.nonceKey().");
    helpers.log.debug("Leaving VcIssuer.nonceKey().");
    return stsCrypto.credentialDigest(String(nonce || ''));
  }

  // `signed_metadata` is signed off the event loop for a realm key in the
  // HSM (#1955 P8 follow-up), so the answer is a promise the route returns;
  // a software key signs in place, as before.
  private async sendVciMetadata(req, res) {
    const { log, logArtifact, errorCodes, loadOauth2 } = this.deps;
    log.debug("Entering VcIssuer.sendVciMetadata().");
    const meta = this.vciMetadata(req);
    const claims = Object.assign({}, meta, { sub: meta.credential_issuer });
    logArtifact('OID4VCI signed_metadata', 'before signing', claims);
    try {
      meta.signed_metadata = await loadOauth2()
        .signPublishedDocumentAsync(claims, meta.credential_issuer, 3600,
                                    'vci-signed-metadata');
      logArtifact('OID4VCI signed_metadata', 'after signing',
                  meta.signed_metadata);
    } catch (e) {
      log.debug("Caught in VcIssuer.sendVciMetadata(): " +
                ((e && e.message) || e));
      log.error(errorCodes.tag('STS-VC-0003') +
                'OID4VCI signed_metadata: ' + e.message);
    }
    res.status(HttpStatus.OK)
       .type('application/json')
       .set('Cache-Control', 'no-store')
       .send(JSON.stringify(meta, null, 2));
    log.debug("Leaving VcIssuer.sendVciMetadata().");
  }

  // SD-JWT VC key resolution: how a verifier finds the issuer's public keys.
  //
  // `issuer` is the https identifier and stays that way, because this document
  // is found BY that identifier: draft-ietf-oauth-sd-jwt-vc has a verifier take
  // the credential's iss, insert /.well-known/jwt-vc-issuer into it and require
  // that the document's issuer equals the iss it started from. A DID cannot be
  // the subject of that rule — there is no URL to insert anything into — which
  // is exactly why the DID route is an extension and not this.
  //
  // `issuer_did` is that extension, and it is one line rather than a mechanism:
  // it says the same issuer also answers to this DID, whose document publishes
  // the same keys this jwks_uri does. A wallet holding a DID-named credential
  // can start from the origin, find the DID named here, and confirm the two are
  // one entity at /.well-known/did-configuration.json. Without it, the DID and
  // the URL are two identifiers with nothing connecting them.
  private sendJwtVcIssuerMetadata(req, res) {
    const { log, baseUrlOf, stsDid } = this.deps;
    log.debug("Entering VcIssuer.sendJwtVcIssuerMetadata().");
    const base = baseUrlOf(req);
    res.status(HttpStatus.OK)
       .type('application/json')
       .set('Cache-Control', 'no-store')
       .send(JSON.stringify({
      issuer: base,
      jwks_uri: helpers.rebaseTo(base, 'oauth-oidc') + '/oauth2/jwks',
      issuer_did: stsDid(req)
    }, null, 2));
    log.debug("Leaving VcIssuer.sendJwtVcIssuerMetadata().");
  }

  // ---------------------------------------------------------------------------
  // KEY ATTESTATIONS (OpenID4VCI 1.0 Appendix D, #38's follow-ups).
  //
  // A wallet may say how its key is kept: a `key-attestation+jwt`, signed by
  // its Wallet Provider or its key storage, naming the attested keys and the
  // attack potential the key storage (`key_storage`) and the user
  // authentication guarding it (`user_authentication`) resist, on ISO 18045's
  // scale. This issuer takes one in both places the specification defines —
  // the `key_attestation` header of a `jwt` proof (F.1), and the `attestation`
  // proof type (F.3) — and believes it only when it verifies against a
  // certificate in `oid4vci.keyAttestationTrustedCertificates`, either
  // directly or as the issuer of the attestation's own `x5c` leaf. What it
  // attests is RECORDED on the sign-in register (`vc_issued.ts`) with the
  // credential issued for that key, and that is where a wallet sign-in's
  // `amr` and `acr` come from (`vc_verifier.ts`'s `assuranceOf()`): nothing a
  // presentation says about itself is believed.
  //
  // `oid4vci.keyAttestationRequired` makes one REQUIRED: the metadata says so
  // (`key_attestations_required`) and a proof without one is refused. Off by
  // default, where an attestation is still verified and recorded if sent.
  // ---------------------------------------------------------------------------
  // An mdoc's proof algorithms: ES256, then, where the configuration's
  // first COSE algorithm is post-quantum (`vc_configs.ts`, which lists one
  // only where `oid4vci.mdocSigningAlgorithm` names it and it may be
  // offered), the ML-DSA and composite names its device key may take.
  private mdocProofAlgs(configId: string): string[] {
    const { log } = this.deps;
    log.debug("Entering VcIssuer.mdocProofAlgs().");
    const mdocIssue = require('./vc_mdoc_issue');
    const first = this.deps.vciSigningAlgsFor(configId)[0];
    const pq = Object.keys(mdocIssue.postQuantumAlgs());
    const out = ['ES256'].concat(
      pq.indexOf(mdocIssue.nameOf(first)) >= 0 ? pq : []);
    log.debug("Leaving VcIssuer.mdocProofAlgs(). " + out.length);
    return out;
  }

  private proofTypesSupported(algs: string[]): any {
    const { log, config } = this.deps;
    log.debug("Entering VcIssuer.proofTypesSupported().");
    const jwt: any = { proof_signing_alg_values_supported: algs };
    const attestation: any = { proof_signing_alg_values_supported:
                                 this.attestationAlgs() };
    if (config.value('oid4vci.keyAttestationRequired') === true) {
      jwt.key_attestations_required = {};
      attestation.key_attestations_required = {};
    }
    log.debug("Leaving VcIssuer.proofTypesSupported().");
    return { jwt: jwt, attestation: attestation };
  }

  // A certificate's key as a KeyObject, or null for one node cannot read, which
  // is then tried only as a post-quantum key.
  private static classicalKeyOf(cert: any): any {
    helpers.log.debug("Entering VcIssuer.classicalKeyOf().");
    try {
      helpers.log.debug("Leaving VcIssuer.classicalKeyOf().");
      return cert.publicKey;
    } catch (e) {
      helpers.log.debug("Caught in VcIssuer.classicalKeyOf(): " +
                        ((e && (e as Error).message) || e));
      helpers.log.debug("Leaving VcIssuer.classicalKeyOf(). Unreadable.");
      return null;
    }
  }

  // A certificate's post-quantum key as `{ alg, publicJwk }`, or null for a
  // classical one.
  private static postQuantumKeyOf(cert: any): any {
    helpers.log.debug("Entering VcIssuer.postQuantumKeyOf().");
    try {
      helpers.log.debug("Leaving VcIssuer.postQuantumKeyOf().");
      return pki.pqJwkFromCertificate(cert.toString());
    } catch (e) {
      helpers.log.debug("Caught in VcIssuer.postQuantumKeyOf(): " +
                        ((e && (e as Error).message) || e));
      helpers.log.debug("Leaving VcIssuer.postQuantumKeyOf(). None.");
      return null;
    }
  }

  // What a key attestation may be signed with in this realm, in the order
  // metadata lists it: the classical ones, then its attesters' post-quantum ones.
  private attestationAlgs(): string[] {
    const { log } = this.deps;
    log.debug("Entering VcIssuer.attestationAlgs().");
    const out = ATTESTATION_ALGS.slice();
    this.attesterKeys().forEach(function (t) {
      const pq = VcIssuer.postQuantumKeyOf(t.cert);
      if (pq && pq.alg && out.indexOf(pq.alg) < 0) {
        out.push(pq.alg);
      }
    });
    log.debug("Leaving VcIssuer.attestationAlgs(). " + out.length);
    return out;
  }

  private attesterKeys(): any[] {
    const { log, errorCodes } = this.deps;
    log.debug("Entering VcIssuer.attesterKeys().");
    const text = truststores.configuredPems('vc-key-attestation')
      .join('\n');
    const blocks = text.match(
      /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) || [];
    const out: any[] = [];
    blocks.forEach(function (pem, i) {
      try {
        out.push({ label: 'trusted key attester ' + (i + 1),
                   cert: stsCrypto.parseCertificate(pem) });
      } catch (e) {
        log.debug("Caught in VcIssuer.attesterKeys(): " +
                  ((e && e.message) || e));
        log.error(errorCodes.tag('STS-VC-0085') +
                  'oid4vci.keyAttestationTrustedCertificates: certificate ' +
                  (i + 1) + ' could not be read and is ignored: ' + e.message);
      }
    });
    log.debug("Leaving VcIssuer.attesterKeys(). " + out.length + ".");
    return out;
  }

  // Verifies one key attestation and answers what it attests. Throws with
  // the reason. `opts.proofJwk` — the key a `jwt` proof was signed with, which
  // must be one of the attested keys (Appendix D.1); `opts.expRequired` —
  // true for that proof type, where `exp` is required.
  /**
   * Verifies one key attestation and answers what it attests.
   *
   * @param token - the key attestation JWT
   * @param opts - `proofJwk`, the key a `jwt` proof was signed with, which must
   *   be attested; `expRequired`, for that proof type
   * @returns what it attests
   * @throws Error, with the reason, when it does not verify
   */
  async verifyKeyAttestation(token: string,
                             opts: { proofJwk?: any;
                                     expRequired?: boolean }): Promise<any> {
    const { log, jsonFromB64u, stsCrypto, vciNonces } = this.deps;
    log.debug("Entering VcIssuer.verifyKeyAttestation().");
    const parts = String(token || '').split('.');
    if (parts.length !== 3) {
      throw new Error('the key attestation is not a three-part JWS.');
    }
    let header: any;
    try {
      header = jsonFromB64u(parts[0]);
    } catch (e) {
      log.debug("Caught in VcIssuer.verifyKeyAttestation(): " +
                ((e && e.message) || e));
      throw new Error('the key attestation header cannot be read.');
    }
    if (header.typ !== 'key-attestation+jwt') {
      throw new Error('a key attestation\'s typ must be ' +
                      'key-attestation+jwt, not "' + header.typ + '".');
    }
    const attestationAlgs = this.attestationAlgs();
    if (attestationAlgs.indexOf(header.alg) < 0) {
      throw new Error('the key attestation is signed with "' + header.alg +
                      '", and this issuer accepts ' +
                      attestationAlgs.join(', ') + '.');
    }
    const trusted = this.attesterKeys();
    // A configured certificate that signs the attestation itself has no path to
    // walk, and under paranoid its own fields still have to hold.
    const held = trusted.filter(function (t) {
      return CertificateTrust.fields('vc-key-attestation', t.cert.raw,
                                     { mayBeCa: true }).ok;
    });
    const candidates: any[] = held.map(function (t) {
      return { label: t.label, key: VcIssuer.classicalKeyOf(t.cert) };
    });
    // A POST-QUANTUM ATTESTER'S KEY, as a step of its own (#1368): an AKP JWK
    // out of its certificate, as node reads no composite key into a KeyObject.
    held.forEach(function (t) {
      const pq = VcIssuer.postQuantumKeyOf(t.cert);
      if (pq) {
        candidates.push({ label: t.label, key: pq.publicJwk });
      }
    });
    let last = 'no certificate in oid4vci.keyAttestationTrustedCertificates ' +
               'verifies it';
    let refusedX5c = '';
    if (Array.isArray(header.x5c) && header.x5c.length) {
      // A LEAF A TRUSTED ATTESTER ISSUED, AND THE TWO-CERTIFICATE PATH
      // HOLDS RFC 5280 (#201): until then node's `checkIssued()` and
      // `verify()` alone, so a leaf that was itself a CA, had expired or
      // carried a critical extension nothing here implements vouched for
      // the key it held. `pki.verifyIssuedDirectly()` is the one
      // synchronous door for a one-hop issuer check.
      let der: Buffer = Buffer.alloc(0);
      try {
        der = Buffer.from(String(header.x5c[0]), 'base64');
      } catch (e) {
        // An x5c that cannot be read names nobody; the trusted certificates
        // themselves are still tried below.
        log.debug("Caught in VcIssuer.verifyKeyAttestation(): " +
                  ((e && e.message) || e));
      }
      if (CertificateTrust.applies('vc-key-attestation')) {
        // UNDER PARANOID, A REAL PATH: the wallet's intermediates count, and
        // revocation is asked, which is why this function waits.
        const path = await CertificateTrust.path('vc-key-attestation', der,
          header.x5c.slice(1).map(function (one: unknown) {
            return Buffer.from(String(one), 'base64');
          }), trusted.map(function (t) {
            return t.cert.raw;
          }));
        if (path.ok) {
          candidates.unshift({ label: 'a certificate a trusted attester ' +
                                      'issued',
                               key: VcIssuer.classicalKeyOf(
                                 path.chain[0].x509) });
        } else {
          refusedX5c = '; the x5c is refused: ' + path.reason;
        }
      } else {
        trusted.forEach(function (t) {
          const direct = CertificateTrust.direct('vc-key-attestation', der,
                                                 [{ certificate: t.cert }]);
          if (direct.ok) {
            candidates.unshift({ label: 'a certificate ' + t.label +
                                        ' issued',
                                 key: direct.chain[0].x509.publicKey });
          } else if (direct.check !== 'no-path') {
            refusedX5c = refusedX5c || '; the x5c certificate ' + t.label +
                         ' issued is refused: ' + direct.reason;
          }
        });
      }
    }
    let claims: any = null;
    let by = '';
    for (let i = 0; i < candidates.length && !claims; i++) {
      try {
        // THE KEY DECIDES THE FAMILY, never the token's own `alg` (RFC 8725
        // section 3.1; #2402's follow-up): the header only picks within it.
        claims = stsCrypto.verifyJws(String(token), candidates[i].key,
          { algorithms: stsCrypto.jwsAlgorithmsForKey(candidates[i].key) });
        by = candidates[i].label;
      } catch (e) {
        log.debug("Caught in VcIssuer.verifyKeyAttestation(): " +
                  ((e && e.message) || e));
        last = e.message;
      }
    }
    if (!claims) {
      throw new Error('the key attestation does not verify: ' + last +
                      refusedX5c);
    }
    if (!claims.iat) {
      throw new Error('the key attestation carries no iat.');
    }
    if (opts.expRequired && !claims.exp) {
      throw new Error('a key attestation in a jwt proof must carry exp ' +
                      '(OpenID4VCI Appendix D.1).');
    }
    const keys = [].concat(claims.attested_keys || []).filter(function (k) {
      return !!k && typeof k === 'object' && !k.d && !k.priv;
    });
    if (!keys.length) {
      throw new Error('the key attestation attests no public key.');
    }
    if (opts.proofJwk) {
      const wanted = stsCrypto.jwkThumbprint(opts.proofJwk, {});
      const named = keys.some(function (k) {
        try {
          return stsCrypto.jwkThumbprint(k, {}) === wanted;
        } catch (e) {
          // A key with no thumbprint is not the proof's key.
          log.debug("Caught in VcIssuer.verifyKeyAttestation(): " +
                    ((e && e.message) || e));
          return false;
        }
      });
      if (!named) {
        throw new Error('the proof is signed by a key its key attestation ' +
                        'does not attest.');
      }
    } else {
      // THE `attestation` PROOF TYPE: the attestation is the proof, so its
      // nonce is the c_nonce (Appendix F.3).
      const expires = vciNonces.get(VcIssuer.nonceKey(claims.nonce));
      if (!expires || expires < Date.now()) {
        throw VcIssuer.nonceError('the key attestation\'s nonce is not a ' +
                                  'c_nonce this issuer handed out (or it ' +
                                  'was already used).');
      }
    }
    const levels = function (v: unknown): string[] {
      log.debug("Entering levels().");
      log.debug("Leaving levels().");
      return [].concat(v || []).map(String);
    };
    const out = { keys: keys, keyStorage: levels(claims.key_storage),
                  userAuthentication: levels(claims.user_authentication),
                  attester: by };
    log.debug("Leaving VcIssuer.verifyKeyAttestation(). By " + by + ".");
    return out;
  }

  // --- the wallet's proof of possession --------------------------------------
  // A JWT proof (OID4VCI): typ openid4vci-proof+jwt, the holder's public key in
  // the header as a JWK, and claims binding it to this issuer and to a c_nonce
  // this issuer handed out. Returns the holder JWK on success.
  // ASYNCHRONOUS SINCE THE WORKER POOL EXISTED. This is the third surface that
  // takes a JWS the CLIENT signed, and `proof_signing_alg_values_supported`
  // advertises every asymmetric algorithm in the shared table — the eleven
  // post-quantum and composite ones included. Verifying one of those takes
  // SECONDS on the thread that owns every listener here, and a wallet may send
  // a batch of them. See common/pq_native.js.
  private async verifyProofJwt(proofJwt, credentialIssuer) {
    const { log, logArtifact, jsonFromB64u, stsCrypto, vciNonces } = this.deps;
    log.debug("Entering VcIssuer.verifyProofJwt().");
    logArtifact('OID4VCI proof of possession', 'as received', proofJwt);
    const parts = String(proofJwt || '').split('.');
    if (parts.length !== 3) {
      throw new Error('the proof is not a three-part JWS.');
    }
    let header, claims;
    try {
      header = jsonFromB64u(parts[0]);
      claims = jsonFromB64u(parts[1]);
    } catch (e) {
      log.debug("Caught in VcIssuer.verifyProofJwt(): " +
                ((e && e.message) || e));
      throw new Error('the proof is not a readable JWT: ' + e.message);
    }

    if (header.typ !== 'openid4vci-proof+jwt') {
      throw new Error('the proof typ must be openid4vci-proof+jwt, got "' +
                      header.typ + '".');
    }
    // THE KEY, BY VALUE OR BY DID (#693 phase 2b). OpenID4VCI 1.0 Appendix
    // F.1 (the `jwt` proof type) gives the header three ways to name the key
    // the credential is bound to: `jwk`, `x5c`, and `kid` — "If the
    // Credential shall be bound to a DID, the kid refers to a DID URL which
    // identifies a particular key in the DID Document that the Credential
    // shall be bound to" — and says of each that it "MUST NOT be present if"
    // either of the others is. This issuer reads `jwk` and a `kid` naming a
    // did:jwk or did:key; the key a `kid` names is resolved below, once the
    // checks that need no key have passed.
    const hasJwk = header.jwk !== undefined && header.jwk !== null;
    const hasKid = header.kid !== undefined && header.kid !== null;
    if (hasJwk && hasKid) {
      throw VcIssuer.proofError('STS-VC-0140', 'the proof header carries ' +
        'both a jwk and a kid, and OpenID4VCI Appendix F.1 says neither may ' +
        'be present with the other.');
    }
    if (!hasJwk && !hasKid) {
      throw new Error('the proof header carries neither a jwk nor a kid ' +
                      'naming a DID (this issuer binds to a JWK, or to a ' +
                      'did:jwk or did:key).');
    }
    // THE SAME LIST THE METADATA ADVERTISES, from the same place — this said
    // ['ES256','RS256'] while the metadata had grown to eleven, so a wallet
    // that read the metadata, chose EdDSA and signed a perfectly good proof was
    // told its algorithm was unsupported by the very issuer that had just
    // advertised it. Two lists describing one capability is how that happens;
    // there is now one, in common/crypto.js.
    if (stsCrypto.JWS_ASYMMETRIC_ALGS.indexOf(header.alg) < 0) {
      throw new Error('unsupported proof alg "' + header.alg + '"; this ' +
        'issuer accepts ' + stsCrypto.JWS_ASYMMETRIC_ALGS.join(', ') + '.');
    }
    // Not one the wallet compatibility mode turns off (#657, STS-VC-0153);
    // the metadata does not advertise it then either.
    const compatRefused = VcAlgorithms.acceptanceRefusal(String(header.alg),
                                                         'the proof');
    if (compatRefused) {
      throw compatRefused;
    }
    if (claims.aud !== credentialIssuer) {
      throw new Error('the proof aud ("' + claims.aud + '") is not this ' +
                      'credential issuer ("' +
                      credentialIssuer + '").');
    }
    if (!claims.iat ||
        Math.abs(Date.now() / 1000 - claims.iat) >
          this.proofIatWindowSeconds()) {
      throw new Error('the proof iat is missing or more than ' +
                      this.proofIatWindowSeconds() +
                      ' seconds from now (oid4vci.proofIatWindowS).');
    }
    const expires = vciNonces.get(VcIssuer.nonceKey(claims.nonce));
    if (expires) {
      vciNoncesCount.hit();
    } else {
      vciNoncesCount.miss();
    }
    if (!expires) {
      throw VcIssuer.nonceError('the proof nonce is not one this issuer ' +
                                'handed out (or was already used).');
    }

    // The c_nonce belongs to the REQUEST, not to a single proof: a batch
    // request carries several proofs and they all quote the same one (section
    // 8.2). So it is not spent here — the caller spends it once, after every
    // proof in the request has been verified. Consuming it per proof made the
    // second proof of any batch fail, which is exactly the bug batch issuance
    // uncovered.
    if (expires < Date.now()) {
      vciNonces.delete(VcIssuer.nonceKey(claims.nonce));
      throw VcIssuer.nonceError('the proof nonce has expired.');
    }

    // The key a `kid` names, now that nothing else about the proof is wrong.
    const named = hasKid ? await this.proofKeyOfKid(header.kid)
                         : { jwk: header.jwk, kid: '', did: '' };

    // Delegated to the one verifier in common/crypto.js, with the algorithm
    // list named explicitly (RFC 8725 section 3.1). What was here before
    // hardcoded 'sha256' and special-cased ES256 alone for the ECDSA encoding,
    // so ES384 and ES512 would have been checked against the WRONG DIGEST — a
    // signature this issuer would reject as bad while it was perfectly good —
    // and EdDSA and ES256K could not be verified at all.
    //
    // A proof of possession must be signed with a key the wallet holds, so the
    // algorithm has to be asymmetric: a MAC would need the issuer to know the
    // wallet's secret, which would make the proof prove nothing.
    try {
      await stsCrypto.verifyCompactJwsAsync(String(proofJwt || ''), named.jwk,
        { algorithms: stsCrypto.JWS_ASYMMETRIC_ALGS });
    } catch (e) {
      log.debug("Caught in VcIssuer.verifyProofJwt(): " +
                ((e && e.message) || e));
      throw new Error('the proof signature does not verify with the key ' +
        (hasKid ? 'its kid names (' + named.kid + ')' : 'in its own header') +
        ': ' + e.message);
    }
    logArtifact('OID4VCI proof of possession', 'verified',
                { header: header, payload: claims });
    // A KEY ATTESTATION IN THE HEADER (Appendix F.1), verified and kept with
    // the key; required where `oid4vci.keyAttestationRequired` says so.
    let attestation = null;
    if (header.key_attestation) {
      attestation = await this.verifyKeyAttestation(
        String(header.key_attestation),
        { proofJwk: named.jwk, expRequired: true });
    } else if (this.deps.config.value('oid4vci.keyAttestationRequired') ===
               true) {
      throw new Error('this issuer requires a key attestation ' +
                      '(key_attestations_required), and the proof carries ' +
                      'none in its key_attestation header.');
    }
    log.debug("Leaving VcIssuer.verifyProofJwt(). The proof is good" +
              (named.did ? ", by " + named.did : "") + ".");
    return { jwk: named.jwk, attestation: attestation, kid: named.kid,
             did: named.did };
  }

  // ---------------------------------------------------------------------------
  // THE KEY A PROOF'S `kid` NAMES (#693 phase 2b): a DID URL — a DID and the
  // fragment of one of its verification methods, as Appendix F.1 asks —
  // naming a did:jwk or a did:key, both of which resolve from the identifier
  // alone (`vc_did_resolver.ts`), so nothing is fetched. The method must be
  // in the DID document's `authentication`: OpenID4VCI does not name the
  // relationship, and DID Core section 5.3.1 defines `authentication` as how
  // the DID subject is to be authenticated, which a proof of possession is
  // — a did:jwk whose key says `use: "enc"` has none, and is refused here
  // rather than bound. A did:web is refused (a host may change its document
  // between the proof and a relying party's check), except one THIS REALM
  // PUBLISHES for the person (#1291), resolved from its own history, whose
  // `kid` comes back naming the version. Answers `{ jwk, kid, did }`.
  // ---------------------------------------------------------------------------
  private async proofKeyOfKid(kid: unknown):
    Promise<{ jwk: any; kid: string; did: string }> {
    const { log, vcDidResolver, vcDataIntegrity } = this.deps;
    log.debug("Entering VcIssuer.proofKeyOfKid().");
    const text = typeof kid === 'string' ? kid : '';
    const hash = text.indexOf('#');
    const did = hash > 0 ? text.slice(0, hash) : text;
    // A did:web THIS REALM PUBLISHES FOR THE PERSON (#1291), where the realm
    // publishes them: resolved from the realm's own history, never by a
    // fetch, in its CURRENT version — and the credential names that
    // version (`<did>?versionId=<n>#<key>`), which stays resolvable from
    // the same history whatever the DID becomes later. That is what makes
    // the binding sound here, and why any OTHER did:web is still refused:
    // its host may change the document between the proof and a relying
    // party's check.
    const hosted = /^did:web:/.test(did) && this.deps.personPublishing()
      ? this.deps.hostedProofKey(text) : null;
    if (hosted) {
      if (hosted.error || !hosted.kid) {
        log.debug("Leaving VcIssuer.proofKeyOfKid(). A hosted DID with no " +
                  "such key.");
        throw VcIssuer.proofError('STS-VC-0143', 'the proof\'s kid ' +
          text.slice(0, 160) + ' names no key of the current version of ' +
          'the DID: ' + String(hosted.error || 'a version is named') + '.');
      }
      log.debug("Leaving VcIssuer.proofKeyOfKid(). A DID this realm " +
                "publishes.");
      return { jwk: hosted.jwk, kid: hosted.kid, did: hosted.did };
    }
    if (/^did:web:/.test(did)) {
      log.debug("Leaving VcIssuer.proofKeyOfKid(). A did:web.");
      throw VcIssuer.proofError('STS-VC-0142', 'the proof\'s kid names a ' +
        'did:web this realm does not publish for a person, and this issuer ' +
        'binds a credential to a did:jwk, a did:key, or such a did:web ' +
        'only.');
    }
    if (hash <= 0 || hash === text.length - 1 ||
        !/^did:(jwk|key):/.test(did) || !vcDidResolver.isDid(did)) {
      log.debug("Leaving VcIssuer.proofKeyOfKid(). Not a DID URL here.");
      throw VcIssuer.proofError('STS-VC-0141', 'the proof\'s kid "' +
        text.slice(0, 120) + '" is not a DID URL naming a did:jwk or ' +
        'did:key verification method (a DID and a #fragment).');
    }
    const resolved = await vcDidResolver.resolve(did, {}, null);
    const doc = resolved && resolved.didDocument;
    const method = doc && [].concat(doc.verificationMethod || [])
      .filter(function (one: any) {
        return one && one.id === text;
      })[0];
    if (!doc || !method) {
      log.debug("Leaving VcIssuer.proofKeyOfKid(). Unresolved.");
      throw VcIssuer.proofError('STS-VC-0143', 'the proof\'s kid ' + text +
        ' did not resolve to a verification method' +
        (resolved && resolved.didResolutionMetadata &&
         resolved.didResolutionMetadata.errorMessage
          ? ': ' + resolved.didResolutionMetadata.errorMessage : '.'));
    }
    const authenticates = [].concat(doc.authentication || [])
      .some(function (one: any) {
        return one === text || (one && one.id === text);
      });
    if (!authenticates) {
      log.debug("Leaving VcIssuer.proofKeyOfKid(). Not for authentication.");
      throw VcIssuer.proofError('STS-VC-0144', 'the proof\'s kid ' + text +
        ' is not a verification method its DID document lists under ' +
        'authentication.');
    }
    let jwk: any = null;
    try {
      jwk = vcDataIntegrity.resolveVerificationMethod(text).jwk;
    } catch (e) {
      log.debug("Caught in VcIssuer.proofKeyOfKid(): " +
                ((e && e.message) || e));
      log.debug("Leaving VcIssuer.proofKeyOfKid(). No key.");
      throw VcIssuer.proofError('STS-VC-0143', 'the proof\'s kid ' + text +
        ' names no key this issuer reads: ' + ((e && e.message) || e));
    }
    log.debug("Leaving VcIssuer.proofKeyOfKid(). " + did.slice(0, 8));
    return { jwk: jwk, kid: text, did: did };
  }

  // --- SD-JWT VC construction (RFC 9901) -------------------------------------
  // A Disclosure is base64url(JSON [salt, claim name, claim value]); the digest
  // that goes in _sd is base64url(SHA-256(the ASCII of that base64url string)).
  private makeDisclosure(name, value) {
    const { log, b64u, stsCrypto } = this.deps;
    log.debug("Entering VcIssuer.makeDisclosure(). name=" + name);
    const salt = b64u(stsCrypto.randomBytes(16));
    const encoded = b64u(Buffer.from(JSON.stringify([salt, name, value]),
                                     'utf8'));
    const digest = b64u(stsCrypto.digest('sha256',
                                         Buffer.from(encoded, 'ascii')));
    log.debug("Leaving VcIssuer.makeDisclosure(). digest=" + digest);
    return { salt: salt, name: name, value: value, encoded: encoded,
             digest: digest };
  }

  private async buildSdJwtVc(subjectClaims, holderJwk, credentialIssuer,
                             issuerDid, status, signingAlg?: string,
                             holderKid?: string) {
    const { log, logArtifact, b64u, certificateHeaderForAsync, stsCrypto,
            VCI_VCT } = this.deps;
    // An extension, not the spec: draft-ietf-oauth-sd-jwt-vc defines no
    // DID-based issuer signature mechanism. When one is configured the iss
    // becomes the DID and a wallet resolves it for the verification key instead
    // of fetching /.well-known/jwt-vc-issuer. cnf.jwk is untouched — holder
    // binding is RFC 7800 either way, and a DID there would be nobody's
    // convention.
    log.debug("Entering VcIssuer.buildSdJwtVc().");
    const issuerId = issuerDid || credentialIssuer;
    logArtifact('SD-JWT VC', 'the claims it will assert, before any of them ' +
                             'are hidden',
                { subjectClaims: subjectClaims, holderJwk: holderJwk,
                  credentialIssuer: credentialIssuer });
    const now = Math.floor(Date.now() / 1000);
    // Everything the holder can choose to disclose, one Disclosure each. sub is
    // not among them: it stays a plain claim, so the credential always says who
    // it is about.
    const disclosures = Object.keys(subjectClaims)
      .filter((name) => { return name !== 'sub'; })
      .map((name) => {
        return this.makeDisclosure(name, subjectClaims[name]);
      });
    // A decoy digest: RFC 9901 section 4.2.5 — hash a random value so the count
    // of _sd entries does not reveal how many claims there really are.
    const decoy = b64u(stsCrypto.digest('sha256',
      Buffer.from(b64u(stsCrypto.randomBytes(16)), 'ascii')));
    const digests = disclosures.map((d) => { return d.digest; })
                               .concat([decoy])
                               .sort();

    const signer = await this.credentialSignerAsync(signingAlg, issuerId);
    const times = this.unlinkableTimes(now);
    const payload: Record<string, any> = {
      iss: issuerId,
      // `iat` too, rounded with the rest: the signer adds a precise one only
      // where the payload carries none (#187, RFC 9901 section 10.1).
      iat: times.nbf,
      nbf: times.nbf,
      exp: times.exp,
      vct: VCI_VCT,
      sub: subjectClaims.sub || 'urn:uuid:' + stsCrypto.randomUuid(),
      // BOUND TO THE PERSON'S DID (#693 phase 2b): `cnf.kid`, the DID URL
      // the proof named — RFC 7800 section 3.4's `kid` confirmation method,
      // which SD-JWT VC's `cnf` (section 3.2.2.2, "as defined in RFC7800")
      // admits beside the RECOMMENDED `jwk`. `sub` is unchanged: SD-JWT VC
      // says "There is no requirement for a binding to exist between sub and
      // cnf claims", and `sub` is who this issuer knows the credential is
      // about.
      cnf: holderKid ? { kid: holderKid } : { jwk: holderJwk },
      _sd_alg: 'sha-256',
      _sd: digests
    };
    // THE STATUS REFERENCE (draft-ietf-oauth-status-list section 6.2), in the
    // clear: a verifier has to find it without a Disclosure.
    if (status && status.status) {
      payload.status = status.status;
    }
    logArtifact('SD-JWT VC', 'before signing',
                { header: { alg: signer.alg, typ: 'dc+sd-jwt',
                            kid: signer.headerKid },
                  payload: payload,
                  disclosures: disclosures.map((d) => {
                    return { name: d.name, value: d.value, salt: d.salt,
                             digest: d.digest, encoded: d.encoded };
                  }),
                  decoyDigest: decoy });

    // iat is set above, rounded like nbf (#187); the signer adds one only to
    // a payload that has none.
    // `oid4vci.credentialCertificateHeader` decides the `x5c` / `x5u` — and
    // SD-JWT VC section 3.5 names `x5c` as one of the ways a verifier may find
    // the issuer's key, which is the case this setting exists for. The
    // ASYNCHRONOUS form (2026-11-04): a realm made a moment ago in a cluster
    // may not have its key's certificate in this process yet, and a
    // credential that silently left `x5c` off could not be verified offline
    // by the wallet holding it (`helpers.certificateHeaderForAsync()`).
    const issuerJwt = await stsCrypto.signJwsAsync(payload, signer.key, {
      algorithm: signer.alg,
      header: Object.assign(await certificateHeaderForAsync('vci-credential',
                                                            signer.alg,
                                                            signer.kid),
                            { alg: signer.alg, typ: 'dc+sd-jwt',
                              kid: signer.headerKid })
    });
    logArtifact('SD-JWT VC issuer-signed JWT', 'after signing', issuerJwt);

    // Combined Serialization: <JWT>~<D1>~...~<Dn>~ (the trailing ~ is required
    // when no Key Binding JWT is present).
    const serialized = [issuerJwt].concat(disclosures.map(
        (d) => { return d.encoded; })).join('~') + '~';
    logArtifact('SD-JWT VC', 'after signing, as it will be sent (Combined ' +
                             'Serialization)', serialized);
    log.debug("Leaving VcIssuer.buildSdJwtVc(). " + disclosures.length + " " +
        "disclosure(s) plus 1 decoy digest.");
    return { credential: serialized, disclosures: disclosures, payload: payload,
             decoy: decoy };
  }

  // A W3C Verifiable Credential secured as a JWT (OID4VCI format jwt_vc_json).
  //
  // The VC-JWT encoding of VCDM 1.1: the credential object goes in the `vc`
  // claim, and the JWT's own registered claims carry the parts that would
  // otherwise be duplicated inside it — iss is the issuer, sub the credential
  // subject, nbf/exp the validity window, jti the credential id.
  //
  // Two things to notice, because they are what the workflow is meant to show:
  // there are NO Disclosures and no _sd digests — every claim is in the clear
  // in the payload, so a holder presenting this discloses all of it; and holder
  // binding is the same cnf.jwk this issuer puts in an SD-JWT VC, but what
  // proves possession at presentation time is a Verifiable Presentation JWT
  // signed with that key rather than a Key Binding JWT.
  private async buildJwtVcJson(subjectClaims, holderJwk, credentialIssuer,
                               issuerDid, status, signingAlg?: string,
                               holderKid?: string) {
    const { log, logArtifact, certificateHeaderForAsync, stsCrypto,
            VCI_JWT_TYPES, VC_CONTEXT } = this.deps;
    // As for ldp_vc, naming the issuer by DID is ordinary in a W3C credential
    // rather than an extension — this is VCDM, and the DID goes in both the
    // JWT's iss and the credential's own issuer, which must agree. It is wired
    // here for the same reason it is wired there: issuerDidFor() can return a
    // DID for this format (the startup flag covers every JOSE-secured
    // configuration), and a builder that took the argument and ignored it would
    // issue https-named credentials from an issuer whose metadata said
    // otherwise.
    log.debug("Entering VcIssuer.buildJwtVcJson().");
    const issuerId = issuerDid || credentialIssuer;
    logArtifact('jwt_vc_json credential', 'the claims it will assert',
                { subjectClaims: subjectClaims, holderJwk: holderJwk,
                  credentialIssuer: credentialIssuer });
    const rounded = this.unlinkableTimes(Math.floor(Date.now() / 1000));
    const now = rounded.nbf;
    const exp = rounded.exp;
    const signer = await this.credentialSignerAsync(signingAlg, issuerId);
    // BOUND TO THE PERSON'S DID (#693 phase 2b), the credential IS about the
    // DID: VCDM 1.1's JWT encoding has `sub` "represent the id property
    // contained in the credentialSubject", and a DID there is the VCDM's own
    // holder binding; `cnf.kid` names the method the presentation must be
    // signed with, as `cnf.jwk` named the key.
    // `?versionId=` too (#1291): the credential is about the DID, and its
    // `cnf.kid` names the version.
    const holderDid = holderKid
      ? String(holderKid).replace(/[?#].*$/, '') : '';
    const subjectId = holderDid || subjectClaims.sub ||
                      ('urn:uuid:' + stsCrypto.randomUuid());

    // credentialSubject.id is the subject identifier; the rest of the claims
    // sit beside it. `sub` is not repeated inside as a claim of its own — it IS
    // the id.
    const credentialSubject = { id: subjectId };
    Object.keys(subjectClaims).forEach((name) => {
      if (name !== 'sub') {
        credentialSubject[name] = subjectClaims[name];
      }
    });

    const vc: Record<string, any> = {
      '@context': [VC_CONTEXT],
      type: VCI_JWT_TYPES,
      issuer: issuerId,
      issuanceDate: new Date(now * 1000).toISOString(),
      expirationDate: new Date(exp * 1000).toISOString(),
      credentialSubject: credentialSubject
    };
    // BOTH STATUS MECHANISMS: the credential is a W3C one, so Bitstring
    // Status List entries in `credentialStatus`, and a JWT, so the Token
    // Status List claim too. vc_status.ts's header says why one index serves
    // both.
    if (status && status.credentialStatus) {
      vc.credentialStatus = status.credentialStatus;
    }
    const payload: Record<string, any> = {
      iss: issuerId,
      sub: subjectId,
      iat: now,
      nbf: now,
      exp: exp,
      jti: 'urn:uuid:' + stsCrypto.randomUuid(),
      cnf: holderKid ? { kid: holderKid } : { jwk: holderJwk },
      vc: vc
    };
    if (status && status.status) {
      payload.status = status.status;
    }
    logArtifact('jwt_vc_json credential', 'before signing',
                { header: { alg: signer.alg, typ: 'JWT',
                            kid: signer.headerKid },
                  payload: payload });

    // `buildSdJwtVc()`'s reason for the asynchronous form.
    const token = await stsCrypto.signJwsAsync(payload, signer.key, {
      algorithm: signer.alg,
      header: Object.assign(await certificateHeaderForAsync('vci-credential',
                                                            signer.alg,
                                                            signer.kid),
                            { alg: signer.alg, typ: 'JWT',
                              kid: signer.headerKid })
    });
    logArtifact('jwt_vc_json credential', 'after signing, as it will be sent',
                token);
    log.debug("Leaving VcIssuer.buildJwtVcJson(). " +
              (Object.keys(credentialSubject).length - 1) +
              " claim(s), none of them selectively disclosable.");
    // `disclosures` is deliberately an empty array rather than absent: the
    // callers count them for logging, and "this format has none" is the honest
    // answer.
    return { credential: token, disclosures: [], payload: payload, vc: vc };
  }

  // ---------------------------------------------------------------------------
  // THE MEMBERS AN ldp_vc CREDENTIAL SUBJECT MAY CARRY, checked against the
  // context this process actually loaded rather than against a list.
  //
  // vc_claims.ts names a JSON-LD term per configurable attribute, and those
  // names were read off contexts/iya_identity_v1.json by hand. Two files
  // agreeing by hand is a drift waiting to happen, and the way this one would
  // announce itself is the worst available: jsonld canonicalizes with `safe:
  // true`, so an undefined term THROWS, inside a cryptosuite, at the moment a
  // wallet asks for a credential.
  //
  // So the term list is filtered through the context bbs2023.js loaded. A term
  // that is not in it is dropped with an error in the log — the credential is
  // one claim short, which is visible and survivable, where the throw is
  // neither. The context is fetched through that module's own document loader
  // so there is no second reader of that file to keep right.
  // ---------------------------------------------------------------------------
  private async identityContextTerms() {
    const { log, bbs2023, errorCodes } = this.deps;
    log.debug("Entering VcIssuer.identityContextTerms().");
    try {
      const loaded =
        await bbs2023.documentLoader(bbs2023.IDENTITY_CONTEXT_URL);
      const terms = (loaded && loaded.document &&
                     loaded.document['@context']) || {};
      log.debug("Leaving VcIssuer.identityContextTerms(). The context " +
                "defines " + Object.keys(terms).length + " term(s).");
      return terms;
    } catch (e) {
      log.debug("Caught in VcIssuer.identityContextTerms(): " +
                ((e && e.message) || e));
      // Cannot happen while the context ships with the service — bbs2023.js
      // reads it at require time and this service does not start without it
      // — but a caught failure here costs one claim and an uncaught one costs
      // the credential.
      log.error(errorCodes.tag('STS-VC-0004') +
                'the identity JSON-LD context could not be read; no ' +
                'configured claim will be put in an ldp_vc credential this ' +
                'time: ' + e.message);
      log.debug("Leaving VcIssuer.identityContextTerms(). It could not be " +
                "read.");
      return {};
    }
  }

  private async ldpSubjectMembers(subjectClaims) {
    const { log, errorCodes, vcClaims } = this.deps;
    log.debug("Entering VcIssuer.ldpSubjectMembers().");
    const members = vcClaims.ldpSubjectFrom(subjectClaims);
    const terms = await this.identityContextTerms();
    Object.keys(members).forEach((term) => {
      if (!Object.prototype.hasOwnProperty.call(terms, term)) {
        log.error(errorCodes.tag('STS-VC-0005') +
                  'vc_claims.js maps a configured attribute to the JSON-LD ' +
                  'term "' + term +
                  '", which contexts/iya_identity_v1.json does not ' +
                  'define; it is left out of this credential rather than ' +
                  'failing the signature.');
        delete members[term];
      }
    });
    const omitted = vcClaims.ldpOmitted();
    if (omitted.length) {
      log.debug("ldpSubjectMembers(): " + omitted.join(', ') + " is/are " +
                "configured and have no term in this format, so this " +
                "credential does not carry them.");
    }
    log.debug("Leaving VcIssuer.ldpSubjectMembers(). " +
              Object.keys(members).length + " member(s).");
    return members;
  }

  // ---------------------------------------------------------------------------
  // THE MANDATORY JSON POINTERS of an ldp_vc credential configuration
  // (#1878): `oid4vci.ldpVcDidMandatoryPointers` for the did:web one,
  // `oid4vci.ldpVcMandatoryPointers` for the plain one. Each pointer is held
  // to RFC 6901 here; one that names nothing in the credential is refused
  // by the cryptosuite as it groups the statements. Either refusal is the
  // configuration's fault and is STS-VC-0180.
  // ---------------------------------------------------------------------------
  private ldpMandatoryPointers(configId: string): string[] {
    const { log, config, vcBbs, errorCodes } = this.deps;
    log.debug("Entering VcIssuer.ldpMandatoryPointers(). " + configId);
    const key = this.deps.VCI_CONFIGS[configId] &&
      this.deps.VCI_CONFIGS[configId].issuerDid
      ? 'oid4vci.ldpVcDidMandatoryPointers'
      : 'oid4vci.ldpVcMandatoryPointers';
    const raw = config.value(key);
    const pointers = (Array.isArray(raw) ? raw : String(raw || '').split(','))
      .map(function (p: any): string { return String(p).trim(); })
      .filter(function (p: string): boolean { return p.length > 0; });
    void vcBbs;
    for (const pointer of pointers) {
      if (pointer.charAt(0) !== '/') {
        log.error(errorCodes.tag('STS-VC-0180') + key + ' holds "' +
                  pointer + '", which is not a JSON pointer (RFC 6901: ' +
                  'it starts with "/"); no ' + configId + ' credential ' +
                  'is issued until it is corrected.');
        log.debug("Leaving VcIssuer.ldpMandatoryPointers(). Not a pointer.");
        throw errorCodes.mark(new Error(key + ' holds "' + pointer +
                                        '", which is not a JSON pointer'),
                              'STS-VC-0180');
      }
    }
    log.debug("Leaving VcIssuer.ldpMandatoryPointers(). " +
              pointers.length + " pointer(s) from " + key + ".");
    return pointers;
  }

  // A W3C credential with an EMBEDDED bbs-2023 proof (OID4VCI format ldp_vc):
  // W3C Data Integrity BBS Cryptosuites v1.0's base proof since #1878
  // (`vc_bbs.ts`), the mandatory statements chosen per configuration.
  //
  // Async, unlike the other two, because canonicalization is — which is why
  // buildCredentialFor and the credential endpoint are async as well.
  //
  // Holder binding differs from the other formats by necessity: there is no
  // cnf.jwk here. The holder is named by credentialSubject.id, a did:jwk built
  // from the key it proved possession of, and what proves possession at a
  // sign-in is a Data Integrity proof by that did:jwk over the presentation
  // (`vc_data_integrity.ts`, rule 3at). This comment said did:key and "no
  // separate signature by the holder" until 2026-09-21, both since changed.
  private async buildLdpVc(subjectClaims, holderJwk, credentialIssuer,
                            issuerDid, status, holderKid?: string,
                            configId?: string) {
    const { log, logArtifact, b64u, bbsKeyPair, bbs2023, vcBbs,
            VCI_JWT_TYPES } = this.deps;
    // VC Data Model 2.0 is DID-native, so naming the issuer by DID here is
    // ordinary rather than an extension. The verification method moves with it:
    // a DID URL fragment into this issuer's DID document instead of a
    // dereferenceable https URL.
    log.debug("Entering VcIssuer.buildLdpVc().");
    const issuerId = issuerDid || credentialIssuer;
    const keys = await bbsKeyPair();
    // NAMED BY ITS KID (#49 P5): the realm's BBS key rotates, and a method id
    // that meant "whichever key is current" would resolve, after a rotation,
    // to a key this credential was not signed with.
    const bbsKid = this.deps.bbsKidOf(keys.publicKey);
    const bbsVerificationMethod = issuerDid ? issuerDid + '#' + bbsKid
                                            : credentialIssuer + '/bbs/keys/' +
                                              bbsKid;
    const now = Math.floor(Date.now() / 1000);
    // THE HOLDER, as the did:jwk of the key the wallet proved at issuance —
    // the one binding this format has, and what the holder's Data Integrity
    // proof must verify against at presentation. Built by the library that
    // verifies it, so the public members a key type needs (EC crv/x/y, OKP
    // crv/x, RSA n/e, AKP alg/pub) are one list: this wrote EC's four for
    // every key, so an Ed25519 or ML-DSA holder got a did:jwk naming no key.
    void b64u;
    //
    // BOUND TO THE PERSON'S DID (#693 phase 2b), the subject is that DID —
    // a did:jwk or a did:key the person proved — rather than the did:jwk of
    // the key; the holder's proof at presentation is still by its key.
    const subjectId = holderKid ? String(holderKid).replace(/[?#].*$/, '')
                                : this.deps.vcDataIntegrity.didJwkOf(holderJwk);
    const unsecured: Record<string, any> = {
      '@context': ['https://www.w3.org/ns/credentials/v2',
                   bbs2023.IDENTITY_CONTEXT_URL],
      type: VCI_JWT_TYPES,
      issuer: issuerId,
      validFrom: new Date(now * 1000).toISOString(),
      validUntil: new Date((now + this.credentialLifetimeSeconds()) * 1000)
        .toISOString(),
      credentialSubject: Object.assign(
        { id: subjectId }, await this.ldpSubjectMembers(subjectClaims))
    };
    if (status && status.credentialStatus) {
      unsecured.credentialStatus = status.credentialStatus;
    }
    logArtifact('ldp_vc credential', 'before signing', unsecured);
    // bbs-2023 is a Data Integrity suite like any other (#1368).
    const unsignable = stsCrypto.signaturePolicy.signCause('di', 'bbs-2023');
    if (unsignable) {
      log.debug("Leaving VcIssuer. bbs-2023 is not signed here.");
      throw errorCodes.mark(new Error(unsignable.message), unsignable.code);
    }
    // THE PRE-1.1 FORMAT, IN A REALM THAT ASKED FOR IT (#1878, rcbj's
    // decision): `oid4vc.bbs2023LegacyFormat`, off by default. The
    // credential is signed as iya-sts 1.0 signed it, under the label
    // `iya-bbs-2023-legacy`, and each one is logged (STS-VC-0183).
    if (this.deps.config.value('oid4vc.bbs2023LegacyFormat')) {
      const old = await bbs2023.legacyIssue(unsecured, {
        verificationMethod: bbsVerificationMethod,
        created: new Date(now * 1000).toISOString()
      }, keys.secretKey, keys.publicKey);
      const oldCheck = await bbs2023.legacyVerifyBase(old.credential,
                                                      keys.publicKey);
      if (!oldCheck.ok) {
        log.error(errorCodes.tag('STS-VC-0079') + 'vc_issuer: the ldp_vc ' +
                  'credential this issuer just built in the pre-1.1 format ' +
                  'does not verify under the key that signed it (' + bbsKid +
                  ').');
        log.debug("Leaving VcIssuer.buildLdpVc(). It does not verify.");
        throw new Error('the ldp_vc credential this issuer just ' +
                        'built does not verify');
      }
      log.warn(errorCodes.tag('STS-VC-0183') + 'an ldp_vc credential was ' +
               'issued in the pre-1.1 bbs-2023 format (' +
               bbs2023.LEGACY_CRYPTOSUITE + ') because ' +
               'oid4vc.bbs2023LegacyFormat is on in this realm.');
      logArtifact('ldp_vc credential', 'after signing (pre-1.1 format, ' +
                  old.statements.length + ' statements)', old.credential);
      log.debug("Leaving VcIssuer.buildLdpVc(). The pre-1.1 format.");
      return { credential: old.credential, disclosures: [],
               payload: old.credential,
               validFrom: unsecured.validFrom,
               validUntil: unsecured.validUntil };
    }
    const pointers = this.ldpMandatoryPointers(
      String(configId || this.deps.VCI_LDP_CONFIG_ID));
    let credential: any;
    try {
      credential = await vcBbs.createBaseProof(unsecured, {
        secretKey: keys.secretKey, publicKey: keys.publicKey,
        verificationMethod: bbsVerificationMethod,
        mandatoryPointers: pointers, proofPurpose: 'assertionMethod'
      });
    } catch (e) {
      log.debug("Caught in VcIssuer.buildLdpVc(): " +
                ((e && e.message) || e));
      // A pointer that names nothing in this credential is the only thing
      // the cryptosuite refuses a well-formed document for.
      const why = String((e && e.message) || e);
      if (/the JSON pointer|is not a JSON pointer|invalid escape/
            .test(why)) {
        log.error(errorCodes.tag('STS-VC-0180') + 'the ldp_vc mandatory ' +
                  'pointers ' + JSON.stringify(pointers) + ' do not fit ' +
                  'this credential: ' + ((e && e.message) || e));
        log.debug("Leaving VcIssuer.buildLdpVc(). A pointer refused.");
        throw errorCodes.mark(new Error('an ldp_vc mandatory pointer does ' +
                                        'not fit the credential'),
                              'STS-VC-0180');
      }
      log.debug("Leaving VcIssuer.buildLdpVc(). Not signed.");
      throw e;
    }

    // Verified immediately, by this service, before it is handed out: the
    // requirement is that the STS validate every crypto operation, and an
    // issuer that cannot verify its own output has no business emitting it.
    // The check regroups the statements with the proof's own HMAC key and
    // pointers, so it covers the canonical form as well as the signature.
    const check = await vcBbs.verifyBaseProof(credential, keys.publicKey);
    if (!check.ok) {
      // WHY IT DID NOT VERIFY, because the causes need different fixes and
      // the refusal alone names none (2026-09-22): the document hashing to a
      // different header (it canonicalizes differently than it did at
      // signing), or the same header and a signature that does not verify
      // under this public key — the signature or the KEY.
      log.error(errorCodes.tag('STS-VC-0079') +
                'vc_issuer: the ldp_vc credential this issuer just built ' +
                'does not verify under the key that signed it (' + bbsKid +
                '): ' + check.detail + ' ' +
                (check.headerMatches === false
                  ? 'The document does not canonicalise the way it did ' +
                    'when it was signed.'
                  : 'So the pair was tried against a control document: ' +
                    (await this.bbsPairWorks(keys)) + ' Secret ' +
                    (keys.secretKey ? keys.secretKey.length : 0) +
                    ' byte(s), public ' +
                    (keys.publicKey ? keys.publicKey.length : 0) +
                    ' byte(s), from ' + String(keys.source || 'unrecorded') +
                    '.'));
      log.debug("Leaving VcIssuer.buildLdpVc(). It does not verify.");
      throw new Error('the ldp_vc credential this issuer just ' +
                      'built does not verify');
    }

    logArtifact('ldp_vc credential',
                'after signing (' + check.nonMandatory + ' message(s), ' +
                check.mandatory + ' mandatory statement(s))',
                credential);
    log.debug("Leaving VcIssuer.buildLdpVc(). " + check.nonMandatory +
              " message(s), " + check.mandatory + " mandatory.");
    return { credential: credential, disclosures: [],
             payload: credential,
             validFrom: unsecured.validFrom,
             validUntil: unsecured.validUntil };
  }

  // An ISO mdoc (#1862). The document signer is minted on this call.
  // The status index is the one allocate() just took, and the list it
  // names is the document signer's CWT, not the JOSE Token Status List.
  private async buildMdoc(subjectClaims, holderJwk, credentialIssuer,
                          status, chosen) {
    const { log, config } = this.deps;
    log.debug("Entering VcIssuer.buildMdoc().");
    const mdocIssue = require('./vc_mdoc_issue');
    const authority = require('./mdoc_authority');
    const issuer = String(credentialIssuer || '').replace(/\/+$/, '');
    const alg = Number(chosen);
    const coseAlg = mdocIssue.nameOf(alg) ? alg : -7;
    // The document signer for the MSO's algorithm (#2687): the P-256 pair
    // for -7 and -9, otherwise the one holding that post-quantum key.
    const ensured = await authority.ensure(helpers.stsKeysFor(), issuer,
                                           mdocIssue.nameOf(coseAlg));
    const validFromMs = Date.now();
    const validUntilMs = validFromMs + this.mdocValidityMs();
    const elements = mdocIssue.elementsOf(subjectClaims, validFromMs,
                                          validUntilMs);
    // THE STATUS LIST IS SIGNED IN THE MSO's ALGORITHM (#2687), as the JOSE
    // list is in the credentials' (draft-ietf-oauth-status-list section
    // 11.3): the same bitstring, its URI naming the algorithm for a
    // post-quantum MSO (`vc_status.ts`'s `tslMdocUri()`).
    const { vcStatus } = this.deps;
    let statusRef = null;
    if (status && status.key !== undefined && status.key !== null &&
        String(status.key) !== '') {
      statusRef = { idx: Number(status.key),
                    uri: vcStatus.tslMdocUri(issuer, ensured.alg) };
    }
    const built = await mdocIssue.issue({
      holderJwk: holderJwk, elements: elements,
      doctype: String(config.value('oid4vci.mdocDoctype') || ''),
      namespace: String(config.value('oid4vci.mdocNamespace') || ''),
      validFromMs: validFromMs, validUntilMs: validUntilMs,
      signedMs: validFromMs, dsKey: ensured.dsKey, dsDer: ensured.dsDer,
      coseAlg: coseAlg, dsAlg: ensured.alg, status: statusRef
    });
    log.debug("Leaving VcIssuer.buildMdoc().");
    return built;
  }

  // Mint whichever format the requested configuration names.
  // WHO THE ACCESS TOKEN SAYS THE CREDENTIAL IS ABOUT, as one function because
  // it is now asked twice and the two answers must be the same string.
  //
  // subjectClaimsFrom() asks it to pick the person a credential describes; the
  // credential endpoint asks it so that buildCredentialFor() can tell the
  // directory whose the holder DID is. Written out at both sites, a change to
  // either — the day this reads `sub` before `preferred_username`, say — would
  // link a DID to a person nothing else here is filed under, and the symptom
  // would be a second directory entry rather than an error.
  // THE CONTROL FOR THE SELF-CHECK ABOVE (2026-09-22). *The statements and
  // the header match, therefore the halves are not a pair* is an INFERENCE
  // and it is not a sound one — a signature can fail for something neither
  // comparison covers. So on the failure path only, the same pair signs a
  // FIXED minimal document and verifies it: if that works, the pair is sound
  // and the fault is in the credential this issuer built; if it does not, the
  // pair really is broken and the key path is where to look. It costs
  // nothing in the ordinary case, because it runs only once a credential has
  // already failed to verify.
  private async bbsPairWorks(keys): Promise<string> {
    const { log } = this.deps;
    log.debug("Entering VcIssuer.bbsPairWorks().");
    try {
      const control = { '@context': ['https://www.w3.org/ns/credentials/v2'],
                        type: ['VerifiableCredential'],
                        issuer: 'did:example:control',
                        credentialSubject: { id: 'did:example:subject' } };
      const made = await this.deps.vcBbs.createBaseProof(control,
        { verificationMethod: 'did:example:control#bbs',
          secretKey: keys.secretKey, publicKey: keys.publicKey,
          mandatoryPointers: ['/issuer'] });
      const ok = await this.deps.vcBbs.verifyBaseProof(made, keys.publicKey);
      log.debug("Leaving VcIssuer.bbsPairWorks(). " + !!(ok && ok.ok));
      return (ok && ok.ok)
        ? 'the pair SIGNS AND VERIFIES a control document, so the halves ' +
          'ARE a pair and the fault is in the credential that was built.'
        : 'the pair FAILS on a control document too, so the public and ' +
          'secret halves are NOT a pair.';
    } catch (e) {
      // Diagnosis must never replace the refusal the caller is raising.
      log.debug("Caught in VcIssuer.bbsPairWorks(): " +
                ((e && e.message) || e));
      log.debug("Leaving VcIssuer.bbsPairWorks(). Threw.");
      return 'the control document could not be signed at all (' +
             ((e && e.message) || e) + ').';
    }
  }

  private holderNameFrom(accessToken) {
    const { log, jsonFromB64u } = this.deps;
    log.debug("Entering VcIssuer.holderNameFrom().");
    let t: any = {};
    try {
      const parts = String(accessToken || '').split('.');
      if (parts.length === 3) {
        t = jsonFromB64u(parts[1]) || {};
      }
    } catch (e) {
      log.debug("Caught in VcIssuer.holderNameFrom(): " +
                ((e && e.message) || e));
      // An opaque token, exactly as subjectClaimsFrom() treats one: the mock
      // default is the answer, not an error.
      t = {};
    }
    log.debug("Leaving VcIssuer.holderNameFrom().");
    return t.preferred_username || t.sub || 'mock-holder';
  }

  /**
   * The exact type name when `value` is `AgentCredential` or
   * `DelegationCredential`, as a string or as one element of an array.
   * A name that only contains one of those words is not one.
   *
   * @param value - a type, a vct, or a list of them
   * @returns the type name, or ''
   */
  static credentialTypeName(value: unknown): string {
    helpers.log.debug("Entering VcIssuer.credentialTypeName().");
    const texts: string[] = [];
    if (typeof value === 'string') {
      texts.push(value);
    } else if (Array.isArray(value)) {
      for (let i = 0; i < value.length; i++) {
        if (typeof value[i] === 'string') {
          texts.push(value[i]);
        }
      }
    }
    let found = '';
    for (let j = 0; j < texts.length; j++) {
      const text = texts[j].trim();
      if (text === AGENT_CREDENTIAL || text === DELEGATION_CREDENTIAL) {
        found = text;
        break;
      }
    }
    helpers.log.debug("Leaving VcIssuer.credentialTypeName().");
    return found;
  }

  /**
   * Whether this issuance is an agent credential or a delegation
   * credential. The configuration id, the request, the subject claims
   * and the stored configuration are asked, in that order. Any other
   * type is left on today's path.
   *
   * @param configId - the configuration's id
   * @param subjectClaims - the subject claims
   * @param configuration - the request, when the caller passed one
   * @returns the type name, or ''
   */
  private agentCredentialType(configId, subjectClaims, configuration): string {
    const { log, VCI_CONFIGS } = this.deps;
    log.debug("Entering VcIssuer.agentCredentialType().");
    // The object was only proved to be an object.
    const claims: UntypedConfiguration =
      subjectClaims && typeof subjectClaims === 'object' ?
        subjectClaims as UntypedConfiguration : {};
    const asked: UntypedConfiguration =
      configuration && typeof configuration === 'object' ?
        configuration as UntypedConfiguration : {};
    const stored: UntypedConfiguration =
      (VCI_CONFIGS[String(configId || '')] || {}) as UntypedConfiguration;
    const candidates = [configId, asked.type, asked.vct, claims.type,
      claims.types, claims.vct, stored.type, stored.vct];
    let found = '';
    for (let i = 0; i < candidates.length; i++) {
      const name = VcIssuer.credentialTypeName(candidates[i]);
      if (name) {
        found = name;
        break;
      }
    }
    log.debug("Leaving VcIssuer.agentCredentialType().");
    return found;
  }

  /**
   * The agent the configuration itself names: an agent DN, an agent
   * id, or `urn:uuid:` of that id. The OAuth client id is not read.
   * A subject claim is not read. The first text wins.
   *
   * @param configId - the configuration's id
   * @param configuration - the request, when the caller passed one
   * @returns the text, or ''
   */
  private configuredAgentText(configId, configuration): string {
    const { log, VCI_CONFIGS } = this.deps;
    log.debug("Entering VcIssuer.configuredAgentText().");
    // The object was only proved to be an object.
    const asked: UntypedConfiguration =
      configuration && typeof configuration === 'object' ?
        configuration as UntypedConfiguration : {};
    const stored: UntypedConfiguration =
      (VCI_CONFIGS[String(configId || '')] || {}) as UntypedConfiguration;
    const fields = [asked.agentDn, asked.agentId, asked.agent,
      stored.agentDn, stored.agentId, stored.agent];
    let text = '';
    for (let i = 0; i < fields.length; i++) {
      const field = fields[i];
      if (typeof field === 'string' && field.trim()) {
        text = field.trim();
        break;
      }
    }
    log.debug("Leaving VcIssuer.configuredAgentText().");
    return text;
  }

  /**
   * The configured agent, when the text is an agent id or a DN whose
   * immediate parent RDN is exactly `ou=agents`. A client id, a bare
   * username, and a DN under any other OU — including a later
   * `ou=agents` — are not one.
   *
   * @param text - the configuration's text
   * @param parties - `AgentDelegations`, for `party()`
   * @returns `{ uuid, identity }`, or null
   */
  private namedAgent(text, parties): { uuid: string,
      identity: string } | null {
    const { log } = this.deps;
    log.debug("Entering VcIssuer.namedAgent().");
    const name = typeof text === 'string' ? text.trim() : '';
    if (!name) {
      log.debug("Leaving VcIssuer.namedAgent(). Empty.");
      return null;
    }
    if (AGENT_UUID.test(name) && name.indexOf('=') < 0) {
      const id = name.toLowerCase();
      const bare = { uuid: id, identity: 'agent:' + id };
      log.debug("Leaving VcIssuer.namedAgent(). An id.");
      return bare;
    }
    const party = parties.party(name);
    if (!party || party.kind !== 'agent') {
      log.debug("Leaving VcIssuer.namedAgent(). Not an agent.");
      return null;
    }
    const identity = String(party.identity || '');
    const rest = identity.indexOf('agent:') === 0 ?
      identity.slice('agent:'.length) : '';
    const uuid = AGENT_UUID.test(rest) && rest.indexOf(',') < 0 ?
      rest.toLowerCase() : '';
    if (!uuid) {
      log.debug("Leaving VcIssuer.namedAgent(). No id.");
      return null;
    }
    const named = { uuid: uuid, identity: 'agent:' + uuid };
    log.debug("Leaving VcIssuer.namedAgent().");
    return named;
  }

  /**
   * The caller an access token this endpoint already verified names,
   * as the configuration `buildCredentialFor` reads. The subject is
   * that token's `sub`, and only when a directory read finds the
   * entry. A client id, `urn:sts:client:`, a username and
   * `preferred_username` are not read, and nothing here says the
   * entry is an administrator. Null when the token was not verified
   * or the entry cannot be read.
   *
   * @param presented - what `presentedIssuerToken()` accepted
   * @returns `{ caller }` for that entry, or null
   */
  private issuanceCallerFromToken(presented): any {
    const { log, stats } = this.deps;
    log.debug("Entering VcIssuer.issuanceCallerFromToken().");
    const token = presented && typeof presented === 'object' &&
      !Array.isArray(presented) ? presented : null;
    const claims = token && token.claims &&
      typeof token.claims === 'object' &&
      !Array.isArray(token.claims) ? token.claims : null;
    if (!token || token.verified !== true || !claims) {
      log.debug("Leaving VcIssuer.issuanceCallerFromToken(). " +
        "Not verified.");
      return null;
    }
    if (claims.jti && stats.isRevoked(claims.jti)) {
      log.debug("Leaving VcIssuer.issuanceCallerFromToken(). " +
        "Disowned.");
      return null;
    }
    const sub = typeof claims.sub === 'string' ? claims.sub.trim() : '';
    if (!sub || sub.toLowerCase().indexOf('urn:sts:client:') === 0 ||
        !/^urn:uuid:/i.test(sub)) {
      log.debug("Leaving VcIssuer.issuanceCallerFromToken(). " +
        "Not an entry subject.");
      return null;
    }
    try {
      const ldap = require('../ldap/ldap_server');
      const entry = ldap.entryByUuid(sub);
      if (!entry || !entry.dn) {
        log.debug("Leaving VcIssuer.issuanceCallerFromToken(). " +
          "No entry.");
        return null;
      }
      const uuid = String(ldap.entryUuidOf(entry) || '');
      const dn = String(entry.dn || '');
      const name = String(ldap.personNameOf(entry) || '');
      if (!uuid || !dn) {
        log.debug("Leaving VcIssuer.issuanceCallerFromToken(). " +
          "The entry has no subject.");
        return null;
      }
      const caller: any = {
        name: name,
        sub: 'urn:uuid:' + uuid,
        dn: dn,
        administrator: false
      };
      // An application entry is that entry. It is not an agent, and
      // its client id was not what selected it.
      const apps = ldap.normalizeDn(ldap.applicationsDn());
      const normalized = ldap.normalizeDn(dn);
      if (apps && normalized !== apps &&
          normalized.endsWith(',' + apps)) {
        caller.kind = 'application';
      }
      log.debug("Leaving VcIssuer.issuanceCallerFromToken().");
      return { caller: caller };
    } catch (e) {
      // The entry could not be read. The request's own subject is
      // not the caller on the strength of the token text.
      log.debug("Caught in VcIssuer.issuanceCallerFromToken(): " +
        ((e && e.message) || e));
      log.debug("Leaving VcIssuer.issuanceCallerFromToken(). " +
        "The directory read failed.");
      return null;
    }
  }

  /**
   * The caller the request names. A string is that person's name and
   * is not an administrator. Whitespace is nobody.
   *
   * @param configuration - the request, when the caller passed one
   * @returns the caller, or null
   */
  private issuanceCaller(configuration): any {
    const { log } = this.deps;
    log.debug("Entering VcIssuer.issuanceCaller().");
    if (!configuration || typeof configuration !== 'object') {
      log.debug("Leaving VcIssuer.issuanceCaller(). None.");
      return null;
    }
    const raw = configuration.caller;
    if (typeof raw === 'string') {
      const name = raw.trim();
      if (!name) {
        log.debug("Leaving VcIssuer.issuanceCaller(). Blank.");
        return null;
      }
      log.debug("Leaving VcIssuer.issuanceCaller(). A name.");
      return { name: name };
    }
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      log.debug("Leaving VcIssuer.issuanceCaller(). None.");
      return null;
    }
    log.debug("Leaving VcIssuer.issuanceCaller().");
    return raw;
  }

  /**
   * The caller's name, subject and DN. `clientId` is not one of them:
   * an OAuth client id is not the agent.
   *
   * @param caller - the caller record
   * @returns the texts that were named
   */
  private callerNames(caller): string[] {
    const { log } = this.deps;
    log.debug("Entering VcIssuer.callerNames().");
    const names: string[] = [];
    if (!caller || typeof caller !== 'object') {
      log.debug("Leaving VcIssuer.callerNames(). None.");
      return names;
    }
    const fields = [caller.name, caller.sub, caller.dn];
    for (let i = 0; i < fields.length; i++) {
      if (typeof fields[i] === 'string' && fields[i].trim()) {
        names.push(fields[i].trim());
      }
    }
    log.debug("Leaving VcIssuer.callerNames().");
    return names;
  }

  /**
   * The identity of a directory entry whose immediate parent RDN is
   * exactly `ou=agents`. A `urn:uuid:`, a bare id, a client id and a
   * DN under any other OU are not that entry.
   *
   * @param text - one caller field
   * @param parties - `AgentDelegations`, for `party()`
   * @returns the identity, or ''
   */
  private directoryAgentIdentity(text, parties): string {
    const { log } = this.deps;
    log.debug("Entering VcIssuer.directoryAgentIdentity().");
    if (typeof text !== 'string') {
      log.debug("Leaving VcIssuer.directoryAgentIdentity(). Not text.");
      return '';
    }
    const name = text.trim();
    if (!name || name.indexOf('=') < 0 || name.indexOf(',') < 0) {
      log.debug("Leaving VcIssuer.directoryAgentIdentity(). Not a DN.");
      return '';
    }
    const party = parties.party(name);
    if (!party || party.kind !== 'agent') {
      log.debug("Leaving VcIssuer.directoryAgentIdentity(). No.");
      return '';
    }
    const identity = String(party.identity || '');
    log.debug("Leaving VcIssuer.directoryAgentIdentity().");
    return identity;
  }

  /**
   * Whether the caller is that agent. `kind === 'application'` is not
   * an agent, and is not resolved to the entry to become one. An
   * agent DN is compared by identity. A client id is not.
   *
   * @param caller - the caller record
   * @param identity - the configured agent's identity
   * @param parties - `AgentDelegations`, for `party()`
   * @returns whether the caller is that entry
   */
  private callerIsThisAgent(caller, identity, parties): boolean {
    const { log } = this.deps;
    log.debug("Entering VcIssuer.callerIsThisAgent().");
    if (!caller || caller.kind === 'application' || !identity) {
      log.debug("Leaving VcIssuer.callerIsThisAgent(). No.");
      return false;
    }
    const names = this.callerNames(caller);
    let yes = false;
    for (let i = 0; i < names.length; i++) {
      if (this.directoryAgentIdentity(names[i], parties) === identity) {
        yes = true;
        break;
      }
    }
    log.debug("Leaving VcIssuer.callerIsThisAgent(). " + yes);
    return yes;
  }

  /**
   * Whether the caller is the agent's stored owner. The owner is a
   * person, a group or an application. An agent DN is not the owner
   * of another agent, including when the stored owner is one. A bare
   * username and a client id are not resolved to a DN.
   *
   * @param caller - the caller record
   * @param ownerDn - the stored owner
   * @param parties - `AgentDelegations`, for `party()`
   * @returns whether the caller is that owner
   */
  private callerIsOwner(caller, ownerDn, parties): boolean {
    const { log } = this.deps;
    log.debug("Entering VcIssuer.callerIsOwner().");
    const owner = typeof ownerDn === 'string' ? parties.party(ownerDn) : null;
    if (!owner || owner.kind === 'agent') {
      log.debug("Leaving VcIssuer.callerIsOwner(). No owner.");
      return false;
    }
    const names = this.callerNames(caller);
    let yes = false;
    for (let i = 0; i < names.length; i++) {
      if (this.directoryAgentIdentity(names[i], parties)) {
        continue;
      }
      const party = parties.party(names[i]);
      if (party && party.identity === owner.identity) {
        yes = true;
        break;
      }
    }
    log.debug("Leaving VcIssuer.callerIsOwner(). " + yes);
    return yes;
  }

  /**
   * The agent entry the configuration named, read by its id. Anything
   * that is not that id is not looked up: a client id must not be
   * resolved to an entry to gain authority.
   *
   * @param uuid - the agent id
   * @returns the register's view, or null
   */
  private heldAgent(uuid: string): any {
    const { log } = this.deps;
    log.debug("Entering VcIssuer.heldAgent().");
    if (!uuid || !AGENT_UUID.test(uuid)) {
      log.debug("Leaving VcIssuer.heldAgent(). Not an id.");
      return null;
    }
    try {
      const agents = require('../common/agents');
      const listed = agents.list({ agent: uuid });
      const view = listed && listed.kind === 'one' ? listed.agent : null;
      if (!view || String(view.id || '').toLowerCase() !==
          uuid.toLowerCase()) {
        log.debug("Leaving VcIssuer.heldAgent(). None.");
        return null;
      }
      log.debug("Leaving VcIssuer.heldAgent(). Found.");
      return view;
    } catch (e) {
      // The entry could not be read. The caller is not treated as
      // the agent or the owner on the strength of the request.
      log.debug("Caught in VcIssuer.heldAgent(): " +
        ((e && e.message) || e));
      log.debug("Leaving VcIssuer.heldAgent(). Threw.");
      return null;
    }
  }

  /**
   * A refusal the credential endpoint can record. The code is marked
   * and is not a JSON field. The sentence is the body.
   *
   * @param code - `STS-AGENT-0081` or `STS-AGENT-0106`
   * @param sentence - the sentence the other module already uses
   * @returns the refusal
   */
  private agentRefusal(code: string, sentence: string): any {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering VcIssuer.agentRefusal().");
    const out: any = { ok: false, errors: [sentence] };
    Object.defineProperty(out, 'code', {
      value: code, writable: true, configurable: true, enumerable: false
    });
    Object.defineProperty(out, 'message', {
      value: sentence, writable: true, configurable: true,
      enumerable: false
    });
    Object.defineProperty(out, 'credentialRequestDenied', {
      value: true, writable: true, configurable: true, enumerable: false
    });
    codes.mark(out, code);
    // error-code: none — the caller's code, tagged here
    log.error(codes.tag(code) + 'oid4vc: ' + sentence);
    log.debug("Leaving VcIssuer.agentRefusal().");
    return out;
  }

  /**
   * Whether this caller may be issued the credential. The caller is
   * that agent, its stored owner, or an administrator. Development
   * mode is not consulted. A missing caller is a refusal.
   *
   * @param configId - the configuration's id
   * @param configuration - the request
   * @param agentType - `AgentCredential` or `DelegationCredential`
   * @returns `{ ok: true }`, or `{ ok: false, refused }`
   */
  private decideAgentIssuance(configId, configuration, agentType) {
    const { log } = this.deps;
    log.debug("Entering VcIssuer.decideAgentIssuance(). " + agentType);
    let parties;
    try {
      const loaded = require('../common/agent_delegations');
      parties = loaded.AgentDelegations;
    } catch (e) {
      // Without the relationship module the credential cannot be
      // checked, and an unchecked agent credential is not issued.
      log.debug("Caught in VcIssuer.decideAgentIssuance(): " +
        ((e && e.message) || e));
      const refused = this.agentRefusal(AGENT_RELATIONSHIP_CODE,
        AGENT_EMPTY_SENTENCE);
      log.debug("Leaving VcIssuer.decideAgentIssuance(). No module.");
      return { ok: false, refused: refused };
    }
    const named = this.namedAgent(
      this.configuredAgentText(configId, configuration), parties);
    if (!named) {
      const refused = this.agentRefusal(AGENT_PARTY_CODE,
        AGENT_NAME_SENTENCE);
      log.debug("Leaving VcIssuer.decideAgentIssuance(). No agent.");
      return { ok: false, refused: refused };
    }
    const caller = this.issuanceCaller(configuration);
    const names = this.callerNames(caller);
    const admin = !!(caller && caller.administrator === true);
    if (names.length === 0 && !admin) {
      const refused = this.agentRefusal(AGENT_PARTY_CODE,
        AGENT_NAME_SENTENCE);
      log.debug("Leaving VcIssuer.decideAgentIssuance(). No caller.");
      return { ok: false, refused: refused };
    }
    if (admin) {
      log.debug("Leaving VcIssuer.decideAgentIssuance(). " +
        "Administrator.");
      return { ok: true };
    }
    const view = this.heldAgent(named.uuid);
    const entryIdentity = view ?
      ('agent:' + String(view.id || '').toLowerCase()) : '';
    const dnIdentity = view ?
      this.directoryAgentIdentity(view.dn, parties) : '';
    const same = !!view && (entryIdentity === named.identity ||
      dnIdentity === named.identity);
    if (same &&
        this.callerIsThisAgent(caller, named.identity, parties)) {
      log.debug("Leaving VcIssuer.decideAgentIssuance(). The agent.");
      return { ok: true };
    }
    if (same && this.callerIsOwner(caller, view.owner, parties)) {
      log.debug("Leaving VcIssuer.decideAgentIssuance(). The owner.");
      return { ok: true };
    }
    let party = false;
    for (let i = 0; i < names.length; i++) {
      if (parties.party(names[i])) {
        party = true;
        break;
      }
    }
    const code = party ? AGENT_RELATIONSHIP_CODE : AGENT_PARTY_CODE;
    const sentence = party ? AGENT_EMPTY_SENTENCE : AGENT_PARTY_SENTENCE;
    const refused = this.agentRefusal(code, sentence);
    log.debug("Leaving VcIssuer.decideAgentIssuance(). Refused.");
    return { ok: false, refused: refused };
  }

  /**
   * Re-reads the live delegation for a presented agent or delegation
   * credential. Scope, audience and status inside the credential are
   * not the relationship. Any other credential is not asked.
   *
   * @param presented - the presented credential
   * @returns `{ ok, authority }`, or a refusal
   */
  presentCredential(presented) {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering VcIssuer.presentCredential().");
    const body = presented && typeof presented === 'object' ? presented : {};
    const agentType = this.agentCredentialType(body.configId, body, body);
    if (!agentType) {
      log.debug("Leaving VcIssuer.presentCredential(). Not those types.");
      return { ok: true, authority: false };
    }
    let lived;
    try {
      const delegations = require('../common/agent_delegations');
      lived = delegations.live(body.delegator, body.delegate);
    } catch (e) {
      // A presentation that cannot be re-read is not accepted on
      // the strength of the credential's own claims.
      log.debug("Caught in VcIssuer.presentCredential(): " +
        ((e && e.message) || e));
      const refused = this.agentRefusal(AGENT_RELATIONSHIP_CODE,
        AGENT_EMPTY_SENTENCE);
      log.debug("Leaving VcIssuer.presentCredential(). Threw.");
      return refused;
    }
    // A live delegation whose agent may not use it now is shown as no
    // relationship either: the agent is held, suspended or compromised.
    const used = lived && lived.ok === true
      ? require('../common/agent_issuance').mayUse({ door: 'oid4vc',
        relationshipId: String(lived.relationship.id) }, []) : null;
    if (used && !used.ok) {
      const refused = this.agentRefusal(used.refused.code,
        'The agent may not do this now.');
      log.debug("Leaving VcIssuer.presentCredential(). " +
        used.refused.code);
      return refused;
    }
    if (used) {
      log.debug("Leaving VcIssuer.presentCredential().");
      return { ok: true, authority: false };
    }
    const errors = lived && lived.errors;
    const sentence = errors && errors[0] ? String(errors[0]) :
      AGENT_EMPTY_SENTENCE;
    const marked = codes.codeOf(lived);
    const code = marked === AGENT_PARTY_CODE ? AGENT_PARTY_CODE :
      AGENT_RELATIONSHIP_CODE;
    const refused = this.agentRefusal(code, sentence);
    log.debug("Leaving VcIssuer.presentCredential(). Refused.");
    return refused;
  }

  // `person` is the subject a VERIFIED, undisowned access token named (see
  // signInSubjectOf()), or ''. It files the credential under that person on
  // the issued register, which an ldp_vc's own subject — a did:jwk — cannot.
  /**
   * Builds one credential in a configuration's format, with a status index
   * allocated for it.
   *
   * @param configId - the configuration's id
   * @param subjectClaims - the subject claims
   * @param holderJwk - the holder's key
   * @param credentialIssuer - the credential issuer's URL
   * @param issuerDid - the issuer's DID, or '' for its URL
   * @param holderName - the holder's username
   * @param person - the subject a verified, undisowned access token named, or
   *   ''
   * @param signingAlg - the algorithm its offer chose, or '' for the
   *   configured one; one the configuration does not allow is refused
   * @param holderKid - the DID URL the credential is bound to, for a
   *   configuration bound to the person's DID (#693); '' binds to the key
   * @param configuration - for an agent or delegation credential, the
   *   agent the configuration names and the caller; absent otherwise
   * @returns `{ credential, disclosures, payload, ... }`, or, for an
   *   agent or delegation credential, `{ ok, authority, credential }`
   *   with no token and no scope
   */
  async buildCredentialFor(configId, subjectClaims, holderJwk,
                           credentialIssuer, issuerDid,
                           holderName, person?: string,
                           signingAlg?: string, holderKid?: string,
                           configuration?: any) {
    const { log, stats, vciFormatOf, vcStatus, vciSigningAlgsFor } = this.deps;
    log.debug("Entering VcIssuer.buildCredentialFor(). configId=" + configId);
    // AN AGENT OR DELEGATION CREDENTIAL (#3028) is admitted here, before
    // a status index is taken, because this is the one function both
    // credential endpoints and every format already meet. Development
    // mode does not skip it: a missing caller is a refusal in either
    // mode. The holder name and the sign-in subject are not the caller.
    // The credential confers no authority and is not a token, so a
    // caller who may receive one is answered before anything is signed.
    const agentType = this.agentCredentialType(configId, subjectClaims,
      configuration);
    if (agentType) {
      const decision = this.decideAgentIssuance(configId, configuration,
        agentType);
      if (decision.ok !== true) {
        log.debug("Leaving VcIssuer.buildCredentialFor(). Refused.");
        throw decision.refused;
      }
      const issued = {
        ok: true,
        authority: false,
        credential: { type: [agentType] }
      };
      log.debug("Leaving VcIssuer.buildCredentialFor(). No token.");
      return issued;
    }
    const format = vciFormatOf(configId);
    // THE ALGORITHM AN OFFER CHOSE (2026-10-16) is checked again here, at
    // the one point every format and both endpoints meet: the portal
    // checked it when the offer was made, and the configured algorithm may
    // have changed since. A JOSE algorithm only — ldp_vc is bbs-2023.
    let chosen = String(signingAlg || '');
    // An mdoc is signed with the first of its configuration's COSE list
    // unless the offer named another of it (#1862): -7, or since #2687 the
    // post-quantum algorithm `oid4vci.mdocSigningAlgorithm` names. The JOSE
    // compatibility check does not apply: those identifiers are not JWS
    // algorithms. A post-quantum setting the realm cannot sign in now
    // (`keys.postQuantumSigning` off, the wallet compatibility mode on, the
    // signature policy) is REFUSED here, before a status index is taken, and
    // nothing is signed classically in its place (#657's rule).
    if (format === 'mso_mdoc') {
      const mdocIssue = require('./vc_mdoc_issue');
      const configured = String(this.deps.config.value(
        'oid4vci.mdocSigningAlgorithm') || 'ES256');
      const configuredId = mdocIssue.postQuantumAlgs()[configured];
      if (!chosen) {
        chosen = configuredId !== undefined ? String(configuredId) : '-7';
      }
      const refused = mdocIssue.signingRefusal(chosen);
      if (refused) {
        log.debug("Leaving VcIssuer.buildCredentialFor(). The mdoc's " +
                  "algorithm is refused: " + refused.code);
        throw refused;
      }
    }
    // THE WALLET COMPATIBILITY MODE (#657) refuses a post-quantum or
    // composite algorithm here, before a status index is allocated, and
    // signs nothing in its place (STS-VC-0152): the offer's choice, else the
    // configured one. ldp_vc is bbs-2023 and an mdoc is COSE, and neither
    // is this mode's.
    if (format !== 'ldp_vc' && format !== 'mso_mdoc') {
      const effective = chosen || String(this.deps.config.value(
        'oid4vci.credentialSigningAlgorithm') || 'RS256');
      const refused = VcAlgorithms.signingRefusal(effective, chosen ?
        'the offer\'s signingAlg' : 'oid4vci.credentialSigningAlgorithm');
      if (refused) {
        log.debug("Leaving VcIssuer.buildCredentialFor(). Wallet " +
                  "compatibility mode.");
        throw refused;
      }
      // THE REALM'S SIGNING LIST (#2771), of both: the algorithm the offer
      // chose, and the configured one whatever the offer chose, because it
      // signs the status list this credential names and a verifier could
      // not read the status of a credential whose list is refused.
      const unlisted = (chosen ? VcAlgorithms.credentialRefusal(chosen,
        'the offer\'s signingAlg') : null) ||
        VcAlgorithms.credentialRefusal(VcAlgorithms.credentialAlg(),
          'oid4vci.credentialSigningAlgorithm');
      if (unlisted) {
        log.debug("Leaving VcIssuer.buildCredentialFor(). Not a listed " +
                  "algorithm.");
        throw unlisted;
      }
    }
    if (chosen && vciSigningAlgsFor(configId).indexOf(chosen) < 0) {
      throw new Error('the offer chose ' + chosen + ', which ' + configId +
                      ' credentials are not signed with: ' +
                      vciSigningAlgsFor(configId).join(', '));
    }
    const jwsAlg = format === 'ldp_vc' || format === 'mso_mdoc' ? ''
      : chosen;
    // THE STATUS-LIST INDEX FIRST (vc_status.ts), because the reference is
    // signed into the credential.
    // ITS ENTRY LASTS AS LONG AS THE CREDENTIAL (#1590): an mdoc's validity
    // is its own setting, and a JWT's `exp` is rounded up to the hour, so an
    // entry of the plain lifetime ended first, and a revoked credential read
    // VALID once it had. `attach()` raises it to what was signed.
    const status = await vcStatus.allocate({
      base: credentialIssuer, format: format, configId: configId,
      expiresAt: this.statusExpiryFor(format) });
    let built;
    switch (format) {
      case 'mso_mdoc':
        built = await this.buildMdoc(subjectClaims, holderJwk,
                                     credentialIssuer, status, chosen);
        break;
      case 'ldp_vc':
        built = await this.buildLdpVc(subjectClaims, holderJwk,
                                      credentialIssuer, issuerDid, status,
                                      holderKid || '', configId);
        break;
      case 'jwt_vc_json':
        built = await this.buildJwtVcJson(subjectClaims, holderJwk,
                                          credentialIssuer, issuerDid, status,
                                          jwsAlg, holderKid || '');
        break;
      default:
        built = await this.buildSdJwtVc(subjectClaims, holderJwk,
                                        credentialIssuer, issuerDid, status,
                                        jwsAlg, holderKid || '');
        break;
    }
    // Counted here, at the one point all three formats meet. The expiry is read
    // from whichever member the format uses to state it — `exp` in the two JWT
    // forms, `validUntil` in the Data Integrity one — because the console's
    // "still valid" column has to mean the same thing across all three or it
    // means nothing.
    const payload = built.payload || {};
    const expiresAt = payload.exp ? payload.exp * 1000
      : (Date.parse((built.credential &&
                     built.credential.validUntil) || '') || 0);
    const subject = payload.sub ||
                    (payload.credentialSubject &&
                     payload.credentialSubject.id) ||
                    subjectClaims.sub || '';

    const artifact = stats.recordCredential(format, {
      configId: configId,
      subject: subject,
      person: person && person !== subject ? person : '',
      expiresAt: expiresAt
    });
    vcStatus.attach(status.key, artifact && artifact.key, expiresAt);
    built.artifactKey = (artifact && artifact.key) || '';
    built.statusKey = status.key;
    built.expiresAt = expiresAt;
    // The credential's subject identifier, when it is a DECENTRALIZED
    // IDENTIFIER, is a SECOND identity and gets its own record — and its own
    // directory entry.
    //
    // It is not the same person as the one recorded in subjectClaimsFrom():
    // that is whoever the access token named, and this is the holder key the
    // wallet proved possession of, turned into a did:jwk by buildLdpVc(). One
    // wallet asking for credentials for one person can hold several, and a
    // directory that filed them all under the access token's name could not
    // tell them apart.
    //
    // Guarded on `did:` deliberately, and the two formats that are NOT DIDs are
    // why: an SD-JWT VC's subject is the access token's own `sub` (already
    // recorded above, so a second call would only double the count), and where
    // the token carries no sub at all it is a `urn:uuid:` minted fresh for this
    // one credential. Recording those would put a directory entry per issuance
    // in a store with a fixed maximum, and evict real people to hold
    // identifiers nothing will ever present again.
    //
    // One call per credential rather than per request, which is the right grain
    // here: a batch of three proofs is three holder keys and therefore three
    // DIDs.
    if (/^did:[a-z0-9]+:/i.test(subject)) {
      stats.recordAuthentication({
        presented: subject,
        // WHOSE DID IT IS, which this function knows and nothing downstream can
        // work out. The DIRECTORY uses it to put this identifier on that
        // person's entry rather than on a second one named by a digest — see
        // didPlan() in ldap_server.js, where the reversal of the paragraph
        // above is argued. The two records stay two: /admin/users still shows
        // the DID as its own identity, because a holder key and the person a
        // credential is about are genuinely different things to have seen.
        linkedTo: holderName,
        protocol: 'OpenID4VCI',
        method: 'credential subject (' + format + ', bound to the holder ' +
                'key the wallet proved possession of)',
        note: 'The subject identifier of an issued credential. It is a DID ' +
              'rather than a name, and nobody authenticated as it — the ' +
              'wallet proved possession of the key it is derived from.'
      });
    }
    log.debug("Leaving VcIssuer.buildCredentialFor(). Minted one " + format +
              " credential.");
    return built;
  }

  // ---------------------------------------------------------------------------
  // WHICH CREDENTIALS MAY LATER SIGN SOMEBODY IN (2026-09-17, #38).
  //
  // `vc_issued.ts` is the register and its header is the argument; this is
  // the issuer's half, in two calls. `signInSubjectOf()` is asked while the
  // access token is still in hand — the deferred endpoint is reached with a
  // transaction id and a possibly different token, so what the ORIGINAL
  // request established is carried on the deferred record rather than asked
  // again of whatever turns up later. `rememberIssued()` writes one row per
  // credential actually handed over, at the two places a credential leaves.
  //
  // **THE CREDENTIAL IS UNCHANGED.** Its `sub` was already the access token's,
  // which for a person this realm authenticated is `urn:uuid:<entryUUID>`;
  // nothing is added to it, because what the register knows — that this
  // realm VERIFIED the token that named the subject — is not something a
  // claim in the credential could prove to anybody but this realm, which has
  // the register anyway.
  // ---------------------------------------------------------------------------
  //
  // **A DISOWNED TOKEN COUNTS AS UNVERIFIED HERE (2026-09-17).** A sign-out
  // marks the session's access tokens revoked (`stats.revoke()`), and a token
  // still inside its `exp` verifies all the same. Counted as verified, it let
  // whoever still held it mint a credential that signs its subject in at
  // `/authn/wallet` — a sign-out undone by the token it was meant to cut off.
  // The credential is still ISSUED on such a token, as it always was (this
  // endpoint has never consulted revocation, and refusing is a separate
  // decision); what it no longer gets is the register row.
  private signInSubjectOf(presented: any): string {
    const { log, stats, vcIssued, VCI_CONFIGS } = this.deps;
    log.debug("Entering VcIssuer.signInSubjectOf().");
    const scopes = Object.keys(VCI_CONFIGS).map(function (id) {
      return VCI_CONFIGS[id].scope;
    });
    const claims = presented && presented.claims;
    const disowned = !!(claims && claims.jti && stats.isRevoked(claims.jti));
    if (disowned) {
      log.debug("VcIssuer.signInSubjectOf(): the access token was disowned " +
                "by a sign-out, so it verifies nobody for sign-in.");
    }
    const subject = vcIssued.subjectFromToken(claims,
      !!(presented && presented.verified) && !disowned, scopes);
    log.debug("Leaving VcIssuer.signInSubjectOf(). " +
              (subject ? "A person this realm verified." : "Nobody."));
    return subject;
  }

  // ---------------------------------------------------------------------------
  // A CREDENTIAL BOUND TO THE PERSON'S DID (#693 phase 2b), asked at the
  // credential endpoint and again when a deferred one is collected: why
  // these proofs may not bind this person's credential, or null.
  //
  //   * every proof names a DID (`kid`), never a bare key — a `jwk` proof
  //     and the `attestation` proof type name none (STS-VC-0145);
  //   * a PERSON stands behind the token: a subject this realm verified, not
  //     disowned, granted for credential issuance and naming an entry now —
  //     `signInSubjectOf()`'s answer, because a development token this realm
  //     did not verify could name anybody (STS-VC-0146);
  //   * that person's account is not disabled (STS-VC-0147);
  //   * every DID is one THEY PROVED with their wallet
  //     (`siop.provenSubjectsOf()`): enrolled for nobody — never, or removed
  //     since — is STS-VC-0148, enrolled for them by an administrator by
  //     value is STS-VC-0149, and somebody else's is STS-VC-0150.
  //
  // A batch's copies are each bound to their own proof's DID, which a wallet
  // sends as one DID in every proof; nothing here makes them unlinkable,
  // which is why the binding is a configuration's choice.
  // ---------------------------------------------------------------------------
  private didBindingRefusal(person: string, kids: string[],
                            format?: string): any {
    const { log, nameForSubject, accountDisabled, provenSubjectsOf,
            enrolledSubjectsOf, selfIssuedOwnerOf } = this.deps;
    log.debug("Entering VcIssuer.didBindingRefusal(). " + kids.length +
              " proof(s).");
    const refuse = function (code: string, error: string,
                             description: string): any {
      log.debug("Leaving VcIssuer.didBindingRefusal(). " + code);
      return { errorCode: code, error: error, description: description };
    };
    if (!kids.length || kids.some(function (kid) { return !kid; })) {
      return refuse('STS-VC-0145', 'invalid_proof', 'This credential is ' +
        'bound to your DID: every proof must name its key by a kid that is ' +
        'a did:jwk or did:key URL, not by a jwk or a key attestation.');
    }
    const username = person ? String(nameForSubject(person) || '') : '';
    if (!username) {
      return refuse('STS-VC-0146', 'credential_request_denied', 'This ' +
        'credential is bound to the DID of the person the access token ' +
        'names, and this token names nobody this issuer can vouch for (it ' +
        'was not verified here, was revoked by a sign-out, was not granted ' +
        'for credential issuance, or names no account).');
    }
    if (accountDisabled(username)) {
      return refuse('STS-VC-0147', 'credential_request_denied', 'The ' +
        'account this credential would be about is disabled.');
    }
    const proved = (provenSubjectsOf(username) || []).map(function (one) {
      return String(one && one.subject || '');
    });
    const rows = enrolledSubjectsOf(username) || [];
    const enrolled = rows.map(function (one) {
      return String(one && one.subject || '');
    });
    for (const kid of kids) {
      // A versioned DID URL (#1291) names its DID before the `?`.
      const did = String(kid).replace(/[?#].*$/, '');
      // A did:web THIS REALM PUBLISHES (#1291) binds a JOSE credential,
      // whose `cnf.kid` names the version; an ldp_vc has no `cnf` and its
      // subject is the bare DID, so nothing in it would say which version
      // of the keys the holder proved.
      if (/^did:web:/.test(did) && format === 'ldp_vc') {
        return refuse('STS-VC-0166', 'invalid_proof', 'An ldp_vc names ' +
          'its holder by the DID alone, with no version of its keys, so ' +
          'it is not bound to a did:web; prove with a did:jwk or did:key, ' +
          'or ask for a dc+sd-jwt or jwt_vc_json.');
      }
      if (proved.indexOf(did) >= 0) {
        continue;
      }
      // A DID this realm published whose key no wallet proved (#1291):
      // `realm` custody's key never leaves the realm, and an `issued` one
      // is proved — becoming `wallet` — on the portal first.
      const row = rows.filter(function (one: any) {
        return one && one.subject === did;
      })[0];
      if (row && (row.proof === 'realm' || row.proof === 'issued')) {
        return refuse('STS-VC-0165', 'invalid_proof', 'The proof\'s DID ' +
          'was published for you with a key ' + (row.proof === 'realm'
            ? 'this realm keeps, which no wallet holds, so a credential is ' +
              'not bound to it.'
            : 'this realm handed over, and nobody has proved it with a ' +
              'wallet. Prove it on your portal\'s Self-issued IDs page, ' +
              'then ask again.'));
      }
      if (enrolled.indexOf(did) >= 0) {
        return refuse('STS-VC-0149', 'invalid_proof', 'The proof\'s DID ' +
          'was enrolled for you by an administrator and never proved. ' +
          'Prove it with your wallet on your portal\'s Self-issued IDs ' +
          'page, then ask again.');
      }
      const owner = String(selfIssuedOwnerOf(did) || '');
      if (owner && owner !== username) {
        return refuse('STS-VC-0150', 'invalid_proof', 'The proof\'s DID ' +
          'is enrolled for somebody else, and this credential is bound to ' +
          'a DID of yours.');
      }
      return refuse('STS-VC-0148', 'invalid_proof', 'The proof\'s DID is ' +
        'not one you have enrolled here (or it was removed). Enrol it with ' +
        'your wallet on your portal\'s Self-issued IDs page, then ask ' +
        'again.');
    }
    log.debug("Leaving VcIssuer.didBindingRefusal(). Every DID is " +
              username + "'s.");
    return null;
  }

  // THE CHANNEL A CREDENTIAL REQUEST CAME BY (#1021): a browser sends an
  // Origin header on a cross-origin POST and a native wallet sends none, so
  // `web` is a web wallet and `app` a native one. Nothing the wallet says
  // about itself is read; the header is the browser's. The reports draw it.
  static channelOf(req: any): string {
    const log = helpers.log;
    log.debug("Entering VcIssuer.channelOf().");
    const origin = String((req && req.headers && req.headers.origin) || '');
    const channel = origin && origin !== 'null' ? 'web' : 'app';
    log.debug("Leaving VcIssuer.channelOf(). " + channel);
    return channel;
  }

  // The holder key's algorithm, as the passkey report names one (#1021).
  static holderAlgOf(jwk: any): string {
    const log = helpers.log;
    log.debug("Entering VcIssuer.holderAlgOf().");
    let name = '';
    try {
      const credentials = require('../common/credentials');
      name = jwk ? String(credentials.Credentials.keyAlgorithm(
        { publicKeyJwk: jwk }).name || '') : '';
    } catch (e) {
      // A key the passkey namer does not know (an unusual curve): the row
      // says nothing rather than something wrong.
      log.debug("Caught in VcIssuer.holderAlgOf(): " +
        ((e && (e as any).message) || e));
      name = '';
    }
    log.debug("Leaving VcIssuer.holderAlgOf(). " + name);
    return name;
  }

  private rememberIssued(issued: any[], holderJwks: any[], configId: string,
                         subject: string, attestations?: any[],
                         notificationId?: string,
                         holderKids?: string[], channel?: string): void {
    // ONE ROW PER CREDENTIAL FOR THE JOSE FORMATS, one row per holder key and
    // person for ldp_vc — `vc_issued.ts` argues the two kinds. Each row
    // carries the credential's issued-register handle and status-list entry,
    // which are two of the three ways it is later disowned.
    const { log, vcIssued, vciFormatOf, errorCodes } = this.deps;
    log.debug("Entering VcIssuer.rememberIssued(). " + issued.length +
              " credential(s).");
    if (!subject) {
      log.debug("Leaving VcIssuer.rememberIssued(). No verified subject, so " +
                "none of them may sign anybody in.");
      return;
    }
    const format = vciFormatOf(configId);
    const didOf = this.deps.vcDataIntegrity.didJwkOf;
    issued.forEach(function (built, i) {
      try {
        // A DID-BOUND COPY KEEPS ITS HOLDER'S DID (#670), for the holder's
        // page to tell it apart by; the key is recorded either way.
        // A copy bound to the PERSON'S DID (#693) keeps that DID, in every
        // format.
        const boundTo = holderKids && holderKids[i]
          ? String(holderKids[i]).replace(/[?#].*$/, '') : '';
        const holderDid = boundTo || (format === 'ldp_vc' && holderJwks[i]
          ? String(didOf(holderJwks[i]) || '') : '');
        vcIssued.record({
          // An mdoc is registered by issuerAuth's payload, which is
          // what a presentation's credentialJwt carries (#1862). The
          // wallet is handed the IssuerSigned in `credential`.
          credential: (built && built.recordCredential) ||
                      (built && built.credential),
          format: format,
          configId: configId,
          subject: subject,
          holderJwk: holderJwks[i],
          expiresAt: Number(built && built.expiresAt) || 0,
          artifactKey: (built && built.artifactKey) || '',
          statusKey: (built && built.statusKey) || '',
          validFrom: (built && built.validFrom) || '',
          validUntil: (built && built.validUntil) || '',
          keyStorage: (attestations && attestations[i] &&
                       attestations[i].keyStorage) || [],
          userAuthentication: (attestations && attestations[i] &&
                               attestations[i].userAuthentication) || [],
          notificationId: notificationId || '',
          holderDid: holderDid,
          holderAlg: VcIssuer.holderAlgOf(holderJwks[i]),
          channel: channel || '',
          // ONE CAEP credential-change per issuance (#670): the copies of
          // a batch are one credential to the person.
          announce: i === 0
        });
      } catch (e) {
        log.debug("Caught in VcIssuer.rememberIssued(): " +
                  ((e && e.message) || e));
        // The credential has been issued either way; what is lost is its
        // ability to sign the holder in, which is said here and nowhere a
        // wallet would read it.
        log.error(errorCodes.tag('STS-VC-0068') +
                  'vc_issuer: an issued credential could not be recorded as ' +
                  'one that may sign its subject in: ' +
                  ((e && e.message) || e));
      }
    });
    log.debug("Leaving VcIssuer.rememberIssued().");
  }

  // THE ACCESS TOKEN AN OpenID4VCI ENDPOINT ACCEPTS (2026-09-18), asked by
  // the credential, deferred credential and notification endpoints alike.
  // `dpop.presentedAccessToken()` is the Bearer/DPoP check every protected
  // endpoint shares; what this adds is the one decision that differs by mode
  // (`mode.acceptsUnverifiedIssuerTokens()`). Development reads a token this
  // realm cannot verify unverified, because OID4VCI lets the authorization
  // server be somebody else. Product refuses it — through that function's own
  // `requireVerified` refusal, so there is one wording and one code for "not a
  // token this service can verify" — and refuses a token this realm REVOKED,
  // which is what UserInfo does with one and what a global sign-out means.
  // Answers the presented token, or null having answered the request itself.
  private presentedIssuerToken(req, res, where) {
    const { dpop, mode, stats, errorCodes, vciError, log } = this.deps;
    log.debug("Entering VcIssuer.presentedIssuerToken(). where=" + where);
    const strict = !mode.acceptsUnverifiedIssuerTokens();
    const presented = dpop.presentedAccessToken(req, res, where,
                                                { requireVerified: strict });
    if (!presented) {
      log.debug("Leaving VcIssuer.presentedIssuerToken(). Refused.");
      return null;
    }
    const claims = presented.claims || {};
    if (strict && claims.jti && stats.isRevoked(claims.jti)) {
      res.set('WWW-Authenticate', 'Bearer error="invalid_token"');
      errorCodes.mark(res, 'STS-VC-0086');
      vciError(res, 401, 'invalid_token',
        'This access token was revoked by this service, and ' + where +
        ' issues nothing on a revoked token.');
      log.debug("Leaving VcIssuer.presentedIssuerToken(). Revoked.");
      return null;
    }
    log.debug("Leaving VcIssuer.presentedIssuerToken(). verified=" +
              presented.verified);
    return presented;
  }

  // ---------------------------------------------------------------------------
  // WHETHER THE ACCESS TOKEN AUTHORIZES THE CONFIGURATION IT IS SPENT ON
  // (#2583, ASVS 5.0.0 10.3.2). OpenID4VCI 1.0 section 8.2: a
  // `credential_configuration_id` names a configuration whose `scope` the
  // wallet asked for (section 5.1.2), or one an `openid_credential` entry of
  // its `authorization_details` named (section 5.1.1). Until #2583 only the
  // configuration's EXISTENCE was asked, so any token addressed to this
  // issuer — one a relying party got for `openid profile` — bought any
  // credential about its subject.
  //
  // What each grant puts in the token, and so what this accepts:
  //   * the authorization code (wallet- or issuer-initiated) and its refresh:
  //     the scope the wallet asked for, narrowed by its client's declaration
  //     in product (`common/scope_policy.ts`); or `authorization_details`,
  //     which grant `credential_identifiers` and so never reach this check
  //     (section 8.2: the identifier is then the only way to ask);
  //   * the pre-authorized code: the OFFER's configurations' scopes
  //     (`OAuth2Server.offerScopesOf()`, #2169) — kept for an anonymous
  //     wallet, narrowed by its declaration for a wallet that names a
  //     client — or the `authorization_details` its Token Request sent,
  //     bounded by the offer (STS-OAUTH-0212).
  // Both members are read off the token `presentedIssuerToken()` already
  // accepted, which in product is one this realm signed and has not revoked,
  // so a wallet cannot widen what it holds by editing anything. `scope` is
  // RFC 9068's space-separated string; an array is read as the same list.
  // Development answers "authorized" for everything
  // (`mode.issuesUnauthorizedCredentialConfigurations()`, whose comment says
  // why) and says in the log what product would have refused.
  //
  // Answers null when the token authorizes it, or the error description.
  private configurationRefusal(presented: any, configId: string):
      string | null {
    const { log, mode, VCI_CONFIGS } = this.deps;
    log.debug("Entering VcIssuer.configurationRefusal(). configId=" +
              configId);
    const claims = (presented && presented.claims) || {};
    const wanted = String((VCI_CONFIGS[configId] || {}).scope || '');
    const raw = claims.scope;
    const scopes: string[] = Array.isArray(raw)
      ? raw.map(String)
      : String(raw == null ? '' : raw).split(/\s+/);
    const byScope = !!wanted && scopes.indexOf(wanted) !== -1;
    const details = Array.isArray(claims.authorization_details)
      ? claims.authorization_details : [];
    const byDetail = details.some(function (d: any): boolean {
      return !!d && d.type === 'openid_credential' &&
             d.credential_configuration_id === configId;
    });
    if (byScope || byDetail) {
      log.debug("Leaving VcIssuer.configurationRefusal(). Authorized by " +
                (byScope ? "the scope " + wanted : "authorization_details") +
                ".");
      return null;
    }
    const description = 'credential_configuration_id "' + configId +
      '" is not authorized by this access token: its scope does not ' +
      'carry "' + wanted + '" and its authorization_details name no ' +
      'openid_credential entry for it. Ask for that scope, or for that ' +
      'configuration in authorization_details, when the token is ' +
      'requested (OpenID4VCI section 8.2).';
    if (mode.issuesUnauthorizedCredentialConfigurations()) {
      log.info('oid4vci: issuing "' + configId + '" on a token that does ' +
               'not authorize it, as development does; product mode ' +
               'refuses it (STS-VC-0188).');
      log.debug("Leaving VcIssuer.configurationRefusal(). Development.");
      return null;
    }
    log.debug("Leaving VcIssuer.configurationRefusal(). Not authorized.");
    return description;
  }

  // The claims the credential asserts.
  //
  // WHICH claims those are is configuration now (vc_claims.ts, set on
  // /admin/vc) and no longer the seven names that used to be written out here.
  // Where each VALUE comes from is that module's decision too and is stated
  // there: the access token first, then this person's LDAP entry, then a
  // persona invented from their username. What stays here is the two things
  // that are this file's own —
  //
  //   * `sub`, because each of the three formats names its subject differently
  //     and vc_claims.ts deliberately has no opinion about which.
  //   * WHO the credential is about, read off the access token exactly as
  //     before. The name is what everything downstream is keyed on: it selects
  //     the directory entry and seeds the persona, so `alice` gets the same
  //     invented person here that ldap_server.js wrote onto uid=alice,ou=users.
  /**
   * Returns the subject claims a credential carries for the person an access
   * token names, with the `sub` its format uses.
   *
   * @param accessToken - the access token
   * @param configId - the configuration's id
   * @returns the claims
   */
  subjectClaimsFrom(accessToken, configId) {
    const { log, jsonFromB64u, stsCrypto, stats, vciFormatOf, vcClaims
            } = this.deps;
    log.debug("Entering VcIssuer.subjectClaimsFrom(). configId=" +
              (configId || '(none)'));
    let t: any = {};
    try {
      const parts = String(accessToken || '').split('.');
      if (parts.length === 3) {
        t = jsonFromB64u(parts[1]) || {};
      }
    } catch (e) {
      log.debug("Caught in VcIssuer.subjectClaimsFrom(): " +
                ((e && e.message) || e));
      // An opaque token — the mock defaults it is.
      log.debug("The access token is not a readable JWT; using the default " +
                "claims.");
    }
    const user = this.holderNameFrom(accessToken);
    // -------------------------------------------------------------------------
    // AND THAT PERSON IS RECORDED, which is the one funnel this subsystem was
    // missing.
    //
    // Every other family here calls stats.recordAuthentication() at the moment
    // a credential is ACCEPTED, and the embedded directory grows an entry off
    // the back of it (admin_stats.js's user observer). Issuance never did, and
    // the cost was visible in this function's own leaving-log: "with no
    // directory entry to read from". The people who reach this endpoint through
    // THIS service's authorization server were covered by accident — oauth2.js
    // records them at the token endpoint — but nobody else was, and "anybody
    // else" is not an edge case at a Credential Issuer: OID4VCI lets the
    // authorization server be somebody else entirely, so a FOREIGN access token
    // is the ordinary case and its subject had never been seen here.
    //
    // What is being recorded is a credential being ACCEPTED and not a sign-on,
    // and the method and note say so rather than leaving a reader of
    // /admin/users to assume otherwise. (tls_server.js drew the same line for a
    // verified client certificate until 2026-09-05, when a verified certificate
    // became a sign-on — `GET /tls/sign-in` since 2026-09-16; nothing here
    // did.) Nobody authenticated here; an access token was presented. In
    // development mode it may be one this realm cannot verify, and is read
    // unverified; product mode refuses one before this is reached
    // (`presentedIssuerToken()`, 2026-09-18).
    //
    // HERE rather than at the two endpoints, because this function is the
    // single point that decides who a credential is about: it is called once
    // per credential request and once when an issuance is deferred, so a batch
    // of five proofs is one record and not five, and a deferred credential is
    // not recorded twice.
    // -------------------------------------------------------------------------
    stats.recordAuthentication({
      presented: user,
      protocol: 'OpenID4VCI',
      method: 'credential request (the subject named by the presented ' +
              'access token)',
      sub: t.sub || '',
      client_id: t.client_id || t.azp || '',
      note: 'An access token was presented at the Credential Endpoint and ' +
            'the credential describes this subject. Nobody authenticated ' +
            'here, and this issuer does not verify access tokens it did not ' +
            'issue.'
    });
    // What the wallet asked for in its authorization_details, if it asked at
    // all (OID4VCI section 5.1.1). Null means it did not, which is not the same
    // as an empty selection: the whole configured set is issued, exactly as
    // before.
    const asked = this.requestedClaimPaths(accessToken, configId);
    // THE CLIENT'S OWN SELECTION (#495), replacing the realm's for a
    // credential issued on its access token; null is the realm's.
    const own = this.applicationRowsFor(t.client_id || t.azp || '');
    const rows = asked
      ? vcClaims.rowsForPaths(asked, vciFormatOf(configId), own || undefined)
      : own;
    const built = vcClaims.subjectClaimsFor(user, t, rows);
    const claims = Object.assign({ sub: t.sub ||
                                        ('urn:uuid:' +
                                         stsCrypto.randomUuid()) },
                                 built.claims);
    log.debug("Leaving VcIssuer.subjectClaimsFrom(). The credential will " +
              "describe " + user +
              " with " + built.report.length + " configured claim(s), " +
              (asked ? "the " + asked.length + " the wallet asked for, " : "") +
              (built.entryFound ? "read from their directory entry where it " +
                                  "has them."
                                : "with no directory entry to read from."));
    return claims;
  }

  // ---------------------------------------------------------------------------
  // WHICH CLAIMS THE WALLET ASKED FOR, or null if it asked for none in
  // particular.
  //
  // The request was made at the authorization endpoint, in the `claims` member
  // of an authorization_details entry (OID4VCI section 5.1.1), and it arrives
  // here inside the access token — the same route, and for the same reason, as
  // the credential_identifiers beside it: the token is signed by this service,
  // so a wallet cannot widen its own selection by editing anything, and the
  // credential endpoint needs no state to check it.
  //
  // Null rather than an empty array when nothing was asked for. The two are
  // genuinely different: no `claims` member means "whatever you issue", and an
  // empty one is not expressible at all (section A.1 requires a non-empty
  // array), so a caller that could not tell them apart would issue an empty
  // credential to every wallet that used a scope.
  // ---------------------------------------------------------------------------
  // THE APPLICATION A CREDENTIAL IS ISSUED TO (#495): the access token's
  // client, found as the claim sets find theirs. A registry that throws
  // costs the client's own selection and never the credential.
  private applicationRowsFor(clientId) {
    const { log, stats, vcClaims } = this.deps;
    log.debug("Entering VcIssuer.applicationRowsFor().");
    if (!clientId) {
      log.debug("Leaving VcIssuer.applicationRowsFor(). No client.");
      return null;
    }
    try {
      const application = stats.claimApplicationOf('access_token',
                                                   { client_id: clientId });
      log.debug("Leaving VcIssuer.applicationRowsFor().");
      return application ? vcClaims.applicationRows(application) : null;
    } catch (e) {
      log.debug("Caught in VcIssuer.applicationRowsFor(): " +
                ((e && e.message) || e));
      // The realm's selection is issued: see the comment above.
      log.debug("Leaving VcIssuer.applicationRowsFor(). Failed.");
      return null;
    }
  }

  private requestedClaimPaths(accessToken, configId) {
    const { log } = this.deps;
    log.debug("Entering VcIssuer.requestedClaimPaths(). configId=" +
              (configId || '(none)'));
    let claims;
    try {
      // **THIS NOW APPLIES `oauth2.clockSkewS` AND DID NOT BEFORE 2026-08-27**,
      // which is a behaviour change rather than a refactor and is the point of
      // the change. `oauth2.js` has always said in capitals that every
      // read-back of one of our own tokens takes the configured allowance; this
      // file was outside the scope of that promise and quietly held a stricter
      // opinion, so a token that introspected active could be refused here
      // seconds before it should have been. The shared verifier applies it by
      // default.
      claims = helpers.verifyOwnJws(accessToken);
    } catch (e) {
      log.debug("Caught in VcIssuer.requestedClaimPaths(): " +
                ((e && e.message) || e));
      log.debug("Leaving VcIssuer.requestedClaimPaths(). The token is not " +
                "one of ours: " + e.message);
      return null;
    }
    const details = claims.authorization_details || [];
    let found = null;
    details.forEach((d) => {
      if (!d || !Array.isArray(d.claims) || !d.claims.length) {
        return;
      }
      // The entry for THIS credential. A token may authorize several
      // configurations and each carries its own selection, so matching on the
      // configuration is what keeps one credential's selection off another.
      if (configId && d.credential_configuration_id &&
          d.credential_configuration_id !== configId) {
        return;
      }
      found = d.claims.map((c) => { return (c || {}).path; })
                      .filter(Array.isArray);
    });
    log.debug("Leaving VcIssuer.requestedClaimPaths(). " +
              (found ? found.length + " claim(s) requested." : "None were " +
                  "requested."));
    return found;
  }

  // ---------------------------------------------------------------------------
  // The nonces a set of proofs quoted, spent together: one Credential Request,
  // one c_nonce, however many proofs.
  //
  // **ACROSS THE CLUSTER SINCE 2026-09-14 (#46), AND SO ASYNCHRONOUS.** The
  // delete below is the whole of "once" in one process, and in several it is a
  // write another node reads a moment later — two Credential Requests quoting
  // one c_nonce, sent to two nodes inside that moment, both verified their
  // proofs against a nonce each node still held and both were issued a
  // credential. So each distinct nonce is deleted here as before (the fast
  // path, and every other process's eventual refusal) and then SPENT THROUGH
  // `cluster_claims.claim()`: exactly one request wins it, on any node.
  //
  // That also closes the same race inside ONE process, which the delete alone
  // never did: `verifyProofJwt()` awaits the signature check, so two concurrent
  // requests could both find the nonce before either deleted it, and both were
  // answered. The claim is set before its first await, so the second is
  // refused.
  //
  // The claim lives for what is left of the nonce's own lifetime plus
  // CLAIM_SKEW_MS for clocks that disagree. A store that cannot be asked
  // refuses (fail closed). Nothing releases the claim: the nonce is already
  // gone from this process's map, and a claim given back without it would only
  // let another node that still holds it accept the replay.
  //
  // Resolves to `{ ok: true }` or `{ ok: false, errorCode, description }`.
  /**
   * Spends the `c_nonce` of every proof across the cluster, so a replay on
   * another node is refused. Fails closed when the store cannot be asked.
   *
   * @param proofJwts - the proofs
   * @returns `{ ok: true }`, or `{ ok: false, errorCode, description }`
   */
  async spendProofNonces(proofJwts) {
    const { log, jsonFromB64u, errorCodes, clusterClaims, vciNonces
            } = this.deps;
    log.debug("Entering VcIssuer.spendProofNonces(). " + proofJwts.length +
              " proof(s).");
    const spent = [];
    const lifetimes = {};
    proofJwts.forEach((proof) => {
      let nonce;
      try {
        nonce = (jsonFromB64u(String(proof).split('.')[1]) || {}).nonce;
      } catch (e) {
        // Unreadable proofs never got this far; ignore it rather than throwing
        // after the credential has already been decided on.
        log.debug("Caught in VcIssuer.spendProofNonces(): a proof payload " +
                  "could not be read: " + ((e && e.message) || e));
        return;
      }
      if (!nonce || spent.indexOf(nonce) !== -1) {
        return;
      }
      const expires = Number(vciNonces.get(VcIssuer.nonceKey(nonce)));
      lifetimes[nonce] = isFinite(expires) && expires > 0
        ? Math.max(0, expires - Date.now()) : this.cNonceTtlMs();
      vciNonces.delete(VcIssuer.nonceKey(nonce));
      spent.push(nonce);
    });
    for (const nonce of spent) {
      const claimed = await clusterClaims.claim({
        scope: 'oid4vci.c_nonce', value: nonce,
        ttlMs: lifetimes[nonce] + CLAIM_SKEW_MS });
      if (!claimed.ok && claimed.reason === 'used') {
        log.warn(errorCodes.tag('STS-VC-0050') + 'vc_issuer: a c_nonce the ' +
                 'proofs verified against was ALREADY SPENT by another ' +
                 'Credential Request, on this node or another against the ' +
                 'same store. Refused.');
        log.debug("Leaving VcIssuer.spendProofNonces(). Used elsewhere.");
        return { ok: false, errorCode: 'STS-VC-0050',
                 description: 'the proof nonce is not one this issuer handed ' +
                              'out (or was already used).' };
      }
      if (!claimed.ok) {
        log.error(errorCodes.tag('STS-VC-0051') + 'vc_issuer: whether a ' +
                  'c_nonce was already spent could not be asked of the claim ' +
                  'store (' + (claimed.why || 'no reason given') + '). The ' +
                  'Credential Request is refused.');
        log.debug("Leaving VcIssuer.spendProofNonces(). Store unavailable.");
        return { ok: false, errorCode: 'STS-VC-0051',
                 description: 'this issuer could not confirm the proof nonce ' +
                              'is unused; request a new c_nonce and retry.' };
      }
    }
    log.debug("Leaving VcIssuer.spendProofNonces(). Spent " + spent.length +
              " distinct nonce(s).");
    return { ok: true };
  }

  // ---------------------------------------------------------------------------
  // Which Credential Dataset identifiers an access token was granted.
  //
  // They were put into the token when it was issued, and the token is signed by
  // this service, so reading them back is a verification — a wallet cannot
  // award itself an identifier by editing anything.
  // ---------------------------------------------------------------------------
  private grantedIdentifiers(accessToken) {
    const { log } = this.deps;
    log.debug("Entering VcIssuer.grantedIdentifiers().");
    let claims;
    try {
      // Applies `oauth2.clockSkewS` since 2026-08-27 — see the note in
      // requestedClaimPaths() above; this was the second of the four sites that
      // had drifted away from the rule oauth2.js states.
      claims = helpers.verifyOwnJws(accessToken);
    } catch (e) {
      // Not our token (or not valid): nothing was granted by us. The caller
      // still checks the token elsewhere; this only answers "what did we
      // grant".
      log.debug("Caught in VcIssuer.grantedIdentifiers(): " +
                ((e && e.message) || e));
      log.debug("Leaving VcIssuer.grantedIdentifiers(). The token is not " +
                "one of ours: " + e.message);
      return [];
    }
    const details = claims.authorization_details || [];
    const out = [];
    details.forEach((d) => {
      (d.credential_identifiers || []).forEach((id) => { out.push(id); });
    });
    log.debug("Leaving VcIssuer.grantedIdentifiers(). " + out.length +
              " identifier(s).");

    return out;
  }

  // No access token on the row (#614): see `notificationIds`.
  private newNotificationId() {
    const { log, b64u, stsCrypto, offerTtlMs, notificationIds } = this.deps;
    log.debug("Entering VcIssuer.newNotificationId().");
    const id = b64u(stsCrypto.randomBytes(12));
    notificationIds.set(id,
                        { expires: Date.now() + offerTtlMs(), event: null });
    const now = Date.now();
    notificationIds.forEach((v, k) => {
      if (v.expires < now) {
        notificationIds.delete(k);
      }
    });
    log.debug("Leaving VcIssuer.newNotificationId(). " + id);
    return id;
  }

  private responseEncValues() {
    const { log } = this.deps;
    log.debug("Entering VcIssuer.responseEncValues().");
    log.debug("Leaving VcIssuer.responseEncValues().");
    return this.encValuesFrom('oid4vci.responseEncryptionEncValues');
  }

  private requestEncValues() {
    const { log } = this.deps;
    log.debug("Entering VcIssuer.requestEncValues().");
    log.debug("Leaving VcIssuer.requestEncValues().");
    return this.encValuesFrom('oid4vci.requestEncryptionEncValues');
  }

  // `oid4vci.requestEncryptionRequired`, a boolean that is OFF by default: a
  // mock that demanded encryption unless told otherwise would fail every
  // existing test with an error about something the test never mentioned.
  private vciRequestEncryptionRequired() {
    const { log, config } = this.deps;
    log.debug("Entering VcIssuer.vciRequestEncryptionRequired().");
    log.debug("Leaving VcIssuer.vciRequestEncryptionRequired().");
    return config.value('oid4vci.requestEncryptionRequired');
  }

  // ---------------------------------------------------------------------------
  // THE KEY IS A MEMBER OF THE REALM'S KEY SET SINCE 2026-09-12, AND THIS FILE
  // NO LONGER MAKES ONE.
  //
  // Until that date this block generated a process key at module load, took it
  // from `process.env.STS_VCI_REQUEST_ENC_KEY_PEM` in a request worker, and
  // kept a `realms.keyed()` map beside it that made a key per realm in a
  // process with no pool and SHARED the handed-down key in a process with one —
  // so in a dispatched service every realm's issuer could decrypt a request
  // encrypted to another realm's published key, and in no mode did the key
  // survive a restart.
  //
  // `helpers.requestEncryptionKeyFor()` answers with the AMBIENT realm's key
  // set's member now, and every property the old arrangement lacked comes from
  // the key set: per realm, sealed and written down in product mode, decrypted
  // only while used, and agreed across the front process and every request
  // worker by the key channel's first-generator-wins. `common/helpers.js`'s
  // makeRequestEncryptionKey() argues why it is there and why it is a plain key
  // rather than a leaf of the PKI hierarchy.
  //
  // **WHAT A WALLET SEES IS UNCHANGED**: one RSA-OAEP-256 key in
  // `credential_request_encryption.jwks`, a kid of `sts-req-enc-<thumbprint>`,
  // `use: enc`, `key_ops: ["encrypt"]` — per realm, at that realm's metadata.
  // ---------------------------------------------------------------------------
  private requestEncryptionKeys() {
    const { log, requestEncryptionKeyFor } = this.deps;
    log.debug("Entering VcIssuer.requestEncryptionKeys().");
    log.debug("Leaving VcIssuer.requestEncryptionKeys().");
    return requestEncryptionKeyFor();
  }

  /**
   * Returns the `credential_request_encryption` metadata: the realm's request
   * encryption key, the `enc` values and whether encryption is required.
   *
   * @returns the metadata
   */
  credentialRequestEncryptionMetadata() {
    const { log } = this.deps;
    log.debug("Entering VcIssuer.credentialRequestEncryptionMetadata().");
    log.debug("Leaving VcIssuer.credentialRequestEncryptionMetadata().");
    return {
      // The RSA key, and — where an administrator opted the realm in
      // (`keys.encryptionKemAlgs`, #82) — each of its ML-KEM and HPKE Key
      // Encryption keys: section 10's request JWE takes its `alg` from the
      // key the wallet picked, so a key with an `alg` is the whole offer.
      jwks: { keys: [this.requestEncryptionKeys().publicJwk].concat(
        this.requestKemKeys().map(function (one) {
          return stsCrypto.publicJweKemJwk(one.publicJwk);
        })) },
      enc_values_supported: this.requestEncValues(),
      // zip_values_supported is deliberately absent: "If absent then no
      // compression algorithms are supported", and this issuer does not
      // decompress. Advertising a zip it then refused would make the metadata a
      // lie, which is the same rule the response side follows.
      encryption_required: this.vciRequestEncryptionRequired()
    };
  }

  // The realm's KEM decryption keys a Credential Request may be encrypted to
  // (#82): the Key Encryption ones only, for the `enc` reason above.
  private requestKemKeys(): any[] {
    const { log } = this.deps;
    log.debug("Entering VcIssuer.requestKemKeys().");
    const out = helpers.kemEncryptionKeysFor().filter(function (one) {
      return VCI_KEM_ALGS.indexOf(one.alg) >= 0;
    });
    log.debug("Leaving VcIssuer.requestKemKeys(). " + out.length);
    return out;
  }

  // The mirror of encryptToJwe(): RSA-OAEP-256 unwrap of the content key, then
  // AES-GCM with the protected header as additional authenticated data. Written
  // out by hand for the same reason — having the steps visible is the point.
  //
  // Throws with a reason a caller can hand back to the wallet; every failure
  // here is the wallet's request being unusable, not an issuer fault.
  // The retired request-decryption key of `kind` the header's kid names, or
  // null — the current key's kid is never one of them.
  private retiredRequestKeys(kind: string, alg: string, kid: string) {
    const { log, retiredEncryptionKeysFor } = this.deps;
    log.debug("Entering VcIssuer.retiredRequestKeys(). " + kind);
    if (!kid) {
      log.debug("Leaving VcIssuer.retiredRequestKeys(). No kid.");
      return null;
    }
    let found = null;
    try {
      found = (retiredEncryptionKeysFor(kind) || []).filter(function (one) {
        return one && one.publicJwk && String(one.publicJwk.kid) === kid &&
               (kind !== 'kem' || one.alg === alg);
      })[0] || null;
    } catch (e) {
      log.debug("Caught in VcIssuer.retiredRequestKeys(): " +
                ((e && e.message) || e));
      found = null;
    }
    log.debug("Leaving VcIssuer.retiredRequestKeys(). " +
              (found ? 'Retired.' : 'None.'));
    return found;
  }

  /**
   * Decrypts an encrypted credential request: RSA-OAEP-256 unwrap of the
   * content key, then AES-GCM.
   *
   * @param compact - the compact JWE
   * @returns the plaintext request
   * @throws Error, with a reason the wallet can be told, for an unusable
   *   request
   */
  decryptJweRequest(compact) {
    const { log, logArtifact, stsCrypto } = this.deps;
    log.debug("Entering VcIssuer.decryptJweRequest().");
    // **THE MECHANICS MOVED TO `common/crypto.js` ON 2026-08-27; THE POLICY DID
    // NOT.** What is decided here is what THIS ENDPOINT accepts — which `enc`
    // values it advertised, and that the kid must be the issuer's current
    // request-encryption key — and those are OID4VCI section 10 facts about
    // this issuer rather than facts about JWE. What moved is the unwrap, the
    // AAD, the tag and the key-length check, which sat two hundred lines from
    // the encrypt half that had to agree with them exactly.
    //
    // The hand-rolled implementation was KEPT rather than replaced by a JOSE
    // library, for the reason encryptToJwe() has always given: having the steps
    // visible is the point of a mock. It is simply in one place now.
    // WHICH KEY: the header's alg picks it (#82). An ML-KEM or HPKE alg
    // opens only with the realm's key for exactly that alg, and only where
    // one is published; everything else is the RSA key, as it always was.
    let headerAlg = '';
    let headerKid = '';
    try {
      const header = JSON.parse(Buffer.from(String(compact || '')
        .split('.')[0], 'base64url').toString('utf8'));
      headerAlg = String(header.alg || '');
      headerKid = String(header.kid || '');
    } catch (e) {
      log.debug("Caught in VcIssuer.decryptJweRequest(): " +
                ((e && e.message) || e));
      headerAlg = '';
    }
    let kemKey = this.requestKemKeys().filter(function (one) {
      return one.alg === headerAlg;
    })[0];
    // A KEY A SCHEDULED ROTATION RETIRED (#2220), named by the header's
    // kid: it still opens what a wallet encrypted to it before it read the
    // issuer metadata again, until its overlap ends. The kid is still
    // required to be one of this issuer's.
    const retired = this.retiredRequestKeys(kemKey ? 'kem' : 'vci',
                                            headerAlg, headerKid);
    if (kemKey && retired) {
      kemKey = retired;
    }
    const rsaKey = !kemKey && retired ? retired
                                      : this.requestEncryptionKeys();
    const result = kemKey
      ? stsCrypto.decryptJweCompact(compact, {
          privateJwk: kemKey.privateJwk,
          allowedAlg: [kemKey.alg],
          allowedEnc: this.requestEncValues(),
          expectedKid: kemKey.publicJwk.kid
        })
      : stsCrypto.decryptJweCompact(compact, {
          privateKey: rsaKey.privateKey,
          allowedEnc: this.requestEncValues(),
          expectedKid: rsaKey.publicJwk.kid
        });
    logArtifact('OID4VCI Credential Request',
                'JWE protected header as received', result.header);
    let body;
    try {
      body = JSON.parse(result.plaintext);
    } catch (e) {
      log.debug("Caught in VcIssuer.decryptJweRequest(): " +
                ((e && e.message) || e));
      log.debug("Leaving VcIssuer.decryptJweRequest(). Not JSON.");
      throw new Error('the decrypted request is not JSON: ' + e.message);
    }
    logArtifact('OID4VCI Credential Request', 'after decryption', body);
    log.debug("Leaving VcIssuer.decryptJweRequest(). Decrypted " +
              result.plaintext.length + " characters.");
    return body;
  }

  private lastCredentialRequestRecord() {
    const { log, lastCredentialRequestStore } = this.deps;
    log.debug("Entering VcIssuer.lastCredentialRequestRecord().");
    log.debug("Leaving VcIssuer.lastCredentialRequestRecord().");
    return lastCredentialRequestStore.get(LAST_REQUEST_KEY) ||
      { seen: false };
  }

  // Written WHOLE through the store's `set()`, which is the journalled door.
  private recordLastCredentialRequest(record) {
    const { log, lastCredentialRequestStore } = this.deps;
    log.debug("Entering VcIssuer.recordLastCredentialRequest().");
    lastCredentialRequestStore.set(LAST_REQUEST_KEY, record);
    log.debug("Leaving VcIssuer.recordLastCredentialRequest().");
  }

  // What either encrypted-capable endpoint does with its request body.
  //
  // Returns {body} or {error}. The caller answers; this decides. Both endpoints
  // go through it so the credential and deferred paths cannot drift — section
  // 10 applies identically to each, and the deferred one is the easy one to
  // forget.
  /**
   * Reads the credential or deferred endpoint's request body, decrypting it
   * when it is encrypted (section 10).
   *
   * @param req - the request
   * @returns `{ body }`, or `{ error }` for the caller to answer
   */
  readPossiblyEncryptedRequest(req) {
    const { log, errorCodes } = this.deps;
    log.debug("Entering VcIssuer.readPossiblyEncryptedRequest().");
    const contentType = String(req.get('content-type') || '').toLowerCase();
    const encrypted = contentType.indexOf('application/jwt') === 0;
    if (!encrypted) {
      if (this.vciRequestEncryptionRequired()) {
        // Section 10: "When encryption of a message was required but the
        // received message is unencrypted, it SHOULD be rejected."
        log.debug("Leaving VcIssuer.readPossiblyEncryptedRequest(). " +
                  "Refused: encryption is required.");
        return {
          errorCode: 'STS-VC-0006',
          error: 'invalid_encryption_parameters',
          description: 'This issuer advertises ' +
            'credential_request_encryption.encryption_required = true, so ' +
            'the Credential Request must be a JWE sent as application/jwt.'
        };
      }
      // Every content type arrives as raw text here (app.js's body parser takes
      // all of them), so the plain path still has to parse its own JSON.
      try {
        const body = typeof req.body === 'string' ?
          JSON.parse(req.body || '{}') : (req.body || {});
        this.recordLastCredentialRequest({
          seen: true, encrypted: false, path: req.path,
          contentType: contentType || null, at: new Date().toISOString()
        });
        log.debug("Leaving VcIssuer.readPossiblyEncryptedRequest(). Plain " +
                  "JSON.");
        return { body: body, encrypted: false };
      } catch (e) {
        log.debug("Caught in VcIssuer.readPossiblyEncryptedRequest(): " +
                  ((e && e.message) || e));
        log.error(errorCodes.tag('STS-VC-0007') +
                  'the credential request body is not JSON: ' + e.message);
        log.debug("Leaving VcIssuer.readPossiblyEncryptedRequest().");
        return { errorCode: 'STS-VC-0007',
                 error: 'invalid_request',
                 description: 'The request body is not JSON: ' + e.message };
      }
    }
    try {
      const compact = typeof req.body === 'string' ? req.body : '';
      const body = this.decryptJweRequest(compact);
      // Recorded only once it has actually decrypted, so "encrypted" means the
      // issuer really read ciphertext rather than merely being sent a media
      // type.
      let header: any = {};
      try {
        header = JSON.parse(Buffer.from(compact.split('.')[0], 'base64url')
                                  .toString('utf8'));
      } catch (e2) {
        // It decrypted, so its protected header was read once already and this
        // cannot fail; the record below simply names no kid, alg or enc if it
        // somehow does.
        log.debug("Caught in VcIssuer.readPossiblyEncryptedRequest(): the " +
                  "header would not re-read: " + e2.message);
      }
      this.recordLastCredentialRequest({
        seen: true, encrypted: true, path: req.path,
        kid: header.kid || null, alg: header.alg || null,
        enc: header.enc || null,
        at: new Date().toISOString()
      });
      log.debug("Leaving VcIssuer.readPossiblyEncryptedRequest(). " +
                "Decrypted.");
      return { body: body, encrypted: true };
    } catch (e) {
      log.debug("Caught in VcIssuer.readPossiblyEncryptedRequest(): " +
                ((e && e.message) || e));
      log.error(errorCodes.tag('STS-VC-0008') +
                'the encrypted Credential Request could not be read: ' +
                e.message);
      log.debug("Leaving VcIssuer.readPossiblyEncryptedRequest().");
      return { errorCode: 'STS-VC-0008',
               error: 'invalid_encryption_parameters',
               description: e.message };
    }
  }

  /**
   * Says why a requested `credential_response_encryption` cannot be used.
   *
   * @param encryption - the requested encryption
   * @returns the reason, or '' when it can be used
   */
  encryptionProblem(encryption) {
    const { log } = this.deps;
    log.debug("Entering VcIssuer.encryptionProblem().");
    const jwk = encryption.jwk;
    // A KEY THAT NAMES AN ML-KEM OR HPKE KEY ENCRYPTION ALG (#82) is judged
    // by `common/crypto.js`'s own check of that alg against the key, and
    // then by the same `enc` and `zip` rules below.
    // Only while the realm OFFERS them (`keys.offerKemEncryption`).
    const offeredKem = helpers.offeredJweAlgs(VCI_KEM_ALGS);
    const kemAlg = jwk && offeredKem.indexOf(String(jwk.alg || '')) >= 0
      ? String(jwk.alg) : '';
    if (jwk && jwk.kty === 'AKP' && !kemAlg) {
      log.debug("Leaving VcIssuer.encryptionProblem(). AKP without a KEM " +
                "alg.");
      return offeredKem.length
        ? 'credential_response_encryption.jwk is an AKP key, and an AKP ' +
          'key names its algorithm: this issuer encrypts to one whose ' +
          '`alg` is one of ' + offeredKem.join(', ') + '; this one ' +
          'says "' + (jwk.alg || '(none)') + '".'
        : 'credential_response_encryption.jwk is an AKP key, and this ' +
          'issuer offers no ML-KEM or HPKE encryption ' +
          '(keys.offerKemEncryption is off in this realm).';
    }
    if (kemAlg && !stsCrypto.jweRecipientKeyFits(kemAlg, jwk)) {
      log.debug("Leaving VcIssuer.encryptionProblem(). The KEM key does " +
                "not fit its alg.");
      return 'credential_response_encryption.jwk names alg "' + kemAlg +
             '", which needs ' + stsCrypto.jweRecipientKeyNeed(kemAlg) +
             ', and this key is not one.';
    }
    const rsa = !!jwk && jwk.kty === 'RSA' && !!jwk.n && !!jwk.e;
    const ec = !!jwk && jwk.kty === 'EC' && !!jwk.x && !!jwk.y &&
               VCI_ENC_CURVES.indexOf(jwk.crv) >= 0;
    if (!rsa && !ec && !kemAlg) {
      log.debug("Leaving VcIssuer.encryptionProblem(). The key is unusable.");
      return 'credential_response_encryption.jwk must be an RSA public key ' +
             '(for ' + VCI_ENC_ALG + ') or an EC public key on ' +
             VCI_ENC_CURVES.join(', ') + ' (for ECDH-ES).';
    }
    const alg = jwk.alg || encryption.alg ||
                (rsa ? VCI_ENC_ALG : 'ECDH-ES');
    if (!kemAlg && alg !== (rsa ? VCI_ENC_ALG : 'ECDH-ES')) {
      log.debug("Leaving VcIssuer.encryptionProblem(). Unsupported alg " +
                alg);
      return 'This issuer encrypts to ' + (rsa ? 'an RSA' : 'an EC') +
             ' key with ' + (rsa ? VCI_ENC_ALG : 'ECDH-ES') + ' only; "' +
             alg + '" was requested.';
    }
    if (!encryption.enc) {
      log.debug("Leaving VcIssuer.encryptionProblem(). No enc.");
      return 'credential_response_encryption.enc is required (' +
             this.responseEncValues().join(' or ') + ').';
    }
    if (this.responseEncValues().indexOf(encryption.enc) === -1) {
      log.debug("Leaving VcIssuer.encryptionProblem(). Unsupported enc " +
                encryption.enc);
      return 'This issuer supports enc ' +
             this.responseEncValues().join(' or ') + '; "' + encryption.enc +
             '" was requested.';
    }
    if (encryption.zip !== undefined && encryption.zip !== 'DEF') {
      log.debug("Leaving VcIssuer.encryptionProblem(). Unsupported zip.");
      return 'This issuer compresses responses with zip DEF only; "' +
             encryption.zip + '" was requested.';
    }
    log.debug("Leaving VcIssuer.encryptionProblem(). The parameters are " +
              "usable.");
    return "";
  }

  // A JWE in compact serialization: RSA-OAEP-256 (to an RSA key) or ECDH-ES
  // (to an EC key, #187) for the content key, AES-GCM for the content, and
  // DEF before it when the wallet asked (#187). Written out by hand rather
  // than with a JOSE library, because having the steps visible is the point
  // of a mock.
  /**
   * Encrypts a response as a compact JWE: RSA-OAEP-256 or ECDH-ES for the
   * content key, AES-GCM for the content, DEF first when asked.
   *
   * @param plaintext - the response
   * @param encryption - the wallet's key, `enc` and `zip`
   * @returns the compact JWE
   */
  encryptToJwe(plaintext, encryption) {
    const { log, stsCrypto } = this.deps;
    log.debug("Entering VcIssuer.encryptToJwe(). enc=" + encryption.enc);
    // Still written out by hand rather than with a JOSE library — see
    // `common/crypto.js` Section 4, where that argument is now made once for
    // both directions. The wallet's key and the algorithm it asked for are this
    // endpoint's business; the CEK, the wrap, the AAD and the tag are not.
    const compact = stsCrypto.encryptJweCompact(plaintext, {
      jwk: encryption.jwk,
      enc: encryption.enc,
      // The key's own alg where it names an ML-KEM or HPKE one (#82) —
      // `encryptionProblem()` has already held the key to it.
      alg: encryption.jwk &&
           VCI_KEM_ALGS.indexOf(String(encryption.jwk.alg || '')) >= 0
        ? String(encryption.jwk.alg)
        : (encryption.jwk && encryption.jwk.kty === 'EC' ? 'ECDH-ES' :
          VCI_ENC_ALG),
      zip: encryption.zip === 'DEF' ? 'DEF' : undefined
    });
    log.debug("Leaving VcIssuer.encryptToJwe(). " + compact.length +
              " characters.");
    return compact;
  }

  // Every Credential Response goes out through here, so the encrypted and plain
  // paths cannot drift apart.
  private sendCredentialResponse(res, status, payload, encryption) {
    const { log, logArtifact } = this.deps;
    log.debug("Entering VcIssuer.sendCredentialResponse(). status=" + status +
              ", encrypted=" + !!encryption);
    res.set('Cache-Control', 'no-store');
    if (!encryption) {
      res.status(status).type('application/json')
         .send(JSON.stringify(payload));
      log.debug("Leaving VcIssuer.sendCredentialResponse(). Sent as JSON.");
      return;
    }
    logArtifact('OID4VCI Credential Response', 'before encryption', payload);
    const jwe = this.encryptToJwe(JSON.stringify(payload), encryption);
    logArtifact('OID4VCI Credential Response',
                'after encryption (JWE compact serialization)', jwe);

    // Section 10: an encrypted response is a JWT, and says so.
    res.status(status).type('application/jwt').send(jwe);
    log.debug("Leaving VcIssuer.sendCredentialResponse(). Sent as a JWE.");
  }

  // THE ROUTES, in the order this module always registered them (rule 1).
  // Called by `common/protocol_stack.ts` through `registerRoutes(app)`.
  /**
   * Registers the issuer's routes — the metadata documents and the OpenID4VCI
   * endpoints — in the order they were always registered.
   *
   * Called by `common/protocol_stack.ts`.
   *
   * @param app - the shared express application
   */
  registerRoutes(app: RouteApp): void {
    const { log, logArtifact, baseUrlOf, b64u, randomId, bbsKeyPair, vciError,
            stsCrypto, config, bbs2023, dpop, errorCodes, vciBatchSize,
            VCI_CONFIGS, VCI_CONFIG_ID, configIdOfIdentifier, vciConfigIds,
            vciFormatOf, issuerDidFor, deferredIntervalS, deferredReadyMs,
            deferredAccessTokens, deferredTransactions, offerTtlMs, vciNonces,
            notificationIds }
      = this.deps;
    log.debug("Entering VcIssuer.registerRoutes().");

    app.get('/.well-known/openid-credential-issuer',
            this.sendVciMetadata.bind(this));

    app.get('/.well-known/openid-credential-issuer/*', (req, res) => {
      return this.inInsertedPathRealm(req, res, '/.well-known/openid-' +
        'credential-issuer',
        (r: any): string => this.vciMetadata(r).credential_issuer,
        () => this.sendVciMetadata(req, res));
    });

    app.get('/.well-known/jwt-vc-issuer',
            this.sendJwtVcIssuerMetadata.bind(this));

    app.get('/.well-known/jwt-vc-issuer/*', (req, res) => {
      this.inInsertedPathRealm(req, res, '/.well-known/jwt-vc-issuer',
        (r: any): string => this.deps.baseUrlOf(r),
        () => this.sendJwtVcIssuerMetadata(req, res));
    });

    // GET /oid4vci/mdoc-iaca (#1862). The Issuing Authority CA an mdoc's
    // document signer chains to. Minted on the first read, the same
    // certificate an issuance uses. Ungated: a wallet is configured with
    // it before it will accept this realm's mdocs. `no-store`, the rule
    // for every document that publishes key material.
    app.get('/oid4vci/mdoc-iaca', async (req, res) => {
      log.debug("Entering the mdoc IACA endpoint.");
      res.set('Cache-Control', 'no-store');
      try {
        const authority = require('./mdoc_authority');
        const issuer = String(baseUrlOf(req) || '').replace(/\/+$/, '');
        const held = await authority.ensure(helpers.stsKeysFor(), issuer);
        // AND THE POST-QUANTUM IACA AFTER IT (#2687): minted on this read
        // where `oid4vci.mdocSigningAlgorithm` names a post-quantum
        // algorithm this realm may sign with now, and published wherever
        // one is held, so a wallet that kept such an mdoc still finds its
        // anchor after the setting goes back. The P-256 IACA stays FIRST
        // and alone by default: what every stock wallet reads.
        const configured = String(config.value(
          'oid4vci.mdocSigningAlgorithm') || 'ES256');
        const mdocIssue = require('./vc_mdoc_issue');
        let pqPem = String(authority.currentPqPem() || '');
        if (authority.isPostQuantum(configured) &&
            !mdocIssue.signingRefusal(
              mdocIssue.postQuantumAlgs()[configured])) {
          pqPem = (await authority.ensure(helpers.stsKeysFor(), issuer,
                                          configured)).iacaPem;
        }
        res.status(HttpStatus.OK).type('application/pem-certificate-chain')
           .send(String(held.iacaPem).replace(/\s*$/, '') + '\n' +
                 (pqPem ? pqPem.replace(/\s*$/, '') + '\n' : ''));
        log.debug("Leaving the mdoc IACA endpoint.");
      } catch (e) {
        log.debug("Caught in the mdoc IACA endpoint: " +
                  ((e && e.message) || e));
        const code = (e && e.code) || 'STS-PKI-0288';
        log.error(errorCodes.tag(code) + 'the mdoc authority could not ' +
                  'be minted: ' + ((e && e.message) || e));
        errorCodes.mark(res, code);
        res.status(HttpStatus.INTERNAL_SERVER_ERROR).type('text/plain')
           .send('The mdoc authority could not be minted.\n');
        log.debug("Leaving the mdoc IACA endpoint. Not minted.");
      }
    });

    // --- Nonce Endpoint ------------------------------------------------------
    app.post('/oid4vci/nonce', (req, res) => {
      log.debug("Entering the OID4VCI nonce endpoint.");
      const nonce = b64u(stsCrypto.randomBytes(24));
      const now = Date.now();
      // The expired go first, then the bound (oid4vci.cNonceCacheSize): a
      // c_nonce is a value this issuer handed out, so at the bound the
      // oldest goes and a wallet quoting it is told invalid_nonce and asks
      // again — what OpenID4VCI has it do for an expired one.
      vciNonces.forEach((expires, key) => {
        if (expires < now) {
          vciNonces.delete(key);
        }
      });
      cacheRegistry.makeRoom(vciNonces,
                             Number(this.deps.config.value(
                               'oid4vci.cNonceCacheSize')),
                             { counter: vciNoncesCount });
      // By its digest (#614): the nonce leaves in the answer and is not
      // kept.
      vciNonces.set(VcIssuer.nonceKey(nonce), now + this.cNonceTtlMs());
      res.set('Cache-Control', 'no-store');
      // The one thing OID4VCI says about DPoP by name: "The Credential Issuer
      // MAY provide a DPoP nonce in an HTTP header as defined in Section 8.2 of
      // RFC 9449. In this case, the Wallet uses the new nonce value in the DPoP
      // proof when presenting an access token at the Credential Endpoint."
      //
      // Which is a genuinely useful pairing rather than a curiosity: the wallet
      // is already making this call to get a c_nonce for its proof of
      // possession, so handing it a DPoP nonce at the same time costs no extra
      // round trip. The alternative is the 401/retry handshake, and this
      // endpoint is the one place in the flow where that can be skipped.
      //
      // Only when nonces are actually being required — a DPoP-Nonce header on a
      // server that will accept a proof without one teaches the wallet to send
      // a claim nothing checks.
      if (dpop.nonceModeOn()) {
        const dpopNonce = dpop.issueNonce();
        res.set('DPoP-Nonce', dpopNonce);
        log.debug("...and a DPoP nonce alongside it (OID4VCI's Nonce " +
                  "Response, RFC 9449 8.2).");
      }
      res.status(HttpStatus.OK).type('application/json').send(JSON.stringify({
        c_nonce: nonce,
        c_nonce_expires_in: Math.round(this.cNonceTtlMs() / 1000)
      }));
      log.debug("Leaving the OID4VCI nonce endpoint. Handed out one " +
                "c_nonce; " + vciNonces.size + " now outstanding.");
    });

    // The BBS public key the ldp_vc proofs are made with. A BBS key is not a
    // JWK — there is no registered kty for BLS12-381 G2 in the JOSE registry —
    // so it is published as a Multikey: since #1878 the encoding vc-di-bbs
    // section 2.1.1 requires, `z` and the base58btc of the bls12_381-g2-pub
    // multicodec (0xeb01) and the 96 compressed bytes (it was `u` and the
    // raw bytes, which no other implementation reads). It is what the
    // verificationMethod above points at. Served no-store because the key is
    // regenerated on every start. Its CORS header is `common/cors.js`'s
    // decision like every other response's; the `*` this route used to set for
    // itself would have overridden it.
    // `/bbs/keys/<kid>` for every live generation of the realm's BBS key
    // (#49 P5), which is what a credential's verificationMethod names; `1` is
    // kept as the name of the CURRENT one.
    app.get('/bbs/keys/:id', async (req, res) => {
      log.debug("Entering the BBS key endpoint.");
      void bbsKeyPair;
      const generations = await this.deps.bbsGenerations();
      const asked = String(req.params.id || '');
      const one = asked === '1' ? generations[0]
        : generations.filter(function (g: any): boolean {
          return g.kid === asked;
        })[0];
      res.set('Cache-Control', 'no-store');
      if (!one) {
        errorCodes.mark(res, 'STS-VC-0087');
        res.status(HttpStatus.NOT_FOUND).type('application/json').send(JSON
          .stringify({
          error: 'not_found',
          error_description: 'this realm holds no BBS key "' + asked + '"'
        }));
        log.debug("Leaving the BBS key endpoint. No such key.");
        return;
      }
      res.status(HttpStatus.OK).type('application/json').send(JSON.stringify({
        '@context': 'https://w3id.org/security/multikey/v1',
        id: baseUrlOf(req) + '/bbs/keys/' + asked,
        type: 'Multikey',
        controller: baseUrlOf(req),
        cryptosuite: bbs2023.CRYPTOSUITE,
        publicKeyMultibase: bbs2023.publicKeyMultibase(one.publicKey),
        state: one.role
      }));
      log.debug("Leaving the BBS key endpoint.");
    });

    app.post('/oid4vci/credential', async (req, res) => {
      log.debug("Entering the OID4VCI credential endpoint.");
      // A REALM BEING REMOVED ISSUES NOTHING NEW (#262), in both modes:
      // OpenID4VCI section 8.3.1.2's credential_request_denied.
      const retiring = realms.retiringRefusal();
      if (retiring) {
        log.info(errorCodes.tag('STS-CORE-0121') + 'oid4vci: a credential ' +
                 'request was refused. ' + retiring.why);
        errorCodes.mark(res, 'STS-CORE-0121');
        log.debug("Leaving the OID4VCI credential endpoint. " +
                  "The realm is being removed.");
        return vciError(res, 400, 'credential_request_denied', retiring.why);
      }
      const presented = this.presentedIssuerToken(req, res,
                                                  'the credential endpoint');
      if (!presented) {
        return;
      }
      const accessToken = presented.accessToken;

      // Section 10: the request may arrive encrypted, as application/jwt.
      // Reading it is the same job on both endpoints, so both call this.
      const read = this.readPossiblyEncryptedRequest(req);
      if (read.error) {
        // error-code: none — the code was decided in readPossiblyEncryptedRequest() and is on read.errorCode
        errorCodes.mark(res, read.errorCode);
        return vciError(res, 400, read.error, read.description);
      }
      const body = read.body;

      // Which credential (OID4VCI section 8.2). Exactly one of the two
      // identifies it, and which one is not the wallet's choice: it depends on
      // whether the token response granted credential_identifiers.
      const granted = this.grantedIdentifiers(accessToken);
      const identifier = body.credential_identifier;
      const configId = body.credential_configuration_id;
      if (identifier && configId) {
        errorCodes.mark(res, 'STS-VC-0009');
        return vciError(res, 400, 'invalid_credential_request',
          'credential_identifier and credential_configuration_id are ' +
          'mutually exclusive; send one.');
      }
      if (identifier) {
        if (!granted.length) {
          // No identifier was granted, so this one is unknown: section
          // 8.3.1.2's unknown_credential_identifier (#187).
          errorCodes.mark(res, 'STS-VC-0010');
          return vciError(res, 400, 'unknown_credential_identifier',
            'credential_identifier may only be used when the token ' +
            'response granted credential_identifiers (this authorization ' +
            'used a scope, so send credential_configuration_id instead).');
        }
        if (granted.indexOf(identifier) === -1) {
          errorCodes.mark(res, 'STS-VC-0011');
          // OpenID4VCI 1.0 section 8.3.1.2's name for it (#187).
          return vciError(res, 400, 'unknown_credential_identifier',
            'credential_identifier "' + identifier + '" was not granted by ' +
            'the token response. Granted: ' +
            granted.join(', '));
        }
      } else if (configId) {
        if (granted.length) {
          errorCodes.mark(res, 'STS-VC-0012');
          return vciError(res, 400, 'invalid_credential_request',
            'the token response granted credential_identifiers, so ' +
            'credential_configuration_id MUST NOT be used (OID4VCI section ' +
            '8.2).');
        }
        if (!VCI_CONFIGS[configId]) {
          errorCodes.mark(res, 'STS-VC-0013');
          // OpenID4VCI 1.0 section 8.3.1.2's name for it; the drafts'
          // unsupported_credential_type is gone from the final text (#187).
          return vciError(res, 400, 'unknown_credential_configuration',
            'This issuer offers credential_configuration_id ' +
            vciConfigIds().map((id) => {
              return '"' + id + '"';
            }).join(' and ') + '.');
        }
        // THE TOKEN MUST AUTHORIZE IT (#2583): its scope, or an
        // openid_credential detail. OpenID4VCI 1.0 section 8.3.1.2's
        // name for a configuration this request may not have, the
        // counterpart of unknown_credential_identifier above.
        const unauthorized = this.configurationRefusal(presented, configId);
        if (unauthorized) {
          log.info(errorCodes.tag('STS-VC-0188') + 'oid4vci: a credential ' +
                   'request was refused. ' + unauthorized);
          errorCodes.mark(res, 'STS-VC-0188');
          log.debug("Leaving the OID4VCI credential endpoint. The token " +
                    "does not authorize the configuration.");
          return vciError(res, 400, 'unknown_credential_configuration',
                          unauthorized);
        }
      } else {
        errorCodes.mark(res, 'STS-VC-0014');
        return vciError(res, 400, 'invalid_credential_request',
          'Name the credential: credential_identifier (when one was ' +
          'granted) or credential_configuration_id.');
      }

      // Which format, decided once. An identifier names its configuration in
      // its own prefix; a configuration id names it directly. Anything else
      // falls back to the SD-JWT configuration, which is what this issuer has
      // always offered.
      const requestedConfigId = identifier
        ? (configIdOfIdentifier(identifier) || VCI_CONFIG_ID)
        : (configId || VCI_CONFIG_ID);
      log.debug("The credential endpoint will issue " +
                vciFormatOf(requestedConfigId) +
                " (configuration " + requestedConfigId + ").");

      // Encryption of the response is the wallet's call (section 8.2). Checked
      // before any signature work: a request this issuer is going to refuse
      // should not cost the wallet its single-use c_nonce, and "your enc is
      // unsupported" is a more useful answer than "your proof is stale".
      const encryption = body.credential_response_encryption;
      // OID4VCI section 10's encryption_required, for the RESPONSE direction
      // (`oid4vci.responseEncryptionRequired`, 2026-09-12). The metadata says
      // it too — see vciMetadata().
      if (!encryption &&
          config.value('oid4vci.responseEncryptionRequired') === true) {
        log.debug("Leaving the OID4VCI credential endpoint. An encrypted " +
                  "response is required.");
        errorCodes.mark(res, 'STS-VC-0015');
        return vciError(res, 400, 'invalid_encryption_parameters',
          'This issuer advertises ' +
          'credential_response_encryption.encryption_required = true, so ' +
          'the Credential Request must carry credential_response_encryption.');
      }
      if (encryption) {
        const problem = this.encryptionProblem(encryption);
        if (problem) {
          log.debug("Leaving the OID4VCI credential endpoint. The " +
                    "encryption parameters were refused.");
          errorCodes.mark(res, 'STS-VC-0016');
          return vciError(res, 400, 'invalid_encryption_parameters', problem);
        }
      }

      // OID4VCI 1.0 sends proofs.jwt[], one entry per key the credential should
      // be bound to; the earlier single-proof form is accepted too, since
      // wallets in the wild still send it. One credential comes back per proof
      // (section 8.3).
      let proofJwts = [];
      // THE `attestation` PROOF TYPE (Appendix F.3, #38's follow-ups): a key
      // attestation IS the proof, and a credential is issued for each key it
      // attests.
      let attestationProofs = [];
      if (body.proofs && Array.isArray(body.proofs.jwt) &&
          body.proofs.jwt.length) {
        proofJwts = body.proofs.jwt;
      } else if (body.proofs && Array.isArray(body.proofs.attestation) &&
                 body.proofs.attestation.length) {
        attestationProofs = body.proofs.attestation.map(String);
      } else if (body.proof && body.proof.jwt) {
        proofJwts = [body.proof.jwt];
      }
      if (!proofJwts.length && !attestationProofs.length) {
        errorCodes.mark(res, 'STS-VC-0017');
        return vciError(res, 400, 'invalid_proof',
                        'A proof is required: proofs.jwt (a proof of ' +
                        'possession) or proofs.attestation (a key ' +
                        'attestation).');
      }
      if (proofJwts.length > vciBatchSize()) {
        errorCodes.mark(res, 'STS-VC-0018');
        return vciError(res, 400, 'invalid_credential_request',
          'This issuer accepts at most ' + vciBatchSize() + ' proofs in one ' +
          'request ' +
          '(batch_credential_issuance.batch_size); ' + proofJwts.length +
          ' were sent.');
      }

      let holderJwks = [];
      // What each holder key's attestation said, index for index, or null.
      let attestations = [];
      // The DID URL each proof named its key by, or '' (#693).
      let holderKids: string[] = [];
      try {
        // Promise.all, so a BATCH of proofs is verified across the pool at
        // once rather than one after another. A wallet may send up to
        // batch_credential_issuance.batch_size of them, and with post-quantum
        // proofs that is the difference between one wait and several.
        const proven = await Promise.all(proofJwts.map((jwt) => {
          return this.verifyProofJwt(jwt,
                                     this.vciMetadata(req).credential_issuer);
        }));
        holderJwks = proven.map(function (one) {
          return one.jwk;
        });
        attestations = proven.map(function (one) {
          return one.attestation;
        });
        holderKids = proven.map(function (one) {
          return String(one.kid || '');
        });
        for (const token of attestationProofs) {
          const read = await this.verifyKeyAttestation(token, {});
          read.keys.forEach(function (key) {
            holderJwks.push(key);
            attestations.push(read);
            holderKids.push('');
          });
        }
        if (holderJwks.length > vciBatchSize()) {
          throw new Error('the key attestations attest ' + holderJwks.length +
                          ' keys, and this issuer issues at most ' +
                          vciBatchSize() + ' credentials per request.');
        }
      } catch (e) {
        log.debug("Caught in the OID4VCI credential endpoint: " +
                  ((e && e.message) || e));
        log.error(errorCodes.tag('STS-VC-0019') +
                  'the proof of possession was refused: ' + e.message);
        // A proof whose c_nonce is not one this issuer holds is
        // invalid_nonce, which tells the wallet to fetch a new one
        // (OpenID4VCI 1.0 section 8.3.1.2); anything else about it is
        // invalid_proof (#187).
        // A refusal of the proof's DID carries a code of its own (#693).
        const code = (e && e.errorCode) || 'STS-VC-0019';
        // error-code: none — the code is STS-VC-0019 or the one the thrown error carries, from VcIssuer.proofError()
        errorCodes.mark(res, code);
        return vciError(res, 400, (e && e.vciError) || 'invalid_proof',
                        e.message);
      }
      // BOUND TO THE PERSON'S DID (#693 phase 2b), where this configuration
      // says so: refused before the c_nonce is spent, so a wallet that
      // proved with the wrong DID may ask again with the right one.
      const bindsDid = this.deps.vciHolderBindingOf(requestedConfigId) ===
                       vcConfigs.HOLDER_BINDING_DID;
      const bindKids: string[] = bindsDid ? holderKids : [];
      if (bindsDid) {
        const refusal = this.didBindingRefusal(
          this.signInSubjectOf(presented), holderKids,
          this.deps.vciFormatOf(requestedConfigId));
        if (refusal) {
          log.info(errorCodes.tag(refusal.errorCode) + 'oid4vci: a ' +
                   'credential bound to the person\'s DID was refused. ' +
                   refusal.description);
          // error-code: none — the code was decided in didBindingRefusal() and is on refusal.errorCode
          errorCodes.mark(res, refusal.errorCode);
          return vciError(res, 400, refusal.error, refusal.description);
        }
      }
      // Every proof in this request quoted the same c_nonce, and it is single
      // use: spend it now that they have all been accepted, so replaying the
      // request is refused while a batch inside one request is not — on every
      // node against the store, since 2026-09-14 (see spendProofNonces()).
      const nonceSpent = await this.spendProofNonces(
        proofJwts.concat(attestationProofs));
      if (!nonceSpent.ok) {
        log.debug("Leaving the OID4VCI credential endpoint. The c_nonce was " +
                  "refused at its spend.");
        // STS-VC-0050 (spent elsewhere) or STS-VC-0051 (the store).
        errorCodes.mark(res, nonceSpent.errorCode);
        return vciError(res, 400, nonceSpent.errorCode === 'STS-VC-0050'
          ? 'invalid_nonce' : 'invalid_proof', nonceSpent.description);
      }
      // AN ldp_vc IS BOUND TO A KEY ITS HOLDER CAN PROVE AT PRESENTATION, and
      // the only proof that format has is a Data Integrity one: a key no
      // cryptosuite covers (RSA, secp256k1, Ed448, the composites) would get a
      // credential that verifies and never signs its holder in. Refused as the
      // metadata's proof_signing_alg_values_supported for it already says.
      if (vciFormatOf(requestedConfigId) === 'ldp_vc') {
        const unfit = holderJwks.filter((jwk) => {
          return !this.deps.vcDataIntegrity.cryptosuiteForJwk(jwk);
        });
        if (unfit.length) {
          errorCodes.mark(res, 'STS-VC-0080');
          return vciError(res, 400, 'invalid_proof', 'An ldp_vc credential ' +
            'is bound to a key its holder proves with a Data Integrity ' +
            'cryptosuite, and none covers this key: ' +
            this.deps.vcDataIntegrity.unsupportedReason(unfit[0]) +
            ' Use a P-256, P-384, Ed25519 or ML-DSA-44 key.');
        }
      }
      const holderJwk = holderJwks[0];
      // THE CALLER (#3028) is the directory entry this verified token
      // names. The holder name and the sign-in subject are not it. A
      // token this realm did not verify, or an entry that cannot be
      // read, is no caller, and the raw token is not kept.
      const issuanceCaller = this.issuanceCallerFromToken(presented);

      // A deferred issuance (OID4VCI section 8.3 / Appendix H.3): the issuer
      // cannot produce the credential yet, so it answers 202 with a
      // transaction_id and the wallet comes back to the Deferred Credential
      // Endpoint for it. Everything needed to mint the credential is kept here;
      // only the answer is postponed.
      if (deferredAccessTokens.has(accessToken)) {
        deferredAccessTokens.delete(accessToken);
        const transactionId = randomId(16);
        deferredTransactions.set(transactionId, {
          claims: this.subjectClaimsFrom(accessToken, requestedConfigId),
          // Read HERE and kept, because the deferred endpoint is reached with
          // a transaction_id and not with the access token that named this
          // person — so it is the last moment anything knows whose credential
          // this is.
          holderName: this.holderNameFrom(accessToken),
          holderJwk: holderJwk,
          holderJwks: holderJwks,
          // The DID URLs these are bound to, for a configuration bound to the
          // person's DID (#693) — asked about again at collection.
          holderKids: bindKids,
          attestations: attestations,
          // WHOM these credentials may sign in (#38), decided NOW against
          // the token that made the request — see signInSubjectOf().
          signInSubject: this.signInSubjectOf(presented),
          // The caller object, not the token and not signInSubject.
          // Collection passes this object back. No `accessToken`.
          caller: issuanceCaller ? issuanceCaller.caller : null,
          // The format was chosen in the request that was deferred, not in the
          // one that collects it — the wallet asked for a credential, and
          // postponing the answer must not change which credential it gets.
          configId: requestedConfigId,
          // The algorithm the offer chose (2026-10-16), read off the token
          // now for the reason holderName is.
          signingAlg: this.deps.tokenSigningAlg(accessToken),
          // A deferred response is encrypted with the parameters given in the
          // DEFERRED request, not these — but keeping them means an issuer
          // that decides otherwise still has them. Section 9.2 is explicit that
          // the newly provided ones win.
          encryption: encryption,
          // No `accessToken` (#614): the row carried it whole only to copy
          // it onto the notification row, which never read it — everything
          // the credential needs from the token is read off it above. The
          // store is keyed by the transaction_id's digest
          // (`vc_offers.deferredTransactions`).
          readyAt: Date.now() + deferredReadyMs(),
          expires: Date.now() + offerTtlMs()
        });
        const deferredResponse = { transaction_id: transactionId,
                                   interval: deferredIntervalS() };
        logArtifact('OID4VCI Credential Response', 'deferred',
                    deferredResponse);
        res.set('Cache-Control', 'no-store');
        res.status(HttpStatus.ACCEPTED)
           .type('application/json')
           .send(JSON.stringify(deferredResponse));
        log.debug("Leaving the OID4VCI credential endpoint. Deferred as " +
                  transactionId +
                  ", ready in " + deferredReadyMs() + "ms.");
        return;
      }

      // One credential per key the wallet proved possession of.
      const claims = this.subjectClaimsFrom(accessToken, requestedConfigId);
      const issuerId = this.vciMetadata(req).credential_issuer;
      const signInSubject = this.signInSubjectOf(presented);
      const signingAlg = this.deps.tokenSigningAlg(accessToken);
      let issued;
      try {
        issued = await Promise.all(holderJwks.map((jwk, i) => {
          return this.buildCredentialFor(requestedConfigId, claims, jwk,
                                         issuerId,
                                         issuerDidFor(requestedConfigId, req),
                                         this.holderNameFrom(accessToken),
                                         signInSubject, signingAlg,
                                         bindKids[i] || '',
                                         issuanceCaller);
        }));
      } catch (e) {
        log.debug("Caught in the OID4VCI credential endpoint: " +
                  ((e && e.message) || e));
        // Wallet compatibility mode (#657): a refusal of the request,
        // section 8.3.1.2, logged with its code where it was found. And an
        // mdoc's post-quantum algorithm this realm may not sign in now
        // (#2687), under its own code.
        if (e && (e.code === 'STS-VC-0152' || e.credentialRequestDenied)) {
          errorCodes.mark(res, e.code);
          log.debug("Leaving the OID4VCI credential endpoint. Wallet " +
                    "compatibility mode.");
          return vciError(res, 400, 'credential_request_denied', e.message);
        }
        // An mdoc that cannot be built, or an authority that cannot be
        // minted, already named its code (#1862). The answer stays
        // server_error; the recorded code is the one that was found.
        if (e && (e.code === 'STS-VC-0187' || e.code === 'STS-PKI-0288')) {
          errorCodes.mark(res, e.code);
          log.error(errorCodes.tag(e.code) + 'the credential could not ' +
                    'be built: ' + e.message);
          log.debug("Leaving the OID4VCI credential endpoint. " + e.code);
          return vciError(res, 500, 'server_error',
                          'The credential could not be built: ' + e.message);
        }
        log.error(errorCodes.tag('STS-VC-0079') + 'the credential could not ' +
                  'be built: ' + e.message);
        errorCodes.mark(res, 'STS-VC-0079');
        return vciError(res, 500, 'server_error', 'The credential could not ' +
                        'be built: ' + e.message);
      }
      // THE NOTIFICATION ID BEFORE THE REGISTER (#661, 2026-10-16), so what the
      // wallet later reports with it reaches the holder's history.
      const notificationId = this.newNotificationId();
      this.rememberIssued(issued, holderJwks, requestedConfigId,
                          signInSubject, attestations, notificationId,
                          bindKids, VcIssuer.channelOf(req));
      const response = {
        credentials: issued.map((b) => {
          return {credential: b.credential };
        }),
        notification_id: notificationId
      };
      logArtifact('OID4VCI Credential Response', 'as returned', response);
      this.sendCredentialResponse(res, HttpStatus.OK, response, encryption);
      // An agent credential has no disclosure list. The other formats
      // keep an array, empty when the format discloses nothing.
      const disclosureCount = issued[0] && issued[0].disclosures ?
        issued[0].disclosures.length : 0;
      log.debug("Leaving the OID4VCI credential endpoint. Issued " +
                issued.length + " " +
                vciFormatOf(requestedConfigId) + " credential(s), " +
                disclosureCount +
                " disclosure(s) each" +
                (encryption ? ", encrypted to the wallet's key" : "") + ".");
    });

    // The Deferred Credential Endpoint (OID4VCI section 9). 202 with the same
    // transaction_id while the issuance is still "in progress", 200 with the
    // credential once it is ready, and invalid_transaction_id for a transaction
    // this issuer never made or has already handed over.
    app.post('/oid4vci/deferred_credential', async (req, res) => {
      log.debug("Entering the OID4VCI deferred credential endpoint.");
      // A REALM BEING REMOVED ISSUES NOTHING NEW (#262), in both modes:
      // OpenID4VCI section 8.3.1.2's credential_request_denied.
      const retiring = realms.retiringRefusal();
      if (retiring) {
        log.info(errorCodes.tag('STS-CORE-0121') + 'oid4vci: a deferred ' +
                 'credential request was refused. ' + retiring.why);
        errorCodes.mark(res, 'STS-CORE-0121');
        log.debug("Leaving the OID4VCI deferred credential endpoint. " +
                  "The realm is being removed.");
        return vciError(res, 400, 'credential_request_denied', retiring.why);
      }
      if (!this.presentedIssuerToken(req, res,
                                     'the deferred credential endpoint')) {
        return;
      }

      // Section 10 covers the Deferred Credential Request too, in the same
      // words as the Credential Request — so it goes through the same reader
      // rather than getting a second, subtly different implementation.
      const read = this.readPossiblyEncryptedRequest(req);
      if (read.error) {
        log.debug("Leaving the OID4VCI deferred credential endpoint. " +
                  "Unreadable body.");
        // error-code: none — the code was decided in readPossiblyEncryptedRequest() and is on read.errorCode
        errorCodes.mark(res, read.errorCode);
        return vciError(res, 400, read.error, read.description);
      }
      const body = read.body;

      const transactionId = String(body.transaction_id || '');
      const record = deferredTransactions.get(transactionId);
      if (!record || record.expires < Date.now()) {
        deferredTransactions.delete(transactionId);
        log.debug("Leaving the OID4VCI deferred credential endpoint. No such " +
                  "transaction.");
        errorCodes.mark(res, 'STS-VC-0020');
        return vciError(res, 400, 'invalid_transaction_id',
          'That transaction_id was not issued by this Credential Issuer, or ' +
          'it has already been used.');
      }

      if (Date.now() < record.readyAt) {
        const pending = { transaction_id: transactionId,
                          interval: deferredIntervalS() };
        logArtifact('OID4VCI Deferred Credential Response', 'still pending',
                    pending);
        res.set('Cache-Control', 'no-store');
        res.status(HttpStatus.ACCEPTED).type('application/json')
           .send(JSON.stringify(pending));
        log.debug("Leaving the OID4VCI deferred credential endpoint. Still " +
                  (record.readyAt - Date.now()) + "ms to go.");
        return;
      }

      // Ready. The transaction_id MUST be invalidated once the credential has
      // been obtained, so a second poll with it is an error rather than a
      // second copy.
      deferredTransactions.delete(transactionId);
      const holderKeys = record.holderJwks || [record.holderJwk];
      // BOUND TO THE PERSON'S DID (#693): asked again now, because the DID
      // may have been removed, or the account disabled, while it waited.
      const deferredKids: string[] = [].concat(record.holderKids || [])
        .map(String);
      if (deferredKids.length) {
        const refusal = this.didBindingRefusal(
          String(record.signInSubject || ''), deferredKids,
          this.deps.vciFormatOf(String(record.configId || '')));
        if (refusal) {
          log.info(errorCodes.tag(refusal.errorCode) + 'oid4vci: a deferred ' +
                   'credential bound to the person\'s DID was refused at ' +
                   'collection. ' + refusal.description);
          log.debug("Leaving the OID4VCI deferred credential endpoint. " +
                    "The DID binding no longer holds.");
          // A deferred request carries no proof, so its answer is not
          // invalid_proof (section 9).
          // error-code: none — the code was decided in didBindingRefusal() and is on refusal.errorCode
          errorCodes.mark(res, refusal.errorCode);
          return vciError(res, 400, 'credential_request_denied',
                          refusal.description);
        }
      }
      const issuerId = this.vciMetadata(req).credential_issuer;
      // The format the DEFERRED request asked for, not a fresh choice: see the
      // note where it was recorded.
      const deferredConfigId = record.configId || VCI_CONFIG_ID;
      // The caller stored when the issuance was deferred. The token
      // that collects it is not the caller, and neither is
      // signInSubject. A record with no caller object passes none.
      let storedCaller = null;
      if (record.caller && typeof record.caller === 'object' &&
          !Array.isArray(record.caller)) {
        storedCaller = { caller: record.caller };
      }
      let issued;
      try {
        issued = await Promise.all(holderKeys.map((jwk, i) => {
          return this.buildCredentialFor(deferredConfigId, record.claims, jwk,
                                         issuerId,
                                         issuerDidFor(deferredConfigId, req),
                                         record.holderName,
                                         String(record.signInSubject || ''),
                                         String(record.signingAlg || ''),
                                         deferredKids[i] || '',
                                         storedCaller);
        }));
      } catch (e) {
        log.debug("Caught in the OID4VCI deferred credential endpoint: " +
                  ((e && e.message) || e));
        if (e && (e.code === 'STS-VC-0152' || e.credentialRequestDenied)) {
          // Wallet compatibility mode (#657), and an mdoc's refused
          // post-quantum algorithm (#2687), as at the credential endpoint.
          errorCodes.mark(res, e.code);
          log.debug("Leaving the OID4VCI deferred credential endpoint. " +
                    "Wallet compatibility mode.");
          return vciError(res, 400, 'credential_request_denied', e.message);
        }
        if (e && (e.code === 'STS-VC-0187' || e.code === 'STS-PKI-0288')) {
          errorCodes.mark(res, e.code);
          log.error(errorCodes.tag(e.code) + 'the deferred credential ' +
                    'could not be built: ' + e.message);
          log.debug("Leaving deferred credential endpoint. " + e.code);
          return vciError(res, 500, 'server_error',
                          'The credential could not be built: ' + e.message);
        }
        log.error(errorCodes.tag('STS-VC-0079') + 'the deferred credential ' +
                  'could not be built: ' + e.message);
        errorCodes.mark(res, 'STS-VC-0079');
        return vciError(res, 500, 'server_error', 'The credential could not ' +
                        'be built: ' + e.message);
      }
      const notificationId = this.newNotificationId();
      this.rememberIssued(issued, holderKeys, deferredConfigId,
                          String(record.signInSubject || ''),
                          record.attestations || [], notificationId,
                          deferredKids, VcIssuer.channelOf(req));
      const response = {
        credentials: issued.map((b) => {
          return {credential: b.credential };
        }),
        notification_id: notificationId
      };
      logArtifact('OID4VCI Deferred Credential Response', 'as returned',
                  response);
      this.sendCredentialResponse(res, HttpStatus.OK, response, record
        .encryption);
      log.debug("Leaving the OID4VCI deferred credential endpoint. Issued " +
                issued.length + " " +
                vciFormatOf(deferredConfigId) + " credential(s).");
    });

    // The Notification Endpoint (OID4VCI section 11): the wallet reports what
    // it did with a credential this issuer issued.
    //
    // It used to answer 204 to anything at all, which made it useless — a
    // wallet could not tell a notification that was understood from one that
    // was ignored, and the suite could not tell whether it had sent a valid
    // one. Now the id has to be one this issuer handed out and the event one of
    // the three the spec defines.
    app.post('/oid4vci/notification', (req, res) => {
      log.debug("Entering the OID4VCI notification endpoint.");
      if (!this.presentedIssuerToken(req, res, 'the notification endpoint')) {
        return;
      }

      let body: any = {};
      try {
        body = typeof req.body === 'string' ? JSON.parse(req.body || '{}') :
               (req.body || {});
      } catch (e) {
        log.debug("Caught in the OID4VCI notification endpoint: " +
                  ((e && e.message) || e));
        log.error(errorCodes.tag('STS-VC-0021') +
                  'the notification body is not JSON: ' + e.message);
        log.debug("Leaving the OID4VCI notification endpoint. Unreadable " +
                  "body.");
        errorCodes.mark(res, 'STS-VC-0021');
        return vciError(res, 400, 'invalid_notification_request',
          'The request body is not JSON: ' + e.message);
      }

      const id = String(body.notification_id || '');
      const event = String(body.event || '');
      const record = notificationIds.get(id);
      if (!record || record.expires < Date.now()) {
        notificationIds.delete(id);
        log.debug("Leaving the OID4VCI notification endpoint. No such " +
                  "notification_id.");
        errorCodes.mark(res, 'STS-VC-0022');
        return vciError(res, 400, 'invalid_notification_id',
          'That notification_id was not issued by this Credential Issuer, ' +
          'or it has expired.');
      }
      if (NOTIFICATION_EVENTS.indexOf(event) === -1) {
        log.debug("Leaving the OID4VCI notification endpoint. Unknown event: " +
                  event);
        errorCodes.mark(res, 'STS-VC-0023');
        return vciError(res, 400, 'invalid_notification_request',
          'event must be one of ' + NOTIFICATION_EVENTS.join(', ') +
          '; got "' + event + '".');
      }

      record.event = event;
      // A string in OpenID4VCI 1.0 section 11.1, and shown to an administrator
      // as one (#1353).
      record.description = typeof body.event_description === 'string'
        ? body.event_description : '';
      record.notifiedAt = new Date().toISOString();
      // THROUGH THE STORE, so the notification is not a fact only this process
      // knows: `notificationIds` is `realms.map({persist})` and its journal
      // sees `set()` rather than a field stamped on the object it handed out.
      notificationIds.set(id, record);
      // AND ON THE CREDENTIALS IT NAMES (#661, 2026-10-16), for the holder's
      // history on /portal/wallet. The wallet's word, which disowns nothing.
      try {
        this.deps.vcIssued.noteWalletEvent(id, event);
      } catch (e) {
        log.debug("Caught in the OID4VCI notification endpoint: " +
                  ((e && e.message) || e));
        // The notification was received and is answered so; only the
        // holder's history misses it.
      }
      logArtifact('OID4VCI Notification', 'as received', {
        notification_id: id, event: event,
        event_description: record.description
      });
      // Section 11.2: 204, no body.
      res.status(HttpStatus.NO_CONTENT).end();
      log.debug("Leaving the OID4VCI notification endpoint. Recorded " +
                event + " for " + id + ".");
    });

    log.debug("Leaving VcIssuer.registerRoutes().");
  }

  // ---------------------------------------------------------------------------
  // WHAT THE ISSUER SAW, FOR AN ADMINISTRATOR (#594). Until then the non-spec
  // `GET /oid4vci/last_request` and `GET /oid4vci/notification/:id` answered
  // these to anybody, in a development realm; they are Admin Read
  // operations now — `GET /admin-api/oid4vci/last-request` and `GET
  // /admin-api/oid4vci/notifications?id=` — because what a wallet sent and
  // what it said it did with a credential are an operator's facts, and a
  // product realm needs them as much as a wallet under test does.
  //
  // A wallet cannot prove its own encryption: everything observable in it —
  // the media type it displays, the ciphertext in its pane, even a credential
  // coming back — is equally consistent with a wallet that built a JWE and
  // then posted the plaintext, because with encryption_required false the
  // issuer accepts that JSON and issues from it. The first record is the
  // only place the truth lives. The second is so that a notification can be
  // seen to have arrived and been understood, rather than trusted from a
  // 204.
  // ---------------------------------------------------------------------------
  /**
   * How the last Credential Request arrived: its media type, and the kid,
   * alg and enc of an encrypted one — never the request itself.
   *
   * @returns the record, `{ seen: false }` before any
   */
  lastCredentialRequest() {
    const { log } = this.deps;
    log.debug("Entering VcIssuer.lastCredentialRequest().");
    log.debug("Leaving VcIssuer.lastCredentialRequest().");
    return this.lastCredentialRequestRecord();
  }

  /**
   * What the Notification Endpoint was told about one issued credential.
   *
   * @param id - the notification_id the credential response carried
   * @returns `{ notification_id, event, event_description, notified_at }`
   *   (`event` null until the wallet notifies), or null for an id this
   *   issuer did not issue
   */
  notificationRecord(id: unknown) {
    const { log, notificationIds } = this.deps;
    log.debug("Entering VcIssuer.notificationRecord().");
    const key = String(id || '');
    const record = key ? notificationIds.get(key) : null;
    if (!record) {
      log.debug("Leaving VcIssuer.notificationRecord(). Unknown.");
      return null;
    }
    log.debug("Leaving VcIssuer.notificationRecord().");
    return { notification_id: key, event: record.event || null,
             event_description: record.description || '',
             notified_at: record.notifiedAt || null };
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2). This module builds
// no instance of its own: `common/protocol_stack.ts` builds one and calls
// `installInstance()`. The exports below are FACADES that forward to that
// instance, for the JavaScript that still calls this module through
// `require()`; a process that never runs the root gets a default instance,
// built from `defaultDeps()` when the module loads (see
// `common/instance_slot.ts`).
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<VcIssuer>(
  'oid4vc/vc_issuer',
  () => new VcIssuer(VcIssuer.defaultDeps()),
  null,
  helpers.log);

// ROUTES ARE REGISTERED BY THE COMPOSITION ROOT (#50, R1): requiring this
// module no longer registers anything. `common/protocol_stack.ts` calls the
// exported `registerRoutes(app)` at the point in the route order where
// requiring this module used to register them.
// `jwt` is referenced so the compiler keeps its require (an unused
// `import = require` is dropped from the output).

// #46: a pre-authorized code and a c_nonce are spent once across the cluster,
// and Transaction Code failures are counted against one budget — the c_nonce
// by spendProofNonces() above, the other two by vc_offers.ts's
// spendPreAuthorizedCode() and checkTxCode(), which this module requires and
// the token endpoint calls. Provided here because the capability row names
// this file.
capabilities.provide('oid4vc.once');

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * The OpenID4VCI credential issuer.
 *
 * @namespace
 */
export = {
  registerRoutes: slot.forward('registerRoutes'),
  VcIssuer: VcIssuer,
  /**
   * Installs the instance the composition root built (#50, R2).
   *
   * @param instance - the instance the facades forward to
   */
  installInstance: (instance: VcIssuer): void => slot.install(instance),
  /**
   * Says where the installed instance came from: `root`, `default`, or `none`.
   *
   * @returns the origin label
   */
  instanceOrigin: (): string => slot.origin(),
  vciMetadata: slot.forward('vciMetadata'),
  // For tests/cluster_single_use_protocols.js: the c_nonce's spend, driven
  // twice with the local map restored between, which is what another node
  // that has not yet caught up looks like.
  spendProofNonces: slot.forward('spendProofNonces'),
  buildCredentialFor: slot.forward('buildCredentialFor'),
  // The caller a verified access token names (#3028). Private on the
  // class; the credential tests call it with a token fixture.
  issuanceCallerFromToken: (slot as unknown as {
    forward(key: string): (presented: unknown) => any
  }).forward('issuanceCallerFromToken'),
  presentCredential: slot.forward('presentCredential'),
  verifyKeyAttestation: slot.forward('verifyKeyAttestation'),
  subjectClaimsFrom: slot.forward('subjectClaimsFrom'),
  vciNonces: vciNonces,
  // The key a c_nonce is stored under in `vciNonces` (#614).
  nonceKey: VcIssuer.nonceKey,
  // For tests/vc_store_digests.js (#614): what a notification row holds.
  notificationIds: notificationIds,
  VCI_NONCE_TTL_MS: VcIssuer.VCI_NONCE_TTL_MS,
  // The request-encryption half, for `tests/vci_request_encryption_key.js`:
  // what a realm PUBLISHES, what it will DECRYPT, and what it last SAW. A JWE
  // encrypted to one realm's published key and refused by another's is a claim
  // about these three and about nothing a single HTTP request can separate.
  credentialRequestEncryptionMetadata:
    slot.forward('credentialRequestEncryptionMetadata'),
  decryptJweRequest: slot.forward('decryptJweRequest'),
  readPossiblyEncryptedRequest: slot.forward('readPossiblyEncryptedRequest'),
  // The Credential Response's encryption, for tests/oidcc_conformance_findings
  // (#187's ECDH-ES).
  encryptionProblem: slot.forward('encryptionProblem'),
  encryptToJwe: slot.forward('encryptToJwe'),
  lastCredentialRequest: slot.forward('lastCredentialRequest'),
  // #594: the notification readback, for `GET /admin-api/oid4vci/
  // notifications`.
  notificationRecord: slot.forward('notificationRecord')
};
