// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: vc_verifier.ts
//
// ===========================================================================
// OpenID for Verifiable Presentations (OID4VP 1.0) — mock Verifier
//
// The other half of the SD-JWT VC story: the issuance flow (vc_issuer.ts) puts
// a credential in a wallet, and this is the Verifier that asks for part of it.
//
//   GET  /oid4vp/request/:id       the signed Request Object, fetched by
//                                  reference (RFC 9101 / OID4VP request_uri)
//   POST /oid4vp/response          the Response URI: response_mode direct_post,
//                                  where the vp_token arrives and is VERIFIED
//
// **WHO STARTS A VERIFICATION, AND WHERE THE WALLET GOES AFTERWARDS (#594,
// 2026-10-12).** An administrator, or an application holding Admin Write,
// at `POST /admin-api/verifications/start` (#587) — `startVerification()`
// builds the request — and the verdict is read at `GET
// /admin-api/verifications?state=` (`verificationOutcome()`). The bar
// door's own pages (`/oid4vp/verifier`, `/oid4vp/start`, `/oid4vp/done`)
// and the non-spec `/oid4vp/result/:state` were a demonstration and left the
// service for the development companion (`companion/`, #591's decision 1).
// What the Response Endpoint answers is OpenID4VP 1.0 section 8.2's: a
// `redirect_uri` when the STARTER named one (`completionUriFor()`, held to
// the starting client's registered redirect URIs wherever only registered
// addresses are accepted), and an empty object when it named none — the
// section's "MAY", where the service used to name its own demonstration
// page, which a product realm did not serve.
//
// **AND SINCE 2026-09-17 (#38) A PRESENTATION CAN SIGN SOMEBODY IN** — not
// from these endpoints, which answer a wallet, but from `/authn/wallet`
// (`vc_signin.ts`), which builds its request through `buildVpRequest()` with
// `signIn` and reads the second verdict `signInOutcome()` writes onto the
// transaction. The bar door's own presentations still sign nobody in: they
// were not asked for by a browser waiting to be signed in, and a sign-in that
// happened because a bar door was shown a credential would be a session
// nobody requested. The rules of who may be signed in are
// `signInOutcome()`'s header.
//
// What it checks is the whole point, so it checks properly (RFC 9901 section
// 7.3 plus OID4VP's rules for the Key Binding JWT):
//
//   * the presentation is an SD-JWT+KB: <Issuer-signed
//     JWT>~<Disclosure>*~<KB-JWT>
//   * the Issuer-signed JWT verifies against the issuer's key, and its typ is
//     an SD-JWT VC media type
//   * every Disclosure presented hashes to a digest in _sd — a Disclosure the
//     issuer never signed is the forgery this catches
//   * the KB-JWT has typ kb+jwt, an alg that is not none, and verifies against
//     the cnf key IN THE CREDENTIAL — key binding means nothing if the
//     presenter may nominate the key
//   * its sd_hash equals the hash of exactly the bytes presented, so
//     disclosures cannot be added or removed after it was signed
//   * its nonce is the nonce from THIS request (replay) and its aud is this
//     Verifier's Client Identifier (an honest presentation to someone else is
//     not a presentation to us)
//   * the credential is inside its validity window, and every claim the DCQL
//     query asked for is actually there
// ===========================================================================
//
// WHAT it asks for, and in which credential format, is CONFIGURATION rather
// than a constant: vc_verifier_config.ts holds it and /admin/vc-verifier-config
// sets it. Read that module's header before changing anything about the DCQL
// query — the grouping of claims, the per-format paths and the "ask for a claim
// nothing here issues" case are all decisions with reasons written down there.
// What one request asked for is frozen onto its transaction in
// buildVpRequest(), because the configuration can change while a presentation
// is in flight.
//
// What arrives is verified here, from first principles, the issuer's
// signature included: a verifier that asked the issuer to check it would share
// any mistake the two had in common. An agent's credential (#3028) is then
// asked about in the agent register, by `vc_agent.ts`.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape: `VcVerifier` takes the helpers it uses, the settings, the mode, the
// error codes, the revocation check, the identity registry, the request
// configuration, the signer and verifier, and the two stores through its
// constructor, and registers its three endpoints from `registerRoutes(app)`.
// Loading the module does not call it (#50, R1): the module exports it, and
// `common/protocol_stack.ts` calls it at the point in the route order where
// requiring this module used to register the endpoints. The stores stay
// module-scope `realms.map()` declarations. Since #50's R2 that root also
// BUILDS the instance; the module's four old names are FACADES forwarding to
// it, and a process without the root builds a default at load. Two method
// aliases keep the spellings
// `tests/revocation_status.js` reads in this file's source.
// ---------------------------------------------------------------------------

// WHICH CELL MINTED AN ARTIFACT (#98 D10): a keyed tag appended to what
// this module mints and read where it is presented. A leaf library.
import cellLocator = require('../common/cell_locator');
// WHICH CELL ANSWERS A WALLET'S POST (#98 D10). A library.
import cellPlacement = require('../common/cell_placement');
// Whether a host is an IP address, which a dNSName cannot be (#230).
import net = require('net');
// TRUST REALMS: the stores below are partitioned by realm. It requires
// config.js and error_codes.js and nothing else here, so it cannot join a
// cycle and it registers no route, so its position is not a position at all.
import realms = require('../common/realms');
// One signer and one verifier for the whole service since 2026-08-27.
import stsCrypto = require('../common/crypto');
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
import config = require('../common/config');
// THE MODE (2026-09-12), for one question: may a response go to an address the
// request named — the `wallet` query parameter. A LEAF requiring only `config`.
import mode = require('../common/mode');
// The error codes (common/error_codes.js). A LEAF that requires nothing; a code
// is marked on the response object and never written into a response.
import errorCodes = require('../common/error_codes');
// One answer to a transaction, across every request and every node.
import clusterClaims = require('../cluster/cluster_claims');
// A library (rule 3) that registers no route: the revocation check a configured
// trusted issuer certificate gets once it has verified a credential.
import revocationStatus = require('../common/revocation_status');
// The identity registry, for ONE call: a presentation that verified names a
// holder, and this is the funnel every other family here already goes through
// at the moment a credential is accepted. A library like dpop.js — it registers
// no route and nothing it requires reaches this module — so requiring it
// cannot move a route or make a cycle. See the call site in the response
// endpoint for what it does and does NOT claim about the holder.
import stats = require('../common/admin_stats');
import cacheRegistry = require('../common/cache_registry');
import vcConfigs = require('./vc_configs');
import VcAgent = require('./vc_agent');
// Which JWS algorithms are offered, signed with and accepted, and the wallet
// compatibility mode (#657).
import VcAlgorithms = require('./vc_algorithms');
// THE REGISTER OF CREDENTIALS THIS REALM ISSUED FOR A DIRECTORY ENTRY
// (2026-09-17, #38), read by `signInOutcome()` to decide whom a presentation
// made for a sign-in signs in. A LIBRARY (rule 3) requiring only `common/`
// leaves: this require closes no cycle and moves no route.
import vcIssued = require('./vc_issued');
// THE STATUS LISTS (#38's follow-ups), consulted for every credential a
// presentation carries, and THE HOLDER'S DATA INTEGRITY PROOF, which is what
// binds an ldp_vc presentation to the key its credential names. Two
// libraries over `common/`; neither requires this file.
import vcStatus = require('./vc_status');
import vcDataIntegrity = require('./vc_data_integrity');
// bbs-2023, the W3C cryptosuite an ldp_vc presentation is checked with
// (#1878).
import vcBbs = require('./vc_bbs');
// AN ISO mdoc (#935): the fourth format's checks, a library over `common/`,
// the codec and `authn/webauthn.js`'s COSE_Key reader; it requires nothing
// in this directory but the codec, and registers nothing.
import vcMdoc = require('./vc_mdoc');
// THE KEY-ENCRYPTION KEY, for the one private key a transaction holds: the
// Digital Credentials API response key (see dcApiRequest()).
import keystore = require('../common/keystore');

// The input validator. A LEAF (rule 3): registers no route, closes no cycle.
import validation = require('../common/validation');

// SELF-ISSUED OPENID PROVIDER v2 (#129): the self-issued ID Token's check,
// the enrolled-subject register, and whom a verified one signs in. A LIBRARY
// over `common/` and `vc_data_integrity.ts`; it does not require this file.
import siop = require('./siop');
// This realm's did:web, for the `decentralized_identifier` Client
// Identifier. `vc_did.ts` requires `vc_configs.ts` and `common/` and never
// this file, and since #50's R1 a require of it registers no route.
import vcDid = require('./vc_did');

const { VCI_JWT_TYPES, VCI_VCT } = vcConfigs;

// `jsonwebtoken` was required here and is no longer called; the import is
// kept with the others it was listed beside.

// The parts of a `realms.map()` store this module uses.
interface Store {
  get(key: string): any;
  set(key: string, value: any): unknown;
  delete(key: string): boolean;
  forEach(fn: (value: any, key: string) => void): void;
}

// The transaction store is BOUNDED (oid4vp.maxTransactions), so it is asked
// its size and its oldest key as well.
interface BoundedStore extends Store {
  readonly size: number;
  keys(): Iterator<string>;
}

interface VcVerifierDeps {
  log: typeof helpers.log;
  // The agent register's two credentials (#3028).
  vcAgent: VcAgent;
  logArtifact: typeof helpers.logArtifact;
  STS: typeof helpers.STS;
  baseUrlOf: typeof helpers.baseUrlOf;
  b64u: typeof helpers.b64u;
  b64uDecode: typeof helpers.b64uDecode;
  jsonFromB64u: typeof helpers.jsonFromB64u;
  nowSec: typeof helpers.nowSec;
  randomId: typeof helpers.randomId;
  xmlEscape: typeof helpers.xmlEscape;
  bbsKeyPair: typeof helpers.bbsKeyPair;
  bbsGenerations?: typeof helpers.bbsGenerations;
  parseBody: typeof helpers.parseBody;
  oauthError: typeof helpers.oauthError;
  signJwt: typeof helpers.signJwt;
  // A post-quantum Request Object's signer (#657), on libuv's thread pool.
  signJwtAsync?: typeof helpers.signJwtAsync;
  stsKeysFor: typeof helpers.stsKeysFor;
  kidNamesKey: typeof helpers.kidNamesKey;
  nameForSubject: typeof helpers.nameForSubject;
  subjectForName: typeof helpers.subjectForName;
  vcIssued: typeof vcIssued;
  vcStatus: typeof vcStatus;
  vcDataIntegrity: typeof vcDataIntegrity;
  // Optional, so a test's own deps need not name it (#935).
  vcMdoc?: typeof vcMdoc;
  keystore: typeof keystore;
  allSigningKeysAsync: typeof helpers.allSigningKeysAsync;
  config: { value(key: string): any };
  mode: typeof mode;
  errorCodes: typeof errorCodes;
  clusterClaims: typeof clusterClaims;
  revocationStatus: typeof revocationStatus;
  stats: typeof stats;
  vpConfig: typeof vpConfig;
  stsCrypto: typeof stsCrypto;
  vpTransactions: BoundedStore;
  vpRequests: Store;
  siop: typeof siop;
  // The key a versioned DID URL of a did:web this realm publishes names
  // (#1291): `{ jwk }`, `{ error }`, or null for a DID it does not publish.
  hostedKey: (didUrl: string) => any;
  stsDid: typeof vcDid.stsDid;
  publishedKidFor: typeof helpers.publishedKidFor;
  // The x509 Client Identifier Prefixes (#230): the public half of the key a
  // Request Object is signed with, and the certificate authority, required
  // LAZILY (`common/pki.js` is kept off the load path of helpers' callers,
  // `jose_certificate_header.js`'s reason). Optional, so a test's own deps
  // need not name them.
  ownPublicKeyFor?: typeof helpers.ownPublicKeyFor;
  pki?: () => any;
}

// The credential formats this issuer actually offers, read off the table that
// defines them rather than written out again.
const VCI_FORMATS = Array.from(new Set(
  Object.keys(vcConfigs.VCI_CONFIGS).map(function (id) {
    return vcConfigs.VCI_CONFIGS[id].format;
  }).filter(Boolean)));
// What this Verifier asks for, and which credential format it asks for it in.
// Configuration rather than a constant since /admin/vc-verifier-config existed:
// a library like dpop.js and vc_claims.ts, registering no route, so requiring
// it here cannot move a route or make a cycle. See its header for why the unit
// of request is the top-level claim and why a claim that is not in the
// catalogue can still be asked for.
import vpConfig = require('./vc_verifier_config');
// A refusal as a catalog sentence (#2006): a leaf library.
import Sentence = require('../common/sentence');
import truststores = require('../common/truststores');
// The leaving notice (ASVS 5.0.0 3.7.3, #2588): a library requiring
// `helpers`, `config` and `leaving_notice` at load, none of which requires
// this module, so it moves no route and closes no cycle.
import RedirectNotice = require('../common/redirect_notice');
// `oid4vp.presentationRequestTtlS` since 2026-09-12; the constant is its
// default. Read once per request BUILT, and the transaction carries the expiry
// it was given.
import Oid4vcProperties = require('./properties');
const VP_TTL_MS = Oid4vcProperties.VP_TTL_MS;
const CLAIM_SKEW_MS = Oid4vcProperties.CLAIM_SKEW_MS;
// WHERE A PERSON GETS A CREDENTIAL ISSUED AGAIN (#653): the portal's wallet
// page (`portal/portal_wallet.ts`), under the realm's prefix.
const REISSUE_PATH = '/portal/wallet';

// ---------------------------------------------------------------------------
// WHICH KEYS A PRESENTED CREDENTIAL'S ISSUER SIGNATURE MAY VERIFY AGAINST
// (2026-09-12).
//
// It was `STS.certPem` with jsonwebtoken's RS256 default — this service's own
// RSA key and nothing else. Two things moved:
//
//   * THIS ISSUER may sign with `oid4vci.credentialSigningAlgorithm`, which can
//     name a curve algorithm, so the realm's own key for the credential's
//     `alg` is found the way the signer found it: RS/PS against the RSA
//     certificate, anything else by its `kid` in the realm's key set.
//   * `oid4vp.trustedIssuerCertificates` names OTHER issuers, as PEM
//     certificates whose public keys are tried as well. A certificate is used
//     as a key and nothing more — no path is built and no revocation is
//     checked — which is what the setting's own description says.
//
// The algorithm list is the credential header's `alg` ALONE, and it must be an
// asymmetric JOSE algorithm: a MAC here would verify a signature with a
// public key used as a secret. Naming the one algorithm is what stops a key
// of one family being tried under another.
//
// THIS LIST IS THE CLASSICAL HALF, AND THAT IS NOT A GAP (#2685). Every
// caller enters through `verifyIssuerSignatureAsync()`, which takes ML-DSA,
// SLH-DSA and every composite itself (on libuv's thread pool, against an AKP
// JWK) and hands only a classical algorithm to the synchronous
// `verifyIssuerSignature()` below — whose candidates are node KeyObjects,
// which no post-quantum key can be. So a post-quantum credential verifies on
// every path there is, and a post-quantum `alg` that reached the synchronous
// method directly would be refused by name rather than tried against keys
// that cannot verify it. `tests/jose_pq_surfaces.js` holds the two lists to
// that split. The status-list check below uses it for a classical trusted
// issuer's list for the same reason, and a post-quantum issuer's `alg` for
// its own.
// ---------------------------------------------------------------------------
const ISSUER_ALGS = stsCrypto.JWS_ASYMMETRIC_ALGS.filter(function (alg) {
  return stsCrypto.JWS_ALGS[alg].family !== 'pq';
});

// ---------------------------------------------------------------------------
// AND EVERY ASYMMETRIC ALGORITHM, POST-QUANTUM INCLUDED (#38's follow-ups), for
// the checks that are asynchronous now: this realm's issuer may sign with
// ML-DSA, SLH-DSA or a composite (`oid4vci.credentialSigningAlgorithm`), and a
// holder may bind a credential to such a key, so the issuer signature, the Key
// Binding JWT and the VP JWT are verified through `common/crypto.js`'s
// asynchronous verifier, which hands a post-quantum check to libuv's thread
// pool. ISSUER_ALGS above is what a CONFIGURED trusted issuer certificate may
// sign with — a certificate's key is a node KeyObject, and node has no ML-DSA
// KeyObject this service could be handed.
// ---------------------------------------------------------------------------
const ALL_ALGS = stsCrypto.JWS_ASYMMETRIC_ALGS.slice();

// ---------------------------------------------------------------------------
// A SIGN-IN'S CREDENTIAL QUERIES, ONE PER FORMAT (#38's follow-ups). The
// SD-JWT query keeps the id the bar door has always used, so a wallet that
// answers only `identity_credential` still answers it; the others are
// distinct, because the response is keyed by query id and the id is how the
// Verifier knows which format arrived.
// ---------------------------------------------------------------------------
const SIGN_IN_QUERY_IDS = {
  'dc+sd-jwt': 'identity_credential',
  'jwt_vc_json': 'identity_credential_jwt_vc',
  'ldp_vc': 'identity_credential_ldp_vc',
  'mso_mdoc': 'identity_credential_mdoc'
};
const SIGN_IN_FORMATS = Object.keys(SIGN_IN_QUERY_IDS);
// The formats a sign-in asks when oid4vp.signInFormats names none (#3486).
// ldp_vc (bbs-2023) stays in SIGN_IN_FORMATS, so naming it restores the ask.
const DEFAULT_SIGN_IN_FORMATS = ['dc+sd-jwt', 'jwt_vc_json', 'mso_mdoc'];

// THE DIGITAL CREDENTIALS API (#38's follow-ups). OpenID4VP 1.0 Appendix A.1:
// the exchange protocol identifier for a signed request in JWS Compact
// Serialization. An unsigned request (`openid4vp-v1-unsigned`) would carry no
// client identifier and no `expected_origins`, and this door always signs.
const DC_API_PROTOCOL = 'openid4vp-v1-signed';
// What the token registry (`common/admin_stats.js`) files a Request Object
// under: the signer's third argument, since the payload carries no `typ`.
const REQUEST_OBJECT_KIND = { kind: 'request_object' };
const DC_API_RESPONSE_MODES = ['dc_api.jwt', 'dc_api'];
// The content encryption the response may use (Section 8.3): A128GCM is the
// default a wallet assumes, the others are offered in
// `encrypted_response_enc_values_supported`.
const DC_API_ENC_VALUES = ['A128GCM', 'A256GCM'];
// The `kid` prefix of a direct_post.jwt transaction's response key; the rest
// of the kid is the transaction's state (#187).
const DIRECT_POST_JWT_KID = 'dpj-';
// The query a web wallet's request_uri carries, and only its (2026-10-20):
// which link was followed, read by the Request Object endpoint
// (`noteFetch()`), never by what it answers.
const FETCH_VIA_WEB = 'via=web';

// The N-Quads IRIs an ldp_vc's disclosed statements are read by.
const CRED = 'https://www.w3.org/2018/credentials#';
const STATUS_NS = 'https://www.w3.org/ns/credentials/status#';

// The claims this Verifier asks for used to be here, read once from
// OID4VP_CLAIMS at require time. They are now vpConfig's, read at the moment a
// request is BUILT and then frozen onto that request — see buildVpRequest().
// OID4VP_CLAIMS is still what the process starts with and what Reset on the
// console goes back to.

// The DCQL credential query's id, and therefore the key the vp_token arrives
// under. It is the configuration module's, because the query is built there —
// two copies of this string would mean a response this Verifier could not find
// the presentation in.
const VP_DCQL_ID = vpConfig.DCQL_ID;

// state -> { id, nonce, state, responseMode, clientId, requestObject, dcql,
//            expires, verdict }
// PER TRUST REALM. `realms.map()` is a Map that holds a separate one for each
// realm and hands out the ambient realm's — so every reader below is
// unchanged and every one of them is now realm-correct. In the default realm,
// and in a service with no realms defined, there is exactly one partition and
// this behaves as the plain Map it replaced. See common/realms.js.
const vpTransactions = realms.map({ persist: 'vc_verifier.vpTransactions',
                                    retain: 'age',
                                    // #333: the transaction's `expires`, ms.
                                    expiresAt: realms.expiryField('expires',
                                                                  1) });

// id -> state, so a Request Object fetched by reference can find its
// transaction. PER TRUST REALM. `realms.map()` is a Map that holds a separate
// one for each realm and hands out the ambient realm's — so every reader below
// is unchanged and every one of them is now realm-correct. In the default
// realm, and in a service with no realms defined, there is exactly one
// partition and this behaves as the plain Map it replaced. See
// common/realms.js.
const vpRequests = realms.map({ persist: 'vc_verifier.vpRequests',
                                retain: 'age' });

// ---------------------------------------------------------------------------
// DESCRIBED TO `/admin/caches` (rule 3ap, #38's follow-ups). A transaction is
// a one-time value — answered once, finished once — so it is the replay kind
// rather than a cache, and it is where a sign-in's Digital Credentials API
// state lives: the signed request, the response mode and the sealed key its
// answer is encrypted to. A row is the state alone; the transaction's own
// value never leaves this store.
// ---------------------------------------------------------------------------
const vpTransactionsCount = cacheRegistry.register({
  name: 'oid4vp.transactions',
  title: 'OpenID4VP transactions',
  description: 'Every presentation request this Verifier is waiting on — ' +
    'the bar door\'s and a wallet sign-in\'s, the latter carrying the ' +
    'Digital Credentials API request, its response mode and the key its ' +
    'answer is encrypted to.',
  owner: 'oid4vc/vc_verifier.ts',
  scope: 'realm',
  kind: 'replay',
  persisted: true,
  hitMeaning: 'a wallet\'s answer found the request it was made for',
  settings: ['oid4vp.presentationRequestTtlS', 'oid4vp.signInTtlS',
             'oid4vp.maxTransactions'],
  maxEntries: function (): number {
    return Number(config.value('oid4vp.maxTransactions'));
  },
  bound: 'Enforced: oid4vp.maxTransactions per realm; the oldest waiting ' +
    'request is dropped (federation.maxContexts\'s rule), because refusing ' +
    'would let anybody stop the request endpoint for everybody.',
  lifetime: function (): string {
    return 'oid4vp.presentationRequestTtlS, or oid4vp.signInTtlS for a ' +
      'sign-in; swept when the next request is built.';
  },
  // What `sweepVpTransactions()` drops, in every realm, WITH the request
  // each names in `vpRequests` — the two go together (#49 P5).
  eject: function (now: number): number {
    let total = 0;
    realms.list().forEach(function (r: { id: string }): void {
      const tx = vpTransactions.realmMap(r.id);
      const reqs = vpRequests.realmMap(r.id);
      if (!tx) {
        return;
      }
      const gone: Array<[unknown, any]> = [];
      tx.forEach(function (v: any, k: unknown): void {
        if (v && v.expires < now) {
          gone.push([k, v]);
        }
      });
      gone.forEach(function (pair: [unknown, any]): void {
        if (reqs && pair[1] && pair[1].id) {
          reqs.delete(pair[1].id);
        }
        tx.delete(pair[0]);
      });
      total += gone.length;
    });
    return total;
  },
  entries: function (): unknown[] {
    return cacheRegistry.realmMapRows(realms, vpTransactions,
      function (record: any, state: unknown): object {
        return { key: cacheRegistry.digestKey(state),
                 validUntil: Number((record && record.expires) || 0) || null,
                 basis: record && record.signIn
                   ? (record.signIn.completed ? 'finished' : 'sign-in')
                   : 'time' };
      });
  }
});

// The Verifier's own web page — where a same-device presentation starts.
// ---------------------------------------------------------------------------
// THE FOUR SCALAR PARAMETERS THESE PAGES TAKE.
//
// **THE FORMAT LIST IS DERIVED FROM `VCI_CONFIGS` AND NEVER RETYPED.** Which
// credential formats this issuer offers is that table's statement — three of
// them today (`dc+sd-jwt`, `jwt_vc_json`, `ldp_vc`) — and a list written out
// here would be the second copy that goes stale the day a fourth is added.
// Same argument `sts_metadata.js` makes about reading the router.
//
// **`wallet` IS TYPED AS A URI AND THAT IS THE ONE THAT MATTERS.** It is a URL
// this service builds into a link and a QR code for somebody to follow, so a
// `javascript:` or `data:` scheme here is script execution on the machine of
// whoever scans it. `vt.uri` refuses the executable schemes; it deliberately
// does NOT constrain the host, because pointing this at a wallet on a laptop is
// the whole reason the parameter exists.
//
// `mode` and `by` are CASE-SENSITIVE, matching their call sites, which compare
// with `===` and lower-case nothing.
// ---------------------------------------------------------------------------
// The Client Identifier Prefixes a SIGNED request may carry (OpenID4VP
// section 5.9), `oid4vp.clientIdPrefix`'s enumValues in the same order.
const SIGNED_CLIENT_ID_PREFIXES = ['pre-registered', 'decentralized_identifier',
                                   'verifier_attestation',
                                   'openid_federation', 'x509_san_dns',
                                   'x509_hash'];
const X509_PREFIXES = ['x509_san_dns', 'x509_hash'];
// SIOPv2 (#129): a self-issued ID Token alone, or with a presentation, and
// the two response modes a Verifier here may ask for besides direct_post.
const RESPONSE_TYPES = ['vp_token', 'id_token', 'vp_token id_token'];
const RESPONSE_MODES = ['direct_post', 'direct_post.jwt', 'form_post'];
// How a started request reaches the wallet: the browser sent to it, or a
// QR code for a wallet on another device.
const START_MODES = ['same-device', 'cross-device'];
const BY = ['value', 'reference'];

// The formats a start may name: the issuer's and the Verifier's. mso_mdoc
// is both, since #1862.
const START_FORMATS = Array.from(new Set(
  VCI_FORMATS.concat(vpConfig.FORMAT_IDS)));

const OID4VC_QUERY = validation.z.looseObject({
  // `deferred` and `direct` are accepted here as they always were, and the
  // start reads anything but `cross-device` as same-device. The operation's
  // document offers only START_MODES, the two that mean something.
  mode: validation.types.opt(validation.types.oneOf(
    START_MODES.concat(['deferred', 'direct']))),
  by: validation.types.opt(validation.types.oneOf(BY)),
  format: validation.types.opt(validation.types.oneOf(START_FORMATS)),
  wallet: validation.types.opt(validation.types.uri),
  state: validation.types.opt(validation.types.opaque),
  credential_configuration_ids: validation.types.opt(
    validation.z.string().max(validation.CAP.SCOPE)),
  // SIOPv2 (#129): a self-issued ID Token alone, or with a presentation,
  // and the two response modes a Verifier here may ask for.
  response_type: validation.types.opt(validation.types.oneOf(
    RESPONSE_TYPES)),
  response_mode: validation.types.opt(validation.types.oneOf(
    RESPONSE_MODES)),
  // THE CLIENT IDENTIFIER OF THIS ONE REQUEST (#230): the Verifier chooses
  // it per request (OpenID4VP section 5.9), so the start page may name any
  // prefix a signed request can carry; naming one makes the request signed.
  client_id_prefix: validation.types.opt(validation.types.oneOf(
    SIGNED_CLIENT_ID_PREFIXES))
});

/**
 * The OpenID4VP Verifier — the Bar Door, this service's mock relying party —
 * and the verification half of the wallet sign-in: request objects and Client
 * Identifier prefixes, the DCQL query, the response endpoint, and the check of
 * every presentation format.
 */
class VcVerifier {
  // A SELF-ATTESTATION SIGNED AHEAD (#1955 P8 follow-up): where the realm's
  // keys are in the HSM, `buildVpRequestAsync()` signs the
  // verifier_attestation JWT off the event loop before the synchronous build
  // and holds it here for that one call, so `verifierAttestation()` answers
  // it instead of signing with C_Sign. Null otherwise.
  private heldAttestation: { jwt: string; sub: string } | null = null;

  /**
   * A presented claim as text, or ''. What a presentation says is the
   * presenter's until its signature is checked, and a verdict shows it either
   * way (#1353).
   *
   * @param value - the claim
   * @returns its text
   */
  static claimText(value: unknown): string {
    if (typeof value === 'string') {
      return value;
    }
    return typeof value === 'number' || typeof value === 'boolean'
      ? String(value) : '';
  }

  /**
   * The names of disclosed claims that are names at all.
   *
   * @param names - what a presentation disclosed
   * @returns the strings among them
   */
  static claimNames(names: unknown): string[] {
    return (Array.isArray(names) ? names : []).filter(function (one: unknown) {
      return typeof one === 'string';
    });
  }

  /**
   * The default lifetime of a presentation request, in milliseconds
   * (`oid4vp.presentationRequestTtlS`).
   */
  static readonly VP_TTL_MS = VP_TTL_MS;
  /**
   * The Client Identifier prefixes a signed request may carry (OpenID4VP
   * section 5.9).
   */
  static readonly SIGNED_CLIENT_ID_PREFIXES = SIGNED_CLIENT_ID_PREFIXES;

  /**
   * Builds the Verifier from the modules and stores it reads.
   *
   * @param deps - the modules the composition root passes
   */
  constructor(private readonly deps: VcVerifierDeps) {
    deps.log.debug("Entering VcVerifier.constructor().");
    deps.log.debug("Leaving VcVerifier.constructor().");
  }

  // ---------------------------------------------------------------------------
  // THE PRESENTATION IS KEPT AS ITS DIGEST (#614). A verdict carried the
  // whole `vp_token` presentation — an SD-JWT with every disclosure and its
  // Key Binding JWT, a VP JWT, or an ldp_vc VP — and the only readers were
  // `GET /admin-api/verifications?state=` and the log. A transaction is
  // journalled and replicated into every process (up to
  // `oid4vp.maxTransactions` per realm), and a presentation is a credential
  // somebody else could present again wherever the audience and nonce are
  // not checked. What a verdict is FOR is what was decided — the checks, the
  // claims that verified, the claim names disclosed — so that stays, and the
  // presentation is named by `presentationDigest`: enough to tell two answers
  // apart, or to match one against a copy the wallet kept, and nothing a
  // reader of the store can present. The log says the same.
  // ---------------------------------------------------------------------------
  /**
   * Returns the digest a verdict names a presentation by: the credential
   * digest of the string as it arrived, or of the JSON of an object (an
   * ldp_vc VP).
   *
   * @param presentation - the presentation as it arrived
   * @returns its SHA-256, base64url, or '' for none
   */
  static presentationDigestOf(presentation: unknown): string {
    helpers.log.debug("Entering VcVerifier.presentationDigestOf().");
    if (presentation === undefined || presentation === null ||
        presentation === '') {
      helpers.log.debug("Leaving VcVerifier.presentationDigestOf(). None.");
      return '';
    }
    const text = typeof presentation === 'string' ? presentation :
                 JSON.stringify(presentation);
    helpers.log.debug("Leaving VcVerifier.presentationDigestOf().");
    return stsCrypto.credentialDigest(text);
  }

  // What the composition root passes, from the real modules — what
  // loading this module passed before #50's R2.
  /**
   * Returns the dependencies built from the real modules.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): VcVerifierDeps {
    helpers.log.debug("Entering VcVerifier.defaultDeps().");
    helpers.log.debug("Leaving VcVerifier.defaultDeps().");
    return {
      log: helpers.log,
      vcAgent: new VcAgent(VcAgent.defaultDeps()),
      logArtifact: helpers.logArtifact,
      STS: helpers.STS,
      baseUrlOf: helpers.baseUrlOf,
      b64u: helpers.b64u,
      b64uDecode: helpers.b64uDecode,
      jsonFromB64u: helpers.jsonFromB64u,
      nowSec: helpers.nowSec,
      randomId: helpers.randomId,
      xmlEscape: helpers.xmlEscape,
      bbsKeyPair: helpers.bbsKeyPair,
      bbsGenerations: helpers.bbsGenerations,
      parseBody: helpers.parseBody,
      oauthError: helpers.oauthError,
      signJwt: helpers.signJwt,
      signJwtAsync: helpers.signJwtAsync,
      stsKeysFor: helpers.stsKeysFor,
      kidNamesKey: helpers.kidNamesKey,
      nameForSubject: helpers.nameForSubject,
      subjectForName: helpers.subjectForName,
      vcIssued: vcIssued,
      vcStatus: vcStatus,
      vcDataIntegrity: vcDataIntegrity,
      vcMdoc: vcMdoc,
      keystore: keystore,
      allSigningKeysAsync: helpers.allSigningKeysAsync,
      config: config,
      mode: mode,
      errorCodes: errorCodes,
      clusterClaims: clusterClaims,
      revocationStatus: revocationStatus,
      stats: stats,
      vpConfig: vpConfig,
      stsCrypto: stsCrypto,
      vpTransactions: vpTransactions,
      vpRequests: vpRequests,
      siop: siop,
      // `person_did.ts` LAZILY: it requires `siop.ts`, which this module
      // loads, and it reads the directory only when asked.
      hostedKey: function hostedKey(didUrl: string): any {
        helpers.log.debug("Entering hostedKey().");
        helpers.log.debug("Leaving hostedKey().");
        return require('./person_did').keyOfDidUrl(didUrl);
      },
      stsDid: vcDid.stsDid,
      publishedKidFor: helpers.publishedKidFor,
      ownPublicKeyFor: helpers.ownPublicKeyFor,
      pki: function (): any {
        return require('../common/pki');
      }
    };
  }

  private vpClientId() {
    const { log, config } = this.deps;
    log.debug("Entering VcVerifier.vpClientId().");
    log.debug("Leaving VcVerifier.vpClientId().");
    return config.value('oid4vp.clientId');
  }

  // oid4vp.walletUrl falls back to the OID4VCI one in config.js's table, which
  // is why walletBaseUrl() is not consulted here any more — the fallback moved
  // to where the setting is declared rather than being spelt out at one of the
  // two places that read it.
  private vpWalletUrl() {
    const { log, config } = this.deps;
    log.debug("Entering VcVerifier.vpWalletUrl().");
    log.debug("Leaving VcVerifier.vpWalletUrl().");
    return config.value('oid4vp.walletUrl');
  }

  private vpTtlMs() {
    const { log, config } = this.deps;
    log.debug("Entering VcVerifier.vpTtlMs().");
    const seconds = Number(config.value('oid4vp.presentationRequestTtlS'));
    log.debug("Leaving VcVerifier.vpTtlMs().");
    return isFinite(seconds) && seconds > 0 ? Math.floor(seconds) * 1000 :
           VP_TTL_MS;
  }

  private trustedIssuerKeys() {
    const { log, errorCodes } = this.deps;
    log.debug("Entering VcVerifier.trustedIssuerKeys().");
    const text = truststores.configuredPems('vc-issuer').join('\n');
    const blocks = text.match(
      /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) || [];
    const out = [];
    blocks.forEach((pem, i) => {
      // A POST-QUANTUM KEY IS trustedIssuerPqKeys()'s (#657): it verifies
      // only a post-quantum signature, on libuv's thread pool, and node reads
      // no composite key into a KeyObject — which was STS-VC-0031, "could not
      // be read", for a certificate that was perfectly good.
      if (this.pqCertificate(pem)) {
        return;
      }
      if (!this.trustedIssuerHeld(pem, i)) {
        return;
      }
      try {
        out.push({ label: 'trusted issuer certificate ' + (i + 1), pem: pem,
                   key: stsCrypto.parseCertificate(pem).publicKey });
      } catch (e) {
        log.debug("Caught in VcVerifier.trustedIssuerKeys(): " +
                  ((e && e.message) || e));
        // One unreadable certificate must not take the others with it; it is
        // named in the log so that an operator can see which entry is wrong.
        log.error(errorCodes.tag('STS-VC-0031') +
                  'oid4vp.trustedIssuerCertificates: certificate ' + (i + 1) +
                  ' could not be read and is ignored: ' + e.message);
      }
    });
    log.debug("Leaving VcVerifier.trustedIssuerKeys(). " + out.length + " " +
              "key(s).");
    return out;
  }

  // Under paranoid a configured issuer certificate holds its window and fields,
  // chains when it is not self-signed, and is not known to be revoked. One that
  // fails is left out, named in the log, so the others still answer.
  private trustedIssuerHeld(pem: string, i: number): boolean {
    const { log, errorCodes } = this.deps;
    log.debug("Entering VcVerifier.trustedIssuerHeld().");
    const held = require('../common/certificate_trust')
      .pinnedSync('vc-issuer', pem);
    if (!held.ok) {
      // error-code: none — `held.code` is the door's name for what failed
      log.error(errorCodes.tag(held.code) +
                'oid4vp.trustedIssuerCertificates: certificate ' + (i + 1) +
                ' is ignored: ' + held.why);
    }
    log.debug("Leaving VcVerifier.trustedIssuerHeld(). " + held.ok);
    return held.ok;
  }

  // Does this certificate hold a post-quantum key — one with a JOSE name, or
  // one without (STS-VC-0154, logged by trustedIssuerPqKeys())? An
  // unreadable certificate is not, so trustedIssuerKeys() still names it
  // under STS-VC-0031.
  private pqCertificate(pem: string): boolean {
    const { log } = this.deps;
    log.debug("Entering VcVerifier.pqCertificate().");
    try {
      const pq = this.pkiModule().pqJwkFromCertificate(pem);
      log.debug("Leaving VcVerifier.pqCertificate(). " + !!pq);
      return !!pq;
    } catch (e) {
      log.debug("Caught in VcVerifier.pqCertificate(): " +
                ((e && e.message) || e));
      log.debug("Leaving VcVerifier.pqCertificate(). " + !!(e && e.noJoseName));
      return !!(e && e.noJoseName);
    }
  }

  // ---------------------------------------------------------------------------
  // THE TRUSTED ISSUERS WHOSE KEYS ARE POST-QUANTUM (#657). A certificate in
  // `oid4vp.trustedIssuerCertificates` whose key is ML-DSA, SLH-DSA or a
  // composite ML-DSA one — read through `pki.pqJwkFromCertificate()`, the
  // other direction of what certifies this realm's own post-quantum keys —
  // verifies a credential and a status list signed with that algorithm, as
  // a key and nothing more, exactly as a classical one does; its revocation
  // is consulted the same way (`certificatePem`). Until #657 node's reading
  // was the only one tried, and it reads no composite key at all.
  // ---------------------------------------------------------------------------
  private trustedIssuerPqKeys(): { label: string; pem: string; alg: string;
                                   publicJwk: any }[] {
    const { log, errorCodes } = this.deps;
    log.debug("Entering VcVerifier.trustedIssuerPqKeys().");
    const text = truststores.configuredPems('vc-issuer').join('\n');
    const blocks = text.match(
      /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) || [];
    const out: any[] = [];
    blocks.forEach((pem, i) => {
      try {
        const pq = this.pkiModule().pqJwkFromCertificate(pem);
        if (pq && this.trustedIssuerHeld(pem, i)) {
          out.push({ label: 'trusted issuer certificate ' + (i + 1) + ' (' +
                            pq.alg + ')',
                     pem: pem, alg: pq.alg, publicJwk: pq.publicJwk });
        }
      } catch (e) {
        log.debug("Caught in VcVerifier.trustedIssuerPqKeys(): " +
                  ((e && e.message) || e));
        if (e && e.noJoseName) {
          log.error(errorCodes.tag('STS-VC-0154') +
                    'oid4vp.trustedIssuerCertificates: certificate ' + (i + 1) +
                    ' is ignored for JOSE signatures: ' + e.message);
        }
      }
    });
    log.debug("Leaving VcVerifier.trustedIssuerPqKeys(). " + out.length +
              " key(s).");
    return out;
  }

  private verifyIssuerSignature(token: unknown) {
    const { log, jsonFromB64u, kidNamesKey,
            stsCrypto } = this.deps;
    log.debug("Entering VcVerifier.verifyIssuerSignature().");
    let header: any = {};
    try {
      header = jsonFromB64u(String(token || '').split('.')[0]);
    } catch (e) {
      log.debug("Caught in VcVerifier.verifyIssuerSignature(): " +
                ((e && e.message) || e));
      log.debug("Leaving VcVerifier.verifyIssuerSignature(). The header is " +
                "unreadable.");
      throw new Error('the issuer-signed JWT header cannot be read: ' +
                      e.message);
    }
    const alg = String(header.alg || '');
    if (ISSUER_ALGS.indexOf(alg) < 0) {
      log.debug("Leaving VcVerifier.verifyIssuerSignature(). Unacceptable " +
                "alg.");
      throw new Error('the credential is signed with "' + alg + '", and this ' +
          'Verifier accepts ' +
                      ISSUER_ALGS.join(', ') + (stsCrypto.JWS_ALGS[alg] &&
                        stsCrypto.JWS_ALGS[alg].family === 'pq'
                        ? ' here; a post-quantum algorithm is verified by ' +
                          'verifyIssuerSignatureAsync()'
                        : '') + '.');
    }
    const candidates = [];
    const family = stsCrypto.JWS_ALGS[alg].family;
    // EVERY LIVE GENERATION of this realm's keys (#42): a credential outlives
    // a rotation, and verifies against the key that signed it until that
    // key's grace ends.
    if (family === 'rsa' || family === 'rsa-pss' || /^(RS|PS)/.test(alg)) {
      helpers.ownRsaCertificates('jose').forEach((one: any) => {
        if (!header.kid || kidNamesKey(header.kid, one.kid)) {
          candidates.push({ label: 'this issuer\'s RSA key (' + one.role +
                                   ')', key: one.certPem });
        }
      });
    } else {
      helpers.allVerificationKeys().forEach((one: any) => {
        if (one.publicJwk && one.publicJwk.kty !== 'AKP' && one.alg === alg &&
            (!header.kid || kidNamesKey(header.kid, one.publicJwk.kid))) {
          candidates.push({ label: 'this issuer\'s ' + alg + ' key',
                            key: stsCrypto.publicKeyFromJwk(
                                one.publicJwk) });
        }
      });
    }
    // AND THIS REALM'S CREDENTIAL SIGNERS (#1880), which sign what it
    // issues since 1.1.0; the keys above still verify what it issued before.
    helpers.credentialVerificationKeys().forEach((one: any) => {
      const signs = one.kind === 'rsa' ? family !== 'pq' && /^(RS|PS)/.test(alg)
                                       : one.alg === alg;
      if (one.publicJwk.kty !== 'AKP' && signs &&
          (!header.kid || kidNamesKey(header.kid, one.publicJwk.kid))) {
        candidates.push({ label: 'this issuer\'s credential signer (' +
                                 one.slot + ')',
                          key: stsCrypto.publicKeyFromJwk(one.publicJwk) });
      }
    });
    this.trustedIssuerKeys().forEach((one) => { candidates.push(one); });
    let lastError = 'no key this Verifier trusts can verify a ' + alg + ' ' +
        'signature';
    for (let i = 0; i < candidates.length; i++) {
      try {
        const claims = stsCrypto.verifyJws(token, candidates[i].key,
                                           { algorithms: [alg] });
        log.debug("Leaving VcVerifier.verifyIssuerSignature(). Verified by " +
                  candidates[i].label + ".");
        // `certificatePem` is set only for a CONFIGURED trusted issuer
        // certificate, which the response endpoint then checks for revocation.
        return { claims: claims, alg: alg, by: candidates[i].label,
                 certificatePem: candidates[i].pem || '' };
      } catch (e) {
        // The next candidate may verify it; the last failure is the answer.
        log.debug("Caught in VcVerifier.verifyIssuerSignature(): " +
                  ((e && e.message) || e));
        lastError = e.message;
      }
    }
    log.debug("Leaving VcVerifier.verifyIssuerSignature(). Nothing verified " +
              "it.");
    throw new Error(lastError);
  }

  // ---------------------------------------------------------------------------
  // THE SAME QUESTION FOR A POST-QUANTUM SIGNATURE (#38's follow-ups).
  //
  // `oid4vci.credentialSigningAlgorithm` may name ML-DSA, SLH-DSA or a
  // composite, and a credential this realm signed that way must be accepted as
  // this realm's. Its key is one of the realm's post-quantum keys (an AKP JWK,
  // made on libuv's thread pool, `helpers.allSigningKeysAsync()`), found by
  // `alg` and `kid` as the curve keys are, and the check runs in the pool with
  // the same claim rules — `exp`, `nbf`, the clock skew — as every other
  // (`stsCrypto.verifyJwsAsync()`). Since #657 a trusted issuer CERTIFICATE
  // with a key of this algorithm is tried after them, its key read as an AKP
  // JWK (`trustedIssuerPqKeys()`), and the wallet compatibility mode refuses
  // every one of these algorithms first.
  //
  // Every other algorithm goes to the synchronous verifier above unchanged.
  // ---------------------------------------------------------------------------
  private async verifyIssuerSignatureAsync(token: unknown) {
    const { log, jsonFromB64u, kidNamesKey, stsCrypto } = this.deps;
    log.debug("Entering VcVerifier.verifyIssuerSignatureAsync().");
    let header: any = {};
    try {
      header = jsonFromB64u(String(token || '').split('.')[0]);
    } catch (e) {
      log.debug("Caught in VcVerifier.verifyIssuerSignatureAsync(): " +
                ((e && e.message) || e));
      header = {};
    }
    const alg = String(header.alg || '');
    const spec = stsCrypto.JWS_ALGS[alg];
    if (!spec || spec.family !== 'pq') {
      log.debug("Leaving VcVerifier.verifyIssuerSignatureAsync(). Not " +
                "post-quantum.");
      return this.verifyIssuerSignature(token);
    }
    // Not while the wallet compatibility mode is on (#657, STS-VC-0153).
    const compat = VcAlgorithms.acceptanceRefusal(alg, 'the credential');
    if (compat) {
      log.debug("Leaving VcVerifier.verifyIssuerSignatureAsync(). Wallet " +
                "compatibility mode.");
      throw compat;
    }
    // Every live generation (#42).
    const keys = await helpers.allVerificationKeysAsync();
    const candidates: any[] = keys.filter(function (one) {
      return !!one.publicJwk && one.alg === alg &&
             (!header.kid || kidNamesKey(header.kid, one.publicJwk.kid));
    }).map(function (one) {
      return { label: 'this issuer\'s ' + alg + ' key',
               publicJwk: one.publicJwk, pem: '' };
    }).concat(helpers.credentialVerificationKeys().filter(function (one) {
      // This realm's credential signers (#1880), as verifyIssuerSignature().
      return one.alg === alg &&
             (!header.kid || kidNamesKey(header.kid, one.publicJwk.kid));
    }).map(function (one) {
      return { label: 'this issuer\'s credential signer (' + one.slot + ')',
               publicJwk: one.publicJwk, pem: '' };
    }));
    // AND A TRUSTED ISSUER CERTIFICATE WITH A KEY OF THIS ALGORITHM (#657),
    // after this realm's own keys, as verifyIssuerSignature() orders them.
    this.trustedIssuerPqKeys().forEach(function (one) {
      if (one.alg === alg) {
        candidates.push(one);
      }
    });
    let lastError = 'no key this Verifier trusts can verify a ' + alg + ' ' +
        'signature';
    for (let i = 0; i < candidates.length; i++) {
      try {
        const claims = await stsCrypto.verifyJwsAsync(String(token),
          candidates[i].publicJwk, { algorithms: [alg] });
        log.debug("Leaving VcVerifier.verifyIssuerSignatureAsync(). " +
                  "Verified by " + candidates[i].label + ".");
        return { claims: claims, alg: alg, by: candidates[i].label,
                 certificatePem: candidates[i].pem || '' };
      } catch (e) {
        // The next candidate may verify it; the last failure is the answer.
        log.debug("Caught in VcVerifier.verifyIssuerSignatureAsync(): " +
                  ((e && e.message) || e));
        lastError = e.message;
      }
    }
    log.debug("Leaving VcVerifier.verifyIssuerSignatureAsync(). Nothing " +
              "verified it.");
    throw new Error(lastError);
  }

  // ---------------------------------------------------------------------------
  // THE CONFIGURED TRUSTED ISSUER CERTIFICATE THAT VERIFIED A CREDENTIAL,
  // checked for revocation once it has been used (2026-09-12).
  //
  // It is a certificate an operator wrote into
  // `oid4vp.trustedIssuerCertificates`, so it gets
  // `common/revocation_status.js`'s registered-certificate check — the register
  // for one this service issued, its issuer's OCSP responder and CRL otherwise,
  // under `pki.revocationCheck`. The two verifiers are synchronous and the
  // response endpoint is not, so the check is made THERE, on the certificate
  // the verifier reports having used, rather than inside them. A credential
  // this service signed itself verified against no configured certificate and
  // has nothing to check. It adds a check row either way and turns `ok` off on
  // a refusal; `revocationRefused` is what lets the endpoint name the code.
  // ---------------------------------------------------------------------------
  /**
   * Checks the configured trusted issuer certificate that verified a credential
   * for revocation, adding a check row and turning `ok` off on a refusal. A
   * credential this service signed has nothing to check.
   *
   * @param verified - the verification result, naming the certificate used
   * @returns the result, with the revocation check added
   */
  async issuerCertificateRevocation(verified: any) {
    const { log, revocationStatus } = this.deps;
    log.debug("Entering VcVerifier.issuerCertificateRevocation().");
    if (!verified || !verified.ok || !verified.issuerCertificatePem) {
      log.debug("Leaving VcVerifier.issuerCertificateRevocation(). Nothing " +
                "configured was used.");
      return verified;
    }
    const issuerRevocation = await revocationStatus.registeredVerdictFor({
      certificate: verified.issuerCertificatePem,
      // An mdoc's document signer says where it came from (#935).
      source: verified.issuerCertificateSource ||
              'a certificate in oid4vp.trustedIssuerCertificates'
    });
    this.vpCheck(verified.checks, 'Issuer certificate revocation',
      !issuerRevocation.refused,
      issuerRevocation.why);
    verified.ok = !issuerRevocation.refused;
    verified.revocationRefused = !!issuerRevocation.refused;
    log.debug("Leaving VcVerifier.issuerCertificateRevocation(). " +
              issuerRevocation.status);
    return verified;
  }

  // ---------------------------------------------------------------------------
  // WHERE THE HOLDER IS SENT (2026-09-12) — `vc_offers.ts`'s walletFor() made
  // again for this side, rather than shared, because the two settings are two
  // rows (`oid4vp.*`) and a wallet URL accepted for issuance is not by that
  // fact one accepted for presentation. The page is
  // `oid4vp.walletPresentationPath`; the `wallet` parameter may name any URL in
  // development and, where a realm accepts only registered addresses, only
  // oid4vp.walletUrl or one listed in `oid4vp.allowedWalletUrls` — anything
  // else is an open redirect carrying a presentation request, and is refused by
  // name.
  // ---------------------------------------------------------------------------
  /**
   * Returns where the holder is sent: the configured wallet URL, or the
   * `wallet` query parameter — which, where only registered addresses are
   * accepted, must name the configured wallet or an allowed one.
   *
   * @param req - the request
   * @param named - optional; the wallet the caller named, where it is not
   *   the request's `wallet` query parameter
   * @returns `{ url }`, or `{ error }` naming the refused wallet
   */
  vpWalletFor(req: any, named?: unknown) {
    const { log, config, mode } = this.deps;
    log.debug("Entering VcVerifier.vpWalletFor().");
    const configured = String(this.vpWalletUrl() || '').replace(/\/+$/, '');
    // THE WALLET A CALLER NAMED (#587): `POST /admin-api/verifications/
    // start` names it in its body and passes it here (the demonstration's
    // `/oid4vp/start` named it in its query until #594).
    const wanted = named !== undefined ? named : req.query.wallet;
    const asked = wanted ? String(wanted).replace(/\/+$/, '') : '';
    if (asked && asked !== configured && !mode.acceptsUnregisteredAddresses()) {
      const allowed = (config.value('oid4vp.allowedWalletUrls') || []).map(
          (one) => {
        return String(one).replace(/\/+$/, '');
      });
      if (allowed.indexOf(asked) < 0) {
        log.debug("Leaving VcVerifier.vpWalletFor(). An unregistered wallet " +
                  "URL was refused.");
        return { error: Sentence.say('refusals.wallet.walletUrlNotListed',
                                     { url: asked }) };
      }
    }
    // NO WEB WALLET UNLESS ONE IS CONFIGURED OR NAMED (2026-10-12): the
    // default is empty, and a request is then handed to a wallet APP by
    // its scheme (`walletScheme()`) rather than to an address that is no
    // wallet at all.
    const chosen = asked || configured;
    log.debug("Leaving VcVerifier.vpWalletFor(). " +
              (chosen ? "A web wallet." : "No web wallet."));
    return { url: chosen ? chosen + String(config.value(
                     'oid4vp.walletPresentationPath') || '') : '',
             named: !!asked };
  }

  // ---------------------------------------------------------------------------
  // THE SCHEME A WALLET APP IS HANDED A REQUEST UNDER (2026-10-12).
  //
  // A Verifier that does not know which wallet the person holds hands the
  // request to whichever one the device has registered for the scheme:
  // `openid4vp://` (OpenID4VP 1.0), or `haip-vp://` where
  // `oid4vp.walletInvocation` says so (OpenID4VC HAIP 1.0 section 5.1). A
  // self-issued ID Token alone is SIOPv2's `siopv2://` (SIOPv2 section 7.2)
  // whatever the setting says. The query after the `?` is
  // `vpRequestQuery()`'s, so a request by reference is `client_id` and
  // `request_uri`.
  // ---------------------------------------------------------------------------
  /**
   * Returns the custom URL scheme, with its `://`, a wallet app is handed
   * this transaction's request under.
   *
   * @param record - the transaction
   * @returns `openid4vp://`, `haip-vp://` or `siopv2://`
   */
  walletScheme(record: any): string {
    const { log, config } = this.deps;
    log.debug("Entering VcVerifier.walletScheme().");
    if (record && record.responseType === 'id_token') {
      log.debug("Leaving VcVerifier.walletScheme(). SIOPv2.");
      return 'siopv2://';
    }
    const scheme = String(config.value('oid4vp.walletInvocation') || '') ===
      'haip-vp' ? 'haip-vp://' : 'openid4vp://';
    log.debug("Leaving VcVerifier.walletScheme(). " + scheme);
    return scheme;
  }

  // How old a Key Binding JWT may be. It is signed for one presentation, so
  // this is short on purpose.
  private vpKbMaxAgeS() {
    const { log, config } = this.deps;
    log.debug("Entering VcVerifier.vpKbMaxAgeS().");
    log.debug("Leaving VcVerifier.vpKbMaxAgeS().");
    return config.value('oid4vp.kbMaxAgeS');
  }

  // THE BOUND (oid4vp.maxTransactions, 2026-09-18), asked before a NEW
  // request is kept. At the bound the OLDEST waiting request goes, with its
  // request object — federation.maxContexts's rule, and for its reason: the
  // alternative is an endpoint anybody can reach that stops working for
  // everybody once it has been hit enough times, where this loses one
  // request somebody most likely abandoned, which fails and says so.
  private makeRoomForTransaction() {
    const { log, vpTransactions, vpRequests, config } = this.deps;
    log.debug("Entering VcVerifier.makeRoomForTransaction().");
    const max = Number(config.value('oid4vp.maxTransactions'));
    let evicted = 0;
    while (max > 0 && vpTransactions.size >= max) {
      const first = vpTransactions.keys().next();
      if (first.done) {
        break;
      }
      const record = vpTransactions.get(first.value);
      if (record && record.id) {
        vpRequests.delete(record.id);
      }
      vpTransactions.delete(first.value);
      evicted += 1;
    }
    if (evicted) {
      vpTransactionsCount.evicted(evicted);
    }
    log.debug("Leaving VcVerifier.makeRoomForTransaction(). " + evicted +
              " dropped.");
  }

  private sweepVpTransactions() {
    const { log, vpTransactions, vpRequests } = this.deps;
    log.debug("Entering VcVerifier.sweepVpTransactions().");
    const now = Date.now();
    vpTransactions.forEach((v, k) => {
      if (v.expires < now) {
        vpRequests.delete(v.id);
        vpTransactions.delete(k);
      }
    });
    log.debug("Leaving VcVerifier.sweepVpTransactions().");
  }

  // The DCQL query (OID4VP section 6): which credential, of which format, with
  // which claims. `claims` is what makes this a selective-disclosure request —
  // the Verifier names the paths it needs rather than asking for the
  // credential.
  //
  // The query differs by format in two ways, and both of them now live in
  // vc_verifier_config.ts rather than here: how the credential is IDENTIFIED (a
  // vct against a type array) and where the CLAIMS live (the top level, or
  // credentialSubject, or credentialSubject under a JSON-LD term that is not
  // the claim's own name). Getting the second wrong does not fail loudly — it
  // asks for a claim that is not there, and the presentation looks as though it
  // withheld something.
  /**
   * Returns the DCQL query (OpenID4VP section 6) for a format, built by
   * `vc_verifier_config.ts` and logged here.
   *
   * @param format - the credential format
   * @returns the query
   */
  vpDcqlQuery(format?: unknown) {
    const { log, logArtifact, vpConfig } = this.deps;
    log.debug("Entering VcVerifier.vpDcqlQuery(). format=" +
              (format || vpConfig.defaultFormatId()));
    const wanted = vpConfig.formatOf(format);
    const query = vpConfig.dcqlQuery(wanted);
    logArtifact('OID4VP DCQL query', 'as built (' + wanted + ')', query);
    log.debug("Leaving VcVerifier.vpDcqlQuery(). Asked as " + wanted + ".");
    return query;
  }

  // One Authorization Request, in the two shapes this mock offers:
  //
  //   by value client_id uses the redirect_uri prefix, so the request needs no
  //                 signature — and cannot have one, because the Wallet has no
  //                 way to obtain a key for a client identified only by a URL
  //                 (OID4VP section 5.10).
  //   by reference  a pre-registered client_id and a SIGNED Request Object at
  //                 request_uri, verifiable against this service's published
  //                 JWKS.
  //
  // **AND A THIRD, FOR A SIGN-IN (2026-09-17, #38).** `opts.signIn` is what
  // `vc_signin.ts` passes, and it changes these things about the request: it
  // is always by reference (the wallet can check a signed request names this
  // service); it asks for THIS issuer's credentials, in EVERY format a
  // sign-in accepts (`oid4vp.signInFormats`), one credential query per format
  // with a `credential_sets` saying any one of them will do
  // (`signInDcqlQuery()`); each query asks for what identifies the
  // credential and nothing more; and it lives as long as
  // `oid4vp.signInTtlS` says. What the sign-in module needs to find the
  // pending authentication again rides on the transaction as `signIn`, never
  // in anything the wallet is shown.
  //
  // **AND A SECOND REQUEST FOR THE DIGITAL CREDENTIALS API** when
  // `signIn.dcApiOrigin` is given (`dcApiRequest()`): the same nonce and the
  // same query, `response_mode` `dc_api.jwt` (or `dc_api`), no response URI,
  // and `expected_origins` naming this service's origin. One transaction, two
  // ways in, answered once.
  // ---------------------------------------------------------------------------
  // THE CLIENT IDENTIFIER OF A SIGNED REQUEST (OpenID4VP section 5.9, #129):
  // how the wallet is to know the key that signed it. `oid4vp.clientIdPrefix`
  // chooses; an unsigned request is always `redirect_uri:`.
  //
  //   pre-registered            `oid4vp.clientId`, as it always was: the
  //                             wallet has this Verifier's key out of band.
  //   decentralized_identifier  this realm's did:web, and the request's `kid`
  //                             a DID URL naming the signing key in that
  //                             document (`vc_did.ts` lists it).
  //   verifier_attestation      the `sub` of a Verifier Attestation JWT
  //                             carried in the `jwt` header, whose `cnf` is
  //                             the signing key — the configured one
  //                             (`oid4vp.verifierAttestation`), checked
  //                             against this realm's key before it is used,
  //                             or one this realm signs for itself.
  //   openid_federation         this realm's Entity Identifier; the wallet
  //                             resolves `/.well-known/openid-federation`
  //                             (`oidfed/oidfed.ts`, #132), whose
  //                             `openid_credential_verifier` metadata is
  //                             federationVerifierMetadata() below.
  //   x509_san_dns              a dNSName of the Verifier's certificate, whose
  //                             chain the request carries in `x5c` (#230).
  //   x509_hash                 the base64url SHA-256 of that certificate's
  //                             DER (#230).
  //
  // `asked` is the prefix one start named (its `client_id_prefix`); the realm's setting otherwise. An x509 prefix also
  // answers the `algorithm` the request must be signed with, because the
  // certificate is over the realm key for that algorithm and no other.
  //
  // Throws, with `code`, where the configured attestation cannot be used, or
  // an x509 prefix has no certificate to name — a request a wallet must
  // refuse is worse than none.
  // ---------------------------------------------------------------------------
  /**
   * Returns the Client Identifier, and the request object header, for the
   * prefix a signed request carries.
   *
   * @param req - the request
   * @param asked - the prefix one request named, else the realm's setting
   * @returns `{ clientId, header, kidDid, algorithm }`
   * @throws Error, with `code`, when the prefix's attestation or certificate
   *   cannot be used
   */
  signedClientId(req: any, asked?: string): { clientId: string; header: any;
                                              kidDid: string;
                                              algorithm?: string } {
    const { log, baseUrlOf, stsDid } = this.deps;
    log.debug("Entering VcVerifier.signedClientId().");
    const prefix = this.clientIdPrefixFor(asked);
    if (X509_PREFIXES.indexOf(prefix) >= 0) {
      const x = this.x509Material(req, prefix);
      log.debug("Leaving VcVerifier.signedClientId(). " + prefix + ".");
      return { clientId: x.clientId, header: { x5c: x.x5c }, kidDid: '',
               algorithm: x.algorithm };
    }
    if (prefix === 'decentralized_identifier') {
      const did = stsDid(req);
      log.debug("Leaving VcVerifier.signedClientId(). A DID.");
      return { clientId: 'decentralized_identifier:' + did, header: {},
               kidDid: did };
    }
    if (prefix === 'verifier_attestation') {
      const attestation = this.verifierAttestation(req);
      log.debug("Leaving VcVerifier.signedClientId(). An attestation.");
      return { clientId: 'verifier_attestation:' + attestation.sub,
               header: { jwt: attestation.jwt }, kidDid: '' };
    }
    if (prefix === 'openid_federation') {
      // The realm's ENTITY IDENTIFIER (#132): its issuer, which is what its
      // Entity Configuration names as `iss` — the base URL unless an
      // `oauth2.issuer` is pinned.
      const entityId = require('../oidfed/oidfed').entityId(req);
      log.debug("Leaving VcVerifier.signedClientId(). A federation entity.");
      return { clientId: 'openid_federation:' + (entityId || baseUrlOf(req)),
               header: {}, kidDid: '' };
    }
    log.debug("Leaving VcVerifier.signedClientId(). Pre-registered.");
    return { clientId: this.vpClientId(), header: {}, kidDid: '' };
  }

  // ---------------------------------------------------------------------------
  // WHAT A SIGN-IN'S REQUEST IS SIGNED UNDER, AND ANSWERED BY (2026-10-12).
  //
  // A wallet sign-in is asked of whatever wallet the person holds, which has
  // never heard of this service: `oid4vp.signInClientIdPrefix` (x509_hash
  // by default, OpenID4VC HAIP 1.0 section 5) and
  // `oid4vp.signInResponseMode` (direct_post.jwt, HAIP section 5.1). A
  // verification an administrator starts keeps `oid4vp.clientIdPrefix`.
  // ---------------------------------------------------------------------------
  /**
   * Returns the Client Identifier prefix a wallet sign-in's request is
   * signed under (`oid4vp.signInClientIdPrefix`).
   *
   * @returns the prefix
   */
  signInClientIdPrefix(): string {
    const { log, config } = this.deps;
    log.debug("Entering VcVerifier.signInClientIdPrefix().");
    const configured = String(config.value('oid4vp.signInClientIdPrefix') ||
                              '');
    const prefix = SIGNED_CLIENT_ID_PREFIXES.indexOf(configured) >= 0 ?
      configured : 'x509_hash';
    log.debug("Leaving VcVerifier.signInClientIdPrefix(). " + prefix);
    return prefix;
  }

  // The response mode a sign-in asks for: the one a caller named, where it
  // is one a sign-in may use, else `oid4vp.signInResponseMode`.
  private signInResponseMode(asked?: unknown): string {
    const { log, config } = this.deps;
    log.debug("Entering VcVerifier.signInResponseMode().");
    const named = String(asked || '');
    const mode = named === 'direct_post' || named === 'direct_post.jwt' ?
      named : String(config.value('oid4vp.signInResponseMode') ||
                     'direct_post.jwt');
    log.debug("Leaving VcVerifier.signInResponseMode(). " + mode);
    return mode;
  }

  // The prefix a signed request carries: the one a request named when it is
  // one a signed request may carry, the realm's setting otherwise.
  /**
   * Returns the prefix a signed request carries: the one asked for when a
   * signed request may carry it, the realm's setting otherwise.
   *
   * @param asked - the prefix one request named
   * @returns the prefix
   */
  clientIdPrefixFor(asked?: string): string {
    const { log, config } = this.deps;
    log.debug("Entering VcVerifier.clientIdPrefixFor().");
    const named = String(asked || '');
    const prefix = SIGNED_CLIENT_ID_PREFIXES.indexOf(named) >= 0 ? named :
      String(config.value('oid4vp.clientIdPrefix') || 'pre-registered');
    log.debug("Leaving VcVerifier.clientIdPrefixFor(). " + prefix);
    return prefix;
  }

  // ---------------------------------------------------------------------------
  // THE x509 CLIENT IDENTIFIER PREFIXES (OpenID4VP 1.0 section 5.9.3, #230).
  //
  // Both sign the Request Object with the key of a certificate whose chain
  // the request carries in `x5c`, leaf first; the wallet validates the chain
  // to an anchor it trusts. The certificate is the Verifier's own, issued by
  // `common/pki.js`'s `certifyVerifierKey()` from this realm's JOSE Issuing
  // CA over the realm key for `oid4vp.x509SigningAlgorithm` (ES384 by
  // default) — see that function's header for the profile and the slot.
  //
  //   x509_san_dns  the Client Identifier is a dNSName in the leaf's
  //                 subjectAltName. Section 5.9.3 has a wallet that does not
  //                 otherwise trust it require the Response URI's FQDN to be
  //                 that name, so the name IS the Response URI's host, and a
  //                 configured one that is not is refused (STS-VC-0111)
  //                 rather than sent to be refused by the wallet.
  //   x509_hash     the Client Identifier is the base64url SHA-256 of the
  //                 leaf's DER, which needs no name; it is the same
  //                 certificate where a name is known, and a nameless one
  //                 otherwise, so product mode can use it unconfigured.
  //
  // **`x5c` STOPS BELOW THE ROOT**: leaf, Issuing CA, Intermediate. The Root
  // is the anchor a wallet is configured with, and a chain that carried it
  // would invite a wallet to trust what it was sent.
  //
  // **WHERE THE NAME COMES FROM** is the one decision with a mode in it
  // (`mode.certifiesRequestHost()`): `oid4vp.x509DnsName`, else the host of
  // a pinned `global.publicBaseUrl`, else — in development only — the host
  // the request arrived at. Product refuses the last (STS-VC-0110), because
  // the Response URI is built from that same host: a Host header would get
  // a Request Object this realm signed, under a certificate wallets trust,
  // sending presentations wherever the header said.
  // ---------------------------------------------------------------------------
  /**
   * Returns the DNS name an x509 request's certificate names:
   * `oid4vp.x509DnsName`, a pinned public base URL's host, or — in development
   * only — the request's host.
   *
   * @param req - the request
   * @returns `{ name, code, problem }`, `code` and `problem` set on a refusal
   */
  x509DnsNameFor(req: any): { name: string; code: string;
                              problem: string } {
    const { log, config, baseUrlOf } = this.deps;
    const modeOf: any = this.deps.mode;
    log.debug("Entering VcVerifier.x509DnsNameFor().");
    let responseHost = '';
    try {
      responseHost = new URL(baseUrlOf(req)).hostname.toLowerCase()
        .replace(/^\[|\]$/g, '');
    } catch (e) {
      log.debug("Caught in VcVerifier.x509DnsNameFor(): " +
                ((e && e.message) || e));
      responseHost = '';
    }
    const configured = String(config.value('oid4vp.x509DnsName') || '')
      .trim().toLowerCase();
    let pinned = '';
    // The verifier's advertised base (#99, #472): its host is the Response
    // URI's.
    const pinnedBase = helpers.pinnedBaseUrl('oid4vc');
    if (pinnedBase) {
      try {
        pinned = new URL(pinnedBase).hostname.toLowerCase();
      } catch (e) {
        log.debug("Caught in VcVerifier.x509DnsNameFor(): " +
                  ((e && e.message) || e));
        pinned = '';
      }
    }
    const fromRequest = modeOf.certifiesRequestHost() ? responseHost : '';
    const name = configured || pinned || fromRequest;
    if (!name) {
      log.debug("Leaving VcVerifier.x509DnsNameFor(). No name.");
      return { name: '', code: 'STS-VC-0110', problem: 'the x509_san_dns ' +
        'Client Identifier needs a DNS name, and in product mode it is ' +
        'never taken from the Host a request arrived with: set ' +
        'oid4vp.x509DnsName, or pin global.publicBaseUrl.' };
    }
    if (net.isIP(name)) {
      log.debug("Leaving VcVerifier.x509DnsNameFor(). An IP address.");
      return { name: '', code: 'STS-VC-0111', problem: '"' + name + '" is ' +
        'an IP address, and the x509_san_dns Client Identifier is a DNS ' +
        'name: reach this Verifier by a name, or set oid4vp.x509DnsName ' +
        'and pin global.publicBaseUrl on it.' };
    }
    if (name !== responseHost) {
      log.debug("Leaving VcVerifier.x509DnsNameFor(). Not the host.");
      return { name: '', code: 'STS-VC-0111', problem: 'the x509_san_dns ' +
        'name "' + name + '" is not the host of the Response URI ("' +
        responseHost + '"), which OpenID4VP 1.0 section 5.9.3 has a ' +
        'wallet require; set oid4vp.x509DnsName to that host, or pin ' +
        'global.publicBaseUrl on this name.' };
    }
    log.debug("Leaving VcVerifier.x509DnsNameFor(). " + name);
    return { name: name, code: '', problem: '' };
  }

  // The algorithm an x509 request is signed with, and the public half of the
  // realm key for it. Throws STS-VC-0113 where the realm holds none.
  //
  // POST-QUANTUM SINCE #657: the realm's ML-DSA, SLH-DSA or composite key
  // for the algorithm, its SubjectPublicKeyInfo written by
  // `pki.pqSubjectPublicKeyPem()` — the bytes its JOSE certificate already
  // holds — and its `keyAlg` the X.509 name `certifyPqKeys()` gives it. The
  // key must already be made (`prepareSignedClientId()` awaits it). The
  // wallet compatibility mode refuses every such algorithm (STS-VC-0152).
  private x509Signer(): { algorithm: string; kid: string;
                          publicKeyPem: string; keyAlg?: string } {
    const { log, config, errorCodes } = this.deps;
    log.debug("Entering VcVerifier.x509Signer().");
    const algorithm = String(config.value('oid4vp.x509SigningAlgorithm') ||
                             'ES256');
    const compat = VcAlgorithms.signingRefusal(algorithm,
                                               'oid4vp.x509SigningAlgorithm');
    if (compat) {
      log.debug("Leaving VcVerifier.x509Signer(). Wallet compatibility " +
                "mode.");
      throw compat;
    }
    const own = stsCrypto.isPqJwsAlg(algorithm) ?
      (alg: string) => {
        const pki = this.pkiModule();
        const jwk = helpers.ownPublicJwkFor(alg);
        return { kid: jwk.kid,
                 publicKeyPem: pki.pqSubjectPublicKeyPem(alg, jwk.publicJwk),
                 keyAlg: pki.PQ_JOSE_IN_X509[alg].id.toLowerCase() };
      } : (this.deps.ownPublicKeyFor || helpers.ownPublicKeyFor);
    try {
      const key: any = own(algorithm);
      log.debug("Leaving VcVerifier.x509Signer(). " + algorithm);
      return { algorithm: algorithm, kid: key.kid,
               publicKeyPem: key.publicKeyPem, keyAlg: key.keyAlg || '' };
    } catch (e) {
      log.debug("Caught in VcVerifier.x509Signer(): " +
                ((e && e.message) || e));
      log.error(errorCodes.tag('STS-VC-0113') + 'oid4vp: ' +
                'oid4vp.x509SigningAlgorithm is ' + algorithm + ', and ' +
                ((e && e.message) || e));
      const refused: any = new Error('oid4vp.x509SigningAlgorithm is ' +
        algorithm + ', and this realm holds no key to sign with it.');
      refused.code = 'STS-VC-0113';
      log.debug("Leaving VcVerifier.x509Signer(). No key.");
      throw refused;
    }
  }

  private pkiModule(): any {
    const { log } = this.deps;
    log.debug("Entering VcVerifier.pkiModule().");
    log.debug("Leaving VcVerifier.pkiModule().");
    return this.deps.pki ? this.deps.pki() : require('../common/pki');
  }

  // The mdoc verifier (#935): the one the deps name, else the module's.
  private mdoc(): typeof vcMdoc {
    const { log } = this.deps;
    log.debug("Entering VcVerifier.mdoc().");
    log.debug("Leaving VcVerifier.mdoc().");
    return this.deps.vcMdoc || vcMdoc;
  }

  // The anchors an mdoc is checked against: the configured IACAs, and
  // this realm's own once one has been minted. `currentPem()` does not
  // mint, so a verifier that has never issued still trusts nobody when
  // the setting is empty (#1862).
  private mdocAnchors(): string {
    const { log } = this.deps;
    log.debug("Entering VcVerifier.mdocAnchors().");
    const configured = truststores.configuredPems('vc-issuer-mdoc')
      .join('\n');
    const authority = require('./mdoc_authority');
    // Every IACA this realm minted: the P-256 one, and the ML-DSA-87 one
    // its post-quantum document signers chain to (#2687).
    const own = String(authority.currentPems() || '');
    let out = configured;
    if (own) {
      out = configured ? configured + '\n' + own : own;
    }
    log.debug("Leaving VcVerifier.mdocAnchors(). " +
              (own ? "With this realm's IACA." : "Configured only."));
    return out;
  }

  // Whether the anchor an mdoc chained to is one of the IACAs this realm
  // minted (#2716) — the P-256 one or the ML-DSA-87 one — compared as DER,
  // so the PEM's line breaks do not matter. A configured anchor that is a
  // copy of this realm's own is still this realm's.
  private ownMdocAnchor(anchorPem: unknown): boolean {
    const { log } = this.deps;
    log.debug("Entering VcVerifier.ownMdocAnchor().");
    const derOf = function derOf(pem: unknown): string {
      log.debug("Entering derOf().");
      const out = String(pem || '').replace(/-----[^-]+-----/g, '')
        .replace(/\s+/g, '');
      log.debug("Leaving derOf().");
      return out;
    };
    const anchor = derOf(anchorPem);
    if (!anchor) {
      log.debug("Leaving VcVerifier.ownMdocAnchor(). No anchor.");
      return false;
    }
    const authority = require('./mdoc_authority');
    const own = String(authority.currentPems() || '')
      .split(/(?=-----BEGIN CERTIFICATE-----)/)
      .map(derOf);
    const out = own.indexOf(anchor) >= 0;
    log.debug("Leaving VcVerifier.ownMdocAnchor(). " + out);
    return out;
  }

  // ---------------------------------------------------------------------------
  // AN mdoc PRESENTATION (#935, OpenID4VP 1.0 Appendix B.2): `vc_mdoc.ts`
  // checks it against this request — its Client Identifier, nonce and
  // Response URI, the document type, namespace and elements frozen on the
  // transaction, and, for `direct_post.jwt`, the RFC 7638 thumbprint of the
  // key the response was encrypted to (`ctx.kid` names it), which the
  // session transcript binds (B.2.6.1). A sign-in asks for one when
  // `mso_mdoc` is among `oid4vp.signInFormats` (#1862), and only an mdoc
  // this realm issued signs anybody in.
  // ---------------------------------------------------------------------------
  private async verifyMdoc(presentation: unknown, record: any,
                           ctx: any): Promise<any> {
    const { log } = this.deps;
    log.debug("Entering VcVerifier.verifyMdoc().");
    const question = record.mdoc || {};
    let thumbprint: Buffer | null = null;
    if (record.responseMode === 'direct_post.jwt') {
      const keys = (((record.request || {}).client_metadata || {}).jwks ||
                    {}).keys || [];
      const used = keys.filter(function (one: any) {
        return one && one.kid === String((ctx && ctx.kid) || '');
      })[0];
      thumbprint = used ? this.mdoc().thumbprintBytes(used) : null;
    }
    const verified = await this.mdoc().verify(presentation, {
      clientId: String(record.clientId || ''),
      nonce: String(record.nonce || ''),
      responseUri: String(question.responseUri || ''),
      jwkThumbprint: thumbprint,
      doctype: String(question.doctype || ''),
      namespace: String(question.namespace || ''),
      elements: [].concat(question.elements || []),
      anchorsPem: this.mdocAnchors()
    });
    if (record.responseMode === 'direct_post.jwt' && !thumbprint) {
      this.vpCheck(verified.checks, 'Response encryption key', false,
        'the response names no key this request offered, so the session ' +
        'transcript cannot be built.');
      verified.ok = false;
    }
    log.debug("Leaving VcVerifier.verifyMdoc(). ok=" + verified.ok);
    return verified;
  }

  // The name an x509 request is certified for: the x509_san_dns name, which
  // must resolve; for x509_hash that name where there is one, and '' (the
  // nameless certificate) where there is not.
  private x509NameFor(req: any, prefix: string): string {
    const { log } = this.deps;
    log.debug("Entering VcVerifier.x509NameFor(). " + prefix);
    const resolved = this.x509DnsNameFor(req);
    if (!resolved.name && prefix === 'x509_san_dns') {
      const code = resolved.code === 'STS-VC-0110' ? 'STS-VC-0110' :
                   'STS-VC-0111';
      this.deps.log.error(this.deps.errorCodes.tag(code) +
                          'oid4vp: no x509_san_dns request was built — ' +
                          resolved.problem);
      const refused: any = new Error(resolved.problem);
      refused.code = resolved.code;
      log.debug("Leaving VcVerifier.x509NameFor(). Refused.");
      throw refused;
    }
    log.debug("Leaving VcVerifier.x509NameFor().");
    return resolved.name;
  }

  // MAKE SURE the Verifier's certificate is in place for this request, before
  // the synchronous build reads it. Nothing to do for another prefix.
  // Rejects, with `code`, exactly where buildVpRequest() would throw.
  /**
   * Makes sure the Verifier's certificate is in place for an x509 request
   * before the synchronous build reads it.
   *
   * @param req - the request
   * @param asked - the prefix one request named
   * @throws Error, with `code`, where `buildVpRequest()` would throw
   */
  async prepareSignedClientId(req: any, asked?: string): Promise<void> {
    const { log, errorCodes } = this.deps;
    log.debug("Entering VcVerifier.prepareSignedClientId().");
    const prefix = this.clientIdPrefixFor(asked);
    if (X509_PREFIXES.indexOf(prefix) < 0) {
      // THE OTHER SIGNED PREFIXES (#657): the key
      // oid4vp.requestObjectSigningAlgorithm names, made now where it is a
      // post-quantum one, and refused now where it cannot sign.
      await this.prepareRequestSigner();
      log.debug("Leaving VcVerifier.prepareSignedClientId(). Not x509.");
      return;
    }
    // A POST-QUANTUM KEY IS MADE HERE (#657), on libuv's thread pool, so the
    // synchronous reads below find it; a refusal is x509Signer()'s.
    const x509Alg = String(this.deps.config.value(
      'oid4vp.x509SigningAlgorithm') || 'ES384');
    if (stsCrypto.isPqJwsAlg(x509Alg) && !VcAlgorithms.turnedOff(x509Alg)) {
      try {
        await helpers.ownPublicJwkForAsync(x509Alg);
      } catch (e) {
        // x509Signer() names the refusal, with its code, just below.
        log.debug("Caught in VcVerifier.prepareSignedClientId(): " +
                  ((e && e.message) || e));
      }
    }
    const signer = this.x509Signer();
    const name = this.x509NameFor(req, prefix);
    const made = await this.pkiModule().certifyVerifierKey(undefined, {
      dnsName: name, publicKeyPem: signer.publicKeyPem,
      alg: signer.algorithm, keyAlg: signer.keyAlg || '' });
    if (!made || !made.ok) {
      const why = ((made && made.errors) || []).join(' ') ||
                  'the certificate authority refused';
      log.error(errorCodes.tag('STS-VC-0112') + 'oid4vp: the Verifier\'s ' +
                'certificate could not be issued' +
                (name ? ' for ' + name : '') + ': ' + why);
      const refused: any = new Error('The Verifier\'s certificate could ' +
                                     'not be issued: ' + why);
      refused.code = 'STS-VC-0112';
      log.debug("Leaving VcVerifier.prepareSignedClientId(). Refused.");
      throw refused;
    }
    log.debug("Leaving VcVerifier.prepareSignedClientId(). " +
              (made.issued ? "Issued." : "In place."));
  }

  // The certificate, its `x5c` and the Client Identifier of an x509 request,
  // read synchronously. Throws STS-VC-0112 where the certificate is not in
  // place over the key the request will be signed with.
  /**
   * Returns the certificate, its `x5c` (stopping below the Root) and the Client
   * Identifier of an x509 request.
   *
   * @param req - the request
   * @param prefix - `x509_san_dns` or `x509_hash`
   * @returns `{ clientId, x5c, algorithm, certificate, ... }`
   * @throws Error (STS-VC-0112) when the certificate is not in place
   */
  x509Material(req: any, prefix: string): { clientId: string; x5c: string[];
                                            algorithm: string;
                                            certificate: any;
                                            dnsName: string } {
    const { log, errorCodes, stsCrypto } = this.deps;
    log.debug("Entering VcVerifier.x509Material(). " + prefix);
    const signer = this.x509Signer();
    const name = this.x509NameFor(req, prefix);
    const certificate = this.pkiModule().verifierCertificateFor(
      undefined, name, signer.publicKeyPem);
    if (!certificate) {
      log.error(errorCodes.tag('STS-VC-0112') + 'oid4vp: no Verifier ' +
                'certificate' + (name ? ' for ' + name : '') + ' is in ' +
                'place over the ' + signer.algorithm + ' key, so no ' +
                prefix + ' request was built.');
      const refused: any = new Error('The Verifier\'s certificate is not in ' +
        'place over this realm\'s ' + signer.algorithm + ' key.');
      refused.code = 'STS-VC-0112';
      log.debug("Leaving VcVerifier.x509Material(). No certificate.");
      throw refused;
    }
    // WITHOUT THE ROOT, AND SAID HERE (#1064): HAIP 1.0 section 5 forbids
    // the trust anchor in a signed OpenID4VP request's `x5c`. The chain still
    // comes from pki.chainThroughRoot(), the one place a reported chain is
    // completed, so the exception is visible where it is made.
    const x5c = require('../common/pki').chainThroughRoot(
      certificate.certificatePem, certificate.chainPem || [],
      { withoutRoot: true })
      .map(function (pem: string): string {
        return String(pem).replace(/-----[^-]+-----/g, '')
          .replace(/\s+/g, '');
      });
    const clientId = prefix === 'x509_san_dns'
      ? 'x509_san_dns:' + name
      : 'x509_hash:' + stsCrypto.certificateThumbprint(
        certificate.certificatePem, { format: 'base64url' });
    log.debug("Leaving VcVerifier.x509Material(). " + clientId);
    return { clientId: clientId, x5c: x5c, algorithm: signer.algorithm,
             certificate: certificate, dnsName: name };
  }

  // ---------------------------------------------------------------------------
  // THE ALGORITHM A SIGNED REQUEST IS SIGNED WITH UNDER THE pre-registered,
  // decentralized_identifier, verifier_attestation AND openid_federation
  // PREFIXES (#657): `oid4vp.requestObjectSigningAlgorithm`, RS256 by
  // default — the realm's RSA key, which is what every one of them was
  // signed with before the setting. The x509 prefixes have their own
  // (`x509Signer()`). Throws STS-VC-0152 where the wallet compatibility mode
  // turns it off.
  // ---------------------------------------------------------------------------
  private requestObjectAlgorithm(): string {
    const { log, config } = this.deps;
    log.debug("Entering VcVerifier.requestObjectAlgorithm().");
    const algorithm = String(
      config.value('oid4vp.requestObjectSigningAlgorithm') || 'RS256');
    const compat = VcAlgorithms.signingRefusal(algorithm,
      'oid4vp.requestObjectSigningAlgorithm');
    if (compat) {
      log.debug("Leaving VcVerifier.requestObjectAlgorithm(). Wallet " +
                "compatibility mode.");
      throw compat;
    }
    log.debug("Leaving VcVerifier.requestObjectAlgorithm(). " + algorithm);
    return algorithm;
  }

  // The key a signed request is signed with, and its public JWK: the one
  // `signJwt()` / `signJwtAsync()` picks for the algorithm under the
  // `vp-request-object` use case, so the key a wallet is told about and the
  // signature cannot differ. Throws STS-VC-0155 where the realm holds none
  // (or, for a post-quantum algorithm, has not made it yet).
  private requestSigner(): { algorithm: string; kid: string; publicJwk: any } {
    const { log, errorCodes } = this.deps;
    log.debug("Entering VcVerifier.requestSigner().");
    const algorithm = this.requestObjectAlgorithm();
    try {
      const own = helpers.ownPublicJwkFor(algorithm, 'vp-request-object');
      log.debug("Leaving VcVerifier.requestSigner(). " + algorithm);
      return { algorithm: algorithm, kid: own.kid, publicJwk: own.publicJwk };
    } catch (e) {
      log.debug("Caught in VcVerifier.requestSigner(): " +
                ((e && e.message) || e));
      log.error(errorCodes.tag('STS-VC-0155') + 'oid4vp: ' +
                'oid4vp.requestObjectSigningAlgorithm is ' + algorithm +
                ', and ' + ((e && e.message) || e));
      const refused: any = new Error('oid4vp.requestObjectSigningAlgorithm ' +
        'is ' + algorithm + ', and this realm holds no key to sign with it.');
      refused.code = 'STS-VC-0155';
      log.debug("Leaving VcVerifier.requestSigner(). No key.");
      throw refused;
    }
  }

  // Before a signed request under one of those prefixes is built: the
  // refusals requestSigner() makes, made now, and a post-quantum key made on
  // libuv's thread pool so the synchronous build finds it.
  /**
   * Makes sure the key `oid4vp.requestObjectSigningAlgorithm` names is in
   * place before a signed request is built.
   *
   * @throws Error, with `code` (STS-VC-0152, STS-VC-0155), where it cannot
   *   sign
   */
  async prepareRequestSigner(): Promise<void> {
    const { log } = this.deps;
    log.debug("Entering VcVerifier.prepareRequestSigner().");
    const algorithm = this.requestObjectAlgorithm();
    if (stsCrypto.isPqJwsAlg(algorithm)) {
      try {
        await helpers.ownPublicJwkForAsync(algorithm, 'vp-request-object');
      } catch (e) {
        // requestSigner() names the refusal, with its code, just below.
        log.debug("Caught in VcVerifier.prepareRequestSigner(): " +
                  ((e && e.message) || e));
      }
    }
    this.requestSigner();
    log.debug("Leaving VcVerifier.prepareRequestSigner().");
  }

  // The public JWK of the key a signed request is signed with, for an
  // attestation's `cnf`, the Entity Configuration's `jwks` and the DID
  // document — `oid4vp.requestObjectSigningAlgorithm`'s key since #657, where
  // it was always the realm's RS256 key.
  private requestSigningJwk(): any {
    const { log, publishedKidFor } = this.deps;
    log.debug("Entering VcVerifier.requestSigningJwk().");
    const signer = this.requestSigner();
    const jwk: any = Object.assign({}, signer.publicJwk);
    delete jwk.d;
    log.debug("Leaving VcVerifier.requestSigningJwk().");
    // The `kid` the signed header carries (`keys.kidFormat`), so a wallet
    // finds the key by it.
    return Object.assign(jwk, { use: 'sig', alg: signer.algorithm,
                                kid: publishedKidFor(signer.kid) });
  }

  // THIS REALM'S VERIFIER AS AN OPENID FEDERATION ENTITY TYPE (OpenID4VP
  // section 11.2): the `openid_credential_verifier` metadata the realm's
  // Entity Configuration carries (`oidfed/oidfed.ts`, #132, which replaced
  // the Entity Configuration #129 served from here). `jwks` is the key the
  // request objects are signed with — a PROTOCOL key, published under the
  // protocol's entity type, never the Federation Entity Key.
  /**
   * Returns this realm's `openid_credential_verifier` metadata for its OpenID
   * Federation Entity Configuration (OpenID4VP section 11.2).
   *
   * @param req - the request
   * @returns the metadata
   */
  federationVerifierMetadata(req: any): Record<string, any> {
    const { log, baseUrlOf, siop } = this.deps;
    log.debug("Entering VcVerifier.federationVerifierMetadata().");
    const entity = baseUrlOf(req);
    // NO KEY, NO jwks (#657): a request-signing key the realm cannot use —
    // turned off by the wallet compatibility mode, or a post-quantum one not
    // made yet — is logged with its code by requestSigner(), and the rest of
    // the metadata is still this Verifier's.
    let keys: any[] = [];
    try {
      keys = [this.requestSigningJwk()];
    } catch (e) {
      log.debug("Caught in VcVerifier.federationVerifierMetadata(): " +
                ((e && e.message) || e));
      keys = [];
    }
    const out = Object.assign({
      client_name: 'OpenID4VP Verifier',
      jwks: { keys: keys },
      response_uris: [entity + '/oid4vp/response'],
      redirect_uris: [entity + '/oid4vp/response'],
      vp_formats_supported: this.vpFormatsSupported()
    }, siop.clientMetadata());
    log.debug("Leaving VcVerifier.federationVerifierMetadata().");
    return out;
  }

  // THE VERIFIER ATTESTATION (OpenID4VP section 12): `{ jwt, sub }`.
  /**
   * Returns the Verifier Attestation (OpenID4VP section 12): configured, or
   * self-attested by this realm.
   *
   * @param req - the request
   * @returns `{ jwt, sub }`
   * @throws Error, with its code, when the configured attestation cannot be
   *   used
   */
  verifierAttestation(req: any): { jwt: string; sub: string } {
    const { log, config, signJwt, nowSec, baseUrlOf, stsCrypto,
            errorCodes } = this.deps;
    log.debug("Entering VcVerifier.verifierAttestation().");
    const ours = this.requestSigningJwk();
    const configured = String(config.value('oid4vp.verifierAttestation') ||
                              '').trim();
    if (configured) {
      let header: any = null;
      let claims: any = null;
      try {
        const parts = configured.split('.');
        header = JSON.parse(Buffer.from(parts[0], 'base64url')
          .toString('utf8'));
        claims = JSON.parse(Buffer.from(parts[1], 'base64url')
          .toString('utf8'));
      } catch (e) {
        log.debug("Caught in VcVerifier.verifierAttestation(): " +
                  ((e && e.message) || e));
      }
      const cnf = claims && claims.cnf && claims.cnf.jwk;
      let problem = '';
      if (!header || !claims) {
        problem = 'it is not a readable JWT';
      } else if (header.typ !== 'verifier-attestation+jwt') {
        problem = 'its typ is "' + header.typ + '", not ' +
                  'verifier-attestation+jwt';
      } else if (typeof claims.sub !== 'string' || !claims.sub) {
        problem = 'it names no sub';
      } else if (!(Number(claims.exp) > nowSec())) {
        problem = 'it has expired';
      } else if (!cnf || stsCrypto.jwkThumbprint(cnf) !==
                 stsCrypto.jwkThumbprint(ours)) {
        problem = 'its cnf is not this realm\'s request-signing key';
      }
      if (problem) {
        log.error(errorCodes.tag('STS-VC-0092') + 'oid4vp: ' +
                  'oid4vp.verifierAttestation cannot be used — ' + problem +
                  '; no signed request is built until it is replaced.');
        const refused: any = new Error('oid4vp.verifierAttestation cannot ' +
                                       'be used: ' + problem + '.');
        refused.code = 'STS-VC-0092';
        log.debug("Leaving VcVerifier.verifierAttestation(). Unusable.");
        throw refused;
      }
      log.debug("Leaving VcVerifier.verifierAttestation(). Configured.");
      return { jwt: configured, sub: claims.sub };
    }
    if (this.heldAttestation) {
      log.debug("Leaving VcVerifier.verifierAttestation(). Signed ahead.");
      return this.heldAttestation;
    }
    // SELF-ATTESTED: this realm vouches for its own key. A wallet that does
    // not already trust this realm has no reason to believe it, which the
    // setting's description says; it is what makes the prefix testable.
    const sub = String(this.vpClientId());
    const now = nowSec();
    // Classical: the realm's RS256 key, as always — a self-attestation is
    // signed on the request path, and #657's setting is about the REQUEST.
    // certificate-header: none — a self-attestation names its key in `cnf`;
    // a chain would claim a trust the attestation does not have.
    const jwt = signJwt({ iss: baseUrlOf(req), sub: sub, iat: now,
                          exp: now + 3600, cnf: { jwk: ours } }, null,
                        { header: { typ: 'verifier-attestation+jwt' } });
    log.debug("Leaving VcVerifier.verifierAttestation(). Self-attested.");
    return { jwt: jwt, sub: sub };
  }

  // `verifierAttestation()`'s self-attestation signed off the event loop
  // (#1955 P8 follow-up): the configured one, or a refusal, is the
  // synchronous door's own answer.
  private async verifierAttestationAsync(req: any):
    Promise<{ jwt: string; sub: string }> {
    const { log, config, nowSec, baseUrlOf } = this.deps;
    log.debug("Entering VcVerifier.verifierAttestationAsync().");
    if (String(config.value('oid4vp.verifierAttestation') || '').trim()) {
      log.debug("Leaving VcVerifier.verifierAttestationAsync(). " +
                "Configured.");
      return this.verifierAttestation(req);
    }
    const ours = this.requestSigningJwk();
    const sub = String(this.vpClientId());
    const now = nowSec();
    // certificate-header: none — as in verifierAttestation().
    const jwt = await helpers.signJwtOffLoop({ iss: baseUrlOf(req), sub: sub,
                                               iat: now, exp: now + 3600,
                                               cnf: { jwk: ours } }, null,
      { header: { typ: 'verifier-attestation+jwt' } });
    log.debug("Leaving VcVerifier.verifierAttestationAsync().");
    return { jwt: jwt, sub: sub };
  }

  /**
   * Builds a presentation request and records its transaction, the claims asked
   * for frozen onto it.
   *
   * @param req - the request
   * @param opts - `byReference`, `format`, `signIn`, `responseType`,
   *   `responseMode` and `clientIdPrefix`
   * @returns the transaction record
   */
  buildVpRequest(req: any, opts: { byReference?: boolean; format?: string;
                                   signIn?: any; responseType?: string;
                                   responseMode?: string;
                                   clientIdPrefix?: string;
                                   deferred?: any[] }) {
    const { log, logArtifact, baseUrlOf, nowSec, randomId, vpConfig,
            vpTransactions, vpRequests } = this.deps;
    log.debug("Entering VcVerifier.buildVpRequest(). byReference=" +
              !!opts.byReference +
              ", format=" + (opts.format || 'dc+sd-jwt') +
              ", signIn=" + !!opts.signIn);
    const signIn = opts.signIn || null;
    const byReference = !!opts.byReference || !!signIn;
    const base = baseUrlOf(req);
    const responseUri = base + '/oid4vp/response';
    // The request id and the state are stamped with the minting cell (#98
    // D10): a wallet fetches the request, and posts its answer, at the cell
    // nearest it, which relays both here.
    const id = cellLocator.stamp(randomId(16));
    // 32 bytes (2026-09-27): OID4VP 1.0 section 5.2 asks for a fresh random
    // number, and the OpenID conformance suite judges one by the Shannon
    // entropy of its characters. Eighteen bytes (24 characters) is ample
    // randomness and still fell under that measure now and then by chance
    // (VP1FinalEnsureMinimumNonceEntropy); 43 characters does not.
    const nonce = randomId(32);
    const state = cellLocator.stamp(randomId(18));
    // SIOPv2 (#129): `id_token` asks for a self-issued ID Token alone,
    // `vp_token id_token` for one beside a presentation, whose holder it must
    // be. `form_post` sends the answer through the browser to a
    // `redirect_uri` where `direct_post` has the wallet POST it to a
    // `response_uri`; the handler is the same either way. A sign-in is always
    // `direct_post`: its binding cookie is SameSite=Lax, which a form posted
    // from the wallet's page would not carry.
    const responseType = String(opts.responseType || 'vp_token');
    const selfIssued = responseType.split(' ').indexOf('id_token') >= 0;
    const wantsVp = responseType.split(' ').indexOf('vp_token') >= 0;
    // OpenID4VP 1.0 section 8.3.1's `direct_post.jwt` (#187): the bar door
    // asks for an ENCRYPTED response when told to, to an ephemeral ECDH-ES
    // key of this transaction's own — the Digital Credentials API door's
    // arrangement (dcApiRequest()), over the Response URI. The OpenID
    // conformance suite's verifier plan has a variant for it, and the start
    // page refused the mode until then.
    //
    // A SIGN-IN asks for `oid4vp.signInResponseMode` (2026-10-12):
    // `direct_post.jwt` by default, which OpenID4VC HAIP 1.0 section 5.1
    // requires, and `direct_post` for a wallet that cannot encrypt. Never
    // `form_post`, whose answer arrives through a browser the binding
    // cookie would not be sent from.
    const responseMode = signIn
      ? (this.signInResponseMode(signIn.responseMode) === 'direct_post.jwt'
        ? 'direct_post.jwt' : 'direct_post')
      : ((opts.responseMode === 'form_post' ||
          opts.responseMode === 'direct_post.jwt')
        ? String(opts.responseMode) : 'direct_post');
    // A sign-in's request is signed under `oid4vp.signInClientIdPrefix`
    // (2026-10-12) unless the caller named one.
    const signed = byReference ?
      this.signedClientId(req, opts.clientIdPrefix ||
        (signIn ? this.signInClientIdPrefix() : '')) : null;
    const clientId = signed ? signed.clientId :
                     ('redirect_uri:' + responseUri);
    const ttlMs = signIn && signIn.ttlMs > 0 ? Number(signIn.ttlMs) :
                  this.vpTtlMs();
    const formats = signIn && wantsVp ? this.signInFormats(signIn.formats) :
                    [];
    const request: Record<string, any> = {
      client_id: clientId,
      response_type: responseType,
      response_mode: responseMode,
      nonce: nonce,
      state: state,
      // OpenID4VP 1.0 section 5.1: client_metadata carries jwks,
      // encrypted_response_enc_values_supported and vp_formats_supported,
      // and "other metadata parameters MUST be ignored" — so the
      // `client_name` it carried was sent to be ignored, and the OpenID
      // conformance suite warned of it (#187). It is filled in below.
      client_metadata: {}
    };
    if (responseMode === 'form_post') {
      request.redirect_uri = responseUri;
    } else {
      request.response_uri = responseUri;
    }
    if (wantsVp) {
      request.dcql_query = signIn ? this.signInDcqlQuery(formats, base) :
                           this.vpDcqlQuery(opts.format);
      // All four formats are advertised whichever one this request asks
      // for: this is what the Verifier CAN accept, not what it wants this
      // time — the DCQL query is what says that.
      request.client_metadata.vp_formats_supported =
        this.vpFormatsSupported();
    }
    if (selfIssued) {
      // SIOPv2 section 9: the request is an OpenID Connect one, and section
      // 8 is what it says about the subjects and algorithms it accepts.
      request.scope = 'openid';
      Object.assign(request.client_metadata,
                    this.deps.siop.clientMetadata());
    }
    let encKey: any = null;
    if (responseMode === 'direct_post.jwt') {
      // The kid NAMES the transaction: the encrypted response carries no
      // readable `state`, and its JWE header's `kid` is how the Response URI
      // finds whose key opens it. One key per alg in
      // `oid4vp.responseEncryptionKeyAlgs` (#82), each kid that name plus
      // the alg's suffix — see responseKeys().
      const made = this.responseKeys(DIRECT_POST_JWT_KID + state,
                                     'oid4vp direct_post.jwt key');
      encKey = made.encKey;
      request.client_metadata.jwks = { keys: made.publicJwks };
      request.client_metadata.encrypted_response_enc_values_supported =
        DC_API_ENC_VALUES;
    }
    if (!Object.keys(request.client_metadata).length) {
      delete request.client_metadata;
    }
    const record: Record<string, any> = {
      encKey: encKey,
      id: id, nonce: nonce, state: state, clientId: clientId,
      responseMode: responseMode, request: request,
      responseType: responseType,
      byReference: byReference,
      // The claims asked for, FROZEN onto the transaction rather than read
      // again when the presentation arrives. That is not tidiness: the list is
      // editable from /admin/vc-verifier-config while a presentation is in
      // flight, and a verifier that judged what came back against a list
      // changed after the request was sent would refuse a wallet for answering
      // the question it was actually asked.
      requested: signIn || !wantsVp ? [] : vpConfig.requestedClaims(),
      // Which format this Verifier asked for. The response is verified against
      // THIS, not against whatever shape happens to turn up, so a wallet that
      // answers a jwt_vc_json query with an SD-JWT is refused rather than
      // quietly accepted by the other code path.
      format: !wantsVp ? '' :
              signIn ? formats[0] : vpConfig.formatOf(opts.format),
      // The `vct` a presented SD-JWT VC must carry, frozen for the same
      // reason as the claims. Only a sign-in pins it; the bar door reads
      // `oid4vp.expectedVct` when the answer arrives, as it always did.
      expectedVct: signIn ? VCI_VCT : '',
      // AN mdoc'S QUESTION, frozen for the claims' reason (#935): the
      // document type, the namespace and the elements the DCQL query
      // named, and the Response URI its session transcript binds.
      mdoc: wantsVp && (signIn
            ? formats.indexOf('mso_mdoc') >= 0
            : vpConfig.formatOf(opts.format) === 'mso_mdoc')
        ? { doctype: signIn
              ? String(this.deps.config.value('oid4vci.mdocDoctype') ||
                       vpConfig.expectedDoctype())
              : vpConfig.expectedDoctype(),
            namespace: signIn
              ? String(this.deps.config.value('oid4vci.mdocNamespace') ||
                       vpConfig.mdocNamespace())
              : vpConfig.mdocNamespace(),
            elements: signIn ? ['issuing_authority']
              : vpConfig.requestedClaims().map(function (name) {
                return vpConfig.mdocElementFor(name);
              }),
            responseUri: responseUri }
        : null,
      expires: Date.now() + ttlMs, verdict: null
    };
    if (signIn) {
      record.signIn = {
        authnId: String(signIn.authnId || ''),
        bindingHash: String(signIn.bindingHash || ''),
        completePath: String(signIn.completePath || ''),
        crossDevice: !!signIn.crossDevice,
        // query id -> format, and what each asks for; see signInDcqlQuery().
        queries: formats.reduce(function (acc, f) {
          acc[SIGN_IN_QUERY_IDS[f]] = f;
          return acc;
        }, {}),
        // The identifiers this realm issues under, for an ldp_vc's disclosed
        // `issuer`: the credential issuer URL, and its DID when any
        // configuration names one.
        issuers: [base].concat(signIn.issuerDids || []),
        responseCode: '',
        outcome: null,
        completed: false,
        dcApi: null,
        via: ''
      };
    }
    logArtifact('OID4VP Authorization Request', 'as built', request);
    if (byReference) {
      // RFC 9101: the Request Object is a signed JWT. iss/aud are the client
      // and the wallet; the wallet checks the signature against the client's
      // key, which for a pre-registered client it has out of band — here, this
      // service's JWKS.
      const payload = Object.assign({
        iss: clientId,
        aud: 'https://self-issued.me/v2',
        iat: nowSec(),
        exp: nowSec() + Math.floor(ttlMs / 1000)
      }, request);
      // `oid4vp.requestObjectCertificateHeader` decides the `x5c` / `x5u`.
      // `typ` goes in the PROTECTED HEADER (RFC 9101 section 10.8, explicit
      // typing), where a strict wallet looks for it; until 2026-09-18 it was
      // only a payload claim and the header said "JWT", which
      // `tests/protocol/sts_oid4vp_wallet.js` found. The payload claim went
      // on 2026-09-26 (#187): OpenID4VP defines no `typ` parameter, and the
      // conformance suite reported it as one the Verifier made up. The token
      // registry is told the kind out of band (REQUEST_OBJECT_KIND).
      // A POST-QUANTUM ONE IS SIGNED AFTER THE BUILD (#657):
      // `signRequestObject()` leaves it to `buildVpRequestAsync()`.
      record.requestObject = this.signRequestObject(payload, signed, false,
        opts.deferred, function (jws: string): void {
          record.requestObject = jws;
        });
      logArtifact('OID4VP Request Object', 'after signing',
                  record.requestObject);
      vpRequests.set(id, state);
    }
    // The Digital Credentials API carries OpenID4VP only: a self-issued
    // request is answered by link or QR code.
    if (signIn && signIn.dcApiOrigin && !selfIssued) {
      record.signIn.dcApi = this.dcApiRequest(record, String(
        signIn.dcApiOrigin), String(signIn.dcApiResponseMode || ''),
        signed, opts.deferred);
    }
    this.sweepVpTransactions();
    this.makeRoomForTransaction();
    vpTransactions.set(state, record);
    log.debug("Leaving VcVerifier.buildVpRequest(). state=" + state + ", " +
              "nonce=" + nonce);
    return record;
  }

  // What this Verifier can accept, per format (OpenID4VP Appendix B). Every
  // asymmetric algorithm the shared table has, post-quantum included, for the
  // JOSE formats — the checks are asynchronous and hand a post-quantum one to
  // the pool; for ldp_vc the Data Integrity proof type and the cryptosuites:
  // bbs-2023 for the credential, and the holder suites a presentation's proof
  // may use.
  private vpFormatsSupported(): any {
    const { log, vcDataIntegrity } = this.deps;
    log.debug("Entering VcVerifier.vpFormatsSupported().");
    // The classical ones alone while `keys.postQuantumSigning` is off
    // (2026-10-23): every place this object is published — the request's
    // `client_metadata`, the verifier metadata, the Entity Configuration —
    // reads it here, and the verification refuses the rest anyway.
    // And none the wallet compatibility mode turns off (#657); ldp_vc's
    // cryptosuites are not that mode's.
    const algs = VcAlgorithms.offered(ALL_ALGS);
    log.debug("Leaving VcVerifier.vpFormatsSupported().");
    return {
      'dc+sd-jwt': { 'sd-jwt_alg_values': algs,
                     'kb-jwt_alg_values': algs },
      'jwt_vc_json': { alg_values: algs },
      // A realm on the pre-1.1 bbs-2023 format (#1878) names it by its own
      // label beside the W3C one it still accepts — never as `bbs-2023`.
      'ldp_vc': { proof_type_values: ['DataIntegrityProof'],
                  cryptosuite_values: ['bbs-2023'].concat(
                    config.value('oid4vc.bbs2023LegacyFormat')
                      ? [bbs2023.LEGACY_CRYPTOSUITE] : [],
                    vcDataIntegrity.SUPPORTED_CRYPTOSUITES) },
      // Appendix B.2.2 (#935): COSE algorithm identifiers, not JOSE names,
      // for the issuer's signature and the device's.
      'mso_mdoc': this.mdoc().vpFormat()
    };
  }

  // The formats a sign-in asks in: `oid4vp.signInFormats`, in the order given
  // (the order is the preference a wallet that answers only the first query
  // it understands will follow), filtered to the ones a sign-in can verify.
  /**
   * Returns the formats a sign-in asks in (`oid4vp.signInFormats`), in order,
   * filtered to those a sign-in can verify.
   *
   * @param asked - the formats one request named
   * @returns the formats
   */
  signInFormats(asked?: unknown): string[] {
    const { log, config } = this.deps;
    log.debug("Entering VcVerifier.signInFormats().");
    const named = [].concat(asked || config.value('oid4vp.signInFormats') ||
                            [])
      .map(function (one) {
        return String(one).trim().replace(/ /g, '+');
      })
      .filter(function (one, i, all) {
        return SIGN_IN_FORMATS.indexOf(one) >= 0 && all.indexOf(one) === i;
      });
    const chosen = named.length ? named : DEFAULT_SIGN_IN_FORMATS.slice();
    log.debug("Leaving VcVerifier.signInFormats(). " + chosen.join(', '));
    return chosen;
  }

  // ---------------------------------------------------------------------------
  // THE SIGNED REQUEST FOR THE DIGITAL CREDENTIALS API (OpenID4VP 1.0
  // Appendix A.3.2.1), and the key its response is encrypted to.
  //
  //   * `expected_origins` names this service's origin, and nothing else: a
  //     wallet that is handed this request by a page on another origin
  //     refuses it (A.2), which is what stops somebody copying it into a page
  //     of their own.
  //   * `response_mode` is `dc_api.jwt` by default — the response travels
  //     through the page's script, and encrypting it to a key only this
  //     transaction holds keeps the credential out of anything else on the
  //     page (Section 14.5) — or `dc_api` where `oid4vp.signInDcApiResponseMode`
  //     says so, for a wallet that cannot encrypt.
  //   * The key is an ephemeral P-256 ECDH-ES key, one per transaction,
  //     published in `client_metadata.jwks` with `alg` and a `kid` (Section
  //     8.3). Its private half is kept on the transaction SEALED under the
  //     key-encryption key where one exists (product mode) and lives exactly
  //     as long as the transaction.
  //   * No `response_uri`, `redirect_uri` or `state`: the response comes back
  //     to the page that asked (A.2 lists what applies).
  // ---------------------------------------------------------------------------
  private dcApiRequest(record: any, origin: string, modeAsked: string,
                       signed?: any, deferred?: any[]): any {
    const { log, logArtifact, nowSec, randomId,
            config } = this.deps;
    log.debug("Entering VcVerifier.dcApiRequest(). origin=" + origin);
    const configured = String(modeAsked ||
      config.value('oid4vp.signInDcApiResponseMode') || 'dc_api.jwt');
    const responseMode = DC_API_RESPONSE_MODES.indexOf(configured) >= 0 ?
      configured : 'dc_api.jwt';
    // No `client_name`: section 5.1's parameters only (#187).
    const clientMetadata: any = {
      vp_formats_supported: this.vpFormatsSupported()
    };
    let encKey: any = null;
    if (responseMode === 'dc_api.jwt') {
      const made = this.responseKeys('dcapi-' + randomId(8),
                                     'oid4vp dc_api response key');
      encKey = made.encKey;
      clientMetadata.jwks = { keys: made.publicJwks };
      clientMetadata.encrypted_response_enc_values_supported =
        DC_API_ENC_VALUES;
    }
    const payload = {
      iss: record.clientId,
      aud: 'https://self-issued.me/v2',
      iat: nowSec(),
      exp: Math.floor(record.expires / 1000),
      client_id: record.clientId,
      response_type: 'vp_token',
      response_mode: responseMode,
      nonce: record.nonce,
      dcql_query: record.request.dcql_query,
      client_metadata: clientMetadata,
      expected_origins: [origin]
    };
    logArtifact('OID4VP Request Object (Digital Credentials API)', 'as built',
                payload);
    // `typ` in the protected header too (RFC 9101 section 10.8) — see
    // buildVpRequest().
    // An x509 Client Identifier (#230) signs this one under its certificate
    // too: the wallet authenticates the request the same way either path.
    const out: any = { origin: origin, protocol: DC_API_PROTOCOL,
                       responseMode: responseMode, request: '',
                       encKey: encKey };
    out.request = this.signRequestObject(payload, signed || {}, true,
      deferred, function (jws: string): void {
        out.request = jws;
      });
    log.debug("Leaving VcVerifier.dcApiRequest(). " + responseMode + ".");
    return out;
  }

  // -------------------------------------------------------------------------
  // THE KEYS AN ENCRYPTED RESPONSE MAY BE ENCRYPTED TO (#82): one ephemeral
  // key pair per alg in `oid4vp.responseEncryptionKeyAlgs`, in its order —
  // by default HPKE-12-KE (ML-KEM-1024 + P-384) first and the P-256 ECDH-ES
  // key HAIP requires second (#3753; it was X-Wing) — each published in
  // `client_metadata.jwks` with `use: enc`, its `alg` and a kid, and each
  // private half SEALED on the transaction under the key-encryption key
  // where one exists, exactly as the one ECDH-ES key always was.
  //
  // `kidBase` is the transaction's name. The ECDH-ES key keeps it as its
  // kid unchanged; every other key is that name plus `.` and the alg in
  // lower case, which `transactionKidBase()` strips to find the transaction.
  // Returns `{ publicJwks, encKey }`, `encKey.keys` the sealed private
  // halves by kid.
  // -------------------------------------------------------------------------
  private responseKeys(kidBase: string, label: string): any {
    const { log, config, keystore, stsCrypto } = this.deps;
    log.debug("Entering VcVerifier.responseKeys(). " + label);
    const listed = [].concat(config.value('oid4vp.responseEncryptionKeyAlgs') ||
                             [])
      .map(function (one) {
        return String(one).trim();
      })
      .filter(function (one, i, all) {
        return one && all.indexOf(one) === i &&
               (one === 'ECDH-ES' ||
                (!!stsCrypto.describeJweKemAlg(one) &&
                 !stsCrypto.isIntegratedJweAlg(one)));
      });
    const algs = listed.length ? listed : ['ECDH-ES'];
    const publicJwks = [];
    const keys = [];
    algs.forEach(function (alg) {
      const kid = alg === 'ECDH-ES' ? kidBase
        : kidBase + '.' + alg.toLowerCase().replace(/[^a-z0-9]+/g, '');
      let publicJwk;
      let secret;
      let kind;
      if (alg === 'ECDH-ES') {
        const pair = stsCrypto.generateKeyPairSync('ec',
                                                   { namedCurve: 'P-256' });
        publicJwk = Object.assign(stsCrypto.exportJwk(pair.publicKey),
                                  { use: 'enc', alg: 'ECDH-ES', kid: kid });
        secret = String(stsCrypto.exportPkcs8Pem(pair.privateKey));
        kind = 'pem';
      } else {
        const pair = stsCrypto.generateJweKemKeyPair(alg, kid);
        publicJwk = pair.publicJwk;
        secret = JSON.stringify(pair.privateJwk);
        kind = 'jwk';
      }
      const sealed = keystore.seal(secret, label);
      // A SEAL REFUSED FOR WANT OF ENCRYPTIONS (ASVS 5.0.0 11.3.4) IS NOT
      // "NO KEY HERE": the private half is not kept in the clear, the
      // request is refused (STS-KEYS-0245). Only a process with no
      // key-encryption key at all keeps it as `plain`, as always.
      if (!sealed && typeof keystore.sealWasRefused === 'function' &&
          keystore.sealWasRefused()) {
        const refused: any = new Error('the response encryption key ' +
          'could not be sealed: its data key has no encryptions held here');
        refused.code = 'STS-KEYS-0245';
        errorCodes.mark(refused, 'STS-KEYS-0245');
        log.debug("Leaving VcVerifier.responseKeys(). Seal refused.");
        throw refused;
      }
      publicJwks.push(publicJwk);
      keys.push({ kid: kid, alg: alg, kind: kind, sealed: sealed || '',
                  plain: sealed ? '' : secret });
    });
    const primary = keys.filter(function (one) {
      return one.alg === 'ECDH-ES';
    })[0] || keys[0];
    log.debug("Leaving VcVerifier.responseKeys(). " + algs.join(', '));
    return { publicJwks: publicJwks,
             encKey: { kid: primary.kid, keys: keys, label: label } };
  }

  // The transaction name inside a response key's kid: the kid itself for the
  // ECDH-ES key, the kid less its `.alg` suffix for any other.
  private transactionKidBase(kid: string): string {
    const { log } = this.deps;
    log.debug("Entering VcVerifier.transactionKidBase().");
    log.debug("Leaving VcVerifier.transactionKidBase().");
    return String(kid || '').replace(/\.[a-z0-9]+$/, '');
  }

  // Open an encrypted response with the transaction's key the JWE's kid
  // names — only that key, only by its own alg, only with the `enc` values
  // the request offered.
  private openResponse(encKey: any, compact: string, kid: string): any {
    const { log, keystore, stsCrypto } = this.deps;
    log.debug("Entering VcVerifier.openResponse(). kid=" + kid);
    const entry = (encKey && encKey.keys || []).filter(function (one) {
      return one.kid === kid;
    })[0];
    if (!entry) {
      log.debug("Leaving VcVerifier.openResponse(). No such key.");
      throw new Error('the JWE kid "' + (kid || '(absent)') + '" names none ' +
                      'of the keys this request offered');
    }
    const secret = entry.sealed ? keystore.open(entry.sealed, encKey.label)
      : entry.plain;
    const out = stsCrypto.decryptJweCompact(compact, Object.assign({
      allowedAlg: [entry.alg],
      allowedEnc: DC_API_ENC_VALUES,
      expectedKid: entry.kid
    }, entry.kind === 'jwk'
      ? { privateJwk: JSON.parse(String(secret || '{}')) }
      : { privateKey: stsCrypto.privateKeyFrom(String(secret || '')) }));
    log.debug("Leaving VcVerifier.openResponse(). " + entry.alg + ".");
    return out;
  }

  // A Request Object under an x509 Client Identifier (#230): signed with the
  // realm key the Verifier's certificate is over, for that key's algorithm,
  // with the chain in `x5c` and `typ` in the protected header (RFC 9101
  // section 10.8) as for every other Request Object here.
  private signX509Request(payload: any, signed: any): string {
    const { log, signJwt } = this.deps;
    log.debug("Entering VcVerifier.signX509Request(). " + signed.algorithm);
    // certificate-header: none — the x509 prefixes carry their own `x5c`,
    // the Verifier's certificate, and `oid4vp.requestObjectCertificateHeader`
    // would add an `x5u` naming the realm's other certificate for the key.
    const out = signJwt(payload, REQUEST_OBJECT_KIND,
      { algorithm: signed.algorithm, keyNamedElsewhere: true,
        header: Object.assign({ typ: 'oauth-authz-req+jwt' },
                              signed.header) });
    log.debug("Leaving VcVerifier.signX509Request().");
    return out;
  }

  // ---------------------------------------------------------------------------
  // ONE DOOR FOR EVERY REQUEST OBJECT THE VERIFIER SIGNS (#657).
  //
  // The algorithm is the x509 prefixes' (`signed.algorithm`, from
  // `x509Signer()`) or `oid4vp.requestObjectSigningAlgorithm`'s. A classical
  // one is signed here, synchronously, exactly as before. A POST-QUANTUM ONE
  // CANNOT BE: its signature is made on libuv's thread pool, and the build is
  // synchronous. So it is DEFERRED — the payload and the signer's options
  // are pushed onto `deferred`, `''` stands in, and `buildVpRequestAsync()`
  // signs it and hands the JWS to `apply` before the transaction is answered.
  // A synchronous caller (no `deferred`) is refused with the signer's code
  // rather than handed an unsigned request.
  //
  // `dcApi`: the Digital Credentials API request, whose non-x509 form never
  // carried the prefix's header or a DID `kid` — kept as it was.
  // ---------------------------------------------------------------------------
  private signRequestObject(payload: any, signed: any, dcApi: boolean,
                            deferred: any[] | undefined,
                            apply: (jws: string) => void): string {
    const { log, signJwt } = this.deps;
    log.debug("Entering VcVerifier.signRequestObject().");
    const x509 = !!signed.algorithm;
    const algorithm = x509 ? String(signed.algorithm) :
      this.requestObjectAlgorithm();
    const options: any = x509 ? {
      algorithm: algorithm,
      header: Object.assign({ typ: 'oauth-authz-req+jwt' }, signed.header)
    } : dcApi ? {
      algorithm: algorithm, certificateHeader: 'vp-request-object',
      header: { typ: 'oauth-authz-req+jwt' }
    } : {
      algorithm: algorithm, certificateHeader: 'vp-request-object',
      header: Object.assign({ typ: 'oauth-authz-req+jwt' }, signed.header),
      kidDid: signed.kidDid || undefined,
      keyNamedElsewhere: !!signed.kidDid
    };
    // A REALM KEY IN THE HSM (#1955 P8 follow-up) defers a classical
    // signature too, where the caller can wait (`deferred`): the async door
    // signs it with `helpers.signJwtOffLoop()`, the same header and key.
    if (!stsCrypto.isPqJwsAlg(algorithm) && deferred && helpers.keysInHsm()) {
      deferred.push({ payload: payload, apply: apply, offLoop: true,
                      options: x509
                        ? { algorithm: algorithm, keyNamedElsewhere: true,
                            header: Object.assign(
                              { typ: 'oauth-authz-req+jwt' },
                              signed.header) }
                        : Object.assign(
                          { certificateHeader: 'vp-request-object' },
                          options) });
      log.debug("Leaving VcVerifier.signRequestObject(). Deferred " +
                algorithm + " to the HSM.");
      return '';
    }
    if (!stsCrypto.isPqJwsAlg(algorithm)) {
      // `options` above names the same use case; the x509 prefixes carry
      // their own x5c (signX509Request()).
      const out = x509 ? this.signX509Request(payload, signed) :
        signJwt(payload, REQUEST_OBJECT_KIND,
                Object.assign({ certificateHeader: 'vp-request-object' },
                              options));
      log.debug("Leaving VcVerifier.signRequestObject(). " + algorithm);
      return out;
    }
    if (!deferred) {
      const refused: any = new Error('a ' + algorithm + ' Request Object is ' +
        'signed on libuv\'s thread pool, through buildVpRequestAsync().');
      refused.code = x509 ? 'STS-VC-0113' : 'STS-VC-0155';
      log.debug("Leaving VcVerifier.signRequestObject(). Not deferrable.");
      throw refused;
    }
    deferred.push({ payload: payload, options: options, apply: apply });
    log.debug("Leaving VcVerifier.signRequestObject(). Deferred " +
              algorithm + ".");
    return '';
  }

  /**
   * Builds a presentation request as `buildVpRequest()` does, and signs its
   * Request Objects with a post-quantum algorithm where one is configured, on
   * libuv's thread pool, before the transaction is answered.
   *
   * @param req - the request
   * @param opts - as for `buildVpRequest()`
   * @returns a promise of the transaction record
   */
  async buildVpRequestAsync(req: any, opts: {
    byReference?: boolean; format?: string; signIn?: any;
    responseType?: string; responseMode?: string;
    clientIdPrefix?: string }): Promise<any> {
    const { log, logArtifact, vpTransactions } = this.deps;
    log.debug("Entering VcVerifier.buildVpRequestAsync().");
    const deferred: any[] = [];
    // THE SELF-ATTESTATION, SIGNED AHEAD where the realm's keys are in the
    // HSM and the request will carry one (#1955 P8 follow-up): it is in the
    // Request Object's header, so it is signed before the build.
    const asked = opts.clientIdPrefix ||
      (opts.signIn ? this.signInClientIdPrefix() : '');
    const attest = helpers.keysInHsm() &&
      (!!opts.byReference || !!opts.signIn) &&
      this.clientIdPrefixFor(asked) === 'verifier_attestation'
      ? await this.verifierAttestationAsync(req) : null;
    let record;
    this.heldAttestation = attest;
    try {
      record = this.buildVpRequest(req,
        Object.assign({}, opts, { deferred: deferred }));
    } finally {
      this.heldAttestation = null;
    }
    if (!deferred.length) {
      log.debug("Leaving VcVerifier.buildVpRequestAsync(). Classical.");
      return record;
    }
    const sign = this.deps.signJwtAsync || helpers.signJwtAsync;
    try {
      for (let i = 0; i < deferred.length; i++) {
        // A classical one deferred for the HSM (#1955 P8 follow-up) is
        // `signJwtOffLoop()`'s; a post-quantum one stays on libuv.
        const signer = deferred[i].offLoop ? helpers.signJwtOffLoop : sign;
        deferred[i].apply(await signer(deferred[i].payload,
                                       REQUEST_OBJECT_KIND,
                                       deferred[i].options));
      }
    } catch (e) {
      // NO TRANSACTION WITHOUT ITS SIGNED REQUEST: the record was stored by
      // the build, and a wallet must never fetch the empty one.
      log.debug("Caught in VcVerifier.buildVpRequestAsync(): " +
                ((e && e.message) || e));
      vpTransactions.delete(record.state);
      const refused: any = new Error('the Request Object could not be ' +
        'signed: ' + ((e && e.message) || e));
      refused.code = String((e && e.code) ||
        (record.clientId && /^x509_/.test(String(record.clientId)) ?
          'STS-VC-0113' : 'STS-VC-0155'));
      log.debug("Leaving VcVerifier.buildVpRequestAsync(). Not signed.");
      throw refused;
    }
    logArtifact('OID4VP Request Object', 'after signing',
                record.requestObject);
    vpTransactions.set(record.state, record);
    log.debug("Leaving VcVerifier.buildVpRequestAsync(). " + deferred.length +
              " signed on libuv's thread pool.");
    return record;
  }

  // What the page hands `navigator.credentials.get()`: one request, in the
  // protocol this door signs.
  /**
   * Returns what the page hands `navigator.credentials.get()` for a
   * transaction.
   *
   * @param record - the transaction
   * @returns `{ protocol, data: { request } }`, or null
   */
  dcApiRequestFor(record: any): any {
    const { log } = this.deps;
    log.debug("Entering VcVerifier.dcApiRequestFor().");
    const dc = record && record.signIn && record.signIn.dcApi;
    log.debug("Leaving VcVerifier.dcApiRequestFor(). " + (dc ? "One." :
                                                          "None."));
    return dc ? { protocol: dc.protocol, data: { request: dc.request } }
              : null;
  }

  // ---------------------------------------------------------------------------
  // THE DCQL QUERY A SIGN-IN ASKS WITH (OpenID4VP section 6): one credential
  // query per format in `formats`, and a credential set saying any ONE of
  // them answers it (section 6.2). Each asks for this issuer's credential by
  // what identifies it — the `vct`, or the W3C type set — and for the claims
  // a sign-in needs and no more:
  //
  //   dc+sd-jwt    `sub` (never a Disclosure, so this discloses nothing
  //                else)
  //   jwt_vc_json  `credentialSubject.id` — the format discloses the whole
  //                credential regardless, and the wallet shows the person so
  //                before anything is sent
  //   ldp_vc       `credentialSubject.id` (the holder's did:jwk), `issuer`,
  //                `validFrom` and `validUntil` — see verifyLdpVc() for why
  //                each — and `credentialStatus`, which the status check
  //                reads
  //
  // Holder binding is left at its default, REQUIRED, for all three.
  // ---------------------------------------------------------------------------
  /**
   * Returns the DCQL query a sign-in asks with: per format, only what a sign-in
   * needs, holder binding required.
   *
   * @param formats - the formats, in preference order
   * @param base - the realm's base URL
   * @returns the query
   */
  signInDcqlQuery(formats?: string[], base?: string) {
    const { log, logArtifact } = this.deps;
    log.debug("Entering VcVerifier.signInDcqlQuery().");
    void base;
    const wanted = formats && formats.length ? formats :
                   this.signInFormats();
    const config = this.deps.config;
    const credentials = wanted.map(function (format) {
      const id = SIGN_IN_QUERY_IDS[format];
      if (format === 'dc+sd-jwt') {
        return { id: id, format: format,
                 meta: { vct_values: [VCI_VCT] },
                 claims: [{ path: ['sub'] }] };
      }
      if (format === 'jwt_vc_json') {
        return { id: id, format: format,
                 meta: { type_values: [VCI_JWT_TYPES] },
                 claims: [{ path: ['credentialSubject', 'id'] }] };
      }
      if (format === 'mso_mdoc') {
        // The document this realm issues, and the one element it always
        // emits, so a person with no given name still signs in (#1862).
        const ns = String(config.value('oid4vci.mdocNamespace') || '');
        const dt = String(config.value('oid4vci.mdocDoctype') || '');
        return { id: id, format: format,
                 meta: { doctype_value: dt },
                 claims: [{ path: [ns, 'issuing_authority'] }] };
      }
      return { id: id, format: format,
               meta: { type_values: [VCI_JWT_TYPES] },
               claims: [{ path: ['credentialSubject', 'id'] },
                        { path: ['issuer'] },
                        { path: ['validFrom'] },
                        { path: ['validUntil'] },
                        { path: ['credentialStatus'] }] };
    });
    const query: any = { credentials: credentials };
    if (credentials.length > 1) {
      query.credential_sets = [{
        options: credentials.map(function (c) {
          return [c.id];
        }),
        required: true
      }];
    }
    logArtifact('OID4VP DCQL query', 'as built for a sign-in', query);
    log.debug("Leaving VcVerifier.signInDcqlQuery(). " + wanted.join(', '));
    return query;
  }

  // The query the wallet is handed: by value it carries the whole request, by
  // reference only client_id and request_uri (OID4VP section 5.2).
  //
  // `via` is `web` for the WEB WALLET's link only (2026-10-20, rcbj on
  // /portal/self-issued: where an enrolled key came from). It puts
  // `?via=web` on the request_uri, which the Request Object endpoint reads
  // as which link was followed and answers exactly as it answers without
  // it: the id is the path's, and nothing compares the request_uri or
  // signs it into the Request Object. The scheme link and the QR code
  // carry none, so a web wallet is told apart by ADDRESS, never by what it
  // says it is.
  /**
   * Returns the query the wallet is handed: the whole request by value, or
   * `client_id` and `request_uri` by reference (OpenID4VP section 5.2).
   *
   * @param req - the request
   * @param record - the transaction
   * @param via - `web` to mark the request_uri as the web wallet's link
   * @returns the query string
   */
  vpRequestQuery(req: any, record: any, via?: string) {
    const { log, baseUrlOf } = this.deps;
    log.debug("Entering VcVerifier.vpRequestQuery().");
    const base = baseUrlOf(req);
    // By value, every member the request holds — the SIOPv2 ones (#129:
    // `scope`, a `redirect_uri` for form_post, no `dcql_query` for an ID
    // Token alone) included — objects as JSON.
    const params: Record<string, string> = {};
    if (record.byReference) {
      params.client_id = record.clientId;
      params.request_uri = base + '/oid4vp/request/' + record.id +
        (via === 'web' ? '?' + FETCH_VIA_WEB : '');
      params.request_uri_method = 'get';
    } else {
      ['client_id', 'response_type', 'response_mode', 'response_uri',
       'redirect_uri', 'scope', 'nonce', 'state', 'dcql_query',
       'client_metadata'].forEach(function (k) {
        const v = record.request[k];
        if (v !== undefined) {
          params[k] = typeof v === 'string' ? v : JSON.stringify(v);
        }
      });
    }
    const query = Object.keys(params)
      .map((k) => {
        return encodeURIComponent(k) + '=' + encodeURIComponent(params[k]);
      })
      .join('&');
    log.debug("Leaving VcVerifier.vpRequestQuery(). " +
              Object.keys(params).length + " parameter(s).");
    return query;
  }

  // ---------------------------------------------------------------------------
  // STARTING A VERIFICATION (#587, 2026-10-12; the one door since #594).
  //
  // `POST /admin-api/verifications/start` — an administrator's act, or an
  // application's holding Admin Write (the development companion's bar door
  // among them, #594) — builds the request through this method: the
  // validation of what was asked, the certificate issued first for an x509
  // Client Identifier, `buildVpRequest()`, the query and the wallet rule. It
  // returns what was built and sends nothing; the operation answers it as
  // JSON. Until #594 the demonstration's `/oid4vp/start` was a second door
  // onto it.
  //
  // It takes the REQUEST because the request's origin is read a dozen times
  // below it — the response URI, the did:web, the OpenID Federation entity
  // identifier, the x509 name — and a request is what each of those asks for.
  // `asked` is the operation's body: `format`, `by`, `client_id_prefix`,
  // `response_type`, `response_mode`, `mode` and `wallet`. `options`
  // carries what the operation checked itself: `completionUri`, the
  // address the Response Endpoint names afterwards (`completionUriFor()`).
  //
  // A REFUSAL IS A VALUE, `{ ok: false, status, code, error }`: 400
  // STS-VC-0032 for what the schema refuses, 500 with the builder's own
  // code for a request that cannot be built (a Verifier Attestation this
  // realm cannot use, an x509 Client Identifier with nothing to certify —
  // STS-VC-0092, STS-VC-0110 to STS-VC-0113) — but 400 with that code
  // when the caller NAMED the prefix and the name it needs is refused
  // (STS-VC-0110, STS-VC-0111) — and 400 STS-VC-0033 for a wallet this
  // realm will not send a request to.
  // ---------------------------------------------------------------------------
  /**
   * Builds a presentation request as `POST /admin-api/verifications/start`
   * asks, and says how a wallet is handed it.
   *
   * @param req - the request, whose origin and realm the request is built on
   * @param asked - what was asked: `format`, `by`, `client_id_prefix`,
   *   `response_type`, `response_mode`, `mode` and `wallet`
   * @param where - the input group's name for a refusal (`query`, `body`)
   * @param options - `completionUri`: where the Response Endpoint sends the
   *   wallet afterwards, already checked by `completionUriFor()`
   * @returns `{ ok: true, record, query, wallet, walletUrl, requestUri,
   *   mode }`, or `{ ok: false, status, code, error }`
   */
  async startVerification(req: any, asked: any, where: string,
                          options?: { completionUri?: string }) {
    const { log, vpConfig } = this.deps;
    log.debug("Entering VcVerifier.startVerification(). where=" + where);
    const checked = validation.checkParsed(asked || {}, where, OID4VC_QUERY);
    if (!checked.ok) {
      log.debug("Leaving VcVerifier.startVerification(). " + checked.detail);
      return { ok: false, status: HttpStatus.BAD_REQUEST, code: 'STS-VC-0032',
               error: String(checked.detail) };
    }
    const given: any = checked.value;
    // A named Client Identifier Prefix (#230) is one a SIGNED request
    // carries, so naming one asks for a request by reference.
    const clientIdPrefix = String(given.client_id_prefix || '');
    const byReference = String(given.by || '') === 'reference' ||
                        !!clientIdPrefix;
    const startMode = String(given.mode || 'same-device');
    // Which credential format to ask for. Anything unrecognised — and a link
    // that names none, which is the ordinary case — falls back to the
    // CONFIGURED default rather than to a constant; dc+sd-jwt is what that
    // default starts as, so a link that worked before this page existed asks
    // for what it always did.
    const format = vpConfig.formatOf(String(given.format || ''));
    let record: any = null;
    try {
      if (byReference) {
        // The Verifier's certificate, issued before the synchronous build
        // reads it, for an x509 Client Identifier; nothing otherwise.
        await this.prepareSignedClientId(req, clientIdPrefix);
      }
      record = await this.buildVpRequestAsync(req,
                                   { byReference: byReference,
                                     clientIdPrefix: clientIdPrefix,
                                     format: format,
                                     responseType: String(
                                       given.response_type || ''),
                                     responseMode: String(
                                       given.response_mode || '') });
    } catch (e) {
      // What stops a request being built: a configured Verifier
      // Attestation this realm cannot use, or an x509 Client Identifier
      // with no certificate or name to carry (#230) — each logged where
      // it is found, with its code.
      log.debug("Caught in VcVerifier.startVerification(): " +
                ((e && e.message) || e));
      const code = String((e && e.code) || 'STS-VC-0092');
      // A PREFIX THE CALLER NAMED THAT THIS REALM CANNOT SERVE IS A REFUSAL
      // OF WHAT WAS ASKED, NOT A FAILURE: an `x509_san_dns` start when no
      // DNS name can be certified (STS-VC-0110) or the configured one is not
      // the Response URI's host (STS-VC-0111). It is 400 with its reason,
      // which product mode keeps (it hides only a 500's detail), and
      // `x509_hash` is still there to ask for. The realm's own default
      // prefix failing to build is the realm's fault, so it stays a 500.
      const refusedAsked = !!clientIdPrefix &&
        (code === 'STS-VC-0110' || code === 'STS-VC-0111');
      log.debug("Leaving VcVerifier.startVerification(). Not built.");
      return { ok: false, status: refusedAsked ? HttpStatus.BAD_REQUEST :
        HttpStatus.INTERNAL_SERVER_ERROR,
               code: code,
               error: String((e && e.message) || e) };
    }
    const query = this.vpRequestQuery(req, record);
    const walletChoice = this.vpWalletFor(req, String(given.wallet || ''));
    if (walletChoice.error) {
      log.debug("Leaving VcVerifier.startVerification(). " +
                walletChoice.error);
      return { ok: false, status: HttpStatus.BAD_REQUEST, code: 'STS-VC-0033',
               error: walletChoice.error };
    }
    // A WEB WALLET where one is named or configured; otherwise the wallet
    // app the device has for the scheme (2026-10-12).
    const scheme = this.walletScheme(record);
    const wallet = walletChoice.url || scheme;
    // WHERE THE WALLET GOES AFTERWARDS (#594): on the transaction, through
    // the store, so the node that answers the wallet's POST reads it.
    const completion = String((options && options.completionUri) || '');
    if (completion) {
      record.completionUri = completion;
      this.saveTransaction(record);
    }
    log.debug("Leaving VcVerifier.startVerification(). state=" +
              record.state + ", mode=" + startMode);
    return {
      ok: true, record: record, query: query, wallet: wallet,
      walletUrl: wallet + '?' + query,
      // SIOPv2 section 7.2's static `siopv2:` for an ID Token alone; the
      // wallet scheme (`oid4vp.walletInvocation`) whenever a presentation is
      // asked for — what the cross-device QR code carries.
      requestUri: scheme + '?' + query,
      mode: startMode
    };
  }

  // ---------------------------------------------------------------------------
  // WHERE THE WALLET IS SENT ONCE THE VERIFIER HAS ANSWERED (#594).
  //
  // OpenID4VP 1.0 section 8.2: the Response Endpoint MAY answer a
  // `redirect_uri`, and the wallet then sends the End-User's browser there.
  // Whose page that is belongs to whoever STARTED the verification, so the
  // start names it (`redirect_uri` in its body) — the service's own
  // demonstration page that every verification used to name left with the
  // demonstration. Held to the rule every other return address here obeys
  // (`mode.acceptsUnregisteredAddresses()`): where only registered
  // addresses are accepted, it must be one of the STARTING CLIENT's
  // registered redirect URIs (`applications.clientConfigOf()`, the register
  // the authorization endpoint holds its own redirect URIs to), matched
  // whole; anywhere else any absolute http(s) URL with no fragment. Refused
  // `STS-VC-0123` either way, never replaced. A start that names none is
  // answered by the Response Endpoint with no `redirect_uri`, which the
  // section allows and which is what another device's wallet wants.
  // ---------------------------------------------------------------------------
  /**
   * Checks the address a verification's starter names for its wallet to be
   * sent to afterwards.
   *
   * @param asked - the `redirect_uri` the start named ('' for none)
   * @param clientId - the starting client's id, '' when unknown
   * @returns `{ uri }` ('' for none), or `{ error }`
   */
  completionUriFor(asked: unknown, clientId: string) {
    const { log, mode } = this.deps;
    log.debug("Entering VcVerifier.completionUriFor().");
    const uri = String(asked || '');
    if (!uri) {
      log.debug("Leaving VcVerifier.completionUriFor(). None.");
      return { uri: '' };
    }
    let parsed: URL | null = null;
    try {
      parsed = new URL(uri);
    } catch (e) {
      log.debug("Caught in VcVerifier.completionUriFor(): " +
                ((e && e.message) || e));
      // Refused below, by name.
      parsed = null;
    }
    if (!parsed || !/^https?:$/.test(parsed.protocol) || parsed.hash ||
        uri.indexOf('#') >= 0) {
      log.debug("Leaving VcVerifier.completionUriFor(). Not a URL.");
      return { error: 'redirect_uri must be an absolute http or https URL ' +
                      'with no fragment.' };
    }
    if (mode.acceptsUnregisteredAddresses()) {
      log.debug("Leaving VcVerifier.completionUriFor(). Accepted.");
      return { uri: uri };
    }
    // Lazily: the register is a library every family has loaded by the
    // time a verification is started, and a top-level require here is one
    // more edge for a cycle to close through.
    const registered = clientId
      ? (require('../common/applications').clientConfigOf(clientId)
          .redirect_uris || []).map(String)
      : [];
    if (registered.indexOf(uri) < 0) {
      log.debug("Leaving VcVerifier.completionUriFor(). Unregistered.");
      return { error: 'redirect_uri "' + uri + '" is not one of the ' +
                      'redirect URIs registered for ' +
                      (clientId ? 'the client "' + clientId + '"'
                                : 'the caller') +
                      ', and this realm does not send a wallet to an ' +
                      'address a request named. Register it on the ' +
                      'application, or leave redirect_uri off.' };
    }
    log.debug("Leaving VcVerifier.completionUriFor(). Registered.");
    return { uri: uri };
  }

  // ---------------------------------------------------------------------------
  // WHAT THE VERIFIER DECIDED (#587). `GET /admin-api/verifications?state=`
  // answers exactly this (and the demonstration's `/oid4vp/result/:state`
  // did, until #594). It reads
  // the store directly rather than through `transactionFor()`, as the result
  // page always has: an expired transaction is still reported until the
  // sweep removes it, because "what did it decide" outlives "may it still be
  // answered".
  // ---------------------------------------------------------------------------
  /**
   * Returns the verdict a presentation request's state names, as the result
   * endpoint answers it.
   *
   * @param state - the request's state
   * @returns `{ state, nonce, client_id, requested, dcql_query, received,
   *   verdict }`, or null for a state with no record
   */
  verificationOutcome(state: unknown) {
    const { log, vpTransactions } = this.deps;
    log.debug("Entering VcVerifier.verificationOutcome().");
    const key = String(state || '');
    const record = key ? vpTransactions.get(key) : null;
    if (!record) {
      log.debug("Leaving VcVerifier.verificationOutcome(). Unknown state.");
      return null;
    }
    log.debug("Leaving VcVerifier.verificationOutcome(). received=" +
              !!record.verdict);
    return {
      state: record.state,
      nonce: record.nonce,
      client_id: record.clientId,
      requested: record.requested || [],
      dcql_query: record.request.dcql_query,
      received: !!record.verdict,
      verdict: record.verdict
    };
  }

  // ---------------------------------------------------------------------------
  // THE VERIFICATIONS STILL OPEN IN THIS REALM (#587), newest first: the
  // console's outcome list on the Verifier request tab and `GET
  // /admin-api/verifications` with no `state`. A WALLET SIGN-IN IS LEFT OUT —
  // it is a person signing in, which Monitoring → Sessions reports, and its
  // transaction names who; this lists what the bar door was asked to verify.
  // A row says what was asked and what was decided, never the presentation
  // or a disclosed value: the claim NAMES are listed, and the values are one
  // `?state=` away for an administrator who asks for that one.
  // ---------------------------------------------------------------------------
  /**
   * Lists the realm's open verifications, newest first.
   *
   * @param limit - the most rows to answer
   * @returns `{ verifications, total, limit }`
   */
  recentVerifications(limit: number) {
    const { log, vpTransactions } = this.deps;
    log.debug("Entering VcVerifier.recentVerifications().");
    const now = Date.now();
    const rows: any[] = [];
    vpTransactions.forEach(function (record) {
      if (!record || record.signIn || record.expires < now) {
        return;
      }
      const verdict = record.verdict || null;
      rows.push({
        state: record.state,
        format: record.format || '',
        responseType: record.responseType || 'vp_token',
        responseMode: record.responseMode || '',
        byReference: !!record.byReference,
        clientId: record.clientId,
        requested: record.requested || [],
        expiresAt: new Date(record.expires).toISOString(),
        received: !!verdict,
        ok: verdict ? !!verdict.ok : null,
        decidedAt: verdict ? (verdict.at || null) : null,
        claims: verdict ? Object.keys(verdict.claims || {}) : [],
        failedChecks: verdict ? (verdict.checks || [])
          .filter(function (one) {
            return one && one.ok === false;
          })
          .map(function (one) {
            return String(one.name || '');
          }) : [],
        error: verdict && verdict.error ? String(verdict.error) : ''
      });
    });
    rows.sort(function (a, b) {
      return a.expiresAt < b.expiresAt ? 1 : (a.expiresAt > b.expiresAt ?
                                               -1 : 0);
    });
    const cap = Math.max(1, Number(limit) || 1);
    log.debug("Leaving VcVerifier.recentVerifications(). " + rows.length +
              " open.");
    return { verifications: rows.slice(0, cap), total: rows.length,
             limit: cap };
  }

  // ---------------------------------------------------------------------------
  // Verifying a presentation (RFC 9901 section 7.3, plus OID4VP's rules for the
  // Key Binding JWT).
  //
  // Every check is recorded with its own verdict rather than collapsed into one
  // boolean: "the presentation was refused" is not a useful answer to a wallet
  // developer, and a debugger's job is to say WHICH rule was broken.
  // ---------------------------------------------------------------------------
  private vpCheck(checks: any[], name: string, ok: unknown, detail: unknown) {
    const { log } = this.deps;
    log.debug("Entering VcVerifier.vpCheck().");
    checks.push({ name: name, ok: !!ok, detail: detail });
    log.debug("this.vpCheck(): " + name + " -> " + (ok ? "OK" : "FAILED") +
              " (" +
              detail + ")");
    log.debug("Leaving VcVerifier.vpCheck().");
    return !!ok;
  }

  // base64url(hash) of the US-ASCII of everything before the KB-JWT, which is
  // what sd_hash has to be (RFC 9901 section 4.3.1).
  private sdHashOf(presentedWithoutKb: string, sdAlg: unknown) {
    const { log, b64u } = this.deps;
    log.debug("Entering VcVerifier.sdHashOf().");
    const alg = String(sdAlg || 'sha-256').toLowerCase();
    const nodeAlg = { 'sha-256': 'sha256', 'sha-384': 'sha384',
                      'sha-512': 'sha512' }[alg];
    if (!nodeAlg) {
      log.debug("Leaving VcVerifier.sdHashOf().");
      return null;
    }
    log.debug("Leaving VcVerifier.sdHashOf().");
    return b64u(stsCrypto.digest(nodeAlg,
                                 Buffer.from(presentedWithoutKb, 'ascii')));
  }

  // A bbs-2023 derived proof (OID4VP format ldp_vc).
  //
  // The same questions as the other two formats, asked of a very different
  // artefact. There is no issuer signature to check on what arrives — a derived
  // proof IS the signature, re-randomised — so "did the issuer sign this" is
  // the derived proof's check.
  //
  // **THE W3C CRYPTOSUITE SINCE #1878** (Data Integrity BBS Cryptosuites
  // v1.0, `vc_bbs.ts`): what arrives is a REVEAL DOCUMENT — the credential
  // with only what the holder reveals — carrying an embedded bbs-2023
  // DataIntegrityProof. This Verifier canonicalizes it, relabels its blank
  // nodes through the proof's label map, re-hashes the mandatory statements
  // and runs ProofVerify; the statements it reads its facts from are the
  // ones it rebuilt, never ones a holder listed. Until #1878 it was handed
  // the statements beside a raw BBS proof — this service's own envelope,
  // which no other implementation makes or reads; see the legacy note below.
  //
  // **THE ISSUER IS ANCHORED AS BEFORE**: the proof's verificationMethod
  // must name one of this realm's live BBS key generations — `<did>#<kid>`
  // or `<issuer>/bbs/keys/<kid>` — and the proof is checked under THAT key
  // (STS-VC-0184 otherwise). A third party's bbs-2023 credential is not a
  // credential of an issuer this Verifier trusts.
  //
  // **THE NONCE IS THE PRESENTATION HEADER** of a bare derived proof: it is
  // what binds the proof to this request, so it must equal the nonce. Inside
  // a Verifiable Presentation the VP's own proof binds `challenge` = nonce
  // and `domain` = the client (OpenID4VP 1.0 B.1.3.2.5), and the header may
  // be the nonce or empty — never anything else (STS-VC-0185).
  //
  // ---------------------------------------------------------------------------
  // **AND THE HOLDER (#38's follow-ups).** A derived proof is not a holder
  // binding: bbs-2023's baseline has no holder secret, so anybody holding the
  // base credential can derive one, and it binds the request's nonce and
  // nothing about who derived it or for whom. OpenID4VP B.1.3.2.5 says what
  // does: a W3C VerifiablePresentation whose Data Integrity proof carries
  // `challenge` = the nonce and `domain` = the Client Identifier (or
  // `origin:<origin>` over the Digital Credentials API). So the presentation
  // may arrive in either of two shapes:
  //
  //   * the bare reveal document, which the bar door still accepts, and
  //     whose query says `require_cryptographic_holder_binding: false`;
  //   * `{ @context, type: [VerifiablePresentation], holder?,
  //     verifiableCredential: [<that reveal document>], proof: <Data
  //     Integrity> }`, whose proof `vc_data_integrity.ts` verifies — over
  //     the whole presentation, credential included — and whose key must be
  //     the one the revealed `credentialSubject` names as a did:jwk.
  //
  // A sign-in (`ctx.requireHolderBinding`) accepts only the second, and also
  // needs the credential's `issuer`, `validFrom` and `validUntil` revealed
  // (mandatory by default since #1878, `oid4vci.ldpVcMandatoryPointers`):
  // the issuer because the derived proof alone does not say which realm's
  // identifier issued it, and the window because it is what tells a
  // presented credential apart from its siblings in the sign-in register
  // (`vc_issued.ts`) and whether it is still valid.
  //
  // ---------------------------------------------------------------------------
  // **THE PRE-1.1 FORMAT, REFUSED UNLESS A REALM ASKS FOR IT (#1878, rcbj's
  // decision).** `{ cryptosuite, proof, disclosedStatements,
  // disclosedIndexes, proofOptions }` is what iya-sts 1.0 had a holder
  // present. By default a realm accepts only W3C bbs-2023, and that envelope
  // is refused BY NAME as the pre-W3C, non-standard format (STS-VC-0181),
  // whatever it is labelled — a 1.0 wallet labels it `bbs-2023`. A realm
  // with `oid4vc.bbs2023LegacyFormat` on issues that format and reads it
  // back, whichever label the wallet put on it (the envelope's shape is
  // unambiguous), logging each acceptance (STS-VC-0182).
  // ---------------------------------------------------------------------------
  private async verifyLdpVc(presentation: any, record: any, ctx?: any) {
    const { log, vcDataIntegrity, nowSec } = this.deps;
    log.debug("Entering VcVerifier.verifyLdpVc().");
    const context = ctx || {};
    const expectedAud = String(context.aud || record.clientId);
    const checks = [];
    const result: any = { ok: false, checks, claims: {}, disclosed: [], vct: '',
                     sub: '', extraDisclosed: [], holderJwk: null,
                     credentialStatus: [], validFrom: '', validUntil: '',
                     issuer: '' };

    let payload;
    try {
      payload = typeof presentation === 'string' ? JSON.parse(presentation) :
                presentation;
    } catch (e) {
      log.debug("Caught in VcVerifier.verifyLdpVc(): " +
                ((e && e.message) || e));
      this.vpCheck(checks, 'Format', false, 'an ldp_vc presentation here is ' +
        'a bbs-2023 reveal document, or a VerifiablePresentation carrying ' +
        'one; this is not JSON: ' + e.message);
      log.debug("Leaving VcVerifier.verifyLdpVc().");
      return result;
    }
    const vp = payload && [].concat(payload.type || [])
      .indexOf('VerifiablePresentation') >= 0 ? payload : null;
    const envelope = vp ? [].concat(vp.verifiableCredential || [])[0]
                        : payload;
    if (!envelope || typeof envelope !== 'object' ||
        Array.isArray(envelope)) {
      this.vpCheck(checks, 'Format', false, vp
        ? 'the VerifiablePresentation carries no derived credential in ' +
          'verifiableCredential.'
        : 'an ldp_vc presentation here is a bbs-2023 reveal document, or ' +
          'a VerifiablePresentation carrying one.');
      log.debug("Leaving VcVerifier.verifyLdpVc(). Nothing to verify.");
      return result;
    }

    // bbs-2023 is a Data Integrity suite like any other (#1368), and is refused
    // before any key operation.
    const unaccepted = stsCrypto.signaturePolicy.acceptCause('di', 'bbs-2023');
    if (unaccepted) {
      log.warn(errorCodes.tag(unaccepted.code) + unaccepted.message);
      this.vpCheck(checks, 'Cryptosuite', false, unaccepted.message);
      log.debug("Leaving VcVerifier.verifyLdpVc(). Not accepted here.");
      return result;
    }

    // EVERY LIVE GENERATION OF THE REALM'S BBS KEY (#49 P5): a credential
    // issued before a rotation still verifies through its grace.
    const generations = this.deps.bbsGenerations
      ? await this.deps.bbsGenerations()
      : [{ kid: '', publicKey: (await this.deps.bbsKeyPair()).publicKey }];
    const isLegacy = Array.isArray(envelope.disclosedStatements) ||
      Array.isArray(envelope.disclosedIndexes) ||
      typeof envelope.proof === 'string';
    const verified = isLegacy
      ? await this.verifyLegacyBbsEnvelope(envelope, record, generations,
                                          checks)
      : await this.verifyBbsRevealDocument(envelope, record, generations,
                                          checks, !!vp);
    if (!verified) {
      log.debug("Leaving VcVerifier.verifyLdpVc(). Not verified.");
      return result;
    }
    const statements: string[] = verified.statements;
    const numbers: number[] = verified.numbers || statements.map((l, i) => {
      return i + 1;
    });
    statements.forEach((line, i) => {
      result.claims['statement ' + numbers[i]] = String(line).trim();
    });
    result.disclosed = numbers.map((n) => {
      return 'statement ' + n;
    });

    // What the disclosed statements say about the credential itself.
    const read = this.ldpFacts(statements);
    result.sub = read.subject;
    result.issuer = read.issuer;
    result.validFrom = read.validFrom;
    result.validUntil = read.validUntil;
    result.credentialStatus = read.credentialStatus;
    const now = nowSec();
    const from = Date.parse(read.validFrom) / 1000;
    const until = Date.parse(read.validUntil) / 1000;
    if (read.validFrom || read.validUntil || context.requireHolderBinding) {
      this.vpCheck(checks, 'Validity window',
        (!!read.validFrom || !context.requireHolderBinding) &&
        (!!read.validUntil || !context.requireHolderBinding) &&
        (!read.validFrom || from <= now + 60) &&
        (!read.validUntil || until > now),
        'validFrom ' + (read.validFrom || '(not disclosed)') + ', validUntil ' +
        (read.validUntil || '(not disclosed)') + ', now ' + now + '.' +
        (context.requireHolderBinding ? ' A sign-in asks for both.' : ''));
    }
    if (context.requireHolderBinding) {
      const issuers = [].concat(context.issuers || []);
      this.vpCheck(checks, 'Issuer', issuers.indexOf(read.issuer) >= 0,
        'the disclosed issuer is "' + (read.issuer || '(not disclosed)') +
        '"; this realm issues as ' + issuers.join(' or ') + '.');
    }

    // --- the holder --------------------------------------------------------
    if (!vp) {
      this.vpCheck(checks, 'Holder binding', !context.requireHolderBinding,
        context.requireHolderBinding
          ? 'a bare derived proof proves nothing about who presents it; ' +
            'this request needs a VerifiablePresentation whose Data ' +
            'Integrity proof is made with the key the credential names.'
          : 'none asked for: this request said ' +
            'require_cryptographic_holder_binding is false, and a bare ' +
            'derived proof binds only the nonce.');
    } else {
      const verdict = await vcDataIntegrity.verifyProof(vp, {
        expectedChallenge: record.nonce,
        expectedDomain: expectedAud,
        expectedPurpose: 'authentication',
        maxAgeS: Number(this.vpKbMaxAgeS()) || undefined
      });
      verdict.checks.forEach((c) => {
        this.vpCheck(checks, 'Holder proof — ' + c.name, c.ok, c.detail);
      });
      let named: any = null;
      try {
        // A did:jwk, or since #693 a did:key the person proved (a credential
        // bound to their DID): both resolve from the identifier.
        named = read.subject
          ? vcDataIntegrity.resolveVerificationMethod(read.subject).jwk : null;
      } catch (e) {
        log.debug("Caught in VcVerifier.verifyLdpVc(): " +
                  ((e && e.message) || e));
        named = null;
      }
      let same = false;
      try {
        same = !!named && !!verdict.jwk &&
          this.deps.stsCrypto.jwkThumbprint(named, {}) ===
          this.deps.stsCrypto.jwkThumbprint(verdict.jwk, {});
      } catch (e) {
        log.debug("Caught in VcVerifier.verifyLdpVc(): " +
                  ((e && e.message) || e));
        same = false;
      }
      this.vpCheck(checks, 'Holder binding', verdict.ok && same,
        !read.subject
          ? 'the credentialSubject statement was not disclosed, so nothing ' +
            'says which key may present this credential.'
          : same
            ? 'the presentation is proved by ' + read.subject + ', the key ' +
              'the credential names as its subject.'
            : 'the presentation is proved by ' +
              (verdict.controller || 'no key') + ', and the credential names ' +
              read.subject + '.');
      if (same) {
        result.holderJwk = named;
      }
    }
    result.ok = checks.every((c) => { return c.ok; });
    log.debug("Leaving VcVerifier.verifyLdpVc(). " +
              (result.ok ? 'accepted' : 'REFUSED'));
    return result;
  }

  // ---------------------------------------------------------------------------
  // A W3C bbs-2023 REVEAL DOCUMENT (#1878): the issuer key its proof names,
  // the derived proof under that key, and the presentation header. Answers
  // `{ statements }` — the canonical N-Quads that verified — or null, the
  // reason in `checks`.
  // ---------------------------------------------------------------------------
  private async verifyBbsRevealDocument(document: any, record: any,
                                        generations: any[], checks: any[],
                                        inPresentation: boolean):
    Promise<any> {
    const { log } = this.deps;
    log.debug("Entering VcVerifier.verifyBbsRevealDocument().");
    const proof = document.proof && typeof document.proof === 'object'
      ? document.proof : {};
    if (proof.type !== 'DataIntegrityProof' ||
        proof.cryptosuite !== vcBbs.CRYPTOSUITE) {
      this.vpCheck(checks, 'Format', false, 'an ldp_vc presentation here ' +
        'is a credential with an embedded bbs-2023 DataIntegrityProof; this ' +
        'one\'s proof is ' + JSON.stringify([proof.type || null,
                                             proof.cryptosuite || null]) +
        '.');
      log.debug("Leaving VcVerifier.verifyBbsRevealDocument(). Not one.");
      return null;
    }
    this.vpCheck(checks, 'Format', true, 'a bbs-2023 reveal document (W3C ' +
      'Data Integrity BBS Cryptosuites v1.0)' + (inPresentation
        ? ', inside a VerifiablePresentation.'
        : ', with no presentation around it.'));
    // THE ISSUER KEY, by the kid the verification method names.
    const method = String(proof.verificationMethod || '');
    const key = generations.filter(function (g: any): boolean {
      return !!g.kid && (method.endsWith('#' + g.kid) ||
                         method.endsWith('/bbs/keys/' + g.kid));
    })[0];
    if (!key) {
      log.warn(errorCodes.tag('STS-VC-0184') + 'a bbs-2023 derived proof ' +
               'names the verification method "' + method.slice(0, 200) +
               '", which is no BBS key this realm publishes.');
      this.vpCheck(checks, 'Issuer key', false, 'the verificationMethod "' +
        method + '" is none of this realm\'s BBS keys, so no issuer this ' +
        'Verifier trusts stands behind the proof.');
      log.debug("Leaving VcVerifier.verifyBbsRevealDocument(). No key.");
      return null;
    }
    this.vpCheck(checks, 'Issuer key', true, 'the verificationMethod is ' +
      'this realm\'s BBS key ' + key.kid + '.');
    const verdict = await vcBbs.verifyDerivedProof(document, key.publicKey);
    if (!verdict.ok) {
      log.warn(errorCodes.tag('STS-VC-0186') + 'a bbs-2023 derived proof ' +
               'did not verify: ' + verdict.detail);
    }
    this.vpCheck(checks, 'Derived proof', !!verdict.ok, verdict.ok
      ? "verifies against this issuer's BBS key over the mandatory " +
        "statements and exactly the ones revealed: " + verdict.detail
      : 'does not verify: ' + verdict.detail);
    if (!verdict.ok) {
      log.debug("Leaving VcVerifier.verifyBbsRevealDocument(). Refused.");
      return null;
    }
    // THE PRESENTATION HEADER, which is this request's nonce.
    const header = Buffer.from(verdict.presentationHeader || []);
    const nonce = Buffer.from(String(record.nonce), 'utf8');
    const headerOk = header.equals(nonce) ||
      (inPresentation && header.length === 0);
    if (!headerOk) {
      log.warn(errorCodes.tag('STS-VC-0185') + 'a bbs-2023 derived proof ' +
               'carries a presentation header that is not this request\'s ' +
               'nonce.');
    }
    this.vpCheck(checks, 'Presentation header', headerOk, headerOk
      ? (header.length
        ? "is this request's nonce, so the proof was derived for THIS " +
          "request and cannot be replayed."
        : "is empty; the presentation's own proof binds this request's " +
          "nonce as its challenge.")
      : (inPresentation
        ? "is neither this request's nonce nor empty."
        : "is not this request's nonce, which a derived proof presented " +
          "on its own must carry: it was derived for another request."));
    if (!headerOk) {
      log.debug("Leaving VcVerifier.verifyBbsRevealDocument(). Header.");
      return null;
    }
    log.debug("Leaving VcVerifier.verifyBbsRevealDocument(). " +
              verdict.statements.length + " statement(s).");
    return { statements: verdict.statements };
  }

  // ---------------------------------------------------------------------------
  // THE PRE-1.1 ENVELOPE (#1878; `verifyLdpVc()` argues it): refused unless
  // this realm has `oid4vc.bbs2023LegacyFormat` on, and then checked exactly
  // as 1.0 checked it, this request's nonce as the presentation header.
  // Answers `{ statements, numbers }` or null.
  // ---------------------------------------------------------------------------
  private async verifyLegacyBbsEnvelope(envelope: any, record: any,
                                        generations: any[], checks: any[]):
    Promise<any> {
    const { log } = this.deps;
    log.debug("Entering VcVerifier.verifyLegacyBbsEnvelope().");
    if (!config.value('oid4vc.bbs2023LegacyFormat')) {
      log.warn(errorCodes.tag('STS-VC-0181') + 'an ldp_vc presentation in ' +
               'the pre-W3C bbs-2023 format was refused: this realm ' +
               'accepts only W3C bbs-2023 (oid4vc.bbs2023LegacyFormat is ' +
               'off).');
      this.vpCheck(checks, 'Format', false, 'this is the pre-W3C, ' +
        'non-standard bbs-2023 format iya-sts 1.0 used (disclosed ' +
        'statements beside a raw BBS proof, here labelled "' +
        String(envelope.cryptosuite || '').slice(0, 40) + '"). This realm ' +
        'accepts only W3C bbs-2023 (W3C Data Integrity BBS Cryptosuites ' +
        'v1.0): a reveal document with an embedded proof, derived from a ' +
        'credential issued since 1.1.0. The holder needs a new credential.');
      log.debug("Leaving VcVerifier.verifyLegacyBbsEnvelope(). Refused.");
      return null;
    }
    const proofBytes = typeof envelope.proof === 'string' ?
      bbs2023.b64uToBytes(envelope.proof) : null;
    const statements = [].concat(envelope.disclosedStatements || []);
    const indexes = [].concat(envelope.disclosedIndexes || []);
    if (!proofBytes || !statements.length ||
        statements.length !== indexes.length) {
      this.vpCheck(checks, 'Format', false,
        'expected proof, disclosedStatements and disclosedIndexes of equal ' +
        'length; got ' + statements.length + ' statement(s) and ' +
        indexes.length + ' index(es).');
      log.debug("Leaving VcVerifier.verifyLegacyBbsEnvelope(). Malformed.");
      return null;
    }
    log.warn(errorCodes.tag('STS-VC-0182') + 'an ldp_vc presentation in ' +
             'the pre-W3C bbs-2023 format (' + bbs2023.LEGACY_CRYPTOSUITE +
             ') is being read because oid4vc.bbs2023LegacyFormat is on in ' +
             'this realm.');
    this.vpCheck(checks, 'Format', true, 'the pre-W3C bbs-2023 format (' +
      bbs2023.LEGACY_CRYPTOSUITE + ', not the W3C cryptosuite), disclosing ' +
      statements.length + ' canonical statement(s); read because this ' +
      'realm has oid4vc.bbs2023LegacyFormat on.');
    const named = String((envelope.proofOptions || {}).verificationMethod ||
                         '');
    const ordered = generations.slice().sort(function (a: any,
                                                       b: any): number {
      return (named && named.indexOf(b.kid) >= 0 ? 1 : 0) -
             (named && named.indexOf(a.kid) >= 0 ? 1 : 0);
    });
    let header;
    try {
      header = await bbs2023.legacyHeaderFor(envelope.proofOptions || {});
    } catch (e) {
      log.debug("Caught in VcVerifier.verifyLegacyBbsEnvelope(): " +
                ((e && e.message) || e));
      this.vpCheck(checks, 'Proof options', false,
              'could not be canonicalized: ' + e.message);
      log.debug("Leaving VcVerifier.verifyLegacyBbsEnvelope().");
      return null;
    }
    let ok = false;
    for (let g = 0; g < ordered.length && !ok; g++) {
      ok = await bbs2023.legacyVerifyDerived(ordered[g].publicKey,
        proofBytes, header, Buffer.from(String(record.nonce), 'utf8'),
        statements, indexes);
    }
    this.vpCheck(checks, 'Derived proof', ok, ok
      ? "verifies against this issuer's BBS key over exactly the statements " +
        "disclosed, and against this request's nonce."
      : 'does not verify. Either it was not derived from a credential this ' +
        'issuer signed, the statements do not match what was proved, or it ' +
        'was derived against a different nonce.');
    if (!ok) {
      log.warn(errorCodes.tag('STS-VC-0186') + 'a pre-1.1 bbs-2023 ' +
               'envelope did not verify.');
      log.debug("Leaving VcVerifier.verifyLegacyBbsEnvelope(). Refused.");
      return null;
    }
    log.debug("Leaving VcVerifier.verifyLegacyBbsEnvelope().");
    return { statements: statements,
             numbers: indexes.map(function (i: any): number {
               return Number(i) + 1;
             }) };
  }

  // ---------------------------------------------------------------------------
  // THE KEY A CREDENTIAL'S `cnf` NAMES: its `jwk`, or — for a credential this
  // realm bound to the person's DID (#693 phase 2b) — the key its `kid`
  // names, RFC 7800 section 3.4's confirmation method, when that is a
  // did:jwk or did:key URL, both of which resolve from the identifier
  // alone. Anything else (a did:web, a bare key id) is no key: nothing here
  // fetches a holder's DID document. null for none.
  // ---------------------------------------------------------------------------
  private cnfKeyOf(cnf: any): any {
    const { log, vcDataIntegrity } = this.deps;
    log.debug("Entering VcVerifier.cnfKeyOf().");
    if (cnf && cnf.jwk) {
      log.debug("Leaving VcVerifier.cnfKeyOf(). cnf.jwk.");
      return cnf.jwk;
    }
    const kid = cnf && typeof cnf.kid === 'string' ? cnf.kid : '';
    // A did:web THIS REALM PUBLISHES FOR A PERSON (#1291), as a credential
    // bound to one names it: `<did>?versionId=<n>#<key>`, resolved from the
    // realm's own history, never by a fetch. The version is required — a
    // DID URL without one says nothing durable about the key — and a
    // deactivated DID names no key.
    if (/^did:web:[^?#]+\?versionId=[1-9][0-9]*#.+$/.test(kid)) {
      const hosted = this.deps.hostedKey(kid);
      log.debug("Leaving VcVerifier.cnfKeyOf(). A published DID's version: " +
                (hosted && hosted.jwk ? 'resolved' : 'no key') + ".");
      return hosted && hosted.jwk ? hosted.jwk : null;
    }
    if (!/^did:(jwk|key):[^#]+#.+$/.test(kid)) {
      log.debug("Leaving VcVerifier.cnfKeyOf(). No key.");
      return null;
    }
    try {
      const jwk = vcDataIntegrity.resolveVerificationMethod(kid).jwk;
      log.debug("Leaving VcVerifier.cnfKeyOf(). cnf.kid.");
      return jwk;
    } catch (e) {
      log.debug("Caught in VcVerifier.cnfKeyOf(): " +
                ((e && e.message) || e));
      log.debug("Leaving VcVerifier.cnfKeyOf(). Unresolvable.");
      return null;
    }
  }

  // ---------------------------------------------------------------------------
  // THE FACTS AN ldp_vc's DISCLOSED STATEMENTS STATE ABOUT THE CREDENTIAL:
  // its subject (a did:jwk), issuer, validity window and status entries.
  // Canonical N-Quads, one statement per line; the credential itself is a
  // blank node, and a `credentialStatus` entry is the node its `id` names.
  // Nothing here is trusted until the derived proof over exactly these lines
  // has verified, which the caller asks first.
  // ---------------------------------------------------------------------------
  private ldpFacts(statements: string[]): any {
    const { log } = this.deps;
    log.debug("Entering VcVerifier.ldpFacts().");
    const out: any = { subject: '', issuer: '', validFrom: '',
                       validUntil: '', credentialStatus: [] };
    const nodes: Record<string, any> = {};
    const term = /^(<[^>]*>|_:\S+)\s+<([^>]*)>\s+(<[^>]*>|_:\S+|"(?:[^"\\]|\\.)*"(?:\^\^<[^>]*>|@[A-Za-z-]+)?)/;
    const value = function (raw: string): string {
      log.debug("Entering value().");
      if (raw.charAt(0) === '<') {
        log.debug("Leaving value(). An IRI.");
        return raw.slice(1, -1);
      }
      if (raw.charAt(0) === '"') {
        log.debug("Leaving value(). A literal.");
        return JSON.parse(raw.slice(0, raw.lastIndexOf('"') + 1));
      }
      log.debug("Leaving value(). A blank node.");
      return raw;
    };
    statements.forEach(function (line) {
      const m = term.exec(String(line).trim());
      if (!m) {
        return;
      }
      const s = value(m[1]);
      const p = m[2];
      const o = value(m[3]);
      if (p === CRED + 'credentialSubject' && /^did:(jwk|key):/.test(o)) {
        out.subject = o;
      } else if (p === CRED + 'issuer') {
        out.issuer = o;
      } else if (p === CRED + 'validFrom') {
        out.validFrom = o;
      } else if (p === CRED + 'validUntil') {
        out.validUntil = o;
      } else if (p.indexOf(STATUS_NS) === 0 ||
                 (p === 'http://www.w3.org/1999/02/22-rdf-syntax-ns#type' &&
                  o === STATUS_NS + 'BitstringStatusListEntry')) {
        const node = nodes[s] || (nodes[s] = { id: s });
        if (p.indexOf(STATUS_NS) === 0) {
          node[p.slice(STATUS_NS.length)] = o;
        } else {
          node.type = 'BitstringStatusListEntry';
        }
      }
    });
    Object.keys(nodes).forEach(function (id) {
      const n = nodes[id];
      if (n.type && n.statusListIndex !== undefined) {
        out.credentialStatus.push({
          id: n.id, type: 'BitstringStatusListEntry',
          statusPurpose: n.statusPurpose,
          statusListIndex: String(n.statusListIndex),
          statusListCredential: n.statusListCredential });
      }
    });
    log.debug("Leaving VcVerifier.ldpFacts(). subject=" +
              (out.subject ? 'yes' : 'no') + ", status entries " +
              out.credentialStatus.length + ".");
    return out;
  }

  // A W3C Verifiable Presentation secured as a JWT, carrying a jwt_vc_json
  // credential (OID4VP with format jwt_vc_json).
  //
  // The checks are the same QUESTIONS the SD-JWT path asks, answered against a
  // different artefact — which is the point of running both formats through
  // this workflow:
  //
  //   who signed the credential          the issuer's key, as before
  //   is it still valid                  nbf/exp, as before
  //   is the holder the one it was bound to
  //                                      here the VP JWT's signature against
  //                                      the credential's cnf.jwk, where an
  //                                      SD-JWT uses a Key Binding JWT
  //   is this presentation fresh and for us
  //                                      nonce and aud, as before — but they
  //                                      are claims of the VP JWT, not of a
  //                                      KB-JWT
  //   what was disclosed everything in credentialSubject, because
  //                                      this format cannot withhold anything
  //
  // There is deliberately no sd_hash equivalent: an SD-JWT's KB-JWT commits to
  // the exact bytes presented because a presentation can be a SUBSET. A VP JWT
  // signs over the whole credential it embeds, so the commitment is the
  // signature.
  //
  // **FRESHNESS AND THE AUDIENCE FORM (#38's follow-ups).** The VP JWT's
  // `iat` is held to `oid4vp.kbMaxAgeS`, as a Key Binding JWT's is — without
  // it a VP made for this nonce could be kept and replayed for as long as the
  // transaction lives, and a sign-in is exactly where that matters. `aud` is
  // the Client Identifier, or `origin:<origin>` over the Digital Credentials
  // API (OpenID4VP B.1.3.1.5), and may be a string or an array holding it
  // (RFC 7519 section 4.1.3). The signature checks — the credential's and
  // the presentation's — are asynchronous, so a post-quantum issuer or
  // holder key is verified on libuv's thread pool like any other.
  private async verifyVpJwt(presentation: any, record: any, ctx?: any) {
    const { log, logArtifact, jsonFromB64u, nowSec, stsCrypto } = this.deps;
    log.debug("Entering VcVerifier.verifyVpJwt().");
    const context = ctx || {};
    const expectedAud = String(context.aud || record.clientId);
    // Named as the source check in tests/revocation_status.js reads it.
    const verifyIssuerSignatureAsync =
        this.verifyIssuerSignatureAsync.bind(this);
    // By its digest (#614): the VP JWT carries the credential, and the log
    // is not a place to keep one. What each check found is on the verdict.
    logArtifact('OID4VP Verifiable Presentation (jwt_vc_json)', 'as received',
                { presentationDigest:
                    VcVerifier.presentationDigestOf(presentation) });
    const checks = [];
    const result: any = { ok: false, checks: checks, claims: {}, disclosed: [],
                     vct: '', sub: '',
                     extraDisclosed: [] };

    // The tilde test comes FIRST, and it has to. An SD-JWT Combined
    // Serialization is <JWT>~<Disclosure>*~ — splitting THAT on "." also yields
    // three parts, because the tildes hang off the end of the signature
    // segment. So a part-count check alone lets an SD-JWT through to be
    // reported as an undecodable JWT, which names the wrong problem: the wallet
    // answered in the wrong FORMAT, and that is what it needs to be told.
    const raw = String(presentation || '');
    if (raw.indexOf('~') >= 0) {
      this.vpCheck(checks, 'Format', false,
        'this is an SD-JWT Combined Serialization (it contains "~"), but ' +
        'this request asked for jwt_vc_json, whose presentation is a ' +
        'Verifiable Presentation JWT.');
      log.debug("Leaving VcVerifier.verifyVpJwt(). An SD-JWT answered a " +
                "jwt_vc_json query.");
      return result;
    }
    const vpParts = raw.split('.');
    if (vpParts.length !== 3) {
      this.vpCheck(checks, 'Format', false,
        'a jwt_vc_json presentation is a Verifiable Presentation JWT (three ' +
        'parts); this has ' +
        vpParts.length + ' part(s).');
      log.debug("Leaving VcVerifier.verifyVpJwt(). Not a JWS.");
      return result;
    }
    let vpHeader: any = {}, vpPayload: any = {};
    try {
      vpHeader = jsonFromB64u(vpParts[0]);
      vpPayload = jsonFromB64u(vpParts[1]);
    } catch (e) {
      log.debug("Caught in VcVerifier.verifyVpJwt(): " +
                ((e && e.message) || e));
      this.vpCheck(checks, 'Format', false,
              'the presentation JWT cannot be decoded: ' + e.message);
      log.debug("Leaving VcVerifier.verifyVpJwt().");
      return result;
    }
    const vp = vpPayload.vp || {};
    const embedded = [].concat(vp.verifiableCredential || []);
    if (!embedded.length || typeof embedded[0] !== 'string') {
      this.vpCheck(checks, 'Format', false,
        'the vp claim carries no verifiableCredential; a jwt_vc_json ' +
        'presentation embeds the credential JWT there.');
      log.debug("Leaving VcVerifier.verifyVpJwt(). No credential inside.");
      return result;
    }
    this.vpCheck(checks, 'Format', true,
      'Verifiable Presentation JWT carrying ' + embedded.length + ' ' +
      'credential(s); no Disclosures, because jwt_vc_json has no selective ' +
      'disclosure.');

    // --- the credential inside -----------------------------------------------
    const vcJwt = embedded[0];
    let vcHeader: any = {}, vcPayload: any = {};
    try {
      vcHeader = jsonFromB64u(vcJwt.split('.')[0]);
      vcPayload = jsonFromB64u(vcJwt.split('.')[1]);
    } catch (e) {
      log.debug("Caught in VcVerifier.verifyVpJwt(): " +
                ((e && e.message) || e));
      this.vpCheck(checks, 'Credential', false, 'the embedded credential ' +
                   'cannot be ' +
                                           'decoded: ' + e.message);
      log.debug("Leaving VcVerifier.verifyVpJwt().");
      return result;
    }
    const vc = vcPayload.vc || {};
    const subject = vc.credentialSubject || {};
    result.sub = VcVerifier.claimText(vcPayload.sub || subject.id);

    let issuerSignatureOk = false;
    try {
      // Applies `oauth2.clockSkewS` since 2026-08-27. This was the third of the
      // four verifications of our own tokens that had drifted away from the
      // rule `oauth-oidc/oauth2.ts` states — and here the effect was sharpest,
      // because a credential presented at the very edge of its validity window
      // was reported to a person as a FAILED ISSUER SIGNATURE, which is the one
      // verdict on this page that reads like an attack rather than like a
      // clock.
      result.issuerCertificatePem =
        (await verifyIssuerSignatureAsync(vcJwt)).certificatePem;
      issuerSignatureOk = true;
    } catch (e) {
      log.debug("Caught in VcVerifier.verifyVpJwt(): " +
                ((e && e.message) || e));
      this.vpCheck(checks, 'Issuer signature', false, 'does not verify: ' +
                   e.message);
    }
    if (issuerSignatureOk) {
      this.vpCheck(checks, 'Issuer signature', true, "verifies against the " +
                   "issuer's key " +
                                                "(alg " + vcHeader.alg + ').');
    }
    const now = nowSec();
    this.vpCheck(checks, 'Validity window',
      (!vcPayload.exp || vcPayload.exp > now) && (!vcPayload.nbf ||
                                                  vcPayload.nbf <= now),
      'nbf ' + (vcPayload.nbf || '—') + ', exp ' + (vcPayload.exp || '—') +
          ', ' +
          'now ' + now + '.');

    const types = [].concat(vc.type || []);
    const wantedTypes = VCI_JWT_TYPES;
    const typesOk = wantedTypes.every((t) => {
      return types.indexOf(t) >= 0;
    });
    this.vpCheck(checks, 'Credential type', typesOk,
      'type is [' + types.join(', ') + ']; this Verifier asked for [' +
      wantedTypes.join(', ') + '].');

    // --- holder binding: the VP JWT is signed by the key the credential names
    const cnfJwk = this.cnfKeyOf(vcPayload.cnf);
    // Kept for status, the register and a sign-in.
    result.credentialJwt = vcJwt;
    result.credentialClaims = vcPayload;
    result.holderJwk = cnfJwk || null;
    if (!cnfJwk) {
      this.vpCheck(checks, 'Holder binding', false,
        'the credential carries no cnf.jwk (nor a cnf.kid naming a did:jwk ' +
        'or did:key), so nothing says which key may ' +
        'present it.');
    } else {
      let holderOk = false;
      try {
        // The one verifier in common/crypto.js. What was here chose the digest
        // by testing `alg === 'RS256'` and passed a NULL hash for everything
        // else — right for Ed25519 by accident and wrong for every ECDSA
        // algorithm, which is most of what a wallet signs with.
        //
        // Asymmetric only: the credential names the holder's key in `cnf.jwk`
        // and the presentation has to be signed by the matching private one. A
        // MAC there would mean the verifier held the holder's secret.
        // Not an algorithm the wallet compatibility mode turns off (#657).
        const compat = VcAlgorithms.acceptanceRefusal(
          VcAlgorithms.algOf(raw), 'the presentation');
        if (compat) {
          throw compat;
        }
        await stsCrypto.verifyCompactJwsAsync(raw, cnfJwk,
          { algorithms: ALL_ALGS });
        holderOk = true;
      } catch (e) {
        log.debug("Caught in VcVerifier.verifyVpJwt(): " +
                  ((e && e.message) || e));
        this.vpCheck(checks, 'Holder binding', false, 'the presentation ' +
                     'signature could not be ' +
                                                 'checked: ' + e.message);
      }
      if (holderOk) {
        this.vpCheck(checks, 'Holder binding', true,
          'the presentation JWT is signed by the key the credential is bound ' +
          'to (cnf, alg ' +
          vpHeader.alg + ').');
      } else {
        this.vpCheck(checks, 'Holder binding', false,
          'the presentation JWT is NOT signed by the key the credential is ' +
          'bound to (cnf).');
      }
    }

    // --- freshness and audience ----------------------------------------------
    this.vpCheck(checks, 'Nonce', vpPayload.nonce === record.nonce,
      'nonce is "' + (vpPayload.nonce || '—') + '"; this request used "' +
      record.nonce + '".');
    const auds = [].concat(vpPayload.aud === undefined ? [] :
                           vpPayload.aud).map(String);
    this.vpCheck(checks, 'Audience', auds.indexOf(expectedAud) >= 0,
      'aud is "' + auds.join(', ') + '"; this Verifier is "' + expectedAud +
      '".');
    this.vpCheck(checks, 'Freshness',
      !!vpPayload.iat &&
          Math.abs(now - Number(vpPayload.iat)) <= this.vpKbMaxAgeS() &&
          (!vpPayload.exp || Number(vpPayload.exp) > now) &&
          (!vpPayload.nbf || Number(vpPayload.nbf) <= now),
      'iat is ' + (vpPayload.iat || 'absent') + (vpPayload.iat ? ' (' +
      (now - Number(vpPayload.iat)) + 's ago)' : '') + '; at most ' +
      this.vpKbMaxAgeS() + 's is accepted.');

    // --- what arrived --------------------------------------------------------
    // Everything in credentialSubject came, because this format cannot send
    // less. `id` is the subject identifier rather than a claim, so it is not
    // counted.
    const present = Object.keys(subject)
                          .filter((k) => { return k !== 'id'; });
    present.forEach((name) => { result.claims[name] = subject[name]; });
    result.disclosed = present;
    // What THIS request asked for, not what the console is configured to ask
    // for now: see buildVpRequest(), where the list is frozen onto the
    // transaction.
    const requested = [].concat(context.requested || record.requested || []);
    const missing = requested.filter((name) => {
      return present.indexOf(name) < 0;
    });
    // Over-disclosure is measured against what was ASKED FOR, so a request that
    // named no claims has none of it: an absent DCQL claims member asks for the
    // whole credential, and reporting every claim in it as "more than we asked
    // for" would contradict the request in the same sentence.
    result.extraDisclosed = requested.length
      ? present.filter((name) => { return requested.indexOf(name) < 0; })
      : [];
    this.vpCheck(checks, 'Requested claims', missing.length === 0,
      missing.length
        ? 'missing: ' + missing.join(', ') + '.'
        : (requested.length
            ? 'all ' + requested.length + ' requested claim(s) arrived'
            : 'this request named no claims at all, so the whole credential ' +
              'was asked for') +
          (result.extraDisclosed.length
            ? ', along with ' + result.extraDisclosed.length + ' this ' +
                'Verifier did not ask for (' +
              result.extraDisclosed.join(', ') + ') — jwt_vc_json cannot ' +
                                                 'withhold them.'
            : '.'));

    result.ok = checks.every((c) => { return c.ok; });
    log.debug("Leaving VcVerifier.verifyVpJwt(). " +
              (result.ok ? "accepted" : "REFUSED") +
              ", " +
              checks.filter((c) => { return !c.ok; }).length + " failed " +
                  "check(s).");
    return result;
  }

  //
  // `ctx.aud` is the audience this answer must name (`origin:<origin>` over
  // the Digital Credentials API), and `ctx.requested` the claims this query
  // asked for. Asynchronous since #38's follow-ups, for verifyVpJwt()'s
  // reason: a post-quantum issuer or holder key is checked in the pool.
  /**
   * Verifies one presentation in its format against a transaction.
   *
   * @param presentation - the presentation
   * @param record - the transaction
   * @param ctx - `aud`, the audience the answer must name, and `requested`, the
   *   claims asked for
   * @returns `{ ok, checks, claims, disclosed, ... }`
   */
  async verifyPresentation(presentation: any, record: any, ctx?: any) {
    const { log, logArtifact, b64u, b64uDecode, jsonFromB64u, nowSec,
            errorCodes, vpConfig, stsCrypto } = this.deps;
    log.debug("Entering VcVerifier.verifyPresentation().");
    const context = ctx || {};
    const expectedAud = String(context.aud || record.clientId);
    // Named as the source check in tests/revocation_status.js reads it.
    const verifyIssuerSignatureAsync =
        this.verifyIssuerSignatureAsync.bind(this);
    // By its digest and its shape (#614), never the SD-JWT: its disclosures
    // and Key Binding JWT are a presentation somebody could make again. The
    // KB-JWT's decoded header and payload are logged below.
    logArtifact('OID4VP Verifiable Presentation', 'as received',
                { presentationDigest:
                    VcVerifier.presentationDigestOf(presentation),
                  parts: String(presentation || '').split('~').length });
    const checks = [];
    const result: any = { ok: false, checks: checks, claims: {}, disclosed: [],
                     vct: '', sub: '' };
    const parts = String(presentation || '').split('~');
    if (parts.length < 2) {
      this.vpCheck(checks, 'Format', false,
        'a presentation is <Issuer-signed JWT>~<Disclosure>*~<KB-JWT>; this ' +
        'has ' + parts.length + ' part(s).');
      log.debug("Leaving VcVerifier.verifyPresentation(). Not a Combined " +
                "Serialization.");
      return result;
    }
    const issuerJwt = parts[0];
    const kbJwt = parts[parts.length - 1];
    const disclosures = parts.slice(1, parts.length - 1)
                             .filter((d) => { return d !== ''; });
    this.vpCheck(checks, 'Format', true,
      'SD-JWT+KB with ' + disclosures.length + ' Disclosure(s) and a Key ' +
                                               'Binding JWT.');

    // --- the issuer-signed JWT -----------------------------------------------
    let header: any = {};
    let payload: any = {};
    try {
      header = jsonFromB64u(issuerJwt.split('.')[0]);
      payload = jsonFromB64u(issuerJwt.split('.')[1]);
    } catch (e) {
      log.debug("Caught in VcVerifier.verifyPresentation(): " +
                ((e && e.message) || e));
      this.vpCheck(checks, 'Issuer-signed JWT', false,
              'cannot be decoded: ' + e.message);
      log.debug("Leaving VcVerifier.verifyPresentation(). Undecodable " +
                "credential.");
      return result;
    }
    // Copied ahead of the signature check, and the verdict keeps them either
    // way: anyone holding the request's `state` writes these (#1353).
    result.vct = VcVerifier.claimText(payload.vct);
    result.sub = VcVerifier.claimText(payload.sub);
    result.credentialJwt = issuerJwt;
    result.credentialClaims = payload;
    this.vpCheck(checks, 'Media type (typ)',
      ['dc+sd-jwt', 'vc+sd-jwt'].indexOf(String(header.typ)) >= 0,
      'typ is "' + header.typ + '".');
    let issuerSignatureOk = false;
    try {
      // The fourth. Same change, same reason as the note above.
      result.issuerCertificatePem =
        (await verifyIssuerSignatureAsync(issuerJwt)).certificatePem;
      issuerSignatureOk = true;
    } catch (e) {
      log.debug("Caught in VcVerifier.verifyPresentation(): " +
                ((e && e.message) || e));
      // Not signed by us — or expired, which jsonwebtoken reports here too.
      // Both are reasons to refuse, and the message says which.
      this.vpCheck(checks, 'Issuer signature', false, 'does not verify: ' +
                   e.message);
    }
    if (issuerSignatureOk) {
      this.vpCheck(checks, 'Issuer signature', true, 'verifies against the ' +
                                                'issuer\'s key (alg ' +
        header.alg + ').');
    }
    const now = nowSec();
    this.vpCheck(checks, 'Validity window',
      (!payload.exp || payload.exp > now) &&
          (!payload.nbf || payload.nbf <= now),
      'nbf ' + (payload.nbf || '—') + ', exp ' + (payload.exp || '—') + ', ' +
      'now ' +
      now + '.');
    // A sign-in pins the type on its transaction (see buildVpRequest());
    // everything else reads the setting, as it always did.
    const expectedVct = record.expectedVct || vpConfig.expectedVct();
    this.vpCheck(checks, 'Credential type (vct)',
      payload.vct === expectedVct,
      'vct is "' + payload.vct + '"; this Verifier asked for "' +
      expectedVct + '"' + (record.expectedVct ?
        ' (this issuer\'s own type, which a sign-in always asks for).' :
        ' (oid4vp.expectedVct).'));

    // --- the Disclosures presented -------------------------------------------
    // Every one must hash to a digest the issuer signed. This is the check that
    // catches a Disclosure invented by whoever is presenting.
    const sdAlg = payload._sd_alg || 'sha-256';
    const nodeAlg = { 'sha-256': 'sha256', 'sha-384': 'sha384',
                      'sha-512': 'sha512' }[String(sdAlg).toLowerCase()];
    const signedDigests = [];
    (function collect(node) {
      log.debug("Entering collect().");
      if (!node || typeof node !== 'object') {
        log.debug("Leaving collect().");
        return;
      }
      if (Array.isArray(node)) {
        node.forEach((item) => {
          if (item && typeof item === 'object' &&
              typeof item['...'] === 'string') signedDigests.push(item['...']);
          else collect(item);
        });
        log.debug("Leaving collect().");
        return;
      }
      Object.keys(node).forEach((k) => {
        if (k === '_sd' &&
            Array.isArray(node[k])) node[k].forEach(
                (d) => { signedDigests.push(d); });
        else if (typeof node[k] === 'object') collect(node[k]);
      });
      log.debug("Leaving collect().");
    })(payload);

    let unmatched = 0;
    disclosures.forEach((encoded) => {
      let arr = null;
      try {
        arr = JSON.parse(b64uDecode(encoded).toString('utf8'));
      } catch (e) {
        log.debug("Caught in VcVerifier.verifyPresentation(): " +
                  ((e && e.message) || e));
        unmatched++;
        log.error(errorCodes.tag('STS-VC-0039') +
                  'a presented Disclosure is not base64url JSON: ' + e.message);
        return;
      }
      const digest = nodeAlg ?
                     b64u(stsCrypto.digest(nodeAlg,
                                           Buffer.from(encoded, 'ascii'))) :
                     '';
      if (signedDigests.indexOf(digest) === -1) {
        unmatched++;
        log.error(errorCodes.tag('STS-VC-0040') +
                  'a presented Disclosure hashes to a digest the issuer ' +
                  'never ' +
                  'signed: ' + digest);
        return;
      }
      if (Array.isArray(arr) && arr.length === 3 &&
          typeof arr[1] === 'string') {
        result.claims[arr[1]] = arr[2];
        result.disclosed.push(arr[1]);
      }
    });
    this.vpCheck(checks, 'Disclosure digests', unmatched === 0,
      unmatched === 0
        ? 'all ' + disclosures.length + ' presented Disclosure(s) hash to a ' +
                                        'digest in _sd.'
        : unmatched + ' presented Disclosure(s) were not signed by the ' +
            'issuer.');

    // The always-visible claims are part of what was presented too.
    Object.keys(payload).forEach((k) => {
      if (['_sd', '_sd_alg', 'cnf'].indexOf(k) >= 0) return;
      if (!(k in result.claims)) result.claims[k] = payload[k];
    });

    // AN AGENT'S OR A DELEGATION'S CREDENTIAL (#3028) is worth what this
    // realm's register says now, asked only once the issuer's signature has
    // verified. A yes grants nothing. Any other type adds no check.
    const issuerSigned = checks.some(function (one) {
      return one.name === 'Issuer signature' && one.ok === true;
    });
    const stored = issuerSigned ? this.deps.vcAgent.presented(payload) : null;
    if (stored) {
      this.vpCheck(checks, 'Stored relationship', stored.ok, stored.sentence);
    }

    // --- the Key Binding JWT -------------------------------------------------
    let kbHeader: any = {};
    let kbPayload: any = {};
    let kbReadable = false;
    try {
      kbHeader = jsonFromB64u(kbJwt.split('.')[0]);
      kbPayload = jsonFromB64u(kbJwt.split('.')[1]);
      kbReadable = kbJwt.split('.').length === 3;
    } catch (e) {
      log.debug("Caught in VcVerifier.verifyPresentation(): " +
                ((e && e.message) || e));
      kbReadable = false;
    }
    if (!kbReadable) {
      this.vpCheck(checks, 'Key Binding JWT', false,
        'the last element is not a readable three-part JWS, so the ' +
        'presentation has no holder proof at all.');
      result.ok = checks.every((c) => { return c.ok; });
      log.debug("Leaving VcVerifier.verifyPresentation(). No usable KB-JWT.");
      return result;
    }
    logArtifact('OID4VP Key Binding JWT', 'as received',
                { header: kbHeader, payload: kbPayload });
    this.vpCheck(checks, 'KB-JWT media type', String(kbHeader.typ) === 'kb+jwt',
      'typ is "' + kbHeader.typ + '"; RFC 9901 section 4.3 requires kb+jwt.');
    this.vpCheck(checks, 'KB-JWT algorithm',
                 !!kbHeader.alg && kbHeader.alg !== 'none',
      'alg is ' + kbHeader.alg + '.');
    this.vpCheck(checks, 'KB-JWT nonce', kbPayload.nonce === record.nonce,
      kbPayload.nonce === record.nonce
        ? 'matches the nonce in this Authorization Request.'
        : 'is "' + kbPayload.nonce + '", but this request\'s nonce is "' +
          record.nonce +
          '" — a presentation made for another request, or replayed.');
    this.vpCheck(checks, 'KB-JWT audience', kbPayload.aud === expectedAud,
      kbPayload.aud === expectedAud
        ? 'is ' + (context.aud ? 'this origin, as the Digital Credentials ' +
                                 'API requires' :
                                 'this Verifier\'s Client Identifier') + '.'
        : 'is "' + kbPayload.aud + '", not "' + expectedAud + '" — this ' +
            'presentation was made for someone else.');
    this.vpCheck(checks, 'KB-JWT freshness',
      !!kbPayload.iat &&
          Math.abs(now - Number(kbPayload.iat)) <= this.vpKbMaxAgeS(),
      'iat is ' + kbPayload.iat + ' (' +
      (kbPayload.iat ? (now - Number(kbPayload.iat)) + 's ' +
          'ago' : 'absent') +
      '); at most ' + this.vpKbMaxAgeS() + 's is accepted.');

    // sd_hash ties the KB-JWT to exactly these bytes: the issuer-signed JWT and
    // the Disclosures presented, each followed by a tilde.
    const withoutKb = parts.slice(0, parts.length - 1).join('~') + '~';
    const expectedSdHash = this.sdHashOf(withoutKb, sdAlg);
    this.vpCheck(checks, 'KB-JWT sd_hash',
      !!expectedSdHash && kbPayload.sd_hash === expectedSdHash,
      kbPayload.sd_hash === expectedSdHash
        ? 'is the hash of exactly the bytes presented, so no Disclosure was ' +
          'added or removed after it was signed.'
        : 'is "' + kbPayload.sd_hash + '" but these bytes hash to "' +
          expectedSdHash +
          '" — the presentation was altered after the holder signed it.');

    // The signature must verify against the key the CREDENTIAL names, not one
    // the presenter chose: that is what key binding means.
    const cnfJwk = this.cnfKeyOf(payload.cnf);
    // Kept on the result for a sign-in, which compares it with the key the
    // credential was issued to (`signInOutcome()`).
    result.holderJwk = cnfJwk;
    if (!cnfJwk) {
      this.vpCheck(checks, 'KB-JWT signature', false,
        'the credential carries no cnf.jwk (nor a cnf.kid naming a did:jwk ' +
        'or did:key), so there is no key this ' +
        'presentation could be bound to.');
    } else {
      try {
        // THE HOLDER'S KEY AS ITS JWK, not a node KeyObject: an AKP
        // (post-quantum) key has no KeyObject here, and the shared verifier
        // reads either.
        // NOT one of our tokens — the key is the HOLDER'S, so the algorithm
        // list is theirs and is named explicitly rather than taking the RS256
        // default. The clock allowance is still ours to grant, and it comes
        // from the shared verifier for the same reason it does everywhere else.
        //
        // THE LIST WAS FOUR ALGORITHMS AND THE ISSUER BINDS TO MORE
        // (2026-09-12, every mode). The issuer accepts a proof of possession in
        // every asymmetric algorithm `proof_signing_alg_values_supported`
        // advertises, so a wallet holding an EdDSA, ES512, ES256K, RS384 or
        // PS512 key was issued a credential bound to it and then refused at
        // presentation for signing with the very key the credential names. It
        // is every asymmetric non-post-quantum algorithm now — the post-quantum
        // ones have no JWK `cnf` a node KeyObject can be built from, and this
        // check is synchronous.
        // Not an algorithm the wallet compatibility mode turns off (#657).
        const compat = VcAlgorithms.acceptanceRefusal(
          VcAlgorithms.algOf(kbJwt), 'the KB-JWT');
        if (compat) {
          throw compat;
        }
        await stsCrypto.verifyCompactJwsAsync(kbJwt, cnfJwk,
                                              { algorithms: ALL_ALGS });
        this.vpCheck(checks, 'KB-JWT signature', true,
          'verifies against the cnf key in the credential (' + cnfJwk.kty +
              ' ' +
          (cnfJwk.crv || '') + ').');
      } catch (e) {
        log.debug("Caught in VcVerifier.verifyPresentation(): " +
                  ((e && e.message) || e));
        this.vpCheck(checks, 'KB-JWT signature', false,
          'does NOT verify against the cnf key in the credential: ' +
              e.message);
      }
    }

    // --- did we get what we asked for? ---------------------------------------
    // What THIS request asked for; see buildVpRequest() for why it is the
    // transaction's list and not the one the console holds at this moment.
    const requested = [].concat(context.requested || record.requested || []);
    const missing =
        requested.filter((name) => { return !(name in result.claims); });
    this.vpCheck(checks, 'Requested claims', missing.length === 0,
      missing.length === 0
        ? (requested.length
            ? 'every claim the DCQL query asked for is present (' +
              requested.join(', ') + ').'
            : 'this request named no claims at all, so there was nothing to ' +
                'be ' +
              'missing — an absent DCQL claims member asks for the whole ' +
              'credential.')
        : 'missing: ' + missing.join(', ') + '.');
    // Not a failure — the holder may disclose more than was asked — but worth
    // saying, because over-disclosure is the thing SD-JWT VC exists to prevent.
    // Nothing is "extra" when nothing was asked for; see the same note in
    // verifyVpJwt() for why that is not the same as counting everything.
    const extra = requested.length
      ? result.disclosed.filter((name) => {
        return requested.indexOf(name) === -1;
      })
      : [];
    result.extraDisclosed = extra;

    result.ok = checks.every((c) => { return c.ok; });
    log.debug("Leaving VcVerifier.verifyPresentation(). ok=" + result.ok +
              ", " +
        checks.length + " check(s), " +
              result.disclosed.length + " disclosed claim(s), " + extra.length +
        " more than asked for.");
    return result;
  }

  // Where a wallet sends the End-User once this Verifier has answered: the
  // page the verification's starter named (#594, `completionUriFor()`), or
  // nothing — '' — when it named none; or, for a sign-in, back to the page
  // the browser that started it is waiting on, carrying the `response_code`
  // when there is one. The path is the one the sign-in module put on the
  // transaction; this module does not know it.
  private afterResponseUri(req: any, record: any, responseCode: string) {
    const { log, baseUrlOf } = this.deps;
    log.debug("Entering VcVerifier.afterResponseUri().");
    const base = baseUrlOf(req);
    if (!record.signIn || !record.signIn.completePath) {
      log.debug("Leaving VcVerifier.afterResponseUri(). The starter's: " +
                (record.completionUri ? 'named' : 'none'));
      return String(record.completionUri || '');
    }
    log.debug("Leaving VcVerifier.afterResponseUri(). A sign-in.");
    const path = String(record.signIn.completePath);
    // THE STEP'S ID STAYS OUT OF THE ADDRESS IN PRODUCT (#1487): the wait page
    // reads these from the fragment, and a wallet follows the address whole.
    const cut = path.indexOf('?');
    const page = cut < 0 ? path : path.slice(0, cut);
    const asked = cut < 0 ? '' : path.slice(cut + 1) + '&';
    const carried = asked + 'authn=' +
      encodeURIComponent(record.signIn.authnId) +
      '&state=' + encodeURIComponent(record.state) +
      (responseCode ? '&response_code=' + encodeURIComponent(responseCode) : '');
    return base + page +
      (require('../common/mode').hidesStepIds() ? '#' : '?') + carried;
  }

  // ---------------------------------------------------------------------------
  // WHOM A VERIFIED PRESENTATION SIGNS IN, IF ANYBODY (2026-09-17, #38).
  //
  // Asked of every presentation made against a SIGN-IN transaction, after the
  // verification above and whatever it concluded. The answer is a verdict of
  // its own, `{ ok, username, subject, amr, acr, reason, errorCode }`, and it
  // is kept APART from the presentation's verdict on purpose: "this
  // presentation verified" and "this presentation signs somebody in" are two
  // claims, and a foreign issuer's credential is the ordinary case where the
  // first is true and the second is not. The page the browser is waiting on
  // prints both.
  //
  // The conditions, in the order they are asked, each with the code the page
  // is marked with when it is the one that fails:
  //
  //   1. the presentation VERIFIED — every check above, which already covers
  //      the Key Binding JWT against the credential's `cnf` key, this
  //      request's nonce and this Verifier's audience, freshness, `sd_hash`,
  //      the validity window and this issuer's `vct` (STS-VC-0061);
  //   2. THIS REALM'S KEY signed it, not a certificate in
  //      `oid4vp.trustedIssuerCertificates`: a partner's credential may
  //      verify at the bar door, and a partner does not get to say who is
  //      signed in here (STS-VC-0058);
  //   3. THIS REALM'S REGISTER holds it — issued here, on an access token this
  //      realm verified, for a person (`vc_issued.ts`). A credential another
  //      realm issued fails 1 or 2 before it gets here, and would not be in
  //      this realm's partition if it did not (STS-VC-0059);
  //   4. what the register says AGREES with the credential: the same subject
  //      and the same holder key. Neither can differ for a credential this
  //      issuer signed, and both are compared anyway, because the register is
  //      keyed by a digest and a sign-in is the one place a mismatch would be
  //      somebody else's session (STS-VC-0066);
  //   5. the subject STILL NAMES AN ENTRY, and that entry's subject is still
  //      this one — so a deleted person, or a name re-created under a new
  //      `entryUUID`, is nobody (STS-VC-0060).
  //
  // What it does not ask is whether the person is ALLOWED a session. That is
  // the issuance policy's question, and `startSession()` asks it for every
  // door (STS-VC-0064 on the page when it refuses). The directory has no
  // "disabled" flag for it to consult beyond that — until 2026-09-17, when
  // one arrived: `startSession()` refuses a disabled account
  // (`common/account_state.ts`), so this door does too.
  //
  // **`amr` IS `["pop"]` AND `acr` IS `"1"`.** RFC 8176's `pop` is "proof of
  // possession of a key" where it is unspecified whether the key is hardware-
  // or software-secured — which is exactly what is known here: the Key
  // Binding JWT proves the key, and a JWK says nothing about where the key
  // lives. `hwk` or `swk` would be this service claiming knowledge it does not
  // have — UNLESS the issuer verified a key attestation when it issued the
  // credential, which `assuranceOf()` below reads off the register: hardware
  // storage adds `hwk`, and user authentication attested as well makes `mfa`.
  // Nothing the presentation says about itself is believed.
  // `user` is not appropriate either: nothing about a presentation proves the
  // holder was present or tested, only that their wallet signed. It is ONE
  // factor, rated as every other one factor here is rated (`"1"`); two are
  // never claimed, which is also why the mechanism is withheld from a request
  // that demanded two (`authn.ts`, `walletOptionHtml()`).
  // ---------------------------------------------------------------------------
  /**
   * Returns whom a verified presentation signs in: the entry a credential this
   * realm issued was issued for, from the issued register, with the assurance
   * the issuance recorded.
   *
   * @param verified - the verification result
   * @param answer - the answer it came in
   * @returns `{ ok, errorCode, reason, username, ... }`
   */
  signInOutcome(verified: any, answer?: any) {
    const { log, vcIssued, nameForSubject, subjectForName,
            stsCrypto } = this.deps;
    log.debug("Entering VcVerifier.signInOutcome().");
    // `reason` is a catalog sentence (#2006), English to every text reader;
    // `reasonMessage` keeps its key, because the outcome is put in the
    // transaction store, which keeps only the English.
    const refuse = (errorCode: string, reason: string | Sentence): any => {
      log.debug("Leaving VcVerifier.signInOutcome(). " + errorCode);
      return { ok: false, errorCode: errorCode, reason: reason,
               reasonMessage: Sentence.stored(reason), username: '',
               subject: '' };
    };
    // A STATUS REFUSAL IS THE ONE FAILURE THAT GOES ON (#38's follow-ups).
    // `statusCheck()` runs only after everything else verified, so a
    // presentation that failed only there is one this door can still say
    // something USEFUL about: where the register knows the credential was
    // disowned — a global sign-out, an administrator's revocation, a
    // suspension — the page should say THAT (STS-VC-0071) rather than
    // "the list says INVALID", which is the same fact one layer down. So the
    // register is read first and this is decided at the end.
    const statusRefused = !!(verified && verified.statusRefused);
    if (!statusRefused && (!verified || !verified.ok)) {
      return refuse('STS-VC-0061',
        Sentence.say('refusals.wallet.presentationNotVerified'));
    }
    const format = String((answer && answer.format) || 'dc+sd-jwt');
    // An mdoc always carries its document signer's certificate (#1862).
    // That is not "another issuer": the issued register says whether
    // this realm minted it. Every other format still refuses here.
    if (verified.issuerCertificatePem && format !== 'mso_mdoc') {
      return refuse('STS-VC-0058',
        Sentence.say('refusals.wallet.anotherIssuer'));
    }
    let presentedJkt = '';
    try {
      presentedJkt = verified.holderJwk ?
        stsCrypto.jwkThumbprint(verified.holderJwk, {}) : '';
    } catch (e) {
      log.debug("Caught in VcVerifier.signInOutcome(): " +
                ((e && e.message) || e));
      presentedJkt = '';
    }
    const notIssued = Sentence.say('refusals.wallet.notIssuedHere');
    let row = null;
    let candidates = [];
    if (format === 'mso_mdoc') {
      // No OIDC `sub` in a Mobile Security Object. The register is keyed
      // by issuerAuth's payload, and the device key must be the one the
      // credential was issued to (#1862).
      row = vcIssued.lookup(verified.credentialJwt);
      if (!row) {
        return refuse('STS-VC-0059', notIssued);
      }
      if (!presentedJkt || presentedJkt !== row.jkt) {
        return refuse('STS-VC-0066',
          Sentence.say('refusals.wallet.mdocKeyMismatch'));
      }
      candidates = [].concat(row.credentials || []);
    } else if (format === 'ldp_vc') {
      // A DERIVED PROOF names no credential; the holder key and the disclosed
      // validity window are what find it (vc_issued.ts's header).
      const rows = presentedJkt ? vcIssued.lookupHolder(presentedJkt) : [];
      if (!rows.length) {
        return refuse('STS-VC-0059', notIssued);
      }
      const subjects = rows.map(function (r) {
        return r.subject;
      }).filter(function (one, i, all) {
        return all.indexOf(one) === i;
      });
      if (subjects.length > 1) {
        return refuse('STS-VC-0066',
          Sentence.say('refusals.wallet.keyForSeveralPeople'));
      }
      row = rows[0];
      candidates = vcIssued.credentialsMatching(row, {
        validFrom: verified.validFrom, validUntil: verified.validUntil });
      if (!candidates.length) {
        return refuse('STS-VC-0059', notIssued);
      }
    } else {
      row = vcIssued.lookup(verified.credentialJwt);
      if (!row) {
        return refuse('STS-VC-0059', notIssued);
      }
      // A credential bound to the person's DID (#693) names that DID as its
      // `sub`, which the register recorded beside the person's subject.
      const sub = String(verified.sub || '');
      const boundDid = !!sub && [].concat(row.credentials || [])
        .some(function (c: any) {
          return !!c && c.holderDid === sub;
        });
      if ((sub !== row.subject && !boundDid) ||
          !presentedJkt || presentedJkt !== row.jkt) {
        return refuse('STS-VC-0066',
          Sentence.say('refusals.wallet.credentialMismatch'));
      }
      candidates = [].concat(row.credentials || []);
    }
    const disowned = vcIssued.disownedFact(row, candidates);
    if (disowned) {
      // WHAT TO DO ABOUT IT (#653): a new credential, from the person's own
      // wallet page — except for a suspension, which a new credential would
      // not explain and an administrator may lift. `disowned` rides the
      // outcome so the wallet's answer and the browser's page say the same.
      // The register's reason is its own record of what disowned it, and
      // is placed as it is.
      const refused: any = refuse('STS-VC-0071', disowned.reissue
        ? Sentence.say('refusals.wallet.disownedReissue',
                       { reason: String(disowned.reason) })
        : Sentence.say('refusals.wallet.disownedReinstate',
                       { reason: String(disowned.reason) }));
      refused.disowned = disowned;
      return refused;
    }
    if (statusRefused) {
      return refuse(verified.statusErrorCode || 'STS-VC-0072',
        verified.statusDetail
          ? Sentence.say('refusals.wallet.statusNotGood',
                         { detail: String(verified.statusDetail) })
          : Sentence.say('refusals.wallet.statusRevokedOrSuspended'));
    }
    const username = nameForSubject(row.subject);
    if (!username || subjectForName(username) !== row.subject) {
      return refuse('STS-VC-0060',
        Sentence.say('refusals.wallet.entryGone'));
    }
    const assurance = this.assuranceOf(row, candidates);
    log.debug("Leaving VcVerifier.signInOutcome(). " + username + ".");
    return { ok: true, errorCode: '', reason: '', username: username,
             subject: row.subject, amr: assurance.amr, acr: assurance.acr,
             format: format, keyStorage: assurance.keyStorage,
             // What the presentation disclosed, for the identity
             // verification a wallet sign-in records (#127).
             disclosed: verified.claims || {},
             holderKey: (verified.holderJwk.kty || '') +
                        (verified.holderJwk.crv ?
                          ' ' + verified.holderJwk.crv :
                          (verified.holderJwk.alg ?
                            ' ' + verified.holderJwk.alg : '')) };
  }

  // ---------------------------------------------------------------------------
  // WHAT A WALLET SIGN-IN CLAIMS (#38's follow-ups).
  //
  // By default one factor of unknown storage: `amr ["pop"]`, `acr "1"` —
  // RFC 8176's `pop` is proof of possession of a key whose storage is not
  // specified, which is exactly what a bare JWK says.
  //
  // A KEY ATTESTATION the issuer VERIFIED when the credential was issued
  // (`vc_issuer.ts`'s `verifyKeyAttestation()`, recorded on the register row)
  // says more, and only that is believed — nothing a presentation says about
  // itself is:
  //
  //   * `key_storage` resisting at least "Moderate" attack potential
  //     (ISO 18045 VAN.4, `iso_18045_moderate` or `iso_18045_high`) is a
  //     hardware-grade key: `hwk` is added.
  //   * and `user_authentication` at least "Moderate" as well means the key
  //     cannot be used without the person authenticating to the wallet (a PIN
  //     or a biometric) — possession and a second factor in one act, so
  //     `mfa` is added and `acr` is `"mfa"`.
  //
  // Every credential the presentation could be (for an ldp_vc, each sibling
  // with its validity window) must carry the attestation, or the weakest one
  // decides.
  // ---------------------------------------------------------------------------
  private assuranceOf(row: any, candidates: any[]): any {
    const { log } = this.deps;
    log.debug("Entering VcVerifier.assuranceOf().");
    const rank = function (values: unknown): number {
      log.debug("Entering rank().");
      const scale = ['iso_18045_basic', 'iso_18045_enhanced-basic',
                     'iso_18045_moderate', 'iso_18045_high'];
      const best = [].concat(values || []).reduce(function (m, v) {
        return Math.max(m, scale.indexOf(String(v)) + 1);
      }, 0);
      log.debug("Leaving rank(). " + best);
      return best;
    };
    const list = [].concat(candidates || []);
    const storage = list.length ? Math.min.apply(null, list.map(function (c) {
      return rank(c.keyStorage);
    })) : 0;
    const userAuth = list.length ? Math.min.apply(null, list.map(function (c) {
      return rank(c.userAuthentication);
    })) : 0;
    void row;
    const hardware = storage >= 3;
    const twoFactors = hardware && userAuth >= 3;
    const names = ['', 'iso_18045_basic', 'iso_18045_enhanced-basic',
                   'iso_18045_moderate', 'iso_18045_high'];
    log.debug("Leaving VcVerifier.assuranceOf(). storage=" + storage +
              ", user=" + userAuth);
    return {
      amr: ['pop'].concat(hardware ? ['hwk'] : [])
                  .concat(twoFactors ? ['mfa'] : []),
      acr: twoFactors ? 'mfa' : '1',
      keyStorage: names[storage] || ''
    };
  }

  // ---------------------------------------------------------------------------
  // ONE ANSWER, VERIFIED: the vp_token read for the query it answers, the
  // presentation checked in that query's format, the issuer certificate's
  // revocation, and the credential's status. Shared by the direct_post
  // endpoint and the Digital Credentials API door so the two cannot come to
  // check different things. `ctx.aud` is the audience the answer must name.
  //
  // A sign-in's vp_token must answer EXACTLY ONE of its credential queries
  // with exactly one presentation: the credential set offers each as a
  // complete answer, and two would be two people's worth of evidence for one
  // session.
  // ---------------------------------------------------------------------------
  /**
   * Verifies one answer: the `vp_token` read for its query, the presentation
   * checked in its format, the issuer certificate's revocation and the
   * credential's status.
   *
   * @param record - the transaction
   * @param rawVpToken - the `vp_token`
   * @param ctx - `aud`, the audience the answer must name
   * @returns `{ shapeOk: true, verified, presentation, format, id }`, or a
   *   shape refusal
   */
  async verifyAnswer(record: any, rawVpToken: unknown,
                     ctx: any): Promise<any> {
    const { log, errorCodes } = this.deps;
    log.debug("Entering VcVerifier.verifyAnswer().");
    const issuerCertificateRevocation =
        this.issuerCertificateRevocation.bind(this);
    let parsed: any = null;
    try {
      parsed = typeof rawVpToken === 'string' ? JSON.parse(rawVpToken) :
               rawVpToken;
    } catch (e) {
      log.debug("Caught in VcVerifier.verifyAnswer(): " +
                ((e && e.message) || e));
      log.error(errorCodes.tag('STS-VC-0038') +
                'the vp_token is not the JSON object OID4VP defines: ' +
                e.message);
      parsed = null;
    }
    const ids = record.signIn ? Object.keys(record.signIn.queries || {})
                              : [VP_DCQL_ID];
    const answered = parsed && typeof parsed === 'object' ?
      ids.filter(function (id) {
        return parsed[id] !== undefined;
      }) : [];
    const shape = (why: string): any => {
      log.debug("Leaving VcVerifier.verifyAnswer(). " + why);
      return { shapeOk: false, why: why };
    };
    if (!answered.length || (record.signIn && answered.length !== 1)) {
      return shape('vp_token must be a JSON object keyed by ' +
        (record.signIn ? 'exactly one of the DCQL credential query ids (' +
                         ids.join(', ') + ')' :
                         'the DCQL credential query id ("' + VP_DCQL_ID +
                         '")') +
        ', each value an array of presentations.');
    }
    const id = answered[0];
    const list = Array.isArray(parsed[id]) ? parsed[id] :
                 (typeof parsed[id] === 'string' ||
                  (parsed[id] && typeof parsed[id] === 'object') ?
                   [parsed[id]] : []);
    if (!list.length || (record.signIn && list.length !== 1)) {
      return shape('the vp_token for "' + id + '" must carry ' +
                   (record.signIn ? 'exactly one presentation' :
                                    'a presentation') + '.');
    }
    const format = record.signIn ? record.signIn.queries[id] : record.format;
    const vctx = {
      aud: ctx && ctx.aud,
      requested: record.signIn ? [] : undefined,
      requireHolderBinding: !!record.signIn,
      issuers: record.signIn ? record.signIn.issuers : []
    };
    const presentation = list[0];
    const verified = format === 'ldp_vc'
      ? await this.verifyLdpVc(presentation, record, vctx)
      : format === 'jwt_vc_json'
        ? await this.verifyVpJwt(presentation, record, vctx)
        : format === 'mso_mdoc'
          ? await this.verifyMdoc(presentation, record, ctx)
          : await this.verifyPresentation(presentation, record, vctx);
    await issuerCertificateRevocation(verified);
    await this.statusCheck(verified, format, !!record.signIn);
    log.debug("Leaving VcVerifier.verifyAnswer(). ok=" + verified.ok + ".");
    return { shapeOk: true, verified: verified, presentation: presentation,
             format: format, id: id };
  }

  // ---------------------------------------------------------------------------
  // THE CREDENTIAL'S STATUS (vc_status.ts), asked once everything else
  // verified (draft-ietf-oauth-status-list section 8.3: a token that failed
  // its own checks is not looked up). A credential this realm signed is read
  // from the realm's own lists; one a trusted issuer certificate verified has
  // its list fetched and checked against that certificate's key.
  //
  // A CREDENTIAL WITH NO REFERENCE IS REFUSED BY DEFAULT (#165):
  // `oid4vp.requireStatusReference`, read through `mode.valueInForce()` so a
  // product realm reads its development-only `off` as `all`, and the
  // per-issuer exemption `oid4vp.statusOptionalIssuers`, keyed by the
  // thumbprint of the certificate that verified the credential. vc_status.ts's
  // checkPresented() decides; this passes it the policy and the exemption.
  //
  // AN ldp_vc THAT DISCLOSED NO STATUS ENTRY is the case the policy could not
  // see until #165: a bbs-2023 derived proof discloses what the holder
  // chooses, the credentialStatus entries are part of what the issuer signed,
  // and a presentation without them cannot be told from a credential that
  // never had any. Every ldp_vc this realm issues carries them, so a missing
  // entry means the holder withheld it — and a revoked credential passed the
  // bar door by withholding it. The bar door's query now ASKS for
  // `credentialStatus` (vc_verifier_config.ts's dcqlQuery()), and a
  // presentation that did not disclose it is refused (STS-VC-0089) unless the
  // rule is `off`, in development. A SIGN-IN is the exception: its query asks
  // for the entry too, and the register (`vc_issued.disownedReason()`) reads
  // that credential's status whether or not it was disclosed.
  // ---------------------------------------------------------------------------
  private async statusCheck(verified: any, format: string,
                            signIn: boolean): Promise<void> {
    const { log, vcStatus, mode } = this.deps;
    log.debug("Entering VcVerifier.statusCheck().");
    if (!verified || !verified.ok) {
      log.debug("Leaving VcVerifier.statusCheck(). Not verified.");
      return;
    }
    const own = !verified.issuerCertificatePem;
    const policy = String(mode.valueInForce('oid4vp.requireStatusReference') ||
                          'all');
    if (format === 'ldp_vc' && !(verified.credentialStatus || []).length) {
      if (signIn || policy === 'off') {
        this.vpCheck(verified.checks, 'Credential status', true,
          'no status entry was disclosed' + (signIn ?
            '; the sign-in register holds this credential\'s status' :
            ', and oid4vp.requireStatusReference is off (development ' +
            'only)') + '.');
        log.debug("Leaving VcVerifier.statusCheck(). Not disclosed, and " +
                  "not required.");
        return;
      }
      const detail = 'the presentation disclosed no credentialStatus entry, ' +
        'though the request asked for it: every ldp_vc this realm issues ' +
        'carries one, so it was withheld, and a credential whose status is ' +
        'withheld could be one that was revoked (oid4vp.' +
        'requireStatusReference is ' + policy + ')';
      this.vpCheck(verified.checks, 'Credential status', false, detail);
      verified.ok = false;
      verified.statusRefused = true;
      verified.statusDetail = detail;
      verified.statusErrorCode = 'STS-VC-0089';
      log.debug("Leaving VcVerifier.statusCheck(). Not disclosed: refused.");
      return;
    }
    let key: any = null;
    let algs: string[] = ISSUER_ALGS;
    if (!own) {
      // A POST-QUANTUM TRUSTED ISSUER (#657) signs its list with its own
      // algorithm, and its key is the AKP JWK, checked on libuv's thread
      // pool; a classical one keeps node's KeyObject and the classical list.
      let pq: any = null;
      try {
        pq = this.pkiModule().pqJwkFromCertificate(
          verified.issuerCertificatePem);
      } catch (e) {
        log.debug("Caught in VcVerifier.statusCheck(): " +
                  ((e && e.message) || e));
        pq = null;
      }
      if (pq) {
        key = pq.publicJwk;
        algs = [pq.alg];
      } else {
        try {
          key = stsCrypto.parseCertificate(verified.issuerCertificatePem)
            .publicKey;
        } catch (e) {
          log.debug("Caught in VcVerifier.statusCheck(): " +
                    ((e && e.message) || e));
          key = null;
        }
      }
    }
    // AN mdoc (#935): its reference is a COSE one, its list a CWT whose
    // signer chains to the same anchors, and its issuer is exempted by the
    // anchor it chained to — the document signer itself rotates.
    const mdoc = format === 'mso_mdoc';
    const anchorsPem = mdoc ? this.mdocAnchors() : '';
    const answer = await vcStatus.checkPresented({
      own: own, format: format,
      claims: format === 'ldp_vc' || mdoc ? {} : verified.credentialClaims,
      credentialStatus: format === 'ldp_vc' ? verified.credentialStatus :
                        undefined,
      key: key, algs: algs, policy: policy,
      exempt: !own && (this.statusOptional(verified.issuerCertificatePem) ||
                       (!!verified.anchorCertificatePem &&
                        this.statusOptional(verified.anchorCertificatePem))),
      coseReference: mdoc ? verified.statusReference : null,
      cwtKeyFor: mdoc ? (cwt: Buffer): Promise<any> => {
        return this.mdoc().statusListKey(cwt, anchorsPem);
      } : undefined,
      cwtAnchorsPem: mdoc ? anchorsPem : undefined,
      // THIS REALM'S OWN mdoc IS LOOKED UP, NOT FETCHED (#2716): it chained
      // to one of the IACAs this realm minted (`vc_status.ts`, ownCwt()).
      ownCose: mdoc && this.ownMdocAnchor(verified.anchorCertificatePem)
    });
    // WHY THIS REALM'S OWN CREDENTIAL IS NO LONGER GOOD (#653). The list
    // says only INVALID; the issued register says what made it so — a
    // global sign-out, the holder's removal, an administrator — and when.
    // Asked here, for every door, of a JOSE credential, whose row is one
    // lookup by its digest; an ldp_vc's is found by its holder key, which
    // a sign-in does in `signInOutcome()` and a bar-door verification has
    // no reason to.
    const disowned = !answer.ok && own && format !== 'ldp_vc'
      ? this.disownedOf(verified) : null;
    const detail = disowned
      ? answer.detail + ' — why: ' + disowned.reason
      : answer.detail;
    this.vpCheck(verified.checks, 'Credential status', answer.ok, detail);
    if (!answer.ok) {
      verified.ok = false;
      verified.statusRefused = true;
      verified.statusDetail = detail;
      verified.statusErrorCode = answer.errorCode || 'STS-VC-0072';
      if (disowned) {
        verified.statusDisowned = disowned;
      }
    }
    log.debug("Leaving VcVerifier.statusCheck(). " + answer.ok + ".");
  }

  // The issued register's account of a presented JOSE credential this realm
  // signed whose status refused it (#653): `vc_issued.ts`'s
  // `disownedFact()` for its row, or null where the register has no row (a
  // credential issued on a token this realm did not verify, or before a
  // restart in development mode) or says nothing more than the list.
  private disownedOf(verified: any): any {
    const { log, vcIssued } = this.deps;
    log.debug("Entering VcVerifier.disownedOf().");
    const row = verified.credentialJwt
      ? vcIssued.lookup(verified.credentialJwt) : null;
    const fact = row
      ? vcIssued.disownedFact(row, [].concat(row.credentials || [])) : null;
    log.debug("Leaving VcVerifier.disownedOf(). " +
              (fact ? fact.kind : "Nothing recorded") + ".");
    return fact;
  }

  // WHERE A PERSON GETS A CREDENTIAL ISSUED AGAIN (#653): their own wallet
  // page in the portal, in the realm the request arrived in. Absolute, for a
  // wallet, which has no page to resolve a path against.
  private reissueUrl(req: any): string {
    const { log, baseUrlOf } = this.deps;
    log.debug("Entering VcVerifier.reissueUrl().");
    log.debug("Leaving VcVerifier.reissueUrl().");
    return baseUrlOf(req) + REISSUE_PATH;
  }

  // Is the trusted issuer certificate that verified a credential listed in
  // `oid4vp.statusOptionalIssuers` (#165)? The setting takes a SHA-256
  // thumbprint in any of the three spellings `certificateThumbprint()` makes
  // — hex, colon-hex, base64url — so each is brought to lower-case hex and
  // compared with the certificate's.
  private statusOptional(pem: string): boolean {
    const { log, config, stsCrypto } = this.deps;
    log.debug("Entering VcVerifier.statusOptional().");
    const listed = [].concat(config.value('oid4vp.statusOptionalIssuers') ||
                             []).map(function (one: any) {
      const raw = String(one || '').trim();
      const hex = raw.replace(/:/g, '').toLowerCase();
      if (/^[0-9a-f]{64}$/.test(hex)) {
        return hex;
      }
      return /^[A-Za-z0-9_-]{43}$/.test(raw)
        ? Buffer.from(raw, 'base64url').toString('hex') : '';
    }).filter(function (one: string) {
      return !!one;
    });
    if (!listed.length || !pem) {
      log.debug("Leaving VcVerifier.statusOptional(). None listed.");
      return false;
    }
    let mine = '';
    try {
      mine = stsCrypto.certificateThumbprint(pem, { format: 'hex' });
    } catch (e) {
      log.debug("Caught in VcVerifier.statusOptional(): " +
                ((e && e.message) || e));
      mine = '';
    }
    const exempt = !!mine && listed.indexOf(mine) >= 0;
    log.debug("Leaving VcVerifier.statusOptional(). " + exempt);
    return exempt;
  }

  // ---------------------------------------------------------------------------
  // AN ANSWER THROUGH THE DIGITAL CREDENTIALS API (OpenID4VP Appendix A.4),
  // posted by the page that called `navigator.credentials.get()`.
  //
  //   `response`  the DigitalCredential the page received, as JSON:
  //               `{ protocol, data }`, where `data` is `{ vp_token }`
  //               (`dc_api`), `{ response: <JWE> }` (`dc_api.jwt`) or
  //               `{ error }`
  //   `origin`    this service's origin, which the answer's audience must
  //               name as `origin:<origin>` (A.4)
  //
  // The caller has already established the browser (the binding cookie) and
  // the page's own origin (the request's `Origin` header). This answers
  // `{ ok, status, errorCode, why }` and writes the verdict and the sign-in
  // outcome onto the transaction exactly as the direct_post endpoint does,
  // answered once.
  // ---------------------------------------------------------------------------
  /**
   * Handles a Digital Credentials API answer: decrypts, verifies with
   * `origin:<origin>` as the audience, and writes the verdict and sign-in
   * outcome onto the transaction, once.
   *
   * @param record - the transaction
   * @param response - the DigitalCredential, as JSON
   * @param origin - this service's origin
   * @returns `{ ok, status, errorCode, why }`
   */
  async answerDcApi(record: any, response: unknown, origin: string) {
    const { log, vpTransactions } = this.deps;
    log.debug("Entering VcVerifier.answerDcApi().");
    const refuse = (status: number, errorCode: string, why: string) => {
      log.debug("Leaving VcVerifier.answerDcApi(). " + errorCode);
      return { ok: false, status: status, errorCode: errorCode, why: why };
    };
    const dc = record && record.signIn && record.signIn.dcApi;
    if (!dc) {
      return refuse(400, 'STS-VC-0083', 'this sign-in was not offered ' +
                    'through the Digital Credentials API');
    }
    if (record.verdict) {
      return refuse(400, 'STS-VC-0057', 'this sign-in has already been ' +
                    'answered');
    }
    if (String(origin) !== dc.origin) {
      return refuse(403, 'STS-VC-0074', 'the answer was posted for origin "' +
                    origin + '", and the request named "' + dc.origin + '"');
    }
    let credential: any = null;
    try {
      credential = typeof response === 'string' ? JSON.parse(response) :
                   response;
    } catch (e) {
      log.debug("Caught in VcVerifier.answerDcApi(): " +
                ((e && e.message) || e));
      credential = null;
    }
    if (!credential || typeof credential !== 'object' ||
        credential.protocol !== dc.protocol || !credential.data ||
        typeof credential.data !== 'object') {
      return refuse(400, 'STS-VC-0073', 'the answer is not a ' + dc.protocol +
                    ' DigitalCredential ({ protocol, data })');
    }
    const taken = await this.takeAnswer(record);
    if (taken) {
      return refuse(taken.status, taken.errorCode, taken.why);
    }
    let data = credential.data;
    if (data.error) {
      record.verdict = { ok: false, refused: true, error: String(data.error),
                         errorDescription: String(data.error_description ||
                                                  ''),
                         checks: [], at: new Date().toISOString() };
      record.signIn.outcome = {
        ok: false, errorCode: 'STS-VC-0037', username: '', subject: '',
        reason: Sentence.say('refusals.wallet.declined',
                             { error: String(data.error) }),
        reasonMessage: Sentence.say('refusals.wallet.declined',
                                    { error: String(data.error) })
          .message() };
      record.signIn.via = 'dc_api';
      vpTransactions.set(String(record.state), record);
      log.debug("Leaving VcVerifier.answerDcApi(). The wallet refused.");
      return { ok: true, status: HttpStatus.OK, errorCode: 'STS-VC-0037', why:
        '' };
    }
    if (dc.responseMode === 'dc_api.jwt') {
      if (typeof data.response !== 'string') {
        return refuse(400, 'STS-VC-0073', 'this request asked for an ' +
                      'encrypted response (dc_api.jwt), and the answer ' +
                      'carries no `response`');
      }
      try {
        let kid = '';
        try {
          kid = String(JSON.parse(Buffer.from(String(data.response)
            .split('.')[0], 'base64url').toString('utf8')).kid || '');
        } catch (e) {
          log.debug("Caught in VcVerifier.answerDcApi(): " +
                    ((e && e.message) || e));
          kid = '';
        }
        // One of the request's keys, by the JWE's kid (#82); a JWE with no
        // kid is tried against the ECDH-ES key it has always been sent to.
        const opened = this.openResponse(dc.encKey, data.response,
                                         kid || dc.encKey.kid);
        data = JSON.parse(opened.plaintext);
      } catch (e) {
        log.debug("Caught in VcVerifier.answerDcApi(): " +
                  ((e && e.message) || e));
        return refuse(400, 'STS-VC-0073', 'the encrypted response could not ' +
                      'be opened: ' + e.message);
      }
    } else if (data.response !== undefined) {
      return refuse(400, 'STS-VC-0073', 'this request asked for an ' +
                    'unencrypted response (dc_api), and the answer is ' +
                    'encrypted');
    }
    // The audience A.4 requires. The origin is serialised without a trailing
    // slash (HTML's serialisation, which is what a browser hands a wallet);
    // the specification's own example has one, so both are read.
    const withSlash = 'origin:' + dc.origin + '/';
    const answer = await this.verifyAnswer(record, data.vp_token,
      { aud: 'origin:' + dc.origin });
    let result = answer;
    if (answer.shapeOk && !answer.verified.ok &&
        this.audienceWas(answer.verified, withSlash)) {
      result = await this.verifyAnswer(record, data.vp_token,
                                       { aud: withSlash });
    }
    const outcome = this.recordAnswer(record, result, 'dc_api');
    log.debug("Leaving VcVerifier.answerDcApi(). " +
              (outcome.ok ? "Signs in." : outcome.errorCode));
    return { ok: true, status: HttpStatus.OK, errorCode: outcome.errorCode, why:
      '' };
  }

  // -------------------------------------------------------------------------
  // A DIRECT_POST.JWT RESPONSE, OPENED (#187, OpenID4VP 1.0 section 8.3.1):
  // `{ ok, body, encrypted }` — the decrypted parameters for an encrypted
  // answer, the form as it came for any other, or `{ ok: false, why }` when
  // a `response` is there and cannot be opened. The transaction is named by
  // the JWE's `kid` (see buildVpRequest()); only its own key, sealed on the
  // transaction, opens it, and only by ECDH-ES with the encryption the
  // request offered.
  // -------------------------------------------------------------------------
  private openEncryptedResponse(form: any): any {
    const { log, vpTransactions } = this.deps;
    log.debug("Entering VcVerifier.openEncryptedResponse().");
    if (!form || typeof form.response !== 'string' || form.vp_token ||
        form.error) {
      log.debug("Leaving VcVerifier.openEncryptedResponse(). Plain.");
      return { ok: true, body: form || {}, encrypted: false };
    }
    let kid = '';
    try {
      kid = String(JSON.parse(Buffer.from(String(form.response)
        .split('.')[0], 'base64url').toString('utf8')).kid || '');
    } catch (e) {
      log.debug("Caught in VcVerifier.openEncryptedResponse(): " +
                ((e && e.message) || e));
      kid = '';
    }
    const base = this.transactionKidBase(kid);
    const record = base.indexOf(DIRECT_POST_JWT_KID) === 0
      ? vpTransactions.get(base.slice(DIRECT_POST_JWT_KID.length)) : null;
    if (!record || !record.encKey || !(record.encKey.keys || []).some(
      function (one) {
        return one.kid === kid;
      })) {
      log.debug("Leaving VcVerifier.openEncryptedResponse(). No key.");
      return { ok: false, why: 'the encrypted response names no key of an ' +
               'Authorization Request outstanding here (its JWE kid is "' +
               kid + '").' };
    }
    try {
      const plain = this.openResponse(record.encKey, String(form.response),
                                      kid);
      const body = JSON.parse(plain.plaintext);
      log.debug("Leaving VcVerifier.openEncryptedResponse(). Opened.");
      // The kid too (#935): an mdoc's session transcript binds the key the
      // response was encrypted to.
      // The transaction is the one whose key opened it (2026-12-22): an
      // inner `state` naming another would have this answer verified
      // against a request it was not encrypted for.
      if (body.state !== undefined && String(body.state) !==
          String(record.state)) {
        return { ok: false, why: 'the encrypted response carries the state ' +
                 'of another Authorization Request than the one whose key ' +
                 'it is encrypted to.' };
      }
      return { ok: true, encrypted: true, kid: kid,
               body: Object.assign({}, body, { state: record.state }) };
    } catch (e) {
      log.debug("Caught in VcVerifier.openEncryptedResponse(): " +
                ((e && e.message) || e));
      log.debug("Leaving VcVerifier.openEncryptedResponse(). Unopened.");
      return { ok: false, why: 'the encrypted response could not be ' +
               'opened: ' + ((e && e.message) || e) };
    }
  }

  // Did a failed verification fail on its audience alone, naming this one?
  private audienceWas(verified: any, aud: string): boolean {
    const { log } = this.deps;
    log.debug("Entering VcVerifier.audienceWas().");
    const failed = (verified.checks || []).filter(function (c) {
      return !c.ok;
    });
    log.debug("Leaving VcVerifier.audienceWas().");
    return failed.length > 0 && failed.every(function (c) {
      return /audience|Domain/i.test(c.name) &&
             String(c.detail).indexOf(aud) >= 0;
    });
  }

  // -------------------------------------------------------------------------
  // THE ONE ANSWER TO A TRANSACTION, TAKEN (2026-12-22). `record.verdict`
  // says a transaction was answered only once the verification that is
  // awaited has finished, so two answers arriving together both passed that
  // check and the later one was recorded. This is the check that holds:
  // exactly one request wins the state, on any node.
  //
  // A SIGN-IN'S is taken BEFORE its answer is verified, as its verdict —
  // good or bad — has always been final. Any other verification's is taken
  // when an answer has VERIFIED: a refused one may be tried again, and what
  // was accepted is not replaced. A store that cannot be asked refuses.
  //
  // Answers null, or `{ status, errorCode, error, why }`.
  // -------------------------------------------------------------------------
  private async takeAnswer(record: any): Promise<any> {
    const { log, clusterClaims, errorCodes } = this.deps;
    log.debug("Entering VcVerifier.takeAnswer().");
    const claimed = await clusterClaims.claim({
      scope: 'oid4vp.answer', value: String(record.state),
      ttlMs: Math.max(0, Number(record.expires) - Date.now()) +
             CLAIM_SKEW_MS });
    if (claimed.ok) {
      log.debug("Leaving VcVerifier.takeAnswer(). Taken.");
      return null;
    }
    if (claimed.reason === 'used') {
      log.debug("Leaving VcVerifier.takeAnswer(). Already answered.");
      return VcVerifier.answeredAlready();
    }
    log.error(errorCodes.tag('STS-VC-0200') + 'oid4vp: the claim store ' +
              'could not be asked whether a transaction was already ' +
              'answered (' + (claimed.why || 'no reason given') + '); the ' +
              'answer is refused.');
    log.debug("Leaving VcVerifier.takeAnswer(). Store unavailable.");
    return { status: HttpStatus.SERVICE_UNAVAILABLE,
             errorCode: 'STS-VC-0200', error: 'server_error',
             why: 'This Verifier could not confirm that the Authorization ' +
                  'Request is unanswered. Try again shortly.' };
  }

  // The refusal of an answer to a transaction that has one.
  private static answeredAlready(): any {
    helpers.log.debug("Entering VcVerifier.answeredAlready().");
    helpers.log.debug("Leaving VcVerifier.answeredAlready().");
    return { status: HttpStatus.BAD_REQUEST, errorCode: 'STS-VC-0057',
             error: 'invalid_request',
             why: 'This Authorization Request has already been answered. ' +
                  'Start again for a new one.' };
  }

  // Was this transaction, which is no sign-in, ACCEPTED already? Read from
  // the store and not off the record in hand, which an awaited verification
  // may have made old.
  private acceptedAlready(record: any): boolean {
    const { log, vpTransactions } = this.deps;
    log.debug("Entering VcVerifier.acceptedAlready().");
    const now = vpTransactions.get(String(record.state));
    const yes = !record.signIn && !!(now && now.verdict && now.verdict.ok);
    log.debug("Leaving VcVerifier.acceptedAlready(). " + yes);
    return yes;
  }

  // Writes a verified answer onto a SIGN-IN transaction — the verdict, the
  // sign-in outcome, and for the direct_post path the one-time
  // response_code — through the store. Answers the outcome.
  private recordAnswer(record: any, answer: any, via: string): any {
    const { log, errorCodes, vpTransactions } = this.deps;
    log.debug("Entering VcVerifier.recordAnswer(). via=" + via);
    if (!answer.shapeOk) {
      record.verdict = {
        ok: false, at: new Date().toISOString(),
        checks: [{ name: 'vp_token', ok: false, detail: answer.why }]
      };
      record.signIn.outcome = this.signInOutcome(null, null);
      record.signIn.via = via;
      vpTransactions.set(String(record.state), record);
      log.debug("Leaving VcVerifier.recordAnswer(). Malformed.");
      return record.signIn.outcome;
    }
    const verified = answer.verified;
    record.verdict = {
      ok: verified.ok,
      at: new Date().toISOString(),
      checks: verified.checks,
      claims: verified.claims,
      disclosed: verified.disclosed,
      extraDisclosed: verified.extraDisclosed || [],
      requested: record.requested || [],
      vct: verified.vct,
      sub: verified.sub,
      format: answer.format,
      // Its digest, never the presentation (#614): presentationDigestOf().
      presentationDigest: VcVerifier.presentationDigestOf(answer.presentation)
    };
    const outcome = this.signInOutcome(verified, answer);
    record.signIn.outcome = outcome;
    record.signIn.via = via;
    if (!outcome.ok && verified.ok) {
      log.info(errorCodes.tag(outcome.errorCode) + 'oid4vp: a ' +
               'presentation verified and signs nobody in: ' +
               outcome.reason);
    }
    vpTransactions.set(String(record.state), record);
    log.debug("Leaving VcVerifier.recordAnswer(). " + outcome.ok + ".");
    return outcome;
  }

  // ---------------------------------------------------------------------------
  // A SELF-ISSUED ANSWER (SIOPv2, #129), at the Response URI (`direct_post`)
  // or the Redirect URI (`form_post`) — one handler, because the body is the
  // same form either way; only the reply differs (JSON for the wallet, a 303
  // for the browser).
  //
  //   * the ID Token is checked by `siop.ts` (section 11.1) against this
  //     request's Client Identifier and nonce;
  //   * with `vp_token id_token`, the presentation is verified as any other,
  //     and the ID Token's subject must be the HOLDER the presentation's key
  //     binding proved — otherwise the two answer for two different people;
  //   * for a sign-in, who is signed in: the credential's person when a
  //     presentation came with it (and the holder matched), the enrolled
  //     subject's person when the ID Token came alone.
  // ---------------------------------------------------------------------------
  private async answerSelfIssued(req: any, res: any, record: any,
                                 body: any): Promise<void> {
    const { log, errorCodes, siop, vpTransactions, stats, oauthError,
            logArtifact } = this.deps;
    log.debug("Entering VcVerifier.answerSelfIssued().");
    const types = String(record.responseType).split(' ');
    const withVp = types.indexOf('vp_token') >= 0;
    // A PERSON'S OWN ENROLMENT (#693) may resolve a did:web nobody has
    // enrolled yet — the only way to enrol one by proof — and fetches its
    // document at most ONCE: the mark is written to the transaction, through
    // the store, before the fetch, so a second answer racing this one finds
    // it spent. The transaction exists only for a person signed in here
    // (`vc_signin.ts` starts it from their session), and `siop.ts` dials
    // only after the token's nonce, aud, exp and iat have passed.
    const enrolFor = record.signIn && record.signIn.enrol && !withVp
      ? record.signIn.enrol : null;
    const enrolment = enrolFor ? {
      username: String(enrolFor.username),
      mayDial: function (): boolean {
        log.debug("Entering mayDial().");
        if (enrolFor.dialled) {
          log.debug("Leaving mayDial(). Already fetched once.");
          return false;
        }
        enrolFor.dialled = new Date().toISOString();
        vpTransactions.set(String(record.state), record);
        log.debug("Leaving mayDial(). The one fetch.");
        return true;
      } } : null;
    const idv = await siop.verifyIdToken(body.id_token,
      { clientId: record.clientId, nonce: record.nonce,
        enrolment: enrolment });
    let answer: any = null;
    let checks = idv.checks.slice(0);
    let ok = idv.ok;
    if (withVp) {
      answer = await this.verifyAnswer(record, body.vp_token,
                                       { aud: record.clientId });
      if (!answer.shapeOk) {
        checks.push({ name: 'vp_token', ok: false, detail: answer.why });
        ok = false;
      } else {
        checks = checks.concat(answer.verified.checks);
        const same = idv.ok && answer.verified.ok &&
          siop.sameHolder(idv.jwk, answer.verified.holderJwk);
        checks.push({ name: 'id_token subject is the holder', ok: same,
                      detail: same ? idv.subject
                        : 'the ID Token and the presentation were signed ' +
                          'by different keys' });
        ok = ok && answer.verified.ok && same;
      }
    }
    if (!record.signIn) {
      const refused = this.acceptedAlready(record)
        ? VcVerifier.answeredAlready()
        : (ok ? await this.takeAnswer(record) : null);
      if (refused) {
        errorCodes.mark(res, refused.errorCode);
        log.debug("Leaving VcVerifier.answerSelfIssued(). Answered already.");
        // error-code: none — marked above, with the refusal's own.
        oauthError(res, refused.status, refused.error, refused.why);
        return;
      }
    }
    record.verdict = {
      ok: ok, at: new Date().toISOString(), checks: checks,
      selfIssued: { subject: idv.subject, claims: idv.claims },
      claims: answer && answer.shapeOk ? answer.verified.claims : {},
      requested: record.requested || [],
      sub: idv.subject,
      format: answer && answer.shapeOk ? answer.format : 'siopv2'
    };
    let responseCode = '';
    if (record.signIn) {
      let outcome: any;
      if (withVp) {
        outcome = ok ? this.signInOutcome(answer.verified, answer) :
          { ok: false, errorCode: 'STS-VC-0090', username: '', subject: '',
            reason: Sentence.say('refusals.wallet.notOneHolder'),
            reasonMessage:
              Sentence.say('refusals.wallet.notOneHolder').message() };
      } else if (record.signIn.enrol && idv.ok) {
        // AN ENROLMENT (#129): the key is proved, and the person it is for
        // is the one the transaction was started by; whether it may be
        // enrolled (nobody else's, not too many) is `siop.enrol()`'s, asked
        // when the browser collects this.
        // The key that signed the proof is what a did:web's enrolment pins
        // (#693); `siop.enrol()` ignores it for any other subject.
        outcome = { ok: true, errorCode: '', reason: '',
                    username: String(record.signIn.enrol.username),
                    subject: idv.subject, enrol: true,
                    pinnedKeys: idv.keyThumbprint ? [idv.keyThumbprint]
                                                  : [],
                    alg: String(idv.alg || ''),
                    // The proved PUBLIC key itself (#1291): a published
                    // DID's wallet act publishes it, or checks it against
                    // the DID's current version.
                    jwk: idv.jwk || null };
      } else {
        outcome = siop.signInOutcome(idv);
      }
      record.signIn.outcome = outcome;
      record.signIn.via = record.responseMode;
      if (outcome.ok) {
        responseCode = this.deps.randomId(24);
        record.signIn.responseCodeHash =
          stsCrypto.credentialDigest(responseCode);
      } else if (idv.ok) {
        log.info(errorCodes.tag(outcome.errorCode) + 'oid4vp: a ' +
                 'self-issued ID Token verified and signs nobody in: ' +
                 outcome.reason);
      }
    }
    vpTransactions.set(String(record.state), record);
    logArtifact('SIOPv2 verification result', ok ? 'accepted' : 'REFUSED',
                record.verdict);
    const signsIn = !!(record.signIn && record.signIn.outcome &&
                       record.signIn.outcome.ok);
    if (ok && !signsIn && idv.subject) {
      // The bar door's rule (see the response endpoint): an identity that
      // got somewhere is recorded; a sign-in is recorded by its session.
      stats.recordAuthentication({
        presented: idv.subject, protocol: 'SIOPv2',
        method: 'self-issued ID Token (' + record.responseType + ')',
        client_id: record.clientId || '',
        applicationKind: 'oid4vp-verifier',
        note: 'A self-issued ID Token that verified. It started no session.'
      });
    }
    const next = this.afterResponseUri(req, record, responseCode);
    if (record.responseMode === 'form_post') {
      if (!ok) {
        errorCodes.mark(res, 'STS-VC-0090');
      }
      if (!next) {
        // The starter named no page (#594): the browser that posted is
        // told, in plain text, that the answer arrived, and sent nowhere.
        res.status(HttpStatus.OK).type('text/plain').set('Cache-Control',
                                                         'no-store')
           .send('The Verifier received your wallet\'s answer. You may ' +
                 'close this page.');
        log.debug("Leaving VcVerifier.answerSelfIssued(). form_post, no " +
                  "page named, ok=" + ok);
        return;
      }
      // ASVS 5.0.0 3.7.3 (#2588): a browser document navigation to a
      // completion page outside this service stops on the leaving notice
      // until Continue, as every other protocol hop does (#2518). A page
      // on this service's own origin, the setting off, or a client that
      // sends no `Sec-Fetch-*` is sent on with the 303 at once. Cancel
      // stays on this realm's front door; the verdict is recorded either
      // way, so Cancel only declines the visit to the starter's page.
      if (RedirectNotice.redirect(res, HttpStatus.SEE_OTHER, next)) {
        log.debug("Leaving VcVerifier.answerSelfIssued(). form_post, " +
                  "held on the leaving notice, ok=" + ok);
        return;
      }
      res.redirect(HttpStatus.SEE_OTHER, next);
      log.debug("Leaving VcVerifier.answerSelfIssued(). form_post, ok=" + ok);
      return;
    }
    if (!ok) {
      errorCodes.mark(res, 'STS-VC-0090');
      res.status(HttpStatus.BAD_REQUEST).type('application/json').send(JSON
        .stringify({
        error: 'invalid_request',
        error_description: 'The self-issued answer was refused: ' +
          checks.filter(function (c: any) {
            return !c.ok;
          }).map(function (c: any) {
            return c.name + ' — ' + c.detail;
          }).join(' | ')
      }));
      log.debug("Leaving VcVerifier.answerSelfIssued(). Refused.");
      return;
    }
    res.status(HttpStatus.OK).type('application/json').send(JSON.stringify(
      this.responseAnswer(next)));
    log.debug("Leaving VcVerifier.answerSelfIssued(). Accepted.");
  }

  // The transaction a state names, or null. An expired one is removed on the
  // way past. For `vc_signin.ts`, which must not read the store directly: a
  // second reader of a persisted store is a second place to forget the
  // expiry.
  /**
   * Returns the transaction a state names; an expired one is removed on the way
   * past.
   *
   * @param state - the state
   * @returns the transaction, or null
   */
  transactionFor(state: unknown) {
    const { log, vpTransactions, vpRequests } = this.deps;
    log.debug("Entering VcVerifier.transactionFor().");
    const key = String(state || '');
    const record = key ? vpTransactions.get(key) : null;
    if (record) {
      vpTransactionsCount.hit();
    } else {
      vpTransactionsCount.miss();
    }
    if (!record) {
      log.debug("Leaving VcVerifier.transactionFor(). None.");
      return null;
    }
    if (record.expires < Date.now()) {
      vpRequests.delete(record.id);
      vpTransactions.delete(key);
      log.debug("Leaving VcVerifier.transactionFor(). Expired.");
      return null;
    }
    log.debug("Leaving VcVerifier.transactionFor(). Found.");
    return record;
  }

  // ---------------------------------------------------------------------------
  // THE SIGN-INS A WALLET HAS ANSWERED AND NO BROWSER HAS COLLECTED YET
  // (#38), for `logout/logout.ts`. Between the wallet's `direct_post` and the
  // browser's next poll a transaction NAMES A PERSON and will become their
  // session — so a sign-out in that window that left it alone would be
  // followed, seconds later, by a session nobody could have ended. Each is
  // `{ state, username, subject, expires, decidedAt }`; `withdrawSignIn()`
  // ends one, and the wait page then says a sign-out ended it
  // (STS-VC-0070).
  // ---------------------------------------------------------------------------
  /**
   * Returns the sign-ins a wallet has answered and no browser has collected
   * yet, for `logout`.
   *
   * @returns `{ state, username, subject, expires, decidedAt }` rows
   */
  signInsAwaitingCollection() {
    const { log, vpTransactions } = this.deps;
    log.debug("Entering VcVerifier.signInsAwaitingCollection().");
    const now = Date.now();
    const out: any[] = [];
    vpTransactions.forEach((record) => {
      const signIn = record && record.signIn;
      if (!signIn || signIn.completed || !signIn.outcome ||
          !signIn.outcome.ok || record.expires < now) {
        return;
      }
      out.push({ state: record.state, username: signIn.outcome.username,
                 subject: signIn.outcome.subject, expires: record.expires,
                 decidedAt: (record.verdict && record.verdict.at) || '' });
    });
    log.debug("Leaving VcVerifier.signInsAwaitingCollection(). " +
              out.length + ".");
    return out;
  }

  /**
   * Withdraws an uncollected sign-in, so the wait page says a sign-out ended
   * it.
   *
   * @param state - the transaction's state
   * @param why - the reason
   * @returns true when there was one to withdraw
   */
  withdrawSignIn(state: unknown, why: string) {
    const { log, vpTransactions } = this.deps;
    log.debug("Entering VcVerifier.withdrawSignIn().");
    const record = this.transactionFor(state);
    if (!record || !record.signIn || record.signIn.completed ||
        !record.signIn.outcome || !record.signIn.outcome.ok) {
      log.debug("Leaving VcVerifier.withdrawSignIn(). Nothing to withdraw.");
      return false;
    }
    // The store keeps the English; the message beside it (#2006) is what
    // `VcSignin.revived()` says again in the page's language. `why` is the
    // caller's own fragment, placed as data.
    const withdrawn = why
      ? Sentence.say('refusals.wallet.signInWithdrawnBecause',
                     { why: String(why) })
      : Sentence.say('refusals.wallet.signInWithdrawn');
    record.signIn.outcome = {
      ok: false, errorCode: 'STS-VC-0070', username: '', subject: '',
      reason: String(withdrawn), reasonMessage: Sentence.stored(withdrawn) };
    vpTransactions.set(String(record.state), record);
    log.debug("Leaving VcVerifier.withdrawSignIn(). Withdrawn.");
    return true;
  }

  // WHO FETCHED A SIGN-IN'S REQUEST OBJECT (2026-10-20): `fetchedBy` on the
  // transaction — `via` `web` where the request_uri carried the web
  // wallet's marker (vpRequestQuery()) and `link` otherwise, and `agent`,
  // the product tokens of the fetch's User-Agent (`siop.reportedName()`).
  // `vc_signin.ts` turns it into where an enrolled key came from. **The
  // FIRST fetch wins**: a later one, by whichever party, writes nothing, so
  // a re-fetch cannot recolour a transaction somebody else opened, and the
  // usual case (one fetch) costs one write. Only a sign-in's transaction
  // records it; a failure here is logged and never reaches the answer.
  /**
   * Records who fetched a sign-in's Request Object, once.
   *
   * @param state - the transaction's state
   * @param record - the transaction
   * @param req - the fetch
   */
  private noteFetch(state: string, record: any, req: any): void {
    const { log, vpTransactions, siop } = this.deps;
    log.debug("Entering VcVerifier.noteFetch().");
    if (!record.signIn || record.signIn.fetchedBy) {
      log.debug("Leaving VcVerifier.noteFetch(). Nothing to record.");
      return;
    }
    try {
      const asked = req.query && req.query.via === 'web';
      record.signIn.fetchedBy = {
        via: asked ? 'web' : 'link',
        agent: siop.reportedName(typeof req.get === 'function'
          ? req.get('user-agent') : ''),
        at: new Date().toISOString() };
      vpTransactions.set(String(state), record);
    } catch (e) {
      log.debug("Caught in VcVerifier.noteFetch(): " +
                ((e && e.message) || e));
    }
    log.debug("Leaving VcVerifier.noteFetch().");
  }

  // Writes a transaction back THROUGH THE STORE, for the reason the response
  // endpoint gives: the journal sees `set()`, not a field on an object.
  /**
   * Writes a transaction back through the store.
   *
   * @param record - the transaction
   */
  saveTransaction(record: any) {
    const { log, vpTransactions } = this.deps;
    log.debug("Entering VcVerifier.saveTransaction().");
    vpTransactions.set(String(record.state), record);
    log.debug("Leaving VcVerifier.saveTransaction().");
  }

  // The Response Endpoint's 200 body (OpenID4VP 1.0 section 8.2): the
  // `redirect_uri` when there is a page to send the wallet to, and an empty
  // object when the starter named none (#594).
  private responseAnswer(next: string): Record<string, string> {
    const { log } = this.deps;
    log.debug("Entering VcVerifier.responseAnswer().");
    log.debug("Leaving VcVerifier.responseAnswer(). " +
              (next ? 'A page.' : 'None.'));
    return next ? { redirect_uri: next } : {};
  }

  // The three endpoints (the bar door's pages and the result left for the
  // companion, #594), in the order they were registered at load before
  // #50's R1. Called by `common/protocol_stack.ts`.
  /**
   * Registers the Verifier's routes under `/oid4vp`, in the order they were
   * always registered.
   *
   * Called by `common/protocol_stack.ts`.
   *
   * @param app - the shared express application
   */
  registerRoutes(app: any) {
    const { log, logArtifact, baseUrlOf, parseBody, oauthError,
            errorCodes, stats, vpTransactions,
            vpRequests } = this.deps;
    log.debug("Entering VcVerifier.registerRoutes().");
    // The Request Object, fetched by reference (request_uri). Signed, and
    // served with the media type RFC 9101 defines for it.
    app.get('/oid4vp/request/:id', (req, res) => {
      log.debug("Entering the request object endpoint. id=" + req.params.id);
      const state = vpRequests.get(String(req.params.id));
      const record = state ? vpTransactions.get(state) : null;
      if (!record || !record.requestObject) {
        log.debug("Leaving the request object endpoint. No such request.");
        errorCodes.mark(res, 'STS-VC-0035');
        return oauthError(res, 404, 'invalid_request', 'No such Request ' +
                          'Object.');
      }
      this.noteFetch(state, record, req);
      res.status(HttpStatus.OK)
         .type('application/oauth-authz-req+jwt')
         .send(record.requestObject);
      log.debug("Leaving the request object endpoint. Served a signed " +
                "Request Object.");
    });

    // -------------------------------------------------------------------------
    // GET /oid4vp/verifier-certificate — THE VERIFIER'S x509 IDENTITY (#230).
    //
    // What a wallet — or a conformance suite playing one — is configured
    // with before it will accept an x509_san_dns or x509_hash request: both
    // Client Identifiers, the certificate and its chain as the `x5c` will
    // carry them, and the trust anchor (the service Root). Asking for it
    // certifies the Verifier's key exactly as a request would, so the
    // identifiers it answers are the ones the next request carries.
    //
    // **`no-store`**, the rule for every document that publishes key
    // material here. Ungated: everything in it is in every x509 Request
    // Object this realm signs. The x509_san_dns half answers `null` with the
    // refusal where no name can be certified, and the x509_hash half still
    // answers.
    // -------------------------------------------------------------------------
    app.get('/oid4vp/verifier-certificate', async (req, res) => {
      log.debug("Entering the verifier certificate endpoint.");
      res.set('Cache-Control', 'no-store');
      const out: any = {
        client_id_prefix: this.clientIdPrefixFor(''),
        signing_algorithm: '',
        response_uri: baseUrlOf(req) + '/oid4vp/response',
        x509_san_dns: null, x509_hash: null
      };
      const refusals: any[] = [];
      for (const prefix of X509_PREFIXES) {
        try {
          await this.prepareSignedClientId(req, prefix);
          const x = this.x509Material(req, prefix);
          out.signing_algorithm = x.algorithm;
          out[prefix] = {
            client_id: x.clientId,
            dns_name: x.dnsName || null,
            x5c: x.x5c,
            certificate_pem: x.certificate.certificatePem,
            chain_pem: x.certificate.chainPem,
            trust_anchor_pem: x.certificate.anchorPem,
            not_after: x.certificate.notAfter
          };
        } catch (e) {
          log.debug("Caught in the verifier certificate endpoint: " +
                    ((e && e.message) || e));
          refusals.push({ prefix: prefix,
                          error: (e && e.message) || String(e),
                          code: (e && e.code) || 'STS-VC-0112' });
        }
      }
      if (refusals.length) {
        out.refused = refusals.map(function (one) {
          return { prefix: one.prefix, error: one.error };
        });
      }
      if (!out.x509_san_dns && !out.x509_hash) {
        errorCodes.mark(res, refusals[0].code);
        // error-code: none — marked on the line above with the refusal's own
        // code, STS-VC-0110 to STS-VC-0113.
        res.status(HttpStatus.CONFLICT).type('application/json').send(JSON
          .stringify(out));
        log.debug("Leaving the verifier certificate endpoint. Neither.");
        return;
      }
      res.status(HttpStatus.OK).type('application/json').send(JSON
        .stringify(out));
      log.debug("Leaving the verifier certificate endpoint.");
    });

    // The Response URI (OID4VP section 8.2): response_mode direct_post, so the
    // Authorization Response arrives as a form POST rather than in a URL.
    app.post('/oid4vp/response', async (req, res) => {
      log.debug("Entering the OID4VP response endpoint.");
      let body = parseBody(req);
      // THE CELL THAT HOLDS THE TRANSACTION ANSWERS IT (#98 D10). A wallet
      // posts to the cell nearest IT; the transaction was minted where the
      // browser was, and its `state` — or, for `direct_post.jwt`, the `kid`
      // of the key it was encrypted to, which ends in that state — carries
      // the minting cell's tag. Read before anything is opened or spent.
      let where = String(body.state || '');
      if (!where && body.response) {
        try {
          where = String(JSON.parse(Buffer.from(String(body.response)
            .split('.')[0], 'base64url').toString('utf8')).kid || '');
        } catch (e) {
          log.debug("Caught in the OID4VP response endpoint: " +
                    ((e && e.message) || e));
          where = '';
        }
      }
      if (cellPlacement.relayIfElsewhere(req, res, where, 'oid4vp-response')) {
        log.debug("Leaving the OID4VP response endpoint. Relayed.");
        return undefined;
      }
      // A `direct_post.jwt` answer (section 8.3.1): one `response`, a JWE to
      // the transaction's own key, which its header's `kid` names (#187).
      const opened = this.openEncryptedResponse(body);
      if (!opened.ok) {
        errorCodes.mark(res, 'STS-VC-0096');
        return oauthError(res, 400, 'invalid_request', opened.why);
      }
      body = opened.body;
      const state = String(body.state || '');
      let record = vpTransactions.get(state);
      // A sign-in is held to its response mode as the bar door is
      // (2026-10-12): a sign-in that asked for an encrypted answer takes no
      // plaintext one (OpenID4VC HAIP 1.0 section 5.1).
      if (record &&
          (record.responseMode === 'direct_post.jwt') !== opened.encrypted) {
        log.debug("Leaving the OID4VP response endpoint. The response " +
                  "mode was not the one asked for.");
        errorCodes.mark(res, 'STS-VC-0096');
        return oauthError(res, 400, 'invalid_request',
          'This Authorization Request asked for response_mode ' +
          record.responseMode + ', and the response ' +
          (opened.encrypted ? 'is' : 'is not') + ' encrypted (OpenID4VP ' +
          'section 8.3.1).');
      }
      // A TRANSACTION EXPIRES WHEN IT SAYS: a sign-in's since #38, every
      // other's since 2026-12-22. The sweep runs when the next one is
      // built, so until then a late answer to one was still verified.
      if (record && record.expires < Date.now()) {
        record = null;
      }
      if (!record) {
        log.debug("Leaving the OID4VP response endpoint. Unknown state.");
        errorCodes.mark(res, 'STS-VC-0036');
        return oauthError(res, 400, 'invalid_request',
          'Unknown or expired state: this Verifier has no such Authorization ' +
          'Request outstanding.');
      }
      // A SIGN-IN'S TRANSACTION IS ANSWERED ONCE (2026-09-17, #38): the
      // verdict decides WHO a waiting browser is about to be signed in as,
      // and a second presentation replacing the first after the page has
      // shown it would be exactly the swap a sign-in must not allow. Any
      // other verification keeps the answer it ACCEPTED (2026-12-22), and
      // may be tried again after a refusal. This reads what is recorded;
      // takeAnswer() is what holds against two at once.
      if (record.signIn && record.verdict) {
        log.debug("Leaving the OID4VP response endpoint. A sign-in's " +
                  "transaction was answered twice.");
        errorCodes.mark(res, 'STS-VC-0057');
        return oauthError(res, 400, 'invalid_request',
          'This Authorization Request is a sign-in and has already been ' +
          'answered. Start the sign-in again for a new one.');
      }
      const already = this.acceptedAlready(record)
        ? VcVerifier.answeredAlready()
        : (record.signIn ? await this.takeAnswer(record) : null);
      if (already) {
        errorCodes.mark(res, already.errorCode);
        log.debug("Leaving the OID4VP response endpoint. Answered already.");
        // error-code: none — marked above, with the refusal's own.
        return oauthError(res, already.status, already.error, already.why);
      }
      if (body.error) {
        // The wallet refused, which is a legitimate answer (section 8.4).
        record.verdict = { ok: false, refused: true, error: String(body.error),
                           errorDescription: String(body.error_description ||
                                                    ''),
                           checks: [], at: new Date().toISOString() };
        if (record.signIn) {
          record.signIn.outcome = {
            ok: false, errorCode: 'STS-VC-0037', username: '', subject: '',
            reason: Sentence.say('refusals.wallet.declined',
                                 { error: String(body.error) }),
            reasonMessage: Sentence.say('refusals.wallet.declined',
                                        { error: String(body.error) })
              .message() };
        }
        // THROUGH THE STORE, so the verdict is not a fact only this process
        // holds: `vpTransactions` is `realms.map({persist})` and its journal
        // sees `set()` rather than a field stamped on the object it handed out.
        // The status endpoint a wallet polls may well be answered by another
        // process, which would otherwise report the transaction as still
        // outstanding for ever.
        vpTransactions.set(state, record);
        errorCodes.mark(res, 'STS-VC-0037');
        res.status(HttpStatus.OK).type('application/json').send(JSON.stringify(
          this.responseAnswer(this.afterResponseUri(req, record, ''))));
        log.debug("Leaving the OID4VP response endpoint. The wallet refused: " +
                  body.error);
        return;
      }

      // A SELF-ISSUED ID TOKEN (SIOPv2, #129) — alone, or beside a
      // presentation — is answered by its own method.
      if (String(record.responseType || '').split(' ')
            .indexOf('id_token') >= 0) {
        await this.answerSelfIssued(req, res, record, body);
        log.debug("Leaving the OID4VP response endpoint. Self-issued.");
        return;
      }
      // vp_token is a JSON object keyed by the DCQL credential query id, each
      // value an array of presentations (section 8.1). Read, verified in the
      // format its query asked for — so answering a jwt_vc_json query with an
      // SD-JWT (or the reverse) is refused rather than silently handled by the
      // other code path — and checked for revocation and status, by
      // verifyAnswer(), which the Digital Credentials API door shares.
      const answer = await this.verifyAnswer(record, body.vp_token,
                                             { aud: record.clientId,
                                               kid: opened.kid || '' });
      if (!answer.shapeOk) {
        if (record.signIn) {
          this.recordAnswer(record, answer, String(record.responseMode));
        } else {
          record.verdict = {
            ok: false, at: new Date().toISOString(),
            checks: [{ name: 'vp_token', ok: false, detail: answer.why }]
          };
          vpTransactions.set(state, record);  // through the store, as above
        }
        errorCodes.mark(res, 'STS-VC-0038');
        res.status(HttpStatus.BAD_REQUEST).type('application/json').send(JSON
          .stringify({
          error: 'invalid_request',
          error_description: 'vp_token is not the JSON object OID4VP ' +
              'section 8.1 defines: ' + answer.why
        }));
        log.debug("Leaving the OID4VP response endpoint. Malformed vp_token.");
        return;
      }
      const verified = answer.verified;
      if (!record.signIn) {
        const lost = this.acceptedAlready(record)
          ? VcVerifier.answeredAlready()
          : (verified.ok ? await this.takeAnswer(record) : null);
        if (lost) {
          errorCodes.mark(res, lost.errorCode);
          log.debug("Leaving the OID4VP response endpoint. Answered while " +
                    "this one was verified.");
          // error-code: none — marked above, with the refusal's own.
          return oauthError(res, lost.status, lost.error, lost.why);
        }
      }
      // A SIGN-IN'S SECOND VERDICT (#38): whom, if anybody, this signs in.
      // The browser that started the sign-in reads it; a same-device wallet
      // is handed a one-time `response_code` to take that browser back with
      // (OID4VP section 8.2), and only its SHA-256 is kept.
      let responseCode = '';
      if (record.signIn) {
        const outcome = this.recordAnswer(record, answer,
                                          String(record.responseMode));
        if (outcome.ok) {
          responseCode = this.deps.randomId(24);
          record.signIn.responseCodeHash =
            stsCrypto.credentialDigest(responseCode);
          vpTransactions.set(state, record);  // through the store, as above
        }
      } else {
        record.verdict = {
          ok: verified.ok,
          at: new Date().toISOString(),
          checks: verified.checks,
          claims: verified.claims,
          disclosed: VcVerifier.claimNames(verified.disclosed),
          extraDisclosed: VcVerifier.claimNames(verified.extraDisclosed),
          requested: record.requested || [],
          vct: VcVerifier.claimText(verified.vct),
          sub: VcVerifier.claimText(verified.sub),
          // Its digest, never the presentation (#614).
          presentationDigest: VcVerifier.presentationDigestOf(
            answer.presentation)
        };
        vpTransactions.set(state, record);  // through the store, as above
      }
      logArtifact('OID4VP verification result',
                  verified.ok ? 'accepted' : 'REFUSED', record.verdict);

      if (!verified.ok) {
        // Section 8.4: an invalid presentation is invalid_request. The failing
        // checks go in the description, because a wallet developer cannot fix
        // "no".
        const failed = verified.checks.filter((c) => { return !c.ok; });
        const failedText = failed.map((c) => {
          return c.name + ' — ' + c.detail;
        }).join(' | ');
        // WHY, AND WHAT TO DO (#653): what the issued register knows about a
        // credential of this realm's that the list refused — said in the
        // checks for a JOSE credential (statusCheck()), and from the
        // sign-in's outcome for an ldp_vc, whose row only a sign-in finds —
        // and where a new one is issued.
        const outcome = record.signIn && record.signIn.outcome;
        const disowned = (outcome && outcome.disowned) ||
                         verified.statusDisowned || null;
        // A refusal whose only failed check is the issuer certificate's
        // revocation is named for that, so an operator is sent to the
        // certificate rather than to the wallet.
        errorCodes.mark(res, (verified.revocationRefused && failed.length === 1)
          ? 'STS-PKI-0129' : verified.statusRefused ?
          (verified.statusErrorCode || 'STS-VC-0072') : 'STS-VC-0041');
        res.status(HttpStatus.BAD_REQUEST).type('application/json').send(JSON
          .stringify({
          error: 'invalid_request',
          error_description: 'The presentation was refused: ' +
            failedText +
            (disowned && failedText.indexOf(disowned.reason) < 0
              ? ' | Credential register — why: ' +
                disowned.reason : '') +
            (disowned && disowned.reissue
              ? '. Get a new credential issued at ' + this.reissueUrl(req)
              : '')
        }));
        log.debug("Leaving the OID4VP response endpoint. Refused " +
                  failed.length +
            " check(s).");
        return;
      }
      // -----------------------------------------------------------------------
      // The holder, recorded — and a directory entry for them, which is the
      // whole of what this call is for.
      //
      // BELOW the refusal above, deliberately: this is the funnel that means "a
      // credential was accepted", so a presentation that failed a check gets no
      // record, exactly as a wrong password does not. That is what keeps
      // /admin/users a list of identities that got somewhere rather than of
      // ones that were tried.
      //
      // AND THIS CALL IS NOT THE SIGN-ON. What is recorded here is narrower
      // and true: an identity presented a credential and it verified. No
      // session starts HERE — this request is the wallet's, and a cookie set
      // on it would land in the wallet rather than in the browser somebody is
      // signing in with. Since 2026-09-17 (#38) a presentation made for a
      // sign-in CAN start a session, in the browser that asked for it, at
      // `/authn/wallet/wait` (`vc_signin.ts`); `tls_server.js` drew the same
      // line for a verified client certificate, which became a sign-on at
      // `GET /tls/sign-in`.
      //
      // The identity is the credential's SUBJECT, which is usually a DID (an
      // ldp_vc names its subject `did:jwk:…`) and is whatever the credential
      // says otherwise. A presentation with no readable subject records nothing
      // rather than a blank: recordAuthentication() drops an empty identity, so
      // the guard here is only to save the call.
      //
      // **A PRESENTATION THAT SIGNS SOMEBODY IN IS NOT RECORDED HERE**
      // (2026-09-17, #38). It is recorded when the browser that started the
      // sign-in comes back for its session, by `startSession()`, which
      // records every sign-in itself with the session id on it — recording
      // it here as well would count one sign-in twice, the defect federation
      // and SPNEGO each fixed the same way. A sign-in nobody comes back for
      // is on this transaction's verdict and nowhere else. Everything that
      // does NOT sign anybody in — the bar door's presentations, and a
      // sign-in's presentation of a credential that cannot — is recorded
      // exactly as it always was.
      const signsIn = !!(record.signIn && record.signIn.outcome &&
                         record.signIn.outcome.ok);
      if (verified.sub && !signsIn) {
        stats.recordAuthentication({
          presented: verified.sub,
          protocol: 'OpenID4VP',
          method: 'verifiable presentation (' + (record.format || 'dc+sd-jwt') +
                  ')',
          client_id: record.clientId || '',
          // Which kind of application that client_id names. Without it the
          // funnel files every client_id it is handed as an OAuth client, and
          // the mock Verifier is not one — it is the OID4VP verifier this
          // service configures at oid4vp.clientId.
          applicationKind: 'oid4vp-verifier',
          note: 'A presentation that verified against every check this ' +
                'Verifier makes. It started no session: ' +
                (record.signIn
                  ? 'it was made to sign in, and ' +
                    record.signIn.outcome.reason
                  : 'it was made for a verification, which signs nobody ' +
                    'in — a wallet signs in at /authn/wallet.')
        });
      }
      res.status(HttpStatus.OK).type('application/json').send(JSON.stringify(
        this.responseAnswer(this.afterResponseUri(req, record,
                                                  responseCode))));
      log.debug("Leaving the OID4VP response endpoint. Accepted.");
    });

    log.debug("Leaving VcVerifier.registerRoutes().");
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
const slot = new InstanceSlot<VcVerifier>(
  'oid4vc/vc_verifier',
  () => new VcVerifier(VcVerifier.defaultDeps()),
  null,
  helpers.log);

// ROUTES ARE REGISTERED BY THE COMPOSITION ROOT (#50, R1): requiring this
// module no longer registers anything. `common/protocol_stack.ts` calls the
// exported `registerRoutes(app)` at the point in the route order where
// requiring this module used to register them.

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * The OpenID4VP Verifier and the verification half of the wallet sign-in.
 *
 * @namespace
 */
export = {
  registerRoutes: slot.forward('registerRoutes'),
  VcVerifier: VcVerifier,
  /**
   * Installs the instance the composition root built (#50, R2).
   *
   * @param instance - the instance the facades forward to
   */
  installInstance: (instance: VcVerifier): void => slot.install(instance),
  /**
   * Says where the installed instance came from: `root`, `default`, or `none`.
   *
   * @returns the origin label
   */
  instanceOrigin: (): string => slot.origin(),
  verifyPresentation: slot.forward('verifyPresentation'),
  // The issuer algorithms, the synchronous verifier's classical half and
  // every one the asynchronous verifier takes, for tests/jose_pq_surfaces.js
  // (#2685).
  ISSUER_ALGORITHMS: { classical: ISSUER_ALGS.slice(),
                       all: ALL_ALGS.slice() },
  // For tests/revocation_status.js, which asks it about a revoked certificate.
  issuerCertificateRevocation: slot.forward('issuerCertificateRevocation'),
  buildVpRequest: slot.forward('buildVpRequest'),
  buildVpRequestAsync: slot.forward('buildVpRequestAsync'),
  prepareRequestSigner: slot.forward('prepareRequestSigner'),
  // SIOPv2 and the Client Identifier prefixes (#129).
  signedClientId: slot.forward('signedClientId'),
  verifierAttestation: slot.forward('verifierAttestation'),
  // The x509 Client Identifier Prefixes (#230), for `vc_signin.ts` and the
  // tests.
  prepareSignedClientId: slot.forward('prepareSignedClientId'),
  x509Material: slot.forward('x509Material'),
  x509DnsNameFor: slot.forward('x509DnsNameFor'),
  clientIdPrefixFor: slot.forward('clientIdPrefixFor'),
  federationVerifierMetadata: slot.forward('federationVerifierMetadata'),
  vpDcqlQuery: slot.forward('vpDcqlQuery'),
  // THE SIGN-IN'S HALF (2026-09-17, #38), for `vc_signin.ts` and its test:
  // the request a sign-in asks with, how a wallet is handed it, whom a
  // presentation signs in, and the transaction read and written back
  // through the one store.
  signInDcqlQuery: slot.forward('signInDcqlQuery'),
  vpRequestQuery: slot.forward('vpRequestQuery'),
  // THE START AND THE OUTCOME (#587; the only doors since #594), for
  // `mgmt-api/admin_api.ts` and `admin-core/admin_views.ts`.
  startVerification: slot.forward('startVerification'),
  // What a start may name, read by `POST /admin-api/verifications/start`'s
  // document so its closed sets are these lists rather than copies (#86).
  START_VOCABULARY: {
    format: START_FORMATS.slice(),
    by: BY.slice(),
    mode: START_MODES.slice(),
    response_type: RESPONSE_TYPES.slice(),
    response_mode: RESPONSE_MODES.slice(),
    client_id_prefix: SIGNED_CLIENT_ID_PREFIXES.slice()
  },
  verificationOutcome: slot.forward('verificationOutcome'),
  // Where a starter's wallet is sent afterwards (#594), for the start.
  completionUriFor: slot.forward('completionUriFor'),
  recentVerifications: slot.forward('recentVerifications'),
  vpWalletFor: slot.forward('vpWalletFor'),
  // The scheme a wallet app is handed a request under (2026-10-12).
  walletScheme: slot.forward('walletScheme'),
  // A sign-in's Client Identifier prefix (2026-10-12), for `vc_signin.ts`.
  signInClientIdPrefix: slot.forward('signInClientIdPrefix'),
  signInOutcome: slot.forward('signInOutcome'),
  signInFormats: slot.forward('signInFormats'),
  verifyAnswer: slot.forward('verifyAnswer'),
  answerDcApi: slot.forward('answerDcApi'),
  dcApiRequestFor: slot.forward('dcApiRequestFor'),
  transactionFor: slot.forward('transactionFor'),
  saveTransaction: slot.forward('saveTransaction'),
  // For `logout/logout.ts`'s `wallet-signin` family.
  signInsAwaitingCollection: slot.forward('signInsAwaitingCollection'),
  withdrawSignIn: slot.forward('withdrawSignIn')
};
