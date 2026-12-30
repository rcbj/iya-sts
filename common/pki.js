// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: pki.js
//
// ===========================================================================
// A CERTIFICATE AUTHORITY THIS SERVICE MAINTAINS: ONE ROOT, AN INTERMEDIATE
// PER TRUST REALM (since 2026-09-11 — see THE SHAPE OF THE HIERARCHY below).
//
// **WHAT IT WAS FOR FIRST, IN ONE SENTENCE**: RFC 7521 and RFC 7523 let an
// application authenticate with a signed assertion instead of a shared secret,
// and a signing key that nobody vouched for is a key an operator has to move
// by hand. This was the other half — a Root CA, an Intermediate CA and an
// Issuing CA that this service builds and keeps, and a signing key pair per
// application issued from the bottom of it. Every key pair this service
// generates is a leaf of it now (the use cases below).
//
// ---------------------------------------------------------------------------
// THREE TIERS, BUILT IN ONE ACT, AND THAT IS NOT LAZINESS.
//
// A trust chain is only worth anything WHOLE: an Issuing CA with no
// Intermediate above it is a two-tier chain wearing a three-tier name, and a
// half-built hierarchy is exactly the state in which somebody issues a
// certificate that verifies here and nowhere else. So `buildChain()` makes all
// three or none, and a second call REPLACES the hierarchy rather than adding to
// it — with everything already issued from the old one saying so, because a
// leaf whose issuer is gone is a leaf that stopped verifying and there is no
// honest way to hide that.
//
// The three tiers are the `root-ca`, `intermediate-ca` and `issuing-ca`
// PROFILES, taken from `common/crypto_impl/x509.js` rather than written
// out again — same `pathLen` (null, 1, 0), same key usages, same default
// lifetimes. That module is this service's own since #1280, previously a
// copy of the parent project's, and it is not re-synced. A certificate
// issued here is built by that one encoder, so a difference is a
// difference in the arguments rather than in two implementations here.
//
// ---------------------------------------------------------------------------
// WHERE THE PRIVATE KEYS LIVE, AND WHY IT IS NOT A STORE OF THIS MODULE'S OWN.
//
// In `sts_keys`, in the realm's own row, beside the signing keys this service
// already keeps there — sealed under the same key-encryption key, read back by
// the same `keystore.start()`, and shared across the request-worker pool over
// the same IPC channel. `keystore.attachPki()` is the whole of the mechanism
// and its header argues it.
//
// **SO IT INHERITS THE MODE, WHICH IS THE HONEST ANSWER RATHER THAN A GAP.** In
// PRODUCT mode the hierarchy survives a restart, because the keystore persists.
// In DEVELOPMENT mode — the default — it lives exactly as long as the process
// does, which is the same rule the signing key follows and for the same reason:
// a mock is disposable and its credentials are meant to die with it. A page
// that promised otherwise would be promising on behalf of a mode it is not in.
//
// **AND THE ROW IS PER REALM**, declared per realm AT ITS DECLARATION as rule 2
// of the realm design requires (`common/realms.js`). The AUTHORITY is not: the
// Root is shared and the realm boundary is each realm's own Intermediate —
// THE SHAPE OF THE HIERARCHY below records the reversal of the sentence that
// stood here.
//
// ---------------------------------------------------------------------------
// WHAT IS HANDED OUT AND WHAT NEVER IS.
//
// A CA's private key never leaves this module. What leaves is a LEAF: a key
// pair generated for one application, its certificate, and the chain above it —
// handed back ONCE, at issuance, and written onto that application's entry.
// After that this module holds no copy, because holding one would make
// `ou=applications` and this module two answers to "what is that client's
// signing key" and the second one unreadable.
//
// A LIBRARY (rule 3): it registers no route. It requires `config`, `crypto`,
// `keystore`, `realms`, `error_codes`, `cluster/cluster_capabilities` and
// `pkijs` — none of which requires it back — so it is a LEAF and anything
// here may require it. The engines (`x509`, `key_material`, `pqc_x509`,
// `pqc`) are not required here: they are reached through `crypto.js`
// (#2647 P3). They are this service's own since #1280 (`pqc.js` and
// `pqc_x509.js` since #363), previously copies, and are not re-synced.
// ===========================================================================

// A LOGGER OF ITS OWN rather than helpers.js's, for `keystore.js`'s reason one
// file along: this module is required by `oauth-oidc/assertion_grant.js`, which
// is on the token endpoint's path, and a require of `helpers.js` here would put
// the whole key-set proxy behind a module whose only job is certificates.
// `crypto.js`, `config.js` and `keystore.js` all make their own for the same
// reason.
const bunyan = require('bunyan');
// THE BOUND ON A BUILD'S WAIT, carried to the builds a build starts (CI run
// #250; see `buildWaitFrame()`).
const { AsyncLocalStorage } = require('async_hooks');
const config = require('./config');

const log = bunyan.createLogger({
  name: 'pki',
  level: config.value('global.logLevel')
});

// THE ONE PLACE THIS SERVICE SIGNS AND HASHES. Used here for the thumbprints,
// the JWK canonicalisation, and since #453 for every certificate parse, key
// import and digest this file makes — node's own `crypto` is not required
// here. The certificate encoding is x509.js's, reached through crypto.js
// (below). One encoder, not a second written in this file.
const stsCrypto = require('./crypto');
const keystore = require('./keystore');
const realms = require('./realms');
// The error-code registry, a LEAF that requires nothing here. A refusal this
// module RETURNS carries its code NON-ENUMERABLY through `mark()` — these
// results are serialised to `/admin-api` clients whole, and a code must never
// reach a client — and `errorCodes.codeOf(result)` reads it back. A failure
// with no caller to hand it to is `tag()`ged onto its log line instead: this
// module does not require `audit.js`, for the leaf rule above.
const errorCodes = require('./error_codes');
// THE NAMES A LEAF GIVES ITS HOLDER (#1827): `urn:sts:application:`,
// `urn:sts:person:`, `urn:sts:sa:`, `urn:sts:federation:` — one table, a leaf
// that requires only `config` and `bunyan`, so it closes no cycle here.
const SubjectUrn = require('./subject_urn');
// THE MODE, for SHA-1 certificate signatures, which are development's (#181).
// A LEAF (`config` and `error_codes` only), so no cycle.
const mode = require('./mode');
// THE ISSUED REGISTER'S DISPLACED RECORD (#185), shared with the cluster
// merge. A LEAF (`config` and bunyan), already loaded through `keystore.js`,
// which requires it at load.
const pkiMerge = require('./pki_merge');
// The unit of work a hierarchy's change belongs to (#1590 P3); a leaf.
const writeScope = require('../persistence/write_scope');
// NO ENGINE IS REQUIRED HERE (#2647 P3, 2026-12-11). The X.509 encoder
// (`x509.js`), the key material (`key_material.js`) and the post-quantum
// encodings (`pqc.js`, `pqc_x509.js`) are reached through `crypto.js`, whose
// `x509…`, `keyMaterial…`, `pqcX509…` and `pqc…` functions and tables are
// those engines' own, forwarded unchanged (`crypto_impl/door_pki.js`). The
// one engine file required is the algorithm registry, which is pure data
// (#2647's rule 2 names it as the exception).
const algorithmRegistry = require('./crypto_impl/algorithm_registry');
// An npm leaf, for one reading node cannot make: the SubjectPublicKeyInfo of a
// certificate whose key OpenSSL does not parse, which `certificateHoldsKey()`
// compares against a registered post-quantum JWK.
const pkijs = require('pkijs');

// THE CA KEYS IN THE HSM (ASVS 5.0.0 13.3.3): `x509.js` signs with a key it
// does not hold through the slot this module fills, here at load — the
// reference test and the token's signature, both `crypto.js`'s. x509.js's
// header argues the slot; `pki_revocation.js` reaches it through x509.js.
// The fill goes through `crypto.js`'s `x509SetExternalSigner()` (#2647 P3):
// the slot stays in `x509.js`, and this module still fills it. `crypto.js`
// could fill it at its own load — the signer is its own `isHsmKey()` and
// `hsmX509SignatureAsync()` — but that would install it earlier and in
// every process that loads `crypto.js`, which is a change of WHEN, and P3
// changes no behaviour. So the one wiring call stays here, at this
// module's load, as before.
stsCrypto.x509SetExternalSigner({
  holds: function (privatePem) {
    log.debug("Entering holds().");
    log.debug("Leaving holds().");
    return stsCrypto.isHsmKey(privatePem);
  },
  sign: function (privatePem, sig, data) {
    log.debug("Entering sign().");
    log.debug("Leaving sign().");
    return stsCrypto.hsmX509SignatureAsync(privatePem, sig, data);
  }
});
// The DER reader pkijs is built on, for the two sigstore extensions pkijs
// does not parse itself (#170).
const asn1js = require('asn1js');
// The table of what active-active mode depends on, for `pki.agreement` (at the
// bottom of this file). A LEAF over config and bunyan.
const capabilities = require('../cluster/cluster_capabilities');

// ---------------------------------------------------------------------------
// THE THREE TIERS. The `profile` names an entry in `x509.js`'s PROFILES
// table, which is where the basicConstraints, the key usages and the
// default lifetime come from, so a change to what an Intermediate CA IS
// happens in that one table.
//
// `order` is the position from the ROOT downwards, which is the order they are
// built in and the reverse of the order they are sent in a chain. Both
// spellings exist in the wild and getting them the wrong way round produces a
// chain that every validator refuses with a message about the leaf.
// ---------------------------------------------------------------------------
/**
 * The three tiers of the hierarchy (Root, Intermediate, Issuing), each with
 * the `x509.js` profile it is issued under and its `order` from the Root
 * down.
 */
const TIERS = [
  { id: 'root', order: 0, profile: 'root-ca', label: 'Root CA',
    what: 'The trust anchor. Self-signed, the longest-lived of the three, ' +
          'and the only certificate in the hierarchy a relying party has to ' +
          'be given out of band — everything below it travels in the chain.' },
  { id: 'intermediate', order: 1, profile: 'intermediate-ca',
    label: 'Intermediate CA',
    what: 'Signed by the Root. It exists so that the Root\'s key can be used ' +
          'once and then left alone: a compromise here is repaired by ' +
          'reissuing this tier, and a compromise of the Root is not repaired ' +
          'at all. pathLen is 1, so it may sign one more CA and no deeper.' },
  { id: 'issuing', order: 2, profile: 'issuing-ca', label: 'Issuing CA',
    what: 'Signed by the Intermediate, and the only tier that signs anything ' +
          'this service hands out. pathLen is 0 — it signs LEAVES and no ' +
          'further CA, which is what makes "an application certificate ' +
          'cannot be used to mint another" a property of the encoding rather ' +
          'than of this service\'s manners.' }
];

/**
 * The ids of `TIERS`, in order.
 */
const TIER_IDS = TIERS.map(function (one) { return one.id; });

// ===========================================================================
// THE SHAPE OF THE HIERARCHY (2026-09-11), AND THE SENTENCE IT REVERSED.
//
// Until this date the three tiers were PER REALM and this file said, at
// length, that a CA shared across realms would be "one authority vouching for
// several identity services, which is the one thing a realm boundary exists to
// prevent". **That is reversed deliberately and by request**, and what replaces
// it is not a weaker claim but a different one:
//
//        Root CA                          ONE, service-wide
//        ├── Intermediate — process       for what belongs to no realm
//        │    └── Issuing: TLS
//        ├── Intermediate — realm ""      the default realm
//        │    ├── Issuing: JOSE signing
//        │    ├── Issuing: XML signing
//        │    ├── Issuing: application assertions
//        │    └── …SPIFFE, remote PEP TLS, ACME, EST, SCEP, TLS client
//        │         (USE_CASES below; SPIFFE moved here from the process
//        │         branch, and the other five arrived on 2026-09-13)
//        └── Intermediate — realm acme    …and one per realm, unique
//
// **THE BOUNDARY MOVED DOWN A TIER AND IT HAD TO BE MOVED IN CODE AS WELL.**
// With one Root, "this certificate chains to our Root" is true of every realm's
// leaves, so it stopped being a realm boundary the moment the Root was shared.
// `verifyLeaf()` therefore requires the path to pass through THIS SCOPE'S OWN
// INTERMEDIATE, and a leaf from another realm is refused there rather than
// being accepted by an anchor check that is now too weak. That is the single
// most important consequence of this change: **an anchor test that was a
// boundary became an anchor test that is not one**, and a reader who assumed
// the old rule still held would have written a check that passes for every
// certificate this service has ever issued.
//
// What the shared Root buys is what was asked for: one trust anchor an
// operator installs once, under which every key this service holds — in every
// realm, for every use case — is a leaf with a path.
// ===========================================================================

// The two rows that are not a realm's. A realm id is `[a-z0-9-]` and must
// start with a letter or a digit (`realms.js` enforces it), so a leading `*`
// cannot collide with one — which is what lets these share `keystore`'s one
// `pki:` row family rather than needing a table of their own.
/**
 * The scope id of the service's own row, which holds the Root. The leading
 * `*` cannot collide with a realm id.
 */
const SERVICE_SCOPE = '*service';
/**
 * The scope id of the process branch, the Intermediate beside the realms'
 * that signs what every realm shares (a TLS certificate, for one).
 */
const PROCESS_SCOPE = '*process';

// ---------------------------------------------------------------------------
// THE USE CASES: ONE ISSUING CA EACH.
//
// A use case is a FAMILY of key material with one reason to exist, and it gets
// an Issuing CA of its own so that an operator can narrow, reissue or replace
// one without touching the rest. Cutting them any finer — an Issuing CA per
// ALGORITHM — was considered and refused: the eleven post-quantum keys alone
// would then be eleven authorities, and what an operator actually wants to say
// is "reissue what signs my tokens", not "reissue what signs my ES384".
//
// `scope` is which Intermediate signs it, and it is a property of the KEY
// rather than a filing decision: a TLS certificate is served on a socket every
// realm answers on, so a realm's Intermediate signing it would be one realm
// vouching for every other realm's front door.
//
// **`assertions` IS THE OLD `issuing` TIER UNDER A NEW NAME**, and that is why
// the compatibility shape below still reports three tiers: everything this
// module did before this change it still does, through that use case.
// ---------------------------------------------------------------------------
/**
 * The use cases, each a family of key material with an Issuing CA of its
 * own; `scope` says which kind of Intermediate signs it.
 */
const USE_CASES = [
  { id: 'jose', scope: 'realm', label: 'JOSE signing',
    cn: 'JOSE Signing CA',
    what: 'The keys this realm signs JWTs with — the RSA key behind RS256, ' +
          'the four ECDSA curves, both Edwards curves, and the twelve ' +
          'post-quantum keys when they are made. What a client verifies ' +
          'against /oauth2/jwks.' },
  { id: 'xml', scope: 'realm', label: 'XML signing',
    cn: 'XML Signing CA',
    what: 'What signs an XML document: SAML 2.0 and 1.1 assertions and ' +
          'responses, WS-Federation, WS-Trust, and the per-service-provider ' +
          'metadata. It is a SEPARATE authority from the one above even ' +
          'though one RSA key does both jobs today — a relying party that ' +
          'trusts this service for SAML has not thereby said anything about ' +
          'its OAuth tokens, and two Issuing CAs are how that is sayable.' },
  { id: 'assertions', scope: 'realm', label: 'Application assertions',
    cn: 'Application Assertion CA',
    what: 'The signing key pairs issued to APPLICATIONS for RFC 7521 and RFC ' +
          '7523 — a client assertion, or a JWT bearer authorization grant. ' +
          'This is the Issuing CA this module had before the hierarchy grew ' +
          'the others, under a name that says which of the five it is.' },
  // **RSA BY PREFERENCE UNTIL THE LISTENER ITSELF MOVES (#2529).** A TLS
  // 1.2 or 1.3 server offers a certificate only if the signature ON it is
  // one the client listed in signature_algorithms (OpenSSL's
  // check_cert_usable()), and this listener's key is RSA. Under an
  // ec-p384 Issuing CA its RSA leaf was ECDSA-signed, and every client
  // that lists RSA alone (tlsfuzzer's scripts, older stacks) got
  // handshake_failure. Moving the listener to EC P-384 is its own change,
  // with an upgrade pin; until then this CA stays RSA-3072 out of the box.
  { id: 'tls', scope: 'process', label: 'TLS listeners',
    cn: 'TLS Issuing CA',
    keyAlg: 'rsa-3072', signatureAlg: 'sha256-rsa',
    what: 'The certificate served on LDAPS 636, on the main port when ' +
          'global.https is on, and on the embedded debugger\'s listener — ' +
          'the 8443 and 9443 listeners this use case is still named for ' +
          'were deleted on 2026-09-16. ' +
          'PROCESS-scoped because those sockets are: one certificate answers ' +
          'every realm, so a realm\'s Intermediate signing it would make one ' +
          'realm vouch for every other realm\'s front door.' },
  // **THE CHANNEL BETWEEN CELLS (#98, 2026-09-28).** A service deployed as
  // cells talks to itself across regions — a request relayed to the cell
  // that owns it, a subject's state asked of its home, a revocation pushed
  // to every cell — over mutual TLS on `cells.port`. Every node of every cell
  // presents a leaf from THIS authority, in both roles, and accepts a peer
  // only when its leaf came from here: "chains to the service Root" is true
  // of every certificate this service issues, a person's TLS client
  // certificate included, and is not a statement that the peer is a cell.
  // PROCESS-scoped for `tls`'s reason — the channel answers for the service,
  // not a realm — and the process branch is in the global tier, so every
  // cell holds the same authority. Its leaves are SHORT-LIVED and never
  // recorded (`issueUnder()`, the SVID arrangement): a node re-mints its own
  // on a scheduler job, and a lost node's leaf simply expires.
  //
  // **BUILT ONLY IN A SERVICE DEPLOYED AS CELLS** (`multiCellOnly`,
  // `useCasesFor()`): a single-cell service has no channel, and an authority
  // it never used made every stored process branch incomplete on its next
  // start — a top-up write nobody asked for (tests/key_residency.js found the
  // stray `pki:default` row). Turning cells on tops the branch up.
  { id: 'cell', scope: 'process', label: 'Inter-cell channel',
    multiCellOnly: true,
    cn: 'Inter-cell Issuing CA',
    what: 'The certificates the nodes of a service deployed as cells ' +
          'present to each other on the inter-cell channel (cells.port), as ' +
          'server and as client, each naming its cell in a urn:sts:cell: ' +
          'subjectAltName. Short-lived, re-minted by each node, and never ' +
          'recorded. A peer is accepted only with a leaf from this ' +
          'authority. Unused in single-cell mode.' },
  // **THE ONE USE CASE WITH ROOM BENEATH IT (2026-09-11).** Every other
  // Issuing CA here signs LEAVES and nothing else, which is what `pathLen: 0`
  // in the `issuing-ca` profile says. This one signs leaves AND, for
  // `NewDownstreamX509CA` on the SPIRE Server API, one further CA — so it
  // carries `pathLen: 1` and the Intermediate above it is widened to match
  // (see `intermediatePathLen()`). Without both numbers the downstream CA
  // encodes perfectly and every path builder refuses the chain with a message
  // about path length that names neither certificate.
  // **AND A USE CASE WITH A KEY ALGORITHM OF ITS OWN** (the TLS listeners'
  // and SCEP's are the others, since #2529), for the reason
  // `spiffe/spiffe_ca.ts`'s header gives at length and which is why the
  // `x509.js` is here at all: EC P-256 is what SPIRE issues and what
  // the X509-SVID specification recommends, and `node-forge` — what this
  // service used before that module arrived — cannot sign with an EC key at
  // all. It is a PREFERENCE and not an override: an operator who chose an
  // algorithm for the branch, on /admin/pki or through `pki.keyAlgorithm`,
  // gets the one they chose for every Issuing CA in it including this one.
  // See `algorithmsForUseCase()`.
  { id: 'spiffe', scope: 'realm', label: 'SPIFFE authority',
    cn: 'SPIFFE Issuing CA', pathLen: 1,
    keyAlg: 'ec-p256', signatureAlg: 'sha256-ecdsa',
    what: 'The X.509 authority every X509-SVID minted in this realm is ' +
          'signed by. REALM-scoped since 2026-09-11 \u2014 it was under the ' +
          'process Intermediate, self-signed and outside this tree entirely ' +
          'before that. The trust ANCHOR is unaffected by the move and that ' +
          'is the point: the bundle publishes the service Root, which every ' +
          'realm shares, so an SVID signed by any realm\'s authority ' +
          'verifies against one anchor while its chain still says which ' +
          'realm issued it.' },
  // **THE LISTENER CERTIFICATE OF A REMOTE XACML PEP (2026-09-13).** The only
  // use case whose leaves are served by a process this service does not run,
  // and the reason it is REALM-scoped rather than beside `tls`: a remote PEP
  // registers against ONE realm's PDP and enforces that realm's policy, so the
  // authority vouching for its front door is that realm's. `tls` is
  // process-scoped because its sockets answer every realm; a PEP's answers
  // one. A leaf from here certifies `serverAuth` and nothing else, and it is
  // issued with `issueTlsServerKeyPair()` below — the one door in this module
  // that hands a SERVER private key to something that is not this service.
  { id: 'pep-tls', scope: 'realm', label: 'Remote PEP listeners',
    cn: 'Remote PEP TLS Issuing CA',
    what: 'The certificates a remote XACML Policy Enforcement Point serves ' +
          'on its HTTPS listener. REALM-scoped because a remote PEP ' +
          'registers against one realm and enforces that realm\'s policy, ' +
          'so the authority vouching for its front door is that realm\'s. ' +
          'Issued to a REGISTERED PEP from /admin/xacml/peps or POST ' +
          '/admin-api/xacml/issue-pep-certificate; the private key is ' +
          'handed over once and this service keeps no copy.' },
  // **A CUSTOM LISTENER'S CERTIFICATE (#99 2026-10-02, #472 2026-10-07).**
  // REALM-scoped for `pep-tls`'s reason: the authority vouching for a
  // listener's front door is that of the realm that owns it — a realm's own
  // listener its realm's, a service listener (`listeners.custom`) the default
  // realm's. Issued by `tls/listeners.js` through `issueTlsServerKeyPair()`,
  // one slot per listener per node — each node presents a key of its own,
  // and a slot per node keeps one node's issuance from superseding (and
  // revoking) another's.
  { id: 'realm-tls', scope: 'realm', label: 'Custom listeners',
    cn: 'Realm Listener TLS Issuing CA',
    what: 'The certificates a custom HTTPS listener presents (#472: ' +
          'listeners.custom for the service\'s, listeners.realm for a ' +
          'realm\'s own) when its definition names no certificate files, ' +
          'for its hostnames. REALM-scoped because a listener belongs to ' +
          'one realm — the default realm, for the service\'s. One per ' +
          'listener per node; the private key never leaves the node that ' +
          'serves it.' },
  // **THE REALM'S KDC, FOR PKINIT (#179, 2026-10-05).** A PKINIT reply is a
  // CMS SignedData the client verifies against this service's Root, and RFC
  // 4556 section 3.2.4 has it require that the KDC's certificate name the
  // ticket-granting service of the realm it asked (an id-pkinit-san
  // `krbtgt/REALM@REALM`) or carry id-pkinit-KPKdc — this authority's leaves
  // carry both. REALM-scoped because a KDC answers one trust realm's Kerberos
  // realm, and an Issuing CA of its own because "this certificate may answer
  // PKINIT as the realm's KDC" is a power over every client that trusts the
  // Root: no other authority here issues it, and the enrollment protocols
  // refuse the `kdc` profile for the same reason. One leaf per realm per
  // process, issued by `issueKdcKeyPair()` on first use, its private key held
  // in that process's memory and nowhere else.
  { id: 'kdc', scope: 'realm', label: 'Kerberos KDC (PKINIT)',
    cn: 'Kerberos KDC Issuing CA',
    what: 'The certificate this realm\'s KDC signs its PKINIT replies with ' +
          '(RFC 4556): id-pkinit-KPKdc in its extended key usage and the ' +
          'realm\'s ticket-granting service, krbtgt/REALM@REALM, in an ' +
          'id-pkinit-san. One per process, made when PKINIT is first used; ' +
          'the private key never leaves the process that made it.' },
  // **THE THREE ENROLLMENT PROTOCOLS (2026-09-13).** One Issuing CA per
  // protocol rather than one for all three, for the reason `jose` and `xml`
  // are two: a relying party that trusts what ACME issued has said nothing
  // about what SCEP issued, and an operator who has to stop trusting one
  // protocol's certificates wants a CA to distrust and a CRL to read rather
  // than a filter over serials. What a certificate from any of them CONTAINS,
  // and for whom it may be issued, is `common/cert_enrollment.ts`'s and the
  // same for all three; `issueEnrolled()` below is the door they sign through.
  { id: 'acme', scope: 'realm', label: 'ACME enrollment',
    cn: 'ACME Issuing CA',
    what: 'Certificates issued over ACME (RFC 8555) at /enroll/acme, to a ' +
          'person or application entry an External Account Binding key was ' +
          'issued for. Every leaf names that entry in a urn:sts:person: ' +
          '(urn:sts:sa: for a service account) or urn:sts:application: ' +
          'subjectAltName.' },
  { id: 'est', scope: 'realm', label: 'EST enrollment',
    cn: 'EST Issuing CA',
    what: 'Certificates issued over EST (RFC 7030) at /.well-known/est, to ' +
          'the entry a password, client secret or realm-issued client ' +
          'certificate authenticated, or — for an administrator — to the ' +
          'entry the request names. The one enrollment path on which this ' +
          'service may generate the key pair (/serverkeygen).' },
  // **AN RSA PREFERENCE, SPIFFE'S MECHANISM THE OTHER WAY ROUND (#2529).**
  // SCEP is RSA from end to end in the clients that speak it: the request
  // is enveloped to an RSA RA certificate, and a client renewing checks its
  // own certificate against this CA with whatever its provider holds —
  // jscep's could not identify an EC key once ec-p384 became the branch
  // default, and refused every renewal. So out of the box this one Issuing
  // CA stays RSA-3072; an operator who names an algorithm still gets it.
  { id: 'scep', scope: 'realm', label: 'SCEP enrollment',
    cn: 'SCEP Issuing CA',
    keyAlg: 'rsa-3072', signatureAlg: 'sha256-rsa',
    what: 'Certificates issued over SCEP (RFC 8894) at /enroll/scep, to the ' +
          'entry a single-use challenge password was issued for. The RA ' +
          'certificate SCEP encrypts requests to is a leaf of this CA too, ' +
          'with an RSA key because SCEP\'s key transport is RSA.' },
  // **A PERSON'S TLS CLIENT CERTIFICATE (2026-09-13).** Issued on
  // /portal/signing-key by the person it names, installed in a browser, and
  // presented to the main port — which trusts the service Root for client
  // certificates since the same day and accepts a chain through it as an
  // identity ONLY when the leaf came from THIS use case's Issuing CA (see
  // `common/tls_client_certificates.js`). That is why it is an authority of
  // its own and not the `assertions` one: "issued here" stopped being a
  // statement about identity the day the Root was trusted, and "issued by the
  // TLS client Issuing CA" is the one that still is. REALM-scoped because the
  // realm a certificate signs somebody in to is read off the authority that
  // signed it — a socket has no path to carry one.
  { id: 'tls-client', scope: 'realm', label: 'TLS client certificates',
    cn: 'TLS Client Issuing CA',
    what: 'The TLS client certificates people issue themselves on the user ' +
          'portal: clientAuth, the person\'s urn:sts:person: name (a ' +
          'service account\'s urn:sts:sa:), and a ' +
          'private key handed over once as a PKCS#12. A certificate from ' +
          'this authority signs its holder in at GET /tls/sign-in on the ' +
          'main port, in this ' +
          'realm; a certificate from any other authority of this service ' +
          'does not, although every one of them chains to the same Root.' },
  // **A REQUESTER'S MESSAGE-SIGNING CERTIFICATE (#521, rcbj 2026-10-28).**
  // The certificate a WS-Trust requester signs its RST with — a
  // WS-Security 1.1 signature over the SOAP Body and the Timestamp — and
  // the one thing it is: `digitalSignature` and nothing else, no extended
  // key usage, and the holder in a `urn:sts:person:` or
  // `urn:sts:application:` subjectAltName. An authority of its own for
  // `tls-client`'s reason: every authority here chains to the one Root, so
  // "this certificate's key may sign a request as its holder" is sayable
  // only as WHICH authority issued it — and a TLS client certificate is not
  // a message-signing credential, nor this one a TLS client
  // (`common/tls_client_certificates.js`, PURPOSES). REALM-scoped because
  // the realm a signed request authenticates in is read off the authority,
  // as a TLS client certificate's is.
  { id: 'message-signing', scope: 'realm', label: 'Message signing',
    cn: 'Message Signing Issuing CA',
    what: 'The certificates a person or an application signs a WS-Trust ' +
          'request with (a WS-Security 1.1 signature over the SOAP Body ' +
          'and Timestamp): digitalSignature only, the holder\'s ' +
          'urn:sts:person:, urn:sts:sa: (a service account) or ' +
          'urn:sts:application: name, and a private key ' +
          'handed over once as a PKCS#12. Issued by an administrator from ' +
          'the console or /admin-api. A certificate from this authority ' +
          'authenticates its holder as the requester of a signed RST, in ' +
          'this realm; a TLS client certificate from this service does not, ' +
          'and this one signs nobody in over TLS.' },
  // **THE SIGNER OF A POLICY EXPORT (#1713, rcbj 2026-11-13).** "Create a
  // new Issuing CA for each realm that is the policy export signing cert."
  // `admin-core/policy_transfer.ts` certifies a fresh key under it for every
  // export and signs the document with that key, carrying the whole chain
  // in the JWS `x5c`. An authority of its own for `message-signing`'s
  // reason: every authority here chains to the one Root, so "this key may
  // speak for this realm's Directory → Policies" is sayable only as WHICH
  // authority issued it — and an importing realm pins exactly this Issuing
  // CA, never the Root it shares with every other realm of the service.
  // REALM-scoped because the policies are a realm's. `pathLen` 0, so
  // `topUpScopeNow()` adds it to a stored branch without a rebuild.
  { id: 'policy-signing', scope: 'realm', label: 'Policy export signing',
    cn: 'Policy Export Signing CA',
    what: 'The certificates a policy export from Directory → Policies ' +
          'is signed under (#1713): a fresh key per export, ' +
          'digitalSignature only, its certificate and this whole chain in ' +
          'the export\'s x5c. A realm importing the export trusts it at ' +
          'once when this is its own authority, and asks an administrator ' +
          'before it trusts another realm\'s, adding that realm\'s chain to ' +
          'its signer truststore for this use and no other.' }
];

/**
 * The ids of `USE_CASES`, in order.
 */
const USE_CASE_IDS = USE_CASES.map(function (one) { return one.id; });

/**
 * Looks up one use case by id.
 *
 * @param id - the use case id
 * @returns the `USE_CASES` entry, or null for an unknown id
 */
function useCase(id) {
  log.debug("Entering useCase().");
  log.debug("Leaving useCase().");
  return USE_CASES.filter(function (one) {
    return one.id === String(id || '');
  })[0] || null;
}

// The use cases an Intermediate of this kind carries. `realm` for a realm's
// own, `process` for the one beside them.
/**
 * Lists the use cases an Intermediate of one kind carries.
 *
 * @param kind - 'realm' for a realm's own Intermediate, 'process' for the
 *   process branch
 * @returns the `USE_CASES` entries
 */
function useCasesFor(kind) {
  log.debug("Entering useCasesFor().");
  let multiCell = false;
  try {
    // Lazily: this library is below the cell map in the require order.
    multiCell = require('./cells').isMulti();
  } catch (e) {
    log.debug("Caught in useCasesFor(): " + ((e && e.message) || e));
    multiCell = false;
  }
  log.debug("Leaving useCasesFor().");
  return USE_CASES.filter(function (one) {
    return one.scope === kind && (!one.multiCellOnly || multiCell);
  });
}

// ---------------------------------------------------------------------------
// HOW DEEP AN INTERMEDIATE HAS TO BE, WHICH IS COMPUTED RATHER THAN WRITTEN
// DOWN (2026-09-11).
//
// `intermediate-ca`'s profile says `pathLen: 1` — one more CA below it, which
// is the Issuing CA and nothing further. That was true of every use case until
// `spiffe` needed room for a downstream CA, and the fix has to be made in TWO
// places or it is made in none: widening the Issuing CA alone leaves the
// Intermediate refusing the extra level, and widening the Intermediate alone
// leaves the Issuing CA refusing it. Both numbers, or a chain that encodes
// cleanly and validates nowhere.
//
// **IT IS DERIVED FROM THE USE CASES SO THAT THE TWO CANNOT DRIFT.** A scope's
// Intermediate is one deeper than the deepest Issuing CA it carries, so adding
// a `pathLen` to a use case widens the branch that carries it AND ONLY THAT
// BRANCH: the process Intermediate holds `tls` alone and stays at 1, and a
// realm's holds `spiffe` and becomes 2. Writing the 2 in by hand would have
// widened every Intermediate in the service for one use case in one of them.
// ---------------------------------------------------------------------------
function intermediatePathLen(kind) {
  log.debug("Entering intermediatePathLen().");
  const deepest = useCasesFor(kind).reduce(function (most, one) {
    return Math.max(most, Number(one.pathLen) || 0);
  }, 0);
  log.debug("Leaving intermediatePathLen().");
  return 1 + deepest;
}

// ---------------------------------------------------------------------------
// THE ALGORITHMS ONE ISSUING CA IS BUILT WITH, which are the branch's unless
// NOBODY CHOSE and the use case prefers something else.
//
// **"NOBODY CHOSE" IS TWO TESTS AND THE SECOND ONE IS AWKWARD ON PURPOSE.** A
// build from `/admin/pki` or `/admin-api/pki/build` names its algorithms in
// the call, so a hierarchy an operator asked to be RSA-4096 is RSA-4096 all
// the way down — including the SPIFFE authority, which is what choosing one
// algorithm for your certificate authority means. `pki.keyAlgorithm` is the
// other way to say it, and it cannot be tested for presence: it has a non-empty
// DEFAULT (`ec-p384` since #2529, `rsa-2048` before; beside
// `pki.signatureAlgorithm`, which is `""`), so
// `config.value()` is never falsy and a presence test would make this branch
// unreachable — which is exactly what the first version of this function did,
// silently, and it took an `openssl x509 -text` on a leaf to notice.
//
// So it is compared with `DEFAULT_KEY_ALG`, which is the same string the
// setting defaults to. The consequence is one stated edge: an operator who
// sets `pki.keyAlgorithm` to `ec-p384` EXPLICITLY is indistinguishable from
// one who left it alone, and gets an EC SPIFFE authority. Naming the algorithm
// in the build is how to say it unambiguously, and that is the door the
// console uses.
//
// What the preference is FOR is the default case: out of the box an X509-SVID
// is signed ES256 by an EC P-256 authority, as it was before the SPIFFE
// authority joined this hierarchy and as SPIRE does. `spiffe/spiffe_ca.ts`'s
// header argues why that particular fidelity was worth vendoring a certificate
// encoder for.
//
// A preference that cannot be honoured falls back to the branch's rather than
// failing the build: a use case asking for an algorithm this service cannot
// generate is a defect in the table above, and a certificate authority that
// will not build is a much worse way to report one than a log line.
// ---------------------------------------------------------------------------
function algorithmsForUseCase(uc, chosen, options) {
  log.debug("Entering algorithmsForUseCase().");
  const configured = String(config.value('pki.keyAlgorithm') || '');
  // Product's own default is a default too (#1491), not an operator's choice.
  const defaulted = /^default/.test(String(config.sourceOf('pki.keyAlgorithm')));
  if (!uc.keyAlg || options.keyAlg ||
      (configured && !defaulted && configured !== DEFAULT_KEY_ALG)) {
    log.debug("Leaving algorithmsForUseCase().");
    return chosen;
  }
  const preferred = algorithmsFrom({ keyAlg: uc.keyAlg,
                                     signatureAlg: uc.signatureAlg });
  if (!preferred.ok) {
    log.error(errorCodes.tag('STS-PKI-0001') + 'pki: the ' + uc.label + ' ' +
        'use case prefers "' + uc.keyAlg +
              '", which this service cannot use (' +
              preferred.errors.join(' ') + '). Building it with the ' +
              'branch\'s ' + chosen.keyAlg + ' instead.');
    log.debug("Leaving algorithmsForUseCase().");
    return chosen;
  }
  log.debug("Leaving algorithmsForUseCase().");
  return preferred;
}

// The `pathLen` an Issuing CA for this use case carries. `0` — leaves and no
// further authority — unless the use case says otherwise, which exactly one
// does.
function issuingPathLen(useCaseId) {
  log.debug("Entering issuingPathLen().");
  const uc = useCase(useCaseId);
  log.debug("Leaving issuingPathLen().");
  return (uc && Number(uc.pathLen)) || 0;
}

// Which row an Intermediate lives in. A realm id is the row; the process
// branch has one of its own.
/**
 * Answers which kind of branch a scope id names.
 *
 * @param scopeId - a realm id or `PROCESS_SCOPE`
 * @returns 'process' for the process branch, otherwise 'realm'
 */
function scopeKindOf(scopeId) {
  log.debug("Entering scopeKindOf().");
  log.debug("Leaving scopeKindOf().");
  return String(scopeId) === PROCESS_SCOPE ? 'process' : 'realm';
}


// The default key algorithm and signature algorithm for a hierarchy nobody
// chose one for. EC P-384 since #2529 (2026-12-08, rcbj: NSA's CNSA 1.0 names
// ECDSA P-384 as the classical signature), with the curve's own digest; it is
// `pki.keyAlgorithm`'s default, and must stay the same string (see
// `algorithmsForUseCase()`). It was RSA-2048 with SHA-256, because the leaf
// this chain is FOR signs a client assertion that somebody else's OAuth library
// has to check, and every one of them reads ES384 too. The SHA-256 RSA
// signature below is only the answer for a key algorithm nobody knows.
/**
 * The key algorithm of a hierarchy nobody chose one for.
 */
const DEFAULT_KEY_ALG = 'ec-p384';
/**
 * The signature algorithm of a hierarchy nobody chose one for.
 */
const DEFAULT_SIG_ALG = 'sha256-rsa';

// The default subject fields. Overridable per build; they are here so that a
// hierarchy built with the button and nothing typed still reads as something
// rather than as `CN=RootCA`. It is the product's name, `iya-sts`, since
// #1294 (2026-11-03); it was `sts`, the product's old name, until then, and
// a hierarchy built before that keeps the subject it was built with.
const DEFAULT_ORGANISATION = 'iya-sts';

// ---------------------------------------------------------------------------
// THE ALTERNATIVE KEY EVERY AUTHORITY HOLDS (2026-09-26, #68 — rcbj's D4,
// "whole chain hybrid").
//
// ITU-T X.509 (2019) clause 9.8: an authority's certificate carries a SECOND
// public key in `subjectAltPublicKeyInfo`, and every certificate it issues
// carries a SECOND signature — `altSignatureAlgorithm` and `altSignatureValue`
// over the preTBSCertificate — made with that key's private half. The
// extensions are non-critical, so a validator that has never heard of them
// sees an ordinary classical chain; one that has, checks both. The encoder
// and the verifier are `x509.js`'s (`issueCertificate()`'s
// `subjectAltPublicKey` and `altSignature`, `verifyChain()`'s
// `link.alternative`); what is HERE is which key, where it is held, and the
// policy `alternativeProblem()` enforces.
//
// **A PURE post-quantum SIGNATURE key and nothing else.** A composite is
// already two algorithms and would make the certificate carry three; a KEM
// cannot sign; a classical alternative is "a certificate signed twice by the
// same century", as `pki_authoring.ts` puts it for the same menu.
//
// **`none` MEANS A CLASSICAL AUTHORITY**, and is the weaker option rcbj's rule
// allows only behind a setting with a warning on it (`config.js`'s row).
// ---------------------------------------------------------------------------
const ALTERNATIVE_NONE = 'none';
const DEFAULT_ALTERNATIVE_KEY_ALG = 'none';

/**
 * Lists the key algorithms an authority's alternative (hybrid) key may be:
 * the pure ML-DSA and SLH-DSA signature keys.
 *
 * @returns the key algorithm ids
 */
function alternativeKeyAlgs() {
  log.debug("Entering alternativeKeyAlgs().");
  const out = stsCrypto.keyMaterialKeyAlgIds().filter(function (id) {
    const desc = stsCrypto.keyMaterialKeyAlg(id);
    return !!desc && desc.kind === 'pqc' && desc.use === 'sig' &&
           (desc.family === 'ML-DSA' || desc.family === 'SLH-DSA');
  });
  log.debug("Leaving alternativeKeyAlgs(). " + out.length + " of them.");
  return out;
}

// The alternative key algorithm a build asked for — the caller's, else the
// setting, else `none` (the default since 2026-09-26) — as
// `{ ok, altKeyAlg }` with `altKeyAlg` null for `none`, or a refusal naming
// what it knows.
function alternativeKeyAlgFrom(asked) {
  log.debug("Entering alternativeKeyAlgFrom().");
  const id = String(asked || config.value('pki.alternativeKeyAlgorithm') ||
                    DEFAULT_ALTERNATIVE_KEY_ALG).trim().toLowerCase();
  if (id === ALTERNATIVE_NONE) {
    log.debug("Leaving alternativeKeyAlgFrom(). None: classical only.");
    return { ok: true, altKeyAlg: null };
  }
  const known = alternativeKeyAlgs();
  if (known.indexOf(id) < 0) {
    log.debug("Leaving alternativeKeyAlgFrom(). Unknown.");
    return errorCodes.mark({ ok: false,
             errors: ['"' + id + '" is not an alternative key algorithm an ' +
                      'authority here can hold. It must be a post-quantum ' +
                      'signature algorithm — ' + known.join(', ') + ' — or ' +
                      '"none" for a classical-only authority.'] },
                           'STS-PKI-0200');
  }
  log.debug("Leaving alternativeKeyAlgFrom(). " + id);
  return { ok: true, altKeyAlg: id };
}

// What an issuing authority adds to an `x509.issueCertificate()` spec: its
// alternative signature, when it holds an alternative key, and nothing when it
// does not (a classical or imported authority). ONE place, so that every door
// that issues — a tier, a signing key's certificate, an application's key
// pair, a TLS server, an enrollment — signs twice or not by the same rule.
//
// `altKey` is the alternative key leased for this one signature
// (`issueSigned()`): a sealed tier's key is asked whether it is there
// without being unsealed, and is unsealed only by the lease.
function alternativeSignatureBy(ca, altKey) {
  log.debug("Entering alternativeSignatureBy().");
  if (!ca || !ca.altKeyAlg ||
      !keystore.tierKeyPresent(ca, 'altPrivateKeyPem')) {
    log.debug("Leaving alternativeSignatureBy(). The issuer is classical.");
    return {};
  }
  log.debug("Leaving alternativeSignatureBy(). " + ca.altKeyAlg);
  return { altSignature: { signatureAlg: ca.altKeyAlg,
                           privateKeyPem: altKey || ca.altPrivateKeyPem,
                           keyAlg: ca.altKeyAlg } };
}

// ---------------------------------------------------------------------------
// EVERY CERTIFICATE A HELD AUTHORITY SIGNS IS SIGNED WITH ITS KEYS LEASED
// (#2361's follow-up, ASVS 5.0.0 11.7.2). `keystore.js` holds a tier's keys
// sealed; `leaseTierKey()` unseals one for this certificate — a KeyObject
// for a classical key, its DER for a post-quantum or composite one, which
// `x509.js` signs with as they are — and `release()` zeroes the DER once it
// is signed. So no PEM of a CA key is made to issue a certificate. `ca` is
// the authority whose classical key signs (null where the spec names its
// own, a self-signed Root); `altSigner` the one whose alternative key makes
// the alternative signature, or null.
// ---------------------------------------------------------------------------
async function issueSigned(ca, altSigner, spec) {
  log.debug("Entering issueSigned().");
  const key = ca ? keystore.leaseTierKey(ca, 'privateKeyPem') : null;
  const alt = altSigner ? keystore.leaseTierKey(altSigner, 'altPrivateKeyPem')
                        : null;
  try {
    const full = Object.assign({}, spec,
                               alternativeSignatureBy(altSigner,
                                                      alt ? alt.key : null));
    if (key) {
      full.issuer = Object.assign({}, spec.issuer,
                                  { privateKeyPem: key.key });
    }
    const issued = await stsCrypto.x509IssueCertificate(full);
    log.debug("Leaving issueSigned().");
    return issued;
  } finally {
    if (key) {
      key.release();
    }
    if (alt) {
      alt.release();
    }
  }
}

// ---------------------------------------------------------------------------
// LIFETIMES NOBODY TYPED (2026-09-12).
//
// `leafLifetimeDays()` is `pki.leafLifetimeDays`, read in ONE place for both
// doors that issue a leaf. `configuredTierYears()` is the three
// `pki.*LifetimeYears` rows, where ZERO means "the profile's own
// number" — so an unedited service builds the twenty, ten and five it
// always did. The profiles live in `common/crypto_impl/x509.js`, this
// service's own since #1280 (previously a copy of the parent's, not
// re-synced), so a change to one is an edit there, not a pull from the
// parent.
//
// `tierYearsFrom()` exists because the three builders were handed `years` in
// TWO shapes and read one of them. `buildScope()` passes the `{ root,
// intermediate, issuing }` object straight on to `ensureRoot()`, and
// `buildRoot()` did `Number(object)`, which is NaN — so the Root lifetime the
// console's Build form collects was ignored whenever that form built the Root,
// and nothing said so because NaN falls to the profile's default like a blank.
// ---------------------------------------------------------------------------
const TIER_YEARS_SETTINGS = {
  root: 'pki.rootLifetimeYears',
  intermediate: 'pki.intermediateLifetimeYears',
  issuing: 'pki.issuingLifetimeYears'
};

/**
 * Answers the lifetime of a leaf certificate in days
 * (`pki.leafLifetimeDays`, 365 when unset).
 *
 * @returns the number of days
 */
function leafLifetimeDays() {
  log.debug("Entering leafLifetimeDays().");
  const n = Number(config.value('pki.leafLifetimeDays'));
  log.debug("Leaving leafLifetimeDays().");
  return isFinite(n) && n > 0 ? Math.floor(n) : 365;
}

function configuredTierYears(tier) {
  log.debug("Entering configuredTierYears().");
  const key = TIER_YEARS_SETTINGS[tier];
  const n = key ? Number(config.value(key)) : 0;
  log.debug("Leaving configuredTierYears().");
  return isFinite(n) && n > 0 ? Math.floor(n) : 0;
}

// What a build was asked for, for one tier: the caller's number where there
// is one — that tier's member of an object, or a bare number, which is what
// `buildRoot()`'s own callers pass and so means the ROOT and nothing else —
// then the setting, then 0, which `issueCaTier()` reads as the profile's own.
/**
 * Answers the lifetime in years a build asked for, for one tier.
 *
 * The caller's number first (that tier's member of an object, or a bare
 * number, which means the Root), then the setting, then 0, which means the
 * profile's own default.
 * @param years - an object keyed by tier, a bare number, or nothing
 * @param tier - 'root', 'intermediate' or 'issuing'
 * @returns the number of years, or 0
 */
function tierYearsFrom(years, tier) {
  log.debug("Entering tierYearsFrom().");
  const asked = (years && typeof years === 'object') ? years[tier]
    : (tier === 'root' ? years : undefined);
  const n = Number(asked);
  if (isFinite(n) && n > 0) {
    log.debug("Leaving tierYearsFrom().");
    return Math.floor(n);
  }
  log.debug("Leaving tierYearsFrom().");
  return configuredTierYears(tier);
}

// A lifetime `setUTCFullYear` cannot represent. ECMAScript throws
// `RangeError: Invalid time value` past the largest date it can hold, and
// `buildScope()` was recording that as the certificate encoder failing
// (STS-PKI-0006, #1409). The caller refuses before a key is generated.
/**
 * Answers a refusal when a lifetime in years is not a date a certificate
 * can carry, and null when it is or when the profile's own default applies.
 *
 * @param years - the lifetime `tierYearsFrom()` answered
 * @returns `{ ok: false, errors }` marked STS-PKI-0268, or null
 */
function certificateLifetimeProblem(years) {
  log.debug("Entering certificateLifetimeProblem().");
  const n = Math.floor(Number(years));
  if (!(n > 0)) {
    log.debug("Leaving certificateLifetimeProblem(). The profile's own.");
    return null;
  }
  const notBefore = certificateInstant();
  const notAfter = certificateInstant(notBefore.getTime());
  let thrown = null;
  try {
    notAfter.setUTCFullYear(notAfter.getUTCFullYear() + n);
  } catch (e) {
    // The date cannot represent the year. That is the input, not the encoder.
    thrown = e;
    log.debug("Caught in certificateLifetimeProblem(): " +
              ((e && e.message) || e));
  }
  if (thrown || isNaN(notAfter.getTime())) {
    log.info(errorCodes.tag('STS-PKI-0268') + 'pki: a lifetime of ' + n +
             ' years is not a date a certificate can carry. Nothing was ' +
             'stored.');
    log.debug("Leaving certificateLifetimeProblem(). Unrepresentable.");
    return errorCodes.mark({ ok: false,
             errors: ['A lifetime of ' + n + ' years is not a date a ' +
                      'certificate can carry. Nothing was stored.'] },
                           'STS-PKI-0268');
  }
  log.debug("Leaving certificateLifetimeProblem().");
  return null;
}

// ---------------------------------------------------------------------------
// WHICH ALGORITHMS MAY BE ASKED FOR. Both lists are READ FROM THE MODULE THAT
// PERFORMS THEM rather than written here, which is `crypto_metadata.js`'s rule
// applied one layer down: a page offering an algorithm the encoder cannot
// produce is a dropdown whose third entry is a 500.
// ---------------------------------------------------------------------------
/**
 * Lists the key algorithms that may be asked for, read from the module
 * that performs them.
 *
 * @returns `[{ id, label, kind }]`
 */
function keyAlgorithms() {
  log.debug('Entering keyAlgorithms().');
  const out = stsCrypto.keyMaterialKeyAlgIds().map(function (id) {
    const desc = stsCrypto.keyMaterialKeyAlg(id);
    // `tlsUsable` (2026-11-12): false for a composite ML-DSA key, which this
    // service's OpenSSL cannot read, so a TLS peer can never be shown one.
    // The console leaves those out of every build form (a CA is on the
    // listener chains) and marks them on a leaf's, and an /admin-api caller
    // learns the same from here rather than from STS-PKI-0272 or 0274.
    return { id: id, label: desc.label, kind: desc.kind,
             tlsUsable: !listenerUnreadableKeyAlg(id) };
  });
  log.debug('Leaving keyAlgorithms(). ' + out.length + ' algorithm(s).');
  return out;
}

/**
 * The key algorithms a signing key pair of one purpose may be issued with
 * in a realm (#2595): `keyAlgorithms()` less every RSA size under a floor
 * `signingKeyFloorProblem()` holds that purpose to, so the console's
 * pickers offer nothing `issueSigningKeyPair()` would refuse. A CA build
 * still offers every algorithm (`keyAlgorithms()`): a CA signs
 * certificates, which no peer floor governs.
 *
 * @param realmId - the realm; the ambient realm when absent
 * @param purposeId - `jwt` (the default) or `saml`
 * @returns `keyAlgorithms()`'s rows that the realm admits
 */
function signingKeyAlgorithms(realmId, purposeId) {
  log.debug('Entering signingKeyAlgorithms().');
  const purpose = String(purposeId || 'jwt');
  const out = keyAlgorithms().filter(function (one) {
    const desc = stsCrypto.keyMaterialKeyAlg(one.id);
    return !desc || !signingKeyFloorProblem(realmId, purpose, desc);
  });
  log.debug('Leaving signingKeyAlgorithms(). ' + out.length + ' admitted.');
  return out;
}

// THE FAMILY A PERSON IS SHOWN BESIDE A SIGNING KEY ALGORITHM (#2713). The
// portal's key-algorithm choice drew the bare id (`ml-dsa-65`); the console
// draws the registry's label, which names the algorithm but not what kind of
// thing it is, and a person choosing a key wants to know whether it is
// post-quantum, and if it is composite, what it is paired with. The answer is
// a TOKEN, never words: the account API stays language-free and the
// browser draws the token from its own catalog (`signingKey.keyFamily.*`),
// so a new token owes a key in every portal catalog —
// `tests/portal_key_algorithm_labels.js` fails otherwise. It is read off the
// registry's descriptor (`family`, `use`, `kind`), never off a list written
// here, so an algorithm added to the registry is classified or is null.
/**
 * The family token of a signing key algorithm.
 *
 * @param keyAlgId - the key algorithm id
 * @returns `classical`, `ml-dsa`, `slh-dsa`, `composite-ecdsa`,
 *   `composite-eddsa` or `composite-rsa`; null for an id that is unknown or
 *   cannot sign (ML-KEM)
 */
function signingKeyFamily(keyAlgId) {
  log.debug('Entering signingKeyFamily(). ' + keyAlgId);
  const id = String(keyAlgId || '');
  const desc = stsCrypto.keyMaterialKeyAlg(id);
  let out = null;
  if (!desc) {
    out = null;
  } else if (desc.kind !== 'pqc') {
    // RSA, ECDSA and EdDSA: what every relying party has verified for years.
    out = 'classical';
  } else if (desc.use !== 'sig') {
    // ML-KEM establishes keys and signs nothing.
    out = null;
  } else if (desc.family === 'ML-DSA') {
    out = 'ml-dsa';
  } else if (desc.family === 'SLH-DSA') {
    out = 'slh-dsa';
  } else if (desc.family === 'Composite ML-DSA') {
    // The traditional half is named in the id after the ML-DSA parameter set
    // (draft-ietf-lamps-pq-composite-sigs): `mldsa65-ecdsa-p384-sha512`,
    // `mldsa44-ed25519-sha512`, `mldsa87-ed448-shake256`,
    // `mldsa65-rsa3072-pss-sha512`.
    const traditional = id.split('-')[1] || '';
    out = traditional === 'ecdsa' ? 'composite-ecdsa'
      : /^ed(25519|448)$/.test(traditional) ? 'composite-eddsa'
      : /^rsa\d+$/.test(traditional) ? 'composite-rsa' : null;
  }
  log.debug('Leaving signingKeyFamily(). ' + out);
  return out;
}

// WHAT A SIGNING KEY PAIR ASKED FOR WITH NO KEY ALGORITHM IS ISSUED WITH: the
// Issuing CA's own, raised to the smallest RSA size the realm's floors admit
// for the purpose when it is under one (#2543). `issueSigningKeyPair()`
// decides it through this, and the portal names it on its default choice
// (#2713), so the two cannot disagree about what "the certificate
// authority's" is.
/**
 * The key algorithm an unnamed request would be issued with.
 *
 * @param realmId - the realm; the ambient realm when absent
 * @param purposeId - `jwt` (the default) or `saml`
 * @param keyAlgId - the Issuing CA's key algorithm, when the caller holds it
 * @returns the id, or '' where the realm has no hierarchy
 */
function defaultSigningKeyAlg(realmId, purposeId, keyAlgId) {
  log.debug('Entering defaultSigningKeyAlg().');
  const id = realmIdOf(realmId);
  const purpose = String(purposeId || 'jwt');
  let chosen = String(keyAlgId || '');
  if (!chosen) {
    const chain = rawChainFor(id);
    chosen = chain ? String(chain.keyAlg || '') : '';
  }
  const asIs = chosen ? stsCrypto.keyMaterialKeyAlg(chosen) : null;
  if (asIs && signingKeyFloorProblem(id, purpose, asIs)) {
    const raised = ['rsa-3072', 'rsa-4096'].filter(function (one) {
      return !signingKeyFloorProblem(id, purpose,
                                     stsCrypto.keyMaterialKeyAlg(one));
    })[0];
    chosen = raised || chosen;
  }
  log.debug('Leaving defaultSigningKeyAlg(). ' + chosen);
  return chosen;
}

// The signature algorithms a key of this kind can produce. Handed the KEY
// algorithm id, because that is what a form has — offering ECDSA against an RSA
// key produces a Web Crypto error naming neither.
/**
 * Lists the signature algorithms a key of one kind can produce.
 *
 * @param keyAlgId - the key algorithm id
 * @returns `[{ id, label, weak }]`, empty for an unknown key algorithm
 */
function signatureAlgorithms(keyAlgId) {
  log.debug('Entering signatureAlgorithms(). keyAlg=' + keyAlgId);
  const desc = stsCrypto.keyMaterialKeyAlg(keyAlgId || DEFAULT_KEY_ALG);
  if (!desc) {
    log.debug('Leaving signatureAlgorithms(). Unknown key algorithm.');
    return [];
  }
  // It answers a list of IDS rather than descriptors — the descriptor comes
  // from `sigAlg()` beside it — so this maps rather than reshapes. Getting
  // that backwards produces a dropdown of `undefined`, which is what the
  // first version of this function did.
  const out = stsCrypto.x509SignatureAlgorithmsFor(desc).map(function (id) {
    const spec = stsCrypto.x509SigAlg(id) || {};
    return { id: id, label: spec.label || id, weak: !!spec.weak };
  });
  log.debug('Leaving signatureAlgorithms(). ' + out.length + ' algorithm(s).');
  return out;
}

// The default signature algorithm for a key algorithm, so that a caller that
// names only the key gets a matching pair rather than a refusal.
/**
 * Answers the default signature algorithm for a key algorithm.
 *
 * @param keyAlgId - the key algorithm id
 * @returns the signature algorithm id
 */
function defaultSignatureAlgorithmFor(keyAlgId) {
  log.debug("Entering defaultSignatureAlgorithmFor().");
  // `x509.js`'s own answer, not a first-non-weak scan: for an EC key
  // the right digest is decided by the CURVE (P-384 wants SHA-384) and a scan
  // over its list would hand a P-521 key SHA-256, which is legal, verifies,
  // and is nobody's intention.
  const desc = stsCrypto.keyMaterialKeyAlg(keyAlgId || DEFAULT_KEY_ALG);
  if (!desc) {
    log.debug("Leaving defaultSignatureAlgorithmFor().");
    return DEFAULT_SIG_ALG;
  }
  log.debug("Leaving defaultSignatureAlgorithmFor().");
  return stsCrypto.x509DefaultSignatureAlgorithm(desc) || DEFAULT_SIG_ALG;
}

// ---------------------------------------------------------------------------
// THE REALM THIS CALL IS ABOUT. Every function here takes an explicit realm id
// or falls back to the AMBIENT one, which is the shape every per-realm store in
// this service has: the console passes what the switcher is showing, and a
// protocol endpoint passes nothing and gets the realm the request arrived in.
// ---------------------------------------------------------------------------
function realmIdOf(realmId) {
  log.debug("Entering realmIdOf().");
  if (realmId !== undefined && realmId !== null && realmId !== '') {
    log.debug("Leaving realmIdOf().");
    return String(realmId);
  }
  const current = realms.current();
  log.debug("Leaving realmIdOf().");
  return String((current && current.id) || '');
}

// ---------------------------------------------------------------------------
// BUILD THE HIERARCHY. Asynchronous all the way down — the encoder is Web
// Crypto and every signature in it is a promise — and it is the only
// asynchronous thing in this module that a console action awaits.
//
// `opts`:
//   keyAlg        one of keyAlgorithms(). One algorithm for all three tiers,
//                 because a hierarchy that mixes them is a thing to be able to
//                 build deliberately and a terrible default: the leaf's
//                 signature algorithm is what a client library has to support,
//                 and it is decided by the ISSUING CA's key.
//   signatureAlg  one of signatureAlgorithms(keyAlg).
//   organisation  the O= every tier carries.
//   country       the C=, optional. PrintableString, which the encoder handles.
//   commonNames   { root, intermediate, issuing } — each optional.
//   years         { root, intermediate, issuing } — each optional; the profile's
//                 own default is used where one is absent.
// ---------------------------------------------------------------------------
// The signature algorithm a tier is signed WITH: one the issuer's key can
// actually produce. For a self-signed Root that is the subject's own key, so
// the preference stands; under a parent it is the parent's, and a preference
// its key cannot produce is REPLACED rather than refused — the caller asked
// for an EC *hierarchy*, and the tier they asked for is EC whatever signed it.
// A SHA-1 value (`weak` in `x509.js`'s table) is passed over the same way in
// PRODUCT (#181, `mode.usesBrokenAlgorithms()`): a tier or a leaf under an
// authority a development realm built with SHA-1 is signed with the key's
// default once the realm is switched, rather than refused — the refusal is
// for somebody NAMING SHA-1, which `algorithmsFrom()` and
// `issueSigningKeyPair()` make.
function signatureForIssuer(parent, preferred, subjectKeyAlg) {
  log.debug("Entering signatureForIssuer().");
  const issuerKeyAlg = parent ? parent.keyAlg : subjectKeyAlg;
  const issuerDesc = stsCrypto.keyMaterialKeyAlg(issuerKeyAlg);
  const wanted = stsCrypto.x509SigAlg(preferred);
  // A post-quantum key produces exactly one algorithm, and a KEM produces
  // none. Matching on `kind` alone handed an ML-KEM issuer a composite
  // signature, and signing the Issuing CA then threw (#1409). A signature
  // this issuer cannot produce is replaced, which is the rule above.
  const producible = issuerDesc
    ? stsCrypto.x509SignatureAlgorithmsFor(issuerDesc) : [];
  if (wanted && producible.indexOf(wanted.id) >= 0 &&
      (!wanted.weak || mode.usesBrokenAlgorithms())) {
    log.debug("Leaving signatureForIssuer().");
    return preferred;
  }
  log.debug("Leaving signatureForIssuer().");
  return defaultSignatureAlgorithmFor(issuerKeyAlg);
}

// ---------------------------------------------------------------------------
// ISSUE ONE CA CERTIFICATE. The shared half of building a Root, an
// Intermediate or an Issuing CA: generate a pair, issue the certificate from
// the profile, and hand back the record. `parent` is null for the Root, which
// signs itself.
//
// It is a function rather than three because the three differ ONLY in the
// profile and the parent, and x509.js's PROFILES table already holds every
// other difference — the basicConstraints, the pathLen, the key usages and the
// default lifetime. Writing them out here would be a second table that agrees
// with that one until somebody edits one of them.
// ---------------------------------------------------------------------------
// A CERTIFICATE VALIDITY INSTANT, WITH THE MILLISECONDS TAKEN OFF (2026-09-11).
//
// **RFC 5280 SECTION 4.1.2.5.2: A GeneralizedTime IN A CERTIFICATE MUST NOT
// INCLUDE FRACTIONAL SECONDS.** `new Date()` carries milliseconds and the
// encoder writes what it is handed, so a `notAfter` of 2056 came out as
// `20560911143530.614Z` and OpenSSL refused the certificate outright:
// `format error in certificate's notAfter`.
//
// **IT ONLY EVER BIT THE ROOT, WHICH IS WHY IT LOOKED LIKE SOMETHING ELSE.**
// RFC 5280 section 4.1.2.5 makes a time before 2050 a UTCTime and 2050 or
// later a GeneralizedTime; UTCTime has no fractional part at all, so the leaf,
// the Issuing CA and the Intermediate — one, five and ten years out — were all
// encoded cleanly. Only the Root's thirty-year lifetime crosses 2050.
//
// So the single malformed certificate was the TRUST ANCHOR. The chain
// verified, every console page drew it correctly, `openssl x509` printed it
// happily — and any client asked to TRUST it rejected it before it could check
// anything. To a node client that is `unable to get local issuer certificate`;
// on this service's own console it is **Signing in did not complete**, because
// the OpenID Connect back channel puts exactly that certificate in its
// truststore to dial itself.
//
// **IT IS FIXED HERE AND NOT IN THE ENCODER.** The encoder writes the
// Date it is handed; handing it a time with milliseconds in it is what
// this module was doing wrong. `common/crypto_impl/x509.js` is this
// service's own since #1280, previously a copy of the parent project's,
// and it is not re-synced. Stripping the fractional seconds stays at
// this door, which is the caller that passed `new Date()`.
// ---------------------------------------------------------------------------
function certificateInstant(at) {
  log.debug("Entering certificateInstant().");
  const when = (at === undefined || at === null) ? new Date() : new Date(at);
  when.setUTCMilliseconds(0);
  log.debug("Leaving certificateInstant().");
  return when;
}

// ===========================================================================
// THE CERTIFICATE AUTHORITY KEYS IN THE HSM BY DEFAULT WHEN THERE IS ONE
// (ASVS 5.0.0 13.3.3, item 2 of the plan rcbj approved, 2026-11-30).
//
// The Root, every Intermediate and every Issuing CA — whose keys also sign
// the CRLs and OCSP answers, there being no separate revocation signer — are
// the rarely used, high-value keys: they sign a handful of times an hour, so
// the HSM's latency costs nothing. `pki.caKeysInHsm` (auto | on | off)
// decides where a NEW one is made:
//
//   * **`auto`, the default, is the HSM when one is configured**: the token
//     keys.signingKeyToken names is open in this process (`secrets.js`
//     opens it in every process and request worker at the keystore's
//     start), and the keystore persists, as in product mode. Otherwise
//     software, and nothing changes — HSM is never required by default
//     (rcbj's standing decision).
//   * **`on`** requires it: a CA is not built without it (STS-PKI-0313).
//   * **`off`** keeps software.
//
// A key made in the HSM is sensitive, cannot be extracted, may only SIGN
// (`signOnly`: no CKA_DECRYPT or CKA_DERIVE, which a realm's token-signing
// keys carry because the code models no key separation there), and is
// stored as its reference (`pkcs11-key:v1:…`) where the PEM was, so the row
// is sealed, shared with the request workers and merged across nodes as
// before. Every signature it makes goes through x509.js's external signer:
// C_SignAsync, off the event loop, in whichever thread signs.
//
// **WHAT STAYS IN SOFTWARE, AND SAYS SO (STS-PKI-0314)**: a post-quantum or
// composite CA key, and the alternative (hybrid, #68) key, which is
// post-quantum — no PKCS#11 mechanism here signs an X.509 structure with
// one — and a kind the module cannot make (Ed25519 on a module without
// CKM_EC_EDWARDS_KEY_PAIR_GEN).
//
// **BUT A COMPOSITE ML-DSA-87 OR ML-DSA-65 WITH ECDSA P-384 CA KEY MAY BE
// TWO TOKEN KEYS (#2637)**, where an administrator chose that key
// algorithm AND turned `keys.pkcs11CompositeKeys` on (off by default): the
// tier row holds the one reference that names both halves
// (`crypto.js`, *Composite keys in the HSM*), its public key is RFC 10073's
// SubjectPublicKeyInfo of the concatenation, and every signature is the two
// halves signed in the token and assembled — RFC 10073's form, which is the
// JOSE composite's byte for byte. A token that cannot hold one (no
// CKM_ML_DSA with a context string; pkcs11js 2.1.7 cannot pass one) leaves
// it in software with STS-PKI-0314 and the reason.
//
// **A KEY ALREADY HELD IS NEVER MOVED BY THE SETTING** (backwards
// compatibility: moving a CA key is an operator's deliberate act). The act
// is `rekey-ca-into-hsm` on /admin/pki and POST
// /admin-api/pki/rekey-ca-into-hsm, which re-keys the CA through the
// existing machinery — Reissue for an Issuing CA, Rebuild the branch for an
// Intermediate, Replace the Root — once `caKeysInHsm()` resolves on, so the
// new key is made in the token. Importing an existing software key into the
// token (C_CreateObject) is NOT offered: a key that has lived in a
// process's memory is not made safer by copying it, and re-keying works on
// every token.
//
// **A CLUSTER NEEDS THE SAME TOKEN ON EVERY NODE** — a network-attached HSM,
// or one whose objects every node's module can see — exactly as a realm's
// signing keys in the HSM do (docs/v1.3.x/hsm.md): the reference names the
// token's URI and the key's CKA_ID, and each node resolves it on its own
// sessions. A node whose token lacks the key cannot sign with that CA
// (STS-KEYS-0203). The CA builds themselves are already once in the cluster
// (`oneBuildInTheCluster()`), so two nodes never make two keys for one CA.
// ===========================================================================
/**
 * Where a NEW certificate authority key is made in this process: the
 * setting, its resolved value, the token, and why.
 *
 * @returns `{ setting, inHsm, required, token, why }`
 */
function caKeysInHsm() {
  log.debug("Entering caKeysInHsm().");
  const asked = String(config.value('pki.caKeysInHsm') || 'auto');
  const setting = ['auto', 'on', 'off'].indexOf(asked) >= 0 ? asked : 'auto';
  const held = setting === 'off' ? null
    : require('./secrets').heldSigningToken();
  let inHsm = false;
  let why = '';
  if (setting === 'off') {
    why = 'pki.caKeysInHsm is off';
  } else if (!held) {
    why = 'no HSM token is open in this process (keys.signingKeyToken)';
  } else if (!keystore.persists()) {
    why = 'the keystore does not persist, so every start would leave a ' +
          'new key in the token';
  } else {
    inHsm = true;
    why = 'new CA keys are made in ' + held.uri;
  }
  log.debug("Leaving caKeysInHsm(). " + inHsm + ": " + why);
  return { setting: setting, inHsm: inHsm, required: setting === 'on',
           token: held ? held.uri : '', why: why };
}

// The token's description of a CA key algorithm, or null for one no HSM
// key is made for (post-quantum and composite keys).
function hsmCaKeySpec(keyAlgId) {
  log.debug("Entering hsmCaKeySpec(). " + keyAlgId);
  const desc = stsCrypto.keyMaterialKeyAlg(keyAlgId) || {};
  let out = null;
  if (desc.kind === 'rsa') {
    out = { kty: 'RSA', bits: desc.bits || 3072 };
  } else if (desc.kind === 'ec' && desc.curve) {
    out = { kty: 'EC', crv: desc.curve };
  } else if (desc.kind === 'okp' &&
             String(desc.name || 'Ed25519') === 'Ed25519') {
    out = { kty: 'OKP', crv: 'Ed25519' };
  }
  log.debug("Leaving hsmCaKeySpec(). " + (out ? out.kty : 'none'));
  return out ? Object.assign({ signOnly: true }, out) : null;
}

// The JOSE name of a composite CA key algorithm an HSM can hold as two token
// keys (#2637), where keys.pkcs11CompositeKeys asks for it; '' otherwise.
function hsmCompositeCaAlg(keyAlgId) {
  log.debug("Entering hsmCompositeCaAlg(). " + keyAlgId);
  const row = algorithmRegistry.bySpelling('x509',
                                           String(keyAlgId).toLowerCase());
  const jose = row && stsCrypto.isHsmCompositeAlg(row.jose)
    ? String(row.jose) : '';
  const out = jose && config.value('keys.pkcs11CompositeKeys') === true
    ? jose : '';
  log.debug("Leaving hsmCompositeCaAlg(). " + (out || 'none'));
  return out;
}

// A composite CA key made in the HSM as two token keys, or in software
// (STS-PKI-0314) where the token cannot hold one.
async function compositeCaKeyPair(keyAlgId, jose, held, label) {
  log.debug("Entering compositeCaKeyPair(). " + jose);
  const problem = stsCrypto.hsmCompositeProblem(held.token, jose);
  if (problem) {
    log.debug("Leaving compositeCaKeyPair(). The token cannot.");
    return caKeyInSoftware(keyAlgId, label, (problem && problem.message) ||
                           String(problem));
  }
  let made;
  try {
    made = await stsCrypto.generatePkcs11CompositeKeyPairAsync(held.token,
      held.uri, jose, label);
  } catch (e) {
    log.debug("Caught in compositeCaKeyPair(): " + ((e && e.message) || e));
    const code = errorCodes.codeOf(e);
    if (code !== 'STS-KEYS-0207' && code !== 'STS-KEYS-0291' &&
        code !== 'STS-KEYS-0294') {
      throw e;
    }
    log.debug("Leaving compositeCaKeyPair(). Refused.");
    return caKeyInSoftware(keyAlgId, label, (e && e.message) || String(e));
  }
  log.info('pki: the ' + label + ' key (' + keyAlgId + ') was made in the ' +
           'HSM, ' + held.uri + ', as two token keys (ML-DSA and P-384): ' +
           'sensitive, not extractable, sign only.');
  log.debug("Leaving compositeCaKeyPair().");
  // Through crypto.js (#2647 rule 4): the composite's own key object answers
  // RFC 10073's SubjectPublicKeyInfo PEM for any `format: 'pem'`.
  return { privatePem: made.privateKey.ref,
           publicPem: stsCrypto.exportSpkiPem(made.publicKey) };
}

// The CKA_LABEL a CA key is made under, so an operator listing the token
// (pkcs11-tool, yubihsm-shell) can tell which CA it is.
function caKeyLabel(spec) {
  log.debug("Entering caKeyLabel().");
  const scope = String(spec.scope || '') || 'default';
  log.debug("Leaving caKeyLabel().");
  return ('sts-ca-' + scope.replace(/^\*/, '') + '-' + spec.tier +
          (spec.useCase ? '-' + spec.useCase : '')).slice(0, 64);
}

// A key made in software where the HSM was asked for: logged, and the PKI
// view says where it is.
function caKeyInSoftware(keyAlgId, label, why) {
  log.debug("Entering caKeyInSoftware(). " + keyAlgId);
  log.warn(errorCodes.tag('STS-PKI-0314') + 'pki: the ' + label + ' key (' +
           keyAlgId + ') is made in software, not in the HSM: ' + why + '.');
  log.debug("Leaving caKeyInSoftware().");
  return stsCrypto.keyMaterialGenerateKeyPair(keyAlgId);
}

// Whether this process has said that it makes CA keys in software with a
// token configured (STS-PKI-0314, once per process).
let caSoftwareFallbackSaid = false;

/**
 * Makes a certificate authority's key pair: in the HSM where
 * `caKeysInHsm()` resolves on and the token can make its kind, in software
 * otherwise. Off the event loop either way.
 *
 * @param keyAlgId - the key algorithm (`key_material.js`'s id)
 * @param label - the CKA_LABEL
 * @returns a promise of `{ privatePem, publicPem }`; an HSM key's
 *   `privatePem` is its reference
 * @throws STS-PKI-0313 where `pki.caKeysInHsm` is `on` and no HSM can be had
 */
async function caKeyPair(keyAlgId, label) {
  log.debug("Entering caKeyPair(). " + keyAlgId);
  const where = caKeysInHsm();
  if (!where.inHsm) {
    if (where.required) {
      // Logged here, with the code, as well as thrown: the builds that
      // catch it log under their own build code.
      log.error(errorCodes.tag('STS-PKI-0313') + 'pki: the ' + label +
                ' key is not made: pki.caKeysInHsm is on and ' + where.why +
                '. No CA is built without the HSM.');
      log.debug("Leaving caKeyPair(). Required and not had.");
      throw errorCodes.mark(new Error('pki.caKeysInHsm is on and the CA ' +
        'key cannot be made in the HSM: ' + where.why + '.'),
        'STS-PKI-0313');
    }
    // A TOKEN CONFIGURED AND STILL SOFTWARE HERE — a process that did not
    // open it, or a keystore that does not persist — is said once per
    // process, never once per key.
    if (where.setting !== 'off' && !caSoftwareFallbackSaid &&
        String(config.value('keys.signingKeyToken') || '').trim()) {
      caSoftwareFallbackSaid = true;
      log.warn(errorCodes.tag('STS-PKI-0314') + 'pki: an HSM is ' +
               'configured (keys.signingKeyToken) and this process makes ' +
               'CA keys in software: ' + where.why + '. Said once per ' +
               'process.');
    }
    log.debug("Leaving caKeyPair(). Software.");
    return stsCrypto.keyMaterialGenerateKeyPair(keyAlgId);
  }
  const spec = hsmCaKeySpec(keyAlgId);
  const held = require('./secrets').heldSigningToken();
  const composite = hsmCompositeCaAlg(keyAlgId);
  if (composite && held) {
    log.debug("Leaving caKeyPair(). A composite.");
    return compositeCaKeyPair(keyAlgId, composite, held, label);
  }
  if (!spec) {
    log.debug("Leaving caKeyPair(). Not a kind the HSM holds.");
    return caKeyInSoftware(keyAlgId, label, 'no PKCS#11 mechanism signs a ' +
                           'certificate with a ' + keyAlgId + ' key');
  }
  if (!held || !held.token.canGenerate(spec)) {
    log.debug("Leaving caKeyPair(). The module cannot make it.");
    return caKeyInSoftware(keyAlgId, label, 'the module offers no ' +
                           'mechanism to make it');
  }
  let made;
  try {
    made = await stsCrypto.generatePkcs11KeyPairAsync(held.token, held.uri,
                                                      spec, label);
  } catch (e) {
    log.debug("Caught in caKeyPair(): " + ((e && e.message) || e));
    if (errorCodes.codeOf(e) !== 'STS-KEYS-0207') {
      throw e;
    }
    log.debug("Leaving caKeyPair(). The module refused the kind.");
    return caKeyInSoftware(keyAlgId, label, (e && e.message) || String(e));
  }
  log.info('pki: the ' + label + ' key (' + keyAlgId + ') was made in the ' +
           'HSM, ' + held.uri + ': sensitive, not extractable, sign only.');
  log.debug("Leaving caKeyPair(). In the HSM.");
  return { privatePem: made.privateKey.ref,
           publicPem: stsCrypto.exportSpkiPem(made.publicKey) };
}

/**
 * Where one CA tier's key lives: `hsm` or `software`.
 *
 * @param tier - the tier record
 * @returns 'hsm', 'software', or '' for no tier
 */
// Whether a tier's key is an HSM's reference, asked of the value only where
// the key is not held sealed (a sealed key is in software).
function caKeyInHsm(tier, name) {
  log.debug("Entering caKeyInHsm().");
  const out = !keystore.tierKeySealed(tier, name) &&
              stsCrypto.isHsmKey(tier[name]);
  log.debug("Leaving caKeyInHsm(). " + out);
  return out;
}

function caKeyLocation(tier) {
  log.debug("Entering caKeyLocation().");
  // A key held sealed is in software, said without unsealing it.
  const out = !tier ? ''
    : (caKeyInHsm(tier, 'privateKeyPem') ? 'hsm' : 'software');
  log.debug("Leaving caKeyLocation(). " + out);
  return out;
}

/**
 * Every CA tier of the given scopes with where its key lives, and where a
 * new one would be made — what `/admin/pki` and GET /admin-api/pki draw.
 *
 * @param scopeIds - the scopes (realm ids and `PROCESS_SCOPE`)
 * @returns `{ setting, inHsm, token, why, tiers: [{ scope, tier, useCase,
 *   label, location, altLocation, imported }] }`
 */
function caKeysReport(scopeIds) {
  log.debug("Entering caKeysReport().");
  const where = caKeysInHsm();
  const tiers = [];
  const add = function (scopeId, one) {
    log.debug("Entering add().");
    if (!one) {
      log.debug("Leaving add(). No tier.");
      return;
    }
    let altLocation = null;
    if (keystore.tierKeyPresent(one, 'altPrivateKeyPem')) {
      altLocation = caKeyInHsm(one, 'altPrivateKeyPem') ? 'hsm' : 'software';
    }
    tiers.push({ scope: scopeId, tier: one.tier,
                 useCase: one.useCase || null,
                 label: one.label || one.tier,
                 location: caKeyLocation(one), altLocation: altLocation,
                 imported: !!one.imported });
    log.debug("Leaving add().");
  };
  add(SERVICE_SCOPE, serviceRoot());
  (scopeIds || []).forEach(function (scopeId) {
    const row = rawRowFor(String(scopeId));
    if (!row) {
      return;
    }
    add(String(scopeId), row.intermediate);
    Object.keys(row.issuing || {}).forEach(function (useCaseId) {
      add(String(scopeId), row.issuing[useCaseId]);
    });
  });
  // THE SUPERSEDED KEYS STILL IN THE TOKEN, AND WHEN EACH GOES (#2354):
  // those of the Root and of the scopes asked for, and a removed realm's
  // only where every realm was asked for (a realm's administrator sees
  // their own).
  const asked = (scopeIds || []).map(String);
  const everyRealm = knownScopes().every(function (id) {
    return asked.indexOf(id) >= 0;
  });
  const held = (typeof keystore.pkiAll === 'function' ? keystore.pkiAll()
                                                      : []) || [];
  const stillHeld = held.map(function (one) {
    return String(one && one.realm !== undefined ? one.realm : '');
  });
  const plan = hsmCaKeyPlan();
  const pending = plan.keys.filter(function (one) {
    if (one.state !== 'waiting' && one.state !== 'due') {
      return false;
    }
    return one.scope === SERVICE_SCOPE || asked.indexOf(one.scope) >= 0 ||
      (everyRealm && one.scope !== PROCESS_SCOPE &&
       stillHeld.indexOf(one.scope) < 0 && !realms.get(one.scope));
  }).map(function (one) {
    return { scope: one.scope, tier: one.tier, useCase: one.useCase,
             label: one.label, objectLabel: one.objectLabel,
             supersededAt: one.supersededAt, notAfter: one.notAfter,
             destroyAfter: one.destroyAfter, lastError: one.lastError };
  });
  log.debug("Leaving caKeysReport(). " + tiers.length + " tier(s).");
  return { setting: where.setting, inHsm: where.inHsm, token: where.token,
           why: where.why, tiers: tiers,
           destroyGraceDays: plan.graceDays,
           pendingDestruction: pending };
}

// A re-key's refusal, in the shape a build answers.
function rekeyRefusal(sentence, code) {
  log.debug("Entering rekeyRefusal(). " + code);
  log.debug("Leaving rekeyRefusal().");
  return errorCodes.mark({ ok: false, errors: [sentence] }, code);
}

/**
 * Whether one CA may be re-keyed into the HSM now, and if not why: the
 * operator act's checks, made before anything is replaced.
 *
 * @param scopeId - a realm id or `PROCESS_SCOPE`; ignored for the Root
 * @param tierName - 'root', 'intermediate' or 'issuing'
 * @param useCaseId - the Issuing CA's use case
 * @returns null when it may, else `{ ok: false, errors }` marked
 *   STS-PKI-0315 or STS-PKI-0316
 */
function rekeyIntoHsmProblem(scopeId, tierName, useCaseId) {
  log.debug("Entering rekeyIntoHsmProblem(). " + tierName);
  if (['root', 'intermediate', 'issuing'].indexOf(tierName) < 0) {
    log.debug("Leaving rekeyIntoHsmProblem(). No such tier.");
    return rekeyRefusal('The tier is root, intermediate or issuing.',
                        'STS-PKI-0316');
  }
  const where = caKeysInHsm();
  if (!where.inHsm) {
    log.debug("Leaving rekeyIntoHsmProblem(). Not in force.");
    return rekeyRefusal('A new CA key would be made in software here: ' +
                        where.why + '. Configure the HSM ' +
                        '(keys.signingKeyToken) and set pki.caKeysInHsm ' +
                        'to auto or on first.', 'STS-PKI-0315');
  }
  const row = tierName === 'root' ? null : rawRowFor(String(scopeId));
  let tier = null;
  if (tierName === 'root') {
    tier = serviceRoot();
  } else if (tierName === 'intermediate') {
    tier = (row && row.intermediate) || null;
  } else {
    tier = (row && row.issuing && row.issuing[useCaseId]) || null;
  }
  if (!tier) {
    log.debug("Leaving rekeyIntoHsmProblem(). Not built.");
    return rekeyRefusal('That certificate authority is not built.',
                        'STS-PKI-0316');
  }
  if (tier.imported) {
    log.debug("Leaving rekeyIntoHsmProblem(). Imported.");
    return rekeyRefusal('That certificate authority was imported: its key ' +
                        'is yours, and re-keying it would throw it away. ' +
                        'Import one whose key is in your HSM, or rebuild ' +
                        'it here.', 'STS-PKI-0316');
  }
  if (caKeyLocation(tier) === 'hsm') {
    log.debug("Leaving rekeyIntoHsmProblem(). Already there.");
    return rekeyRefusal('That certificate authority\'s key is already in ' +
                        'the HSM.', 'STS-PKI-0316');
  }
  if (!hsmCaKeySpec(tier.keyAlg)) {
    log.debug("Leaving rekeyIntoHsmProblem(). A kind the HSM does not hold.");
    return rekeyRefusal('A ' + tier.keyAlg + ' key is not made in the HSM ' +
                        'here: only RSA, ECDSA and Ed25519 CA keys are.',
                        'STS-PKI-0316');
  }
  log.debug("Leaving rekeyIntoHsmProblem(). It may.");
  return null;
}

// ===========================================================================
// A SUPERSEDED CA KEY IN THE HSM IS DESTROYED AFTER A GRACE PERIOD (#2354,
// the follow-up of #2351).
//
// A CA key made in the token (above) stays there after the CA stops using
// it: a reissued Issuing CA, a rebuilt branch, a replaced Root, a re-key
// into the HSM and a removed realm each drop the reference from the row and
// leave both halves of the pair in the token, and a token with a small
// object store fills (a YubiHSM 2 holds about 256 objects). So every CA key
// this service makes in a token is entered in a REGISTER, and the daily
// `pki.hsm-key-destroy` job (`common/key_renewal.ts`) destroys one — its
// private and public half, both pairs of a composite (`crypto.js`'s
// `destroyHsmKeyAsync()`) — once NOTHING NEEDS IT:
//
//   * **no CA holds it.** "Current" is asked of every row this process
//     holds — the Root, every scope's Intermediate and Issuing CAs and the
//     SSH user CAs, a removed realm's row included while it is still held —
//     at every run and again immediately before the destruction, which is
//     refused (STS-PKI-0332) for a key a CA holds. A key that comes back (an
//     operation rolled back, a row another node had not yet replicated) is
//     current again and its clock starts over;
//   * **the grace period has passed** since the run that first found it held
//     by no CA (`pki.hsmKeyDestroyGraceDays`, 30; 0 destroys nothing). The
//     clock starts at the job's notice, never at an instant a caller
//     claims, so it can only be later than the supersession;
//   * **no certificate it signed is still inside its validity.** Nothing
//     this CA signed can outlive the CA's own certificate (`issueCaTier()`
//     clamps every child to its parent), so the register keeps the latest
//     `notAfter` of the certificates the key was certified by — a renewal
//     over the same key moves it on — and the key waits for it. That bound
//     is what keeps it available to sign a CRL or an OCSP answer about
//     anything it issued for as long as one could be asked.
//
// **THE REGISTER IS THE SERVICE ROW'S `hsmCaKeys`**, keyed by the key's
// CKA_ID: the row is global, sealed, replicated and outlives every realm,
// which a removed realm's own row does not. It holds the reference (a
// token URI and a CKA_ID, never key material), where the key served, the
// latest `notAfter`, and the job's notes. A key is entered when it is MADE
// (`issueCaTier()`, before its certificate exists, so a build that fails
// afterwards leaves a key the register still knows), outside the caller's
// unit of work (#1590): the object exists in the token whether or not the
// operation that made it is rolled back. And every run enters each key a
// CA holds, so a key made before this register existed is known from the
// first run. **A KEY THE REGISTER KNOWS IS NEVER FORGOTTEN UNTIL IT IS
// DESTROYED** (`pki_merge.js`, `mergeHsmCaKeys()`): a stale copy or a
// rolled-back row that lacks an entry cannot take it away, so the worst a
// race can do is keep a key longer.
//
// **DUAL CONTROL IS RESPECTED BY CONSTRUCTION**: a re-key held for a second
// administrator (`admin-core/dual_control.ts`) has replaced nothing, so the
// key it would supersede is still held by its CA, and the clock starts only
// once the approved act has run. The job is scheduled and destroys only
// what no CA holds; it has no Run now.
//
// What it does not touch: a key it did not make (an imported CA's is the
// operator's), a realm's signing keys, and any object it has no entry for.
// ===========================================================================
const HSM_CA_KEYS_MEMBER = 'hsmCaKeys';

// The register's key for an HSM reference: its CKA_ID ('' for anything
// else).
function hsmCaKeyIdOf(text) {
  log.debug("Entering hsmCaKeyIdOf().");
  const ref = stsCrypto.isHsmKey(text) ? stsCrypto.hsmRefOf(text) : null;
  const out = ref && ref.id ? String(ref.id) : '';
  log.debug("Leaving hsmCaKeyIdOf(). " + (out ? 'A key.' : 'None.'));
  return out;
}

// The register as this process holds it, by CKA_ID.
function hsmCaKeyRegister() {
  log.debug("Entering hsmCaKeyRegister().");
  const row = serviceRow();
  const held = (row && row[HSM_CA_KEYS_MEMBER]) || {};
  log.debug("Leaving hsmCaKeyRegister().");
  return held;
}

// ONE CHANGE TO THE REGISTER, made on the service row AS IT IS NOW and
// saved in the same turn (nothing awaits between the read and the write,
// so no other change in this process can be lost between them), outside
// any unit of work. `change(register)` edits a copy and answers whether it
// changed anything.
function changeHsmCaKeyRegister(change) {
  log.debug("Entering changeHsmCaKeyRegister().");
  let changed = false;
  writeScope.independent(function () {
    const row = serviceRow() || {};
    const register = {};
    Object.keys(row[HSM_CA_KEYS_MEMBER] || {}).forEach(function (id) {
      register[id] = Object.assign({}, row[HSM_CA_KEYS_MEMBER][id]);
    });
    changed = !!change(register);
    if (changed) {
      const next = Object.assign({}, row);
      next[HSM_CA_KEYS_MEMBER] = register;
      if (!next.scope) {
        next.scope = SERVICE_SCOPE;
      }
      keystore.attachPki(SERVICE_SCOPE, next);
    }
  });
  log.debug("Leaving changeHsmCaKeyRegister(). " + changed);
  return changed;
}

// The later of two instants written as ISO text; '' for neither.
function laterInstant(a, b) {
  log.debug("Entering laterInstant().");
  const ta = a ? new Date(a).getTime() : NaN;
  const tb = b ? new Date(b).getTime() : NaN;
  let out = '';
  if (isFinite(ta) && (!isFinite(tb) || ta >= tb)) {
    out = new Date(ta).toISOString();
  } else if (isFinite(tb)) {
    out = new Date(tb).toISOString();
  }
  log.debug("Leaving laterInstant().");
  return out;
}

/**
 * Enters one CA key made in the HSM in the register, or moves its
 * `notAfter` on: what `issueCaTier()` and a renewal call. Does nothing for
 * a key in software.
 *
 * @param ref - the key's reference
 * @param where - `{ scope, tier, useCase, label, notAfter }`
 * @returns whether the register changed
 */
function rememberHsmCaKey(ref, where) {
  log.debug("Entering rememberHsmCaKey().");
  const id = hsmCaKeyIdOf(ref);
  if (!id) {
    log.debug("Leaving rememberHsmCaKey(). Not an HSM key.");
    return false;
  }
  const w = where || {};
  let out = false;
  try {
    out = changeHsmCaKeyRegister(function (register) {
      const held = register[id];
      const notAfter = laterInstant(held && held.notAfter, w.notAfter);
      if (held && held.notAfter === notAfter) {
        return false;
      }
      register[id] = Object.assign({
        ref: String(ref), scope: String(w.scope || ''),
        tier: String(w.tier || ''), useCase: w.useCase || null,
        label: String(w.label || ''),
        objectLabel: String(w.objectLabel || ''), seenAt: Date.now(),
        currentAt: 0, supersededAt: 0, destroyedAt: 0, checkedAt: 0,
        failures: 0, lastError: ''
      }, held || {}, { notAfter: notAfter });
      return true;
    });
  } catch (e) {
    // The key is made and its CA goes on being built: an entry missing
    // here is entered by the job's next run while a CA holds the key, and
    // the worst case is a key kept, never one destroyed.
    log.warn(errorCodes.tag('STS-PKI-0333') + 'pki: the HSM CA key ' + id +
             ' (' + String(w.label || '') + ') could not be entered in the ' +
             'register of keys to destroy once superseded: ' +
             ((e && e.message) || e));
  }
  log.debug("Leaving rememberHsmCaKey(). " + out);
  return out;
}

/**
 * Every CA key in an HSM a CA holds now, in every row this process holds
 * (a removed realm's included while it is still held), by CKA_ID.
 *
 * @returns a Map of CKA_ID to `{ ref, scope, tier, useCase, label,
 *   notAfter }`
 */
function currentHsmCaKeys() {
  log.debug("Entering currentHsmCaKeys().");
  const out = new Map();
  const add = function (scopeId, one, name) {
    log.debug("Entering add().");
    if (!one || !keystore.tierKeyPresent(one, name) ||
        !caKeyInHsm(one, name)) {
      log.debug("Leaving add(). Not in the HSM.");
      return;
    }
    const ref = one[name];
    const id = hsmCaKeyIdOf(ref);
    if (!id) {
      log.debug("Leaving add(). No CKA_ID.");
      return;
    }
    const held = out.get(id);
    out.set(id, { ref: String(ref), scope: String(scopeId),
                  tier: String(one.tier || ''),
                  useCase: one.useCase || null,
                  label: String(one.label || one.tier || ''),
                  objectLabel: caKeyLabel({ scope: scopeId,
                                            tier: one.tier,
                                            useCase: one.useCase }) +
                               (name === 'altPrivateKeyPem' ? ' (alt)' : ''),
                  notAfter: laterInstant(held && held.notAfter,
                                         one.notAfter) });
    log.debug("Leaving add().");
  };
  const rows = (typeof keystore.pkiAll === 'function' ? keystore.pkiAll()
                                                      : []) || [];
  const seen = new Set();
  const scan = function (scopeId, row) {
    log.debug("Entering scan().");
    if (!row || seen.has(scopeId)) {
      log.debug("Leaving scan(). Nothing new.");
      return;
    }
    seen.add(scopeId);
    ['root', 'intermediate', 'sshUserCa', 'sshUserCaPqc']
      .forEach(function (member) {
        add(scopeId, row[member], 'privateKeyPem');
        add(scopeId, row[member], 'altPrivateKeyPem');
      });
    Object.keys(row.issuing || {}).forEach(function (useCaseId) {
      add(scopeId, row.issuing[useCaseId], 'privateKeyPem');
      add(scopeId, row.issuing[useCaseId], 'altPrivateKeyPem');
    });
    log.debug("Leaving scan().");
  };
  scan(SERVICE_SCOPE, serviceRow());
  rows.forEach(function (one) {
    const scopeId = String(one && one.realm !== undefined ? one.realm : '');
    scan(scopeId, keystore.pkiFor(scopeId));
  });
  log.debug("Leaving currentHsmCaKeys(). " + out.size + " key(s).");
  return out;
}

// The grace a superseded key waits, in milliseconds; 0 destroys nothing.
function hsmKeyDestroyGraceMs() {
  log.debug("Entering hsmKeyDestroyGraceMs().");
  const days = Number(config.value('pki.hsmKeyDestroyGraceDays'));
  log.debug("Leaving hsmKeyDestroyGraceMs().");
  return days > 0 ? days * CommonProperties.CA_RENEW_DAY_MS : 0;
}

// When one superseded entry may be destroyed: the grace after the run that
// first found it held by no CA, and never before the certificate it was
// certified by has expired. 0 while it is current or the grace is off.
function hsmCaKeyDestroyAfter(entry, graceMs) {
  log.debug("Entering hsmCaKeyDestroyAfter().");
  if (!entry || !(Number(entry.supersededAt) > 0) || !(graceMs > 0)) {
    log.debug("Leaving hsmCaKeyDestroyAfter(). Not superseded, or off.");
    return 0;
  }
  const certified = entry.notAfter ? new Date(entry.notAfter).getTime() : 0;
  const out = Math.max(Number(entry.supersededAt) + graceMs,
                       isFinite(certified) ? certified : 0);
  log.debug("Leaving hsmCaKeyDestroyAfter().");
  return out;
}

/**
 * The register's entries as they stand at `nowMs`, each with its state:
 * `current` (a CA holds it), `waiting` (superseded, inside its grace or
 * its certificate's validity), `due`, or `destroyed`. Pure: it writes
 * nothing.
 *
 * @param nowMs - the time; now when omitted
 * @returns `{ graceDays, keys: [{ id, scope, tier, useCase, label, state,
 *   supersededAt, notAfter, destroyAfter, destroyedAt, lastError }] }`
 */
function hsmCaKeyPlan(nowMs) {
  log.debug("Entering hsmCaKeyPlan().");
  const now = Number(nowMs) || Date.now();
  const graceMs = hsmKeyDestroyGraceMs();
  const current = currentHsmCaKeys();
  const register = hsmCaKeyRegister();
  const iso = function (ms) {
    log.debug("Entering iso().");
    log.debug("Leaving iso().");
    return Number(ms) > 0 ? new Date(Number(ms)).toISOString() : '';
  };
  const keys = Object.keys(register).map(function (id) {
    const one = register[id];
    let state = 'waiting';
    let after = 0;
    if (Number(one.destroyedAt) > 0) {
      state = 'destroyed';
    } else if (current.has(id) || !(Number(one.supersededAt) > 0)) {
      state = 'current';
    } else {
      after = hsmCaKeyDestroyAfter(one, graceMs);
      state = after > 0 && after <= now ? 'due' : 'waiting';
    }
    return { id: id, scope: String(one.scope || ''),
             tier: String(one.tier || ''), useCase: one.useCase || null,
             label: String(one.label || ''),
             objectLabel: String(one.objectLabel || ''), state: state,
             supersededAt: state === 'current' ? '' : iso(one.supersededAt),
             notAfter: String(one.notAfter || ''),
             destroyAfter: iso(after), destroyedAt: iso(one.destroyedAt),
             lastError: String(one.lastError || '') };
  }).sort(function (a, b) {
    return a.label < b.label ? -1 : (a.label > b.label ? 1 : 0);
  });
  log.debug("Leaving hsmCaKeyPlan(). " + keys.length + " key(s).");
  return { graceDays: Math.round(graceMs / CommonProperties.CA_RENEW_DAY_MS),
           keys: keys };
}

/**
 * The job's first half: enters every key a CA holds now, starts the clock
 * of every entry no CA holds any more (and stops it for one that is held
 * again), forgets entries destroyed long ago, and answers the CKA_IDs due
 * for destruction.
 *
 * @param nowMs - the time; now when omitted
 * @returns `{ due: [id], superseded, current, entered }`
 */
function sweepHsmCaKeys(nowMs) {
  log.debug("Entering sweepHsmCaKeys().");
  const now = Number(nowMs) || Date.now();
  const graceMs = hsmKeyDestroyGraceMs();
  const kept = CommonProperties.HSM_CA_KEY_DESTROYED_KEPT_DAYS *
               CommonProperties.CA_RENEW_DAY_MS;
  const current = currentHsmCaKeys();
  const counts = { superseded: 0, current: 0, entered: 0 };
  const due = [];
  changeHsmCaKeyRegister(function (register) {
    let changed = false;
    current.forEach(function (held, id) {
      const one = register[id];
      if (!one) {
        register[id] = Object.assign({}, held, {
          seenAt: now, currentAt: now, supersededAt: 0, destroyedAt: 0,
          checkedAt: now, failures: 0, lastError: '' });
        counts.entered++;
        changed = true;
        return;
      }
      const notAfter = laterInstant(one.notAfter, held.notAfter);
      if (one.notAfter !== notAfter || Number(one.supersededAt) > 0 ||
          Number(one.currentAt) !== now) {
        register[id] = Object.assign({}, one, {
          scope: held.scope, tier: held.tier, useCase: held.useCase,
          label: held.label, objectLabel: held.objectLabel,
          notAfter: notAfter, currentAt: now,
          supersededAt: 0, checkedAt: now });
        changed = true;
      }
    });
    Object.keys(register).forEach(function (id) {
      const one = register[id];
      if (Number(one.destroyedAt) > 0) {
        if (now - Number(one.destroyedAt) > kept) {
          delete register[id];
          changed = true;
        }
        return;
      }
      if (current.has(id)) {
        counts.current++;
        return;
      }
      counts.superseded++;
      if (!(Number(one.supersededAt) > 0)) {
        register[id] = Object.assign({}, one, { supersededAt: now,
                                                checkedAt: now });
        changed = true;
        return;
      }
      const after = hsmCaKeyDestroyAfter(one, graceMs);
      if (after > 0 && after <= now) {
        due.push(id);
      }
    });
    return changed;
  });
  log.debug("Leaving sweepHsmCaKeys(). " + due.length + " due.");
  return { due: due, superseded: counts.superseded,
           current: counts.current, entered: counts.entered };
}

/**
 * The job's second half, for one entry: refuses a key a CA holds now
 * (STS-PKI-0332) or one not due, else destroys it in its token and records
 * that; a failure is recorded on the entry and answered (STS-PKI-0331), and
 * the next run tries again.
 *
 * @param id - the key's CKA_ID
 * @param nowMs - the time; now when omitted
 * @returns a promise of `{ ok, id, label, scope, tier, useCase, objects }`
 *   or `{ ok: false, id, errors }` marked STS-PKI-0331 or STS-PKI-0332
 */
async function destroySupersededHsmCaKey(id, nowMs) {
  log.debug("Entering destroySupersededHsmCaKey(). " + id);
  const now = Number(nowMs) || Date.now();
  const entry = hsmCaKeyRegister()[id];
  const named = entry ? { id: id, label: String(entry.label || ''),
                          scope: String(entry.scope || ''),
                          tier: String(entry.tier || ''),
                          useCase: entry.useCase || null }
                      : { id: id };
  if (!entry || Number(entry.destroyedAt) > 0) {
    log.debug("Leaving destroySupersededHsmCaKey(). Nothing to do.");
    return Object.assign({ ok: true, objects: 0, already: true }, named);
  }
  // ASKED AGAIN, NOW: a CA that took the key back since the sweep (a
  // rollback, a row another node wrote) keeps it.
  if (currentHsmCaKeys().has(id)) {
    log.warn(errorCodes.tag('STS-PKI-0332') + 'pki: the HSM key of the ' +
             named.label + ' was due for destruction and a certificate ' +
             'authority holds it again; it is kept.');
    log.debug("Leaving destroySupersededHsmCaKey(). Current.");
    return errorCodes.mark(Object.assign({ ok: false, errors: ['A ' +
      'certificate authority holds that key: it is not destroyed.'] },
      named), 'STS-PKI-0332');
  }
  const after = hsmCaKeyDestroyAfter(entry, hsmKeyDestroyGraceMs());
  if (!(after > 0) || after > now) {
    log.debug("Leaving destroySupersededHsmCaKey(). Not due.");
    return errorCodes.mark(Object.assign({ ok: false, errors: ['That key ' +
      'is not due for destruction' + (after > 0 ? ' until ' +
      new Date(after).toISOString() : '') + '.'] }, named), 'STS-PKI-0332');
  }
  let objects = 0;
  try {
    objects = await stsCrypto.destroyHsmKeyAsync(entry.ref);
  } catch (e) {
    const why = String((e && e.message) || e);
    log.error(errorCodes.tag('STS-PKI-0331') + 'pki: the superseded HSM ' +
              'key of the ' + named.label + ' (CKA_ID ' + id + ') could not ' +
              'be destroyed: ' + why + '. It stays in the token, and the ' +
              'next run tries again.');
    changeHsmCaKeyRegister(function (register) {
      if (!register[id]) {
        return false;
      }
      register[id] = Object.assign({}, register[id], {
        failures: (Number(register[id].failures) || 0) + 1,
        lastError: why.slice(0, 300), checkedAt: Date.now() });
      return true;
    });
    log.debug("Leaving destroySupersededHsmCaKey(). Failed.");
    return errorCodes.mark(Object.assign({ ok: false, errors: ['The key ' +
      'could not be destroyed: ' + why] }, named), 'STS-PKI-0331');
  }
  changeHsmCaKeyRegister(function (register) {
    if (!register[id]) {
      return false;
    }
    register[id] = Object.assign({}, register[id], {
      destroyedAt: Date.now(), lastError: '', checkedAt: Date.now() });
    return true;
  });
  log.info('pki: the superseded HSM key of the ' + named.label + ' (CKA_ID ' +
           id + ') was destroyed in its token: ' + objects + ' object(s)' +
           (objects ? '' : ', none left there') + '.');
  log.debug("Leaving destroySupersededHsmCaKey(). " + objects + ".");
  return Object.assign({ ok: true, objects: objects }, named);
}

// ---------------------------------------------------------------------------
// A CA TIER'S PRIVATE KEYS ARE NOT ENUMERABLE (#2361, ASVS 5.0.0 11.7.2).
// `keystore.js` holds every tier with `privateKeyPem` and `altPrivateKeyPem`
// as getters over a KeyObject or bytes (the block above its
// `ObservedPkiMap`), so a spread or `Object.assign()` of a held tier copies
// NEITHER. A copy that must carry them names them: `withTierKeys()` writes
// them out for a new row (made for one save, and held again by the
// keystore); `lendTierKeys()` gives a transient view getters that read the
// tier at each use and keep nothing.
// ---------------------------------------------------------------------------
function withTierKeys(out, tier) {
  log.debug("Entering withTierKeys().");
  ['privateKeyPem', 'altPrivateKeyPem'].forEach(function (name) {
    // A SEALED key is carried sealed (#2361's follow-up): the new row is
    // held with the same sealed copy, and no PEM is made of it.
    if (keystore.carryTierKey(out, tier, name)) {
      return;
    }
    const value = tier ? tier[name] : undefined;
    if (value !== undefined) {
      out[name] = value;
    }
  });
  log.debug("Leaving withTierKeys().");
  return out;
}

function lendTierKeys(out, tier) {
  log.debug("Entering lendTierKeys().");
  // THE TIER IT WAS LENT FROM (#2361's follow-up): `keystore.leaseTierKey()`
  // follows it, so an issuer from this list signs with a leased key and no
  // PEM is made.
  Object.defineProperty(out, 'lentFrom', {
    enumerable: false, configurable: true, value: tier
  });
  ['privateKeyPem', 'altPrivateKeyPem'].forEach(function (name) {
    Object.defineProperty(out, name, {
      enumerable: false, configurable: true,
      get: function () {
        return tier[name] || null;
      }
    });
  });
  log.debug("Leaving lendTierKeys().");
  return out;
}

// ---------------------------------------------------------------------------
async function issueCaTier(spec) {
  log.debug('Entering issueCaTier(). profile=' + spec.profile);
  const profile = stsCrypto.x509Profile(spec.profile);
  const keyAlgId = spec.keyAlg;
  // **THE SIGNATURE IS THE PARENT'S TO MAKE, NOT THE SUBJECT'S**, and this
  // line is the whole of that. Asking for an EC hierarchy under an RSA Root
  // hands `sha256-ecdsa` to a key that cannot produce it, and the primitive
  // answers `Invalid key type` — naming neither the tier, the key nor the
  // algorithm. `common/crypto_impl/x509.js`'s own header spends a paragraph on
  // what getting this backwards produces; `tests/pki.js` caught it here within
  // a minute of the hierarchy growing a shared Root, because a shared Root is
  // the first arrangement in which the two can legitimately differ.
  const sigAlgId = signatureForIssuer(spec.parent, spec.signatureAlg, keyAlgId);
  const years = Number(spec.years) > 0 ? Math.floor(Number(spec.years))
                                       : profile.years;
  // In the HSM where `pki.caKeysInHsm` resolves on (ASVS 5.0.0 13.3.3).
  const pair = await caKeyPair(keyAlgId, caKeyLabel(spec));
  // A KEY MADE IN THE TOKEN IS ENTERED AT ONCE (#2354), before anything
  // below can fail: whatever becomes of this build, the object exists.
  const hsmWhere = { scope: spec.scope || '', tier: spec.tier,
                     useCase: spec.useCase || null,
                     label: String(spec.label || spec.tier),
                     objectLabel: caKeyLabel(spec), notAfter: '' };
  rememberHsmCaKey(pair.privatePem, hsmWhere);
  // THE ALTERNATIVE KEY (#68). `spec.altKeyAlg` is null for a classical tier;
  // absent, it is the setting — so a caller that predates the field (a reissue
  // of a tier built before it) still gets the service's choice.
  let altKeyAlg = spec.altKeyAlg;
  if (altKeyAlg === undefined) {
    const chosenAlt = alternativeKeyAlgFrom('');
    altKeyAlg = chosenAlt.ok ? chosenAlt.altKeyAlg : null;
  }
  const altPair = altKeyAlg
    ? await stsCrypto.keyMaterialGenerateKeyPair(altKeyAlg) : null;
  // The alternative SIGNATURE is the issuer's to make, as the classical one
  // is: the parent's alternative key, or this tier's own for a self-signed
  // Root. A parent with none (classical, or imported) leaves this tier
  // carrying its alternative key and no alternative signature — a state
  // clause 9.8 allows, and one `alternativeProblem()` does not refuse,
  // because there is no key above it that could have made one.
  const altSigner = spec.parent
    ? spec.parent
    : (altPair ? { altKeyAlg: altKeyAlg,
                   altPrivateKeyPem: altPair.privatePem } : null);
  // SECONDS AND NO FINER — see certificateInstant(). The Root's thirty years
  // cross 2050, which makes it the one validity in this hierarchy encoded as a
  // GeneralizedTime and therefore the one a fractional second invalidates.
  const notBefore = certificateInstant();
  const notAfter = certificateInstant(notBefore.getTime());
  notAfter.setUTCFullYear(notAfter.getUTCFullYear() + years);
  // A CA may not outlive the CA that signed it. Clamped rather than refused,
  // for `issueSigningKeyPair()`'s reason: the ordinary cause is a twenty-year
  // Root in its nineteenth year, and an operator who asked for ten should get
  // one rather than an error about arithmetic.
  if (spec.parent) {
    const parentEnds = new Date(spec.parent.notAfter).getTime();
    if (notAfter.getTime() > parentEnds) {
      log.warn('pki: the ' + spec.profile + ' asked for would outlive the CA ' +
               'that signs it, so it was shortened to that CA\'s own expiry (' +
               spec.parent.notAfter + ').');
      notAfter.setTime(parentEnds);
    }
  }
  const subject = [{ name: 'CN', value: spec.cn },
                   { name: 'O', value: spec.organisation }]
    .concat(spec.country ? [{ name: 'C', value: spec.country }] : []);
  const issued = await issueSigned(spec.parent || null, altSigner, {
    subject: subject,
    subjectPublicKey: pair.publicPem,
    subjectAltPublicKey: altPair ? altPair.publicPem : undefined,
    signatureAlg: sigAlgId,
    profile: spec.profile,
    notBefore: notBefore.toISOString(),
    notAfter: notAfter.toISOString(),
    issuer: spec.parent
      ? { certificatePem: spec.parent.certificatePem,
          keyAlg: spec.parent.keyAlg }
      : { privateKeyPem: pair.privatePem, keyAlg: keyAlgId },
    extensions: Object.assign({
      // **THE PROFILE'S `pathLen` UNLESS THE CALLER NAMES ONE**, which since
      // 2026-09-11 one caller does: the SPIFFE Issuing CA needs room for a
      // downstream CA and the Intermediate above it needs room for both. See
      // `intermediatePathLen()`. `spec.pathLen` is checked against `undefined`
      // rather than for truthiness, because the value that matters most here
      // is 0 and `|| profile.pathLen` would silently discard it.
      basicConstraints: { present: true, critical: true, ca: true,
                          pathLen: spec.pathLen === undefined
                            ? profile.pathLen : spec.pathLen },
      keyUsage: { present: true, critical: true, usages: profile.keyUsage },
      subjectKeyIdentifier: { present: true },
      // Present on every tier including the Root, where it names the
      // certificate's own key. RFC 5280 section 4.2.1.1 says it MAY be omitted
      // on a self-signed one; several path builders are much happier when it
      // is there, and nothing is worse for having it.
      authorityKeyIdentifier: { present: true }
    },
    // **WHERE THE LIST THAT WOULD REVOKE *THIS* CA IS — ITS PARENT'S.** A
    // self-signed Root gets none: a Root that named its own CRL would be
    // asking a validator to consult a list the Root itself signs to find out
    // whether the Root is trustworthy, which answers nothing.
    spec.parent
      ? revocationExtensionsFor(spec.parent.scope || spec.scope,
                                spec.parent.useCase || spec.parent.tier)
      : {})
  });
  // And the validity it was certified for: nothing it signs outlives it.
  rememberHsmCaKey(pair.privatePem, Object.assign({}, hsmWhere,
    { notAfter: notAfter.toISOString() }));
  log.debug('Leaving issueCaTier(). ' + issued.subject +
            (altPair ? ' (hybrid, ' + altKeyAlg + ')' : ''));
  return {
    tier: spec.tier,
    label: spec.label,
    useCase: spec.useCase || null,
    scope: spec.scope || null,
    keyAlg: keyAlgId,
    signatureAlg: sigAlgId,
    subject: issued.subject || spec.cn,
    serialHex: issued.serialHex,
    notBefore: notBefore.toISOString(),
    notAfter: notAfter.toISOString(),
    certificatePem: issued.pem,
    privateKeyPem: pair.privatePem,
    publicKeyPem: pair.publicPem,
    // THE ALTERNATIVE HALF (#68): the key this tier signs its children's
    // alternative signatures with, sealed with the rest of the row, and the
    // algorithm its OWN alternative signature was made with (its issuer's).
    altKeyAlg: altPair ? altKeyAlg : null,
    altPrivateKeyPem: altPair ? altPair.privatePem : null,
    altPublicKeyPem: altPair ? altPair.publicPem : null,
    altSignatureAlg: (altSigner &&
                      keystore.tierKeyPresent(altSigner,
                                              'altPrivateKeyPem') &&
                      altSigner.altKeyAlg) || null,
    thumbprint: thumbprintOf(issued.pem),
    imported: false,
    createdAt: Date.now()
  };
}

// ---------------------------------------------------------------------------
// THE ROOT, WHICH IS THE SERVICE'S AND NOT A REALM'S.
//
// `serviceRoot()` answers what is there; `ensureRoot()` makes one if there is
// none. **An EXISTING Root is never replaced by ensure()** — every realm's
// Intermediate is signed by it, so replacing it silently would break every
// chain in the process at the moment somebody created their second realm.
// Replacing it is `buildRoot()`, which is a deliberate act with its own button
// and its own warning.
// ---------------------------------------------------------------------------
function serviceRow() {
  log.debug("Entering serviceRow().");
  log.debug("Leaving serviceRow().");
  return keystore.pkiFor(SERVICE_SCOPE) || null;
}

/**
 * Answers the service Root CA as this process holds it.
 *
 * @returns the Root's tier record, or null when there is none
 */
function serviceRoot() {
  log.debug("Entering serviceRoot().");
  const row = serviceRow();
  log.debug("Leaving serviceRoot().");
  return (row && row.root) || null;
}

/**
 * Answers whether the service has a Root CA.
 *
 * @returns true when a Root is held
 */
function hasRoot() {
  log.debug("Entering hasRoot().");
  log.debug("Leaving hasRoot().");
  return !!serviceRoot();
}

// ---------------------------------------------------------------------------
// DOES A SCOPE'S INTERMEDIATE CARRY THIS SERVICE'S CURRENT ROOT'S SIGNATURE?
//
// **THE SIGNATURE AND NOT THE NAME.** Every Root this service builds is called
// `<organisation> Root CA`, so two of them are indistinguishable by subject,
// issuer, or anything else a comparison of strings could reach — which is
// precisely how the state this detects survives being looked at. `verify()`
// against the Root's public key is the only check that tells them apart.
//
// A scope with no Intermediate answers TRUE rather than false: there is
// nothing to be stale, `certify()`'s own "no Issuing CA" refusal is the right
// message for it, and rebuilding on the way past would turn a clear error into
// a confusing one.
// ---------------------------------------------------------------------------
/**
 * Answers whether a scope's Intermediate carries the current Root's
 * signature.
 *
 * Checked by signature, never by name: every Root this service builds has
 * the same subject. A scope with no Intermediate answers true.
 * @param scopeId - a realm id or `PROCESS_SCOPE`
 * @returns true when the branch chains to the current Root, or has none
 */
function scopeChainsToRoot(scopeId) {
  log.debug('Entering scopeChainsToRoot(). scope=' + scopeId);
  const root = serviceRoot();
  const row = rawRowFor(String(scopeId));
  const intermediate = row && row.intermediate;
  if (!root || !root.certificatePem || !intermediate ||
      !intermediate.certificatePem) {
    log.debug('Leaving scopeChainsToRoot(). Nothing to compare.');
    return true;
  }
  try {
    const signed = stsCrypto.certificateSignedWith(
      stsCrypto.parseCertificate(intermediate.certificatePem),
      stsCrypto.parseCertificate(root.certificatePem).publicKey);
    log.debug('Leaving scopeChainsToRoot(). ' + signed);
    return signed;
  } catch (e) {
    // NAMED rather than swallowed, and answered TRUE: a certificate this
    // module cannot parse is not evidence that a rebuild is wanted, and
    // rebuilding a hierarchy on the strength of a parse failure would throw
    // away key material over a bad read.
    log.warn('pki: the "' + scopeId + '" branch could not be checked against ' +
             'the Root (' + e.message + '), so it is left alone.');
    log.debug('Leaving scopeChainsToRoot(). It threw.');
    return true;
  }
}

async function buildRootNow(opts) {
  log.debug('Entering buildRoot().');
  // The Root is on the listeners' chain too (#1064), so the same rule as the
  // process branch — see listenerChainOptions().
  const readable = listenerChainOptions(opts || {}, 'the service Root');
  if (!readable.ok) {
    log.debug('Leaving buildRoot(). A key the listeners cannot load.');
    return readable;
  }
  const options = readable.options;
  const chosen = algorithmsFrom(options);
  if (!chosen.ok) {
    log.debug('Leaving buildRoot(). ' + chosen.errors.join(' '));
    return chosen;
  }
  const rootYears = tierYearsFrom(options.years, 'root');
  const rootLifetime = certificateLifetimeProblem(rootYears);
  if (rootLifetime) {
    log.debug('Leaving buildRoot(). The lifetime.');
    return rootLifetime;
  }
  const organisation = String(options.organisation || DEFAULT_ORGANISATION);
  const country = String(options.country || '');
  let root;
  try {
    root = await issueCaTier({
      tier: 'root', profile: 'root-ca', label: 'Root CA', scope: SERVICE_SCOPE,
      cn: String(options.commonName || (organisation + ' Root CA')),
      organisation: organisation, country: country,
      keyAlg: chosen.keyAlg, signatureAlg: chosen.signatureAlg,
      altKeyAlg: chosen.altKeyAlg,
      years: rootYears, parent: null
    });
  } catch (e) {
    log.error(errorCodes.tag('STS-PKI-0005') + 'pki: the Root CA could not ' +
                                               'be issued: ' + e.message +
              '. Nothing was stored.');
    log.debug('Leaving buildRoot(). The encoder refused.');
    return errorCodes.mark({ ok: false,
             errors: ['The Root CA could not be issued: ' + e.message +
                      '. Nothing was stored.'] }, 'STS-PKI-0005');
  }
  const row = serviceRow() || {};
  // THE ROOT THIS BUILD REPLACES (#3102, the review of #3139), read HERE:
  // inside the per-process queue and the cluster claim, after the row was
  // read again, so it is the Root this build actually replaces. Read by the
  // caller before `buildRoot()`, it was the Root of this worker's copy
  // when the act began, and two overlapping acts (the second queued behind
  // the first's build) or a copy behind the store named a Root two steps
  // back; the front then ended the second answer's wait as superseded
  // before the port moved to its Root.
  const replaced = rootFingerprintOf(row.root);
  // **A ROOT CANNOT USEFULLY REVOKE ITSELF AND THIS DOES NOT PRETEND TO.**
  // The old Root is self-signed, so the only list that could carry it is the
  // one it signs — and a validator that does not already trust it will not
  // read that list, while one that does has no reason to. What replaces a Root
  // is an operator removing it from their truststore, which is said on the
  // page rather than faked here with an entry nobody consults.
  keystore.attachPki(SERVICE_SCOPE, Object.assign({}, row, {
    version: 2, scope: SERVICE_SCOPE, root: root,
    organisation: organisation, country: country,
    keyAlg: chosen.keyAlg, signatureAlg: chosen.signatureAlg,
    altKeyAlg: chosen.altKeyAlg,
    createdAt: Date.now()
  }));
  log.info('pki: THE SERVICE HAS A ROOT CA — ' + root.subject + ', ' +
           chosen.keyAlg + ' signed ' + chosen.signatureAlg +
           (chosen.altKeyAlg ? ', with an alternative ' + chosen.altKeyAlg +
                               ' key and signature (hybrid)'
                             : ', classical only') + '. Every ' +
           'realm\'s Intermediate is signed by it, so it is the one anchor ' +
           'an operator installs. ' +
           (keystore.persists()
             ? 'It is written to the persistence store, sealed.'
             : 'It is held in memory only — this service is in development ' +
               'mode, where key material is generated per start.'));
  log.debug('Leaving buildRoot().');
  return { ok: true, root: describeTier(root), replaced: replaced };
}

/**
 * Builds the service Root only if there is none, once in the cluster.
 *
 * @param opts - the build options `buildRoot()` takes
 * @returns a promise of `{ ok: true, root, existing: true }` for a Root
 *   already held, otherwise what the build answered
 */
// A HIERARCHY MADE BECAUSE IT WAS NEEDED IS NOBODY'S OPERATION (#1590 P3).
// `ensureRoot()` and `ensureScope()` build what is missing the first time
// something asks for it, inside whatever request asked: a sign-in, an
// enrollment, a federation call. Another request reads what was built and
// issues under it the moment it is held, without writing the row, so a
// rollback of the request that happened to build it would leave their
// certificates chaining to nothing. Both run as writer 0
// (`writeScope.independent()`). `buildChain()`, `buildRoot()` and the
// console's own acts are an administrator's operation and stay in its unit:
// an issuance under a hierarchy they change writes the row too, so it
// depends on that unit and falls with it.
async function ensureRoot(opts) {
  log.debug("Entering ensureRoot().");
  log.debug("Leaving ensureRoot().");
  return writeScope.independent(function () {
    return ensureRootNow(opts);
  });
}

async function ensureRootNow(opts) {
  log.debug("Entering ensureRootNow().");
  log.debug("Leaving ensureRootNow().");
  return oneBuildAtATime(SERVICE_SCOPE, function () {
    const existing = function () {
      log.debug("Entering existing().");
      const held = serviceRoot();
      log.debug("Leaving existing().");
      return held ? { ok: true, root: describeTier(held), existing: true }
                  : null;
    };
    return existing() || oneBuildInTheCluster(SERVICE_SCOPE, 'root', existing,
                                              function () {
                                                return buildRootNow(opts);
                                              });
  });
}

// The deliberate replacement — its own button — waits behind any build of the
// Root already running, so it replaces the Root that build made rather than
// racing it.
/**
 * Replaces the service Root with a new one.
 *
 * Waits behind any Root build already running. The realm branches are left
 * in place and no longer chain to the new Root until they are rebuilt.
 * @param opts - the build options (organisation, country, algorithms and
 *   lifetimes)
 * @returns a promise of `{ ok: true, root }` or `{ ok: false, errors }`
 */
async function buildRoot(opts) {
  log.debug("Entering buildRoot().");
  log.debug("Leaving buildRoot().");
  return oneBuildAtATime(SERVICE_SCOPE, function () {
    return oneBuildInTheCluster(SERVICE_SCOPE, 'root', null, function () {
      return buildRootNow(opts);
    });
  });
}

// ---------------------------------------------------------------------------
// ONE BUILD OF A SCOPE AT A TIME IN THE CLUSTER, AND THE STORE READ FIRST
// (2026-09-14, #46 section 1).
//
// `oneBuildAtATime()` below is per PROCESS, and `ensureRoot()` asked THIS
// process's copy of the hierarchy whether a Root existed — which on a cold
// start of several nodes against an empty store was "no" on every one of
// them, so each built a Root, each built a process branch and a default-realm
// branch under it, each certified its listener, and the last save of each row
// won. Nothing failed; the nodes simply had different anchors.
//
// Two things close it, and they are different kinds of guard:
//
//   * **A CLAIM, so only one node builds a scope at a time**
//     (`cluster/cluster_claims.js`, scope `pki.build`). A node that finds it
//     held waits, re-reading the row, and takes the other node's build the
//     moment it is committed. The claim has a lifetime, so a node that died
//     holding it costs one lifetime and not a service with no CA.
//   * **THE WRITE ITSELF, which is the arbiter the claim is only an
//     optimisation of.** `keystore.js` merges the row under its lock and a CA
//     tier is first writer wins (`common/pki_merge.js`), so a build that
//     somehow ran anyway — a claim that expired mid-build — cannot replace a
//     Root another node already issued under. The build's caller is told: an
//     ENSURE takes the other node's tier as its answer; a DELIBERATE build is
//     refused, because the operator's Build did not happen.
//
// The claim is a mutual exclusion and not a fence, which is why it is not
// `cluster.withLease()`: a lease there is a ROLE a node keeps and renews, and
// a Build pressed on a node that does not hold it would be refused for as long
// as the holder lives. The fence every write already carries (the node's
// membership, checked in the transaction) is what stops a deposed node.
//
// Where the row is not merged (`coordinatesPkiBuilds()`, below) — development,
// this is `build()` and nothing else.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// **AND BETWEEN THE PROCESSES OF ONE CONTAINER, WHEREVER THE ROW IS MERGED
// (2026-10-02).** This asked `keystore.arbitrates()`, which is false with
// `cluster.mode=off` — and a single-node deployment is several writers all
// the same: the front process and each request worker thread hold their own
// copy of this module and of the hierarchy. Two of them asked for a new
// realm's branch at once, each built one, the row's merge kept the first to
// commit (STS-KEYS-0057) — and the loser had already issued the user portal's
// RFC 7523 key pair from its discarded Issuing CA, so the portal's sign-in in
// that realm was refused ("does NOT pass through the realm's own
// Intermediate CA"): sts_webauthn_attestation in single-node, locally and in
// CI run 36967212793. The claim is taken wherever the keystore merges the row
// (`mergesPkiRows()`), which is every process of a container on a merging
// store as well as every node of a cluster; the claims table is the store's,
// so it is one table for every thread.
// ---------------------------------------------------------------------------
function coordinatesPkiBuilds() {
  log.debug("Entering coordinatesPkiBuilds().");
  const merges = typeof keystore.mergesPkiRows === 'function'
    ? keystore.mergesPkiRows()
    : (typeof keystore.arbitrates === 'function' && keystore.arbitrates());
  log.debug("Leaving coordinatesPkiBuilds(). " + merges);
  return !!merges;
}

const CommonProperties = require('./properties');
const CLUSTER_BUILD_CLAIM_MS = CommonProperties.CLUSTER_BUILD_CLAIM_MS;
const CLUSTER_BUILD_WAIT_MS = CommonProperties.CLUSTER_BUILD_WAIT_MS;
const CLUSTER_BUILD_POLL_MS = CommonProperties.CLUSTER_BUILD_POLL_MS;
// The longest pause between two looks at a held claim: the poll backs off
// from CLUSTER_BUILD_POLL_MS to this, doubling, so a caller that waits long
// does not ask the store four times a second for all of it.
const CLUSTER_BUILD_POLL_MAX_MS = CommonProperties.CLUSTER_BUILD_POLL_MAX_MS;

// ---------------------------------------------------------------------------
// A BUILD IS WAITED FOR A BOUNDED TIME, ALL OF IT COUNTED (CI run #250,
// 2026-11-15).
//
// The fuzz mode's schemathesis waited 300 s for POST /admin-api/pki/
// build-scope (twice), policies/transfer/export, scep/reissue-ra and
// scim/clients/issue-certificate, and none of them was ever answered. Every
// one of them ends in this module's per-scope queue (`oneBuildAtATime()`):
// the three issuers through `ensureScope()`, which asks for the branch
// INSIDE the queue. The queue had no bound at all, and the cluster claim's
// wait had one of its own, CLUSTER_BUILD_WAIT_MS, counted from when the
// claim was first asked for and not from when the caller arrived — so a
// caller behind a build that waited out a held claim (the store's pool was
// starved, and a release that failed left the claim held for its lifetime,
// STS-CLUSTER-0014) waited that build's 180 s and then its own 180 s, and a
// caller behind two such builds longer still. And a build nested in a build
// (`buildScopeNow()` ensures the Root) started a bound of its own.
//
// So ONE DEADLINE per caller, set when it joins the queue, covers its place
// in the queue, the claim's wait and every wait of a build it starts: the
// deadline travels with the build through `buildWait` (AsyncLocalStorage),
// and is honoured only while the build that set it is running, so work a
// build merely kicked off is not bound by it afterwards. Past the deadline
// the caller is refused STS-PKI-0184 — never left waiting — and
// `/admin-api/pki/*` answers that refusal, and STS-PKI-0183's, 503 with
// Retry-After (`isBusyRefusal()`), because both are about the moment and
// not about the request.
// ---------------------------------------------------------------------------
const buildWait = new AsyncLocalStorage();
let buildWaitMs = CLUSTER_BUILD_WAIT_MS;

// The wait frame a caller here runs under: the running build's that started
// it, or a new one whose deadline is now plus the bound.
function buildWaitFrame() {
  log.debug("Entering buildWaitFrame().");
  const held = buildWait.getStore();
  if (held && held.active) {
    log.debug("Leaving buildWaitFrame(). Inherited.");
    return { frame: held, own: false };
  }
  log.debug("Leaving buildWaitFrame(). A new one.");
  return { frame: { deadline: Date.now() + buildWaitMs, active: true },
           own: true };
}

// The refusal of a caller whose deadline passed while it waited.
function waitedTooLong(label, where) {
  log.debug("Entering waitedTooLong().");
  log.error(errorCodes.tag('STS-PKI-0184') + 'pki: ' + label + ' was ' +
            'waited for ' + where + ' for longer than ' +
            (buildWaitMs / 1000) + 's; this caller is refused rather than ' +
            'left waiting.');
  log.debug("Leaving waitedTooLong().");
  return errorCodes.mark({ ok: false,
    errors: [label.charAt(0).toUpperCase() + label.slice(1) + ' is being ' +
             'built ' + where + ', and it was waited for longer than ' +
             (buildWaitMs / 1000) + 's. Nothing was changed; try again ' +
             'shortly.'] }, 'STS-PKI-0184');
}

/**
 * Tells whether a refusal is about the moment rather than the request: a
 * build that was waited for too long (STS-PKI-0184), or a store that could
 * not be asked about one (STS-PKI-0183). `/admin-api` answers these 503 with
 * Retry-After.
 *
 * @param result - a refusal this module answered
 * @returns true for a refusal worth retrying
 */
function isBusyRefusal(result) {
  log.debug("Entering isBusyRefusal().");
  const code = result && !result.ok ? errorCodes.codeOf(result) : '';
  log.debug("Leaving isBusyRefusal(). " + code);
  return code === 'STS-PKI-0184' || code === 'STS-PKI-0183';
}

/**
 * Sets how long a caller waits for a build, for the tests; with no argument
 * it puts back the default.
 *
 * @param ms - the bound in milliseconds
 * @returns the bound now in force
 */
function setBuildWaitMs(ms) {
  log.debug("Entering setBuildWaitMs().");
  buildWaitMs = Number(ms) > 0 ? Number(ms) : CLUSTER_BUILD_WAIT_MS;
  log.debug("Leaving setBuildWaitMs(). " + buildWaitMs);
  return buildWaitMs;
}

function sleepMs(ms) {
  log.debug("Entering sleepMs().");
  log.debug("Leaving sleepMs().");
  return new Promise(function (resolve) {
    setTimeout(resolve, ms);
  });
}

function lostTier(outcome, tiers) {
  log.debug("Entering lostTier().");
  const wanted = [].concat(tiers);
  log.debug("Leaving lostTier().");
  return ((outcome && outcome.lost) || []).some(function (one) {
    return wanted.some(function (tier) {
      return one === tier || one.indexOf(tier + '.') === 0;
    });
  });
}

// `options.claim` names the claim when what is built is not the branch itself
// (a certificate kept in the scope's row — the SCEP RA's), and must, because a
// build of that thing may repair the branch under the branch's own claim;
// `options.label` is how the log and a refusal name it.
/**
 * Runs one build of a scope at a time in the cluster, reading the store
 * first.
 *
 * Takes a cluster claim; a node that finds it held waits and adopts the
 * other node's build. Where the store does not arbitrate, this is `build()`.
 * @param scopeId - the scope
 * @param tier - the tier or tiers being built
 * @param existing - a function answering what already exists, or null
 * @param build - the function that builds
 * @param options - `claim` and `label`
 * @returns a promise of the build's answer, or the adopted one
 */
async function oneBuildInTheCluster(scopeId, tier, existing, build, options) {
  log.debug("Entering oneBuildInTheCluster(). scope=" + scopeId);
  if (!coordinatesPkiBuilds()) {
    log.debug("Leaving oneBuildInTheCluster(). Nothing to coordinate.");
    return build();
  }
  // The caller's deadline — see buildWaitFrame() — and, for a caller that
  // came straight here (the SCEP RA), the frame its build runs under.
  const waiting = buildWaitFrame();
  if (!waiting.own) {
    log.debug("Leaving oneBuildInTheCluster(). Under the caller's deadline.");
    return claimedBuild(scopeId, tier, existing, build, options,
                        waiting.frame.deadline);
  }
  try {
    log.debug("Leaving oneBuildInTheCluster(). Under a deadline of its own.");
    return await buildWait.run(waiting.frame, function () {
      return claimedBuild(scopeId, tier, existing, build, options,
                          waiting.frame.deadline);
    });
  } finally {
    waiting.frame.active = false;
  }
}

// `oneBuildInTheCluster()`'s claim and its wait, which ends at `deadline`.
async function claimedBuild(scopeId, tier, existing, build, options,
                            deadline) {
  log.debug("Entering claimedBuild(). scope=" + scopeId);
  // Required lazily: `cluster_claims.js` reaches the store through
  // `persistence.js`, which requires the keystore this file sits on.
  const claims = require('../cluster/cluster_claims');
  const opts = options || {};
  const label = opts.label ? String(opts.label)
    : scopeId === SERVICE_SCOPE ? 'the service Root'
    : scopeId === PROCESS_SCOPE ? 'the process branch'
    : 'the "' + (scopeId || 'default') + '" branch';
  let announced = false;
  let pause = CLUSTER_BUILD_POLL_MS;
  for (;;) {
    await keystore.refreshPki(scopeId);
    const before = existing ? existing() : null;
    if (before) {
      log.debug("Leaving claimedBuild(). Another node built it.");
      return before;
    }
    const claim = await claims.claim({ scope: 'pki.build',
                                       value: opts.claim ||
                                              'scope:' + String(scopeId),
                                       ttlMs: CLUSTER_BUILD_CLAIM_MS,
                                       realm: '' });
    if (claim.ok) {
      try {
        // READ AGAIN WITH THE CLAIM HELD: a build that finished between the
        // read above and the claim is committed now.
        await keystore.refreshPki(scopeId);
        const under = existing ? existing() : null;
        if (under) {
          log.debug("Leaving claimedBuild(). Built meanwhile.");
          return under;
        }
        const made = await build();
        const outcome = await keystore.pkiSettled(scopeId);
        if (made && made.ok && lostTier(outcome, tier)) {
          const theirs = existing ? existing() : null;
          if (theirs) {
            log.warn(errorCodes.tag('STS-PKI-0182') + 'pki: ' + label + ' ' +
                     'was built here and by another node at the same ' +
                     'moment; the other node\'s committed first and is ' +
                     'the one this node now holds.');
            log.debug("Leaving claimedBuild(). Adopted theirs.");
            return Object.assign({}, theirs, { adoptedFromCluster: true });
          }
          log.debug("Leaving claimedBuild(). Lost to another build.");
          return errorCodes.mark({ ok: false,
            errors: [label.charAt(0).toUpperCase() + label.slice(1) + ' was ' +
                     'made again by another node at the same moment and ' +
                     'that one committed first, so this one was NOT kept. ' +
                     'Reload the page to see what the service holds, and ' +
                     'build again if it is still not what you want.'] },
                                 'STS-PKI-0182');
        }
        log.debug("Leaving claimedBuild(). Built.");
        return made;
      } finally {
        await claims.release(claim.handle);
      }
    }
    if (claim.reason === 'store') {
      log.error(errorCodes.tag('STS-PKI-0183') + 'pki: ' + label + ' could ' +
                'not be built, because the store could not be asked whether ' +
                'another node is building it (' + claim.why + ').');
      log.debug("Leaving claimedBuild(). The store refused.");
      return errorCodes.mark({ ok: false,
        errors: [label.charAt(0).toUpperCase() + label.slice(1) + ' was ' +
                 'not built: the store could not be asked whether another ' +
                 'node is building it, and two nodes building one would ' +
                 'publish two authorities of one name.'] }, 'STS-PKI-0183');
    }
    if (Date.now() >= deadline) {
      log.debug("Leaving claimedBuild(). Waited too long.");
      return waitedTooLong(label, 'by another node or process');
    }
    if (!announced) {
      announced = true;
      log.info('pki: another node is building ' + label + '; this node ' +
               'waits for it rather than building a second one.');
    }
    // Never past the deadline, and backing off (CLUSTER_BUILD_POLL_MAX_MS).
    await sleepMs(Math.max(1, Math.min(pause, deadline - Date.now())));
    pause = Math.min(CLUSTER_BUILD_POLL_MAX_MS, pause * 2);
  }
}

// ---------------------------------------------------------------------------
// ONE BUILD OF A SCOPE AT A TIME, IN THIS PROCESS (2026-09-12).
//
// `ensureScope()` looked for a complete branch and, finding none, AWAITED a
// build — nine signatures, a noticeable fraction of a second. Two callers
// arriving inside that window both found none and both built, and the one that
// finished second REPLACED the branch the first had made. Nothing failed at the
// time. What failed was the next certificate check: a leaf issued from the
// first branch was "not signed by" an Issuing CA of the same name, because that
// CA had been thrown away under it.
//
// **THE TWO CALLERS WERE ORDINARY.** `realms.create()` fires this module's
// realm watcher, which builds the new realm's branch without being awaited; the
// code that created the realm very often asks for that branch next — to issue a
// key pair, or, in `tests/revocation_status.js`, to build it explicitly.
// Nothing about either call is wrong on its own.
//
// So a build of one scope waits for any build of that scope already running,
// and `ensureScope()` looks for the branch AFTER waiting rather than before —
// which is what turns the second caller into a reader of the first caller's
// branch instead of its replacement. A deliberate `buildScope()` (a console
// rebuild, `certify()`'s repair of a stale branch) queues the same way and then
// replaces, which is what it was asked to do. The Root is one more scope
// (`SERVICE_SCOPE`), because two branches built at once on a service with no
// Root had the same race one level up: two Roots, and one of the two new
// Intermediates signed by the one that lost.
//
// **A QUEUE, NOT A LOCK THAT CAN BE HELD.** A build that throws or refuses
// releases its place; the next caller runs regardless, because a failed build
// is not a reason to fail the one behind it. And it is per PROCESS: two
// processes of one service are kept from building the same realm's branch by
// the realm watcher's rule about replicated realms, below, and two NODES by
// `oneBuildInTheCluster()` above (2026-09-14) — not by this.
// ---------------------------------------------------------------------------
const scopeBuilds = new Map();   // scope id -> the tail of that scope's queue

function oneBuildAtATime(scopeId, build) {
  log.debug("Entering oneBuildAtATime().");
  const key = String(scopeId);
  const ahead = scopeBuilds.get(key) || Promise.resolve();
  const settledAhead = ahead.then(function () { return null; }, function (e) {
    // The build ahead of this one failed. Its caller has that failure; this
    // caller only needed it to finish before starting.
    log.debug("Caught in oneBuildAtATime(): the build ahead failed: " +
              ((e && e.message) || e));
    return null;
  });
  // THE CALLER'S DEADLINE (CI run #250, buildWaitFrame()): its place in the
  // queue counts, and a caller still waiting for the builds ahead of it when
  // the deadline passes is refused without building. The queue's ORDER is
  // kept all the same: the tail below still waits for the builds ahead, so
  // a caller that gave up lets nobody overtake them.
  const waiting = buildWaitFrame();
  const mine = turnBefore(settledAhead, waiting.frame.deadline)
    .then(function (turn) {
      if (!turn) {
        return waitedTooLong(key === SERVICE_SCOPE ? 'the service Root'
          : key === PROCESS_SCOPE ? 'the process branch'
          : 'the "' + (key || 'default') + '" branch', 'in this process');
      }
      return buildWait.run(waiting.frame, build);
    });
  if (waiting.own) {
    mine.then(function () {
      waiting.frame.active = false;
    }, function (e) {
      // The caller holds `mine` and has the failure; the frame only ends.
      log.debug("Caught in oneBuildAtATime(): " + ((e && e.message) || e));
      waiting.frame.active = false;
    });
  }
  const tail = Promise.all([settledAhead, mine.then(function () {
    return null;
  }, function (e) {
    // This build's own caller holds `mine` and has the failure; the queue's
    // tail only has to settle.
    log.debug("Caught in oneBuildAtATime(): " + ((e && e.message) || e));
    return null;
  })]).then(function () {
    return null;
  });
  scopeBuilds.set(key, tail);
  tail.then(function () {
    if (scopeBuilds.get(key) === tail) {
      scopeBuilds.delete(key);
    }
  });
  log.debug("Leaving oneBuildAtATime().");
  return mine;
}

// Whether `ahead` settles before `deadline`: true when it does, false when
// the deadline comes first. A per-operation timeout, cleared as soon as the
// race is decided (tests/no_periodic_timers.js). A deadline already passed
// still lets an `ahead` that has settled win: the timer is a macrotask and
// the settled promise is not.
function turnBefore(ahead, deadline) {
  log.debug("Entering turnBefore().");
  log.debug("Leaving turnBefore().");
  return new Promise(function (resolve) {
    const timer = setTimeout(function () {
      resolve(false);
    }, Math.max(0, deadline - Date.now()));
    ahead.then(function () {
      clearTimeout(timer);
      resolve(true);
    });
  });
}

// Every build queued in this process, settled — for a caller that must not
// race one it did not start. A realm created by one caller builds its branch
// (and a Root, where there is none) in the background, and a test that sets
// the Root aside and builds its own would otherwise have that background
// build land in the middle (tests/pki.js, 2026-09-26). Never rejects.
/**
 * Waits for every build queued in this process to settle, for a caller
 * that must not race one it did not start.
 *
 * Never rejects.
 * @returns a promise that resolves when the builds have settled
 */
function buildsSettled() {
  log.debug("Entering buildsSettled().");
  const tails = Array.from(scopeBuilds.values());
  log.debug("Leaving buildsSettled(). " + tails.length + " queued.");
  return Promise.all(tails).then(function () {
    return scopeBuilds.size ? buildsSettled() : null;
  });
}

// The key and signature algorithm a build is to use, checked as a PAIR. It is
// one function because the three checks belong together — an unknown key
// algorithm, an unknown signature algorithm, and a signature the key
// cannot produce — and because every builder below makes all three.
/**
 * Decides the key, signature and alternative key algorithms a build is to
 * use, checked as a pair.
 *
 * @param options - `keyAlg`, `signatureAlg` and `altKeyAlg`
 * @returns `{ ok: true, keyAlg, signatureAlg, keyDesc, sig, altKeyAlg }`,
 *   or `{ ok: false, errors }`
 */
function algorithmsFrom(options) {
  log.debug("Entering algorithmsFrom().");
  const keyAlgId = String(options.keyAlg || config.value('pki.keyAlgorithm') ||
                          DEFAULT_KEY_ALG);
  const keyDesc = stsCrypto.keyMaterialKeyAlg(keyAlgId);
  if (!keyDesc) {
    log.debug("Leaving algorithmsFrom().");
    return errorCodes.mark({ ok: false,
             errors: ['"' + keyAlgId + '" is not a key algorithm this ' +
                      'service can generate. It knows ' +
                      stsCrypto.keyMaterialKeyAlgIds().join(', ') + '.'] },
                           'STS-PKI-0002');
  }
  // -------------------------------------------------------------------------
  // `pki.signatureAlgorithm` IS THE DEFAULT HERE AND IT WAS NOT (fixed
  // 2026-09-12).
  //
  // The key algorithm above has always fallen back to its setting; the
  // signature algorithm fell straight past its own to the per-key default, so
  // the setting was honoured by exactly one caller — the console's Build form,
  // which reads it itself — and ignored by the startup auto-build, a realm
  // created at runtime and the repair `certify()` makes on a stale branch.
  // An operator who set SHA-384 got SHA-384 on the day they pressed Build and
  // SHA-256 on every branch built without them.
  //
  // **A CONFIGURED VALUE THE KEY CANNOT PRODUCE IS SKIPPED, NOT REFUSED.** The
  // setting is one value for every build, and a build may name another key
  // family — the SPIFFE use case prefers EC while the setting names an RSA
  // digest. Refusing would make one sensible setting break every EC build; a
  // CALLER that names a mismatched pair is still refused below, because that is
  // somebody asking for the impossible rather than a default not fitting.
  // -------------------------------------------------------------------------
  //
  // **SHA-1 IS DEVELOPMENT'S (#181).** The setting is read AS IN FORCE, so
  // `sha1-rsa` or `sha1-ecdsa` stored in a product realm reads as empty (the
  // key's own default), said once; and a CALLER naming either is refused
  // below, because a build form is a second door onto the same choice.
  // -------------------------------------------------------------------------
  const configuredSig = String(mode.valueInForce('pki.signatureAlgorithm') ||
                               '').trim();
  const configuredSpec = stsCrypto.x509SigAlg(configuredSig);
  // Membership, not kind. Two post-quantum algorithms are both `pqc`, so a
  // kind check treated a composite setting as a signature an ML-DSA key can
  // produce and the build was then refused. A setting the key cannot
  // produce is skipped, as an RSA setting already is for an EC build
  // (#1409). A caller that names the pair is still refused below.
  const configuredFits = !!configuredSpec &&
    signatureAlgorithms(keyAlgId).some(function (one) {
      return one.id === configuredSpec.id;
    });
  const sigAlgId = String(options.signatureAlg ||
                          (configuredFits ? configuredSig : '') ||
                          defaultSignatureAlgorithmFor(keyAlgId));
  const sig = stsCrypto.x509SigAlg(sigAlgId);
  if (!sig) {
    log.debug("Leaving algorithmsFrom().");
    return errorCodes.mark({ ok: false,
             errors: ['"' + sigAlgId + '" is not a signature algorithm this ' +
                      'service can produce.'] }, 'STS-PKI-0003');
  }
  if (sig.weak && !mode.usesBrokenAlgorithms()) {
    log.debug("Leaving algorithmsFrom(). SHA-1, in product.");
    return errorCodes.mark({ ok: false,
             errors: ['"' + sigAlgId + '" signs with SHA-1, which this ' +
                      'realm does not use in product mode ' +
                      '(global.mode=product). Choose ' +
                      signatureAlgorithms(keyAlgId).filter(function (one) {
                        return !one.weak;
                      }).map(function (one) {
                        return one.id;
                      }).join(', ') + '.'] }, 'STS-PKI-0191');
  }
  // Not the kind alone. A post-quantum key produces one algorithm, and a
  // KEM produces none; both are `kind: 'pqc'`, so a kind check accepted an
  // ML-KEM authority asked to sign with a composite and the encoder threw
  // (STS-PKI-0007, #1409). The authoring pane already uses this list.
  const producible = signatureAlgorithms(keyAlgId);
  if (!producible.some(function (one) { return one.id === sig.id; })) {
    log.debug("Leaving algorithmsFrom(). The key cannot produce it.");
    const listed = producible.map(function (one) { return one.id; });
    const sentence = listed.length
      ? ('A ' + keyDesc.label + ' key cannot produce a ' + sig.label +
         ' signature. The algorithms this key can sign with are ' +
         listed.join(', ') + '.')
      : ('A ' + keyDesc.label + ' key cannot sign, so it cannot be a ' +
         'certificate authority.');
    return errorCodes.mark({ ok: false, errors: [sentence] }, 'STS-PKI-0004');
  }
  const alternative = alternativeKeyAlgFrom(options.altKeyAlg);
  if (!alternative.ok) {
    log.debug("Leaving algorithmsFrom(). The alternative key algorithm.");
    return alternative;
  }
  log.debug("Leaving algorithmsFrom().");
  return { ok: true, keyAlg: keyAlgId, signatureAlg: sigAlgId,
           keyDesc: keyDesc, sig: sig, altKeyAlg: alternative.altKeyAlg };
}

// ---------------------------------------------------------------------------
// BUILD ONE SCOPE'S BRANCH: an Intermediate signed by the service Root, and an
// Issuing CA under it for each of that scope's use cases.
//
// **ALL OF IT OR NONE OF IT, which is the rule the three tiers had and is now
// about more tiers.** A branch with an Intermediate and two of its three
// Issuing CAs is exactly the state in which one use case silently has no
// authority and its keys come out uncertified — so a failure anywhere stores
// nothing.
//
// An IMPORTED tier is never replaced by a rebuild unless the caller says so:
// somebody who pasted a corporate Intermediate in did not press this button to
// have it thrown away.
// ---------------------------------------------------------------------------
/**
 * Builds a scope's branch: an Intermediate signed by the service Root and
 * an Issuing CA under it for each of the scope's use cases.
 *
 * All of it or none of it: a failure anywhere stores nothing. An imported
 * tier is kept unless the caller says otherwise. Once in the cluster.
 * @param scopeId - a realm id or `PROCESS_SCOPE`
 * @param opts - the build options
 * @returns a promise of the build's `{ ok, ... }` answer
 */
async function buildScope(scopeId, opts) {
  log.debug("Entering buildScope().");
  // Refused for what it asks for: answered now, not after the queue and the
  // claim (scopeBuildChecks()).
  const checked = scopeBuildChecks(scopeId, opts);
  if (!checked.ok) {
    log.debug("Leaving buildScope(). Refused before the queue.");
    return checked;
  }
  log.debug("Leaving buildScope().");
  return oneBuildAtATime(String(scopeId), function () {
    return oneBuildInTheCluster(String(scopeId), ['intermediate', 'issuing'],
                                null,
                                function () {
                                  return buildScopeNow(scopeId, opts,
                                                       checked);
                                });
  });
}

// ---------------------------------------------------------------------------
// A STALE BRANCH IS REPAIRED ONCE, NOT ONCE PER CALLER THAT NOTICED IT
// (2026-09-21). `certify()` and `issueUnder()` rebuild a branch the Root no
// longer signs, and both asked `buildScope()` — which queues behind a build
// already running and then builds UNCONDITIONALLY. So a leaf requested in the
// middle of build-root's rebuildEveryScope() (the SPIFFE server's re-key,
// which fires when the listener certificate is re-issued, before the realm
// branches are) queued a SECOND build of a branch the first had just made
// current: the realm ended with two Intermediates of one name and one CRL
// address, its signing keys certified under the first and everything else
// under the second (tests/protocol/sts_pki_distribution_points.js). The
// question is asked again INSIDE the queue, where it can no longer change
// under the answer. Both callers reach this only for a branch that exists and
// is stale, so "chains to the Root" here means another build got there first.
//
// **AND ACROSS PROCESSES TOO (the same day).** The question was asked of this
// process's copy and the cluster claim was taken with no `existing` check, so
// a second PROCESS that queued behind the claim built the branch again when it
// got it. `single-node` (three request workers on one store) showed it: after
// build-root in one worker, another worker certifying a key saw the new Root
// before its branch, took the default branch's claim first and repaired it,
// and then build-root's own rebuild of that branch made a second Intermediate
// CA (default) — the realm's JWKS chained to one nobody listed any more. So
// the claim now carries the same question (`existing` is asked after the
// claim-holder's build is committed and re-read), and `rebuildEveryScope()`
// repairs through here rather than building unconditionally: whichever
// process reaches a stale branch first rebuilds it, and the other adopts it.
// `opts` are `buildScopeNow()`'s.
// ---------------------------------------------------------------------------
/**
 * Rebuilds a branch the Root no longer signs, once across callers and
 * processes.
 *
 * Asks again inside the build queue and the cluster claim, so a branch
 * another build already made current is adopted rather than rebuilt.
 * @param scopeId - a realm id or `PROCESS_SCOPE`
 * @param opts - the build options, as `buildScope()` takes them
 * @returns a promise of `{ ok: true, existing: true }` when the branch was
 *   already current, otherwise the build's answer
 */
async function repairBranch(scopeId, opts) {
  log.debug("Entering repairBranch(). scope=" + scopeId);
  const id = String(scopeId);
  const already = function () {
    log.debug("Entering already().");
    const current = scopeChainsToRoot(id);
    log.debug("Leaving already(). " + current);
    return current ? { ok: true, existing: true } : null;
  };
  log.debug("Leaving repairBranch().");
  return oneBuildAtATime(id, function () {
    if (already()) {
      log.info('pki: the "' + (id || 'default') + '" branch ' +
               'was rebuilt by another caller while this repair waited, ' +
               'so it is not rebuilt again.');
      return { ok: true, existing: true };
    }
    return oneBuildInTheCluster(id, ['intermediate', 'issuing'], already,
                                function () {
                                  return buildScopeNow(scopeId, opts || {});
                                });
  });
}

// ---------------------------------------------------------------------------
// A BRANCH FINISHED FOR A REALM THAT IS GONE IS NOT SAVED (2026-09-30).
//
// A branch build takes several awaits, and a realm can be removed during
// them: the removal runs the keystore's purge (`pkiHeld.delete()`, the stored
// `pki:` row deleted) and the directory's, and then the build SAVED the
// branch it had just finished — putting back a certificate authority for a
// realm that no longer exists. `/pki/revocation` went on listing its
// authorities, their CRLs named a directory entry under a tree that was gone
// (LDAP noSuchObject), and a realm re-created under the id would have
// inherited the dead realm's CA, which the purge exists to prevent. CI's
// coverage run found it: sts_scheduler removed `sched-gone-*` 0.65 s before a
// build started by that realm's own signing-key generation finished, and
// sts_pki_distribution_points then followed the dead CRL's ldap address.
//
// WHAT IS ASKED IS WHETHER THE REALM WAS REMOVED SINCE THE BUILD STARTED, NOT
// WHETHER THE REGISTRY HOLDS IT: `pki.start({ realmIds })` and the in-process
// tests build branches for realm ids no `realms.create()` ever made, and those
// must still be saved. So each removal is counted per id (`removalCount()`,
// filled by `realms.onRemove()`), a build reads the count when it starts, and
// the save is refused only when the count moved.
// ---------------------------------------------------------------------------
const removalsByRealm = new Map();
realms.onRemove(function (removedId) {
  const key = String(removedId || '');
  removalsByRealm.set(key, (removalsByRealm.get(key) || 0) + 1);
});

function removalCount(id) {
  log.debug('Entering removalCount(). scope=' + id);
  log.debug('Leaving removalCount().');
  return removalsByRealm.get(String(id || '')) || 0;
}

function realmRemovedDuringBuild(id, kind, since) {
  log.debug('Entering realmRemovedDuringBuild(). scope=' + id);
  const realmId = String(id || '');
  const removals = removalCount(realmId);
  // Removed since the build started, or removed before it and not defined
  // again — a build started for a realm that is already gone.
  const gone = removals !== since ||
               (removals > 0 && !realms.get(realmId));
  if (kind !== 'realm' || realmId === '' || !gone) {
    log.debug('Leaving realmRemovedDuringBuild(). The realm stands.');
    return false;
  }
  log.warn(errorCodes.tag('STS-PKI-0218') + 'pki: the "' + realmId +
           '" realm was removed while its certificate authority branch was ' +
           'being built; the branch is discarded rather than saved.');
  log.debug('Leaving realmRemovedDuringBuild(). Removed.');
  return true;
}

// OpenSSL's default maximum certificate list is 102400 bytes
// (SSL_MAX_CERT_LIST_DEFAULT). The process listener presents four
// certificates: the leaf, the TLS Issuing CA, the Intermediate and the
// Root (#1064). A scope build does not replace the Root. The Intermediate
// is signed by that Root, so the leaf and the TLS Issuing CA are the two
// certificates this build signs. A hybrid branch adds the alternative
// signature on those two, and a post-quantum signing key replaces the
// classical signature on those two. The classical bodies still have to
// fit. 16384 bytes is that headroom. ML-DSA-87 (4627) stays inside the
// limit. SLH-DSA-256f (49856) does not, whether it is the alternative key
// (#1421) or the signing key itself (#1432), and the listener then fails
// every handshake.
const LISTENER_CERT_LIST_MAX = CommonProperties.LISTENER_CERT_LIST_MAX;
const LISTENER_CLASSICAL_CHAIN_BUDGET =
  CommonProperties.LISTENER_CLASSICAL_CHAIN_BUDGET;
const PROCESS_LISTENER_ALT_SIGNATURES =
  CommonProperties.PROCESS_LISTENER_ALT_SIGNATURES;

// A classical id contributes nothing: its signature already sits in the
// 16384-byte budget. A post-quantum id contributes its FIPS signature
// length. An id the size table does not know contributes nothing here;
// the algorithm refusal that already ran is the answer for that id.
function listenerPqSignatureBytes(alg) {
  log.debug('Entering listenerPqSignatureBytes().');
  if (!alg) {
    log.debug('Leaving listenerPqSignatureBytes(). None.');
    return 0;
  }
  const desc = stsCrypto.keyMaterialKeyAlg(alg);
  let signatureBytes = 0;
  try {
    const found = desc && desc.pqc ? stsCrypto.pqcSignatureAlg(desc.pqc) : null;
    signatureBytes = (found && found.lengths &&
                      found.lengths.signature) || 0;
  } catch (e) {
    log.debug('Caught in listenerPqSignatureBytes(): ' +
              ((e && e.message) || e));
    signatureBytes = 0;
  }
  log.debug('Leaving listenerPqSignatureBytes().');
  return signatureBytes;
}

function processListenerAltSignatureProblem(altKeyAlg, keyAlg) {
  log.debug('Entering processListenerAltSignatureProblem().');
  const altBytes = listenerPqSignatureBytes(altKeyAlg);
  const primaryBytes = listenerPqSignatureBytes(keyAlg);
  if (!altBytes && !primaryBytes) {
    log.debug('Leaving processListenerAltSignatureProblem(). Classical.');
    return null;
  }
  const bytes = (altBytes + primaryBytes) *
                PROCESS_LISTENER_ALT_SIGNATURES +
                LISTENER_CLASSICAL_CHAIN_BUDGET;
  if (bytes <= LISTENER_CERT_LIST_MAX) {
    log.debug('Leaving processListenerAltSignatureProblem(). Fits.');
    return null;
  }
  // The #1421 sentence stays word for word when only the alternative key
  // is large. A signing key, or both, is named for what it is.
  let detail = 'An alternative ' + altKeyAlg + ' key';
  if (primaryBytes && altBytes) {
    detail = 'A ' + keyAlg + ' signing key and an alternative ' +
             altKeyAlg + ' key';
  } else if (primaryBytes) {
    detail = 'A ' + keyAlg + ' signing key';
  }
  const logged = detail.charAt(0).toLowerCase() + detail.slice(1);
  log.error(errorCodes.tag('STS-PKI-0270') + 'pki: ' + logged +
            ' on the process branch would put ' +
            (altBytes + primaryBytes) + ' bytes of signature on each of ' +
            'the ' + PROCESS_LISTENER_ALT_SIGNATURES + ' certificates ' +
            'this build signs, past the ' + LISTENER_CERT_LIST_MAX +
            '-byte certificate list a stock TLS client accepts. The ' +
            'branch was not built.');
  log.debug('Leaving processListenerAltSignatureProblem(). Too large.');
  return errorCodes.mark({ ok: false,
           errors: [detail + ' on the process branch would make the TLS ' +
                    'listener certificate list larger than a stock TLS ' +
                    'client can receive. The process branch was not ' +
                    'rebuilt, and the listener certificate was left as ' +
                    'it is.'] },
                         'STS-PKI-0270');
}

// ---------------------------------------------------------------------------
// A SIGNING KEY THE LISTENER'S OPENSSL CANNOT READ (the fuzz run on
// 7fc43a1de, 2026-11-12).
//
// The service Root and the process branch are on the main port's chain and
// LDAPS's: the Root is presented after the Intermediate (#1064) and the TLS
// Issuing CA signs the listener certificate. OpenSSL reads every key on that
// chain while it builds the context — the issuer's key, to check that it
// fits the subject's signature — and it cannot read a composite ML-DSA key
// at all (node's 3.5 has ML-DSA and SLH-DSA, not the LAMPS composites). So a
// composite Root or process branch was built, stored and handed to every
// listener, and every `setSecureContext()` threw `03000072 decode error`
// (STS-TLS-0011, STS-LDAP-0030): the sockets went on serving the certificate
// they had, now under a revoked Intermediate, while the pages and the
// workers' pins named one no socket presented. Thirty-two times in eight
// seconds of `POST /admin-api/pki/build-scope`. Pure ML-DSA and SLH-DSA load.
//
// A CALLER NAMING ONE IS REFUSED (STS-PKI-0272), before any key is made. The
// SETTING naming one (`pki.keyAlgorithm`, whose list still carries the
// composites) is not refused for these two builds, because the
// startup build reads it and a refusal there would leave a deployment that
// stored it without a Root: the classical default is used for them, said
// (STS-PKI-0273).
//
// **AND A REALM'S BRANCH TOO (the same day, after #1684).** That change left
// a realm's branch free to be composite on the claim that its keys are only
// verified by relying parties. It is not so: every realm branch carries the
// SPIFFE authority, whose server SVID the realm's SPIRE Server API and Broker
// API present through grpc-js (`spiffe/spiffe_grpc.ts`,
// `presentedChainPem()`), the Remote PEP listeners' authority (`pep-tls`)
// and the custom listeners' (`realm-tls`, `tls/listeners.js`), and each of
// those chains is [leaf, Issuing CA, the realm's Intermediate, Root]. The
// INTERMEDIATE alone is enough: a leaf followed by a composite-keyed
// Intermediate and nothing else throws the same `03000072 decode error`, and
// so does a grpc-js `bindAsync()` with the SPIFFE chain. So no Issuing CA's
// key can rescue a composite branch, and the branch is one key algorithm.
// The X509-SVIDs handed to workloads are loaded into the WORKLOAD'S TLS stack
// the same way. A realm branch takes the same rule under codes of its own
// (STS-PKI-0274 refused, STS-PKI-0275 the setting's fallback), so a log line
// says which kind of branch it was. A composite LEAF key (a JOSE signing key
// certified under the `jose` authority, a Workbench object) is untouched:
// nothing here loads one into OpenSSL. A branch already stored composite is
// left as it is and still loads at start; the next rebuild or repair of it
// reads the setting and so falls back.
// ---------------------------------------------------------------------------
/**
 * Whether a key algorithm is one this service's OpenSSL cannot read, which
 * is a composite ML-DSA key.
 *
 * @param keyAlg - a key-material id
 * @returns true for a composite ML-DSA id
 */
function listenerUnreadableKeyAlg(keyAlg) {
  log.debug('Entering listenerUnreadableKeyAlg().');
  const unreadable = !!keyAlg &&
    Object.prototype.hasOwnProperty.call(stsCrypto.PQC_X509_COMPOSITE_ALGS,
                                         String(keyAlg));
  log.debug('Leaving listenerUnreadableKeyAlg(). ' + unreadable);
  return unreadable;
}

/**
 * The key algorithm a CA on a listener chain is built with when the form
 * names none: `pki.keyAlgorithm`, or the classical default where that is a
 * composite (listenerChainOptions()'s fallback). The console's build forms
 * preselect it, so the menu shows what the build would do.
 *
 * @returns a key-material id
 */
function listenerDefaultKeyAlg() {
  log.debug('Entering listenerDefaultKeyAlg().');
  const configured = String(config.value('pki.keyAlgorithm') || '');
  const out = listenerUnreadableKeyAlg(configured)
    ? 'rsa-' + mode.defaultRsaBits() : configured;
  log.debug('Leaving listenerDefaultKeyAlg(). ' + out);
  return out;
}

/**
 * The build options for a CA on a listener chain (the Root, the process
 * branch, a realm's branch): a composite the caller named is refused, and a
 * composite that only the `pki.keyAlgorithm` setting names is replaced by
 * the classical default.
 *
 * @param options - the build options
 * @param label - what is being built, for the sentence and the log
 * @param codes - `{ refused, fallback }`, the codes for this kind of build;
 *   the Root's and the process branch's when omitted
 * @returns `{ ok: true, options }` or a refusal marked `codes.refused`
 */
function listenerChainOptions(options, label, codes) {
  log.debug('Entering listenerChainOptions(). ' + label);
  const refused = (codes && codes.refused) || 'STS-PKI-0272';
  const fallback = (codes && codes.fallback) || 'STS-PKI-0273';
  if (options.keyAlg) {
    if (listenerUnreadableKeyAlg(options.keyAlg)) {
      log.warn(errorCodes.tag(refused) + 'pki: ' + label + ' was ' +
               'asked for a ' + String(options.keyAlg) + ' key, which the ' +
               'TLS listeners cannot load. Nothing was built.');
      log.debug('Leaving listenerChainOptions(). Refused.');
      return errorCodes.mark({ ok: false,
               errors: ['A composite ML-DSA key cannot sign ' + label +
                        ': that certificate is on the TLS listeners\' ' +
                        'chain, and the TLS library cannot read a ' +
                        'composite key, so the listeners would keep the ' +
                        'certificate they have. Choose ML-DSA, SLH-DSA or ' +
                        'a classical key, or a hybrid branch with an ' +
                        'alternative ML-DSA key. Nothing was built.'] },
                             refused);
    }
    log.debug('Leaving listenerChainOptions(). Named, readable.');
    return { ok: true, options: options };
  }
  const configured = String(config.value('pki.keyAlgorithm') || '');
  if (!listenerUnreadableKeyAlg(configured)) {
    log.debug('Leaving listenerChainOptions(). The setting is readable.');
    return { ok: true, options: options };
  }
  const classical = 'rsa-' + mode.defaultRsaBits();
  log.warn(errorCodes.tag(fallback) + 'pki: pki.keyAlgorithm is ' +
           configured + ', which the TLS listeners cannot load, so ' + label +
           ' is built with ' + classical + '.');
  log.debug('Leaving listenerChainOptions(). The classical default.');
  return { ok: true,
           options: Object.assign({}, options, { keyAlg: classical }) };
}

// WHAT A BRANCH BUILD REFUSES BEFORE IT MAKES ANYTHING, as one check:
// the key the listeners cannot load, the algorithms, the process listener's
// chain and the lifetimes. `buildScope()` asks it BEFORE the build queue and
// the cluster claim as well as `buildScopeNow()` inside them, because a
// request refused for what it asked for has no reason to wait for somebody
// else's build: CI run #250's fuzzer sent `build-scope` bodies whose
// `keyAlg` or `altKeyAlg` this refuses at once, and they queued behind a
// held claim until schemathesis gave up at 300 s. Answers `{ ok: true,
// options, chosen, intermediateYears, issuingYears }` or the refusal.
function scopeBuildChecks(scopeId, opts) {
  log.debug('Entering scopeBuildChecks(). scope=' + scopeId);
  const id = String(scopeId);
  const kind = scopeKindOf(id);
  // Every branch is on a listener's chain — the process branch the main
  // port's and LDAPS's, a realm's its SPIFFE, Remote PEP and custom
  // listeners' — so a composite key named for one is refused, and one only
  // the setting names is not used for it: see listenerChainOptions().
  const readable = kind === 'process'
    ? listenerChainOptions(opts || {}, 'the process branch')
    : listenerChainOptions(opts || {},
                           'the "' + (id || 'default') + '" realm\'s branch',
                           { refused: 'STS-PKI-0274',
                             fallback: 'STS-PKI-0275' });
  if (!readable.ok) {
    log.debug('Leaving scopeBuildChecks(). A key the listeners cannot ' +
              'load.');
    return readable;
  }
  const options = readable.options;
  // The algorithms are decided BEFORE the Root is made, so that a build
  // refused for its algorithm (a SHA-1 one in product, #181, or an
  // impossible pair) creates nothing on its way to the refusal.
  const chosen = algorithmsFrom(options);
  if (!chosen.ok) {
    log.debug('Leaving scopeBuildChecks(). ' + chosen.errors.join(' '));
    return chosen;
  }
  // BEFORE the Root and BEFORE any tier is made, for the same reason as the
  // algorithm refusal above. A process branch is the main listener's chain.
  // A signing key or an alternative key whose signatures do not fit in a
  // stock TLS client's certificate list would be installed and then every
  // handshake would fail (#1421, #1432). Refusing here leaves the branch,
  // and the listener, as they are.
  if (kind === 'process') {
    const handshake = processListenerAltSignatureProblem(chosen.altKeyAlg,
                                                         chosen.keyAlg);
    if (handshake) {
      log.debug('Leaving scopeBuildChecks(). The listener chain.');
      return handshake;
    }
  }
  const intermediateYears = tierYearsFrom(options.years, 'intermediate');
  const issuingYears = tierYearsFrom(options.years, 'issuing');
  const lifetime = certificateLifetimeProblem(intermediateYears) ||
                   certificateLifetimeProblem(issuingYears);
  if (lifetime) {
    log.debug('Leaving scopeBuildChecks(). The lifetime.');
    return lifetime;
  }
  log.debug('Leaving scopeBuildChecks(). Buildable.');
  return { ok: true, options: options, chosen: chosen,
           intermediateYears: intermediateYears, issuingYears: issuingYears };
}

// `checked` is `scopeBuildChecks()`'s answer when the caller already asked
// it for these options (`buildScope()`), so a fallback is not logged twice.
async function buildScopeNow(scopeId, opts, checked) {
  log.debug('Entering buildScope(). scope=' + scopeId);
  const id = String(scopeId);
  const kind = scopeKindOf(id);
  const ready = checked && checked.ok ? checked
                                      : scopeBuildChecks(scopeId, opts);
  if (!ready.ok) {
    log.debug('Leaving buildScope(). Refused before anything was made.');
    return ready;
  }
  const options = ready.options;
  const chosen = ready.chosen;
  const intermediateYears = ready.intermediateYears;
  const issuingYears = ready.issuingYears;
  const removalsAtStart = removalCount(id);
  const rooted = await ensureRoot(options);
  if (!rooted.ok) {
    log.debug('Leaving buildScope(). No Root.');
    return rooted;
  }
  const root = serviceRoot();
  const organisation = String(options.organisation ||
                              (serviceRow() || {}).organisation ||
                              DEFAULT_ORGANISATION);
  const country = String(options.country === undefined
                           ? ((serviceRow() || {}).country || '')
                           : options.country);
  const existing = rawRowFor(id) || {};
  const label = kind === 'process' ? 'the process'
                                   : ('the "' + (id || 'default') + '" realm');
  // A RUN OF THE SCHEDULER'S BUILDS ONCE (#1651). Its id is saved in the row
  // with the branch it built, in one write, so a second attempt of a run
  // whose node stopped after that write finds the build made and does not
  // make another: that would orphan everything the first had re-issued.
  // Asked here, under the claim and with the row just read again.
  const buildId = String((opts && opts.buildId) || '');
  if (buildId && (existing.builds || []).indexOf(buildId) >= 0) {
    log.info('pki: ' + label + '\'s branch was already built by run ' +
             buildId + '; this attempt of it builds nothing.');
    log.debug('Leaving buildScope(). This run has built it.');
    return { ok: true, chain: describeChain(rawChainFor(id)),
             scope: describeScope(id) };
  }
  const named = kind === 'process' ? 'Process' : (id || 'default');

  // THE INTERMEDIATE. Kept where it was imported, unless this call says
  // otherwise — see the header.
  let intermediate = existing.intermediate;
  const keepImported = intermediate && intermediate.imported &&
                       !options.replaceImported;
  if (!intermediate || !keepImported) {
    try {
      intermediate = await issueCaTier({
        tier: 'intermediate', profile: 'intermediate-ca',
        label: 'Intermediate CA', scope: id,
        // **NOT `String(a && b) || c`** — `String(undefined)` is the string
        // "undefined", which is truthy, so the fallback was unreachable and
        // every Intermediate this built was called `CN=undefined`. It shipped
        // in the first run of this function and was visible in the
        // console's own tree.
        cn: (options.commonNames && options.commonNames.intermediate) ||
            (organisation + ' Intermediate CA (' + named + ')'),
        organisation: organisation, country: country,
        keyAlg: chosen.keyAlg, signatureAlg: chosen.signatureAlg,
        altKeyAlg: chosen.altKeyAlg,
        // One deeper than the deepest Issuing CA this scope carries — see
        // `intermediatePathLen()`. A realm's is 2 because it carries `spiffe`;
        // the process branch's is 1, exactly as the profile says.
        pathLen: intermediatePathLen(kind),
        years: intermediateYears, parent: root
      });
    } catch (e) {
      log.error(errorCodes.tag('STS-PKI-0006') + 'pki: ' + label + '\'s ' +
          'Intermediate CA could not be issued: ' +
                e.message + '. Nothing was stored.');
      log.debug('Leaving buildScope(). The Intermediate failed.');
      return errorCodes.mark({ ok: false,
               errors: ['The Intermediate CA could not be issued: ' +
                        e.message + '. Nothing was stored.'] }, 'STS-PKI-0006');
    }
  }

  // THE ISSUING CAs, one per use case this scope carries.
  const issuing = {};
  const wanted = useCasesFor(kind);
  for (let i = 0; i < wanted.length; i++) {
    const uc = wanted[i];
    const held = (existing.issuing || {})[uc.id];
    if (held && held.imported && !options.replaceImported) {
      issuing[uc.id] = held;
      continue;
    }
    const forThis = algorithmsForUseCase(uc, chosen, options);
    try {
      issuing[uc.id] = await issueCaTier({
        tier: 'issuing', profile: 'issuing-ca', label: uc.label + ' CA',
        useCase: uc.id, scope: id,
        cn: organisation + ' ' + uc.cn + ' (' + named + ')',
        organisation: organisation, country: country,
        keyAlg: forThis.keyAlg, signatureAlg: forThis.signatureAlg,
        altKeyAlg: chosen.altKeyAlg,
        pathLen: issuingPathLen(uc.id),
        years: issuingYears,
        parent: intermediate
      });
    } catch (e) {
      log.error(errorCodes.tag('STS-PKI-0007') + 'pki: ' + label + '\'s ' +
                uc.label + ' ' +
                'Issuing CA could not be ' +
                'issued: ' + e.message + '. Nothing was stored.');
      log.debug('Leaving buildScope(). The ' + uc.id + ' Issuing CA failed.');
      return errorCodes.mark({ ok: false,
               errors: ['The ' + uc.label + ' Issuing CA could not be ' +
                        'issued: ' + e.message + '. Nothing was stored.'] },
                             'STS-PKI-0007');
    }
  }

  // **THE LAST QUESTION BEFORE ANYTHING IS CHANGED** (#1651): a run that has
  // timed out, or that another node has taken over, stops here. Nothing below
  // awaits until the row is saved.
  if (opts && opts.mayCommit && !(await opts.mayCommit())) {
    log.debug('Leaving buildScope(). The run no longer owns the act.');
    return errorCodes.mark({ ok: false,
             errors: ['The run was stopped, or taken over by another node, ' +
                      'before the new branch was kept. Nothing was changed.'] },
                           'STS-PKI-0337');
  }
  // **THE BRANCH BEING REPLACED IS SUPERSEDED.** Everything under the old
  // Intermediate chains to an authority that is about to stop existing, so the
  // Intermediate goes on the ROOT's list and each old Issuing CA on the old
  // Intermediate's. Done here, before the row is written, because these are
  // the certificates that are about to be overwritten.
  if (existing.intermediate && intermediate !== existing.intermediate) {
    Object.keys(existing.issuing || {}).forEach(function (useCaseId) {
      supersede(id, 'intermediate', existing.issuing[useCaseId],
                'its Intermediate CA was rebuilt');
    });
    supersede(pki_rootScopeOf(), 'root', existing.intermediate,
              'the "' + (id || 'default') + '" branch was rebuilt');
  }
  // **ON THE ROW AS IT IS NOW, NOT AS IT WAS READ (2026-09-14, #46).** The
  // tiers above took several awaits, and `supersede()` and a row adopted from
  // another node both replace what `rawRowFor()` answers in the meantime — a
  // row built from the copy read before them would write their revocations
  // and certificates back out of it.
  const row = Object.assign({}, rawRowFor(id) || existing, {
    version: 2,
    scope: id,
    realm: kind === 'realm' ? id : null,
    createdAt: existing.createdAt || Date.now(),
    keyAlg: chosen.keyAlg,
    signatureAlg: chosen.signatureAlg,
    altKeyAlg: chosen.altKeyAlg,
    organisation: organisation,
    country: country,
    intermediate: intermediate,
    issuing: issuing,
    // Everything the workbench authored is left alone — those are somebody's
    // key pairs and a button labelled "build the certificate authority" has no
    // business discarding them.
    objects: (rawRowFor(id) || existing).objects || [],
    // **THE COUNT RESETS, because the Issuing CA it counts for is new.** It is
    // how many leaves THIS hierarchy has signed, and a rebuild replaces the
    // authority that signed them — everything it issued chains to nothing from
    // this moment, which is what the page says, so carrying the number over
    // would be counting certificates that no longer have an issuer.
    issuedCount: 0
  });
  if (buildId) {
    // Ten is more than a realm may have waiting (`maxQueued`).
    row.builds = (row.builds || []).concat([buildId]).slice(-10);
  }
  // THE COMPATIBILITY SHAPE IS NOT STORED. `tiers` is composed on the way out
  // by `rawChainFor()` — the Root lives in the service row and one copy of a
  // private key is the whole of `pki.js`'s placement argument.
  delete row.tiers;
  if (realmRemovedDuringBuild(id, kind, removalsAtStart)) {
    log.debug('Leaving buildScope(). The realm was removed meanwhile.');
    return { ok: false, code: 'STS-PKI-0218',
             why: 'the "' + id + '" realm was removed while its certificate ' +
                  'authority branch was being built; nothing was kept.' };
  }
  saveRow(id, row);
  log.info('pki: ' + label + ' has a certificate authority branch: an ' +
           'Intermediate CA signed by the service Root, and ' + wanted.length +
           ' Issuing CA(s) — ' +
           wanted.map(function (one) { return one.label; }).join(', ') + '. ' +
           chosen.keyAlg + ' keys signed ' + chosen.signatureAlg +
           (chosen.altKeyAlg ? ', each with an alternative ' +
                               chosen.altKeyAlg + ' key (hybrid).'
                             : ', classical only.'));
  log.debug('Leaving buildScope(). ' + wanted.length + ' Issuing CA(s).');
  return { ok: true, chain: describeChain(rawChainFor(id)),
           scope: describeScope(id) };
}

// The door the console and `/admin-api` have always called, and the realm's
// branch is what it builds. **`buildChain()` KEEPS ITS NAME AND ITS SHAPE**:
// every caller of it means "give this realm a certificate authority", which is
// still exactly what happens — the Root it hangs from is simply the service's
// now rather than one of this realm's own.
/**
 * Builds a realm's certificate authority branch under the service Root.
 *
 * @param realmId - the realm
 * @param opts - the build options
 * @returns a promise of `buildScope()`'s answer
 */
async function buildChain(realmId, opts) {
  log.debug("Entering buildChain().");
  log.debug("Leaving buildChain().");
  return buildScope(realmIdOf(realmId), opts);
}

// ---------------------------------------------------------------------------
// THE HIERARCHY THIS REALM HOLDS, WHOLE — private keys included. Internal:
// nothing outside this module should call it, and `describe()` is what the
// console and the management API get.
//
// **`rawRowFor()` AND `rawChainFor()` ARE TWO QUESTIONS AND THE SPLIT ARRIVED
// WITH THE OBJECT STORE (2026-09-10).** The `pki:<realm>` row holds the three
// tiers AND the workbench's objects, and the two can exist independently: a
// self-signed certificate authored on `/admin/pki` before anybody pressed
// Build is a row with objects and no tiers. So the row accessor answers
// whatever is there and the CHAIN accessor keeps the check it has always had —
// three tiers or nothing — because "is there a hierarchy" is the question nine
// callers here ask and a half-built one must go on answering no.
// ---------------------------------------------------------------------------
/**
 * Answers a scope's whole `pki:` row, private keys included.
 *
 * @param realmId - a realm id or scope id
 * @returns the row, or null
 */
function rawRowFor(realmId) {
  log.debug("Entering rawRowFor().");
  const id = realmIdOf(realmId);
  log.debug("Leaving rawRowFor().");
  return keystore.pkiFor(id) || null;
}

// **THE THREE-TIER VIEW IS COMPOSED AND NOT STORED, SINCE 2026-09-11.** The
// Root lives in the service row and one copy of a private key is the whole of
// this module's placement argument, so a realm's row holds its Intermediate
// and its Issuing CAs and this puts the Root back on top of them on the way
// out. Every caller that has ever asked for `tiers` — `describeChain()`,
// `chainPemFor()`, `trustAnchorsFor()`, `issueSigningKeyPair()`, the console
// and `/admin-api` — therefore sees exactly the shape it saw before the
// hierarchy grew: Root, Intermediate, Issuing.
//
// **WHICH ISSUING CA IT SHOWS AS THE THIRD TIER IS `assertions`**, because that
// use case IS the old `issuing` tier under a name: everything those callers did
// before this change they still do, through it. The other Issuing CAs are
// beside it in `issuing` and on `describeScope()`.
function rawChainFor(realmId) {
  log.debug("Entering rawChainFor().");
  const held = rawRowFor(realmId);
  const root = serviceRoot();
  if (!root || !held || !held.intermediate) {
    log.debug("Leaving rawChainFor().");
    return null;
  }
  const primary = (held.issuing || {})[primaryUseCaseFor(realmIdOf(realmId))];
  if (!primary) {
    log.debug("Leaving rawChainFor().");
    return null;
  }
  log.debug("Leaving rawChainFor().");
  return Object.assign({}, held, { tiers: [root, held.intermediate, primary] });
}

// The Issuing CA a scope's three-tier view ends at. A realm's is the
// application-assertion one, for the reason above; the process branch has no
// `assertions` use case at all, so it shows its TLS one — the branch still has
// a chain and a reader asking for it should get the one that certifies the
// thing that surface is mostly about.
function primaryUseCaseFor(scopeId) {
  log.debug("Entering primaryUseCaseFor().");
  log.debug("Leaving primaryUseCaseFor().");
  return scopeKindOf(scopeId) === 'process' ? 'tls' : 'assertions';
}

// ---------------------------------------------------------------------------
// ONE USE CASE'S ISSUING CA, WITH WHAT IS ABOVE IT: the trust a client of a
// leaf from that use case needs, and nothing from the scope's other Issuing
// CAs. Public certificates only. First asked for by the XACML nudge
// (`xacml/xacml_pep_http.ts`, 2026-11-14): a remote PEP's notify listener
// serves a `pep-tls` leaf of the realm it registered to, so that realm's
// `pep-tls` chain is what the nudge verifies it against with no CA file
// named. `issuing` is answered apart from the rest so a caller can PIN the
// leaf's issuer to it — the Root would also verify a leaf from any other
// Issuing CA of any realm, which is not what "issued to a PEP of this realm"
// means.
// ---------------------------------------------------------------------------
/**
 * Answers one use case's Issuing CA in a scope, and the Intermediate and
 * Root above it, as PEM.
 *
 * @param scopeId - the realm (the ambient one when empty); ignored for a
 *   process-scoped use case
 * @param useCaseId - the use case, such as `pep-tls`
 * @returns `{ issuing, intermediate, root }`, each a PEM, or null where the
 *   scope holds no such Issuing CA (nothing has been issued from it yet)
 */
function useCaseChainPems(scopeId, useCaseId) {
  log.debug("Entering useCaseChainPems(). use=" + useCaseId);
  const uc = useCase(useCaseId);
  if (!uc) {
    log.debug("Leaving useCaseChainPems(). Unknown use case.");
    return null;
  }
  const row = rawRowFor(uc.scope === 'process' ? PROCESS_SCOPE
                                               : realmIdOf(scopeId));
  const root = serviceRoot();
  const issuing = row && row.issuing ? row.issuing[uc.id] : null;
  if (!root || !row || !row.intermediate || !issuing ||
      !issuing.certificatePem) {
    log.debug("Leaving useCaseChainPems(). No such Issuing CA here.");
    return null;
  }
  log.debug("Leaving useCaseChainPems().");
  return { issuing: issuing.certificatePem,
           intermediate: row.intermediate.certificatePem,
           root: root.certificatePem };
}

/**
 * Answers whether a realm holds a whole hierarchy.
 *
 * @param realmId - the realm
 * @returns true when the realm's chain is complete
 */
function hasChain(realmId) {
  log.debug("Entering hasChain().");
  log.debug("Leaving hasChain().");
  return !!rawChainFor(realmId);
}

// Write the row back, or REMOVE it when there is nothing left in it. An empty
// row is not the same as no row for a store that persists: a `pki:` row with
// neither tiers nor objects would be read back at the next start, counted in
// the "certificate authorities recovered" line and describe as nothing, which
// is a service reporting a hierarchy it does not have.
/**
 * Writes a scope's row back, or removes it when nothing is left in it.
 *
 * @param realmId - a realm id or scope id
 * @param row - the row
 */
// ---------------------------------------------------------------------------
// A HIERARCHY PUT BACK WITH ITS OPERATION (#1590 P3). `keystore.js` keeps the
// row a scope held at its previous save as the unit's image (kind `p`) and
// this puts it back. Not verbatim: `pki_merge.merge(current, image,
// current)` is "the image's change over what is held now", so a tier, a
// slot or a register the operation replaced comes back, and the members the
// merge never loses stay as they are now — every revocation and issued
// serial (a union; an RFC 5280 hold the operation placed is released with
// it, being the one reversible reason), the CRL number (it only goes up: a
// CRL already published under a number is never followed by a lower one),
// and no tier that comes back is left on its own CRL. Then held, shared and
// written as a save is (`keystore.restorePki()`, which notes no write), and
// its revocation lists published again.
//
// **A TIER ANOTHER ROW HAS REVOKED DOES NOT COME BACK.** A rebuild
// supersedes the Intermediate it replaces ON THE ROOT'S LIST, which is the
// service row, and that revocation may already be on a CRL somebody
// fetched: it is permanent (RFC 5280 section 5.3.1), the union keeps it, and
// `keystore.adoptPki()` refuses any copy publishing a superseded tier. So
// where the image's tier is revoked in any row held here, the tier held now
// stays: an operation that failed after superseding what it replaced keeps
// the replacement (the one forward recovery), and one that failed before
// is rolled back whole.
// ---------------------------------------------------------------------------
function revokedSerialsHeld(id, restored) {
  log.debug('Entering revokedSerialsHeld().');
  const out = new Set();
  const note = function (revoked) {
    Object.keys(revoked || {}).forEach(function (ca) {
      (revoked[ca] || []).forEach(function (one) {
        if (one && one.serialHex) {
          out.add(String(one.serialHex).toLowerCase()
            .replace(/[^0-9a-f]/g, '').replace(/^0+/, '') || '0');
        }
      });
    });
  };
  keystore.pkiAll().forEach(function (held) {
    note(held.realm === id ? (restored && restored.revoked)
                           : (held.chain && held.chain.revoked));
  });
  log.debug('Leaving revokedSerialsHeld(). ' + out.size + '.');
  return out;
}

function keepRevokedTiersCurrent(id, restored, current) {
  log.debug('Entering keepRevokedTiersCurrent().');
  const revoked = revokedSerialsHeld(id, restored);
  const kept = [];
  const isRevoked = function (tier) {
    const serial = tier && tier.serialHex ? String(tier.serialHex)
      .toLowerCase().replace(/[^0-9a-f]/g, '').replace(/^0+/, '') || '0'
      : '';
    return !!serial && revoked.has(serial);
  };
  ['root', 'intermediate', 'sshUserCa', 'sshUserCaPqc']
    .forEach(function (member) {
      if (restored[member] && restored[member] !== current[member] &&
          isRevoked(restored[member])) {
        restored[member] = current[member];
        kept.push(member);
      }
    });
  if (restored.issuing && current.issuing) {
    const issuing = Object.assign({}, restored.issuing);
    Object.keys(issuing).forEach(function (useCase) {
      if (issuing[useCase] !== current.issuing[useCase] &&
          isRevoked(issuing[useCase])) {
        issuing[useCase] = current.issuing[useCase];
        kept.push('issuing.' + useCase);
      }
    });
    restored.issuing = issuing;
  }
  log.debug('Leaving keepRevokedTiersCurrent(). ' + kept.length + '.');
  return kept;
}

// A CERTIFICATE THE UNDO TAKES OUT OF ITS SLOT STILL EXISTS (#1590 P3):
// the merge above reads a slot only the image lacks as a removal both sides
// agree on, so it records no displaced serial. Each slot whose certificate
// the restore drops or replaces is added to the issued register here, as a
// slot certified over is (`pki_merge.displacedRecord()`): an OCSP responder
// must not answer `unknown` about a certificate somebody holds.
function keepDisplacedSerials(restored, current) {
  log.debug('Entering keepDisplacedSerials().');
  const now = current.certs || {};
  const after = restored.certs || {};
  const register = Array.isArray(restored.issuedKeyPairs)
    ? restored.issuedKeyPairs.slice() : [];
  const have = new Set(register.map(function (one) {
    return pkiMerge.normalSerial(one && one.serialHex) + '/' +
      String((one && one.useCase) || '');
  }));
  let added = 0;
  Object.keys(now).forEach(function (slot) {
    const was = now[slot];
    const left = after[slot];
    const same = !!left && pkiMerge.normalSerial(left.serialHex) ===
      pkiMerge.normalSerial(was && was.serialHex);
    if (!was || !was.serialHex || same) {
      return;
    }
    const record = pkiMerge.displacedRecord(slot, was);
    const key = pkiMerge.normalSerial(record.serialHex) + '/' +
      String(record.useCase || '');
    if (!have.has(key)) {
      have.add(key);
      register.push(record);
      added += 1;
    }
  });
  if (added) {
    restored.issuedKeyPairs = register;
  }
  log.debug('Leaving keepDisplacedSerials(). ' + added + ' kept.');
}

function undoPkiRow(id, image) {
  log.debug('Entering undoPkiRow(). scope=' + id);
  const current = keystore.pkiFor(id) || null;
  let restored = null;
  let kept = [];
  if (image && image.present && image.row) {
    restored = current
      ? pkiMerge.merge(current, image.row, current).row
      : Object.assign({}, image.row);
    delete restored.tiers;
    if (current) {
      keepDisplacedSerials(restored, current);
      kept = keepRevokedTiersCurrent(id, restored, current);
    }
  }
  if (!restored && !current) {
    log.debug('Leaving undoPkiRow(). Nothing held either way.');
    return;
  }
  keystore.restorePki(id, restored);
  try {
    require('./pki_revocation').publishScopeSoon(id);
  } catch (e) {
    log.debug("Caught in undoPkiRow(): " + ((e && e.message) || e));
    // The lists are published again at the next save of the scope; the
    // hierarchy is back either way.
  }
  log.info('pki: the "' + (id || 'default') + '" certificate authority ' +
           (restored ? 'went back to what it was before' : 'was removed ' +
           'again, as it was before') + ' an operation that was rolled ' +
           'back; its revocations and issued serials were kept' +
           (kept.length ? ', and ' + kept.join(', ') + ' stayed as the ' +
            'operation left them, the tier it replaced being revoked' : '') +
           '.');
  log.debug('Leaving undoPkiRow().');
}

writeScope.setApplier('p', undoPkiRow);

/**
 * Saves a row whose only change is a certificate issued or revoked under it,
 * outside the caller's unit (#1590). Both stay when the operation is rolled
 * back (`undoPkiRow()`), so the unit has nothing to hold them for; and every
 * enrollment of a realm writes this one row, so inside it one client whose
 * requests failed after the signature rolled back every enrollment in
 * flight. While an open operation is changing the hierarchy it is written in
 * the caller's unit, which then depends on that operation, as before.
 *
 * @param realmId - the scope
 * @param row - the row to store
 */
function recordOnRow(realmId, row) {
  log.debug('Entering recordOnRow().');
  writeScope.touch('p', realmIdOf(realmId), function () {
    saveRow(realmId, row);
  });
  log.debug('Leaving recordOnRow().');
}

function saveRow(realmId, row) {
  log.debug('Entering saveRow().');
  const id = realmIdOf(realmId);
  const tiers = (row && row.tiers) || [];
  const objects = (row && row.objects) || [];
  // **AND THE BRANCH, SINCE 2026-09-11.** A scope's row holds an Intermediate
  // and its Issuing CAs where it used to hold three tiers, and a row counted as
  // empty because it has no `tiers` member would be a branch deleted the next
  // time anything wrote to it.
  const branch = (row && row.intermediate) ? 1 : 0;
  // **AND THE ROOT, AND THE REVOCATION LISTS (2026-09-11), AND THIS OMISSION
  // DESTROYED THE SERVICE'S ROOT CA.**
  //
  // The emptiness test above was written when every row held `tiers`. Two
  // kinds of row have arrived since that hold NEITHER `tiers`, `objects` nor
  // an `intermediate`:
  //
  //   * **the SERVICE row**, which holds the Root and nothing else — it is the
  //     whole point of that row that the branches are elsewhere;
  //   * **a row that holds only REVOCATION ENTRIES**, which is what an
  //     authority's list is when its scope carries nothing else.
  //
  // So `saveRow(SERVICE_SCOPE, row)` counted the Root as nothing and called
  // `attachPki(id, null)`, which REMOVES the row. `pki_revocation.revoke()`
  // saves through here, and a rotation supersedes the certificate it replaced
  // at its issuer — so `buildChain()` on any realm revoked the old
  // Intermediate at the ROOT's authority and deleted the Root in the same
  // act. Every chain in the process then composed to nothing.
  //
  // **NOTHING THREW AND THE BUILD REPORTED SUCCESS.** `buildChain()` answered
  // `{ ok: true }`, the branch it had just built was intact, and the failure
  // appeared one call later as `trustAnchorsFor()` returning an empty array —
  // an anchor test with nothing to test. `tests/pki.js`'s *and KEEPS the
  // Root* is what caught it, which is the assertion that exists because the
  // Root moving to service scope was itself a reversal.
  //
  // The test is *is there anything in this row at all*, spelt out rather than
  // narrowed to the two new cases, because that is the question and the last
  // three answers to it were each right when they were written.
  const rooted = (row && row.root) ? 1 : 0;
  const sshAuthority = row && row.sshUserCa ? 1 : 0;
  const sshIssued = row && row.sshIssued && row.sshIssued.length ? 1 : 0;
  const lists = (row && row.revoked &&
                 Object.keys(row.revoked).some(function (caId) {
                   return (row.revoked[caId] || []).length;
                 })) ? 1 : 0;
  if (!tiers.length && !objects.length && !branch && !rooted &&
      !sshAuthority && !sshIssued && !lists) {
    keystore.attachPki(id, null);
    log.debug('Leaving saveRow(). Nothing left; the row was removed.');
    return;
  }
  // THE COMPATIBILITY SHAPE IS NOT STORED, HOWEVER THE ROW ARRIVED (#2361's
  // review). `rawChainFor()` composes `tiers` on the way out, and a caller
  // that edits that view and saves it — `issueSigningKeyPair()` does — would
  // otherwise store the service Root, private key and all, inside a realm's
  // row: one more copy of the Root's key, and one the Root's own row does
  // not govern. A row stored with it before this is read as it always was
  // (`keystore.js` holds its tiers like the others) and loses it here, at
  // its next save.
  const stored = row.tiers ? Object.assign({}, row) : row;
  if (stored !== row) {
    delete stored.tiers;
  }
  keystore.attachPki(id, stored);
  // AND PUT ITS REVOCATION LISTS IN THE DIRECTORY, because every certificate
  // this row's authorities sign names an `ldap://` address for one — see
  // `publishScopeSoon()`. Lazily required for `revocationExtensionsFor()`'s
  // reason. Coalesced there, so a build of nine saves publishes once.
  try {
    require('./pki_revocation').publishScopeSoon(id);
  } catch (e) {
    log.debug("Caught in saveRow(): " + ((e && e.message) || e));
  }
  log.debug('Leaving saveRow(). ' + tiers.length + ' tier(s), ' +
            objects.length + ' object(s).');
}

// The public view. Every private key is dropped HERE and not at each caller,
// which is the one rule that keeps a PEM out of `/admin-api` and out of the
// audit log: a caller that forgot would be handing out the Root's key.
function describeChain(chain) {
  log.debug('Entering describeChain().');
  if (!chain) {
    log.debug('Leaving describeChain(). Nothing to describe.');
    return null;
  }
  log.debug('Leaving describeChain(). ' + (chain.tiers || []).length +
            ' tier(s).');
  return {
    realm: chain.realm,
    createdAt: chain.createdAt,
    keyAlg: chain.keyAlg,
    signatureAlg: chain.signatureAlg,
    altKeyAlg: chain.altKeyAlg || null,
    organisation: chain.organisation,
    country: chain.country,
    issuedCount: chain.issuedCount || 0,
    persisted: keystore.persists(),
    tiers: (chain.tiers || []).map(function (one, index) {
      const tier = /** @type {any} */ (TIERS[index] || {});
      return {
        tier: one.tier,
        label: one.label,
        what: tier.what || '',
        subject: one.subject,
        serialHex: one.serialHex,
        notBefore: one.notBefore,
        notAfter: one.notAfter,
        keyAlg: one.keyAlg,
        signatureAlg: one.signatureAlg,
        // The hybrid half (#68), as describeTier() reports it.
        altKeyAlg: one.altKeyAlg || null,
        altSignatureAlg: one.altSignatureAlg || null,
        thumbprint: one.thumbprint,
        // The certificate is PUBLIC and is the thing a relying party needs, so
        // it goes out whole. The private key is not here at all.
        certificatePem: one.certificatePem,
        expired: new Date(one.notAfter).getTime() < Date.now()
      };
    })
  };
}

/**
 * Describes a realm's hierarchy for the console and the management API,
 * with no private key.
 *
 * @param realmId - the realm
 * @returns the description
 */
function describe(realmId) {
  log.debug('Entering describe().');
  const out = describeChain(rawChainFor(realmId));
  log.debug('Leaving describe(). ' + (out ? 'A hierarchy.' : 'None.'));
  return out;
}

// ONE TIER, PUBLIC. The same dropping rule `describeChain()` follows and for
// its reason: every private key goes on the way out HERE, so a caller cannot
// leak one by forgetting.
/**
 * Describes one CA tier publicly, dropping every private key.
 *
 * @param one - a tier record
 * @returns the public view, or null when there is no tier
 */
function describeTier(one) {
  log.debug("Entering describeTier().");
  if (!one) {
    log.debug("Leaving describeTier().");
    return null;
  }
  const uc = one.useCase ? useCase(one.useCase) : null;
  log.debug("Leaving describeTier().");
  return {
    tier: one.tier,
    useCase: one.useCase || null,
    label: one.label,
    what: uc ? uc.what
             : ((TIERS.filter(function (t) { return t.id === one.tier; })[0] ||
                 {}).what || ''),
    scope: one.scope || null,
    subject: one.subject,
    serialHex: one.serialHex,
    notBefore: one.notBefore,
    notAfter: one.notAfter,
    keyAlg: one.keyAlg,
    signatureAlg: one.signatureAlg,
    // The hybrid half (#68): the alternative key this tier holds and the
    // algorithm its own alternative signature was made with — null for a
    // classical tier. Never the private half.
    altKeyAlg: one.altKeyAlg || null,
    altSignatureAlg: one.altSignatureAlg || null,
    thumbprint: one.thumbprint,
    imported: !!one.imported,
    certificatePem: one.certificatePem,
    expired: new Date(one.notAfter).getTime() < Date.now()
  };
}

// ---------------------------------------------------------------------------
// ONE SCOPE'S WHOLE BRANCH — the Intermediate and every Issuing CA under it,
// with the certificates each one has issued counted. This is what the console
// draws a tree from and what `GET /admin-api/pki` publishes beside the
// three-tier view.
// ---------------------------------------------------------------------------
/**
 * Describes one scope's whole branch: the Intermediate and every Issuing CA
 * under it, with the certificates each has issued counted.
 *
 * No private key is included.
 * @param scopeId - a realm id or `PROCESS_SCOPE`
 * @returns the branch's description
 */
function describeScope(scopeId) {
  log.debug('Entering describeScope(). scope=' + scopeId);
  const id = String(scopeId);
  const kind = scopeKindOf(id);
  const row = rawRowFor(id);
  const out = {
    scope: id,
    kind: kind,
    label: kind === 'process' ? 'Process' : (id || 'default'),
    built: !!(row && row.intermediate),
    keyAlg: (row && row.keyAlg) || '',
    signatureAlg: (row && row.signatureAlg) || '',
    // The branch's alternative key algorithm (#68): an id, `none` for a
    // branch built classical on purpose, '' for one built before the field.
    altKeyAlg: (row && row.altKeyAlg) ||
               (row && row.altKeyAlg === null ? ALTERNATIVE_NONE : ''),
    organisation: (row && row.organisation) || '',
    country: (row && row.country) || '',
    intermediate: describeTier(row && row.intermediate),
    issuing: useCasesFor(kind).map(function (uc) {
      const held = (row && row.issuing) ? row.issuing[uc.id] : null;
      return {
        id: uc.id,
        label: uc.label,
        what: uc.what,
        built: !!held,
        ca: describeTier(held),
        // What this Issuing CA has actually certified, which is the half a
        // tree of authorities cannot show on its own: an Issuing CA with no
        // leaves under it is either brand new or the one nothing is wired to.
        certified: certificatesFor(id, uc.id).map(describeCertificate)
      };
    })
  };
  log.debug('Leaving describeScope(). ' + out.issuing.length +
            ' Issuing CA(s).');
  return out;
}

// THE WHOLE TREE: the Root, the process branch, and every realm's. It is one
// function because the console's picture and the management API's reply are
// one question asked twice, and two walks of this store would eventually
// disagree about what a branch is.
/**
 * Describes the whole hierarchy: the Root, the process branch, and every
 * realm's branch.
 *
 * @param realmIds - the realms whose branches to include
 * @returns the tree's description, with no private key
 */
function describeTree(realmIds) {
  log.debug('Entering describeTree().');
  const root = serviceRoot();
  const scopes = [PROCESS_SCOPE].concat(
    (realmIds || []).map(function (one) { return String(one); }));
  const out = {
    root: describeTier(root),
    rootBuilt: !!root,
    persisted: keystore.persists(),
    organisation: (serviceRow() || {}).organisation || '',
    useCases: USE_CASES.map(function (one) {
      return { id: one.id, label: one.label, scope: one.scope,
               what: one.what };
    }),
    scopes: scopes.map(describeScope),
    // Where each CA's key lives, and where a new one is made (ASVS 5.0.0
    // 13.3.3).
    caKeys: caKeysReport(scopes)
  };
  log.debug('Leaving describeTree(). ' + out.scopes.length + ' scope(s).');
  return out;
}

// The chain a leaf issued here travels with, leaf-first and WITHOUT the root —
// what is STORED with a certificate. RFC 8446 section 4.4.2 and RFC 5246
// section 7.4.2 let the Root be left out of what is SENT, and until #1064 it
// was, everywhere; what is reported now is `chainThroughRoot()` below, which
// adds it. The Root is a trust anchor: sending it is harmless and relying on
// it having been sent is the mistake.
/**
 * Answers the chain a leaf issued in a realm travels with, leaf-first and
 * without the Root.
 *
 * @param realmId - the realm
 * @returns the PEMs, or an empty list where there is no hierarchy
 */
function chainPemFor(realmId) {
  log.debug("Entering chainPemFor().");
  const chain = rawChainFor(realmId);
  if (!chain) {
    log.debug("Leaving chainPemFor().");
    return [];
  }
  log.debug("Leaving chainPemFor().");
  return chain.tiers.slice().reverse()
    .filter(function (one) { return one.tier !== 'root'; })
    .map(function (one) { return one.certificatePem; });
}

// ---------------------------------------------------------------------------
// THE CHAIN A CERTIFICATE IS REPORTED WITH: LEAF, ISSUERS, ROOT (#1064).
//
// **THE ONE PLACE A REPORTED CHAIN IS COMPLETED.** Every surface that hands a
// certificate of this service to somebody else takes its chain from here: the
// TLS listeners (`tls/tls_server.js` `presentedBundlePem()`), the JOSE `x5c`
// headers (`common/jose_certificate_header.js`), every published JWK's `x5c`
// (the realm JWKS, the pinned and grouped signers, the certified key pairs),
// `/crypto/metadata`, and the XML signatures' and metadata's `X509Data`.
//
// **WHY THE ROOT GOES WITH IT.** Every Root this service builds is called
// `CN=iya-sts Root CA, O=iya-sts` (`CN=sts Root CA, O=sts` before #1294),
// and a fresh install builds a new one. A party never
// handed the current Root sees only the top certificate's issuer NAME and can
// match it to an older Root of that name it already holds — which a Windows
// user reported as "the Root is the same on every install" when it never was.
// Sent, the Root is a certificate with its own thumbprint.
//
// **SENDING IT TRUSTS NOTHING.** RFC 5280 section 6.1 takes the trust anchor
// from the relying party; a Root that arrives beside a chain is a certificate
// like any other until the reader already trusts it.
//
// **THE ROOT THAT SIGNS THE CHAIN, CHECKED BY SIGNATURE AND NOT BY NAME** —
// the two Roots this has to tell apart have identical subjects, so a name
// comparison passes on exactly the case that is wrong. The candidates are the
// service Root and whatever `opts.anchors` adds (a TLS listener's supplied
// anchor). Where none signs the top of the chain — a hierarchy that drifted,
// an imported chain under a foreign Root — the chain is reported as stored,
// without one, because a Root that terminates nothing is worse than none. A
// certificate with no chain is answered alone: it is self-signed or nobody
// here knows its issuer.
//
// **`opts.withoutRoot`** is the exception a SPECIFICATION makes, and the only
// one: HAIP 1.0 sections 5, 6.1 and 6.1.1 forbid the trust anchor in the
// `x5c` of a credential, a Status List Token and a signed OpenID4VP request.
// Its callers say so where they call, so the exception is visible at the site
// rather than a second function that drifts from this one.
//
// No memo here: the hot caller (a token's `x5c`) keeps its own, registered with
// the cache register (`jose.x5c-chain-under-root`); the rest run per fetch.
// ---------------------------------------------------------------------------
/**
 * Completes a certificate's chain for reporting: the leaf, the chain it is
 * stored with, and the Root that signs that chain.
 *
 * @param certificatePem - the leaf
 * @param chainPem - the chain stored with it, leaf-first, without the Root
 * @param opts - `anchors`: further candidate Roots; `withoutRoot`: leave the
 *   Root off (HAIP 1.0's rule, and nothing else's)
 * @returns the PEMs, leaf first
 */
function chainThroughRoot(certificatePem, chainPem, opts) {
  log.debug("Entering chainThroughRoot().");
  const options = opts || {};
  // A PEM or the bare base64 of a DER, which is how a federation
  // relationship's encryption rows and a cluster's listener leaves hold them;
  // answered as PEM either way.
  const asPem = function (text) {
    log.debug("Entering asPem().");
    const value = String(text || '').trim();
    if (!value || value.indexOf('-----BEGIN') >= 0) {
      log.debug("Leaving asPem(). Already PEM, or nothing.");
      return value ? String(text) : '';
    }
    log.debug("Leaving asPem(). Wrapped.");
    return '-----BEGIN CERTIFICATE-----\n' +
      (value.replace(/\s+/g, '').match(/.{1,64}/g) || []).join('\n') +
      '\n-----END CERTIFICATE-----\n';
  };
  const leaf = asPem(certificatePem);
  const chain = (chainPem || []).map(asPem).filter(function (pem) {
    return !!pem && pem !== leaf;
  });
  const pems = leaf ? [leaf].concat(chain) : chain.slice();
  if (!chain.length || options.withoutRoot) {
    log.debug("Leaving chainThroughRoot(). " +
              (chain.length ? 'Without the Root, as asked.' : 'No chain.'));
    return pems;
  }
  const root = serviceRoot();
  const candidates = (options.anchors || [])
    .concat(root && root.certificatePem ? [root.certificatePem] : []);
  let top = null;
  try {
    top = stsCrypto.parseCertificate(chain[chain.length - 1]);
  } catch (e) {
    log.debug("Caught in chainThroughRoot(): " + ((e && e.message) || e));
    top = null;
  }
  const rootPem = top && candidates.filter(function (pem) {
    if (!pem || pems.indexOf(pem) >= 0) {
      return false;
    }
    try {
      // `verify()` is the SIGNATURE — see the header.
      return stsCrypto.certificateSignedWith(top,
        stsCrypto.parseCertificate(pem).publicKey);
    } catch (e) {
      log.debug("Caught in chainThroughRoot(): " + ((e && e.message) || e));
      return false;
    }
  })[0];
  log.debug("Leaving chainThroughRoot(). root=" + !!rootPem);
  return rootPem ? pems.concat([rootPem]) : pems;
}

// The trust anchors — the Root, and nothing else. What `verifyLeaf()` builds a
// path to, and what an operator hands to a relying party out of band.
/**
 * Answers a realm's trust anchors: the Root, and nothing else.
 *
 * @param realmId - the realm
 * @returns the PEMs, or an empty list where there is no hierarchy
 */
function trustAnchorsFor(realmId) {
  log.debug("Entering trustAnchorsFor().");
  const chain = rawChainFor(realmId);
  if (!chain) {
    log.debug("Leaving trustAnchorsFor().");
    return [];
  }
  log.debug("Leaving trustAnchorsFor().");
  return chain.tiers.filter(function (one) { return one.tier === 'root'; })
    .map(function (one) { return one.certificatePem; });
}

// ---------------------------------------------------------------------------
// ISSUE A SIGNING KEY PAIR FOR ONE APPLICATION.
//
// The leaf is a `digital-signature` profile certificate — `digitalSignature`
// and `nonRepudiation`, no extended key usage — because what it signs is a JWT,
// not a TLS handshake. Giving it `clientAuth` would make it usable for RFC 8705
// as well, which is a DIFFERENT credential with a different registration
// attribute, and one certificate quietly doing both is how a deployment ends up
// unable to revoke either.
//
// **THE PRIVATE KEY IS RETURNED AND NOT KEPT.** The caller writes it onto the
// application's entry; this module forgets it on the way out. See the header.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// WHAT A LEAF IS FOR, AND WHY IT IS A FIELD RATHER THAN A CONVENTION.
//
// An application may hold TWO signing key pairs issued from this hierarchy —
// one for RFC 7523 (a JWT assertion) and one for RFC 7522 (a SAML 2.0
// assertion) — and they must be genuinely separate: `applications.js` keeps
// them in two attribute sets and no verifier reads the other's.
//
// **THE PURPOSE IS PUT IN THE CERTIFICATE ITSELF, as a second URI
// subjectAltName**, so that a certificate read out of context says which
// profile it was issued for. That is worth a line of encoder work because the
// alternative — telling them apart by which directory attribute they were
// stored in — is an answer nobody holding a PEM file can get to.
//
// `jwt` is the DEFAULT and its certificate is byte-for-byte what this function
// produced before purposes existed: one SAN, the application URI. That is
// deliberate rather than tidy — every certificate issued before 2026-09-11 is
// a `jwt` one, and a default that changed their shape would make this
// function's output depend on when it was called.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// WHO A LEAF IS ISSUED TO, AND WHY THAT IS A FIELD AS WELL (2026-09-11).
//
// This function issued to APPLICATIONS and to nothing else until RFC 7523
// section 2.1 grew a second kind of issuer. A PERSON may hold a signing key
// pair now — `common/person_assertions.js` is the register — and sign an
// assertion saying *this is me, issue a token for me*, which is the shape
// section 2.1 describes when the `sub` is a resource owner rather than a
// client.
//
// **IT IS A FIELD RATHER THAN A SECOND FUNCTION** because nothing else about
// the issue differs: the same Issuing CA, the same profile, the same
// `digital-signature` certificate, the same JWKS with the chain in `x5c`. Two
// functions would be two answers to *how does this service issue a signing key
// pair*, and the second would be the one that stopped getting the next fix.
//
// **WHAT IT DECIDES IS TWO STRINGS, AND BOTH ARE READ BY SOMETHING.** The URN
// in the certificate's URI subjectAltName — which `assertion_grant.js` reads
// off a presented `x5c` to decide whether a certificate this service issued
// authorizes an assertion ABOUT ANYBODY or only about the person named in it —
// and the `kid` prefix, which is a display convention and is what an operator
// looking at a JWKS sees first.
//
// `application` is the DEFAULT and both of its strings are what this function
// produced before this field existed, so every certificate and every kid
// issued before 2026-09-11 reads the same. That is the same decision the
// PURPOSES table below records about `jwt`.
// ---------------------------------------------------------------------------
/**
 * Who a signing leaf is issued to: an application (the default) or a
 * person, each with the URN and kid prefix it puts in the certificate.
 */
const SUBJECT_KINDS = [
  { id: 'application', label: 'an application',
    urnPrefix: SubjectUrn.APPLICATION, kidPrefix: 'app-',
    what: 'A registered OAuth client or relying party. Its key pair is ' +
          'written onto its own entry in ou=applications.' },
  { id: 'person', label: 'a person',
    urnPrefix: SubjectUrn.PERSON, kidPrefix: 'person-',
    what: 'Somebody in ou=users. Their key pair signs an RFC 7523 section ' +
          '2.1 assertion ABOUT THEMSELVES and about nobody else — see ' +
          'common/person_assertions.js, which is where the refusal is ' +
          'argued.' }
];

/**
 * The ids of `SUBJECT_KINDS`.
 */
const SUBJECT_KIND_IDS = SUBJECT_KINDS.map(function (one) { return one.id; });

/**
 * Looks up one subject kind.
 *
 * @param id - the id; 'application' when empty
 * @returns the `SUBJECT_KINDS` entry, or null
 */
function subjectKindFor(id) {
  log.debug("Entering subjectKindFor().");
  const wanted = String(id || 'application');
  log.debug("Leaving subjectKindFor().");
  return SUBJECT_KINDS.filter(function (one) {
    return one.id === wanted;
  })[0] || null;
}

// ---------------------------------------------------------------------------
// IS THIS PERSON A SERVICE ACCOUNT NOW (#1827).
//
// rcbj, 2026-11-16: a service account's certificates name it
// `urn:sts:sa:<name>`, "but underneath, it's a regular user object". Which
// spelling a person's leaf gets is decided at ISSUE from the entry, so this
// module asks — LAZILY, at the act, in the realm the leaf is issued in —
// `service_accounts.isServiceAccountName()`, the one predicate every door
// asks (`common/CLAUDE.md` 3cd). This module stays a leaf at load: the
// register is a leaf too, and is reached only when a person's key pair or an
// upload for one is being decided. With no register or no directory in this
// process the answer is "not one", which writes `urn:sts:person:` — the
// spelling every reader has always accepted.
// ---------------------------------------------------------------------------
/**
 * Says whether a person is a service account now, in a realm.
 *
 * @param realmId - the realm
 * @param username - the person's username
 * @returns true for a service account; false for anybody else, and where
 *   nothing can say
 */
function personIsServiceAccount(realmId, username) {
  log.debug('Entering personIsServiceAccount().');
  let out = false;
  try {
    const realm = realms.get(realmIdOf(realmId));
    const ask = function () {
      return require('./service_accounts').isServiceAccountName(username) ===
             true;
    };
    out = realm ? realms.run(realm, ask) : ask();
  } catch (e) {
    log.debug('Caught in personIsServiceAccount(): ' +
              ((e && e.message) || e));
    out = false;
  }
  log.debug('Leaving personIsServiceAccount(). ' + out);
  return out;
}

/**
 * Returns the URI subjectAltName a signing leaf names its holder by.
 *
 * @param realmId - the realm
 * @param subjectKind - a `SUBJECT_KINDS` entry (or the encryption kind)
 * @param identifier - the holder's name or identifier
 * @param serviceAccount - for a person, the caller's answer; asked of the
 *   directory when it is not a boolean
 * @returns the URI
 */
function subjectUriFor(realmId, subjectKind, identifier, serviceAccount) {
  log.debug('Entering subjectUriFor().');
  if (subjectKind.id !== 'person') {
    log.debug('Leaving subjectUriFor(). Not a person.');
    return subjectKind.urnPrefix + identifier;
  }
  const flagged = typeof serviceAccount === 'boolean' ? serviceAccount
    : personIsServiceAccount(realmId, identifier);
  log.debug('Leaving subjectUriFor(). ' + flagged);
  return SubjectUrn.forPerson(identifier, flagged);
}

/**
 * The profiles a signing leaf may be issued for, each named in the
 * certificate as a second URI subjectAltName; `jwt` is the default.
 */
const PURPOSES = [
  { id: 'jwt', label: 'RFC 7523 — a JWT assertion',
    profileUri: '',
    what: 'A JWS signing key. Its public half is written onto the ' +
          'application as a JWKS (oauthAssertionJwks) carrying the ' +
          'certificate chain in x5c, which is how RFC 7523 registers a key.' },
  { id: 'saml', label: 'RFC 7522 — a SAML 2.0 assertion',
    profileUri: 'urn:ietf:params:oauth:grant-type:saml2-bearer',
    what: 'An XML Signature key. Its certificate is written onto the ' +
          'application as a PEM (oauthSamlAssertionCertificate), because ' +
          'SAML has no JWKS and what a party registers for that profile IS a ' +
          'certificate.' }
];

/**
 * The ids of `PURPOSES`.
 */
const PURPOSE_IDS = PURPOSES.map(function (one) { return one.id; });

/**
 * Looks up one purpose.
 *
 * @param id - the id; 'jwt' when empty
 * @returns the `PURPOSES` entry, or null
 */
function purposeFor(id) {
  log.debug("Entering purposeFor().");
  const wanted = String(id || 'jwt');
  log.debug("Leaving purposeFor().");
  return PURPOSES.filter(function (one) { return one.id === wanted; })[0] ||
         null;
}

// ---------------------------------------------------------------------------
// AN ENCRYPTION KEY PAIR (#168): the same leaf, the same Issuing CA, the same
// revocation register — for a KEY THIS SERVICE DECRYPTS WITH rather than one
// it or somebody else signs with. A federation relationship's service-provider
// key is the first, published in its metadata (`KeyDescriptor
// use="encryption"`) and its relying-party JWKS (`use: enc`).
//
// It differs from a signing leaf in exactly four places, and each is RFC
// 5280's or RFC 7517's rather than a preference: KeyUsage says
// `keyEncipherment` for an RSA key (it transports a content key) and
// `keyAgreement` for an EC one (it agrees one), and never `digitalSignature`
// — a decryption key that also signs is the XML Encryption 1.1 section 6.1.3
// hazard; the JWK says `use: enc`; the subjectAltName URN names a federation
// relationship; and the kid is prefixed `fedenc-`.
//
// It goes through `issueSigningKeyPair()` rather than beside it, with a
// marker only this module can make, because the other ninety lines — the
// chain, the lifetime clamp, the issuer's algorithm, the revocation
// extensions, the serial the OCSP responder answers for — are the SAME and a
// second copy is the one that drifts. The marker is a Symbol, so no request
// body passed through to that function can ask for it.
// ---------------------------------------------------------------------------
const ENCRYPTION_LEAF = Symbol('encryption-leaf');
// EC P-384 SINCE #2660 (rcbj, 2026-12-12): CNSA 1.0's classical key
// agreement is ECDH on P-384, and a WS-Trust exchange run under CNSA
// (ECDSA P-384 signatures, `keys.signerModel` hybrid-groups) needs its
// decryption key on that curve too. Nothing else changed for it: the
// `key-encipherment` profile writes keyAgreement for any EC key, and XML
// Encryption's ECDH-ES (`crypto.js`, XML_EC_CURVES) and JWE's (EC_CURVES)
// agree over P-256, P-384 and P-521 alike, reading the curve off the key.
/**
 * The key algorithms `issueEncryptionKeyPair()` issues.
 */
const ENCRYPTION_KEY_ALGS = ['rsa-3072', 'ec-p256', 'ec-p384'];
// ML-KEM (FIPS 203) FOR AN APPLICATION'S WS-TRUST DECRYPTION KEY (#2601),
// and for nothing else: XML Encryption decapsulates it (`crypto.js`, *ML-KEM
// AS AN XML ENCRYPTION KEY ENCAPSULATION*), and a federation relationship's
// key is published in metadata and a JWKS that announce RSA or EC. Its
// keyUsage is keyEncipherment alone (RFC 9935 section 5), which the
// `key-encipherment` profile below writes for anything that is not EC.
/**
 * The key algorithms an application's WS-Trust decryption key is issued
 * with: `ENCRYPTION_KEY_ALGS` and ML-KEM's three parameter sets.
 */
// AND THE THREE COMPOSITE ML-KEMS SINCE #2696 (rcbj, 2026-12-12):
// draft-ietf-lamps-pq-composite-kem's MLKEM768-X25519, MLKEM768-ECDH-P256 and
// MLKEM1024-ECDH-P384, keyEncipherment alone as for ML-KEM. Issuing one is
// not using it: WS-Trust encrypts to it only where `wstrust.xmlComposites`
// lists it (`signature_policy.ts`), under an XML identifier that is
// provisional. The Issuing CA that signs it stays classical.
const APPLICATION_ENCRYPTION_KEY_ALGS = ENCRYPTION_KEY_ALGS.concat(
  ['ml-kem-512', 'ml-kem-768', 'ml-kem-1024', 'ml-kem-768-x25519',
   'ml-kem-768-p256', 'ml-kem-1024-p384']);

/**
 * Generates and certifies a key pair this service decrypts with (a
 * federation relationship's encryption key).
 *
 * Differs from a signing leaf in its key usage, `use: enc` and kid prefix.
 * @param realmId - the realm
 * @param opts - as `issueSigningKeyPair()`; `keyAlg` one of
 *   `ENCRYPTION_KEY_ALGS`; `encryptionHolder` `application` for an
 *   application's WS-Trust decryption key (#1668), whose subjectAltName is
 *   `urn:sts:application:<identifier>` — a federation relationship's
 *   otherwise
 * @returns a promise of `issueSigningKeyPair()`'s answer
 */
async function issueEncryptionKeyPair(realmId, opts) {
  log.debug('Entering issueEncryptionKeyPair().');
  const options = opts || {};
  const keyAlg = String(options.keyAlg || 'rsa-3072');
  const allowed = options.encryptionHolder === 'application'
    ? APPLICATION_ENCRYPTION_KEY_ALGS : ENCRYPTION_KEY_ALGS;
  if (allowed.indexOf(keyAlg) < 0) {
    log.debug('Leaving issueEncryptionKeyPair(). Unknown key type.');
    return errorCodes.mark({ ok: false,
             errors: ['"' + keyAlg + '" is not a key type this service ' +
                      'issues an encryption key pair of. It issues ' +
                      allowed.join(', ') + '.'] },
                           'STS-PKI-0192');
  }
  const out = await issueSigningKeyPair(realmId, Object.assign({}, options,
    { keyAlg: keyAlg, [ENCRYPTION_LEAF]: true }));
  log.debug('Leaving issueEncryptionKeyPair(). ' + (out.ok ? 'Issued.' :
                                                    'Refused.'));
  return out;
}

// ---------------------------------------------------------------------------
// A FEDERATION RELATIONSHIP'S TLS CLIENT CERTIFICATE (#931, rcbj's decision
// of 2026-11-13): what this service presents when it dials a FAPI 1.0
// Advanced partner, for RFC 8705's `tls_client_auth` and for the
// certificate-bound access token the partner issues (`cnf.x5t#S256`).
//
// It is a leaf of the realm's `tls-client` Issuing CA, through `certify()`,
// so it is in the register (OCSP answers `good`, the CRL can carry it, a
// rebuilt branch supersedes it) and names that authority's CRL and
// responder — a partner that checks revocation has somewhere to ask. It is
// NOT an identity at this service: its one subjectAltName is a
// `urn:sts:federation:` URI, which `tls_client_certificates.js`'s gate does
// not read as a person or an application, and its register slot
// (`federation:<id>:<random>`) is not one that module lists. The subject is
// fixed for a relationship (`CN=federation <id> client`, the realm's O and
// C), so a renewal keeps the DN a partner registered as
// `tls_client_auth_subject_dn`.
//
// THE PRIVATE KEY IS RETURNED AND NOT KEPT, as every leaf here: the caller
// seals it onto the relationship (`federation/federation_client_certificate
// .ts`). Earlier certificates of the same relationship that have EXPIRED
// are forgotten first, as `tls_client_certificates.issue()` forgets a
// person's; one that is superseded but still valid keeps its record, so
// the responder still answers for it until it ends.
// ---------------------------------------------------------------------------
/**
 * The key algorithms a federation relationship's client certificate is
 * issued with.
 */
const FEDERATION_CLIENT_KEY_ALGS = ['rsa-2048', 'rsa-3072', 'ec-p256'];

/**
 * Generates and certifies a federation relationship's TLS client key pair
 * (clientAuth) from the realm's `tls-client` Issuing CA.
 *
 * @param realmId - the realm; the ambient realm when absent
 * @param opts - `identifier` (the relationship id), `keyAlg` (one of
 *   `FEDERATION_CLIENT_KEY_ALGS`, `rsa-2048` by default) and `days`
 * @returns a promise of `{ ok: true, issued }` — the certificate, its chain,
 *   the private key, the serial, the validity and the subject — or
 *   `{ ok: false, errors }` marked with its code
 */
async function issueFederationClientKeyPair(realmId, opts) {
  log.debug('Entering issueFederationClientKeyPair().');
  const scope = realmIdOf(realmId);
  const options = opts || {};
  const identifier = String(options.identifier || '');
  if (!identifier || identifier.length > 128 ||
      /[\s:,=+<>#;"\\]/.test(identifier)) {
    log.debug('Leaving issueFederationClientKeyPair(). No identifier.');
    return errorCodes.mark({ ok: false,
             errors: ['A client certificate is issued to a federation ' +
                      'relationship, named by its id.'] }, 'STS-PKI-0010');
  }
  const keyAlg = String(options.keyAlg || 'rsa-2048');
  if (FEDERATION_CLIENT_KEY_ALGS.indexOf(keyAlg) < 0 ||
      !stsCrypto.keyMaterialKeyAlg(keyAlg)) {
    log.debug('Leaving issueFederationClientKeyPair(). Unknown key type.');
    return errorCodes.mark({ ok: false,
             errors: ['"' + keyAlg + '" is not a key type a federation ' +
                      'client certificate is issued with. It may be ' +
                      FEDERATION_CLIENT_KEY_ALGS.join(', ') + '.'] },
                           'STS-PKI-0192');
  }
  const branch = await ensureScope(scope);
  if (!branch || !branch.ok) {
    log.debug('Leaving issueFederationClientKeyPair(). No branch.');
    return branch || errorCodes.mark({ ok: false,
             errors: ['This realm has no certificate authority.'] },
                                     'STS-PKI-0009');
  }
  const prefix = 'federation:' + identifier + ':';
  const now = Date.now();
  certificatesFor(scope, 'tls-client').forEach(function (one) {
    if (String(one.slot || '').indexOf(prefix) === 0 &&
        new Date(one.notAfter).getTime() < now) {
      forgetCertificate(scope, 'tls-client', one.slot);
    }
  });
  const pair = await stsCrypto.keyMaterialGenerateKeyPair(keyAlg);
  const keyDesc = stsCrypto.keyMaterialKeyAlg(keyAlg);
  const made = await certify(scope, 'tls-client', {
    slot: prefix + stsCrypto.randomBytes(6).toString('hex'),
    label: 'Federation client certificate (' + identifier + ')',
    commonName: 'federation ' + identifier + ' client',
    keyAlg: keyAlg,
    publicKeyPem: pair.publicPem,
    profile: 'tls-client',
    days: options.days,
    keyUsage: keyDesc.kind === 'rsa' ? ['digitalSignature', 'keyEncipherment']
                                     : ['digitalSignature'],
    extensions: {
      extKeyUsage: { present: true, critical: false, usages: ['clientAuth'] },
      subjectAltName: { present: true, critical: false,
        names: [{ kind: 'uri',
                  value: SubjectUrn.make('federation', identifier) }] }
    }
  });
  if (!made.ok) {
    log.debug('Leaving issueFederationClientKeyPair(). certify() refused.');
    return made;
  }
  log.info('pki: a ' + keyDesc.label + ' TLS client certificate was issued ' +
           'to the federation relationship ' + identifier + ' in "' +
           scope + '", serial ' + made.record.serialHex + ', expires ' +
           made.record.notAfter + '. The private key was handed to the ' +
           'caller and is not kept.');
  log.debug('Leaving issueFederationClientKeyPair().');
  return {
    ok: true,
    issued: {
      scope: scope,
      slot: made.record.slot,
      keyAlg: keyAlg,
      serialHex: made.record.serialHex,
      subject: made.record.subject,
      notBefore: made.record.notBefore,
      notAfter: made.record.notAfter,
      certificatePem: made.record.certificatePem,
      chainPem: (made.record.chainPem || []).slice(),
      privateKeyPem: pair.privatePem
    }
  };
}

/**
 * Generates and certifies a signing key pair for an application or a
 * person, and records the issuance.
 *
 * @param realmId - the realm
 * @param opts - `identifier`, `subjectKind`, `purpose`, `keyAlg`,
 *   `signatureAlg`, `commonName` and `days`; and `publicKeyPem` (with the
 *   `keyAlg` it is) for a key the holder generated, which is certified and
 *   answered with an empty `privateKeyPem`
 * @returns a promise of `{ ok: true, issued }` or `{ ok: false, errors }`
 */
/**
 * Why a signing key of this algorithm would be refused by the realm's own
 * floor wherever it is used (#2543), or '' when it would not.
 *
 * @param realmId - the realm the key pair is issued in
 * @param purposeId - `jwt` or `saml`
 * @param keyDesc - `keyMaterial.keyAlg()`'s descriptor
 * @returns the sentence, or ''
 */
function signingKeyFloorProblem(realmId, purposeId, keyDesc) {
  log.debug('Entering signingKeyFloorProblem(). ' + keyDesc.id);
  if (keyDesc.kind !== 'rsa') {
    log.debug('Leaving signingKeyFloorProblem(). Not RSA.');
    return '';
  }
  const bits = Number(keyDesc.bits || 0);
  const ask = function () {
    // The JOSE verifier holds a key to keys.peerRsaMinBits only where broken
    // algorithms are not used (crypto.js's rsaKeyProblem()), so issuing does
    // the same. The XML floor is held in every mode (`xmlRsaFloorVerdict()`
    // reads no mode, and 0 is development's default), so it is asked in
    // every mode too (#2595): an operator who raises it in development is
    // refused at the verifier, and so at the issue.
    /** @type {{ name: string, bits: number }[]} */
    const floors = mode.usesBrokenAlgorithms() ? [] :
      [{ name: 'keys.peerRsaMinBits',
         bits: Number(config.value('keys.peerRsaMinBits')) || 0 }];
    if (purposeId === 'saml') {
      floors.push({ name: 'saml.xmlSignatureMinRsaBits',
        bits: Number(config.value('saml.xmlSignatureMinRsaBits')) || 0 });
    }
    const over = floors.filter(function (one) {
      return bits < one.bits;
    })[0];
    return over ? 'A ' + keyDesc.id + ' key is not issued: this realm ' +
      'refuses an RSA signature under ' + over.bits + ' bits (' + over.name +
      '), so every assertion it signed would be refused. Choose rsa-' +
      over.bits + ' or larger, or an EC key.' : '';
  };
  const realm = realms.get(realmIdOf(realmId));
  const out = realm ? realms.run(realm, ask) : ask();
  log.debug('Leaving signingKeyFloorProblem(). ' + (out ? 'Refused.' : 'OK.'));
  return out;
}

async function issueSigningKeyPair(realmId, opts) {
  log.debug('Entering issueSigningKeyPair().');
  const id = realmIdOf(realmId);
  const options = opts || {};
  const encryption = options[ENCRYPTION_LEAF] === true;
  const chain = rawChainFor(id);
  if (!chain) {
    log.debug('Leaving issueSigningKeyPair(). No hierarchy.');
    return errorCodes.mark({ ok: false,
             errors: ['The "' + (id || 'default') + '" realm has no ' +
                      'certificate authority yet. Build one on /admin/pki — ' +
                      'or POST /admin-api/pki/build — and then issue from ' +
                      'it. A key pair signed by nothing is a key pair an ' +
                      'operator has to move by hand, which is what this ' +
                      'exists to avoid.'] }, 'STS-PKI-0008');
  }
  const identifier = String(options.identifier || '');
  if (!identifier) {
    log.debug('Leaving issueSigningKeyPair(). No identifier.');
    return errorCodes.mark({ ok: false,
             errors: ['A certificate is issued TO something. Name the ' +
                      'application it is for.'] }, 'STS-PKI-0010');
  }
  // WHICH PROFILE THIS LEAF IS FOR. Refused rather than defaulted when it is
  // named and unknown: a caller that asked for a purpose this service does not
  // have wants a certificate for something, and silently handing back a JWT
  // one would put a key pair on the wrong attribute set with nothing saying so.
  const purpose = encryption
    ? { id: 'encryption', label: 'an encryption key', profileUri: '' }
    : purposeFor(options.purpose);
  if (!purpose) {
    log.debug('Leaving issueSigningKeyPair(). Unknown purpose.');
    return errorCodes.mark({ ok: false,
             errors: ['"' + options.purpose + '" is not a purpose this ' +
                      'service issues a signing key pair for. It issues ' +
                      PURPOSE_IDS.join(' and ') + '.'] }, 'STS-PKI-0011');
  }
  // WHO THIS LEAF IS FOR. Refused rather than defaulted when it is named and
  // unknown, for the reason the purpose above is: a caller that asked for a
  // subject kind this service does not have wants a certificate that says
  // something, and handing back an `application` one would put the wrong URN
  // in the subjectAltName with nothing saying so.
  // AN APPLICATION'S WS-TRUST DECRYPTION KEY (#1668) names the application
  // it is for, as its signing leaves do, with a kid of its own prefix; a
  // federation relationship's is the default, as it always was.
  const subjectKind = encryption
    ? (options.encryptionHolder === 'application'
      ? { id: 'application', label: 'an application',
          urnPrefix: SubjectUrn.APPLICATION, kidPrefix: 'appenc-' }
      : { id: 'federation', label: 'a federation relationship',
          urnPrefix: SubjectUrn.FEDERATION, kidPrefix: 'fedenc-' })
    : subjectKindFor(options.subjectKind);
  if (!subjectKind) {
    log.debug('Leaving issueSigningKeyPair(). Unknown subject kind.');
    return errorCodes.mark({ ok: false,
             errors: ['"' + options.subjectKind + '" is not a kind of ' +
                      'subject this service issues a signing key pair to. It ' +
                      'issues ' +
                      'to ' + SUBJECT_KIND_IDS.join(' and ') + '.'] },
                           'STS-PKI-0012');
  }
  // THE NAME THE LEAF CARRIES (#1827): a person who is a SERVICE ACCOUNT now
  // is `urn:sts:sa:<name>`, anybody else `urn:sts:person:<name>`. Asked here,
  // at issue, of the directory (`subjectUriFor()`), unless the caller has
  // said — the decision is the entry's, and a leaf issued before the entry
  // became one keeps its `urn:sts:person:` name and keeps working.
  const subjectUri = subjectUriFor(id, subjectKind, identifier,
                                   options.serviceAccount);
  const issuing = chain.tiers[chain.tiers.length - 1];
  // The leaf follows the ISSUING CA's key algorithm by default, because a chain
  // whose leaf and issuer are the same family is the one a client library is
  // least likely to surprise anybody with. A caller may name another.
  let keyAlgId = String(options.keyAlg || chain.keyAlg);
  // AN UNNAMED SIZE THE REALM WOULD REFUSE IS RAISED, A NAMED ONE IS REFUSED
  // (#2543): an upgraded realm's Issuing CA may be RSA-2048 under a 3072-bit
  // floor, and the portal and the console's default ask for "the CA's".
  // The smallest RSA size the floor admits keeps the family; the CA's key
  // signs the leaf whatever the leaf's size. `defaultSigningKeyAlg()` is the
  // one copy, which the portal's default choice names (#2713).
  if (!options.keyAlg && !encryption) {
    keyAlgId = defaultSigningKeyAlg(id, purpose.id, keyAlgId) || keyAlgId;
  }
  const keyDesc = stsCrypto.keyMaterialKeyAlg(keyAlgId);
  if (!keyDesc) {
    log.debug("Leaving issueSigningKeyPair().");
    return errorCodes.mark({ ok: false,
             errors: ['"' + keyAlgId + '" is not a key algorithm this ' +
                      'service can generate.'] }, 'STS-PKI-0002');
  }
  // A SIGNING KEY THE REALM WOULD REFUSE IS NOT ISSUED (#2543). An RFC 7523
  // key signs JWS assertions, held to keys.peerRsaMinBits (3072 by default in
  // product); an RFC 7522 key signs XML, held to saml.xmlSignatureMinRsaBits
  // as well. Issuing an RSA-2048 key there handed out a credential every use
  // of which was refused — sts_roles and sts_user_credentials found it on
  // #2541. Asked of THIS realm's settings; an encryption leaf signs nothing.
  const floorProblem = encryption ? '' :
    signingKeyFloorProblem(id, purpose.id, keyDesc);
  if (floorProblem) {
    log.debug("Leaving issueSigningKeyPair(). Under the realm's floor.");
    return errorCodes.mark({ ok: false, errors: [floorProblem] },
                           'STS-PKI-0328');
  }
  // The SIGNATURE on the leaf is made by the ISSUING CA's key, so it is the
  // issuer's algorithm that constrains it and not the subject's. Getting this
  // the wrong way round produces a certificate whose declared algorithm and
  // actual signature disagree, which `openssl verify` reports as a bad
  // signature naming neither — `x509.js`'s header says so at length.
  if (options.signatureAlg &&
      (stsCrypto.x509SigAlg(String(options.signatureAlg)) || {}).weak &&
      !mode.usesBrokenAlgorithms()) {
    log.debug("Leaving issueSigningKeyPair(). SHA-1, in product.");
    return errorCodes.mark({ ok: false,
             errors: ['"' + options.signatureAlg + '" signs with SHA-1, ' +
                      'which this realm does not use in product mode ' +
                      '(global.mode=product).'] }, 'STS-PKI-0191');
  }
  // An algorithm INHERITED from the branch is passed over in product when it
  // is SHA-1 (#181), as `signatureForIssuer()` does for the tiers.
  const inherited =
    stsCrypto.x509SigAlg(String(chain.signatureAlg || '')) || {};
  const sigAlgId = String(options.signatureAlg ||
                          (inherited.weak && !mode.usesBrokenAlgorithms()
                            ? defaultSignatureAlgorithmFor(issuing.keyAlg)
                            : chain.signatureAlg));
  const sig = stsCrypto.x509SigAlg(sigAlgId);
  const issuerDesc = stsCrypto.keyMaterialKeyAlg(issuing.keyAlg);
  if (!sig || !issuerDesc || sig.kind !== issuerDesc.kind) {
    log.debug("Leaving issueSigningKeyPair().");
    return errorCodes.mark({ ok: false,
             errors: ['The Issuing CA holds a ' + (issuerDesc || {}).label +
                      ' key, which cannot produce a "' + sigAlgId +
                      '" signature. It can produce ' +
                      signatureAlgorithms(issuing.keyAlg).map(function (one) {
                        return one.id;
                      }).join(', ') + '.'] }, 'STS-PKI-0004');
  }

  // `pki.leafLifetimeDays` WHEN THE CALLER NAMES NONE, and not the literal 365
  // this was until 2026-09-12. `certify()` below read the setting; this door —
  // an application's RFC 7523 key pair, a person's, the SAML one — did not, so
  // the one setting described as "the default lifetime of an issued key pair"
  // governed every issued key pair except the ones it was written for. The two
  // happened to agree at the default, which is why nothing noticed.
  const days = Number(options.days) > 0 ? Math.floor(Number(options.days))
                                        : leafLifetimeDays();
  const commonName = String(options.commonName || identifier);
  // Seconds and no finer, like the CA tiers above. A leaf is years rather than
  // decades out, so it is a UTCTime and carries no fractional part anyway — it
  // goes through the same helper so that there is ONE answer to "what does a
  // validity in this module look like" rather than one per lifetime.
  const notBefore = certificateInstant();
  const notAfter = certificateInstant(notBefore.getTime() + days * 86400000);
  // A leaf may not outlive the CA that signed it. Clamped rather than refused:
  // the ordinary cause is a five-year Issuing CA in its fifth year, and an
  // operator who asked for a year should get eleven months rather than an error
  // about arithmetic.
  const issuerNotAfter = new Date(issuing.notAfter).getTime();
  if (notAfter.getTime() > issuerNotAfter) {
    log.warn('pki: the certificate asked for "' + identifier + '" would ' +
             'outlive the Issuing CA that signs it, so it was shortened to ' +
             'the CA\'s own expiry (' + issuing.notAfter + ').');
    notAfter.setTime(issuerNotAfter);
  }

  // A KEY THE HOLDER GENERATED (#1827's phase 3, rcbj 2026-11-16): the
  // caller hands the PUBLIC half — read out of a PKCS #10 request whose proof
  // of possession `certifySigningRequest()` checked — and no private half
  // exists here to return. Everything below is the same leaf either way.
  const pair = options.publicKeyPem
    ? { publicPem: String(options.publicKeyPem), privatePem: '' }
    : await stsCrypto.keyMaterialGenerateKeyPair(keyAlgId);
  const subject = [{ name: 'CN', value: commonName },
                   { name: 'O', value: chain.organisation }]
    .concat(chain.country ? [{ name: 'C', value: chain.country }] : []);
  let issued;
  try {
    // Signed twice where the Issuing CA is hybrid (#68) — see
    // alternativeSignatureBy().
    issued = await issueSigned(issuing, issuing, Object.assign({
      subject: subject,
      subjectPublicKey: pair.publicPem,
      signatureAlg: sigAlgId,
      profile: encryption ? 'key-encipherment' : 'digital-signature',
      notBefore: notBefore.toISOString(),
      notAfter: notAfter.toISOString(),
      issuer: { certificatePem: issuing.certificatePem,
                keyAlg: issuing.keyAlg },
      extensions: Object.assign({
        basicConstraints: { present: true, critical: true, ca: false },
        keyUsage: { present: true, critical: true,
                    usages: !encryption
                      ? ['digitalSignature', 'nonRepudiation']
                      : (keyDesc.kind === 'ec' ? ['keyAgreement']
                                               : ['keyEncipherment']) },
        subjectKeyIdentifier: { present: true },
        authorityKeyIdentifier: { present: true },
        // The subject's own identifier as a URI subjectAltName, so that a
        // certificate read out of context says WHO it is for. The CN says it
        // too; a CN is a display name and a SAN is the machine-readable one,
        // and every path validator written since RFC 2818 reads the SAN.
        // A SECOND URI NAME WHERE THE PURPOSE HAS ONE — see the PURPOSES
        // table. `jwt` carries none, so a certificate issued for it has the
        // same subjectAltName it had before purposes existed.
        //
        // **AND THE URN SAYS WHICH KIND OF SUBJECT IT IS** — see SUBJECT_KINDS
        // above. `application` is the default and its URN is unchanged, so
        // every certificate issued before 2026-09-11 still reads the same; a
        // PERSON's says `person`, and `assertion_grant.js` reads exactly that
        // to decide what an assertion signed with this key may say.
        subjectAltName: { present: true, critical: false,
                          names: [{ kind: 'uri',
                                    value: subjectUri }]
                            .concat(purpose.profileUri
                              ? [{ kind: 'uri', value: purpose.profileUri }]
                              : []) }
      },
      // **WHERE THE LIST THAT WOULD REVOKE THIS KEY PAIR IS (2026-09-12).**
      // `certify()` and `issueCaTier()` have named their issuer's CRL and OCSP
      // responder since 2026-09-11 and this door did not, so the one leaf this
      // hierarchy hands to something that is NOT this service — an
      // application's or a person's RFC 7523 / RFC 7522 key pair, the
      // certificate a relying party is most likely to be handed out of context
      // — was the one certificate that could not say where to look. The
      // issuer is the use case the chain's Issuing tier belongs to.
      revocationExtensionsFor(id, issuing.useCase || primaryUseCaseFor(id)))
    }));
  } catch (e) {
    log.error(errorCodes.tag('STS-PKI-0013') + 'pki: a signing certificate ' +
                                               'for ' +
                                               '"' + identifier + '" ' +
              'could not be issued: ' + e.message);
    log.debug('Leaving issueSigningKeyPair(). The encoder refused.');
    return errorCodes.mark({ ok: false,
             errors: ['The certificate could not be issued: ' + e.message] },
                           'STS-PKI-0013');
  }

  // The public half as a JWK, with a `kid` derived FROM THE KEY MATERIAL — the
  // same rule every kid in this service follows, and for the same reason: two
  // keys under one name is a verifier reporting a bad signature about a key it
  // fetched from the wrong place.
  //
  // A CLASSICAL PEM goes through Node's decoder. A post-quantum one does not:
  // OpenSSL has no decoder for these OIDs, and `createPublicKey` throws
  // `error:03000072`, which left this call as an uncaught 500 on
  // `POST /admin-api/pki/issue` (#1418). `pubToJwk()` is the AKP conversion
  // already used everywhere else. A composite ML-DSA key converts under its
  // JOSE name since #2685 — the RFC 10073 octets are the JOSE composite's —
  // and only a composite JOSE has no name for (RSA, brainpool) is refused.
  let publicJwk;
  try {
    if (keyDesc.kind === 'pqc') {
      publicJwk = await stsCrypto.keyMaterialPubToJwk(pair.publicPem, keyDesc);
    } else {
      publicJwk = publicJwkOf(pair.publicPem);
    }
  } catch (e) {
    // A composite JOSE has no name for, or a PEM this build cannot read. The
    // sentence the caller sees names neither the key nor the OpenSSL text:
    // both are an operator's, and the code is recorded rather than sent.
    log.debug('Caught in issueSigningKeyPair(): ' +
              ((e && e.message) || e));
    log.debug('Leaving issueSigningKeyPair(). No JWK.');
    return unpublishedJwk(identifier, (e && e.message) || e);
  }
  const jwsAlg = jwsAlgFor(keyDesc, sigAlgId);
  // `alg` is set BEFORE the thumbprint. It is not a member of a classical
  // thumbprint, so moving it changes no RSA, EC or OKP kid. It IS a member
  // of an AKP thumbprint (RFC 9964), and computing one without it throws.
  if (jwsAlg && !encryption) {
    publicJwk.alg = jwsAlg;
  }
  if (!encryption && keyDesc.kind === 'pqc' && !jwsAlg) {
    // A KEM, or a parameter set JOSE has no name for. A signing JWK with no
    // `alg` is not a key a verifier can use, and an AKP thumbprint cannot
    // be computed without one when pubToJwk did not set it either.
    log.debug('Leaving issueSigningKeyPair(). No JOSE algorithm.');
    return unpublishedJwk(identifier,
                          'no JOSE signature algorithm for ' + keyDesc.id);
  }
  if (publicJwk.kty === 'AKP' && !publicJwk.alg) {
    log.debug('Leaving issueSigningKeyPair(). AKP without alg.');
    return unpublishedJwk(identifier, 'an AKP key is missing alg');
  }
  publicJwk.kid = subjectKind.kidPrefix +
                  stsCrypto.jwkThumbprint(publicJwk, { truncate: 16 });
  publicJwk.use = encryption ? 'enc' : 'sig';
  // `x5c` is the certificate chain in the JWK itself (RFC 7517 section 4.7):
  // base64 DER, leaf first, NOT base64url. A client that registers this JWKS
  // therefore registers the chain as well, which is what lets `client_auth.js`
  // check a path to the service Root through this realm's Intermediate
  // (`verifyLeaf()`) instead of trusting a bare public key.
  // **NO `slice()` HERE — `chainPemFor()` DOES NOT INCLUDE THE LEAF.** It
  // answers the Issuing CA and the Intermediate, leaf-first order without the
  // leaf, so dropping its first member drops the ISSUING CA — and an `x5c`
  // missing the certificate that signed the leaf is a chain nothing can build
  // a path from. `tests/pki.js` counts the members for exactly that reason.
  // And the Root after them since #1064 — chainThroughRoot(), the one place
  // a reported chain is completed.
  publicJwk.x5c = chainThroughRoot(issued.pem, chainPemFor(id))
    .map(stsCrypto.stripPem);
  publicJwk['x5t#S256'] = stsCrypto.certificateThumbprint(issued.pem,
                                                          { format:
                                                              'base64url' });

  const record = {
    identifier: identifier,
    realm: id,
    // WHICH PROFILE, on the record as well as in the certificate. The caller
    // decides which attribute set to write from this rather than from what it
    // asked for, so a purpose that was defaulted and one that was named land
    // in the same place.
    purpose: purpose.id,
    purposeLabel: purpose.label,
    // WHICH KIND OF SUBJECT, on the record for the reason the purpose is on
    // it: the caller writes from the record rather than from what it asked
    // for, so a kind that was defaulted and one that was named land in the
    // same place.
    subjectKind: subjectKind.id,
    subjectKindLabel: subjectKind.label,
    subjectUri: subjectUri,
    // WHICH AUTHORITY SIGNED IT, by the id its revocation list is kept
    // under (#1290): a person's key pairs are revoked one at a time on
    // `/portal/signing-key`, and a serial is unique only within one issuer.
    useCase: issuing.useCase || primaryUseCaseFor(id),
    kid: publicJwk.kid,
    keyAlg: keyAlgId,
    signatureAlg: sigAlgId,
    jwsAlg: jwsAlg,
    subject: issued.subject,
    serialHex: issued.serialHex,
    notBefore: notBefore.toISOString(),
    notAfter: notAfter.toISOString(),
    certificatePem: issued.pem,
    chainPem: chainPemFor(id),
    privateKeyPem: pair.privatePem,
    publicKeyPem: pair.publicPem,
    publicJwk: publicJwk,
    jwks: { keys: [publicJwk] },
    thumbprint: thumbprintOf(issued.pem),
    // THE SAME DIGEST IN THE SPELLING RFC 7522's VERIFIER MATCHES ON. The
    // `thumbprint` above is this module's own display form; this is
    // `certificateThumbprint(..., base64url)`, which is what `x5t#S256` above
    // carries and what `saml_assertion_grant.js` compares a presented
    // <ds:KeyInfo> against. Two spellings of one digest, both computed here,
    // because a caller deriving the second from the first would be a second
    // place for the encoding to go wrong.
    certificateThumbprint: stsCrypto.certificateThumbprint(issued.pem,
                                                           { format:
                                                               'base64url' }),
    issuedAt: Date.now()
  };
  // The count moves and the hierarchy is written back.
  //
  // **AND THE LEAF'S SERIAL IS RECORDED, WITHOUT ITS KEY (2026-09-12).** This
  // said *nothing about the LEAF is stored, so this is one integer and not a
  // register*, and that was affordable only while the certificate named no
  // revocation service. It names one now, and `pki_revocation.js`'s OCSP
  // responder answers `good` only for a serial its authority is known to have
  // issued — so an unrecorded key pair would have pointed a relying party at a
  // responder that disowns it (`unknown`), and the revoke pane on /admin/pki
  // could not have offered it. What is kept is what a CRL entry and an OCSP
  // answer are made of — serial, subject, expiry, who it was for — and never
  // the private or public key, so *this module forgets the key on the way out*
  // is still true. An expired record is dropped at the next issue: RFC 5280
  // section 3.3 lets a list forget an expired certificate, and a revoked one
  // stays on its list through `revoked`, which is a different member.
  const nowMs = Date.now();
  chain.issuedKeyPairs = (chain.issuedKeyPairs || []).filter(function (one) {
    return one && new Date(one.notAfter).getTime() > nowMs;
  }).concat([{
    serialHex: issued.serialHex,
    subject: issued.subject,
    notAfter: record.notAfter,
    identifier: identifier,
    subjectKind: subjectKind.id,
    purpose: purpose.id,
    useCase: issuing.useCase || primaryUseCaseFor(id),
    issuedAt: record.issuedAt
  }]);
  chain.issuedCount = (chain.issuedCount || 0) + 1;
  saveRow(id, chain);
  log.info('pki: a ' + keyDesc.label + ' signing key pair was issued for "' +
           identifier + '" in the "' + id + '" realm for ' + purpose.label +
           ', signed ' + sig.label + ' by the Issuing CA. kid=' + record.kid +
           ', thumbprint=' + record.certificateThumbprint + ', expires ' +
           record.notAfter + '.');
  log.debug('Leaving issueSigningKeyPair(). kid=' + record.kid);
  return { ok: true, issued: record };
}

// ---------------------------------------------------------------------------
// A PERSON'S RFC 7523 KEY CERTIFIED FROM THEIR OWN REQUEST (#1827's phase 3,
// rcbj 2026-11-16: "the service never holds the PEP's private key").
//
// `issueSigningKeyPair()` GENERATES the key pair and hands the private half to
// its caller, which hands it over once and stores only the public half
// (`person_assertions.write()`, #3036).
// That is right for a person who asked this service for a key, and wrong for a
// workload that can make its own: a remote PEP, or the tool that provisions
// one, generates the key, sends a PKCS #10 request, and the realm's Issuing CA
// certifies the PUBLIC key in it. The leaf is the same leaf — the same
// profile, the same revocation pointers, the same record in `issuedKeyPairs`,
// so its authority's CRL and OCSP responder answer for it — with nothing
// private anywhere in this process.
//
// THE PROOF OF POSSESSION IS `cert_enrollment.ts`'s `parseCsr()`, the one
// PKCS #10 reader this service has (ACME, EST, SCEP and a PEP's listener
// certificate read through it), required LAZILY: that module requires this
// one, and a request reaches here long after both are built. Not a second
// parser, so a key family it verifies is verified the same way here.
//
// **THE REQUEST'S NAMES ARE READ FOR NOTHING.** Its subject and any
// subjectAltName it asks for are ignored: the leaf's names are the ENTRY's —
// its username as CN and `SubjectUrn.forPerson()` as the URI SAN, which is
// `urn:sts:sa:<name>` for a service account. A requester cannot name somebody
// else, which is what keeps `assertion_grant.js`'s "a person asserts only
// about themselves" true of a key nobody here generated.
//
// **TWO KEY FAMILIES, BY NAME** (`CSR_SIGNING_KEY_ALGS`): EC P-256 (ES256,
// the one a PEP is told to prefer) and RSA of 2048 bits or more (RS256 or
// PS256, the realm's chain decides). These are the two the remote PEP signs a
// self-assertion and a DPoP proof with (`credential.rs`), and anything else is
// refused naming the two, rather than certified into a key the holder cannot
// use.
// ---------------------------------------------------------------------------
/**
 * The key algorithms a holder-generated RFC 7523 key is certified for:
 * EC P-256 and RSA of at least 2048 bits.
 */
const CSR_SIGNING_KEY_ALGS = ['ec-p256', 'rsa-2048', 'rsa-3072', 'rsa-4096'];

/**
 * Certifies the public key in a person's own PKCS #10 request as an RFC 7523
 * signing key, from the realm's Issuing CA. Nothing private is generated or
 * answered.
 *
 * The request's signature must verify with its own key (proof of
 * possession). Its subject and names are ignored: the leaf names the entry
 * (`urn:sts:sa:<name>` for a service account).
 *
 * @param realmId - the realm; the ambient realm when absent
 * @param opts - `identifier` (the username), `csr` (PEM or base64 DER),
 *   `serviceAccount` (the entry's flag, read by the caller), `commonName`
 *   and `days`
 * @returns a promise of `{ ok: true, issued }` — `issueSigningKeyPair()`'s
 *   record with `source` `issued-from-csr` and an empty `privateKeyPem` — or
 *   `{ ok: false, errors }` marked with its code
 */
async function certifySigningRequest(realmId, opts) {
  log.debug('Entering certifySigningRequest().');
  const options = opts || {};
  const text = typeof options.csr === 'string' ? options.csr : '';
  const der = Buffer.from(text.replace(/-----[A-Z0-9 ]+-----/g, '')
                            .replace(/\s+/g, ''), 'base64');
  if (!der.length) {
    log.debug('Leaving certifySigningRequest(). No request.');
    return errorCodes.mark({ ok: false,
             errors: ['No certificate request arrived: `csr` is a PKCS #10 ' +
                      'request (PEM, or base64 DER) signed with the key to ' +
                      'be certified. This service never generates or holds ' +
                      'that key.'] },
                           'STS-PKI-0278');
  }
  let parsed = null;
  try {
    parsed = await require('./cert_enrollment').parseCsr(der);
  } catch (e) {
    log.debug('Caught in certifySigningRequest(): ' +
              ((e && e.message) || e));
    parsed = null;
  }
  if (!parsed || !parsed.ok) {
    log.debug('Leaving certifySigningRequest(). The request was refused.');
    return errorCodes.mark({ ok: false,
             errors: ['The certificate request was refused: ' +
                      ((parsed && (parsed.why ||
                                   (parsed.errors || []).join(' '))) ||
                       'it could not be read.')] },
             (parsed && errorCodes.codeOf(parsed)) || 'STS-PKI-0278');
  }
  if (CSR_SIGNING_KEY_ALGS.indexOf(String(parsed.keyAlg)) < 0) {
    log.debug('Leaving certifySigningRequest(). Key ' + parsed.keyAlg +
              ' refused.');
    return errorCodes.mark({ ok: false,
             errors: ['The request carries a ' + parsed.keyAlg + ' key. An ' +
                      'RFC 7523 key certified from a request is EC P-256 ' +
                      '(ES256, preferred) or RSA of 2048 bits or more — ' +
                      CSR_SIGNING_KEY_ALGS.join(', ') + '.'] },
                           'STS-PKI-0281');
  }
  const identifier = String(options.identifier || '');
  const issued = await issueSigningKeyPair(realmId, {
    identifier: identifier,
    purpose: 'jwt',
    subjectKind: 'person',
    serviceAccount: options.serviceAccount,
    commonName: String(options.commonName || '') || identifier,
    keyAlg: parsed.keyAlg,
    publicKeyPem: parsed.publicKeyPem,
    days: options.days
  });
  if (!issued.ok) {
    log.debug('Leaving certifySigningRequest(). Not issued.');
    return issued;
  }
  issued.issued.source = 'issued-from-csr';
  issued.issued.privateKeyPem = '';
  log.info('pki: the ' + parsed.keyAlg + ' key in a certificate request ' +
           'from "' + identifier + '" was certified for RFC 7523 as ' +
           issued.issued.subjectUri + ', serial ' + issued.issued.serialHex +
           '. Its private key was never here.');
  log.debug('Leaving certifySigningRequest(). kid=' + issued.issued.kid);
  return issued;
}

// ===========================================================================
// RFC 5280 SECTION 6.1, ONCE: THE RULES EVERY PATH HERE IS HELD TO
// (#201, 2026-09-24).
//
// **UNTIL THIS DATE THERE WERE THREE SETS OF RULES AND NONE OF THEM WAS
// WHOLE.** `authorityProblem()` below held a path to cA, keyCertSign and
// pathLenConstraint and to nothing else — so `verifyLeaf()`,
// `verifySignerChain()` and `registerCertificate()` accepted a path through a
// CA whose nameConstraints EXCLUDED the leaf, and a certificate carrying a
// critical extension nothing here implements. `verifyPathToAnchors()` refused
// both, but refused EVERY path through a nameConstraints CA, built its path
// greedily (the first issuer whose NAME matched, never the next one), and
// counted self-issued certificates against a pathLenConstraint that RFC 5280
// section 6.1.4(l) says they do not count against. C2SP x509-limbo, driven
// through all of them by `tests/x509_limbo.js`, is what found each of those.
//
// So the certificate FACTS are read once (`pathFactsOf()`), and one function
// (`pathRuleProblem()`) answers, for a path leaf first and anchor last, every
// section 6.1 question that is not a signature or a clock:
//
//   * every certificate: parses; no extension twice (4.2); no critical
//     extension this module does not implement (4.2), unless the caller
//     names it; a subjectAltName that parses and is critical when the
//     subject is empty (4.2.1.6); an ML-DSA key whose keyUsage names only
//     what RFC 9881 section 5 permits;
//   * every certificate above the leaf: cA=TRUE (6.1.4(k)), keyCertSign where
//     a keyUsage is present (6.1.4(n)), a pathLenConstraint not exceeded by
//     the NON-SELF-ISSUED certificates below it (6.1.4(l), (m)), a non-empty
//     subject (4.1.2.6);
//   * the leaf: keyCertSign only on a CA (4.2.1.9), nameConstraints only on a
//     CA (4.2.1.10);
//   * NAME CONSTRAINTS (4.2.1.10, 6.1.3(b), (c), 6.1.4(g)), for dNSName,
//     rfc822Name, uniformResourceIdentifier, iPAddress and directoryName —
//     every name of every certificate below a constraining CA, the leaf
//     always and a self-issued intermediate never, against each CA's
//     permitted and excluded subtrees. A constraint in a form this module
//     does not evaluate (otherName, x400Address, ediPartyName, registeredID,
//     or a subtree with a minimum or maximum) refuses a certificate that
//     carries a name of that form, which is what 4.2.1.10 requires of an
//     application that cannot process it. A malformed extension is refused.
//   * CERTIFICATE POLICIES (6.1.3(d)-(f), 6.1.4(a)-(j), 6.1.5), whole: the
//     valid_policy_tree, explicit_policy, inhibit_anyPolicy and
//     policy_mapping, with certificatePolicies, policyMappings,
//     policyConstraints and inhibitAnyPolicy read and so understood when
//     critical (`pathPolicyOutcome()`; NIST PKITS section 4.8-4.12 holds it).
//
// What it does NOT answer is argued where it is not: a signature and the
// issuer-to-subject link are the path BUILDER's (a path is only ever made of
// certificates that verified each other); the clock is `pathValidityProblem()`;
// revocation is `revocation_status.js`'s; the purpose of the leaf
// (extKeyUsage, a digitalSignature bit) is each CALLER's, because an
// attestation EK and a JWS signing key are asked different things.
//
// Everything here is SYNCHRONOUS, pkijs and asn1js only, so a synchronous door
// (`verifyIssuedDirectly()`) asks the same rules as the asynchronous ones.
// ===========================================================================

const PATH_EXTENSION_OIDS = {
  subjectKeyIdentifier: '2.5.29.14',
  keyUsage: '2.5.29.15',
  subjectAltName: '2.5.29.17',
  basicConstraints: '2.5.29.19',
  nameConstraints: '2.5.29.30',
  authorityKeyIdentifier: '2.5.29.35',
  extKeyUsage: '2.5.29.37',
  // RFC 5280 section 6.1's policy processing (#201): read, and so understood
  // when critical.
  certificatePolicies: '2.5.29.32',
  policyMappings: '2.5.29.33',
  policyConstraints: '2.5.29.36',
  inhibitAnyPolicy: '2.5.29.54'
};
const ANY_POLICY = '2.5.29.32.0';
// The most nodes one path's valid_policy_tree may hold. A tree grows with
// the product of the policies and mappings along the path, and an unbounded
// one is a denial of service (CVE-2023-0464 in OpenSSL); a path past it is
// refused rather than evaluated.
const PATH_MAX_POLICY_NODES = CommonProperties.PATH_MAX_POLICY_NODES;
// Every extension this module reads and so may accept marked critical. The
// purpose extensions (keyUsage, extKeyUsage) are the caller's to ask about,
// and understanding them is what lets a caller ask.
// One list (#1360): `crypto.js`'s field checks read the same one.
const PATH_UNDERSTOOD_CRITICAL = stsCrypto.CERTIFICATE_UNDERSTOOD_CRITICAL;
const PATH_KEY_USAGE_BITS = stsCrypto.KEY_USAGE_BITS;
const PATH_EMAIL_ADDRESS_OID = '1.2.840.113549.1.9.1';
// RFC 9881 section 2's three ML-DSA parameter sets, and section 5's rule for
// the keyUsage a certificate carrying one of them may state.
const PATH_ML_DSA_OIDS = ['2.16.840.1.101.3.4.3.17',
                          '2.16.840.1.101.3.4.3.18',
                          '2.16.840.1.101.3.4.3.19'];
const PATH_ML_DSA_USAGES = ['digitalSignature', 'nonRepudiation',
                            'keyCertSign', 'cRLSign'];
// Signature algorithms whose hash is broken, by the OID a certificate's
// signatureAlgorithm names: MD2 and MD5 are refused on every path; SHA-1 on
// every path but this service's own hierarchy in development, where
// `pki.signatureAlgorithm` `sha1-*` may have built it (#181) —
// `opts.allowSha1`, which only `verifyLeaf()` passes. RSASSA-PSS names its
// hash in its parameters, SHA-1 when they name none (RFC 4055 section 3.1).
const PATH_MD_SIGNATURES = ['1.2.840.113549.1.1.2', '1.2.840.113549.1.1.4'];
const PATH_SHA1_SIGNATURES = ['1.2.840.113549.1.1.5', '1.3.14.3.2.29',
                              '1.2.840.10045.4.1', '1.2.840.10040.4.3'];
const PATH_RSASSA_PSS = '1.2.840.113549.1.1.10';
const PATH_SHA1 = '1.3.14.3.2.26';
const PATH_EC_PUBLIC_KEY = '1.2.840.10045.2.1';
// GeneralName's CHOICE tags (RFC 5280 section 4.2.1.6), and the forms this
// module evaluates a name constraint in.
const GENERAL_NAME_FORMS = { 0: 'otherName', 1: 'email', 2: 'dns',
                             3: 'x400Address', 4: 'dn', 5: 'ediPartyName',
                             6: 'uri', 7: 'ip', 8: 'registeredID' };
const PATH_EVALUATED_FORMS = ['email', 'dns', 'uri', 'ip', 'dn'];
// THE BUILDER'S BOUNDS. A path is at most this many certificates, and one
// build checks at most this many signatures — Go's
// `maxChainSignatureChecks` is 100; this is higher because a failed rule
// check makes the builder try the next path rather than stop. x509-limbo's
// `pathological::` cases are what these are held to.
const PATH_MAX_LENGTH = CommonProperties.PATH_MAX_LENGTH;
const PATH_MAX_SIGNATURES = CommonProperties.PATH_MAX_SIGNATURES;
// And the name-constraint work one path may cost: names times subtrees,
// summed over every constraining CA. OpenSSL's NAME_CHECK_MAX is the same
// 2^20; a path past it is refused rather than evaluated, because what it
// buys an attacker is CPU (x509-limbo `pathological::nc-dos-*`).
const PATH_MAX_NAME_CHECKS = CommonProperties.PATH_MAX_NAME_CHECKS;

// One DER value from bytes, refusing trailing bytes: an extension value that
// is one value followed by something else is not the value it claims to be.
function derValueOf(bytes) {
  log.debug("Entering derValueOf().");
  const view = new Uint8Array(bytes);
  const parsed = asn1js.fromBER(view);
  if (parsed.offset === -1 || parsed.offset !== view.byteLength) {
    log.debug("Leaving derValueOf(). Not one DER value.");
    throw new Error('not one DER value' +
                    (parsed.result && parsed.result.error
                      ? ' (' + parsed.result.error + ')' : ''));
  }
  log.debug("Leaving derValueOf().");
  return parsed.result;
}

// The bytes of a primitive value as ASCII, or null when any byte is not
// (an IA5String is seven-bit).
function asciiOf(node) {
  log.debug("Entering asciiOf().");
  const bytes = Buffer.from(node.valueBlock.valueHexView || []);
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] > 0x7e || bytes[i] < 0x20) {
      log.debug("Leaving asciiOf(). Not printable ASCII.");
      return null;
    }
  }
  log.debug("Leaving asciiOf().");
  return bytes.toString('latin1');
}

// A Name as a list of RDNs, each the sorted `oid=value` of its attributes
// with a string value compared as RFC 5280 section 7.1 asks — case folded,
// leading and trailing space removed, internal space collapsed — and any
// other value by its DER. Two names are the same name when these lists are
// equal; a directoryName constraint is a PREFIX of this list. The reading is
// `common/crypto.js`'s `certificateNameRdns()` since #1242, so the client
// truststore's same-subject question and these path rules read a name one
// way; it was this function's body until then.
function rdnsOfName(node) {
  log.debug("Entering rdnsOfName().");
  const out = stsCrypto.certificateNameRdns(node);
  log.debug("Leaving rdnsOfName(). " + out.length + " RDN(s).");
  return out;
}

// The e-mail addresses a subject carries in the PKCS #9 emailAddress
// attribute, which section 6.1.3(b) holds to rfc822Name constraints.
function subjectEmailsOf(node) {
  log.debug("Entering subjectEmailsOf().");
  const out = [];
  node.valueBlock.value.forEach(function (set) {
    (set.valueBlock.value || []).forEach(function (atv) {
      const parts = atv.valueBlock.value;
      if (parts[0].getValue() === PATH_EMAIL_ADDRESS_OID &&
          parts[1] instanceof asn1js.BaseStringBlock) {
        out.push(String(parts[1].getValue()));
      }
    });
  });
  log.debug("Leaving subjectEmailsOf(). " + out.length + ".");
  return out;
}

// One GeneralName: `{ form, value }` — a string for email, dns and uri (null
// when not ASCII, which no name in those forms may be), the bytes for ip,
// the RDN list for dn, and nothing for a form this module does not evaluate.
function generalNameOf(node) {
  log.debug("Entering generalNameOf().");
  if (node.idBlock.tagClass !== 3) {
    log.debug("Leaving generalNameOf(). Untagged.");
    throw new Error('a GeneralName is not context-tagged');
  }
  const form = GENERAL_NAME_FORMS[node.idBlock.tagNumber];
  if (!form) {
    log.debug("Leaving generalNameOf(). Unknown tag.");
    throw new Error('a GeneralName has tag ' + node.idBlock.tagNumber);
  }
  let value = null;
  switch (form) {
    case 'email':
    case 'dns':
    case 'uri':
      if (node.idBlock.isConstructed) {
        throw new Error('a ' + form + ' GeneralName is constructed');
      }
      value = asciiOf(node);
      break;
    case 'ip':
      if (node.idBlock.isConstructed) {
        throw new Error('an iPAddress GeneralName is constructed');
      }
      value = Buffer.from(node.valueBlock.valueHexView || []);
      break;
    case 'dn': {
      const inner = node.valueBlock && node.valueBlock.value;
      if (!inner || inner.length !== 1) {
        throw new Error('a directoryName holds no single Name');
      }
      value = rdnsOfName(inner[0]);
      break;
    }
  }
  log.debug("Leaving generalNameOf(). " + form);
  return { form: form, value: value };
}

// GeneralNames ::= SEQUENCE SIZE (1..MAX) OF GeneralName.
function generalNamesOf(bytes) {
  log.debug("Entering generalNamesOf().");
  const node = derValueOf(bytes);
  if (!(node instanceof asn1js.Sequence) || !node.valueBlock.value.length) {
    log.debug("Leaving generalNamesOf(). Not a non-empty SEQUENCE.");
    throw new Error('GeneralNames is not a non-empty SEQUENCE');
  }
  const out = node.valueBlock.value.map(generalNameOf);
  log.debug("Leaving generalNamesOf(). " + out.length + ".");
  return out;
}

// NameConstraints (section 4.2.1.10): `{ permitted, excluded }`, each a list
// of `{ form, value, bounded }` or null when absent. `bounded` is a subtree
// with a minimum other than 0 or any maximum, which this profile says a CA
// MUST NOT use and which is therefore not evaluated.
function nameConstraintsOf(bytes) {
  log.debug("Entering nameConstraintsOf().");
  const node = derValueOf(bytes);
  if (!(node instanceof asn1js.Sequence)) {
    throw new Error('NameConstraints is not a SEQUENCE');
  }
  const out = { permitted: null, excluded: null };
  node.valueBlock.value.forEach(function (part) {
    const tag = part.idBlock.tagNumber;
    if (part.idBlock.tagClass !== 3 || (tag !== 0 && tag !== 1) ||
        !part.idBlock.isConstructed) {
      throw new Error('NameConstraints holds something other than ' +
                      'permittedSubtrees [0] and excludedSubtrees [1]');
    }
    const key = tag === 0 ? 'permitted' : 'excluded';
    if (out[key]) {
      throw new Error('NameConstraints names ' + key + 'Subtrees twice');
    }
    const subtrees = /** @type {any} */ (part.valueBlock).value || [];
    if (!subtrees.length) {
      // GeneralSubtrees ::= SEQUENCE SIZE (1..MAX): an empty one is not DER
      // this ASN.1 can produce.
      throw new Error(key + 'Subtrees is an empty sequence');
    }
    out[key] = subtrees.map(function (subtree) {
      if (!(subtree instanceof asn1js.Sequence) ||
          !subtree.valueBlock.value.length) {
        throw new Error('a GeneralSubtree is not a SEQUENCE');
      }
      const fields = subtree.valueBlock.value;
      const base = generalNameOf(fields[0]);
      let bounded = false;
      fields.slice(1).forEach(function (field) {
        const which = field.idBlock.tagNumber;
        const bytesOf = Buffer.from(
          /** @type {any} */ (field.valueBlock).valueHexView || []);
        if (which === 0 && bytesOf.length === 1 && bytesOf[0] === 0) {
          return;
        }
        bounded = true;
      });
      return { form: base.form, value: base.value, bounded: bounded };
    });
  });
  if (!out.permitted && !out.excluded) {
    // "Conforming CAs ... MUST NOT issue certificates where name constraints
    // is an empty sequence" — at least one of the two MUST be present.
    throw new Error('NameConstraints has neither permittedSubtrees nor ' +
                    'excludedSubtrees');
  }
  log.debug("Leaving nameConstraintsOf().");
  return out;
}

// A host name in RFC 1034 section 3.5's preferred syntax as RFC 1123 section
// 2.1 relaxed it: letters, digits and hyphens, no label empty, longer than
// 63 or starting or ending with a hyphen. `wildcard` allows a whole `*` as
// the first label, which is how a certificate names every host one level
// down; nothing else may hold a `*`.
function hostNameValid(name, wildcard) {
  log.debug("Entering hostNameValid().");
  if (!name || name.length > 253) {
    log.debug("Leaving hostNameValid(). Empty or too long.");
    return false;
  }
  const labels = name.split('.');
  const ok = labels.every(function (label, at) {
    if (wildcard && at === 0 && label === '*' && labels.length > 1) {
      return true;
    }
    return /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i.test(label);
  });
  log.debug("Leaving hostNameValid(). " + ok);
  return ok;
}

// An iPAddress constraint: an address and a mask of the same family whose
// bits are ones and then zeros (section 4.2.1.10).
function ipConstraintValid(bytes) {
  log.debug("Entering ipConstraintValid().");
  if (bytes.length !== 8 && bytes.length !== 32) {
    log.debug("Leaving ipConstraintValid(). Wrong length.");
    return false;
  }
  const mask = bytes.subarray(bytes.length / 2);
  let zero = false;
  for (let i = 0; i < mask.length; i++) {
    for (let bit = 7; bit >= 0; bit--) {
      const one = (mask[i] >> bit) & 1;
      if (one && zero) {
        log.debug("Leaving ipConstraintValid(). A non-contiguous mask.");
        return false;
      }
      if (!one) {
        zero = true;
      }
    }
  }
  log.debug("Leaving ipConstraintValid().");
  return true;
}

// Whether a constraint's own base is well formed for its form. A malformed
// one refuses the path: what it was meant to limit cannot be known.
// `pathRuleProblem()` asks it of every subtree of every certificate that
// carries nameConstraints (#2744).
function constraintBaseProblem(subtree) {
  log.debug("Entering constraintBaseProblem(). " + subtree.form);
  const v = subtree.value;
  let problem = '';
  switch (subtree.form) {
    case 'dns':
      // An empty dNSName constraint is the whole namespace; a leading period
      // is URI syntax, not dNSName (section 4.2.1.10), and a `*` is never a
      // constraint.
      if (v === null || (v !== '' && !hostNameValid(v, false))) {
        problem = 'the dNSName constraint "' + v + '" is not a host name';
      }
      break;
    case 'email': {
      const at = v === null ? -1 : v.indexOf('@');
      // An empty one is every mailbox, as an empty dNSName is every host.
      if (v === null) {
        problem = 'an rfc822Name constraint is not ASCII';
      } else if (at >= 0) {
        if (at === 0 || v.indexOf('@', at + 1) >= 0 ||
            !hostNameValid(v.slice(at + 1), false)) {
          problem = 'the rfc822Name constraint "' + v + '" is not a mailbox';
        }
      } else if (v !== '' && !hostNameValid(v.replace(/^\./, ''), false)) {
        problem = 'the rfc822Name constraint "' + v + '" is not a host or ' +
                  'domain';
      }
      break;
    }
    case 'uri':
      // An empty one is every host; a URI that names none is still refused
      // (`constrainedNameProblem()`).
      if (v === null ||
          (v !== '' && !hostNameValid(v.replace(/^\./, ''), false))) {
        problem = 'the URI constraint "' + v + '" is not a host or domain';
      }
      break;
    case 'ip':
      if (!ipConstraintValid(v)) {
        problem = 'an iPAddress constraint is not an address and a ' +
                  'contiguous mask of one family';
      }
      break;
  }
  log.debug("Leaving constraintBaseProblem().");
  return problem;
}

// The host a URI names, or '' when it names none this module may compare —
// an IP literal, or no authority at all (section 4.2.1.10: a URI constraint
// "applies to the host part of the name").
function uriHostOf(uri) {
  log.debug("Entering uriHostOf().");
  let host = '';
  try {
    host = new URL(uri).hostname.toLowerCase();
  } catch (e) {
    log.debug("Caught in uriHostOf(): " + ((e && e.message) || e));
    host = '';
  }
  if (!hostNameValid(host, false)) {
    host = '';
  }
  log.debug("Leaving uriHostOf(). " + (host || 'none'));
  return host;
}

// Does `name` (one of a certificate's names) fall inside `subtree`? Both of
// the same form; a name malformed for its form is inside nothing and, where
// it is constrained, refused by the caller.
function nameWithinSubtree(name, subtree) {
  log.debug("Entering nameWithinSubtree(). " + name.form);
  const c = subtree.value;
  let inside = false;
  switch (name.form) {
    case 'dns': {
      const n = String(name.value).toLowerCase().replace(/^\*\./, '');
      const base = String(c).toLowerCase();
      inside = base === '' || n === base || n.endsWith('.' + base);
      break;
    }
    case 'email': {
      const at = name.value.lastIndexOf('@');
      const host = name.value.slice(at + 1).toLowerCase();
      if (c === '') {
        inside = true;
      } else if (c.indexOf('@') >= 0) {
        const cat = c.lastIndexOf('@');
        inside = name.value.slice(0, at) === c.slice(0, cat) &&
                 host === c.slice(cat + 1).toLowerCase();
      } else if (c.charAt(0) === '.') {
        inside = host.endsWith(c.toLowerCase());
      } else {
        inside = host === c.toLowerCase();
      }
      break;
    }
    case 'uri': {
      const host = uriHostOf(name.value);
      const base = String(c).toLowerCase();
      inside = !!host && (base === '' || (base.charAt(0) === '.'
        ? host.endsWith(base) : host === base));
      break;
    }
    case 'ip': {
      const half = c.length / 2;
      if (name.value.length === half) {
        inside = true;
        for (let i = 0; i < half; i++) {
          if ((name.value[i] & c[half + i]) !== (c[i] & c[half + i])) {
            inside = false;
          }
        }
      }
      break;
    }
    case 'dn':
      inside = c.length <= name.value.length && c.every(function (rdn, at) {
        return name.value[at] === rdn;
      });
      break;
  }
  log.debug("Leaving nameWithinSubtree(). " + inside);
  return inside;
}

// Whether one of a certificate's names is well formed for its form — asked
// only of a name some CA above it constrains.
function constrainedNameProblem(name) {
  log.debug("Entering constrainedNameProblem(). " + name.form);
  let problem = '';
  if (name.form === 'dns' && (name.value === null ||
                              !hostNameValid(name.value, true))) {
    problem = 'the dNSName "' + name.value + '" is not a host name';
  } else if (name.form === 'email') {
    const at = name.value === null ? -1 : name.value.lastIndexOf('@');
    if (at <= 0 || name.value.indexOf('@') !== at ||
        !hostNameValid(name.value.slice(at + 1), false)) {
      problem = 'the rfc822Name "' + name.value + '" is not a mailbox';
    }
  } else if (name.form === 'uri' && (name.value === null ||
                                     !uriHostOf(name.value))) {
    problem = 'the URI "' + name.value + '" names no host a constraint ' +
              'can be applied to';
  } else if (name.form === 'ip' && name.value.length !== 4 &&
             name.value.length !== 16) {
    problem = 'an iPAddress is neither four nor sixteen bytes';
  }
  log.debug("Leaving constrainedNameProblem().");
  return problem;
}

// The DER a pkijs Name was decoded from, or its re-encoding where pkijs kept
// none (a name built rather than read).
function nameBytesOf(name) {
  log.debug("Entering nameBytesOf().");
  const kept = name && name.valueBeforeDecode;
  const bytes = kept && kept.byteLength ? new Uint8Array(kept)
    : new Uint8Array(name.toSchema().toBER(false));
  log.debug("Leaving nameBytesOf().");
  return bytes;
}

// ---------------------------------------------------------------------------
// THE FACTS OF ONE CERTIFICATE, read once and kept on the entry
// (`certificateFromDer()`'s shape, or anything with `der`). `problem` is set
// when the certificate cannot be held to the rules at all — it does not
// parse, it repeats an extension, or an extension this module reads is
// malformed — and every rule question then refuses it.
// ---------------------------------------------------------------------------
/**
 * Reads the facts of one certificate once and keeps them on the entry.
 *
 * `problem` is set on the facts when the certificate cannot be held to the
 * rules at all (it does not parse, repeats an extension, or carries a
 * malformed extension this module reads).
 * @param one - an entry with `der`, as `certificateFromDer()` makes it
 * @returns the certificate's path facts
 */
// RSASSA-PSS's hash by OID, the part of the algorithm its own OID does not name.
const PATH_PSS_HASHES = {
  '1.3.14.3.2.26': 'sha1',
  '2.16.840.1.101.3.4.2.1': 'sha256',
  '2.16.840.1.101.3.4.2.2': 'sha384',
  '2.16.840.1.101.3.4.2.3': 'sha512'
};

function pathFactsOf(one) {
  log.debug("Entering pathFactsOf().");
  if (one.pathFacts) {
    log.debug("Leaving pathFactsOf(). Already read.");
    return one.pathFacts;
  }
  const facts = { problem: '', extensions: [], critical: [], ca: false,
                  hasBasicConstraints: false, pathLen: null,
                  keyUsage: null, ekus: null, names: [], subjectRdns: [],
                  issuerRdns: [], nameConstraints: null, sanCritical: false,
                  hasSan: false, selfIssued: false, spkiOid: '',
                  keyIdentifier: '', authorityKeyIdentifier: '',
                  notBefore: 0, notAfter: 0, pk: null, commonNames: [],
                  weakSignature: '', policies: null, policyMappings: null,
                  requireExplicitPolicy: null, inhibitPolicyMapping: null,
                  inhibitAnyPolicy: null };
  try {
    const pk = pkijs.Certificate.fromBER(new Uint8Array(one.der));
    facts.pk = pk;
    // The names AS ENCODED: pkijs re-encodes an empty subject as a
    // SEQUENCE holding an empty SET, which is not what was signed.
    const subjectNode = derValueOf(nameBytesOf(pk.subject));
    facts.subjectRdns = rdnsOfName(subjectNode);
    facts.issuerRdns = rdnsOfName(derValueOf(nameBytesOf(pk.issuer)));
    facts.selfIssued = facts.subjectRdns.join(',') ===
                       facts.issuerRdns.join(',');
    subjectEmailsOf(subjectNode)
      .forEach(function (address) {
        facts.names.push({ form: 'email', value: address, fromSubject: true });
      });
    if (facts.subjectRdns.length) {
      facts.names.push({ form: 'dn', value: facts.subjectRdns,
                         fromSubject: true });
    }
    (pk.subject.typesAndValues || []).forEach(function (atv) {
      if (atv.type === '2.5.4.3' && atv.value &&
          typeof atv.value.valueBlock.value === 'string') {
        facts.commonNames.push(atv.value.valueBlock.value);
      }
    });
    facts.spkiOid = pk.subjectPublicKeyInfo.algorithm.algorithmId;
    // An EC key's parameters MUST be a named curve (RFC 5480 section 2.1.1:
    // implicitCurve and specifiedCurve MUST NOT be used): a curve spelled
    // out in the certificate is whatever curve its issuer wrote down.
    if (facts.spkiOid === PATH_EC_PUBLIC_KEY &&
        !(pk.subjectPublicKeyInfo.algorithm.algorithmParams instanceof
          asn1js.ObjectIdentifier)) {
      throw new Error('its EC key names no named curve (RFC 5480 section ' +
                      '2.1.1 forbids specifiedCurve and implicitCurve)');
    }
    const signedWith = pk.signatureAlgorithm.algorithmId;
    facts.signatureOid = signedWith;
    if (PATH_MD_SIGNATURES.indexOf(signedWith) >= 0) {
      facts.weakSignature = 'md';
    } else if (PATH_SHA1_SIGNATURES.indexOf(signedWith) >= 0) {
      facts.weakSignature = 'sha1';
    } else if (signedWith === PATH_RSASSA_PSS) {
      let hash = PATH_SHA1;
      try {
        const params = new pkijs.RSASSAPSSParams({
          schema: pk.signatureAlgorithm.algorithmParams });
        hash = params.hashAlgorithm.algorithmId;
      } catch (e) {
        log.debug("Caught in pathFactsOf(): " + ((e && e.message) || e));
        hash = PATH_SHA1;
      }
      facts.weakSignature = hash === PATH_SHA1 ? 'sha1' : '';
      facts.signatureHash = PATH_PSS_HASHES[hash] || '';
    }
    facts.notBefore = pk.notBefore.value.getTime();
    facts.notAfter = pk.notAfter.value.getTime();
    const seen = {};
    (pk.extensions || []).forEach(function (ext) {
      const oid = ext.extnID;
      if (seen[oid]) {
        throw new Error('the extension ' + oid + ' appears twice (RFC 5280 ' +
                        'section 4.2)');
      }
      seen[oid] = true;
      facts.extensions.push(oid);
      if (ext.critical) {
        facts.critical.push(oid);
      }
      const bytes = Buffer.from(ext.extnValue.valueBlock.valueHexView);
      if (oid === PATH_EXTENSION_OIDS.basicConstraints) {
        const node = derValueOf(bytes);
        if (!(node instanceof asn1js.Sequence)) {
          throw new Error('basicConstraints is not a SEQUENCE');
        }
        facts.hasBasicConstraints = true;
        node.valueBlock.value.forEach(function (field) {
          if (field instanceof asn1js.Boolean) {
            facts.ca = !!field.getValue();
          } else if (field instanceof asn1js.Integer) {
            facts.pathLen = field.valueBlock.valueDec;
          } else {
            throw new Error('basicConstraints holds an unexpected field');
          }
        });
      } else if (oid === PATH_EXTENSION_OIDS.keyUsage) {
        const node = derValueOf(bytes);
        if (!(node instanceof asn1js.BitString)) {
          throw new Error('keyUsage is not a BIT STRING');
        }
        const raw = Buffer.from(node.valueBlock.valueHexView || []);
        facts.keyUsage = PATH_KEY_USAGE_BITS.filter(function (name, bit) {
          return raw.length > (bit >> 3) &&
                 ((raw[bit >> 3] >> (7 - (bit & 7))) & 1) === 1;
        });
      } else if (oid === PATH_EXTENSION_OIDS.extKeyUsage) {
        const node = derValueOf(bytes);
        if (!(node instanceof asn1js.Sequence) ||
            !node.valueBlock.value.length) {
          throw new Error('extKeyUsage is not a non-empty SEQUENCE');
        }
        facts.ekus = node.valueBlock.value.map(function (purpose) {
          if (!(purpose instanceof asn1js.ObjectIdentifier)) {
            throw new Error('extKeyUsage holds something not a purpose');
          }
          return purpose.getValue();
        });
      } else if (oid === PATH_EXTENSION_OIDS.subjectAltName) {
        facts.hasSan = true;
        facts.sanCritical = !!ext.critical;
        generalNamesOf(bytes).forEach(function (name) {
          facts.names.push(name);
        });
      } else if (oid === PATH_EXTENSION_OIDS.nameConstraints) {
        facts.nameConstraints = nameConstraintsOf(bytes);
      } else if (oid === PATH_EXTENSION_OIDS.certificatePolicies) {
        facts.policies = certificatePoliciesOf(bytes);
      } else if (oid === PATH_EXTENSION_OIDS.policyMappings) {
        facts.policyMappings = policyMappingsOf(bytes);
      } else if (oid === PATH_EXTENSION_OIDS.policyConstraints) {
        const pc = policyConstraintsOf(bytes);
        facts.requireExplicitPolicy = pc.requireExplicitPolicy;
        facts.inhibitPolicyMapping = pc.inhibitPolicyMapping;
      } else if (oid === PATH_EXTENSION_OIDS.inhibitAnyPolicy) {
        const node = derValueOf(bytes);
        if (!(node instanceof asn1js.Integer) ||
            node.valueBlock.isHexOnly || node.valueBlock.valueDec < 0) {
          throw new Error('inhibitAnyPolicy is not a SkipCerts INTEGER');
        }
        facts.inhibitAnyPolicy = node.valueBlock.valueDec;
      } else if (oid === PATH_EXTENSION_OIDS.subjectKeyIdentifier) {
        const node = derValueOf(bytes);
        facts.keyIdentifier = node instanceof asn1js.OctetString
          ? Buffer.from(node.valueBlock.valueHexView).toString('hex') : '';
      } else if (oid === PATH_EXTENSION_OIDS.authorityKeyIdentifier) {
        const node = derValueOf(bytes);
        const id = node instanceof asn1js.Sequence
          ? node.valueBlock.value.filter(function (field) {
            return field.idBlock.tagClass === 3 &&
                   field.idBlock.tagNumber === 0;
          })[0] : null;
        facts.authorityKeyIdentifier = id
          ? Buffer.from(/** @type {any} */ (id.valueBlock).valueHexView ||
                        []).toString('hex') : '';
      }
    });
  } catch (e) {
    log.debug("Caught in pathFactsOf(): " + ((e && e.message) || e));
    facts.problem = 'it cannot be held to RFC 5280: ' +
                    ((e && e.message) || e);
  }
  one.pathFacts = facts;
  log.debug("Leaving pathFactsOf()." + (facts.problem ? ' Unusable.' : ''));
  return facts;
}

// The certificate's subject for a sentence.
function pathSubjectOf(one) {
  log.debug("Entering pathSubjectOf().");
  let text = '';
  try {
    text = oneLineName(stsCrypto.parseCertificate(one.der).subject);
  } catch (e) {
    log.debug("Caught in pathSubjectOf(): " + ((e && e.message) || e));
    text = '';
  }
  log.debug("Leaving pathSubjectOf().");
  return text || 'the certificate with an empty subject';
}

// Does a wildcard dNSName reach into `subtree`? `*.example.com` names every
// host one label below example.com, so an excluded `bar.example.com` is
// inside what it can be presented for even though the name itself is not
// inside the subtree. Refused, as CVE-2025-61727's fix refuses it: neither
// RFC 5280 nor RFC 9525 says how a constraint meets a wildcard, and the
// defensive reading is the one that cannot be used to escape an exclusion.
function wildcardReaches(name, subtree) {
  log.debug("Entering wildcardReaches().");
  const n = String(name.value || '').toLowerCase();
  const base = String(subtree.value || '').toLowerCase();
  const reaches = n.indexOf('*.') === 0 &&
                  base.endsWith('.' + n.slice(2));
  log.debug("Leaving wildcardReaches(). " + reaches);
  return reaches;
}

// The first name of `below` that the constraints of `ca` refuse, as a
// sentence, or ''. `isLeaf` adds the leaf's common names that are host names
// as dNSNames when it carries no subjectAltName at all — the only case in
// which a TLS client still matches on the CN (RFC 6125 section 6.4.4), and
// so a name a dNSName constraint has to reach; OpenSSL constrains it too.
// `budget.checks` counts names times subtrees across the path.
function constraintProblem(ca, below, isLeaf, budget) {
  log.debug("Entering constraintProblem().");
  const nc = pathFactsOf(ca).nameConstraints;
  const facts = pathFactsOf(below);
  let names = facts.names;
  if (isLeaf && !facts.hasSan) {
    names = names.concat(facts.commonNames.filter(function (cn) {
      return hostNameValid(cn, true);
    }).map(function (cn) {
      return { form: 'dns', value: cn, fromCommonName: true };
    }));
  }
  budget.checks += names.length *
    ((nc.permitted || []).length + (nc.excluded || []).length);
  if (budget.checks > PATH_MAX_NAME_CHECKS) {
    log.debug("Leaving constraintProblem(). Too much work.");
    return 'it and the CAs above it carry more names and name constraints ' +
           'between them than this service will compare (' +
           PATH_MAX_NAME_CHECKS + ' comparisons)';
  }
  for (let n = 0; n < names.length; n++) {
    const name = names[n];
    const permitted = (nc.permitted || []).filter(function (subtree) {
      return subtree.form === name.form;
    });
    const excluded = (nc.excluded || []).filter(function (subtree) {
      return subtree.form === name.form;
    });
    if (!permitted.length && !excluded.length) {
      continue;
    }
    const unevaluated = permitted.concat(excluded).some(function (subtree) {
      return subtree.bounded ||
             PATH_EVALUATED_FORMS.indexOf(subtree.form) < 0;
    });
    if (unevaluated) {
      log.debug("Leaving constraintProblem(). A form not evaluated.");
      return 'it carries a ' + name.form + ' name and a CA above it ' +
             'constrains that form in a way this service does not evaluate ' +
             '(RFC 5280 section 4.2.1.10 then requires the certificate be ' +
             'refused)';
    }
    const malformed = constrainedNameProblem(name);
    if (malformed) {
      log.debug("Leaving constraintProblem(). A malformed name.");
      return malformed + ', and a CA above it constrains that form';
    }
    if (permitted.length && !permitted.some(function (subtree) {
      return nameWithinSubtree(name, subtree);
    })) {
      log.debug("Leaving constraintProblem(). Not permitted.");
      return 'its ' + name.form + ' name ' + describePathName(name) +
             ' is outside every permitted subtree of that form';
    }
    if (excluded.some(function (subtree) {
      return nameWithinSubtree(name, subtree) ||
             (name.form === 'dns' && wildcardReaches(name, subtree));
    })) {
      log.debug("Leaving constraintProblem(). Excluded.");
      return 'its ' + name.form + ' name ' + describePathName(name) +
             ' is inside an excluded subtree';
    }
  }
  log.debug("Leaving constraintProblem(). Within them.");
  return '';
}

// ---------------------------------------------------------------------------
// CERTIFICATE POLICIES (RFC 5280 sections 4.2.1.4-4.2.1.14 and 6.1, #201).
// ---------------------------------------------------------------------------

// certificatePolicies: the policy OIDs, in order. A policy named twice is
// refused (section 4.2.1.4: "MUST NOT appear more than once"); qualifiers
// are read as present and not interpreted — section 6.1 carries them and
// decides nothing on them.
function certificatePoliciesOf(bytes) {
  log.debug("Entering certificatePoliciesOf().");
  const node = derValueOf(bytes);
  if (!(node instanceof asn1js.Sequence) || !node.valueBlock.value.length) {
    throw new Error('certificatePolicies is not a non-empty SEQUENCE');
  }
  const out = [];
  node.valueBlock.value.forEach(function (info) {
    const parts = info instanceof asn1js.Sequence
      ? info.valueBlock.value : null;
    if (!parts || !parts.length || parts.length > 2 ||
        !(parts[0] instanceof asn1js.ObjectIdentifier)) {
      throw new Error('a PolicyInformation is not a policy and qualifiers');
    }
    const oid = parts[0].getValue();
    if (out.indexOf(oid) >= 0) {
      throw new Error('certificatePolicies names ' + oid + ' twice (RFC ' +
                      '5280 section 4.2.1.4)');
    }
    out.push(oid);
  });
  log.debug("Leaving certificatePoliciesOf(). " + out.length + ".");
  return out;
}

// policyMappings: `[{ issuer, subject }]`.
function policyMappingsOf(bytes) {
  log.debug("Entering policyMappingsOf().");
  const node = derValueOf(bytes);
  if (!(node instanceof asn1js.Sequence) || !node.valueBlock.value.length) {
    throw new Error('policyMappings is not a non-empty SEQUENCE');
  }
  const out = node.valueBlock.value.map(function (pair) {
    const parts = pair instanceof asn1js.Sequence ? pair.valueBlock.value
                                                  : null;
    if (!parts || parts.length !== 2 ||
        !(parts[0] instanceof asn1js.ObjectIdentifier) ||
        !(parts[1] instanceof asn1js.ObjectIdentifier)) {
      throw new Error('a policy mapping is not two policy OIDs');
    }
    return { issuer: parts[0].getValue(), subject: parts[1].getValue() };
  });
  log.debug("Leaving policyMappingsOf(). " + out.length + ".");
  return out;
}

// policyConstraints: `{ requireExplicitPolicy, inhibitPolicyMapping }`, each
// a SkipCerts or null. "Conforming CAs MUST NOT issue certificates where
// policy constraints is an empty sequence" (section 4.2.1.11).
function policyConstraintsOf(bytes) {
  log.debug("Entering policyConstraintsOf().");
  const node = derValueOf(bytes);
  if (!(node instanceof asn1js.Sequence) || !node.valueBlock.value.length) {
    throw new Error('policyConstraints is not a non-empty SEQUENCE');
  }
  const out = { requireExplicitPolicy: null, inhibitPolicyMapping: null };
  node.valueBlock.value.forEach(function (field) {
    const tag = field.idBlock.tagNumber;
    const raw = Buffer.from(
      /** @type {any} */ (field.valueBlock).valueHexView || []);
    if (field.idBlock.tagClass !== 3 || (tag !== 0 && tag !== 1) ||
        field.idBlock.isConstructed || !raw.length || raw.length > 4 ||
        (raw[0] & 0x80)) {
      throw new Error('policyConstraints holds something other than two ' +
                      'SkipCerts');
    }
    const key = tag === 0 ? 'requireExplicitPolicy' : 'inhibitPolicyMapping';
    if (out[key] !== null) {
      throw new Error('policyConstraints names ' + key + ' twice');
    }
    out[key] = raw.readUIntBE(0, raw.length);
  });
  log.debug("Leaving policyConstraintsOf().");
  return out;
}

// ---------------------------------------------------------------------------
// RFC 5280 SECTION 6.1's POLICY PROCESSING, WHOLE (#201).
//
// The valid_policy_tree, explicit_policy, inhibit_anyPolicy and
// policy_mapping, exactly as sections 6.1.2-6.1.5 define them, over `path`
// (leaf first, anchor last — the anchor is not processed, section 6.1:
// certificates 1..n run from the one the anchor issued down to the leaf).
// `opts` carries the four inputs a caller may set; none of this service's
// callers sets one, so the defaults — initial-policy-set {anyPolicy} and the
// three indicators clear — are what runs, and a path is refused only where
// its own certificates demand an explicit policy (requireExplicitPolicy)
// and the tree came out empty, or where a mapping names anyPolicy.
//
// Answers `{ ok, why, userConstrainedPolicySet, explicitPolicy }`. The
// qualifiers are carried by no node: nothing here reads them, and section
// 6.1 decides nothing on them.
// ---------------------------------------------------------------------------
/**
 * Runs RFC 5280 section 6.1's certificate policy processing over a path.
 *
 * With the defaults (initial-policy-set anyPolicy, the three indicators
 * clear) a path is refused only where its own certificates require an
 * explicit policy and the tree came out empty, or a mapping names anyPolicy.
 * @param path - the path, leaf first and anchor last (the anchor is not
 *   processed)
 * @param opts - the four section 6.1 inputs a caller may set
 * @returns `{ ok, why, userConstrainedPolicySet, explicitPolicy }`
 */
function pathPolicyOutcome(path, opts) {
  log.debug("Entering pathPolicyOutcome().");
  const options = opts || {};
  const n = path.length - 1;
  const initial = (options.initialPolicySet && options.initialPolicySet.length)
    ? options.initialPolicySet.slice(0) : [ANY_POLICY];
  if (n < 1) {
    log.debug("Leaving pathPolicyOutcome(). Nothing below the anchor.");
    return { ok: true, why: '', userConstrainedPolicySet: initial,
             explicitPolicy: false };
  }
  let explicitPolicy = options.initialExplicitPolicy ? 0 : n + 1;
  let inhibitAnyPolicy = options.initialInhibitAnyPolicy ? 0 : n + 1;
  let policyMapping = options.initialPolicyMappingInhibit ? 0 : n + 1;
  let count = 1;
  const nodeOf = function (policy, expected, parent) {
    log.debug("Entering nodeOf().");
    const node = { policy: policy, expected: expected.slice(0),
                   parent: parent, children: [],
                   depth: parent ? parent.depth + 1 : 0 };
    if (parent) {
      parent.children.push(node);
    }
    count++;
    log.debug("Leaving nodeOf().");
    return node;
  };
  let root = nodeOf(ANY_POLICY, [ANY_POLICY], null);
  const atDepth = function (depth) {
    log.debug("Entering atDepth().");
    const out = [];
    const walk = function (node) {
      if (node.depth === depth) {
        out.push(node);
        return;
      }
      node.children.forEach(walk);
    };
    if (root) {
      walk(root);
    }
    log.debug("Leaving atDepth().");
    return out;
  };
  const remove = function (node) {
    log.debug("Entering remove().");
    if (!node.parent) {
      root = null;
    } else {
      node.parent.children = node.parent.children.filter(function (one) {
        return one !== node;
      });
    }
    log.debug("Leaving remove().");
  };
  // Delete every node shallower than `depth` that has no children, until
  // none is left; the root going makes the tree NULL.
  const prune = function (depth) {
    log.debug("Entering prune().");
    for (let d = depth - 1; d >= 0 && root; d--) {
      atDepth(d).forEach(function (node) {
        if (!node.children.length) {
          remove(node);
        }
      });
    }
    log.debug("Leaving prune().");
  };
  const refuse = function (why) {
    log.debug("Entering refuse().");
    log.debug("Leaving refuse().");
    return { ok: false, why: why, userConstrainedPolicySet: [],
             explicitPolicy: true };
  };
  for (let i = 1; i <= n; i++) {
    const cert = path[n - i];
    const facts = pathFactsOf(cert);
    // (d) the certificate's policies.
    if (facts.policies && root) {
      const parents = atDepth(i - 1);
      facts.policies.forEach(function (policy) {
        if (policy === ANY_POLICY) {
          return;
        }
        let matched = false;
        parents.forEach(function (parent) {
          if (parent.expected.indexOf(policy) >= 0) {
            nodeOf(policy, [policy], parent);
            matched = true;
          }
        });
        if (!matched) {
          parents.filter(function (parent) {
            return parent.policy === ANY_POLICY;
          }).forEach(function (parent) {
            nodeOf(policy, [policy], parent);
          });
        }
      });
      if (facts.policies.indexOf(ANY_POLICY) >= 0 &&
          (inhibitAnyPolicy > 0 || (i < n && facts.selfIssued))) {
        parents.forEach(function (parent) {
          parent.expected.forEach(function (policy) {
            const has = parent.children.some(function (child) {
              return child.policy === policy;
            });
            if (!has) {
              nodeOf(policy, [policy], parent);
            }
          });
        });
      }
      prune(i);
      if (count > PATH_MAX_POLICY_NODES) {
        log.debug("Leaving pathPolicyOutcome(). Too many nodes.");
        return refuse('the certificate policies and mappings along the ' +
                      'path make more than ' + PATH_MAX_POLICY_NODES +
                      ' policy tree nodes');
      }
    } else {
      // (e) no certificatePolicies: the tree is NULL.
      root = null;
    }
    // (f)
    if (explicitPolicy <= 0 && !root) {
      log.debug("Leaving pathPolicyOutcome(). Explicit policy, no tree.");
      return refuse('"' + pathSubjectOf(cert) + '" leaves no acceptable ' +
                    'certificate policy and the path requires an explicit ' +
                    'one (RFC 5280 section 6.1.3(f))');
    }
    if (i === n) {
      break;
    }
    // Preparation for certificate i+1 (section 6.1.4).
    const mappings = facts.policyMappings || [];
    if (mappings.some(function (m) {
      return m.issuer === ANY_POLICY || m.subject === ANY_POLICY;
    })) {
      log.debug("Leaving pathPolicyOutcome(). anyPolicy mapped.");
      return refuse('"' + pathSubjectOf(cert) + '" maps anyPolicy, which ' +
                    'RFC 5280 section 6.1.4(a) refuses');
    }
    if (mappings.length && root) {
      const issuers = [];
      mappings.forEach(function (m) {
        if (issuers.indexOf(m.issuer) < 0) {
          issuers.push(m.issuer);
        }
      });
      issuers.forEach(function (issuerPolicy) {
        const mapped = mappings.filter(function (m) {
          return m.issuer === issuerPolicy;
        }).map(function (m) { return m.subject; })
          .filter(function (p, at, all) { return all.indexOf(p) === at; });
        const level = atDepth(i);
        const holders = level.filter(function (node) {
          return node.policy === issuerPolicy;
        });
        if (policyMapping > 0) {
          if (holders.length) {
            holders.forEach(function (node) {
              node.expected = mapped.slice(0);
            });
          } else {
            const any = level.filter(function (node) {
              return node.policy === ANY_POLICY;
            })[0];
            if (any && any.parent) {
              nodeOf(issuerPolicy, mapped, any.parent);
            }
          }
        } else {
          holders.forEach(remove);
          prune(i);
        }
      });
    }
    // (h) (i) (j)
    if (!facts.selfIssued) {
      explicitPolicy = explicitPolicy > 0 ? explicitPolicy - 1 : 0;
      policyMapping = policyMapping > 0 ? policyMapping - 1 : 0;
      inhibitAnyPolicy = inhibitAnyPolicy > 0 ? inhibitAnyPolicy - 1 : 0;
    }
    if (facts.requireExplicitPolicy !== null) {
      explicitPolicy = Math.min(explicitPolicy, facts.requireExplicitPolicy);
    }
    if (facts.inhibitPolicyMapping !== null) {
      policyMapping = Math.min(policyMapping, facts.inhibitPolicyMapping);
    }
    if (facts.inhibitAnyPolicy !== null) {
      inhibitAnyPolicy = Math.min(inhibitAnyPolicy, facts.inhibitAnyPolicy);
    }
  }
  // Wrap-up (section 6.1.5).
  const leafFacts = pathFactsOf(path[0]);
  if (explicitPolicy > 0) {
    explicitPolicy--;
  }
  if (leafFacts.requireExplicitPolicy === 0) {
    explicitPolicy = 0;
  }
  // (g) the intersection with the initial-policy-set.
  if (root && initial.indexOf(ANY_POLICY) < 0) {
    const boundary = [];
    const collect = function (node) {
      node.children.forEach(function (child) {
        if (node.policy === ANY_POLICY) {
          boundary.push(child);
        }
        if (child.policy === ANY_POLICY) {
          collect(child);
        }
      });
    };
    collect(root);
    boundary.forEach(function (node) {
      if (node.policy !== ANY_POLICY && initial.indexOf(node.policy) < 0) {
        remove(node);
      }
    });
    const leafAny = atDepth(n).filter(function (node) {
      return node.policy === ANY_POLICY;
    })[0];
    if (leafAny) {
      const present = boundary.map(function (node) { return node.policy; });
      initial.forEach(function (policy) {
        if (present.indexOf(policy) < 0) {
          nodeOf(policy, [policy], leafAny.parent);
        }
      });
      remove(leafAny);
    }
    prune(n);
  }
  if (explicitPolicy <= 0 && !root) {
    log.debug("Leaving pathPolicyOutcome(). No policy in the end.");
    return refuse('no certificate policy acceptable to the path and to ' +
                  'this service remains, and the path requires an explicit ' +
                  'one (RFC 5280 section 6.1.5(g))');
  }
  // The user-constrained-policy-set (section 6.1.6), in the ANCHOR's policy
  // domain: the valid_policy of every node whose parent is anyPolicy — the
  // nodes step (g)(iii) calls the valid_policy_node_set — and anyPolicy only
  // where it reaches the leaf. The leaf level's own policies are mapped
  // ones, named in the subject's domain after a policyMappings, and are not
  // the answer (NIST PKITS 4.10, 4.11).
  const user = [];
  const gather = function (node) {
    node.children.forEach(function (child) {
      if (node.policy === ANY_POLICY &&
          (child.policy !== ANY_POLICY || child.depth === n) &&
          user.indexOf(child.policy) < 0) {
        user.push(child.policy);
      }
      if (child.policy === ANY_POLICY) {
        gather(child);
      }
    });
  };
  if (root) {
    gather(root);
  }
  log.debug("Leaving pathPolicyOutcome(). " + user.join(','));
  return { ok: true, why: '', userConstrainedPolicySet: user,
           explicitPolicy: explicitPolicy <= 0 };
}

// A name for a sentence.
function describePathName(name) {
  log.debug("Entering describePathName().");
  let text;
  if (name.form === 'ip') {
    text = name.value.length === 4 ? Array.from(name.value).join('.')
                                   : name.value.toString('hex');
  } else if (name.form === 'dn') {
    text = name.value.join(', ');
  } else {
    text = String(name.value);
  }
  log.debug("Leaving describePathName().");
  return '"' + text + '"';
}

// ---------------------------------------------------------------------------
// THE RULES. `path` is leaf first and anchor last — entries with `der`, as
// `certificateFromDer()` makes them. `opts.allowCritical` names critical
// extensions (by name or OID) the caller evaluates itself. Answers null, or
// `{ check, index, why }`, `check` one of:
//
//   unusable        the certificate cannot be held to the rules (see
//                   `pathFactsOf()`)
//   critical        a critical extension nothing here implements
//   unaccepted-signature  a certificate signed with an algorithm
//                   `pki.acceptedSignatureAlgorithms` does not list (#1368)
//   weak-signature  a certificate signed with MD2, MD5 or (unless
//                   `opts.allowSha1`) SHA-1
//   malformed       a rule of RFC 5280 section 4 a relying party can and
//                   does hold a certificate to (named in `why`)
//   not-ca          a certificate above the leaf is not a CA
//   key-cert-sign   one whose keyUsage does not permit keyCertSign
//   path-len        a pathLenConstraint exceeded (`pathLen`, `below`)
//   name-constraints  a name outside what a CA above it permits
//   policy          RFC 5280 section 6.1's certificate policy processing
//                   refuses it (`pathPolicyOutcome()`, `opts.policy` its
//                   four inputs)
//
// in that order along the path from the leaf: the first certificate with a
// problem is the one reported.
// ---------------------------------------------------------------------------
/**
 * Holds a certificate path to this module's path rules and reports the first
 * certificate, from the leaf, that breaks one.
 *
 * `check` is one of unusable, critical, weak-signature, unaccepted-signature,
 * malformed, not-ca,
 * key-cert-sign, path-len, name-constraints or policy.
 * @param path - entries with `der`, leaf first and anchor last
 * @param opts - `allowCritical` (extensions the caller evaluates itself),
 *   `allowSha1`, and `policy` (the section 6.1 inputs)
 * @returns null, or `{ check, index, why }`
 */
function pathRuleProblem(path, opts) {
  log.debug("Entering pathRuleProblem(). " + path.length +
            " certificate(s).");
  const options = opts || {};
  const allowed = (options.allowCritical || []).map(function (name) {
    return PATH_EXTENSION_OIDS[name] || name;
  });
  const refuse = function (check, index, why, extra) {
    log.debug("Entering refuse(). check=" + check);
    log.debug("Leaving refuse().");
    return Object.assign({ check: check, index: index,
                           why: '"' + pathSubjectOf(path[index]) + '" ' +
                                why }, extra || {});
  };
  for (let i = 0; i < path.length; i++) {
    const facts = pathFactsOf(path[i]);
    if (facts.problem) {
      log.debug("Leaving pathRuleProblem(). Unusable at " + i + ".");
      return refuse('unusable', i, facts.problem);
    }
    const unknown = facts.critical.filter(function (oid) {
      return PATH_UNDERSTOOD_CRITICAL.indexOf(oid) < 0 &&
             allowed.indexOf(oid) < 0;
    });
    if (unknown.length) {
      log.debug("Leaving pathRuleProblem(). Critical at " + i + ".");
      return refuse('critical', i, 'carries a critical extension this ' +
                    'service does not implement (' + unknown.join(', ') +
                    '), which RFC 5280 section 4.2 says must be refused');
    }
    // THE X.509 ACCEPT CHOKEPOINT (#1368). Above the weak-hash rule's reach:
    // a list is the realm's own statement, at every certificate but the anchor.
    if (i < path.length - 1 && facts.signatureOid) {
      const unaccepted = stsCrypto.signaturePolicy.acceptX509Cause(
        facts.signatureOid, facts.signatureHash);
      if (unaccepted) {
        log.debug("Leaving pathRuleProblem(). Not accepted at " + i + ".");
        return refuse('unaccepted-signature', i, unaccepted.message);
      }
    }
    if (i < path.length - 1 && facts.weakSignature &&
        (facts.weakSignature === 'md' || !options.allowSha1)) {
      log.debug("Leaving pathRuleProblem(). A broken hash at " + i + ".");
      return refuse('weak-signature', i, 'is signed with ' +
                    (facts.weakSignature === 'md' ? 'MD2 or MD5'
                                                  : 'SHA-1') +
                    ', a hash whose collisions are practical, so the ' +
                    'signature does not bind what it signs');
    }
    if (!facts.subjectRdns.length && (!facts.hasSan || !facts.sanCritical)) {
      log.debug("Leaving pathRuleProblem(). Empty subject at " + i + ".");
      return refuse('malformed', i, 'has an empty subject and no critical ' +
                    'subjectAltName (RFC 5280 section 4.2.1.6)');
    }
    if (PATH_ML_DSA_OIDS.indexOf(facts.spkiOid) >= 0 && facts.keyUsage &&
        facts.keyUsage.some(function (usage) {
          return PATH_ML_DSA_USAGES.indexOf(usage) < 0;
        })) {
      log.debug("Leaving pathRuleProblem(). ML-DSA usage at " + i + ".");
      return refuse('malformed', i, 'holds an ML-DSA key and a keyUsage ' +
                    'naming ' + facts.keyUsage.join(', ') + ' — RFC 9881 ' +
                    'section 5 permits only digitalSignature, ' +
                    'nonRepudiation, keyCertSign and cRLSign');
    }
    // Above the leaf a certificate that is not a CA is refused as not-ca
    // below, whatever its keyUsage says; this is the leaf's rule.
    if (i === 0 && !facts.ca && facts.keyUsage &&
        facts.keyUsage.indexOf('keyCertSign') >= 0) {
      log.debug("Leaving pathRuleProblem(). keyCertSign on a non-CA.");
      return refuse('malformed', i, 'asserts keyCertSign and is not a CA ' +
                    '(RFC 5280 section 4.2.1.9)');
    }
    if (!facts.ca && facts.nameConstraints) {
      log.debug("Leaving pathRuleProblem(). nameConstraints on a non-CA.");
      return refuse('malformed', i, 'carries nameConstraints and is not a ' +
                    'CA (RFC 5280 section 4.2.1.10)');
    }
    // A CONSTRAINT WHOSE OWN BASE IS MALFORMED refuses the path, whatever the
    // names below it are (#2744). What a dNSName of ".example.com" or
    // "*.example.com", an rfc822Name with two @s or an iPAddress with a
    // broken mask was meant to limit cannot be known, so no name can be
    // judged inside or outside it. `constraintBaseProblem()` was written with
    // #201 and never called until the linter found it: the five x509-limbo
    // cases built this way failed anyway, because no leaf name matched the
    // broken base, which is right for the wrong reason, and an excluded
    // subtree with a broken base excluded nothing.
    if (facts.nameConstraints) {
      const nc = facts.nameConstraints;
      const bases = (nc.permitted || []).concat(nc.excluded || []);
      for (let b = 0; b < bases.length; b++) {
        const baseProblem = constraintBaseProblem(bases[b]);
        if (baseProblem) {
          log.debug("Leaving pathRuleProblem(). A malformed constraint.");
          return refuse('malformed', i, baseProblem + ' (nameConstraints, ' +
                        'RFC 5280 section 4.2.1.10)');
        }
      }
    }
    if (i === 0) {
      continue;
    }
    if (!facts.ca) {
      log.debug("Leaving pathRuleProblem(). Not a CA at " + i + ".");
      return refuse('not-ca', i, 'signs the certificate below it and is not ' +
                    'a certificate authority (basicConstraints cA is not ' +
                    'set)');
    }
    if (facts.keyUsage && facts.keyUsage.indexOf('keyCertSign') < 0) {
      log.debug("Leaving pathRuleProblem(). keyCertSign at " + i + ".");
      return refuse('key-cert-sign', i, 'carries a keyUsage that does not ' +
                    'permit keyCertSign');
    }
    if (!facts.subjectRdns.length) {
      log.debug("Leaving pathRuleProblem(). A CA with no subject.");
      return refuse('malformed', i, 'is a CA with an empty subject (RFC 5280 ' +
                    'section 4.1.2.6)');
    }
    // Section 6.1.4(l): a self-issued certificate does not count against a
    // pathLenConstraint above it, and the leaf never does.
    let below = 0;
    for (let k = 1; k < i; k++) {
      if (!pathFactsOf(path[k]).selfIssued) {
        below++;
      }
    }
    if (facts.pathLen !== null && below > Number(facts.pathLen)) {
      log.debug("Leaving pathRuleProblem(). pathLen at " + i + ".");
      return refuse('path-len', i, 'allows ' + facts.pathLen + ' CA ' +
                    'certificate(s) below it (pathLenConstraint) and the ' +
                    'path has ' + below, { pathLen: facts.pathLen,
                                           below: below });
    }
  }
  // Name constraints, top down: each constraining CA against every
  // certificate below it that is the leaf or not self-issued.
  const budget = { checks: 0 };
  for (let i = path.length - 1; i > 0; i--) {
    if (!pathFactsOf(path[i]).nameConstraints) {
      continue;
    }
    for (let j = i - 1; j >= 0; j--) {
      if (j > 0 && pathFactsOf(path[j]).selfIssued) {
        continue;
      }
      const problem = constraintProblem(path[i], path[j], j === 0, budget);
      if (problem) {
        log.debug("Leaving pathRuleProblem(). Name constraints.");
        return refuse('name-constraints', j, problem + ' (nameConstraints ' +
                      'of "' + pathSubjectOf(path[i]) + '", RFC 5280 ' +
                      'section 4.2.1.10)', { constrainedBy: i });
      }
    }
  }
  // Certificate policies (section 6.1), once the rules above hold.
  const policy = pathPolicyOutcome(path, options.policy);
  if (!policy.ok) {
    log.debug("Leaving pathRuleProblem(). Policy.");
    return { check: 'policy', index: 0, why: policy.why };
  }
  // THE LEAF'S OWN FIELDS, LAST (#1360): what its use case asks of its
  // keyUsage and extendedKeyUsage, so they are part of path validation rather
  // than something a caller remembers to add. Only a caller naming a purpose
  // passes `opts.leaf`; every other path is exactly what it was.
  if (options.leaf) {
    const field = stsCrypto.certificateFieldProblem(path[0].der,
      Object.assign({ role: 'leaf', allowSha1: options.allowSha1,
                      allowCritical: allowed }, options.leaf));
    if (field) {
      log.debug("Leaving pathRuleProblem(). The leaf's " + field.check + ".");
      return { check: field.check, index: 0, why: field.why,
               code: field.code };
    }
  }
  log.debug("Leaving pathRuleProblem(). The path holds.");
  return null;
}

// Every certificate inside its validity window at `now` (milliseconds),
// widened by `skewMs`. The instant is taken at the granularity a
// certificate's times are written in — whole seconds — so a certificate is
// valid through the whole second its notAfter names (x509-limbo
// `rfc5280::validity::notafter-fractional`). `{ index, why }` or null.
function pathValidityProblem(path, now, skewMs) {
  log.debug("Entering pathValidityProblem().");
  const at = Math.floor(now / 1000) * 1000;
  const skew = Number(skewMs) || 0;
  for (let i = 0; i < path.length; i++) {
    const facts = pathFactsOf(path[i]);
    if (facts.problem) {
      continue;
    }
    if (facts.notBefore - skew > at || facts.notAfter + skew < at) {
      log.debug("Leaving pathValidityProblem(). Outside at " + i + ".");
      return { index: i, check: 'validity',
               why: '"' + pathSubjectOf(path[i]) + '" is outside its ' +
                    'validity window (' +
                    new Date(facts.notBefore).toISOString() + ' to ' +
                    new Date(facts.notAfter).toISOString() + ')' };
    }
  }
  log.debug("Leaving pathValidityProblem().");
  return null;
}

// Did `issuer` sign `cert`? Names first — the RDN lists compared as section
// 7.1 compares them — then the signature, with `x509.js`, which
// reads ML-DSA, SLH-DSA and Ed25519 as well as what pkijs reads.
async function pathSigned(cert, issuer) {
  log.debug("Entering pathSigned().");
  const a = pathFactsOf(cert);
  const b = pathFactsOf(issuer);
  if (a.problem || b.problem ||
      a.issuerRdns.join(',') !== b.subjectRdns.join(',')) {
    log.debug("Leaving pathSigned(). The names differ.");
    return false;
  }
  let ok = false;
  try {
    ok = !!(await stsCrypto.x509VerifySignature(a.pk, b.pk));
  } catch (e) {
    log.debug("Caught in pathSigned(): " + ((e && e.message) || e));
    ok = false;
  }
  log.debug("Leaving pathSigned(). " + ok);
  return ok;
}

// ===========================================================================
// WHAT EACH CERTIFICATE ON A PATH IS ALLOWED TO DO (2026-09-13).
//
// A signature walk answers WHO SIGNED WHAT and nothing about whether the signer
// was ENTITLED to. **THE OLDEST CHAIN-VALIDATION BUG THERE IS** — a chain whose
// "intermediate" is somebody's end-entity certificate — verifies every
// signature and vouches for nothing, and `verifyLeaf()` walked signatures,
// names and validity windows and stopped there. `registerCertificate()` below
// already held an uploaded chain to these rules; the path check an `x5c` header
// is believed on did not, so every key pair this service hands out — a
// PERSON's from `/portal/signing-key` included — could sign a certificate of
// its own, present it with its own leaf above it, and the path "anchored here".
// With no subjectAltName the forged leaf names no person, and an assertion
// signed with it may name any `sub` (`assertion_grant.js`'s x5c path).
//
// RFC 5280 section 6.1.4 is what is applied, in the parts that decide
// something here:
//
//   (k)  every certificate that signs the one below it carries
//        basicConstraints cA=TRUE;
//   (n)  and a KeyUsage, where it has one, that permits keyCertSign;
//   (m)  and a pathLenConstraint the certificates below it respect —
//        intermediates only, the leaf does not count;
//
// and for the certificate whose key verifies the assertion: it is NOT a
// certificate authority, and its KeyUsage, where it has one, permits
// digitalSignature. The two functions answer with the INDEX that failed and
// leave the sentence to the caller, because an upload form and a token endpoint
// say it to different readers — and one set of rules is the point.
// ===========================================================================
async function basicConstraintsOf(pem) {
  log.debug("Entering basicConstraintsOf().");
  const described = await stsCrypto.x509DescribeCertificate(pem);
  const bc = (described.extensions || []).filter(function (ext) {
    return ext.name === 'basicConstraints';
  })[0];
  log.debug("Leaving basicConstraintsOf().");
  return (bc && bc.value) || null;
}

// `pems` is the path, leaf first. Null when every certificate on it holds
// RFC 5280's rules; otherwise `pathRuleProblem()`'s answer — `{ index, check,
// why }`, with `pathLen` and `below` for `path-len`. **SINCE #201 IT IS THE
// SHARED RULES AND NOT A SECOND COPY OF THREE OF THEM**: it was cA,
// keyCertSign and pathLenConstraint and nothing else, so a path through a
// CA whose nameConstraints excluded the leaf, or one carrying a critical
// extension nothing here implements, was accepted by every caller. `links`
// is no longer read and is kept so the three callers did not change shape.
async function authorityProblem(pems, links, opts) {
  log.debug("Entering authorityProblem(). " + pems.length + " certificate(s).");
  const path = pems.map(function (pem) {
    return certificateFromDer(pemToDer(pem)) || { der: Buffer.alloc(0) };
  });
  const problem = pathRuleProblem(path, opts || {});
  log.debug("Leaving authorityProblem(). " +
            (problem ? problem.check + ' at ' + problem.index
                     : 'The path holds.'));
  return problem;
}

// The code each of the rules' refusals is recorded under at the three doors
// that hold a path to them (#201). The three about who may issue keep the
// door's own code, as they always had one.
function authorityCode(problem, issuerCode) {
  log.debug("Entering authorityCode(). check=" + problem.check);
  const codes = { 'name-constraints': 'STS-PKI-0194',
                  critical: 'STS-PKI-0195', malformed: 'STS-PKI-0196',
                  unusable: 'STS-PKI-0196', 'weak-signature': 'STS-PKI-0197',
                  'unaccepted-signature': 'STS-KEYS-0185',
                  policy: 'STS-PKI-0199' };
  const code = codes[problem.check] || issuerCode;
  log.debug("Leaving authorityCode(). " + code);
  return code;
}

// The certificate whose key verifies the signature. Null when it may sign;
// otherwise `{ check }`, one of `is-ca` and `digital-signature`. A caller that
// has decided a self-signed certificate is its own anchor passes `allowCa`,
// because `openssl req -x509` writes cA=TRUE on every certificate it makes and
// a key pinned by value is not being asked to issue anything.
async function signerProblem(leafPem, links, opts) {
  log.debug("Entering signerProblem().");
  const options = opts || {};
  if (!options.allowCa) {
    const bc = await basicConstraintsOf(leafPem);
    if (bc && bc.ca) {
      log.debug("Leaving signerProblem(). The signer is a CA.");
      return { check: 'is-ca' };
    }
  }
  if (!stsCrypto.x509KeyUsagePermits(links[0] && links[0].keyUsage,
                            'digitalSignature')) {
    log.debug("Leaving signerProblem(). digitalSignature not permitted.");
    return { check: 'digital-signature' };
  }
  log.debug("Leaving signerProblem(). It may sign.");
  return null;
}

// The sentence each problem gets at a verifier, naming the certificate at the
// failing position in whatever form the caller prints a subject.
function authoritySentence(problem, subject) {
  log.debug("Entering authoritySentence(). check=" + problem.check);
  let out;
  switch (problem.check) {
    case 'not-ca':
      out = 'The certificate "' + subject + '" signs the one below it and is ' +
            'not a certificate authority (it carries no basicConstraints ' +
            'cA=TRUE). A chain through an end-entity certificate verifies ' +
            'every signature and vouches for nothing.';
      break;
    case 'key-cert-sign':
      out = 'The certificate "' + subject + '" carries a KeyUsage that does ' +
            'not permit keyCertSign, so it may not sign the certificate below ' +
            'it.';
      break;
    case 'path-len':
      out = 'The certificate "' + subject + '" allows ' + problem.pathLen +
            ' intermediate CA certificate(s) below it and the chain puts ' +
            problem.below + ' there.';
      break;
    default:
      // The rules #201 added — name constraints, a critical extension nothing
      // here implements, a certificate RFC 5280 section 4 refuses — say which
      // certificate in their own sentence.
      out = 'The certificate path breaks RFC 5280: ' + problem.why + '.';
      break;
  }
  log.debug("Leaving authoritySentence().");
  return out;
}

function signerSentence(problem, subject) {
  log.debug("Entering signerSentence(). check=" + problem.check);
  log.debug("Leaving signerSentence().");
  return problem.check === 'is-ca'
    ? 'The certificate "' + subject + '" is a certificate authority ' +
      '(basicConstraints cA=TRUE). A signature on an assertion is made ' +
      'with a LEAF\'s key; a CA\'s key signs certificates.'
    : 'The certificate "' + subject + '" carries a KeyUsage that does not ' +
      'permit digitalSignature, so its key may not sign an assertion.';
}

// ===========================================================================
// THE ALTERNATIVE SIGNATURES ON A PATH (2026-09-26, #68).
//
// `x509.verifyChain()` reports each link's alternative signature BESIDE the
// classical one and never folds the two together, because no published
// profile says what a PKIX validator should do when they disagree
// (draft-truskovsky-lamps-pq-hybrid-x509 expired). The verdict is therefore
// this module's, and it is one sentence: **a hybrid certificate is verified
// as hybrid or not at all.**
//
//   * PRESENT AND WRONG is refused everywhere (`alt-invalid`). A certificate
//     whose second signature fails is a forged or corrupted certificate
//     whatever its first one says.
//   * PRESENT AND UNCHECKABLE — no alternative key on the issuer, or an
//     algorithm the encoder does not know — is refused where `required` is
//     set (`alt-unverifiable`) and let through otherwise.
//   * ABSENT UNDER AN ISSUER THAT HOLDS AN ALTERNATIVE KEY is refused where
//     `required` is set (`alt-missing`). This is the DOWNGRADE the article
//     behind #68 warns about: "ECDSA + ML-DSA" that a relying party accepts
//     as "ECDSA OR ML-DSA" is post-quantum cryptography nobody is required
//     to use. A certificate stripped of its extensions keeps a classical
//     signature that verifies — over a different TBSCertificate, so it
//     cannot be stripped from THIS certificate, but an authority whose
//     classical key alone were compromised could mint one without them.
//
// `required` is for this service's OWN hierarchy (`verifyLeaf()`), where
// every authority holding an alternative key signs everything it issues with
// it, so an absent or uncheckable alternative signature cannot be legitimate.
// A FOREIGN hierarchy (`verifyPathToAnchors()`) may issue classical leaves
// under a hybrid CA — clause 9.8 allows it — so only a wrong signature is
// refused there.
//
// `pems` is the path, leaf first; `links` is `x509.verifyChain()` over it,
// whose last link is the top certificate checked against itself. Resolves
// null, or `{ index, check, algorithm, reason }`.
// ===========================================================================
async function holdsAlternativeKey(pem) {
  log.debug("Entering holdsAlternativeKey().");
  let described;
  try {
    described = await stsCrypto.x509DescribeCertificate(pem);
  } catch (e) {
    log.debug("Caught in holdsAlternativeKey(): " + ((e && e.message) || e));
    // Unreadable: the classical link walk has already refused anything that
    // does not parse, so this answers for a certificate it could read.
    log.debug("Leaving holdsAlternativeKey(). Unreadable.");
    return false;
  }
  const held = (described.extensions || []).some(function (ext) {
    return ext.name === 'subjectAltPublicKeyInfo' ||
           ext.oid === stsCrypto.X509_EXT_OIDS.subjectAltPublicKeyInfo;
  });
  log.debug("Leaving holdsAlternativeKey(). " + held);
  return held;
}

/**
 * Holds the alternative (hybrid) signatures on a path to this module's
 * rule: a hybrid certificate is verified as hybrid or not at all.
 *
 * A wrong alternative signature is refused everywhere; an uncheckable or
 * missing one only where `opts.required` is set (this service's own
 * hierarchy).
 * @param pems - the path, leaf first
 * @param links - `x509.verifyChain()` over it
 * @param opts - `required`
 * @returns a promise of null, or `{ index, check, algorithm, reason }`
 */
async function alternativeProblem(pems, links, opts) {
  log.debug("Entering alternativeProblem(). " + pems.length +
            " certificate(s).");
  const required = !!(opts && opts.required);
  for (let i = 0; i < links.length; i++) {
    const alt = (links[i] && links[i].alternative) || { present: false };
    if (alt.present && alt.valid === false) {
      log.debug("Leaving alternativeProblem(). Link " + i + " is wrong.");
      return { index: i, check: 'alt-invalid', algorithm: alt.algorithm };
    }
    if (alt.present && alt.valid !== true) {
      if (required) {
        log.debug("Leaving alternativeProblem(). Link " + i +
                  " cannot be checked.");
        return { index: i, check: 'alt-unverifiable',
                 reason: alt.reason || '' };
      }
      continue;
    }
    if (!alt.present && required &&
        await holdsAlternativeKey(pems[i + 1] || pems[i])) {
      log.debug("Leaving alternativeProblem(). Link " + i + " is missing " +
                "the alternative signature its issuer makes.");
      return { index: i, check: 'alt-missing' };
    }
  }
  log.debug("Leaving alternativeProblem(). Every alternative signature " +
            "holds.");
  return null;
}

function alternativeSentence(problem, subject) {
  log.debug("Entering alternativeSentence(). check=" + problem.check);
  let out;
  if (problem.check === 'alt-invalid') {
    out = 'The certificate "' + subject + '" carries an alternative (' +
          (problem.algorithm || 'post-quantum') + ') signature, ITU-T X.509 ' +
          'clause 9.8, that does NOT verify under its issuer\'s alternative ' +
          'key. A hybrid certificate whose second signature fails is not a ' +
          'certificate its issuer signed, whatever the first one says.';
  } else if (problem.check === 'alt-unverifiable') {
    out = 'The certificate "' + subject + '" carries an alternative ' +
          'signature that cannot be checked' +
          (problem.reason ? ' (' + problem.reason + ')' : '') + '. In this ' +
          'service\'s own hierarchy every alternative signature is checked, ' +
          'so one that cannot be is refused rather than ignored.';
  } else {
    out = 'The certificate "' + subject + '" was issued by an authority ' +
          'that holds an alternative (post-quantum) key and carries NO ' +
          'alternative signature. Every authority here signs everything it ' +
          'issues with both keys, so a certificate with only the classical ' +
          'signature is refused: accepting it would make the post-quantum ' +
          'half optional, which is no protection at all.';
  }
  log.debug("Leaving alternativeSentence().");
  return out;
}

// ---------------------------------------------------------------------------
// DOES THIS CERTIFICATE CHAIN TO THIS SERVICE'S ROOT, THROUGH THIS REALM'S
// INTERMEDIATE?
//
// **THIS IS A REAL PATH CHECK AND IT IS THE ONE THING IN THIS MODULE A SECURITY
// CLAIM RESTS ON.** `oauth-oidc/assertion_grant.js` calls it (for
// `client_auth.js`'s client assertions and the JWT bearer grant) when an
// assertion's `x5c` is one this service is asked to believe, and the answer
// decides whether a signature counts. So it verifies every link — the
// signature, the issuer name, the validity window — and it refuses a chain
// that ends anywhere but the service Root or that does not pass through this
// realm's own Intermediate (the realm boundary, below).
//
// **WHAT IT DOES NOT DO IS CONSULT A REVOCATION LIST**, and since 2026-09-11
// that sentence is narrower than it was and more important. It used to read
// *this service publishes no CRL and answers no OCSP, so a certificate it
// issued is good until it expires.* Both halves of that are now wrong — every
// authority signs a CRL and answers OCSP, and `common/pki_revocation.js` is
// the register.
//
// ~~**THIS FUNCTION STILL DOES NOT LOOK.**~~ — **IT LOOKS SINCE 2026-09-12.**
// That paragraph read: *a chain presented in an `x5c` is checked link by link
// and against this realm's own Intermediate, and no list is fetched for any
// certificate in it — so a certificate revoked on this service's own
// `/admin/pki` is still accepted HERE.* The last check below asks the register
// about every certificate on the path, and a revoked one is refused. No list is
// FETCHED, and none needs to be: the checks before it guarantee the whole path
// is this service's own. `admin-ui/crypto_metadata.ts` still draws published
// and consulted as two rows, because they are still two claims.
// ---------------------------------------------------------------------------
/**
 * Verifies that a certificate chains to the service Root through this
 * realm's own Intermediate, and that nothing on the path is revoked.
 *
 * @param realmId - the realm
 * @param leafPem - the leaf certificate
 * @param presentedChainPems - the chain presented with it
 * @param opts - `revocation`
 * @returns a promise of `{ ok: true, links, revocation, anchor }` or
 *   `{ ok: false, why }`
 */
async function verifyLeaf(realmId, leafPem, presentedChainPems, opts) {
  log.debug('Entering verifyLeaf().');
  const id = realmIdOf(realmId);
  // `revocation: false` is for `verifySignerChain()` alone, whose callers ask
  // `revocation_status.registeredVerdictFor()` next — the door that reports a
  // REGISTERED certificate's revocation as `STS-PKI-0129` under that module's
  // policy. Asking the register here too would answer the same question first,
  // under a different code.
  const checkRevocation = !(opts && opts.revocation === false);
  const anchors = trustAnchorsFor(id);
  if (!anchors.length) {
    log.debug('Leaving verifyLeaf(). No trust anchor.');
    return errorCodes.mark({ ok: false,
             why: 'The "' + (id || 'default') + '" realm has no certificate ' +
                  'authority, so there is no anchor to build a path to.' },
                           'STS-PKI-0014');
  }
  // The path this service will check: what was presented, then whatever of this
  // realm's own hierarchy is missing from it. A client that sends the whole
  // chain and one that sends only its leaf are both answerable, and a client
  // that sends a DIFFERENT chain is refused by the signature check below rather
  // than by being told what to send.
  const presented = (presentedChainPems || []).slice();
  const path = [leafPem].concat(presented);
  const chain = rawChainFor(id);
  // -------------------------------------------------------------------------
  // FILL IN WHAT THIS REALM'S OWN HIERARCHY WOULD SUPPLY — but only where the
  // presented path does not already END somewhere.
  //
  // **GRAFTING UNCONDITIONALLY MAKES THE REFUSAL SAY THE WRONG THING**, which
  // is what the first version of this function did and what `tests/pki.js`
  // caught. A caller presenting a complete chain to SOMEBODY ELSE'S root — a
  // real hierarchy, every link of which verifies — had this realm's three
  // tiers appended after it, so the link walk reported that their root "is not
  // signed by" our Issuing CA. True, useless, and about a signature when the
  // thing that is wrong is the ANCHOR.
  //
  // A path that already ends at a self-signed certificate is FINISHED: it is
  // walked as it stands and refused, if it must be, by the anchor check below,
  // which says so in those words. Only an incomplete path is filled in, which
  // is the case this exists for — a client sending its leaf and nothing else.
  // -------------------------------------------------------------------------
  const terminates = (function () {
    try {
      const last = stsCrypto.parseCertificate(path[path.length - 1]);
      return last.subject === last.issuer;
    } catch (e) {
      log.debug("Caught in a callback in verifyLeaf(): " +
                ((e && e.message) || e));
      // Unreadable: let the link walk below report it, which says more about a
      // malformed certificate than a guess here could.
      return false;
    }
  })();
  // -------------------------------------------------------------------------
  // **AND IT FOLLOWS THE ISSUER RATHER THAN APPENDING THE BRANCH, SINCE
  // 2026-09-11.** The rule above was "append this realm's three tiers", which
  // was right while every realm had a Root of its own: a presented path always
  // either terminated at somebody else's root or was one of ours missing its
  // top, and appending the whole branch completed the second case.
  //
  // One shared Root breaks that. A leaf issued in ANOTHER realm arrives with
  // its own Issuing CA and Intermediate — a path that does NOT terminate,
  // because the Root is missing — so the old rule appended THIS realm's tiers
  // after another realm's Intermediate, and the link walk reported that their
  // Intermediate "is not signed by" our Issuing CA. True, useless, and about a
  // signature when the thing that is wrong is the REALM. It is the same defect
  // the paragraph above records, in the new shape, and `tests/pki.js` caught
  // it the same way.
  //
  // So the walk matches SUBJECT to ISSUER and appends only a certificate that
  // really signed the top of the path. A path that cannot be continued is left
  // short and refused below by the check that is actually about it.
  // -------------------------------------------------------------------------
  if (!terminates) {
    const candidates = [];
    Object.keys(chain.issuing || {}).forEach(function (id) {
      candidates.push(chain.issuing[id].certificatePem);
    });
    if (chain.intermediate) {
      candidates.push(chain.intermediate.certificatePem);
    }
    const root = serviceRoot();
    if (root) {
      candidates.push(root.certificatePem);
    }
    const nameOf = function (pem) {
      log.debug("Entering nameOf().");
      try {
        const cert = stsCrypto.parseCertificate(pem);
        log.debug("Leaving nameOf().");
        return { subject: cert.subject, issuer: cert.issuer };
      } catch (e) {
        log.debug("Caught in nameOf(): " + ((e && e.message) || e));
        log.debug("Leaving nameOf().");
        // Unreadable: the link walk below reports it, which says more about a
        // malformed certificate than a guess here could.
        return null;
      }
    };
    for (let hop = 0; hop < 8; hop++) {
      const top = nameOf(path[path.length - 1]);
      if (!top || top.subject === top.issuer) {
        break;
      }
      const next = candidates.filter(function (pem) {
        const named = nameOf(pem);
        if (!named || named.subject !== top.issuer) {
          return false;
        }
        return !path.some(function (had) {
          return stsCrypto.stripPem(had) === stsCrypto.stripPem(pem);
        });
      })[0];
      if (!next) {
        break;
      }
      path.push(next);
    }
  }
  let links;
  try {
    links = await stsCrypto.x509VerifyChain(path);
  } catch (e) {
    log.debug('Leaving verifyLeaf(). The path would not parse.');
    return errorCodes.mark({ ok: false,
             why: 'The certificate path could not be read: ' + e.message },
                           'STS-PKI-0015');
  }
  for (let i = 0; i < links.length; i++) {
    const link = links[i];
    if (!link.signatureValid) {
      log.debug('Leaving verifyLeaf(). Link ' + i + ' does not verify.');
      return errorCodes.mark({ ok: false, links: links,
               why: 'The certificate "' + link.subject + '" is not signed by ' +
                    '"' + link.signedBy + '"' +
                    (link.error ? ' (' + link.error + ')' : '') + '.' },
                             'STS-PKI-0016');
    }
    if (!link.namesMatch) {
      log.debug("Leaving verifyLeaf().");
      return errorCodes.mark({ ok: false, links: links,
               why: 'The certificate "' + link.subject + '" names "' +
                    link.issuer + '" as its issuer and the next certificate ' +
                    'in the path is ' +
                    '"' + link.signedBy + '".' }, 'STS-PKI-0017');
    }
    if (link.expired) {
      log.debug("Leaving verifyLeaf().");
      return errorCodes.mark({ ok: false, links: links,
               why: 'The certificate "' + link.subject + '" has expired.' },
                             'STS-PKI-0018');
    }
    if (link.notYetValid) {
      log.debug("Leaving verifyLeaf().");
      return errorCodes.mark({ ok: false, links: links,
               why: 'The certificate "' + link.subject +
                    '" is not valid yet.' }, 'STS-PKI-0019');
    }
  }
  // And the top of the path has to be OUR root. A perfectly self-consistent
  // chain to somebody else's anchor verifies every link and means nothing here.
  const top = path[path.length - 1];
  const anchored = anchors.some(function (anchor) {
    return stsCrypto.stripPem(anchor) === stsCrypto.stripPem(top);
  });
  if (!anchored) {
    log.debug('Leaving verifyLeaf(). It anchors somewhere else.');
    return errorCodes.mark({ ok: false, links: links,
             why: 'The path is internally consistent and does not end at ' +
                  'this service\'s Root CA. A chain to somebody else\'s ' +
                  'anchor verifies every link and proves nothing ' +
                  'here.' }, 'STS-PKI-0020');
  }

  // =======================================================================
  // **AND IT HAS TO PASS THROUGH THIS REALM'S OWN INTERMEDIATE. THIS IS THE
  // CHECK THAT REPLACED THE ANCHOR TEST AS THE REALM BOUNDARY (2026-09-11).**
  //
  // Until the Root was shared, "it ends at this realm's Root" WAS the realm
  // boundary: every realm had a Root of its own, so a certificate from another
  // realm failed the test above. One Root for the service makes that test true
  // of every leaf this service has ever issued, in any realm — so on the day
  // the Root was shared, the anchor check silently stopped being a boundary
  // and started being a check that the certificate is ours at all.
  //
  // What is still a boundary is the INTERMEDIATE, which is per realm and
  // unique by construction. So the path must contain it. A reader who assumed
  // the old rule still held would have left a gate that admits every realm's
  // clients to every other realm's token endpoint, with every signature
  // verifying and nothing to see.
  // =======================================================================
  const mine = rawRowFor(id);
  const ourIntermediate = mine && mine.intermediate
    ? stsCrypto.stripPem(mine.intermediate.certificatePem) : '';
  const through = ourIntermediate && path.some(function (pem) {
    return stsCrypto.stripPem(pem) === ourIntermediate;
  });
  if (!through) {
    log.debug('Leaving verifyLeaf(). It is another scope\'s branch.');
    return errorCodes.mark({ ok: false, links: links,
             why: 'The path ends at this service\'s Root CA and does NOT ' +
                  'pass through the "' + (id || 'default') + '" realm\'s own ' +
                  'Intermediate CA, so it was issued somewhere else in this ' +
                  'service. One Root is shared by every realm — the ' +
                  'Intermediate is what a realm has of its own, and it is ' +
                  'the boundary.' }, 'STS-PKI-0021');
  }
  // =======================================================================
  // **AND EVERY CERTIFICATE ON IT MUST BE ALLOWED TO DO WHAT IT DID
  // (2026-09-13).** The two checks above prove the path ENDS here and passes
  // through this realm; they say nothing about the certificates BELOW the
  // Issuing CA. Every key pair this hierarchy issues is handed to its holder
  // with the private half, so a holder could sign a certificate of their own
  // and present it under their leaf — every link verified, the path anchored,
  // the Intermediate on it, and this function answered yes. See
  // `authorityProblem()`. After the realm checks, so a path that is not ours is
  // refused for THAT; before revocation, so a forged link is refused for what
  // it is rather than as a certificate no list has heard of.
  // =======================================================================
  const nameAt = function (index) {
    log.debug("Entering nameAt().");
    log.debug("Leaving nameAt().");
    return links[index] ? links[index].subject : '';
  };
  // A development realm may have built its hierarchy with SHA-1 (#181,
  // `pki.signatureAlgorithm`); its own paths are then SHA-1 by construction.
  const issuerProblem = await authorityProblem(path, links, {
    allowSha1: mode.usesBrokenAlgorithms() });
  if (issuerProblem) {
    log.debug('Leaving verifyLeaf(). An issuer on the path may not issue.');
    return errorCodes.mark({ ok: false, links: links,
             why: authoritySentence(issuerProblem,
                                    nameAt(issuerProblem.index)) },
                           authorityCode(issuerProblem, 'STS-PKI-0158'));
  }
  const leafProblem = await signerProblem(leafPem, links);
  if (leafProblem) {
    log.debug('Leaving verifyLeaf(). The leaf may not sign.');
    return errorCodes.mark({ ok: false, links: links,
             why: signerSentence(leafProblem, nameAt(0)) }, 'STS-PKI-0159');
  }
  // =======================================================================
  // **AND A HYBRID PATH IS VERIFIED AS HYBRID (2026-09-26, #68).** Every
  // authority of this service holding an alternative key signs everything it
  // issues with it, so on this path an alternative signature that is wrong,
  // uncheckable or MISSING is refused — see `alternativeProblem()`. After the
  // classical checks, so a path that is not ours or not well formed is
  // refused for that; before revocation, for `authorityProblem()`'s reason.
  // =======================================================================
  const altProblem = await alternativeProblem(path, links, { required: true });
  if (altProblem) {
    log.debug('Leaving verifyLeaf(). An alternative signature: ' +
              altProblem.check + '.');
    return errorCodes.mark({ ok: false, links: links,
             why: alternativeSentence(altProblem, nameAt(altProblem.index)) },
             altProblem.check === 'alt-missing' ? 'STS-PKI-0202'
                                                : 'STS-PKI-0201');
  }
  // =======================================================================
  // **AND NOTHING ON IT MAY BE REVOKED (2026-09-12).** The header above said
  // this function consulted no list, so a certificate revoked on this
  // service's own /admin/pki was still accepted here. It asks the register
  // now, through `common/revocation_status.js`'s SYNCHRONOUS door: every
  // certificate on this path was issued by an authority this service holds —
  // the two checks above guarantee it — so the register is the whole answer
  // and there is nothing to fetch. The leaf, the Issuing CA and the
  // Intermediate are each looked up at the authority that signed them, which
  // is what makes a revoked Intermediate revoke every assertion under it.
  //
  // LAST, and deliberately: a path that is not ours is refused for THAT, in
  // those words, rather than being answered about a list it was never on.
  // Required lazily for the cycle `pki_revocation.js` is — that module
  // requires this one.
  // =======================================================================
  if (!checkRevocation) {
    log.debug('Leaving verifyLeaf(). It anchors here; revocation is the ' +
              'caller\'s.');
    return { ok: true, links: links, revocation: null,
             anchor: 'the "' + (id || 'default') + '" realm\'s Root CA' };
  }
  const revocation = require('./revocation_status').localVerdictFor({
    leaf: leafPem, chain: path.slice(1), verified: true
  });
  if (revocation.refused) {
    log.debug('Leaving verifyLeaf(). Refused on revocation.');
    return errorCodes.mark({ ok: false, links: links, revocation: revocation,
             why: 'The path anchors at this realm and was REFUSED ON ' +
                  'REVOCATION (pki.revocationCheck is ' + revocation.policy +
                  '): ' + revocation.why },
             errorCodes.codeOf(revocation) || 'STS-PKI-0118');
  }
  log.debug('Leaving verifyLeaf(). It anchors here.');
  return { ok: true, links: links, revocation: revocation,
           anchor: 'the "' + (id || 'default') + '" realm\'s Root CA' };
}

// ===========================================================================
// A CERTIFICATE AN OPERATOR UPLOADS IN PLACE OF AN ISSUED KEY PAIR
// (2026-09-13).
//
// `issueSigningKeyPair()` above is one of the two ways an application's RFC
// 7523 or RFC 7522 key pair is replaced; this is the other. The application
// generated its own key pair — in an HSM, a cloud KMS, somebody else's
// certificate authority — and what arrives here is the PUBLIC half: a leaf
// certificate and the chain that vouches for it. Nothing here generates,
// receives or stores a private key, and an upload carrying one is REFUSED
// rather than having the key quietly dropped, because somebody who pasted a
// private key into a form has just exposed it and needs to be told.
//
// **THE CHAIN IS WHAT IS CHECKED, AND WHAT "COMPLETE" MEANS DEPENDS ON WHO
// ISSUED IT.**
//
//   * A leaf issued by THIS REALM'S OWN certificate authority may arrive
//     alone: this module holds every tier above it, fills them in, and holds
//     the path to exactly the rule `verifyLeaf()` holds a presented `x5c` to —
//     it must pass through this realm's own Intermediate and nothing on it may
//     be revoked.
//   * A leaf from ANY OTHER authority must arrive with its WHOLE chain, up to
//     and including a SELF-SIGNED ROOT, and every link must verify: each
//     signature, each issuer name, each validity window, each issuer being a
//     CA whose key usage permits certificate signing and whose path length
//     constraint the chain below it respects. The root need not be trusted by
//     anything here — the application is registering a KEY, and the chain is
//     the evidence that key is what its issuer says it is — but an incomplete
//     chain is refused by name, because a registration that cannot say who
//     vouched for its key cannot be checked for revocation either.
//
// **A CHAIN THAT ENDS AT THIS SERVICE'S OWN ROOT IS NEVER "EXTERNAL".** A
// certificate issued in ANOTHER REALM builds a perfectly consistent chain to
// the one Root every realm shares, and accepting it here as a foreign
// authority's would let one realm's key pair be registered in another with
// every link verifying — the realm boundary `verifyLeaf()` spends a page on,
// walked around through an upload form. So a path that terminates at the
// service Root is held to that function's rule and refused by its sentence.
//
// **THE RECORD IT RETURNS IS `issueSigningKeyPair()`'s SHAPE WITH AN EMPTY
// PRIVATE KEY**, so `admin-ui/pki_admin.ts` writes both through ONE table and
// taking a key pair off is one act whichever way it arrived. `source` is the
// one member an issue does not carry, and it is what the application's page
// draws: `uploaded-realm-ca` or `uploaded-external-ca`.
//
// **UNLIKE THE ISSUED CHAIN, AN EXTERNAL ONE IS STORED WITH ITS ROOT.** The
// issued convention leaves the Root out because this service's Root is an
// anchor a relying party is given out of band. A foreign root is not anything
// this service or a relying party holds, so leaving it out would throw away
// the one certificate that makes the chain checkable — and
// `revocation_status.js` needs every issuer on the path to verify the lists
// that could revoke the leaf.
// ===========================================================================
const PEM_BLOCK = /-----BEGIN ([A-Z0-9 ]+)-----[\s\S]*?-----END \1-----/g;

// Every PEM block in a text, in order, with its label. A value that carries
// base64 and no armour is not a PEM block and is reported as such rather than
// guessed at: a certificate is uploaded as PEM, which is what every tool that
// produces one writes.
function pemBlocksOf(text) {
  log.debug("Entering pemBlocksOf().");
  const out = [];
  const source = Array.isArray(text) ? text.join('\n') : String(text || '');
  let match;
  PEM_BLOCK.lastIndex = 0;
  while ((match = PEM_BLOCK.exec(source)) !== null) {
    out.push({ label: match[1], pem: match[0].trim() + '\n' });
  }
  log.debug("Leaving pemBlocksOf(). " + out.length + " block(s).");
  return out;
}

// A refusal in this module's shape, with its code attached where a caller
// reads it and never on the wire.
function uploadRefusal(code, sentence) {
  log.debug("Entering uploadRefusal(). code=" + code);
  log.debug("Leaving uploadRefusal().");
  return errorCodes.mark({ ok: false, errors: [sentence] }, code);
}

// A certificate's subject or issuer on one line, the way this module's other
// sentences print a name.
function oneLineName(name) {
  log.debug("Entering oneLineName().");
  log.debug("Leaving oneLineName().");
  return String(name || '').split('\n').filter(Boolean).join(', ');
}

// WHICH KEYS A PROFILE'S VERIFIER CAN ACTUALLY USE. An uploaded certificate
// over a key the verifier cannot check registers perfectly and then fails
// every assertion it signs, somewhere else, later — so it is refused here,
// naming what would work. The two lists differ because the two verifiers do:
// RFC 7523's is JOSE (`common/crypto.js`'s JWS table, which has EdDSA and
// ES256K), and RFC 7522's is XML Signature (`common/crypto.js` section 1a
// since the #37 follow-up: RSA, EC on any curve node knows, Ed25519, Ed448,
// DSA, ML-DSA and SLH-DSA — it used to name ECDSA here, which nothing
// actually verified).
const UPLOAD_CURVES = { 'prime256v1': 'ES256', 'secp384r1': 'ES384',
                        'secp521r1': 'ES512', 'secp256k1': 'ES256K' };

function uploadedKeyProblem(publicKey, purposeId) {
  log.debug("Entering uploadedKeyProblem(). purpose=" + purposeId);
  const type = publicKey.asymmetricKeyType;
  const details = publicKey.asymmetricKeyDetails || {};
  const saml = purposeId === 'saml';
  const accepted = saml
    ? 'an RSA key of at least 2048 bits, or an ECDSA, EdDSA, DSA, ML-DSA or ' +
      'SLH-DSA key'
    : 'an RSA key of at least 2048 bits, an ECDSA key on P-256, P-384, P-521 ' +
      'or secp256k1, or an Ed25519 key';
  if (type === 'rsa') {
    if (Number(details.modulusLength) < 2048) {
      log.debug("Leaving uploadedKeyProblem(). A short RSA key.");
      return 'The certificate carries a ' + details.modulusLength + '-bit ' +
             'RSA key. This service accepts ' + accepted + '.';
    }
    log.debug("Leaving uploadedKeyProblem(). RSA.");
    return '';
  }
  if (saml) {
    const usable = stsCrypto.xmlSignatureKeyTypeUsable(type);
    log.debug("Leaving uploadedKeyProblem(). XML Signature: " + usable);
    return usable ? ''
      : 'The certificate carries a "' + type + '" key, which the XML ' +
        'Signature verifier behind this profile cannot check. This service ' +
        'accepts ' + accepted + '.';
  }
  if (type === 'ec') {
    const curve = String(details.namedCurve || '');
    if (!UPLOAD_CURVES[curve]) {
      log.debug("Leaving uploadedKeyProblem(). An unusable curve.");
      return 'The certificate carries an ECDSA key on "' + curve + '", which ' +
             'the ' + (saml ? 'XML Signature' : 'JWS') + ' verifier behind ' +
             'this profile cannot check. This service accepts ' + accepted +
             '.';
    }
    log.debug("Leaving uploadedKeyProblem(). ECDSA.");
    return '';
  }
  if (type === 'ed25519' && !saml) {
    log.debug("Leaving uploadedKeyProblem(). Ed25519.");
    return '';
  }
  log.debug("Leaving uploadedKeyProblem(). An unusable key type.");
  return 'The certificate carries a "' + type + '" key, which the ' +
         (saml ? 'XML Signature' : 'JWS') + ' verifier behind this profile ' +
         'cannot check. This service accepts ' + accepted + '.';
}

// The JWS `alg` a JWK built from an uploaded key names, or '' where the key
// does not decide one. An RSA key signs RS256, RS384, PS256 or any of the
// others with equal right, and naming one on the JWK would be this service
// guessing what the application's signer does — so it names none. A curve
// decides its ECDSA algorithm (RFC 7518 section 3.4) and Ed25519 is EdDSA.
function uploadedJwsAlg(publicKey) {
  log.debug("Entering uploadedJwsAlg().");
  const type = publicKey.asymmetricKeyType;
  const details = publicKey.asymmetricKeyDetails || {};
  if (type === 'ec') {
    log.debug("Leaving uploadedJwsAlg(). A curve.");
    return UPLOAD_CURVES[String(details.namedCurve || '')] || '';
  }
  if (type === 'ed25519') {
    log.debug("Leaving uploadedJwsAlg(). EdDSA.");
    return 'EdDSA';
  }
  log.debug("Leaving uploadedJwsAlg(). None.");
  return '';
}

// Is `issuer` the certificate that signed `cert`? Names first, then the
// signature where node can check it. A signature node cannot check — a
// post-quantum issuer — falls back to the name match, and the link walk below
// then reports the signature for what it is rather than this function
// pretending the issuer was not supplied.
function issuedBy(cert, issuer) {
  log.debug("Entering issuedBy().");
  if (!namesChain(cert, issuer)) {
    log.debug("Leaving issuedBy(). The names differ.");
    return 0;
  }
  try {
    if (cert.checkIssued(issuer) &&
        stsCrypto.certificateSignedWith(cert, issuer.publicKey)) {
      log.debug("Leaving issuedBy(). It signed it.");
      return 2;
    }
  } catch (e) {
    log.debug("Caught in issuedBy(): " + ((e && e.message) || e));
    // A key node cannot read. Handled as a NAME match, for the reason above.
    log.debug("Leaving issuedBy(). The signature could not be checked here.");
    return 1;
  }
  log.debug("Leaving issuedBy(). The names match and the signature does not.");
  return 1;
}

// Does `cert` name `issuer` as its issuer? The two names compared as RFC
// 5280 section 7.1 compares them (`rdnsOfName()`: case, and leading,
// trailing and repeated spaces, do not count), not as node spells them —
// until #201 a chain whose names differed only in capitalisation or
// whitespace did not chain here (NIST PKITS 4.3.3-4.3.5, 4.3.11). Node's
// string comparison stands where the names cannot be read.
function namesChain(cert, issuer) {
  log.debug("Entering namesChain().");
  const a = certificateFromDer(cert.raw);
  const b = issuer === cert ? a : certificateFromDer(issuer.raw);
  const fa = a ? pathFactsOf(a) : null;
  const fb = b ? pathFactsOf(b) : null;
  const same = fa && fb && !fa.problem && !fb.problem
    ? fa.issuerRdns.join(',') === fb.subjectRdns.join(',')
    : cert.issuer === issuer.subject;
  log.debug("Leaving namesChain(). " + same);
  return same;
}

function selfSignedCert(cert) {
  log.debug("Entering selfSignedCert().");
  if (!namesChain(cert, cert)) {
    log.debug("Leaving selfSignedCert(). No.");
    return false;
  }
  try {
    const signed = stsCrypto.certificateSignedWith(cert, cert.publicKey);
    log.debug("Leaving selfSignedCert(). " + signed);
    return signed;
  } catch (e) {
    log.debug("Caught in selfSignedCert(): " + ((e && e.message) || e));
    // A key node cannot read: the names say self-issued, and verifyChain()
    // below checks the self-signature with `x509.js`.
    log.debug("Leaving selfSignedCert(). Unverifiable here.");
    return true;
  }
}

/**
 * Registers a certificate an operator uploads in place of an issued key
 * pair, after checking its chain.
 *
 * A leaf from this realm's authority may arrive alone; any other needs its
 * whole chain to a self-signed root. An upload carrying a private key is
 * refused.
 * @param realmId - the realm
 * @param opts - `certificatePem`, `chainPem`, `identifier`, `subjectKind`
 *   and `purpose`
 * @returns a promise of `{ ok: true, registered }` or a refusal
 */
async function registerCertificate(realmId, opts) {
  log.debug('Entering registerCertificate().');
  const id = realmIdOf(realmId);
  const options = opts || {};
  const identifier = String(options.identifier || '');
  // WHO IT IS FOR (2026-09-13): an application, as it was written for, or a
  // PERSON — whose key pair a certificate may now replace too. The kind
  // decides the `kid` prefix and which subjectAltName a certificate this
  // realm issued must carry; everything about the chain is the same.
  const subjectKind = subjectKindFor(options.subjectKind || 'application');
  if (!subjectKind) {
    log.debug('Leaving registerCertificate(). Unknown subject kind.');
    return uploadRefusal('STS-PKI-0012', '"' + options.subjectKind + '" is ' +
                         'not a kind of subject a certificate is registered ' +
                         'for. There are ' + SUBJECT_KIND_IDS.join(' and ') +
                         '.');
  }
  if (!identifier) {
    log.debug('Leaving registerCertificate(). No identifier.');
    return uploadRefusal('STS-PKI-0140', 'A certificate is registered FOR ' +
                         'something. Name the ' + subjectKind.id + ' it is ' +
                         'for.');
  }
  const purpose = purposeFor(options.purpose);
  if (!purpose) {
    log.debug('Leaving registerCertificate(). Unknown purpose.');
    return uploadRefusal('STS-PKI-0011', '"' + options.purpose + '" is not a ' +
                         'profile this service registers a signing ' +
                         'certificate for. It registers ' +
                         PURPOSE_IDS.join(' and ') + '.');
  }
  const given = pemBlocksOf(options.certificatePem);
  const supplied = pemBlocksOf(options.chainPem);
  const everything = given.concat(supplied);
  // A PRIVATE KEY IS REFUSED BY NAME. Dropping it and carrying on would leave
  // somebody believing the service now holds their key, and — the half that
  // matters — would say nothing to a person who has just pasted a private key
  // into a web form and should treat it as exposed.
  const keyBlock = everything.filter(function (one) {
    return /PRIVATE KEY/.test(one.label);
  })[0];
  if (keyBlock) {
    log.debug('Leaving registerCertificate(). A private key was uploaded.');
    return uploadRefusal('STS-PKI-0141', 'The upload carries a "' +
                         keyBlock.label + '" block. Uploading replaces the ' +
                         'key pair with a CERTIFICATE — the ' +
                         subjectKind.id + ' keeps its own private key and ' +
                         'this service never ' +
                         'holds it — so nothing was stored. If that key was ' +
                         'pasted here by mistake, treat it as exposed.');
  }
  const stray = everything.filter(function (one) {
    return one.label !== 'CERTIFICATE';
  })[0];
  if (stray) {
    log.debug('Leaving registerCertificate(). Not a certificate block.');
    return uploadRefusal('STS-PKI-0142', 'The upload carries a "' +
                         stray.label + '" block, and only CERTIFICATE blocks ' +
                         'are read: the leaf first, then the chain above it.');
  }
  if (!given.length) {
    log.debug('Leaving registerCertificate(). No certificate.');
    return uploadRefusal('STS-PKI-0142', 'No PEM certificate was uploaded. ' +
                         'Paste the leaf as "-----BEGIN CERTIFICATE-----" ' +
                         'and the chain above it in the same form.');
  }
  // Parsed once, deduplicated by DER — the same intermediate pasted into both
  // boxes is one certificate, not an extra one on the path.
  const parsed = [];
  const seen = {};
  for (let i = 0; i < everything.length; i++) {
    let cert;
    try {
      cert = stsCrypto.parseCertificate(everything[i].pem);
    } catch (e) {
      log.debug("Caught in registerCertificate(): " + ((e && e.message) || e));
      log.debug('Leaving registerCertificate(). An unreadable certificate.');
      return uploadRefusal('STS-PKI-0143', 'Certificate ' + (i + 1) + ' of ' +
                           everything.length + ' in the upload could not be ' +
                           'read: ' +
                           String((e && e.message) || e).replace(/\.+$/, '') +
                           '.');
    }
    const key = cert.raw.toString('base64');
    if (seen[key]) {
      continue;
    }
    seen[key] = true;
    parsed.push({ cert: cert, pem: cert.toString() });
  }
  const leaf = parsed[0];
  const nowMs = Date.now();
  if (leaf.cert.ca) {
    log.debug('Leaving registerCertificate(). The leaf is a CA.');
    return uploadRefusal('STS-PKI-0144', 'The first certificate, "' +
                         oneLineName(leaf.cert.subject) + '", is a ' +
                         'certificate authority (basicConstraints cA=TRUE). ' +
                         'The key pair an assertion is signed with is a ' +
                         'LEAF; put the ' + subjectKind.id + '\'s own ' +
                         'certificate first and its issuers after it.');
  }
  if (new Date(leaf.cert.validTo).getTime() < nowMs ||
      new Date(leaf.cert.validFrom).getTime() > nowMs) {
    log.debug('Leaving registerCertificate(). Outside its validity.');
    return uploadRefusal('STS-PKI-0145', 'The certificate "' +
                         oneLineName(leaf.cert.subject) + '" is valid from ' +
                         leaf.cert.validFrom + ' to ' + leaf.cert.validTo +
                         ', and it is not valid now. A key pair registered ' +
                         'outside its validity would verify nothing.');
  }
  const keyProblem = uploadedKeyProblem(leaf.cert.publicKey, purpose.id);
  if (keyProblem) {
    log.debug('Leaving registerCertificate(). An unusable key.');
    return uploadRefusal('STS-PKI-0146', keyProblem);
  }

  // A SELF-SIGNED LEAF HAS NO CHAIN TO BE COMPLETE. It is its own issuer, so
  // "the full trust chain" is the certificate itself and nothing vouched for
  // it — which is what the attributes a party REGISTERS by value are for
  // (`oauthJwks`, `oauthSamlAssertionSigningCertificate`), and not what this
  // door, which replaces the key pair a certificate authority stands behind,
  // is for.
  if (selfSignedCert(leaf.cert)) {
    log.debug('Leaving registerCertificate(). A self-signed leaf.');
    return uploadRefusal('STS-PKI-0147', 'The certificate "' +
                         oneLineName(leaf.cert.subject) + '" is self-signed, ' +
                         'so no certificate authority vouches for it and ' +
                         'there is no chain to check. Upload a certificate ' +
                         'issued by this realm\'s certificate authority or ' +
                         'by another one, with that authority\'s chain' +
                         (subjectKind.id === 'person'
                           // A PERSON HAS NO BY-VALUE DOOR. Their entry holds
                           // the one key pair this set describes, and a key
                           // nobody vouched for is not a credential this
                           // service will register for somebody.
                           ? '. A person has no by-value registration, so ' +
                             'a self-signed key cannot be used for one.'
                           : ' — or register a self-signed key by value on ' +
                             (purpose.id === 'saml'
                               ? 'oauthSamlAssertionSigningCertificate'
                               : 'oauthJwks') + '.'));
  }

  // -------------------------------------------------------------------------
  // THE PATH. Built by ISSUER rather than by the order things were pasted in,
  // because nobody agrees on that order and a refusal for it would be a
  // refusal about formatting. Candidates are what was uploaded and, where this
  // realm has a certificate authority, its own tiers — so a leaf this realm
  // issued needs nothing uploaded above it. `pathByIssuer()` is shared with
  // `verifySignerChain()`, which builds the same path every time the key is
  // USED, so the registration and the use cannot disagree about it.
  // -------------------------------------------------------------------------
  const candidates = parsed.slice(1).map(function (one) {
    return { cert: one.cert, pem: one.pem, uploaded: true };
  }).concat(realmCandidatesFor(id));
  const root = serviceRoot();
  const built = pathByIssuer({ cert: leaf.cert, pem: leaf.pem,
                               uploaded: true }, candidates);
  const path = built.path;
  const used = built.used;
  const top = path[path.length - 1].cert;
  if (path.length === 1 || !selfSignedCert(top)) {
    log.debug('Leaving registerCertificate(). An incomplete chain.');
    return uploadRefusal('STS-PKI-0147', 'The chain is incomplete: nothing ' +
                         'uploaded issued "' + oneLineName(top.subject) +
                         '" (its issuer is "' + oneLineName(top.issuer) +
                         '"). A certificate from a certificate authority ' +
                         'other than this realm\'s must be uploaded with its ' +
                         'WHOLE chain — every intermediate and the ' +
                         'self-signed root — so that this service can verify ' +
                         'who vouched for the key and check every list that ' +
                         'could revoke it.');
  }
  const leftover = candidates.filter(function (candidate, index) {
    return candidate.uploaded && !used[index];
  })[0];
  if (leftover) {
    log.debug('Leaving registerCertificate(). An unrelated certificate.');
    return uploadRefusal('STS-PKI-0148', 'The certificate "' +
                         oneLineName(leftover.cert.subject) + '" was ' +
                         'uploaded and is not on the path from "' +
                         oneLineName(leaf.cert.subject) + '" to its root. ' +
                         'Upload the leaf and exactly the chain above it, so ' +
                         'that what is stored is the path that was checked.');
  }

  const ours = root && stsCrypto.stripPem(path[path.length - 1].pem) ===
                       stsCrypto.stripPem(root.certificatePem);
  let source;
  let storedChain;
  let revocation = null;
  if (ours) {
    // THE REALM BOUNDARY. `verifyLeaf()` is the one function that decides
    // whether a path anchored at this service's Root belongs to THIS realm,
    // and asking anything else would be a second answer to that question.
    const verdict = await verifyLeaf(id, leaf.pem, path.slice(1).map(
        function (one) { return one.pem; }));
    if (!verdict.ok) {
      log.debug('Leaving registerCertificate(). This service\'s own chain ' +
                'was refused.');
      return uploadRefusal(errorCodes.codeOf(verdict) || 'STS-PKI-0149',
                           'The certificate chains to this service\'s own ' +
                           'Root CA and was refused: ' + verdict.why);
    }
    // THE SUBJECT THE CERTIFICATE NAMES (2026-09-13). A leaf this realm issued
    // carries `urn:sts:application:<id>` or `urn:sts:person:<name>`, and
    // `assertion_grant.js` reads that URI off a presented `x5c` to decide
    // whether the signer may assert about anybody. Two registrations would
    // WIDEN whoever holds the key, and both are refused:
    //
    //   * FOR A PERSON, a leaf naming anybody else — another person's, whose
    //     holder could then assert as this one, or an application's. A person's
    //     key pair is ONE PERSON's credential; that is the whole rule
    //     `person_assertions.js` exists for.
    //   * FOR AN APPLICATION, a leaf naming a PERSON — whose holder would then
    //     speak for whoever the application may speak for, which is the
    //     authority the person rule withholds.
    //
    // One application's leaf registered for another stays allowed, as it was
    // on the day uploads arrived: an operator moving an application's key is
    // making the same decision an external certificate is. A leaf naming no
    // subject of this service (one the Certificate & Key pane authored)
    // carries no such claim, and is registered on the entry's word alone.
    //
    // A SERVICE ACCOUNT IS A PERSON HERE (#1827): `urn:sts:sa:<name>` is a
    // person's name on both sides of the rule — a person's upload may carry
    // its own name in either spelling (one issued before the entry became a
    // service account says `urn:sts:person:`, and still works), and an
    // application's may carry neither. What the `sa` spelling adds is one
    // claim the directory can check: that the entry IS a service account.
    // A leaf saying so of somebody who is not is refused (STS-PKI-0277),
    // since this realm's authority writes it only for one.
    const parsedNames = SubjectUrn.namesIn(
      String(leaf.cert.subjectAltName || ''), ['application', 'person', 'sa']);
    const named = parsedNames.map(function (one) { return one.uri; });
    const wanted = subjectKind.urnPrefix + identifier;
    const widens = subjectKind.id === 'person'
      ? named.length && !parsedNames.some(function (one) {
        return SubjectUrn.sameHolder(one.uri, wanted);
      })
      : parsedNames.some(function (one) { return one.kind === 'person'; });
    if (!widens && subjectKind.id === 'person' &&
        parsedNames.some(SubjectUrn.isServiceAccountForm) &&
        !personIsServiceAccount(id, identifier)) {
      log.debug('Leaving registerCertificate(). It names a service account ' +
                'that is not one.');
      return uploadRefusal('STS-PKI-0277', 'The certificate was issued by ' +
                           'this realm\'s certificate authority as a SERVICE ' +
                           'ACCOUNT\'s (' + SubjectUrn.forPerson(identifier,
                                                                 true) +
                           '), and "' + identifier + '" is not a service ' +
                           'account in this realm. This service writes that ' +
                           'name only for a service account, so a person ' +
                           'who is not one cannot hold such a certificate.');
    }
    if (widens) {
      log.debug('Leaving registerCertificate(). It names another subject.');
      return uploadRefusal('STS-PKI-0155', 'The certificate was issued by ' +
                           'this realm\'s certificate authority to ' +
                           named.map(function (one) {
                             return '"' + one + '"';
                           }).join(' and ') + ', and it is being registered ' +
                           'for "' + wanted + '". A certificate this service ' +
                           'issued says in its subjectAltName who it belongs ' +
                           'to, and the token endpoint reads that name; ' +
                           (subjectKind.id === 'person'
                             ? 'a person\'s key pair is that one person\'s ' +
                               'credential, and registering somebody else\'s ' +
                               'would let its holder assert as them. '
                             : 'a person\'s certificate registered for an ' +
                               'application would let that person speak for ' +
                               'others. ') +
                           'Issue a key pair to this ' + subjectKind.id +
                           ' instead.');
    }
    source = 'uploaded-realm-ca';
    revocation = verdict.revocation || null;
    // The issued convention: the Root is an anchor handed over out of band,
    // so it is not carried in the chain.
    storedChain = path.slice(1).filter(function (one) {
      return stsCrypto.stripPem(one.pem) !==
             stsCrypto.stripPem(root.certificatePem);
    }).map(function (one) { return one.pem; });
  } else {
    const pems = path.map(function (one) { return one.pem; });
    let links;
    try {
      links = await stsCrypto.x509VerifyChain(pems);
    } catch (e) {
      log.debug("Caught in registerCertificate(): " + ((e && e.message) || e));
      log.debug('Leaving registerCertificate(). The path would not parse.');
      return uploadRefusal('STS-PKI-0143', 'The chain could not be read: ' +
                           String((e && e.message) || e).replace(/\.+$/, '') +
                           '.');
    }
    for (let i = 0; i < links.length; i++) {
      const link = links[i];
      const problem = !link.signatureValid
        ? 'is not signed by "' + link.signedBy + '"' +
          (link.error ? ' (' + link.error + ')' : '')
        : !link.namesMatch
          ? 'names "' + link.issuer + '" as its issuer and the next ' +
            'certificate is "' + link.signedBy + '"'
          : link.expired ? 'has expired'
            : link.notYetValid ? 'is not valid yet' : '';
      if (problem) {
        log.debug('Leaving registerCertificate(). Link ' + i + ' failed.');
        return uploadRefusal('STS-PKI-0150', 'The chain does not verify: "' +
                             link.subject + '" ' + problem + '.');
      }
    }
    // EVERY ISSUER MUST BE ALLOWED TO ISSUE. A chain whose "intermediate" is
    // somebody's end-entity certificate verifies every signature and vouches
    // for nothing — the oldest chain-validation bug there is, and the one a
    // signature walk alone does not see. `authorityProblem()` is the one set
    // of rules; `verifyLeaf()` and `verifySignerChain()` ask it too.
    const issuerProblem = await authorityProblem(path.map(function (one) {
      return one.pem;
    }), links);
    if (issuerProblem) {
      log.debug('Leaving registerCertificate(). An issuer may not issue.');
      return uploadRefusal(authorityCode(issuerProblem, 'STS-PKI-0151'),
        authoritySentence(issuerProblem,
                          oneLineName(path[issuerProblem.index].cert
                            .subject)));
    }
    // A WRONG ALTERNATIVE SIGNATURE IS REFUSED HERE TOO (#68) — the foreign
    // rule of `alternativeProblem()`: somebody else's hybrid CA may issue a
    // classical leaf, and may not issue a leaf whose second signature fails.
    const altProblem = await alternativeProblem(path.map(function (one) {
      return one.pem;
    }), links, { required: false });
    if (altProblem) {
      log.debug('Leaving registerCertificate(). A wrong alternative ' +
                'signature.');
      return uploadRefusal('STS-PKI-0201', alternativeSentence(altProblem,
        oneLineName(path[altProblem.index].cert.subject)));
    }
    if (!stsCrypto.x509KeyUsagePermits(links[0].keyUsage, 'digitalSignature')) {
      log.debug('Leaving registerCertificate(). No digitalSignature.');
      return uploadRefusal('STS-PKI-0146', 'The certificate "' +
                           oneLineName(leaf.cert.subject) + '" carries a ' +
                           'KeyUsage that does not permit digitalSignature, ' +
                           'so its key may not sign an assertion.');
    }
    // REVOCATION, the way a registered certificate is checked when it is used
    // — `revocation_status.js`'s own door for exactly this, so an upload is
    // refused for what would refuse its first assertion. Lazily required, for
    // the cycle `verifyLeaf()` already records.
    revocation = await require('./revocation_status').registeredVerdictFor({
      certificate: leaf.pem,
      chain: path.slice(1).map(function (one) { return one.pem; }),
      source: 'the certificate uploaded for "' + identifier + '"'
    });
    if (revocation && revocation.refused) {
      log.debug('Leaving registerCertificate(). Refused on revocation.');
      return uploadRefusal(errorCodes.codeOf(revocation) || 'STS-PKI-0152',
                           'The chain verifies and was REFUSED ON ' +
                           'REVOCATION: ' + revocation.why);
    }
    source = 'uploaded-external-ca';
    storedChain = path.slice(1).map(function (one) { return one.pem; });
  }

  const publicJwk = stsCrypto.exportJwk(leaf.cert.publicKey);
  publicJwk.kid = subjectKind.kidPrefix +
                  stsCrypto.jwkThumbprint(publicJwk, { truncate: 16 });
  publicJwk.use = 'sig';
  const jwsAlg = uploadedJwsAlg(leaf.cert.publicKey);
  if (jwsAlg) {
    publicJwk.alg = jwsAlg;
  }
  // Through the service Root where it signs the stored chain (#1064); an
  // uploaded chain under a foreign Root is reported as it came.
  publicJwk.x5c = chainThroughRoot(leaf.pem, storedChain)
    .map(stsCrypto.stripPem);
  publicJwk['x5t#S256'] = stsCrypto.certificateThumbprint(leaf.pem,
                                                          { format:
                                                              'base64url' });
  const details = leaf.cert.publicKey.asymmetricKeyDetails || {};
  const record = {
    identifier: identifier,
    realm: id,
    purpose: purpose.id,
    purposeLabel: purpose.label,
    subjectKind: subjectKind.id,
    source: source,
    kid: publicJwk.kid,
    keyAlg: leaf.cert.publicKey.asymmetricKeyType +
            (details.modulusLength ? '-' + details.modulusLength : '') +
            (details.namedCurve ? '-' + details.namedCurve : ''),
    jwsAlg: jwsAlg,
    subject: oneLineName(leaf.cert.subject),
    issuer: oneLineName(leaf.cert.issuer),
    serialHex: String(leaf.cert.serialNumber || '').toLowerCase(),
    notBefore: new Date(leaf.cert.validFrom).toISOString(),
    notAfter: new Date(leaf.cert.validTo).toISOString(),
    certificatePem: leaf.pem,
    chainPem: storedChain,
    chainSubjects: path.slice(1).map(function (one) {
      return oneLineName(one.cert.subject);
    }),
    privateKeyPem: '',
    publicJwk: publicJwk,
    jwks: { keys: [publicJwk] },
    thumbprint: thumbprintOf(leaf.pem),
    certificateThumbprint: stsCrypto.certificateThumbprint(leaf.pem,
                                                           { format:
                                                               'base64url' }),
    revocation: revocation ? { status: revocation.status || '',
                               policy: revocation.policy || '' } : null,
    registeredAt: nowMs
  };
  log.info('pki: a ' + source + ' certificate was registered for the ' +
           subjectKind.id + ' "' +
           identifier + '" in the "' + id + '" realm for ' + purpose.label +
           '. subject=' + record.subject + ', issuer=' + record.issuer +
           ', kid=' + record.kid + ', expires ' + record.notAfter + '.');
  // One rule at the upload door and the use door, under paranoid PKI mode
  // (#1360): the same fields, before it is written down.
  const paranoid = require('./certificate_trust')
    .registrationProblem('jose-signer', leaf.pem);
  if (paranoid) {
    log.debug('Leaving registerCertificate(). Paranoid: ' + paranoid.code);
    return uploadRefusal(paranoid.code, paranoid.why);
  }
  log.debug('Leaving registerCertificate(). ' + source);
  return { ok: true, registered: record };
}

// This realm's own tiers and the service Root, as path candidates — so a leaf
// this realm issued needs nothing registered above it.
function realmCandidatesFor(id) {
  log.debug("Entering realmCandidatesFor().");
  const out = [];
  const push = function (pem) {
    log.debug("Entering push().");
    try {
      out.push({ cert: stsCrypto.parseCertificate(pem), pem: pem,
                 uploaded: false });
    } catch (e) {
      // A tier node cannot read is not a candidate; the path simply does not
      // continue through it, and the refusal below names what is missing.
      log.debug("Caught in push(): " + ((e && e.message) || e));
    }
    log.debug("Leaving push().");
  };
  const row = rawChainFor(id);
  if (row) {
    Object.keys(row.issuing || {}).forEach(function (useCaseId) {
      push(row.issuing[useCaseId].certificatePem);
    });
    if (row.intermediate) {
      push(row.intermediate.certificatePem);
    }
  }
  const root = serviceRoot();
  if (root) {
    push(root.certificatePem);
  }
  log.debug("Leaving realmCandidatesFor(). " + out.length + " candidate(s).");
  return out;
}

// Walk from `leafEntry` up through `candidates` by ISSUER — names first, then
// the signature where node can check it — stopping at a self-signed
// certificate or where nothing continues the path.
function pathByIssuer(leafEntry, candidates) {
  log.debug("Entering pathByIssuer(). " + candidates.length + " candidate(s).");
  const path = [leafEntry];
  const used = {};
  for (let hop = 0; hop < 10; hop++) {
    const top = path[path.length - 1].cert;
    if (hop > 0 && selfSignedCert(top)) {
      break;
    }
    let best = null;
    let bestScore = 0;
    candidates.forEach(function (candidate, index) {
      if (used[index]) {
        return;
      }
      const score = issuedBy(top, candidate.cert);
      if (score > bestScore) {
        best = index;
        bestScore = score;
      }
    });
    if (best === null) {
      break;
    }
    used[best] = true;
    path.push(candidates[best]);
  }
  log.debug("Leaving pathByIssuer(). " + path.length + " certificate(s).");
  return { path: path, used: used };
}

// One certificate out of whatever spelling a registration holds it in: a PEM
// block, or the base64 DER an `x5c` member carries. '' where there is none.
function certificatePemOf(value) {
  log.debug("Entering certificatePemOf().");
  const text = String(value || '').trim();
  if (!text) {
    log.debug("Leaving certificatePemOf(). Nothing.");
    return '';
  }
  if (/-----BEGIN/.test(text)) {
    const blocks = pemBlocksOf(text).filter(function (one) {
      return one.label === 'CERTIFICATE';
    });
    log.debug("Leaving certificatePemOf(). PEM.");
    return blocks.length ? blocks[0].pem : '';
  }
  log.debug("Leaving certificatePemOf(). Base64 DER.");
  return '-----BEGIN CERTIFICATE-----\n' +
         text.replace(/\s+/g, '').replace(/(.{64})/g, '$1\n')
           .replace(/\n$/, '') +
         '\n-----END CERTIFICATE-----\n';
}

// Every certificate in a registered chain, however it was held: an array of
// PEM or base64 members, or one text of PEM blocks.
function chainPemsOf(value) {
  log.debug("Entering chainPemsOf().");
  const out = [];
  (Array.isArray(value) ? value : [value]).forEach(function (one) {
    const text = String(one || '').trim();
    if (!text) {
      return;
    }
    if (/-----BEGIN/.test(text)) {
      pemBlocksOf(text).forEach(function (block) {
        if (block.label === 'CERTIFICATE') {
          out.push(block.pem);
        }
      });
      return;
    }
    out.push(certificatePemOf(text));
  });
  log.debug("Leaving chainPemsOf(). " + out.length + " certificate(s).");
  return out;
}

// The SubjectPublicKeyInfo a certificate carries, as DER. node's reading where
// it has one, pkijs's where OpenSSL cannot parse the key (a post-quantum one).
function certificateSpkiDer(pem) {
  log.debug("Entering certificateSpkiDer().");
  try {
    const der = stsCrypto.exportSpkiDer(
      stsCrypto.parseCertificate(pem).publicKey);
    log.debug("Leaving certificateSpkiDer(). node.");
    return der;
  } catch (e) {
    log.debug("Caught in certificateSpkiDer(): " + ((e && e.message) || e));
  }
  const cert = pkijs.Certificate.fromBER(
    Buffer.from(stsCrypto.stripPem(pem), 'base64'));
  log.debug("Leaving certificateSpkiDer(). pkijs.");
  return Buffer.from(cert.subjectPublicKeyInfo.toSchema().toBER(false));
}

// Does the certificate hold THIS key? RFC 7517 section 4.7: the key in the
// first `x5c` certificate MUST match the key the JWK represents. Without it a
// registration could carry somebody's perfectly valid chain beside a key that
// chain never vouched for, and the check below would validate a certificate
// that has nothing to do with the signature.
function certificateHoldsKey(pem, key) {
  log.debug("Entering certificateHoldsKey().");
  let want;
  try {
    if (key && key.kty === 'AKP') {
      want = Buffer.from(stsCrypto.stripPem(pqSubjectPublicKeyPem(key.alg,
                                                                  key)),
                         'base64');
    } else if (key && typeof key.export === 'function') {
      want = stsCrypto.exportSpkiDer(key);
    } else {
      const jwk = Object.assign({}, key);
      delete jwk.x5c;
      want = stsCrypto.exportSpkiDer(stsCrypto.publicKeyFromJwk(jwk));
    }
    const held = certificateSpkiDer(pem);
    const same = Buffer.isBuffer(held) && held.equals(want);
    log.debug("Leaving certificateHoldsKey(). " + same);
    return same;
  } catch (e) {
    log.debug("Caught in certificateHoldsKey(): " + ((e && e.message) || e));
    // A key that cannot be compared is not a key that matched.
    log.debug("Leaving certificateHoldsKey(). Could not compare.");
    return false;
  }
}

// ===========================================================================
// THE SIGNER CERTIFICATE'S WHOLE CHAIN, VALIDATED WHERE THE SIGNATURE IS
// (2026-09-13).
//
// **UNTIL THIS DATE A REGISTERED CERTIFICATE'S CHAIN WAS CHECKED ONCE, WHEN IT
// WAS REGISTERED, AND NEVER AGAIN.** An RFC 7523 key out of `oauthJwks`,
// `oauthAssertionJwks` or `stsAssertionJwks` carrying an `x5c`, and an RFC 7522
// certificate registered by value or issued, verified an assertion and then got
// a REVOCATION check and nothing else. A certificate expires; an Intermediate
// above it expires; an operator replaces the Root and every branch under it; a
// JWKS pasted by hand carries whatever chain somebody typed — and every one of
// those went on signing assertions this service believed, because the only
// time anything looked at the path was the day it was written down. The one
// certificate that WAS path-checked at every use, a presented `x5c` header, was
// checked for signatures and never for who was entitled to make them (see
// `authorityProblem()`).
//
// So this is asked by all three verifiers — `oauth-oidc/assertion_grant.js`,
// `client_auth.js` and `saml_assertion_grant.js` — AFTER the signature has
// verified and BEFORE revocation and before any claim is believed. What
// anchors the chain is decided by who issued the leaf, and there are three
// answers:
//
//   `realm`            the path ends at this service's Root and passes through
//                      THIS realm's Intermediate. `verifyLeaf()` decides it,
//                      because it is the one function that says what belongs
//                      to a realm; a leaf may be registered alone.
//   `registered-root`  the path ends at a SELF-SIGNED ROOT that was registered
//                      with the certificate. The registration is the trust
//                      decision, which is the rule `registerCertificate()`
//                      applies to an upload and is held to again here: every
//                      signature, every issuer name, every validity window,
//                      every issuer a CA permitted to sign within its path
//                      length, and a leaf that is not a CA and may sign. A
//                      chain that does NOT reach a self-signed root is refused
//                      as incomplete — nothing here fetches an issuer to finish
//                      it, because a certificate fetched from an address inside
//                      the certificate is not one anybody registered.
//   `pinned`           the certificate is itself self-signed. It is its own
//                      whole chain, so its self-signature and validity are what
//                      is checked, and a cA=TRUE on it is NOT refused: every
//                      `openssl req -x509` certificate carries one, and a key
//                      pinned by value is not being asked to issue anything.
//
// `material.key`, where the certificate rides beside a key (a JWK), must be the
// key the certificate holds — RFC 7517 section 4.7.
//
// **REFUSED IN BOTH MODES.** The signature is the whole security of both
// grants, and a signature checked against a chain that does not hold is not a
// signature this service may believe — the reason the registered-issuer
// refusal beside it is on by default and has no mode.
//
// A bare key has no certificate and is not asked about: RFC 7523 permits one,
// and there is nothing to chain.
// ===========================================================================
/**
 * Validates the chain of an RFC 7523 or RFC 7522 signer's certificate,
 * after its signature has verified.
 *
 * The anchor is `realm` (this realm's hierarchy), `registered-root` (a
 * self-signed root registered with it) or `pinned` (a self-signed
 * certificate). Refused in both modes.
 * @param realmId - the realm
 * @param material - `certificate`, `chain`, `key`, `source` and `index`
 * @returns a promise of `{ ok: true, anchor, links, path, ... }` or
 *   `{ ok: false, why }`
 */
async function verifySignerChain(realmId, material) {
  log.debug('Entering verifySignerChain().');
  const id = realmIdOf(realmId);
  const m = material || {};
  const source = m.source || 'the registered certificate';
  // The code rides on the verdict under the error-code Symbol and the caller
  // marks its response with it, so the audit row carries it and writes the one
  // log line (`audit.js`'s rule); a second line here would be the same failure
  // logged twice.
  const refuse = function (code, why, extra) {
    log.debug("Entering refuse(). code=" + code);
    log.debug("Leaving refuse().");
    return errorCodes.mark(Object.assign({ ok: false, why: why }, extra || {}),
                           code);
  };
  const leafPem = certificatePemOf(m.certificate);
  if (!leafPem) {
    log.debug('Leaving verifySignerChain(). No certificate.');
    return refuse('STS-PKI-0161', 'There is no certificate to validate — ' +
                  source + ' holds nothing readable where one is expected.');
  }
  const entryOf = function (pem, uploaded) {
    log.debug("Entering entryOf().");
    const cert = stsCrypto.parseCertificate(pem);
    log.debug("Leaving entryOf().");
    return { cert: cert, pem: cert.toString(), uploaded: uploaded };
  };
  let leaf;
  const registered = [];
  try {
    leaf = entryOf(leafPem, true);
    chainPemsOf(m.chain).forEach(function (pem) {
      const one = entryOf(pem, true);
      if (stsCrypto.stripPem(one.pem) !== stsCrypto.stripPem(leaf.pem)) {
        registered.push(one);
      }
    });
  } catch (e) {
    log.debug("Caught in verifySignerChain(): " + ((e && e.message) || e));
    log.debug('Leaving verifySignerChain(). Unreadable.');
    return refuse('STS-PKI-0161', 'A certificate in ' + source + ' could not ' +
                  'be read: ' +
                  String((e && e.message) || e).replace(/\.+$/, '') + '.');
  }
  const leafName = oneLineName(leaf.cert.subject);

  if (m.key && !certificateHoldsKey(leaf.pem, m.key)) {
    log.debug('Leaving verifySignerChain(). The key is not the ' +
              'certificate\'s.');
    return refuse('STS-PKI-0160', 'The certificate "' + leafName + '" in ' +
                  source + ' does not hold the key that verified the ' +
                  'signature. RFC 7517 section 4.7 requires the first x5c ' +
                  'certificate to hold the key the JWK represents; a chain ' +
                  'beside a different key vouches for nothing about it.');
  }

  const linkProblem = function (links) {
    log.debug("Entering linkProblem().");
    for (let i = 0; i < links.length; i++) {
      const link = links[i];
      const problem = !link.signatureValid
        ? 'is not signed by "' + link.signedBy + '"' +
          (link.error ? ' (' + link.error + ')' : '')
        : !link.namesMatch
          ? 'names "' + link.issuer + '" as its issuer and the next ' +
            'certificate is "' + link.signedBy + '"'
          : link.expired ? 'has expired'
            : link.notYetValid ? 'is not valid yet' : '';
      if (problem) {
        log.debug("Leaving linkProblem(). Link " + i + ".");
        return '"' + link.subject + '" ' + problem;
      }
    }
    log.debug("Leaving linkProblem(). None.");
    return '';
  };

  // --- PINNED: a self-signed certificate is its own chain -------------------
  if (selfSignedCert(leaf.cert)) {
    let links;
    try {
      links = await stsCrypto.x509VerifyChain([leaf.pem]);
    } catch (e) {
      log.debug("Caught in verifySignerChain(): " + ((e && e.message) || e));
      log.debug('Leaving verifySignerChain(). The pinned certificate would ' +
                'not parse.');
      return refuse('STS-PKI-0161', 'The certificate "' + leafName + '" in ' +
                    source + ' could not be read: ' +
                    String((e && e.message) || e).replace(/\.+$/, '') + '.');
    }
    const broken = linkProblem(links);
    if (broken) {
      log.debug('Leaving verifySignerChain(). The pinned certificate fails.');
      return refuse('STS-PKI-0157', 'The self-signed certificate ' + broken +
                    '. A certificate registered by value is its own whole ' +
                    'chain, and it has to hold.', { links: links });
    }
    // The rules a certificate is held to on its own (#201): a pinned
    // certificate carrying a critical extension nothing here implements is
    // refused as it would be anywhere on a path.
    const alone = await authorityProblem([leaf.pem], links);
    if (alone) {
      log.debug('Leaving verifySignerChain(). The pinned certificate ' +
                'breaks a rule.');
      return refuse(authorityCode(alone, 'STS-PKI-0157'),
                    authoritySentence(alone, leafName), { links: links });
    }
    const signs = await signerProblem(leaf.pem, links, { allowCa: true });
    if (signs) {
      log.debug('Leaving verifySignerChain(). The pinned key may not sign.');
      return refuse('STS-PKI-0159', signerSentence(signs, leafName),
                    { links: links });
    }
    log.debug('Leaving verifySignerChain(). Pinned.');
    return { ok: true, anchor: 'pinned', links: links,
             path: [leafName] };
  }

  // --- the path, built by issuer --------------------------------------------
  const root = serviceRoot();
  const built = pathByIssuer(leaf, registered.concat(realmCandidatesFor(id)));
  const path = built.path;
  const top = path[path.length - 1];
  const subjects = path.map(function (one) {
    return oneLineName(one.cert.subject);
  });

  // --- THIS SERVICE'S OWN ROOT: the realm decides ---------------------------
  if (root && stsCrypto.stripPem(top.pem) ===
              stsCrypto.stripPem(root.certificatePem)) {
    const verdict = await verifyLeaf(id, leaf.pem, path.slice(1)
      .map(function (one) { return one.pem; }), { revocation: false });
    if (!verdict.ok) {
      log.debug('Leaving verifySignerChain(). Refused by the realm path ' +
                'check.');
      return refuse(errorCodes.codeOf(verdict) || 'STS-PKI-0157',
                    'The certificate "' + leafName + '" chains to this ' +
                    'service\'s Root CA and the path was refused: ' +
                    verdict.why, { links: verdict.links || [],
                                   path: subjects });
    }
    log.debug('Leaving verifySignerChain(). Anchored in this realm.');
    return { ok: true, anchor: 'realm', links: verdict.links, path: subjects,
             revocation: verdict.revocation || null };
  }

  // --- ANYBODY ELSE'S: a path to a registered self-signed root -------------
  //
  // **BUILT BY `verifyPathToAnchors()` SINCE #201**, the self-signed
  // certificates registered with the key as its anchors and the rest as
  // intermediates. The greedy walk above answers only whether the path ends
  // at this service's Root; as the builder of a foreign path it took the
  // first issuer whose name matched and never the next, so an expired
  // sibling or a cross-certificate registered beside the right one refused a
  // chain that held, and it held the path to cA, keyCertSign and
  // pathLenConstraint and nothing else — a registered chain through a CA
  // whose nameConstraints excluded the leaf verified assertions (x509-limbo,
  // `tests/x509_limbo.js`). The anchors are what the operator registered,
  // which is the trust decision `registerCertificate()` records.
  const anchors = registered.filter(function (one) {
    return selfSignedCert(one.cert);
  }).map(function (one) {
    return certificateFromDer(one.cert.raw);
  }).filter(Boolean);
  if (!anchors.length || path.length === 1) {
    log.debug('Leaving verifySignerChain(). Incomplete.');
    return refuse('STS-PKI-0156', 'The chain of "' + leafName + '" in ' +
                  source + ' is incomplete: nothing registered with it ' +
                  'issued "' + oneLineName(top.cert.subject) + '" (its ' +
                  'issuer is "' + oneLineName(top.cert.issuer) + '"). A ' +
                  'certificate that is not this realm\'s must be registered ' +
                  'with its WHOLE chain, up to and including the ' +
                  'self-signed root, and the whole chain is validated every ' +
                  'time the key verifies a signature.',
                  { path: subjects });
  }
  const intermediates = registered.filter(function (one) {
    return !selfSignedCert(one.cert);
  }).map(function (one) {
    return one.cert.raw;
  });
  const foreign = await verifyPathToAnchors(leaf.cert.raw, intermediates,
                                          anchors, {});
  if (!foreign.ok) {
    const code = foreign.check === 'no-path' || foreign.check === 'exhausted'
      ? 'STS-PKI-0156'
      : (foreign.check === 'signature' || foreign.check === 'validity')
        ? 'STS-PKI-0157'
        : authorityCode({ check: foreign.check }, 'STS-PKI-0158');
    log.debug('Leaving verifySignerChain(). The path was refused (' +
              foreign.check + ').');
    return refuse(code, 'The chain of "' + leafName + '" in ' + source +
                  ' does not hold: ' + foreign.reason + '.',
                  { path: subjects });
  }
  const chainPems = foreign.chain.map(function (one) { return one.pem; });
  const chainSubjects = foreign.chain.map(function (one) {
    return oneLineName(one.x509.subject);
  });
  let links;
  try {
    links = await stsCrypto.x509VerifyChain(chainPems);
  } catch (e) {
    log.debug("Caught in verifySignerChain(): " + ((e && e.message) || e));
    log.debug('Leaving verifySignerChain(). The path would not parse.');
    return refuse('STS-PKI-0161', 'The chain of "' + leafName + '" could not ' +
                  'be read: ' +
                  String((e && e.message) || e).replace(/\.+$/, '') +
                  '.', { path: chainSubjects });
  }
  // The foreign rule of `alternativeProblem()` (#68): wrong is refused.
  const altProblem = await alternativeProblem(chainPems, links,
                                              { required: false });
  if (altProblem) {
    log.debug('Leaving verifySignerChain(). A wrong alternative signature.');
    return refuse('STS-PKI-0201', alternativeSentence(altProblem,
                    chainSubjects[altProblem.index]),
                  { links: links, path: chainSubjects });
  }
  const signs = await signerProblem(leaf.pem, links);
  if (signs) {
    log.debug('Leaving verifySignerChain(). The leaf may not sign.');
    return refuse('STS-PKI-0159', signerSentence(signs, leafName),
                  { links: links, path: chainSubjects });
  }
  log.debug('Leaving verifySignerChain(). Anchored at a registered root.');
  return { ok: true, anchor: 'registered-root', links: links,
           path: chainSubjects, chain: chainPems };
}

// A short sentence for a door's log line and audit detail.
/**
 * Summarises a `verifySignerChain()` verdict in a short sentence for a log
 * line and audit detail.
 *
 * @param verdict - the verdict
 * @returns the sentence
 */
function signerChainSummary(verdict) {
  log.debug("Entering signerChainSummary().");
  if (!verdict) {
    log.debug("Leaving signerChainSummary(). No verdict.");
    return 'chain: not checked (no certificate)';
  }
  log.debug("Leaving signerChainSummary().");
  return verdict.ok
    ? 'chain: valid, anchored ' + ({ realm: 'in this realm',
                                     'registered-root':
                                       'at the registered root',
                                     pinned: 'as a pinned certificate' }
                                   [verdict.anchor] || verdict.anchor) +
      ' (' + (verdict.path || []).length + ' certificate(s))'
    : 'chain: refused — ' + verdict.why;
}

// ---------------------------------------------------------------------------
// THROW THE HIERARCHY AWAY. Destructive and it says so: every certificate
// issued from it stops chaining to anything the moment this returns, and this
// service holds no copy of what was issued, so nothing here can list what
// broke.
// ---------------------------------------------------------------------------
/**
 * Throws a realm's hierarchy away.
 *
 * Destructive: every certificate issued from it stops chaining.
 * @param realmId - the realm
 * @returns `{ ok: true, issuedCount }` or `{ ok: false, errors }`
 */
function clearChain(realmId) {
  log.debug('Entering clearChain().');
  const id = realmIdOf(realmId);
  const held = rawChainFor(id);
  if (!held) {
    log.debug('Leaving clearChain(). Nothing to clear.');
    return errorCodes.mark({ ok: false,
             errors: ['The "' + (id || 'default') + '" realm has no ' +
                      'certificate authority.'] }, 'STS-PKI-0008');
  }
  // THE OBJECT STORE SURVIVES THIS, which is the other half of what
  // `buildChain()` does with it. Removing the hierarchy is a statement about
  // the three tiers; a workbench object is somebody's own key pair, possibly
  // self-signed and owing nothing to those tiers at all, and taking them away
  // together would make one button mean two things. `saveRow()` removes the
  // row outright where nothing is left, so a realm with no objects behaves
  // exactly as it did before this store existed.
  // **THE BRANCH IS WHAT IS REMOVED, AND `tiers` IS NOT A STORED MEMBER SINCE
  // 2026-09-11** — it is composed on the way out of the service Root and this
  // scope's own Intermediate. Emptying it emptied a member nothing reads, so
  // the hierarchy came back on the next render; `tests/pki_authoring.js`
  // caught it.
  delete held.tiers;
  delete held.intermediate;
  delete held.issuing;
  // And the certificates under it, which is the honest half: a certificate
  // whose Issuing CA has been removed chains to nothing this service holds,
  // and reporting it as current would be the console vouching for a path it
  // can no longer build.
  delete held.certs;
  saveRow(id, held);
  log.warn('pki: the "' + id +
           '" realm\'s certificate authority was removed. ' +
           held.issuedCount + ' certificate(s) were issued from it and every ' +
           'one of them now chains to nothing. This service keeps no copy of ' +
           'what it issued, so none of them can be listed.');
  log.debug('Leaving clearChain(). Removed.');
  return { ok: true, issuedCount: held.issuedCount || 0 };
}

// ---------------------------------------------------------------------------
// SMALL THINGS, in one place so that two call sites cannot spell them
// differently.
// ---------------------------------------------------------------------------
/**
 * Computes a certificate's hex thumbprint.
 *
 * @param pem - the certificate
 * @returns the thumbprint
 */
function thumbprintOf(pem) {
  log.debug("Entering thumbprintOf().");
  log.debug("Leaving thumbprintOf().");
  return stsCrypto.certificateThumbprint(pem, { format: 'hex' });
}

// A certificate PEM as DER. It stays in this module, beside the other
// small certificate helpers. `common/crypto_impl/x509.js` is this
// service's own since #1280, previously a copy of the parent's, and is
// not re-synced; `spiffe/spiffe_ca.ts` has the same three lines.
function pemToDer(pem) {
  log.debug("Entering pemToDer().");
  log.debug("Leaving pemToDer().");
  return Buffer.from(String(pem).replace(/-----[^-]+-----/g, '')
    .replace(/\s+/g, ''), 'base64');
}

function publicJwkOf(publicPem) {
  log.debug("Entering publicJwkOf().");
  log.debug("Leaving publicJwkOf().");
  return stsCrypto.exportJwk(stsCrypto.publicKeyOf(publicPem));
}

// The refusal `issueSigningKeyPair()` returns when the subject key has no
// JWK this service can publish (#1418). The sentence is fixed: it does not
// repeat the key, the OpenSSL text, or the code, which is recorded here.
function unpublishedJwk(identifier, why) {
  log.debug('Entering unpublishedJwk().');
  log.error(errorCodes.tag('STS-PKI-0269') + 'pki: the public key for "' +
            identifier + '" has no JWK this service can publish: ' + why);
  log.debug('Leaving unpublishedJwk().');
  return errorCodes.mark({ ok: false,
           errors: ['That key cannot be published as a JWK. A composite ' +
                    'ML-DSA key JOSE has no name for (an RSA or brainpool ' +
                    'one) is kept as PEM, and a key-establishment ' +
                    'algorithm is not a signing key.'] },
                         'STS-PKI-0269');
}

// The JWS `alg` a key of this kind signs with, so that the JWK this module
// hands out names one. The signature algorithm chosen for the CERTIFICATE
// decides the digest — an RSA key issued under a SHA-384 chain gets RS384 —
// which is what makes "the certificate and the assertion agree" true rather
// than approximately true.
function jwsAlgFor(keyDesc, sigAlgId) {
  log.debug('Entering jwsAlgFor(). sigAlg=' + sigAlgId);
  const sig = stsCrypto.x509SigAlg(sigAlgId) || {};
  const digit = /512/.test(sig.hash || '') ? '512'
    : (/384/.test(sig.hash || '') ? '384' : '256');
  if (keyDesc.kind === 'okp') {
    log.debug('Leaving jwsAlgFor(). EdDSA.');
    return 'EdDSA';
  }
  if (keyDesc.kind === 'ec') {
    // The CURVE decides an ECDSA alg and the certificate's digest does not:
    // RFC 7518 pins ES256 to P-256, ES384 to P-384 and ES512 to P-521, so a
    // P-256 key signed under a SHA-512 chain is still ES256 and naming it
    // ES512 would produce assertions nothing can verify.
    log.debug('Leaving jwsAlgFor(). ECDSA on ' + keyDesc.curve + '.');
    if (keyDesc.curve === 'P-384') {
      log.debug("Leaving jwsAlgFor().");
      return 'ES384';
    }
    if (keyDesc.curve === 'P-521') {
      log.debug("Leaving jwsAlgFor().");
      return 'ES512';
    }
    log.debug("Leaving jwsAlgFor().");
    return 'ES256';
  }
  if (keyDesc.kind === 'rsa') {
    log.debug('Leaving jwsAlgFor(). RSA.');
    return (sig.pss ? 'PS' : 'RS') + digit;
  }
  // A POST-QUANTUM SUBJECT KEY HAS THE ONE ALGORITHM, where JOSE has a name
  // for it (#1368). The name is the SUBJECT's, not the issuer's signature:
  // a classical Issuing CA can certify an ML-DSA leaf, and the JWK's `alg`
  // is the leaf's (#1418). `null` for a parameter set JOSE has none for, and
  // for a KEM, which signs nothing — and for a composite JOSE has no name
  // for, which `pubToJwk()` has already refused. A composite JOSE names
  // (#2685) gets that name: its X.509 and JOSE octets are the same key.
  if (keyDesc.kind === 'pqc') {
    // An ML-DSA or SLH-DSA key is described by its registry id; a composite
    // by its X.509 spelling (`mldsa65-ecdsa-p256-sha512`), which byId()
    // does not know (#2685).
    const subject = algorithmRegistry.byId(keyDesc.pqc) ||
                    algorithmRegistry.bySpelling('x509', keyDesc.pqc);
    log.debug('Leaving jwsAlgFor(). ' +
              ((subject && subject.jose) || 'None') + '.');
    return (subject && subject.jose) || null;
  }
  const row = sig.kind === 'pqc'
    ? algorithmRegistry.bySpelling('x509', sigAlgId) : null;
  log.debug('Leaving jwsAlgFor(). ' + ((row && row.jose) || 'None') + '.');
  return (row && row.jose) || null;
}


// ===========================================================================
// THE CERTIFICATE REGISTER: WHAT EACH ISSUING CA HAS CERTIFIED (2026-09-11).
//
// **A SLOT IS (use case, algorithm) AND NOT (use case, kid), WHICH IS THE ONE
// DECISION IN HERE.** A `kid` is derived from the certificate and changes
// whenever the key is regenerated; a slot has to survive that, because what an
// operator pins, reissues or overrides is *what signs my ES384*, not *the key
// that happened to be there on Tuesday*. So the handle is the algorithm — which
// is also the granularity the request asked for: "their own CAs and key pairs
// for each use case, each signing algorithm".
//
// **NO PRIVATE KEY IS STORED HERE FOR A KEY THIS SERVICE GENERATED.** The
// signing keys live in `keystore.js`'s key set and this holds their
// CERTIFICATES — one copy of a private key is the whole of this module's
// placement argument, and a second one under a certificate record would be a
// second thing to seal, purge and rotate. The exception is a PINNED pair,
// where the operator supplied key material this service has nowhere else to
// keep; those are marked and are the only records with a key in them.
// ===========================================================================

// A slot holds one certificate. **A KEY GENERATION HAS A SLOT OF ITS OWN**
// (2026-09-22, #42): `jose:RS256@<kid>` beside `jose:RS256`, so the `next`
// key published ahead of its promotion and a retired key still verifying each
// keep their certificate (and their `x5c`) while the current key keeps the
// plain slot every reader already asks for.
function slotKey(useCaseId, slot, kid) {
  log.debug("Entering slotKey().");
  log.debug("Leaving slotKey().");
  return String(useCaseId) + ':' + String(slot) + (kid ? '@' + String(kid)
                                                   : '');
}

// Every certificate this Issuing CA has minted, newest first.
/**
 * Lists every certificate one Issuing CA has minted, newest first.
 *
 * @param scopeId - a realm id or `PROCESS_SCOPE`
 * @param useCaseId - the use case
 * @returns the certificate records
 */
function certificatesFor(scopeId, useCaseId) {
  log.debug("Entering certificatesFor().");
  const row = rawRowFor(scopeId);
  const held = (row && row.certs) || {};
  const prefix = String(useCaseId) + ':';
  log.debug("Leaving certificatesFor().");
  return Object.keys(held).filter(function (key) {
    return key.indexOf(prefix) === 0;
  }).map(function (key) {
    return held[key];
  }).sort(function (a, b) {
    return (b.createdAt || 0) - (a.createdAt || 0);
  });
}

// The key pairs `issueSigningKeyPair()` issued from one use case's Issuing CA,
// as the records that function keeps — serial, subject, expiry, who for, and
// no key. `pki_revocation.js`'s `issuedList()` is the reader.
/**
 * Lists the key pairs `issueSigningKeyPair()` issued from one use case's
 * Issuing CA, as records with no key (serial, subject, expiry, holder).
 *
 * @param scopeId - a realm id or `PROCESS_SCOPE`
 * @param useCaseId - the use case
 * @returns the issuance records
 */
function issuedKeyPairsFor(scopeId, useCaseId) {
  log.debug("Entering issuedKeyPairsFor().");
  const row = rawRowFor(scopeId);
  log.debug("Leaving issuedKeyPairsFor().");
  return ((row && row.issuedKeyPairs) || []).filter(function (one) {
    return one && one.useCase === String(useCaseId);
  });
}

// THE JOSE CERTIFICATES A SLOT NO LONGER HOLDS AND THAT ARE STILL PUBLISHED
// (#318): the issued register's displaced records that kept their
// certificate (`pki_merge.js`'s `displacedRecord()`), unexpired. A token
// signed under one names it by `x5u` and is still valid; the key it is over
// may well be the slot's current key. Newest first, as `certificatesFor()`.
/**
 * Lists the certificates displaced from one use case's slots that are still
 * published: the issued-register records carrying their certificate and
 * chain, not yet expired (#318).
 *
 * @param scopeId - a realm id or `PROCESS_SCOPE`
 * @param useCaseId - the use case
 * @returns records with `thumbprint`, `certificatePem`, `chainPem`, `slot`
 */
function displacedCertificatesFor(scopeId, useCaseId) {
  log.debug("Entering displacedCertificatesFor().");
  const nowMs = Date.now();
  const out = issuedKeyPairsFor(scopeId, useCaseId).filter(function (one) {
    return one.subjectKind === 'displaced' && !!one.certificatePem &&
      !!one.thumbprint && new Date(one.notAfter).getTime() > nowMs;
  }).sort(function (a, b) {
    return String(b.issuedAt || '').localeCompare(String(a.issuedAt || ''));
  });
  log.debug("Leaving displacedCertificatesFor(). " + out.length + ".");
  return out;
}

// `kid`, where given, asks for that key generation's own slot first, and the
// plain slot only when the certificate there is over the same key — so a
// caller naming a key never gets a certificate over another one.
/**
 * Answers the certificate held in one slot.
 *
 * With `kid`, the key generation's own slot is asked first, and the plain
 * slot only when its certificate is over that same key.
 * @param scopeId - a realm id or `PROCESS_SCOPE`
 * @param useCaseId - the use case
 * @param slot - the slot, an algorithm
 * @param kid - optionally, the key generation's kid
 * @returns the certificate record, or null
 */
function certificateFor(scopeId, useCaseId, slot, kid) {
  log.debug("Entering certificateFor().");
  const row = rawRowFor(scopeId);
  const certs = (row && row.certs) || {};
  if (kid) {
    const own = certs[slotKey(useCaseId, slot, kid)];
    if (own) {
      log.debug("Leaving certificateFor(). The generation's own slot.");
      return own;
    }
    const plain = certs[slotKey(useCaseId, slot)];
    log.debug("Leaving certificateFor(). The plain slot, if it is this key.");
    return plain && plain.kid && plain.kid === String(kid) ? plain : null;
  }
  log.debug("Leaving certificateFor().");
  return certs[slotKey(useCaseId, slot)] || null;
}

// The public view of one certificate. A pinned record HAS a private key in it
// and this is where it is dropped, for `describeChain()`'s reason: one place,
// so a caller cannot leak an operator's own key by forgetting.
/**
 * Describes one certificate record publicly, dropping any private key a
 * pinned record holds.
 *
 * @param one - a certificate record
 * @returns the public view, or null when there is no record
 */
function describeCertificate(one) {
  log.debug("Entering describeCertificate().");
  if (!one) {
    log.debug("Leaving describeCertificate().");
    return null;
  }
  log.debug("Leaving describeCertificate().");
  return {
    slot: one.slot,
    useCase: one.useCase,
    label: one.label,
    alg: one.alg || '',
    keyAlg: one.keyAlg || '',
    signatureAlg: one.signatureAlg || '',
    subject: one.subject,
    serialHex: one.serialHex,
    notBefore: one.notBefore,
    notAfter: one.notAfter,
    expired: new Date(one.notAfter).getTime() < Date.now(),
    thumbprint: one.thumbprint,
    pinned: !!one.pinned,
    certificatePem: one.certificatePem,
    chainPem: (one.chainPem || []).slice(),
    createdAt: one.createdAt
  };
}

// ---------------------------------------------------------------------------
// CERTIFY ONE KEY PAIR FROM A USE CASE'S ISSUING CA.
//
// The caller owns the key and keeps it; this issues the certificate and
// records it. **It answers `{ ok: false }` rather than throwing when there is
// no Issuing CA**, because the callers are startup paths — a service that
// would not start because a certificate could not be minted for a key it
// already has would be trading a working mock for a cosmetic one.
// ---------------------------------------------------------------------------
// How many times `certify()` signs again when the authority it signed with was
// replaced during the signature — see the block above its `saveRow()`.
const CERTIFY_ISSUER_MOVED_RETRIES =
  CommonProperties.CERTIFY_ISSUER_MOVED_RETRIES;

/**
 * The organisation and country a leaf's subject uses: the scope's own, and
 * `iya-sts` where the scope names no organisation — the same fallback
 * `certify()` writes into a leaf that brings no subject of its own.
 *
 * `describeScope()` answers an empty organisation for a row that has none,
 * which is what the console draws. A leaf is not that reading.
 * @param scopeId - a realm id or `PROCESS_SCOPE`
 * @returns `{ organisation, country }`
 */
function leafNameFacts(scopeId) {
  log.debug('Entering leafNameFacts().');
  const row = rawRowFor(String(scopeId));
  const out = {
    organisation: (row && row.organisation) || DEFAULT_ORGANISATION,
    country: (row && row.country) || ''
  };
  log.debug('Leaving leafNameFacts().');
  return out;
}

/**
 * Certifies one key pair from a use case's Issuing CA and records the
 * certificate in the slot the spec names.
 *
 * The caller keeps the key. A branch that no longer chains to the Root is
 * repaired first (unless `spec.repairBranch` is false). Answers rather than
 * throws when there is no Issuing CA.
 * @param scopeId - a realm id or `PROCESS_SCOPE`
 * @param useCaseId - the use case
 * @param spec - the slot, `publicKeyPem`, and optionally `alg`, `kid`,
 *   `label`, `commonName`, `subject` (an RDN sequence of `{ name, value }`,
 *   used instead of CN, O and C), `keyUsage`, `extensions`, `days` and the
 *   pinned material
 * @returns a promise of `{ ok: true, certificate, record }` or
 *   `{ ok: false, errors }`
 */
async function certify(scopeId, useCaseId, spec) {
  log.debug('Entering certify(). scope=' + scopeId + ' use=' + useCaseId +
            ' slot=' + (spec && spec.slot));
  const id = String(scopeId);
  const uc = useCase(useCaseId);
  if (!uc) {
    log.debug('Leaving certify(). Unknown use case.');
    return errorCodes.mark({ ok: false,
             errors: ['"' + useCaseId + '" is not a use case this service ' +
                      'issues for. They are ' + USE_CASE_IDS.join(', ') +
                      '.'] }, 'STS-PKI-0022');
  }
  // ---------------------------------------------------------------------
  // **DOES THIS BRANCH STILL CHAIN TO THE ROOT WE WOULD PUBLISH?** (2026-09-11)
  //
  // It can stop doing. `buildRoot()` replaces the Root and leaves the branches
  // where they are — `pki_admin.js`'s Replace-the-Root control rebuilds them
  // afterwards, and a branch whose rebuild FAILS is logged and skipped, which
  // leaves exactly this state. So does any other path that gets a new Root
  // without getting new branches.
  //
  // Certifying from a stale branch is the worst available outcome, because
  // everything downstream looks right: the leaf is issued, the chain travels
  // with it, `/tls/server-certificate` publishes the current Root beside them
  // — and the Root does not sign the Intermediate, so no client can build a
  // path. The two Roots have the SAME SUBJECT, so every page, every log line
  // and every `openssl x509 -subject` agrees with itself. What it costs is
  // every node client (`unable to get local issuer certificate`), while curl
  // accepts it — so it is invisible from a shell and fatal to this
  // repository's whole test suite and to this service's own OpenID Connect
  // back channel.
  //
  // **SO IT IS REPAIRED HERE RATHER THAN GUARDED AGAINST FURTHER OUT.** This
  // is the one funnel every leaf in this service goes through, and it is the
  // only place that holds both the branch and the Root at once. Rebuilding is
  // safe and is what the operator asked for implicitly by replacing the Root:
  // the branch was already worthless.
  // ---------------------------------------------------------------------
  if (!scopeChainsToRoot(id)) {
    // -------------------------------------------------------------------
    // **UNLESS THE CALLER IS WAITING FOR ANOTHER PROCESS'S BRANCH
    // (2026-09-13).** `spec.repairBranch === false` is the front process of a
    // dispatched service reconciling its listener after a Root arrived from a
    // request worker. That worker is rebuilding every branch in the same act
    // (`pki_admin.js`'s `rebuildEveryScope()`), so the process branch is a
    // publish or two behind the Root — and rebuilding it HERE as well was two
    // processes building one branch at once over a last-write-wins channel,
    // which is the race "A BRANCH IS BUILT ONCE, IN ONE PROCESS" closed for a
    // realm's branch and left open for this one. Refused rather than rebuilt;
    // `tls_server.js` asks again when the branch arrives, and falls back to
    // the repair if it never does.
    // -------------------------------------------------------------------
    if (spec && spec.repairBranch === false) {
      log.info('pki: the "' + (id || 'default') + '" branch does not chain ' +
               'to this service\'s Root yet and this caller asked not to ' +
               'rebuild it, so "' + (spec.slot || '') + '" is not certified ' +
               'now — the process that replaced the Root publishes the ' +
               'branch next.');
      log.debug('Leaving certify(). Waiting for the branch.');
      return { ok: false, deferred: true,
               errors: ['The "' + (id || 'default') + '" branch does not ' +
                        'chain to this service\'s Root yet.'] };
    }
    log.warn('pki: the "' + (id || 'default') + '" branch does not chain to ' +
             'this service\'s Root CA — a Root was replaced without its ' +
             'branches being rebuilt. Rebuilding the branch before issuing, ' +
             'because a leaf issued from it would carry a chain nothing can ' +
             'verify against the Root this service publishes.');
    const rebuilt = await repairBranch(id);
    if (!rebuilt.ok) {
      log.error(errorCodes.tag('STS-PKI-0023') + 'pki: that branch could not ' +
                                                 'be rebuilt (' +
                (rebuilt.errors || []).join(' ') + '), so nothing was ' +
                'certified. Issuing from the stale branch would have ' +
                'produced a certificate that verifies against nothing this ' +
                'service publishes.');
      log.debug('Leaving certify(). The stale branch could not be rebuilt.');
      return errorCodes.mark({ ok: false, errors: rebuilt.errors },
                             'STS-PKI-0023');
    }
  }

  const row = rawRowFor(id);
  const ca = row && row.issuing ? row.issuing[uc.id] : null;
  if (!ca) {
    log.debug('Leaving certify(). No Issuing CA.');
    return errorCodes.mark({ ok: false,
             errors: ['The "' + (id || 'default') + '" scope has no ' +
                      uc.label + ' Issuing CA. Build the hierarchy on ' +
                      '/admin/pki first.'] }, 'STS-PKI-0009');
  }
  // ---------------------------------------------------------------------
  // **THE ALGORITHM THIS CA CAN SIGN WITH, NOT THE ONE IT WAS SIGNED WITH**
  // (2026-09-11). `ca.signatureAlg` is what the INTERMEDIATE used on this
  // authority's certificate — a property of the parent's key — and it was
  // being handed to the primitive as the algorithm to sign a LEAF with, using
  // this authority's own key. The two coincide exactly when every tier in the
  // branch is the same key family, which was true of every hierarchy this
  // service had ever built, so nothing could see it.
  //
  // It stopped being true the moment a use case was allowed a key algorithm of
  // its own: an EC SPIFFE Issuing CA under an RSA Intermediate carries
  // `signatureAlg: 'sha256-rsa'`, and `sha256-rsa` over an EC key is
  // `Invalid key type` out of Web Crypto, naming neither the tier nor the
  // algorithm. `signatureForIssuer()` answers the stored value when the key
  // can produce it and the right default when it cannot, so this is a repair
  // and not a new policy.
  // ---------------------------------------------------------------------
  const sigAlgId = signatureForIssuer(ca, ca.signatureAlg, ca.keyAlg);
  const days = Number(spec.days) > 0 ? Math.floor(Number(spec.days))
                                     : Number(config.value(
                                         'pki.leafLifetimeDays'));
  // Seconds and no finer, like the CA tiers above. A leaf is years rather than
  // decades out, so it is a UTCTime and carries no fractional part anyway — it
  // goes through the same helper so that there is ONE answer to "what does a
  // validity in this module look like" rather than one per lifetime.
  const notBefore = certificateInstant();
  const notAfter = certificateInstant(notBefore.getTime() + days * 86400000);
  const caEnds = new Date(ca.notAfter).getTime();
  if (notAfter.getTime() > caEnds) {
    notAfter.setTime(caEnds);
  }
  // A caller that already built the subject — a person's directory name,
  // with the common name first and the organisation and country last —
  // passes it. Anything else keeps the CN, O and optional C every leaf
  // has had. `leafNameFacts()` is that fallback, including `iya-sts` where
  // the scope names no organisation.
  const facts = leafNameFacts(id);
  const given = spec && Array.isArray(spec.subject) ? spec.subject : [];
  const usable = given.filter(function (one) {
    return one && String(one.value || '') !== '';
  });
  const subject = usable.length
    ? usable.map(function (one) {
        return { name: String(one.name), value: String(one.value) };
      })
    : [{ name: 'CN', value: String(spec.commonName || spec.slot) },
       { name: 'O', value: facts.organisation }]
      .concat(facts.country ? [{ name: 'C', value: facts.country }] : []);
  let issued;
  try {
    issued = await issueSigned(ca, ca, Object.assign({
      subject: subject,
      subjectPublicKey: spec.publicKeyPem,
      // A HYBRID LEAF (#68): the subject's second key, a signer group's
      // ML-DSA partner, in subjectAltPublicKeyInfo — see
      // certifySignerGroups().
      subjectAltPublicKey: spec.altPublicKeyPem || undefined,
      signatureAlg: sigAlgId,
      profile: spec.profile || 'digital-signature',
      notBefore: notBefore.toISOString(),
      notAfter: notAfter.toISOString(),
      issuer: { certificatePem: ca.certificatePem, keyAlg: ca.keyAlg },
      extensions: Object.assign({
        basicConstraints: { present: true, critical: true, ca: false },
        keyUsage: { present: true, critical: true,
                    usages: spec.keyUsage ||
                            ['digitalSignature', 'nonRepudiation'] },
        subjectKeyIdentifier: { present: true },
        authorityKeyIdentifier: { present: true }
      }, revocationExtensionsFor(id, uc.id), spec.extensions || {})
    }));
  } catch (e) {
    log.error(errorCodes.tag('STS-PKI-0024') + 'pki: the ' + uc.label + ' ' +
        'certificate for "' + spec.slot +
              '" could not be issued: ' + e.message);
    log.debug('Leaving certify(). The encoder refused.');
    return errorCodes.mark({ ok: false,
             errors: ['That certificate could not be issued: ' + e.message] },
                           'STS-PKI-0024');
  }
  const record = {
    slot: String(spec.slot),
    useCase: uc.id,
    scope: id,
    label: String(spec.label || spec.slot),
    alg: String(spec.alg || ''),
    keyAlg: String(spec.keyAlg || ''),
    signatureAlg: sigAlgId,
    subject: issued.subject,
    serialHex: issued.serialHex,
    notBefore: notBefore.toISOString(),
    notAfter: notAfter.toISOString(),
    certificatePem: issued.pem,
    // LEAF-FIRST AND WITHOUT THE ROOT, which is what RFC 5246 section 7.4.2
    // asks of a TLS certificate_list and what every JWS `x5c` header does. The
    // Root is a trust anchor: sending it is harmless and relying on it having
    // been sent is the mistake.
    chainPem: [ca.certificatePem, row.intermediate.certificatePem],
    thumbprint: thumbprintOf(issued.pem),
    // **THE SUBJECT KEY, KEPT BESIDE THE CERTIFICATE (2026-09-13).** A renewal
    // used to read it back out of the certificate with node's OpenSSL, and
    // OpenSSL cannot read a composite ML-DSA key at all — so renewing the JOSE
    // Issuing CA would have failed for six of the eleven post-quantum
    // certificates with a message about decoding. Public, and small next to
    // the certificate that already carries it.
    subjectPublicKeyPem: String(spec.publicKeyPem),
    // The SHA-256 of that SubjectPublicKeyInfo, which is how
    // `certifyPqKeys()` tells "already certified" from "a different key".
    subjectKeyFingerprint: thumbprintOf(spec.publicKeyPem),
    // AND THE SECOND KEY OF A HYBRID LEAF (#68), for the same reason: a
    // renewal (`recertifyUseCase()`) re-issues from what is stored, and a
    // renewal that dropped this would turn a hybrid certificate classical.
    altPublicKeyPem: spec.altPublicKeyPem ? String(spec.altPublicKeyPem)
                                          : null,
    pinned: !!spec.pinned,
    createdAt: Date.now()
  };
  // THE HOLDER'S SUBJECT, where the caller knows one (2026-09-14): the slot
  // and the certificate name the holder as they were CALLED at issuance, and a
  // rename or a re-created name would otherwise move the certificate to
  // whoever holds that name now. See `tls_client_certificates.js`'s
  // `currentHolderOf()`.
  if (spec.holderSubject) {
    record.holderSubject = String(spec.holderSubject);
  }
  // HOW IT WAS ISSUED, where the caller said anything beyond the defaults
  // (2026-09-26, #230): the profile, the keyUsage and the extensions — a
  // subjectAltName above all. `recertifyUseCase()` renews from the record,
  // and a renewal that did not carry these re-minted a TLS listener's or the
  // OpenID4VP Verifier's certificate WITHOUT its names: a certificate over
  // the same key that no client could match to a host any more.
  if (spec.profile || spec.keyUsage || spec.extensions ||
      (Array.isArray(spec.subject) && spec.subject.length)) {
    record.issuedAs = {
      profile: spec.profile ? String(spec.profile) : '',
      keyUsage: spec.keyUsage ? spec.keyUsage.slice() : null,
      extensions: spec.extensions ? JSON.parse(JSON.stringify(
        spec.extensions)) : null,
      // The RDN sequence, when the caller built one. A renewal hands it
      // back, so a person's directory subject survives a rebuilt branch.
      // Absent, the renewal keeps CN, O and C.
      subject: Array.isArray(spec.subject) && spec.subject.length
        ? spec.subject.map(function (one) {
            return { name: String(one && one.name || ''),
                     value: String(one && one.value || '') };
          })
        : null
    };
  }
  // A PINNED SIGNER'S LIFECYCLE (#263) rides on its record through every
  // re-certification — see `pinSigner()`.
  if (spec.pinnedSigner) {
    record.pinnedSigner = Object.assign({}, spec.pinnedSigner);
  }
  // A RE-CERTIFICATION CARRIES THE KEY SEALED (`spec.pinnedFrom`, the record
  // being replaced), as `withTierKeys()` does for a renewed tier: no PEM of an
  // imported key is made to renew its certificate.
  const carried = !!(spec.pinned && spec.pinnedFrom &&
    keystore.carryTierKey(record, spec.pinnedFrom, 'privateKeyPem'));
  const pinnedPem = !spec.pinned || carried ? ''
    : (spec.privateKeyPem || (spec.pinnedFrom || {}).privateKeyPem || '');
  if (carried) {
    record.publicKeyPem = spec.publicKeyPem;
  } else if (pinnedPem) {
    // THE ONE RECORD SHAPE WITH A PRIVATE KEY IN IT — see the header. An
    // operator pasted this pair in and this service has nowhere else to keep
    // it; `describeCertificate()` drops it on the way out.
    record.privateKeyPem = pinnedPem;
    record.publicKeyPem = spec.publicKeyPem;
  }
  const fresh = rawRowFor(id) || {};
  // -------------------------------------------------------------------------
  // **THE AUTHORITY THIS WAS SIGNED BY MAY HAVE BEEN REPLACED WHILE IT WAS
  // BEING SIGNED (2026-09-15, #46).** The signature above is an await, and a
  // branch rebuild (`buildScopeNow()`) or a reissue of this use case can land
  // inside it — the realm watcher certifies a new realm's keys in the same
  // moment `POST /admin-api/pki/build` rebuilds that realm's branch, and the
  // rebuild's re-certification only re-mints what was recorded BEFORE it ran.
  // Recording this one would publish a certificate from a superseded Issuing
  // CA, with the superseded Intermediate as its chain, for as long as nothing
  // certifies that slot again.
  //
  // So it is signed again by the authority the row holds NOW. Nothing is
  // superseded: the certificate just made was never recorded, returned or
  // published, so no relying party can hold it. Bounded, because a branch
  // rebuilt faster than a certificate can be signed is a loop rather than a
  // race. No await between this read and `saveRow()`, so what is checked is
  // what is written over.
  // -------------------------------------------------------------------------
  const caNow = fresh.issuing ? fresh.issuing[uc.id] : null;
  const intermediateNow = fresh.intermediate || null;
  const moved = !!caNow &&
    (caNow.certificatePem !== ca.certificatePem ||
     (intermediateNow ? intermediateNow.certificatePem : '') !==
     (row.intermediate ? row.intermediate.certificatePem : ''));
  if (moved) {
    const attempts = Number(spec.issuerMovedAttempts) || 0;
    if (attempts < CERTIFY_ISSUER_MOVED_RETRIES) {
      log.info('pki: the ' + uc.label + ' Issuing CA of "' +
               (id || 'default') + '" was replaced while the certificate ' +
               'for "' + spec.slot + '" was being signed; signing it again ' +
               'from the authority the branch holds now.');
      log.debug('Leaving certify(). Signing again from the current CA.');
      return certify(scopeId, useCaseId,
                     Object.assign({}, spec,
                                   { issuerMovedAttempts: attempts + 1 }));
    }
    log.warn(errorCodes.tag('STS-PKI-0186') + 'pki: the ' + uc.label + ' ' +
             'Issuing CA of "' + (id || 'default') + '" was replaced ' +
             (attempts + 1) + ' times while the certificate for "' +
             spec.slot + '" was being signed, so it was not recorded.');
    log.debug('Leaving certify(). The authority kept moving.');
    return errorCodes.mark({ ok: false,
             errors: ['The ' + uc.label + ' Issuing CA was replaced while ' +
                      'the certificate was being signed, ' + (attempts + 1) +
                      ' times, so none was recorded. Try again.'] },
                           'STS-PKI-0186');
  }
  fresh.certs = Object.assign({}, fresh.certs || {});
  // THE KEY IT IS OVER, BY KID (#42): the plain slot names the current key,
  // and `spec.generationSlot` puts a standby key's certificate in a slot of
  // its own (`slotKey()`'s header).
  if (spec.kid) {
    record.kid = String(spec.kid);
  }
  const slotName = slotKey(uc.id, record.slot,
                           spec.generationSlot ? spec.kid : '');
  // THE CERTIFICATE THIS REPLACES STAYS KNOWN (2026-09-23, #185). A slot is
  // certified again whenever the key set changes — every rotation, promotion
  // and retirement re-certifies the set — and this issues a new certificate
  // for the SAME key each time. The record it replaced was dropped, so its
  // serial left the issued register: a relying party holding the certificate
  // the realm had published seconds before got `unknown` from its OCSP
  // responder, which a hard-fail client refuses (`sts_pki_distribution_points`,
  // with the hourly signing.retire in the middle). Its serial is kept in
  // `issuedKeyPairs`, as a cluster merge keeps one it displaced
  // (`pki_merge.js`), so the responder answers `good` until it expires — it
  // is a valid certificate for a key this service still holds — or `revoked`
  // once a retirement or an operator revokes it.
  const displaced = fresh.certs[slotName];
  if (displaced && displaced.serialHex &&
      pkiMerge.normalSerial(displaced.serialHex) !==
        pkiMerge.normalSerial(record.serialHex)) {
    const register = (fresh.issuedKeyPairs || []).slice();
    const wanted = pkiMerge.normalSerial(displaced.serialHex);
    if (!register.some(function (one) {
      return one && pkiMerge.normalSerial(one.serialHex) === wanted;
    })) {
      register.push(pkiMerge.displacedRecord(uc.id + ':' + record.slot,
                                             displaced));
      // Bounded (#318): the newest few of a slot keep their PEMs.
      fresh.issuedKeyPairs = pkiMerge.trimPublished(register);
    }
  }
  fresh.certs[slotName] = record;
  saveRow(id, fresh);
  log.debug('Leaving certify(). ' + record.subject);
  return { ok: true, certificate: describeCertificate(record), record: record };
}

// A slot the operator supplied key material for, or null. Read SYNCHRONOUSLY
// by `helpers.js` while it builds a key set, which is why it is a plain map
// lookup and issues nothing.
/**
 * Answers the key material an operator supplied for a slot, synchronously.
 *
 * @param scopeId - a realm id or `PROCESS_SCOPE`
 * @param useCaseId - the use case
 * @param slot - the slot, an algorithm
 * @returns `{ privateKeyPem, publicKeyPem, certificatePem, chainPem }`, or
 *   null where the slot holds no pinned key
 */
function pinnedKeyFor(scopeId, useCaseId, slot) {
  log.debug("Entering pinnedKeyFor().");
  const held = certificateFor(scopeId, useCaseId, slot);
  if (!held || !held.pinned || !held.privateKeyPem) {
    log.debug("Leaving pinnedKeyFor().");
    return null;
  }
  log.debug("Leaving pinnedKeyFor().");
  return { privateKeyPem: held.privateKeyPem,
           publicKeyPem: held.publicKeyPem,
           certificatePem: held.certificatePem,
           chainPem: (held.chainPem || []).slice() };
}

// The certificate a caller should PUBLISH for a slot, and the chain under it.
// Synchronous, for `pinnedKeyFor()`'s reason.
/**
 * Answers the certificate a caller should publish for a slot, and the chain
 * under it, synchronously.
 *
 * @param scopeId - a realm id or `PROCESS_SCOPE`
 * @param useCaseId - the use case
 * @param slot - the slot, an algorithm
 * @param kid - optionally, the key generation's kid
 * @returns `{ certificatePem, chainPem }`, or null
 */
function publishedCertificateFor(scopeId, useCaseId, slot, kid) {
  log.debug("Entering publishedCertificateFor().");
  const held = certificateFor(scopeId, useCaseId, slot, kid);
  if (!held) {
    log.debug("Leaving publishedCertificateFor().");
    return null;
  }
  log.debug("Leaving publishedCertificateFor().");
  return { certificatePem: held.certificatePem,
           chainPem: (held.chainPem || []).slice() };
}

/**
 * Removes the certificate held in one slot.
 *
 * @param scopeId - a realm id or `PROCESS_SCOPE`
 * @param useCaseId - the use case
 * @param slot - the slot, an algorithm
 * @returns `{ ok: true, pinned }` or `{ ok: false, errors }`
 */
function forgetCertificate(scopeId, useCaseId, slot) {
  log.debug('Entering forgetCertificate().');
  const id = String(scopeId);
  const row = rawRowFor(id);
  const key = slotKey(useCaseId, slot);
  if (!row || !row.certs || !row.certs[key]) {
    log.debug('Leaving forgetCertificate(). Nothing there.');
    return errorCodes.mark({ ok: false,
             errors: ['There is no ' + useCaseId + ' certificate for "' +
                      slot + '" in that scope.'] }, 'STS-PKI-0025');
  }
  const was = row.certs[key];
  delete row.certs[key];
  saveRow(id, row);
  log.debug('Leaving forgetCertificate(). Removed.');
  return { ok: true, pinned: !!was.pinned };
}

// ---------------------------------------------------------------------------
// A CERTIFICATE WHOSE HOLDER WAS DELETED LEAVES ITS SLOT AND KEEPS ITS SERIAL
// (2026-11-16, rcbj's rule of 2026-11-10 on #1612/#1613: a deleted person or
// application made again under the same name inherits NOTHING).
//
// A person's or an application's TLS client and message-signing certificates
// are recorded under a slot that carries the holder's NAME
// (`tls_client_certificates.js`, `person:<name>:<random>`), so a namesake made
// after a delete was listed every certificate the deleted holder had — a
// revoked one included, on `/admin/users` and on the portal. Forgetting the
// record (`forgetCertificate()`) would cost the serial: an OCSP responder with
// no record of a serial answers `unknown` about a certificate that sends a
// relying party here to ask (`pki_revocation.js`'s `issuedList()`).
//
// So the record MOVES: out of `certs`, where every reader finds a holder by
// slot and where `recertifyUseCase()` would re-mint it under a rebuilt
// authority, into `issuedKeyPairs`, the register of serials this authority
// issued that no slot holds — as a cluster merge's displaced serial already
// is (`pki_merge.js`'s `displacedRecord()`). It names no name: `identifier` is
// the deleted holder's `urn:uuid:` subject where it had one, and
// `subjectKind` is `deleted-person` or `deleted-application`, which no
// reader of a holder's certificates asks for. The revocation, where the
// caller made one, is on the authority's own list and stays there
// (`revoked` is a union that loses nothing).
//
// Both halves survive another node's save: the slot's removal is a plain
// three-way change of `certs`, and `issuedKeyPairs` is a union by serial.
// ---------------------------------------------------------------------------
/**
 * Moves a certificate whose holder was deleted out of its slot and into the
 * issued register, so no reader finds it under the holder's name while OCSP
 * and the revocation pane still know its serial.
 *
 * @param scopeId - a realm id or `PROCESS_SCOPE`
 * @param useCaseId - the use case
 * @param slot - the slot the certificate is recorded under
 * @param holder - `kind` ('person' or 'application') and `subject`, the
 *   deleted holder's `urn:uuid:` subject where it had one
 * @returns `{ ok: true, serialHex }`, or `{ ok: false, errors }` marked with
 *   its code where the slot holds nothing
 */
function detachCertificate(scopeId, useCaseId, slot, holder) {
  log.debug('Entering detachCertificate().');
  const id = String(scopeId);
  const row = rawRowFor(id);
  const key = slotKey(useCaseId, slot);
  if (!row || !row.certs || !row.certs[key]) {
    log.debug('Leaving detachCertificate(). Nothing there.');
    return errorCodes.mark({ ok: false,
             errors: ['There is no ' + useCaseId + ' certificate for "' +
                      slot + '" in that scope.'] }, 'STS-PKI-0025');
  }
  const was = row.certs[key];
  const h = holder || {};
  const kind = String(h.kind || '') === 'application' ? 'application'
                                                      : 'person';
  const subject = String(h.subject || '');
  const serial = pkiMerge.normalSerial(was.serialHex);
  row.certs = Object.assign({}, row.certs);
  delete row.certs[key];
  row.issuedKeyPairs = (row.issuedKeyPairs || []).filter(function (one) {
    return !(one && pkiMerge.normalSerial(one.serialHex) === serial &&
             String(one.useCase || '') === String(useCaseId));
  }).concat([{
    serialHex: was.serialHex,
    subject: was.subject || '',
    notAfter: was.notAfter || '',
    identifier: subject,
    subjectKind: 'deleted-' + kind,
    holderSubject: kind === 'person' ? subject : '',
    purpose: 'detached:' + String(useCaseId),
    useCase: String(useCaseId),
    issuedAt: new Date(Number(was.createdAt) || Date.now()).toISOString(),
    detachedAt: new Date().toISOString()
  }]);
  saveRow(id, row);
  log.debug('Leaving detachCertificate(). serial=' + was.serialHex);
  return { ok: true, serialHex: was.serialHex };
}

// ===========================================================================
// A TLS SERVER KEY PAIR FOR SOMETHING THIS SERVICE DOES NOT RUN (2026-09-13):
// `issueTlsServerKeyPair()`.
//
// **THE ONE DOOR IN THIS MODULE THAT HANDS A SERVER PRIVATE KEY OUTSIDE THIS
// PROCESS.** Every other `serverAuth` certificate here is either the
// listener's own, certified over a key that never leaves `tls/tls_server.js`,
// or an enrolled one (`issueEnrolled()`) over a key this module is handed
// public — EST's `/serverkeygen` generates its pair in
// `common/cert_enrollment.ts`, not here. This one is for
// a remote XACML PEP's HTTPS listener (`pep-tls`, and `xacml/xacml_pep_tls.ts`
// is the caller): the key pair is GENERATED here, certified from the use
// case's Issuing CA, handed back ONCE, and forgotten — `certify()` records the
// certificate under a slot and no private key, exactly as it does for a key
// this service holds.
//
// **WHY `certify()` AND NOT `issueUnder()`.** `issueUnder()` records nothing,
// which is right for an X509-SVID re-minted every half-lifetime and wrong
// here: a listener certificate lives for months, names this authority's CRL
// and OCSP responder in `revocationExtensionsFor()`, and a responder with no
// record of its serial answers `unknown` about a certificate that sends a
// client there to ask. A slot per PEP is also what makes a reissue SUPERSEDE
// the certificate it replaces rather than leaving two valid ones.
//
// **THE KEY ALGORITHMS ARE THE ONES A TLS STACK SERVES**, which is a narrower
// list than `keyAlgorithms()`: node, and every client worth talking to, will
// negotiate an RSA or a NIST-curve ECDSA server certificate, and the Edwards
// and post-quantum keys this module can generate are either TLS 1.3-only in
// practice or not in TLS at all. A listener that starts and then fails every
// handshake is the worst version of this feature.
//
// **A CERTIFICATE WITH NO subjectAltName IS REFUSED** rather than issued with
// the CN alone: RFC 6125 section 6.4.4 lets a client fall back to the CN and
// node's `checkServerIdentity()` no longer does, so a SAN-less server
// certificate is one this service would issue and nothing would accept.
// ===========================================================================
/**
 * The key algorithms `issueTlsServerKeyPair()` issues: the RSA and NIST
 * curve keys a TLS stack serves.
 */
const TLS_SERVER_KEY_ALGS = ['ec-p256', 'ec-p384', 'ec-p521', 'rsa-2048',
                             'rsa-3072', 'rsa-4096'];
/**
 * The key algorithms a CUSTOM LISTENER's certificate (`realm-tls`) may be
 * issued with (#2681): every TLS server certificate algorithm OpenSSL serves
 * and this authority certifies — `TLS_SERVER_KEY_ALGS` and Ed25519, Ed448
 * and ML-DSA-44/65/87 — less the bare `rsa`, whose size the listener names.
 * A remote PEP's listener (`pep-tls`) keeps the narrower list: its client is
 * another program's TLS stack, which this service does not choose.
 */
const LISTENER_TLS_KEY_ALGS = stsCrypto.tlsCertificateAlgorithmIds()
  .filter(function (one) {
    return one !== 'rsa';
  });
/**
 * The key algorithm `issueTlsServerKeyPair()` uses when none is named.
 */
const DEFAULT_TLS_SERVER_KEY_ALG = 'ec-p256';

// A DNS name a certificate may carry: labels of letters, digits and hyphens,
// with a single leading `*.` allowed (RFC 6125 section 6.4.3). Checked here
// rather than left to the encoder, which writes any string it is handed into an
// IA5String and produces a certificate whose name matches nothing.
function tlsDnsNameProblem(name) {
  log.debug("Entering tlsDnsNameProblem().");
  const text = String(name || '');
  const bare = text.indexOf('*.') === 0 ? text.slice(2) : text;
  const ok = bare.length > 0 && text.length <= 253 &&
    bare.split('.').every(function (label) {
      return /^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(label);
    });
  log.debug("Leaving tlsDnsNameProblem().");
  return ok ? '' : '"' + text + '" is not a DNS name a certificate can ' +
    'carry: labels of letters, digits and hyphens separated by dots, with ' +
    'an optional leading "*.".';
}

/**
 * Generates a TLS server key pair for a listener this service does not run
 * (a remote XACML PEP's), certifies it and hands the private key back once.
 *
 * The certificate is recorded under the slot; the private key is not kept.
 * A certificate with no subjectAltName is refused.
 * @param scopeId - a realm id (a process use case uses the process branch)
 * @param useCaseId - the use case
 * @param spec - `slot`, `dnsNames`, `ipAddresses`, `keyAlg`, `commonName`,
 *   `label`, `days`, and `publicKeyPem` for a key the holder generated
 *   (then no key is generated and `privateKeyPem` is null)
 * @returns a promise of `{ ok: true, issued }`, `issued` carrying the
 *   certificate, the private key and the anchor, or `{ ok: false, errors }`
 */
async function issueTlsServerKeyPair(scopeId, useCaseId, spec) {
  log.debug('Entering issueTlsServerKeyPair(). scope=' + scopeId + ' use=' +
            useCaseId);
  const net = require('net');
  const uc = useCase(useCaseId);
  if (!uc) {
    log.debug('Leaving issueTlsServerKeyPair(). Unknown use case.');
    return errorCodes.mark({ ok: false,
             errors: ['"' + useCaseId + '" is not a use case this service ' +
                      'issues for. They are ' + USE_CASE_IDS.join(', ') +
                      '.'] }, 'STS-PKI-0022');
  }
  const id = uc.scope === 'process' ? PROCESS_SCOPE : realmIdOf(scopeId);
  const s = spec || {};
  const slot = String(s.slot || '').trim();
  if (!slot) {
    log.debug('Leaving issueTlsServerKeyPair(). No slot.');
    return errorCodes.mark({ ok: false,
             errors: ['A listener certificate is issued TO something. Name ' +
                      'what it is for.'] }, 'STS-PKI-0165');
  }
  const unique = function (list) {
    log.debug("Entering unique().");
    const seen = Object.create(null);
    log.debug("Leaving unique().");
    return (list || []).map(function (one) {
      return String(one || '').trim();
    }).filter(function (one) {
      if (!one || seen[one.toLowerCase()]) {
        return false;
      }
      seen[one.toLowerCase()] = true;
      return true;
    });
  };
  const dnsNames = unique(s.dnsNames);
  const ipAddresses = unique(s.ipAddresses);
  const nameProblems = dnsNames.map(tlsDnsNameProblem).filter(Boolean)
    .concat(ipAddresses.filter(function (one) {
      return !net.isIP(one);
    }).map(function (one) {
      return '"' + one + '" is not an IPv4 or IPv6 address.';
    }));
  if (nameProblems.length) {
    log.debug('Leaving issueTlsServerKeyPair(). A name was refused.');
    return errorCodes.mark({ ok: false, errors: nameProblems },
                           'STS-PKI-0166');
  }
  if (!dnsNames.length && !ipAddresses.length) {
    log.debug('Leaving issueTlsServerKeyPair(). No subjectAltName.');
    return errorCodes.mark({ ok: false,
             errors: ['A server certificate needs at least one DNS name or ' +
                      'IP address in its subjectAltName. A client checks ' +
                      'the host it dialled against those and no longer ' +
                      'against the common name, so a certificate without ' +
                      'one would be issued and accepted by nothing.'] },
                           'STS-PKI-0166');
  }
  const keyAlgId = String(s.keyAlg || DEFAULT_TLS_SERVER_KEY_ALG);
  // A custom listener's (`realm-tls`) takes every algorithm OpenSSL serves
  // (#2681); a remote PEP's the RSA and NIST-curve keys alone.
  const allowedAlgs = uc.id === 'realm-tls' ? LISTENER_TLS_KEY_ALGS
                                            : TLS_SERVER_KEY_ALGS;
  const tlsAlg = stsCrypto.tlsCertificateAlgorithm(keyAlgId);
  if (!tlsAlg || allowedAlgs.indexOf(keyAlgId) < 0) {
    log.debug('Leaving issueTlsServerKeyPair(). Key algorithm refused.');
    return errorCodes.mark({ ok: false,
             errors: ['"' + keyAlgId + '" is not a key algorithm a TLS ' +
                      'listener certificate is issued with here. It may be ' +
                      allowedAlgs.join(', ') + '.'] }, 'STS-PKI-0167');
  }
  // What the log line below calls it: the key-material label where there is
  // one (Ed448 has none: Web Crypto has no Ed448).
  const keyDesc = stsCrypto.keyMaterialKeyAlg(keyAlgId) ||
                  { kind: tlsAlg.family, label: keyAlgId };

  // THE BRANCH, AND THE ISSUING CA IN IT. `ensureScope()` builds a branch that
  // is not there and tops up one built before this use case existed, so an
  // operator never meets "that realm has no Remote PEP listeners CA" on a
  // realm whose other authorities are working.
  const branch = await ensureScope(id);
  if (!branch.ok) {
    log.debug('Leaving issueTlsServerKeyPair(). No branch.');
    return branch;
  }

  // A KEY THE HOLDER GENERATED (#1760): a remote PEP's defined HTTPS
  // listener sends the public half in a PKCS #10 request whose proof of
  // possession its caller verified, so the private half never reaches this
  // process and nothing is handed back. The algorithm named must be the
  // key's; the caller read it off the request.
  // The RSA and NIST-curve keys come from Web Crypto as they always did; the
  // EdDSA and ML-DSA ones a custom listener may ask for (#2681) from node's
  // OpenSSL, which makes Ed448 and writes an ML-DSA key in the PKCS #8 a TLS
  // context loads.
  const pair = s.publicKeyPem
    ? { publicPem: String(s.publicKeyPem), privatePem: null }
    : TLS_SERVER_KEY_ALGS.indexOf(keyAlgId) >= 0
      ? await stsCrypto.keyMaterialGenerateKeyPair(keyAlgId)
      : await stsCrypto.generateTlsServerKeyPair(keyAlgId);
  const was = certificateFor(id, uc.id, slot);
  const names = dnsNames.map(function (one) {
    return { kind: 'dns', value: one };
  }).concat(ipAddresses.map(function (one) {
    return { kind: 'ip', value: one };
  }));
  const made = await certify(id, uc.id, {
    slot: slot,
    label: String(s.label || slot),
    commonName: String(s.commonName || dnsNames[0] || slot),
    keyAlg: keyAlgId,
    publicKeyPem: pair.publicPem,
    profile: 'tls-server',
    days: s.days,
    // keyEncipherment only where the key can do it: an RSA key transports a
    // TLS 1.2 premaster secret, an EC key never does, and a KeyUsage asserting
    // a use the key cannot perform is one a strict client refuses.
    keyUsage: keyDesc.kind === 'rsa' ? ['digitalSignature', 'keyEncipherment']
                                     : ['digitalSignature'],
    extensions: {
      extKeyUsage: { present: true, critical: false, usages: ['serverAuth'] },
      subjectAltName: { present: true, critical: false, names: names }
    }
  });
  if (!made.ok) {
    log.debug('Leaving issueTlsServerKeyPair(). certify() refused.');
    return made;
  }
  // THE CERTIFICATE THIS REPLACES IS SUPERSEDED — `supersede()`'s rule. A
  // listener whose certificate was reissued because its key was lost must not
  // leave the old one valid for the rest of its year.
  if (was && normalSerialsDiffer(was.serialHex, made.record.serialHex)) {
    supersede(id, uc.id, was, 'replaced by a new ' + uc.label +
              ' certificate for "' + slot + '"');
  }
  const root = serviceRoot();
  log.info('pki: a ' + keyDesc.label + ' ' + uc.label + ' certificate was ' +
           'issued for "' + slot + '" in "' + (id || 'default') + '", naming ' +
           names.map(function (one) { return one.value; }).join(', ') +
           '; expires ' + made.record.notAfter + '. ' + (pair.privatePem
             ? 'The private key was handed to the caller and is not kept ' +
               'here.'
             : 'The holder generated the key; this service never saw the ' +
               'private half.'));
  log.debug('Leaving issueTlsServerKeyPair().');
  return { ok: true,
           issued: Object.assign(describeCertificate(made.record), {
             scope: id,
             dnsNames: dnsNames,
             ipAddresses: ipAddresses,
             privateKeyPem: pair.privatePem,
             // THE ANCHOR A CLIENT OF THIS LISTENER INSTALLS: the service
             // Root, which the chain above deliberately leaves out.
             anchorPem: root ? root.certificatePem : '',
             replacedSerialHex: was ? was.serialHex : null
           }) };
}

// ===========================================================================
// THE REALM'S KDC CERTIFICATE, FOR PKINIT (#179, 2026-10-05).
//
// RFC 4556 section 3.2.4: a client MUST validate the KDC's certificate to an
// anchor it trusts and MUST find in it either an id-pkinit-san naming the
// ticket-granting service of the realm it asked or the id-pkinit-KPKdc
// extended key usage. This leaf carries BOTH, from the `kdc` use case's
// Issuing CA, with keyUsage `digitalSignature` alone — the one use the RFC
// says must be consistent with id-pkinit-KPKdc, and all a KDC does with the
// key, since a Diffie-Hellman reply is SIGNED and nothing is ever encrypted
// to it (#179 implements no RSA key transport).
//
// **THE CALLER ENCODES THE NAME.** The id-pkinit-san's value is a Kerberos
// KRB5PrincipalName, which `kerberos/krb5_pkinit_codec.ts` writes; this
// module takes its DER and puts it in an otherName, so the certificate
// authority learns nothing about Kerberos. (`x509.js`'s `krb5`
// kind writes a UTF8String there, which no PKINIT client reads as a name —
// the reason the raw `otherName` kind is used instead.)
//
// **THE PRIVATE KEY IS HANDED BACK AND NOT KEPT**, as
// `issueTlsServerKeyPair()` hands a listener's back: `kerberos/krb5_pkinit.ts`
// holds it in the memory of the process that asked, per realm, and a slot per
// process (`spec.slot`) keeps one process's certificate from superseding —
// and so revoking — another's.
// ===========================================================================
/**
 * The key algorithms a KDC certificate is issued with. The default stays
 * ec-p256, which every current PKINIT client verifies. ML-DSA is offered
 * for a realm whose clients verify RFC 9882; no shipping client does yet,
 * and an ML-KEM exchange under the default key is confidentiality only.
 * The two hybrid composites (#2636) are offered for a realm whose clients
 * verify RFC 10082: a composite leaf is never loaded into OpenSSL, so the
 * listener-chain refusal (STS-PKI-0272) does not reach it.
 */
const KDC_KEY_ALGS = ['ec-p256', 'ec-p384', 'rsa-2048', 'rsa-3072',
                      'ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87',
                      'mldsa87-ecdsa-p384-sha512',
                      'mldsa65-ecdsa-p384-sha512'];
/**
 * The key algorithm a KDC certificate is issued with when none is named.
 */
const DEFAULT_KDC_KEY_ALG = 'ec-p256';

/**
 * Generates and certifies a realm's KDC key pair for PKINIT: id-pkinit-KPKdc,
 * digitalSignature, and an id-pkinit-san the caller encoded.
 *
 * @param scopeId - the realm
 * @param spec - `slot`, `principalNameDer` (the KRB5PrincipalName of
 *   krbtgt/REALM@REALM), `commonName` and `keyAlg`
 * @returns a promise of `{ ok: true, issued }`, `issued` carrying the
 *   certificate, its chain without the Root, the private key and the
 *   anchor, or `{ ok: false, errors }`
 */
async function issueKdcKeyPair(scopeId, spec) {
  log.debug('Entering issueKdcKeyPair(). scope=' + scopeId);
  const s = spec || {};
  const id = realmIdOf(scopeId);
  const slot = String(s.slot || '').trim();
  if (!slot || !s.principalNameDer) {
    log.debug('Leaving issueKdcKeyPair(). No slot or name.');
    return errorCodes.mark({ ok: false,
             errors: ['A KDC certificate names the realm\'s ticket-granting ' +
                      'service and is held in a slot; one of the two is ' +
                      'missing.'] }, 'STS-PKI-0219');
  }
  const keyAlgId = String(s.keyAlg || DEFAULT_KDC_KEY_ALG);
  const keyDesc = stsCrypto.keyMaterialKeyAlg(keyAlgId);
  if (!keyDesc || KDC_KEY_ALGS.indexOf(keyAlgId) < 0) {
    log.debug('Leaving issueKdcKeyPair(). Key algorithm refused.');
    return errorCodes.mark({ ok: false,
             errors: ['"' + keyAlgId + '" is not a key algorithm a KDC ' +
                      'certificate is issued with here. It may be ' +
                      KDC_KEY_ALGS.join(', ') + '.'] }, 'STS-PKI-0219');
  }
  const branch = await ensureScope(id);
  if (!branch.ok) {
    log.debug('Leaving issueKdcKeyPair(). No branch.');
    return branch;
  }
  const pair = await stsCrypto.keyMaterialGenerateKeyPair(keyAlgId);
  const was = certificateFor(id, 'kdc', slot);
  const made = await certify(id, 'kdc', {
    slot: slot,
    label: 'KDC ' + slot,
    commonName: String(s.commonName || 'kdc'),
    keyAlg: keyAlgId,
    publicKeyPem: pair.publicPem,
    profile: 'kdc',
    days: s.days,
    keyUsage: ['digitalSignature'],
    extensions: {
      extKeyUsage: { present: true, critical: false,
                     usages: ['kdcAuthentication'] },
      subjectAltName: { present: true, critical: false, names: [{
        kind: 'otherName', oid: PKINIT_SAN_OID,
        value: Buffer.from(s.principalNameDer).toString('base64') }] }
    }
  });
  if (!made.ok) {
    log.debug('Leaving issueKdcKeyPair(). certify() refused.');
    return made;
  }
  if (was && normalSerialsDiffer(was.serialHex, made.record.serialHex)) {
    supersede(id, 'kdc', was, 'replaced by a new KDC certificate for "' +
              slot + '"');
  }
  const root = serviceRoot();
  log.info('pki: a ' + keyDesc.label + ' KDC certificate was issued for "' +
           slot + '" in "' + (id || 'default') + '"; expires ' +
           made.record.notAfter + '. The private key was handed to the ' +
           'caller and is not kept here.');
  log.debug('Leaving issueKdcKeyPair().');
  return { ok: true,
           issued: Object.assign(describeCertificate(made.record), {
             scope: id,
             keyAlg: keyAlgId,
             privateKeyPem: pair.privatePem,
             // RFC 4556 section 3.2.3.1 item 6: a PKINIT reply's certificates
             // "MUST NOT contain root CA certificates".
             chainWithoutRootPem: (made.record.chainPem || []).filter(
               function (pem) {
                 try {
                   const x = stsCrypto.parseCertificate(pem);
                   return x.subject !== x.issuer;
                 } catch (e) {
                   // An ML-DSA leaf is one node may not load. Keeping it
                   // is the safe side of the rule above: a certificate
                   // node cannot read is not the Root, and dropping it
                   // would omit the issuer the client needs.
                   log.debug('Caught in issueKdcKeyPair(): ' +
                             ((e && e.message) || e));
                   return true;
                 }
               }),
             anchorPem: root ? root.certificatePem : ''
           }) };
}

// ---------------------------------------------------------------------------
// WHAT A PKINIT CLIENT CERTIFICATE SAYS (#179): its extended key usages, the
// digitalSignature bit, the KRB5PrincipalNames in its id-pkinit-san
// otherNames (as their DER, which `krb5_pkinit_codec.ts` reads), and the
// digest its issuer signed it with — RFC 4556 section 3.2.2's
// KDC_ERR_DIGEST_IN_CERT_NOT_ACCEPTED is about that digest, and SHA-1 and MD5
// are refused. Read from the DER with asn1js, because node's X509Certificate
// prints an otherName as "othername:<unsupported>".
// ---------------------------------------------------------------------------
/**
 * The OID of RFC 4556's id-pkinit-san otherName.
 */
const PKINIT_SAN_OID = '1.3.6.1.5.2.2';

// Certificate signature algorithms by the digest they sign over.
const CERT_SIGNATURE_DIGESTS = {
  '1.2.840.113549.1.1.4': 'md5',
  '1.2.840.113549.1.1.5': 'sha1',
  '1.2.840.10045.4.1': 'sha1',
  '1.2.840.113549.1.1.11': 'sha256',
  '1.2.840.113549.1.1.12': 'sha384',
  '1.2.840.113549.1.1.13': 'sha512',
  '1.2.840.10045.4.3.2': 'sha256',
  '1.2.840.10045.4.3.3': 'sha384',
  '1.2.840.10045.4.3.4': 'sha512',
  // ML-DSA and SLH-DSA name no separate digest. The sentinels are truthy
  // and are neither SHA-1 nor MD5, so checkCertificate accepts them. They
  // are not mapped onto SHA-256.
  '2.16.840.1.101.3.4.3.17': 'mldsa',
  '2.16.840.1.101.3.4.3.18': 'mldsa',
  '2.16.840.1.101.3.4.3.19': 'mldsa',
  '2.16.840.1.101.3.4.3.20': 'slhdsa',
  '2.16.840.1.101.3.4.3.21': 'slhdsa',
  '2.16.840.1.101.3.4.3.22': 'slhdsa',
  '2.16.840.1.101.3.4.3.23': 'slhdsa',
  '2.16.840.1.101.3.4.3.24': 'slhdsa',
  '2.16.840.1.101.3.4.3.25': 'slhdsa',
  '2.16.840.1.101.3.4.3.26': 'slhdsa',
  '2.16.840.1.101.3.4.3.27': 'slhdsa',
  '2.16.840.1.101.3.4.3.28': 'slhdsa',
  '2.16.840.1.101.3.4.3.29': 'slhdsa',
  '2.16.840.1.101.3.4.3.30': 'slhdsa',
  '2.16.840.1.101.3.4.3.31': 'slhdsa'
};

/**
 * Reads what PKINIT asks of a certificate: its extended key usages, whether
 * keyUsage allows digitalSignature, its id-pkinit-san names as DER, the
 * digest it was signed over and its validity.
 *
 * @param der - the certificate
 * @returns `{ ekus, digitalSignature, pkinitSans, signatureAlgorithm,
 *   signatureDigest, notBefore, notAfter, issuer, subject }`
 * @throws Error when it is not a certificate
 */
function pkinitCertificateFacts(der) {
  log.debug('Entering pkinitCertificateFacts().');
  const buf = Buffer.from(der);
  // Node cannot construct an X509Certificate for every algorithm this
  // KDC accepts. An ML-DSA or SLH-DSA certificate is still a certificate;
  // the fields below are read from the DER, and the extended key usages
  // come from node only when node loaded it.
  /** @type {import('crypto').X509Certificate | null} */
  let x509 = null;
  try {
    x509 = stsCrypto.parseCertificate(buf);
  } catch (e) {
    log.debug('Caught in pkinitCertificateFacts(): ' +
              ((e && e.message) || e));
    x509 = null;
  }
  const parsed = asn1js.fromBER(new Uint8Array(buf).buffer);
  if (parsed.offset === -1) {
    log.debug('Leaving pkinitCertificateFacts(). Unreadable.');
    // error-code: none — a reader; the caller refuses what does not decode
    throw new Error('pki: not a certificate');
  }
  const kids = function (node) {
    log.debug('Entering kids().');
    log.debug('Leaving kids().');
    return node && node.valueBlock && Array.isArray(node.valueBlock.value)
      ? node.valueBlock.value : [];
  };
  const cert = kids(parsed.result);
  const tbs = kids(cert[0]);
  const sigAlg = String(kids(cert[1])[0].valueBlock.toString());
  const extsNode = tbs.filter(function (one) {
    return one.idBlock.tagClass === 3 && one.idBlock.tagNumber === 3;
  })[0];
  let digitalSignature = true;
  const pkinitSans = [];
  const ekusFromDer = [];
  kids(kids(extsNode)[0]).forEach(function (ext) {
    const parts = kids(ext);
    const oid = String(parts[0].valueBlock.toString());
    const value = Buffer.from(parts[parts.length - 1].valueBlock.valueHexView);
    if (oid === '2.5.29.15') {
      // KeyUsage: bit 0 is digitalSignature. An absent extension allows it.
      // A cast because asn1js types a parse result's value block as any of
      // its kinds; a KeyUsage is a BIT STRING, whose block has the octets.
      const bits = asn1js.fromBER(new Uint8Array(value).buffer).result;
      const bytes = Buffer.from(/** @type {any} */ (bits.valueBlock)
        .valueHexView);
      digitalSignature = bytes.length > 0 && (bytes[0] & 0x80) !== 0;
    } else if (oid === '2.5.29.17') {
      const names = asn1js.fromBER(new Uint8Array(value).buffer).result;
      kids(names).forEach(function (gn) {
        if (gn.idBlock.tagClass !== 3 || gn.idBlock.tagNumber !== 0) {
          return;
        }
        const on = kids(gn);
        if (on.length === 2 &&
            String(on[0].valueBlock.toString()) === PKINIT_SAN_OID) {
          const inner = kids(on[1])[0];
          if (inner) {
            pkinitSans.push(Buffer.from(inner.valueBeforeDecodeView));
          }
        }
      });
    } else if (oid === '2.5.29.37' && !x509) {
      const purposes = asn1js.fromBER(new Uint8Array(value).buffer).result;
      kids(purposes).forEach(function (one) {
        ekusFromDer.push(String(one.valueBlock.toString()));
      });
    }
  });
  let notBefore = x509 ? new Date(x509.validFrom) : null;
  let notAfter = x509 ? new Date(x509.validTo) : null;
  if (!x509) {
    const versioned = tbs[0] && tbs[0].idBlock &&
                      tbs[0].idBlock.tagClass === 3 &&
                      tbs[0].idBlock.tagNumber === 0;
    const times = kids(tbs[versioned ? 4 : 3]);
    [0, 1].forEach(function (index) {
      const one = times[index];
      const when = one && typeof one.toDate === 'function'
        ? one.toDate() : null;
      if (index === 0) {
        notBefore = when;
      } else {
        notAfter = when;
      }
    });
  }
  const ekus = x509 && Array.isArray(x509.keyUsage)
    ? x509.keyUsage.slice() : ekusFromDer;
  log.debug('Leaving pkinitCertificateFacts(). ' + pkinitSans.length +
            ' id-pkinit-san(s).');
  return {
    ekus: ekus,
    digitalSignature: digitalSignature,
    pkinitSans: pkinitSans,
    signatureAlgorithm: sigAlg,
    signatureDigest: CERT_SIGNATURE_DIGESTS[sigAlg] || '',
    notBefore: notBefore,
    notAfter: notAfter,
    issuer: x509 ? x509.issuer : '',
    subject: x509 ? x509.subject : ''
  };
}

// ===========================================================================
// THE OPENID4VP VERIFIER'S CERTIFICATE (2026-09-26, #230): what the
// `x509_san_dns` and `x509_hash` Client Identifier Prefixes (OpenID4VP 1.0
// section 5.9.3) sign a Request Object under.
//
// Both prefixes put a certificate chain in the Request Object's `x5c` header
// and have the wallet validate it to an anchor it trusts; `x509_san_dns`
// then requires the Client Identifier to be a dNSName in the leaf's
// subjectAltName, `x509_hash` requires it to be the SHA-256 of the leaf's
// DER. So the Verifier needs a certificate of its own, and this is where it
// comes from — the one funnel every leaf here goes through, per the root
// `CLAUDE.md` and rule 3w.
//
// **IT IS OVER A KEY THE REALM ALREADY HOLDS, NOT A NEW ONE.** The subject
// key is the realm's own JOSE signing key for the algorithm the Verifier
// signs with (`oid4vp.x509SigningAlgorithm`, ES256 by default) — the key
// `helpers.signJwt()` signs with and that its `jose:<alg>` slot already
// certifies. A key of its own would be a second private key per realm to
// seal, rotate and purge, which is what this module's placement argument
// refuses; and it would buy nothing a wallet can see, because the wallet
// trusts the CERTIFICATE (its chain and its name), never the key alone.
// When the realm's key rotates, the fingerprint no longer matches and the
// next request certifies the new key — the old certificate is superseded.
//
// **UNDER THE REALM'S JOSE ISSUING CA, AND NOT A USE CASE OF ITS OWN.** The
// JOSE authority is the one that certifies what this realm signs JWTs with,
// and a Request Object is a JWT this realm signs. A tenth Issuing CA would
// give a wallet a narrower anchor to pin — but wallets configure x509
// Verifiers by their anchor AND the Client Identifier, and a new use case
// makes every stored branch incomplete (the top-up `ensureScope()` exists
// for), for a boundary no wallet asks for.
//
// **THE PROFILE IS `digital-signature` NARROWED TO `digitalSignature`**:
// basicConstraints cA false, keyUsage digitalSignature alone (not
// nonRepudiation: a Request Object is a request, not a commitment to
// content), NO extKeyUsage, and a subjectAltName dNSName. Not `tls-server`:
// its serverAuth EKU would make this a certificate a TLS client accepts for
// the name, and the key behind it signs tokens, not handshakes. No EKU
// because OpenID4VP defines none — ISO 18013-5's mdoc reader-authentication
// EKU is for a different protocol, and a wallet that does not know an EKU
// may refuse the certificate for carrying one.
//
// **ONE SLOT PER DNS NAME** (`oid4vp-verifier:<name>`, and a nameless
// `oid4vp-verifier` for `x509_hash` where no name is known), bounded at
// MAX_VERIFIER_CERTIFICATES a realm: in development the name is the host a
// request arrived at, and a service reached as `localhost` and as `sts`
// would otherwise reissue one slot on every alternate request, superseding
// the certificate a wallet had just been handed. WHICH name may be
// certified is the Verifier's question (`oid4vc/vc_verifier.ts`), because
// only it knows whether the name came from configuration or a request.
// ===========================================================================
const VERIFIER_SLOT = 'oid4vp-verifier';
/**
 * How many OpenID4VP Verifier certificates (one per DNS name) a realm holds
 * at most.
 */
const MAX_VERIFIER_CERTIFICATES = CommonProperties.MAX_VERIFIER_CERTIFICATES;
// A certificate this close to its end is renewed before it is used, so a
// wallet is never handed one that expires while the request is in flight.
const VERIFIER_RENEW_BEFORE_MS = CommonProperties.VERIFIER_RENEW_BEFORE_MS;

function verifierSlotFor(dnsName) {
  log.debug("Entering verifierSlotFor().");
  const name = String(dnsName || '').toLowerCase();
  log.debug("Leaving verifierSlotFor().");
  return name ? VERIFIER_SLOT + ':' + name : VERIFIER_SLOT;
}

// The Verifier's certificate for one DNS name ('' for the nameless one) in a
// realm, as { certificatePem, chainPem, anchorPem, dnsName, notAfter,
// subjectKeyFingerprint } — or null where there is none, it is over another
// key than `publicKeyPem` (when given), or it has expired. Synchronous: the
// Verifier builds its Request Object synchronously and asks this after
// `certifyVerifierKey()` has made sure.
/**
 * Answers the OpenID4VP Verifier's certificate for one DNS name in a realm,
 * synchronously.
 *
 * @param realmId - the realm
 * @param dnsName - the DNS name, or '' for the nameless certificate
 * @param publicKeyPem - optionally, the key the certificate must be over
 * @returns `{ certificatePem, chainPem, anchorPem, dnsName, notAfter,
 *   subjectKeyFingerprint }`, or null where there is none, it is over
 *   another key, or it has expired
 */
function verifierCertificateFor(realmId, dnsName, publicKeyPem) {
  log.debug("Entering verifierCertificateFor().");
  const id = realmIdOf(realmId);
  const held = certificateFor(id, 'jose', verifierSlotFor(dnsName));
  if (!held) {
    log.debug("Leaving verifierCertificateFor(). None.");
    return null;
  }
  if (publicKeyPem && held.subjectKeyFingerprint !==
      thumbprintOf(publicKeyPem)) {
    log.debug("Leaving verifierCertificateFor(). Over another key.");
    return null;
  }
  if (new Date(held.notAfter).getTime() <= Date.now()) {
    log.debug("Leaving verifierCertificateFor(). Expired.");
    return null;
  }
  const root = serviceRoot();
  log.debug("Leaving verifierCertificateFor().");
  return {
    certificatePem: held.certificatePem,
    chainPem: (held.chainPem || []).slice(),
    anchorPem: root ? root.certificatePem : '',
    dnsName: String(dnsName || '').toLowerCase(),
    serialHex: held.serialHex,
    notBefore: held.notBefore,
    notAfter: held.notAfter,
    subject: held.subject,
    subjectKeyFingerprint: held.subjectKeyFingerprint
  };
}

// Certify the Verifier's signing key for a DNS name ('' for none), or answer
// the certificate already there when it is over that key and not about to
// expire. `spec`: { dnsName, publicKeyPem, alg, keyAlg }. Answers
// { ok: true, certificate, issued } or { ok: false, errors } with a code.
/**
 * Certifies the OpenID4VP Verifier's signing key for a DNS name, or answers
 * the certificate already there when it is over that key and not about to
 * expire.
 *
 * @param realmId - the realm
 * @param spec - `{ dnsName, publicKeyPem, alg, keyAlg }`
 * @returns a promise of `{ ok: true, certificate, issued }` or
 *   `{ ok: false, errors }`
 */
async function certifyVerifierKey(realmId, spec) {
  log.debug("Entering certifyVerifierKey().");
  const s = spec || {};
  const id = realmIdOf(realmId);
  const dnsName = String(s.dnsName || '').trim().toLowerCase();
  // A name, never a pattern: a Client Identifier names one host, and a
  // wildcard certificate would let the request name any host under it.
  const nameProblem = !dnsName ? '' :
    (dnsName.indexOf('*') >= 0
      ? '"' + dnsName + '" is a wildcard; the Verifier\'s certificate ' +
        'names one host.'
      : tlsDnsNameProblem(dnsName));
  if (nameProblem) {
    log.debug("Leaving certifyVerifierKey(). The name was refused.");
    return errorCodes.mark({ ok: false, errors: [nameProblem] },
                           'STS-PKI-0204');
  }
  if (!s.publicKeyPem) {
    log.debug("Leaving certifyVerifierKey(). No key.");
    return errorCodes.mark({ ok: false,
             errors: ['The Verifier\'s certificate is over its signing ' +
                      'key, and none was given.'] }, 'STS-PKI-0204');
  }
  const slot = verifierSlotFor(dnsName);
  const was = certificateFor(id, 'jose', slot);
  const wanted = thumbprintOf(s.publicKeyPem);
  if (was && was.subjectKeyFingerprint === wanted &&
      new Date(was.notAfter).getTime() - Date.now() >
        VERIFIER_RENEW_BEFORE_MS) {
    log.debug("Leaving certifyVerifierKey(). Already certified.");
    return { ok: true, issued: false,
             certificate: verifierCertificateFor(id, dnsName) };
  }
  if (!was) {
    const held = certificatesFor(id, 'jose').filter(function (one) {
      return one && (one.slot === VERIFIER_SLOT ||
                     String(one.slot).indexOf(VERIFIER_SLOT + ':') === 0);
    }).length;
    if (held >= MAX_VERIFIER_CERTIFICATES) {
      log.warn(errorCodes.tag('STS-PKI-0205') + 'pki: "' + (id || 'default') +
               '" already holds ' + held + ' OpenID4VP Verifier ' +
               'certificates, so none was issued for "' + dnsName + '". ' +
               'Set oid4vp.x509DnsName, or pin global.publicBaseUrl, so ' +
               'the Verifier stops certifying every host it is reached by.');
      log.debug("Leaving certifyVerifierKey(). Too many.");
      return errorCodes.mark({ ok: false,
               errors: ['This realm already holds ' + held + ' OpenID4VP ' +
                        'Verifier certificates, the most it keeps.'] },
                             'STS-PKI-0205');
    }
  }
  const branch = await ensureScope(id);
  if (!branch.ok) {
    log.debug("Leaving certifyVerifierKey(). No branch.");
    return branch;
  }
  const made = await certify(id, 'jose', {
    slot: slot,
    label: 'OpenID4VP Verifier' + (dnsName ? ' (' + dnsName + ')' : ''),
    commonName: dnsName || 'OpenID4VP Verifier',
    alg: String(s.alg || ''),
    keyAlg: String(s.keyAlg || ''),
    publicKeyPem: s.publicKeyPem,
    profile: 'digital-signature',
    keyUsage: ['digitalSignature'],
    extensions: dnsName ? {
      subjectAltName: { present: true, critical: false,
                        names: [{ kind: 'dns', value: dnsName }] }
    } : {}
  });
  if (!made.ok) {
    log.debug("Leaving certifyVerifierKey(). certify() refused.");
    return made;
  }
  if (was && normalSerialsDiffer(was.serialHex, made.record.serialHex)) {
    supersede(id, 'jose', was, 'replaced by a new OpenID4VP Verifier ' +
              'certificate for "' + (dnsName || '(no DNS name)') + '"');
  }
  log.info('pki: the OpenID4VP Verifier of "' + (id || 'default') + '" was ' +
           'certified' + (dnsName ? ' for ' + dnsName : ' with no DNS name') +
           ', ' + String(s.alg || '') + ', serial ' + made.record.serialHex +
           ', until ' + made.record.notAfter + '.');
  log.debug("Leaving certifyVerifierKey(). Issued.");
  return { ok: true, issued: true,
           certificate: verifierCertificateFor(id, dnsName) };
}

// ===========================================================================
// THE CREDENTIAL SIGNERS' CERTIFICATES (#1880): `common/credential_signer.js`
// argues the design; this is the certificate half, beside the OpenID4VP
// Verifier's, whose arrangement it follows.
//
// One certificate per credential signer, under the realm's JOSE Issuing CA,
// in the slot `vc-issuer:<key family>`, carrying:
//
//   * subjectAltName: `uniformResourceIdentifier` entries only — every issuer
//     identifier the realm answers to and the `did:web` of each. NEVER a
//     `dNSName`: with one, a TLS stack that finds no reason to refuse would
//     take the certificate for a server certificate of that host.
//   * extendedKeyUsage: `id-kp-documentSigning` (RFC 9336) alone, which
//     excludes `serverAuth` and `clientAuth` (RFC 5280 section 4.2.1.12).
//   * keyUsage: `digitalSignature` alone, critical.
//
// **CURRENT, OR RE-ISSUED.** `credentialSignerCertificateCurrent()` is asked
// before every credential is signed, and a certificate is used again only
// while it is over the key, from the Issuing CA the branch holds now, still
// chaining to the Root, with more than a third of its validity left, carrying
// documentSigning, and naming EXACTLY the issuer identifiers wanted now — so
// a `global.publicBaseUrl` changed, a listener added or a host name taken out
// of `tls.hostnames` re-issues it at the next credential. **THE CERTIFICATE
// IT REPLACES IS NOT REVOKED**: `certify()` keeps its record in the issued
// register (`pki_merge.js`'s displaced record), so the OCSP responder goes on
// answering `good` for a credential issued under it, which is a valid
// certificate for a key this realm still holds.
// ===========================================================================
// The URIs of a record's subjectAltName, sorted, as it was issued.
function credentialSignerUrisOf(record) {
  log.debug("Entering credentialSignerUrisOf().");
  const ext = (record && record.issuedAs && record.issuedAs.extensions) || {};
  const san = ext.subjectAltName || {};
  const out = (san.names || []).filter(function (one) {
    return one && one.kind === 'uri';
  }).map(function (one) {
    return String(one.value);
  }).sort();
  log.debug("Leaving credentialSignerUrisOf(). " + out.length + ".");
  return out;
}

/**
 * Answers whether a credential signer's held certificate may be used again:
 * over this key, from the Issuing CA held now, chaining to the Root, with a
 * third of its validity left, carrying documentSigning, and naming exactly
 * `spec.uris`.
 *
 * @param realmId - the realm
 * @param spec - `{ slot, publicKeyPem, uris }`
 * @returns `{ current: true }`, or `{ current: false, why }`
 */
function credentialSignerCertificateCurrent(realmId, spec) {
  log.debug("Entering credentialSignerCertificateCurrent().");
  const id = realmIdOf(realmId);
  const held = certificateFor(id, 'jose', spec.slot);
  if (!held || !held.certificatePem) {
    log.debug("Leaving credentialSignerCertificateCurrent(). None.");
    return { current: false, why: 'it has no certificate yet' };
  }
  if (held.subjectKeyFingerprint !== thumbprintOf(spec.publicKeyPem)) {
    log.debug("Leaving credentialSignerCertificateCurrent(). Another key.");
    return { current: false, why: 'its certificate is over another key' };
  }
  // A REVOKED CERTIFICATE IS NEVER CURRENT (#1880's follow-up, run #478).
  // An administrator, or sts_pki_revocation, may put the live certificate on
  // the JOSE Issuing CA's list; it was used again for every credential and
  // published in /oauth2/jwks, so the realm went on publishing a certificate
  // its own CRL and OCSP responder call revoked. A new one is issued instead,
  // over the same key — `heldCertificateCurrent()`'s rule for a registered
  // key, and the same reason.
  const revocation = require('./pki_revocation');
  if (revocation.isRevoked(id, 'jose', held.serialHex)) {
    log.debug("Leaving credentialSignerCertificateCurrent(). Revoked.");
    return { current: false, why: 'its certificate is revoked' };
  }
  const row = rawRowFor(id) || {};
  const issuing = (row.issuing || {}).jose;
  if (!issuing || (held.chainPem || [])[0] !== issuing.certificatePem ||
      !scopeChainsToRoot(id)) {
    log.debug("Leaving credentialSignerCertificateCurrent(). Old branch.");
    return { current: false,
             why: 'its certificate is from a branch this realm no longer ' +
                  'holds' };
  }
  const ext = (held.issuedAs && held.issuedAs.extensions) || {};
  const eku = (ext.extKeyUsage && ext.extKeyUsage.usages) || [];
  if (eku.length !== 1 || eku[0] !== 'documentSigning') {
    log.debug("Leaving credentialSignerCertificateCurrent(). Old profile.");
    return { current: false,
             why: 'its certificate does not carry documentSigning alone' };
  }
  const wanted = (spec.uris || []).slice().sort();
  const named = credentialSignerUrisOf(held);
  if (JSON.stringify(wanted) !== JSON.stringify(named)) {
    log.debug("Leaving credentialSignerCertificateCurrent(). Other names.");
    return { current: false,
             why: 'the issuer identifiers changed (' + named.length +
                  ' named, ' + wanted.length + ' wanted)' };
  }
  const from = new Date(held.notBefore).getTime();
  const to = new Date(held.notAfter).getTime();
  const now = Date.now();
  if (!(from <= now) || !(to - now > (to - from) / 3)) {
    log.debug("Leaving credentialSignerCertificateCurrent(). Renew.");
    return { current: false,
             why: 'less than a third of its validity remains' };
  }
  log.debug("Leaving credentialSignerCertificateCurrent(). Current.");
  return { current: true };
}

/**
 * Certifies a credential signer's key under the realm's JOSE Issuing CA, with
 * a subjectAltName of `uniformResourceIdentifier` entries only, documentSigning
 * and digitalSignature (#1880). The realm's branch is asked for first where
 * this process builds branches; the certificate it replaces is not revoked.
 *
 * @param realmId - the realm
 * @param spec - `{ slot, kid, alg, keyAlg, publicKeyPem, uris }`
 * @param why - why it is issued, for the log
 * @returns a promise of `{ ok: true, record }` or `{ ok: false, errors }`
 */
async function certifyCredentialSigner(realmId, spec, why) {
  log.debug("Entering certifyCredentialSigner(). " + spec.slot);
  const id = realmIdOf(realmId);
  const uris = (spec.uris || []).map(String).filter(function (one) {
    return /^[a-z][a-z0-9+.-]*:/i.test(one);
  });
  if (!spec.publicKeyPem || !uris.length) {
    log.debug("Leaving certifyCredentialSigner(). Nothing to name.");
    return errorCodes.mark({ ok: false,
             errors: ['A credential-signing certificate names the issuer ' +
                      'and is over the signing key, and ' +
                      (!uris.length ? 'no issuer identifier' : 'no key') +
                      ' was given.'] }, 'STS-PKI-0286');
  }
  const row = rawRowFor(id);
  if (!(row && row.issuing && row.issuing.jose)) {
    if (!buildsRealmBranches()) {
      log.debug("Leaving certifyCredentialSigner(). No branch, no builder.");
      return errorCodes.mark({ ok: false,
               errors: ['The "' + (id || 'default') + '" realm has no ' +
                        'certificate authority branch.'] }, 'STS-PKI-0008');
    }
    const branch = await ensureScope(id);
    if (!branch.ok) {
      log.debug("Leaving certifyCredentialSigner(). No branch.");
      return branch;
    }
  }
  const made = await certify(id, 'jose', {
    slot: spec.slot,
    label: 'Credential signing (' + String(spec.alg || '') + ')',
    // The family's name, whatever generation (`RSA~1`, #1880's follow-up).
    commonName: 'Credential signing (' + String(spec.slot).replace(
      /^vc-issuer:/, '').replace(/~\d+$/, '') + ')',
    alg: String(spec.alg || ''),
    keyAlg: String(spec.keyAlg || ''),
    kid: spec.kid,
    publicKeyPem: spec.publicKeyPem,
    profile: 'digital-signature',
    keyUsage: ['digitalSignature'],
    extensions: {
      subjectAltName: { present: true, critical: false,
                        names: uris.map(function (one) {
                          return { kind: 'uri', value: one };
                        }) },
      extKeyUsage: { present: true, critical: false,
                     usages: ['documentSigning'] }
    }
  });
  if (!made.ok) {
    log.warn(errorCodes.tag('STS-PKI-0286') + 'pki: the "' +
             (id || 'default') + '" realm\'s credential signer ' + spec.slot +
             ' could not be certified: ' + (made.errors || []).join(' ') +
             ' It still signs; its credentials carry no x5c until it is.');
    log.debug("Leaving certifyCredentialSigner(). certify() refused.");
    return made;
  }
  log.info('pki: the credential signer ' + spec.slot + ' of "' +
           (id || 'default') + '" was certified for ' + uris.length +
           ' issuer identifier(s)' + (why ? ' (' + why + ')' : '') +
           ', serial ' + made.record.serialHex + ', until ' +
           made.record.notAfter + '.');
  log.debug("Leaving certifyCredentialSigner(). Issued.");
  return { ok: true, record: made.record };
}

// ===========================================================================
// ISSUING SOMETHING THIS MODULE DOES NOT KEEP (2026-09-11): `issueUnder()`.
//
// **EVERY OTHER DOOR IN HERE RECORDS WHAT IT ISSUED, AND THAT IS EXACTLY WHY
// THIS ONE EXISTS.** `certify()` writes a row into the certificate register
// under a SLOT, which is right for the handful of long-lived keys this service
// holds — one per algorithm per use case, reissued when somebody presses a
// button. It is wrong for an X509-SVID: a SPIFFE agent holding `FetchX509SVID`
// open re-mints every half-lifetime, so one workload left running overnight
// would put several hundred rows in a sealed keystore row that exists to hold
// certificate AUTHORITIES. The register would stop being a register.
//
// So this signs and hands back, and the caller owns what comes out. What it
// still does is everything that must not be decided twice:
//
//   * **the signature algorithm is the ISSUER'S**, never the subject's. A
//     caller naming one is refused rather than obliged — `common/crypto_impl/
//     x509.js`'s header spends a paragraph on what a certificate whose
//     declared algorithm and actual signature disagree costs to diagnose.
//   * **the validity is clamped to the Issuing CA's**, for `certify()`'s
//     reason: a leaf outliving its issuer is an identity that works until it
//     suddenly does not, with nothing in the failure naming the CA.
//   * **the chain travels with it**, leaf-first and WITHOUT the Root, which is
//     what RFC 5246 section 7.4.2 asks of a certificate_list and what the
//     Workload API's `x509_svid` field is. The Root is the trust anchor: it is
//     published in the bundle and relying on it having been sent is the
//     mistake.
//   * **a stale branch is repaired before anything is signed**, through the
//     same `scopeChainsToRoot()` check `certify()` makes and for the identical
//     reason — a leaf issued from a branch the current Root does not sign
//     looks perfect and builds no path.
//
// **AND IT CARRIES NO REVOCATION POINTERS, WHICH IS A DECISION AND NOT AN
// OMISSION.** Every certificate `certify()` and `issueCaTier()` produce names
// a CRL and an OCSP responder, because this service holds those certificates
// and can put one of their serials on a list. It does not hold these. A
// `cRLDistributionPoints` on an SVID would point a verifier at a list that
// structurally cannot ever contain it — the worst kind of pointer, because it
// resolves, parses, and answers "not revoked" about everything forever. SPIFFE
// answers the same question with SHORT LIFETIMES instead, which is the design
// rationale in its own specification, and `spiffe.svidTtl` is the knob.
// ===========================================================================
/**
 * Issues a certificate over a presented public key from a use case's
 * Issuing CA, without recording it.
 *
 * The caller owns what comes out (an X509-SVID, for one). The signature
 * algorithm is the issuer's, the validity is clamped to the Issuing CA's,
 * and the certificate carries no revocation pointers.
 * @param scopeId - a realm id or `PROCESS_SCOPE`
 * @param useCaseId - the use case
 * @param spec - `publicKeyPem`, `subject`, `profile`, `extensions`,
 *   `notBefore` and `notAfter`
 * @returns a promise of `{ ok: true, certificatePem, certificateDer,
 *   chainPem, issuerChainPem, ... }`, the chain leaf first without the Root,
 *   or `{ ok: false, errors }`
 */
async function issueUnder(scopeId, useCaseId, spec) {
  log.debug('Entering issueUnder(). scope=' + scopeId + ' use=' + useCaseId);
  const id = String(scopeId);
  const uc = useCase(useCaseId);
  if (!uc) {
    log.debug('Leaving issueUnder(). Unknown use case.');
    return errorCodes.mark({ ok: false,
             errors: ['"' + useCaseId + '" is not a use case this service ' +
                      'issues for. They are ' + USE_CASE_IDS.join(', ') +
                      '.'] }, 'STS-PKI-0022');
  }
  if (!spec || !spec.publicKeyPem) {
    log.debug('Leaving issueUnder(). No subject public key.');
    return errorCodes.mark({ ok: false,
             errors: ['A certificate is issued OVER a public key. None was ' +
                      'given.'] }, 'STS-PKI-0026');
  }
  // The same repair `certify()` makes, for the same reason. See its header.
  if (!scopeChainsToRoot(id)) {
    log.warn('pki: the "' + (id || 'default') + '" branch does not chain to ' +
             'this service\'s Root CA, so it is being rebuilt before ' +
             'anything is issued from it.');
    const rebuilt = await repairBranch(id);
    if (!rebuilt.ok) {
      log.debug('Leaving issueUnder(). The stale branch could not be rebuilt.');
      return errorCodes.mark({ ok: false, errors: rebuilt.errors },
                             'STS-PKI-0023');
    }
  }
  const row = rawRowFor(id);
  const ca = row && row.issuing ? row.issuing[uc.id] : null;
  if (!ca || !row.intermediate) {
    log.debug('Leaving issueUnder(). No Issuing CA.');
    return errorCodes.mark({ ok: false,
             errors: ['The "' + (id || 'default') + '" scope has no ' +
                      uc.label + ' Issuing CA. Build the hierarchy on ' +
                      '/admin/pki first.'] }, 'STS-PKI-0009');
  }
  const notBefore = certificateInstant(spec.notBefore);
  let notAfter = certificateInstant(spec.notAfter);
  const caEnds = new Date(ca.notAfter).getTime();
  if (notAfter.getTime() > caEnds) {
    log.debug('issueUnder(): the lifetime asked for outlives the ' + uc.label +
              ' Issuing CA; shortening it to that CA\'s own notAfter.');
    notAfter = certificateInstant(caEnds);
  }
  let issued;
  try {
    issued = await issueSigned(ca, ca, Object.assign({
      // A STRING OR A LIST, both passed straight through. `spiffe.svidSubject`
      // is the string `C=US,O=SPIRE` and `x509.js` parses one; the
      // realm's own tiers build a list. One parameter rather than two shapes
      // to reconcile here.
      subject: spec.subject,
      subjectPublicKey: spec.publicKeyPem,
      // The algorithm this CA's own key can produce — see `certify()`'s note
      // on why that is not `ca.signatureAlg`.
      signatureAlg: signatureForIssuer(ca, ca.signatureAlg, ca.keyAlg),
      profile: spec.profile || 'digital-signature',
      notBefore: notBefore.toISOString(),
      notAfter: notAfter.toISOString(),
      issuer: { certificatePem: ca.certificatePem, keyAlg: ca.keyAlg },
      extensions: spec.extensions || {}
    }));
  } catch (e) {
    log.error(errorCodes.tag('STS-PKI-0024') + 'pki: a ' + uc.label + ' ' +
        'certificate could not be issued: ' +
              e.message);
    log.debug('Leaving issueUnder(). The encoder refused.');
    return errorCodes.mark({ ok: false,
             errors: ['That certificate could not be issued: ' + e.message] },
                           'STS-PKI-0024');
  }
  const chainPem = [ca.certificatePem, row.intermediate.certificatePem];
  log.debug('Leaving issueUnder(). serial=' + issued.serialHex);
  return {
    ok: true,
    certificatePem: issued.pem,
    certificateDer: Buffer.from(issued.der),
    subject: issued.subject,
    serialHex: issued.serialHex,
    notBefore: notBefore.toISOString(),
    notAfter: notAfter.toISOString(),
    signatureAlg: ca.signatureAlg,
    // Leaf-first, Root excluded. See the header.
    chainPem: [issued.pem].concat(chainPem),
    issuerChainPem: chainPem,
    issuerChainDer: chainPem.map(pemToDer)
  };
}

// ===========================================================================
// ISSUE ONE ENROLLED CERTIFICATE (2026-09-13) — ACME, EST AND SCEP SIGN HERE.
//
// `issueUnder()` above is the right shape — a certificate over a PRESENTED
// public key, from one use case's Issuing CA — and the wrong bookkeeping: it
// records nothing, because an SVID answers revocation with a short lifetime
// instead. An enrolled certificate is the opposite case. It is handed to a
// device or a person for a year, ACME can revoke it, and an operator can revoke
// it from the console, so `/pki/ocsp` must be able to answer `good` about it
// and the CRL must be able to list it. So this door is `issueUnder()` plus
// three things:
//
//   * the profile's keyUsage, extKeyUsage and basicConstraints come from
//     `x509.defaultExtensions(profile)`, which is exactly what /admin/pki's
//     Apply the profile writes into the form — one table for both doors;
//   * CDP and AIA name the family CA, as every other leaf here does;
//   * the serial is RECORDED in `issuedKeyPairs` under the family's use case,
//     the list `pki_revocation.issuedList()` reads, so OCSP knows it.
//
// **WHAT GOES INTO THE CERTIFICATE IS DECIDED BY THE CALLER AND NOT HERE.**
// `common/cert_enrollment.ts` builds the subject and the subjectAltName from
// the directory entry and refuses a name the entry does not own; this module
// signs what it is handed, over the key it is handed, and never reads a CSR.
// That keeps the certificate authority ignorant of who a person is, which is
// the split `issueSigningKeyPair()` already keeps with SUBJECT_KINDS.
// ===========================================================================
/**
 * Issues one enrolled certificate (ACME, EST, SCEP) from a family's
 * Issuing CA and records its serial so OCSP and the CRL can answer for it.
 *
 * The caller decides the subject and names; this adds the profile's
 * extensions and the CA's CDP and AIA, and never reads a CSR.
 * @param scopeId - the realm
 * @param useCaseId - the family's use case
 * @param spec - `publicKeyPem`, `profile`, `subject`, `subjectAltName` and
 *   `days`
 * @returns a promise of what `issueUnder()` answers
 */
async function issueEnrolled(scopeId, useCaseId, spec) {
  log.debug('Entering issueEnrolled(). scope=' + scopeId + ' use=' + useCaseId);
  const id = realmIdOf(scopeId);
  const uc = useCase(useCaseId);
  if (!uc || uc.scope !== 'realm') {
    log.debug('Leaving issueEnrolled(). Not a realm use case.');
    return errorCodes.mark({ ok: false,
             errors: ['"' + useCaseId + '" is not a realm use case this ' +
                      'service issues enrolled certificates from.'] },
                           'STS-PKI-0022');
  }
  const asked = spec || {};
  if (!asked.publicKeyPem || !asked.profile) {
    log.debug('Leaving issueEnrolled(). No public key or profile.');
    return errorCodes.mark({ ok: false,
             errors: ['An enrolled certificate is issued over a public key ' +
                      'and a profile, and one of them was not given.'] },
                           'STS-PKI-0026');
  }
  if (!hasRoot()) {
    log.debug('Leaving issueEnrolled(). No Root.');
    return errorCodes.mark({ ok: false,
             errors: ['This service has no Root CA, so nothing can be ' +
                      'issued. Build the hierarchy on /admin/pki first.'] },
                           'STS-PKI-0009');
  }
  // A branch built before this use case existed has every Issuing CA but this
  // one. `ensureScope()` tops it up under the existing Intermediate rather
  // than rebuilding — the realm's other certificates are untouched.
  let row = rawRowFor(id);
  if (!row || !row.intermediate || !row.issuing || !row.issuing[uc.id]) {
    const ensured = await ensureScope(id);
    if (!ensured || !ensured.ok) {
      log.debug('Leaving issueEnrolled(). The branch could not be completed.');
      return errorCodes.mark({ ok: false,
               errors: (ensured && ensured.errors) ||
                       ['The ' + uc.label + ' Issuing CA could not be made.'] },
                             'STS-PKI-0023');
    }
    row = rawRowFor(id);
  }
  // AN ML-KEM KEY CERTIFIES `keyEncipherment` AND NOTHING ELSE (RFC 9935
  // section 5, #2220): a KEM key cannot sign, so a profile's
  // digitalSignature or nonRepudiation would claim a use it cannot have.
  // `stsCrypto.smimeKemPublicKeyOf()` is the reading of an ML-KEM key; any
  // other key keeps the profile's usages.
  const profiled = stsCrypto.x509DefaultExtensions(asked.profile);
  if (stsCrypto.smimeKemPublicKeyOf(asked.publicKeyPem).ok) {
    profiled.keyUsage = Object.assign({}, profiled.keyUsage,
                                      { usages: ['keyEncipherment'] });
  }
  const issued = await issueUnder(id, uc.id, {
    subject: asked.subject,
    publicKeyPem: asked.publicKeyPem,
    profile: asked.profile,
    notAfter: Date.now() + Math.max(1, Number(asked.days)) * 86400000,
    extensions: Object.assign({}, profiled, {
      subjectKeyIdentifier: { present: true, critical: false },
      authorityKeyIdentifier: { present: true, critical: false,
                                includeIssuerAndSerial: false },
      subjectAltName: { present: !!(asked.subjectAltName || []).length,
                        critical: false,
                        names: (asked.subjectAltName || []).slice() }
    }, revocationExtensionsFor(id, uc.id))
  });
  if (!issued.ok) {
    log.debug('Leaving issueEnrolled(). issueUnder refused.');
    return issued;
  }
  // Recorded where OCSP and the CRL look. `issueUnder()` may have REBUILT a
  // stale branch before issuing, so the row is read again rather than reused.
  const current = rawRowFor(id) || row;
  const nowMs = Date.now();
  current.issuedKeyPairs = (current.issuedKeyPairs || []).filter(
    function (one) {
      return one && new Date(one.notAfter).getTime() > nowMs;
    }).concat([{
      serialHex: issued.serialHex,
      subject: issued.subject,
      notAfter: issued.notAfter,
      identifier: String(asked.identifier || ''),
      subjectKind: String(asked.subjectKind || ''),
      // The holder's subject, for `certify()`'s reason above.
      holderSubject: String(asked.holderSubject || ''),
      purpose: 'enrolled:' + String(asked.profile),
      useCase: uc.id,
      issuedAt: new Date(nowMs).toISOString()
    }]);
  current.issuedCount = (current.issuedCount || 0) + 1;
  recordOnRow(id, current);
  log.info('pki: a ' + asked.profile + ' certificate was issued from the "' +
           (id || 'default') + '" realm\'s ' + uc.label + ' Issuing CA for "' +
           String(asked.identifier || '') + '". serial=' + issued.serialHex +
           ', expires ' + issued.notAfter + '.');
  log.debug('Leaving issueEnrolled(). serial=' + issued.serialHex);
  return issued;
}

// ---------------------------------------------------------------------------
// WHAT ONE ISSUING CA IS, WITHOUT ITS KEY. For a module that signs through
// `issueUnder()` and has to REPORT what signed: the authority's own
// certificate, the chain above it, and the Root it ends at.
//
// **THE ROOT IS SEPARATE FROM THE CHAIN AND MUST STAY SO.** A caller that
// concatenated them would publish the anchor as though it travelled with the
// leaf, which is the confusion `issueUnder()`'s chain rule exists to prevent —
// and for SPIFFE specifically it is the difference between a bundle and a
// certificate list.
// ---------------------------------------------------------------------------
/**
 * Describes one Issuing CA without its key: its certificate, the chain
 * above it (Root excluded) and, separately, the Root it ends at.
 *
 * @param scopeId - a realm id or `PROCESS_SCOPE`
 * @param useCaseId - the use case
 * @returns the description, or null when there is no such authority
 */
function describeIssuer(scopeId, useCaseId) {
  log.debug("Entering describeIssuer().");
  const id = String(scopeId);
  const row = rawRowFor(id);
  const ca = row && row.issuing ? row.issuing[useCaseId] : null;
  const root = serviceRoot();
  if (!ca || !row.intermediate || !root) {
    log.debug("Leaving describeIssuer().");
    return null;
  }
  log.debug("Leaving describeIssuer().");
  return {
    scope: id,
    useCase: String(useCaseId),
    subject: ca.subject,
    serialHex: ca.serialHex,
    keyAlg: ca.keyAlg,
    // WHAT THIS AUTHORITY SIGNS WITH, which is what a caller reporting on it
    // means — not `ca.signatureAlg`, which is what its parent signed IT with.
    signatureAlg: signatureForIssuer(ca, ca.signatureAlg, ca.keyAlg),
    signedWith: ca.signatureAlg,
    // ITS SECOND KEY (#68), where the hierarchy is hybrid: `issueSigned()`
    // makes the alternative signature of every certificate it issues with it.
    altKeyAlg: ca.altKeyAlg || null,
    notBefore: ca.notBefore,
    notAfter: ca.notAfter,
    thumbprint: ca.thumbprint,
    imported: !!ca.imported,
    certificatePem: ca.certificatePem,
    // Leaf-first from the authority upward, Root excluded — the same order
    // `issueUnder()` hands back, so the two cannot disagree.
    chainPem: [ca.certificatePem, row.intermediate.certificatePem],
    intermediate: { subject: row.intermediate.subject,
                    notAfter: row.intermediate.notAfter,
                    thumbprint: row.intermediate.thumbprint,
                    certificatePem: row.intermediate.certificatePem },
    root: { subject: root.subject,
            serialHex: root.serialHex,
            notBefore: root.notBefore,
            notAfter: root.notAfter,
            thumbprint: root.thumbprint,
            certificatePem: root.certificatePem }
  };
}

// ===========================================================================
// THE OBJECT STORE (2026-09-10), which is what the Certificate & Key
// Configuration pane on `/admin/pki` issues INTO.
//
// **IT IS IN THE SAME ROW AS THE HIERARCHY AND THAT IS THE WHOLE OF THE
// PLACEMENT ARGUMENT.** This module's header says it keeps no store of its
// own, because a second place to put a private key is the one nobody
// remembers to seal, to purge with the realm, or to share with a request
// worker. An object authored on that pane is a private key this service
// generated — exactly what the three CA keys are — so it goes where they go:
// `keystore.attachPki()`'s `pki:<realm>` row, sealed under the same
// key-encryption key, read back by the same `start()`, forwarded to the
// worker pool by the same channel, and gone with the realm by the same purge.
//
// **THE DEBUGGER'S EQUIVALENT IS `localStorage` AND THIS IS DELIBERATELY NOT
// AN ANALOGUE OF IT.** That page holds the key in the browser because its
// whole claim is that the key never leaves it; this page's claim is the
// opposite — the private keys of a certificate authority belong in the
// process that signs — so the store is where the signing happens, and it
// inherits the mode: product keeps it, development loses it with the process,
// which is the rule the signing key already follows.
//
// An object is a key pair, its certificate, and what it took to make them.
// Nothing here interprets one — `common/pki_authoring.ts` does — so this is
// four accessors and a cap.
// ===========================================================================

// The most objects one realm may hold. A cap rather than unbounded growth for
// the reason `admin_stats.js` caps its lists: every one of these is sealed,
// written to the store and pushed to every request worker on change, so a page
// somebody leaves issuing in a loop would otherwise grow one row without
// limit.
//
// **A FULL STORE REFUSES THE NEXT OBJECT, AND UNTIL 2026-09-12 IT DISCARDED
// THE OLDEST.** The comment here said "the OLDEST goes, and the reply says so —
// silently dropping the thing somebody just made would be worse than
// refusing", which is true and was answering the wrong question: what went was
// not the thing somebody just made but a thing somebody made EARLIER and chose
// to keep — very often a CA key pair other objects were issued from, the one
// kind of object here that cannot be made again with the same identity. A
// reply saying so arrived on a page about a DIFFERENT object and was read by
// somebody who had not made the one that went. Refusing costs the person
// pressing Issue one sentence telling them to delete something; evicting cost
// somebody else a private key.
//
// `pki.maxStoredObjects` is the number, read per call. `MAX_OBJECTS` stays as
// the default it replaces and as a GETTER on this module's exports, so
// `common/pki_authoring.ts`'s view — which reads `pki.MAX_OBJECTS` — draws the
// live cap without being edited.
const MAX_OBJECTS = CommonProperties.MAX_OBJECTS;

/**
 * Answers how many objects a realm's object store may hold
 * (`pki.maxStoredObjects`, read per call).
 *
 * @returns the cap
 */
function maxObjects() {
  log.debug("Entering maxObjects().");
  const n = Number(config.value('pki.maxStoredObjects'));
  log.debug("Leaving maxObjects().");
  return isFinite(n) && n > 0 ? Math.floor(n) : MAX_OBJECTS;
}

// Is there room for one more object in this realm? A REPLACEMENT of an id
// already held always has room — it does not grow the row — which is why this
// takes the id rather than answering about the count alone. Exported so a
// caller can ask BEFORE it spends a key generation on an object it cannot
// keep.
/**
 * Answers whether a realm has room for one more object.
 *
 * A replacement of an id already held always has room. Lets a caller ask
 * before it spends a key generation on an object it could not keep.
 * @param realmId - the realm
 * @param objectId - the id of the object to be stored
 * @returns whether it may be stored
 */
function roomForObject(realmId, objectId) {
  log.debug("Entering roomForObject().");
  const held = objects(realmId);
  const wanted = String(objectId || '');
  if (wanted && held.some(function (one) { return one.id === wanted; })) {
    log.debug("Leaving roomForObject().");
    return true;
  }
  log.debug("Leaving roomForObject().");
  return held.length < maxObjects();
}

/**
 * Lists the objects in a realm's object store (what `/admin/pki`'s
 * Certificate Workbench issues into).
 *
 * @param realmId - the realm
 * @returns a copy of the list
 */
function objects(realmId) {
  log.debug("Entering objects().");
  const row = rawRowFor(realmId);
  log.debug("Leaving objects().");
  return ((row && row.objects) || []).slice();
}

/**
 * Looks up one object in a realm's object store.
 *
 * @param realmId - the realm
 * @param objectId - the object's id
 * @returns the object, or null
 */
function objectFor(realmId, objectId) {
  log.debug("Entering objectFor().");
  const wanted = String(objectId || '');
  if (!wanted) {
    log.debug("Leaving objectFor().");
    return null;
  }
  log.debug("Leaving objectFor().");
  return objects(realmId).filter(function (one) {
    return one.id === wanted;
  })[0] || null;
}

// Put one in, REPLACING any object with the same id. The row is read back
// through `rawRowFor()` on every call rather than held here, because a request
// worker's copy of it is replaced wholesale when another process writes — a
// cached reference would go on appending to a row nobody else has.
/**
 * Puts one object in a realm's store, replacing any with the same id.
 *
 * Refused when the store is full; nothing is evicted.
 * @param realmId - the realm
 * @param object - the object, with `id`
 * @returns `{ ok: true, dropped: 0, object }` or a refusal with `full`
 */
function putObject(realmId, object) {
  log.debug('Entering putObject(). id=' + (object && object.id));
  const id = realmIdOf(realmId);
  const row = rawRowFor(id) || { version: 1, realm: id, createdAt: Date.now() };
  const kept = ((row.objects) || []).filter(function (one) {
    return one.id !== object.id;
  });
  const cap = maxObjects();
  // REFUSED, NOT EVICTED — see the block above `MAX_OBJECTS`. `kept` has the
  // object's own id taken out already, so a replacement is never refused.
  if (kept.length >= cap) {
    log.warn(errorCodes.tag('STS-PKI-0027') + 'pki: the "' + id + '" realm ' +
        'already holds ' + kept.length +
             ' object(s), the most `pki.maxStoredObjects` allows (' + cap +
             '), so "' + (object && object.id) + '" was NOT stored. Nothing ' +
             'already stored was touched.');
    log.debug('Leaving putObject(). The store is full.');
    return errorCodes.mark({ ok: false, full: true, dropped: 0, object: object,
             errors: ['This realm\'s certificate store is full: it holds ' +
                      kept.length + ' object(s) and pki.maxStoredObjects is ' +
                      cap + '. Nothing was stored and nothing already stored ' +
                      'was discarded — an older object may carry a private ' +
                      'key somebody chose to keep. Delete objects that are ' +
                      'no longer wanted, or raise ' +
                      'pki.maxStoredObjects.'] }, 'STS-PKI-0027');
  }
  kept.push(object);
  row.objects = kept;
  row.realm = id;
  saveRow(id, row);
  log.debug('Leaving putObject(). ' + kept.length + ' object(s).');
  // `dropped` is kept on the reply, always 0, because a caller written when
  // the store evicted reads it to decide whether to say so.
  return { ok: true, dropped: 0, object: object };
}

/**
 * Removes one object from a realm's store.
 *
 * @param realmId - the realm
 * @param objectId - the object's id
 * @returns `{ ok: true }` or `{ ok: false, errors }`
 */
function removeObject(realmId, objectId) {
  log.debug('Entering removeObject(). id=' + objectId);
  const id = realmIdOf(realmId);
  const row = rawRowFor(id);
  const before = ((row && row.objects) || []).length;
  if (!before) {
    log.debug('Leaving removeObject(). Nothing stored.');
    return errorCodes.mark({ ok: false, errors: ['There is nothing in this ' +
                                                 'realm\'s ' +
                                                 'store.'] }, 'STS-PKI-0028');
  }
  row.objects = row.objects.filter(function (one) {
    return one.id !== String(objectId || '');
  });
  if (row.objects.length === before) {
    log.debug('Leaving removeObject(). No such object.');
    return errorCodes.mark({ ok: false,
             errors: ['There is no object "' + objectId + '" in this ' +
                      'realm\'s store.'] }, 'STS-PKI-0029');
  }
  saveRow(id, row);
  log.debug('Leaving removeObject(). Removed.');
  return { ok: true };
}

/**
 * Removes every object from a realm's store.
 *
 * @param realmId - the realm
 * @returns `{ ok: true, removed }` or `{ ok: false, errors }`
 */
function clearObjects(realmId) {
  log.debug('Entering clearObjects().');
  const id = realmIdOf(realmId);
  const row = rawRowFor(id);
  const count = ((row && row.objects) || []).length;
  if (!count) {
    log.debug('Leaving clearObjects(). Nothing stored.');
    return errorCodes.mark({ ok: false, errors: ['There is nothing in this ' +
                                                 'realm\'s ' +
                                                 'store.'] }, 'STS-PKI-0028');
  }
  row.objects = [];
  saveRow(id, row);
  log.warn('pki: the "' + id + '" realm\'s object store was emptied. ' +
           count + ' key pair(s) are gone; anything they signed is still a ' +
           'valid document and still chains to whatever signed IT.');
  log.debug('Leaving clearObjects(). ' + count + ' removed.');
  return { ok: true, removed: count };
}

// EVERY SCOPE THIS PROCESS HOLDS A BRANCH FOR. Read from the keystore rather
// than from the realm registry, because a branch can outlive the realm that
// asked for it — a row is what this module is about, and a scope with a row is
// a scope with authorities whose CRLs somebody may still be fetching.
// **`pkiAll()` ANSWERS AN ARRAY OF `{ realm, chain }` AND NOT A MAP**, which
// this function read as a map for a day: `Object.keys()` over an array gives
// `'0'`, `'1'`, `'2'` — three scope ids that name nothing — so every caller
// was handed a list of branches that do not exist while the ones that do were
// invisible. Nothing threw. `/pki/revocation` listed the Root and no
// Intermediate, and `issuedHere()` answered false for every serial this
// service had ever minted, which is an OCSP responder saying `unknown` about
// its own leaves.
/**
 * Lists every scope this process holds a branch for, read from the
 * keystore.
 *
 * @returns the scope ids
 */
function knownScopes() {
  log.debug("Entering knownScopes().");
  if (typeof keystore.pkiAll !== 'function') {
    log.debug("Leaving knownScopes().");
    return [];
  }
  log.debug("Leaving knownScopes().");
  // **ONLY A REALM THAT STILL EXISTS (2026-10-02).** A node can still hold a
  // removed realm's row for a moment after another node removed it, and the
  // revocation index read this: in the cluster mode it listed a removed
  // realm's nine authorities, whose certificates the CA endpoint answered 404
  // (sts_pki_distribution_points, CI run 36967212793). The default realm ('')
  // and the process branch are always kept.
  return (keystore.pkiAll() || []).map(function (one) {
    return String(one && one.realm !== undefined ? one.realm : '');
  }).filter(function (id) {
    return id !== SERVICE_SCOPE &&
      (id === '' || id === PROCESS_SCOPE || !!realms.get(id));
  });
}

// ---------------------------------------------------------------------------
// WHAT MAY SIGN THE NEXT CERTIFICATE: the three tiers, then every stored
// object that is a CA. **Only ones whose private key is here**, which is the
// debugger page's rule word for word and for its reason — offering an issuer
// that cannot sign produces a Web Crypto error two clicks later naming neither
// the authority nor the missing key.
//
// It answers the SIGNING MATERIAL as well as the label, because every caller
// needs both and a second lookup by id is a second chance to hand one
// certificate the other's key.
// ---------------------------------------------------------------------------
// Every authority a realm's certificates can chain to, the Root included,
// whoever may sign with it: `issuers()` below is what is offered.
function authoritiesIn(realmId) {
  log.debug('Entering authoritiesIn().');
  const chain = rawChainFor(realmId);
  const out = [];
  if (chain) {
    chain.tiers.forEach(function (tier) {
      // THE KEYS LENT, NOT COPIED (#2361): each is read from the tier when
      // the issuer signs, so this list holds no PEM text either.
      out.push(lendTierKeys({ id: 'tier:' + tier.tier, label: tier.label +
                              ' — ' + tier.subject, tier: tier.tier,
                              subject: tier.subject, keyAlg: tier.keyAlg,
                              notAfter: tier.notAfter,
                              certificatePem: tier.certificatePem,
                              altKeyAlg: tier.altKeyAlg || null }, tier));
    });
  }
  objects(realmId).forEach(function (one) {
    if (!one.ca || !keystore.tierKeyPresent(one, 'privateKeyPem')) {
      return;
    }
    // LENT LIKE A TIER'S: a stored object's keys are held sealed too.
    out.push(lendTierKeys({ id: one.id,
                            label: (one.profileLabel || 'CA') + ' — ' +
                              one.subject,
                            subject: one.subject, keyAlg: one.keyAlg,
                            notAfter: one.notAfter,
                            certificatePem: one.certificatePem,
                            altKeyAlg: one.altKeyAlg || null }, one));
  });
  log.debug('Leaving authoritiesIn(). ' + out.length + ' of them.');
  return out;
}

/**
 * Whether an issuer named in a realm is the service Root's branch rather than
 * the realm's: the Root itself, or a stored authority under it with no
 * Intermediate between.
 *
 * THE ROOT IS THE SERVICE'S (#3269), so only the default realm signs with it,
 * as only a service administrator builds, revokes or imports there.
 *
 * @param realmId - the realm
 * @param issuerId - the issuer's id
 * @returns true when only the default realm may sign with it
 */
function issuerIsTheRoots(realmId, issuerId) {
  log.debug("Entering issuerIsTheRoots().");
  let current = String(issuerId || '').trim();
  const seen = {};
  while (current && current !== 'tier:root' && !seen[current]) {
    seen[current] = true;
    current = String((objectFor(realmId, current) || {}).issuerId || '');
  }
  log.debug("Leaving issuerIsTheRoots().");
  return current === 'tier:root';
}

// Whether a scope is the service's own, or the default realm's.
function isServiceOrDefault(scopeId) {
  log.debug("Entering isServiceOrDefault().");
  log.debug("Leaving isServiceOrDefault().");
  return scopeId === SERVICE_SCOPE ||
         realmIdOf(scopeId) === realms.DEFAULT_ID;
}

/**
 * Lists what may sign the next certificate in a realm: the tiers, then
 * every stored CA object whose private key is here, with its signing
 * material. The Root, and a stored authority directly under it, are in the
 * default realm's list only.
 *
 * @param realmId - the realm
 * @returns the issuers
 */
function issuers(realmId) {
  log.debug('Entering issuers().');
  const all = authoritiesIn(realmId);
  const out = isServiceOrDefault(realmId) ? all : all.filter(function (one) {
    return !issuerIsTheRoots(realmId, one.id);
  });
  log.debug('Leaving issuers(). ' + out.length + ' of them.');
  return out;
}

/**
 * Looks up one authority by id for the chain above a certificate: what it is
 * and its certificate, with no key. The Root is answered in every realm.
 *
 * @param realmId - the realm
 * @param issuerId - the authority's id
 * @returns `{ id, tier, subject, certificatePem }`, or null
 */
function chainAuthorityFor(realmId, issuerId) {
  log.debug("Entering chainAuthorityFor().");
  const wanted = String(issuerId || '');
  const found = authoritiesIn(realmId).filter(function (one) {
    return one.id === wanted;
  })[0];
  log.debug("Leaving chainAuthorityFor().");
  return found ? { id: found.id, tier: found.tier, subject: found.subject,
                   certificatePem: found.certificatePem } : null;
}

/**
 * Looks up one issuer by id.
 *
 * @param realmId - the realm
 * @param issuerId - the issuer's id
 * @returns the issuer, or null
 */
/**
 * Whether an issuer `issuers()` listed holds a key — its private key or its
 * alternative one — asked without unsealing it or making its PEM (#2361's
 * follow-up): a lent view follows its CA tier or Workbench object to the
 * sealed record.
 *
 * @param issuer - one of `issuers()`, or one of `objects()`
 * @param name - `privateKeyPem` or `altPrivateKeyPem`
 * @returns true when there is one
 */
function issuerHoldsKey(issuer, name) {
  log.debug("Entering issuerHoldsKey().");
  log.debug("Leaving issuerHoldsKey().");
  return keystore.tierKeyPresent(issuer, name);
}

function issuerFor(realmId, issuerId) {
  log.debug("Entering issuerFor().");
  const wanted = String(issuerId || '');
  log.debug("Leaving issuerFor().");
  return issuers(realmId).filter(function (one) {
    return one.id === wanted;
  })[0] || null;
}


// ===========================================================================
// STARTUP: THE TREE IS BUILT BEFORE THE LISTENER BINDS, AND EVERY KEY THIS
// SERVICE HOLDS IS CERTIFIED UNDER IT (2026-09-11).
//
// **THIS REVERSES "THE HIERARCHY IS BUILT BY PRESSING A BUTTON", AND IT HAD
// TO.** A key pair can only be issued by a certificate authority that exists
// when the key is made, and the keys are made at startup — so a hierarchy that
// waited for an operator would mean every key in a default deployment is
// self-signed for ever, which is the state this change exists to end.
//
// **WHAT DID NOT CHANGE IS THE KEY GENERATION ITSELF**, which was the
// requirement: the same RSA key, the same six curve keys, the same eleven
// post-quantum keys made lazily, the same algorithms, in the same order, at
// the same moment. `makeStsKeys()` is untouched. What is added happens
// AFTERWARDS and only ever adds a certificate.
//
// ---------------------------------------------------------------------------
// WHY IT IS HERE AND NOT IN `helpers.js`, WHICH IS WHERE THE KEYS ARE MADE.
//
// Issuing a certificate is Web Crypto and therefore ASYNCHRONOUS, and
// `makeStsKeys()` is reached through a property read on a Proxy — it cannot
// await anything. That is the same constraint `keystore.js` has and it is
// solved the same way: **everything asynchronous happens in `start()`, before
// the listener binds, and what is left at read time is a map lookup.**
//
// A realm created at RUNTIME is the case that does not fit, and it is handled
// honestly rather than ignored: `realms.onChange()` certifies the new realm's
// keys on the spot, asynchronously, so there is a window of milliseconds in
// which that realm's key set has no CA-issued certificate and reports the
// self-signed one it was born with. Saying so beats a service that blocks a
// realm creation on nine signatures.
// ===========================================================================

// ===========================================================================
// THE ELEVEN POST-QUANTUM KEYS ARE LEAVES OF THIS TREE TOO (2026-09-13).
//
// **THIS REVERSES A SENTENCE THE PKI PAGE SAID IN A WARNING BOX**: *one family
// of key material in this service is deliberately NOT a leaf of this tree: the
// eleven post-quantum signing keys per realm … handing a key made by one to the
// other would be exactly the defect that independence exists to expose, so
// they carry no certificate at all and are published as bare AKP JWKs.* It was
// reversed by request, and what replaced it keeps the independence rather than
// arguing it away — which is the part to understand before changing anything
// below.
//
// ---------------------------------------------------------------------------
// WHAT CROSSES, AND WHAT DOES NOT.
//
// `common/crypto_impl/CLAUDE.md` says DO NOT WIRE `pq_jose.js` TO THE CERTIFICATE
// ENCODER, and the danger it names is specific: a key GENERATED by this
// service's own reading of the constructions handed to a module that expects
// `pqc_x509.js`'s BYTE LAYOUT. That is still not done. The key is still
// generated, held, signed with and published by `pq_jose.js` alone; the
// worker pool still runs that file; no private key of these eleven ever
// reaches `x509.js` or `pqc_x509.js`. **What a certificate needs is the
// PUBLIC key, and only the public key crosses** — out of the AKP JWK
// `/oauth2/jwks` already publishes, into a SubjectPublicKeyInfo.
//
// **THE ONE PLACE THE TWO READINGS DIFFERED IS WRITTEN OUT HERE, NOT
// INFERRED.** For ML-DSA and SLH-DSA the JOSE `pub` and the X.509 BIT STRING
// are the same octets. For a composite with an ECDSA half, a key made under
// draft-ietf-jose-pq-composite-sigs-03 carries the point as `x || y`, where
// X.509 (RFC 10073 section 5.1) keeps the 0x04 uncompressed prefix. Since
// #2545 (2026-12-08) this service makes -07 keys, whose `pub` IS the X.509
// form, so a new key crosses unchanged; a -03 key kept from before still
// gets its prefix here. A traditional half of neither length is REFUSED
// rather than guessed at.
//
// **AND THE CROSSING IS WHERE THE TWO READINGS ARE CHECKED AGAINST EACH OTHER,
// WHICH IS THE INDEPENDENCE BEING USED RATHER THAN SPENT.** A signature made by
// `pq_jose.js` must verify under `pqc_x509.js` against the key in
// the certificate — `tests/pq_key_certification.js` asserts exactly that for
// every ML-DSA and composite algorithm here. A misunderstanding shared by both
// would still pass; a misunderstanding in EITHER is now a failure, where
// before this change a certificate simply did not exist to disagree with.
//
// ---------------------------------------------------------------------------
// WHERE IT IS ISSUED FROM, AND WHY THAT IS THE REALM BOUNDARY UNCHANGED.
//
// The realm's own JOSE Issuing CA — the use-case table above already said so
// ("and the eleven post-quantum keys when they are made"), and a separate
// Issuing CA for post-quantum keys would be the per-ALGORITHM split that table
// refuses. So each is a leaf of THIS REALM's Intermediate, `verifyLeaf()`
// refuses it in any other realm for the reason it refuses every other leaf, and
// no new rule was needed for realm isolation to hold: the certificate lands in
// the realm's own row and nowhere else.
//
// The Issuing CA's own key stays whatever the branch was built with (RSA by
// default): a classical authority certifying a post-quantum subject key is the
// ordinary shape of a migration, and a relying party that cannot yet read the
// subject key can still build and verify the path.
// ===========================================================================

// JOSE `alg` → `pqc_x509.js`'s id for the same algorithm in X.509.
// `ecField` is set for the composites whose traditional half is ECDSA: the
// field length of the curve, so the JOSE `x || y` can be recognised and given
// its prefix. `tests/pq_key_certification.js` holds this table against
// `pq_jose.PQ_ALGS` in both directions and against both files' domain-separator
// labels, so a twelfth algorithm cannot arrive in one and not the other.
/**
 * Maps each post-quantum JOSE `alg` to `pqc_x509.js`'s X.509 id,
 * with `ecField` set for the ECDSA composites.
 */
const PQ_JOSE_IN_X509 = {
  'ML-DSA-44': { id: 'ML-DSA-44' },
  'ML-DSA-65': { id: 'ML-DSA-65' },
  'ML-DSA-87': { id: 'ML-DSA-87' },
  'SLH-DSA-SHA2-128s': { id: 'SLH-DSA-SHA2-128s' },
  'SLH-DSA-SHAKE-128s': { id: 'SLH-DSA-SHAKE-128s' },
  'ML-DSA-44-ES256': { id: 'mldsa44-ecdsa-p256-sha256', ecField: 32 },
  'ML-DSA-65-ES256': { id: 'mldsa65-ecdsa-p256-sha512', ecField: 32 },
  'ML-DSA-65-ES384': { id: 'mldsa65-ecdsa-p384-sha512', ecField: 48 },
  'ML-DSA-87-ES384': { id: 'mldsa87-ecdsa-p384-sha512', ecField: 48 },
  'ML-DSA-44-Ed25519': { id: 'mldsa44-ed25519-sha512' },
  'ML-DSA-65-Ed25519': { id: 'mldsa65-ed25519-sha512' },
  'ML-DSA-87-Ed448': { id: 'mldsa87-ed448-shake256' }
};

// The SubjectPublicKeyInfo, as PEM, of one post-quantum JOSE key — from its
// PUBLIC JWK and nothing else. Throws, naming the algorithm, where the key
// cannot be written down honestly; `certifyPqKeys()` reports that per key.
/**
 * Writes the SubjectPublicKeyInfo of one post-quantum JOSE key as PEM, from
 * its public JWK alone.
 *
 * @param alg - the JOSE algorithm
 * @param publicJwk - the public JWK
 * @returns the PEM
 * @throws Error, naming the algorithm, where the key cannot be written down
 */
function pqSubjectPublicKeyPem(alg, publicJwk) {
  log.debug("Entering pqSubjectPublicKeyPem(). alg=" + alg);
  const entry = PQ_JOSE_IN_X509[String(alg)];
  const x = entry ? stsCrypto.pqcX509Alg(entry.id) : null;
  if (!entry || !x) {
    log.debug("Leaving pqSubjectPublicKeyPem(). Unknown algorithm.");
    throw new Error(alg + ' has no X.509 encoding this service knows, so it ' +
                    'cannot be certified.');
  }
  if (!publicJwk || publicJwk.kty !== 'AKP' || publicJwk.alg !== alg ||
      !publicJwk.pub) {
    log.debug("Leaving pqSubjectPublicKeyPem(). Not an AKP JWK for it.");
    throw new Error('the ' + alg + ' key is not an AKP JWK naming ' + alg +
                    ' with a "pub" member (RFC 9964 section 3).');
  }
  let pub = Buffer.from(String(publicJwk.pub), 'base64url');
  const composite = stsCrypto.PQC_X509_COMPOSITE_ALGS[entry.id];
  if (composite) {
    const mlLength = stsCrypto.PQC_SIGNATURE_ALGS[composite.mldsa]
      .lengths.publicKey;
    const trad = pub.subarray(mlLength);
    if (entry.ecField &&
        !(trad.length === 1 + 2 * entry.ecField && trad[0] === 0x04)) {
      // A -07 key is already `0x04 || x || y`. A -03 key's `x || y` takes
      // the prefix: the one translation.
      if (trad.length !== 2 * entry.ecField) {
        log.debug("Leaving pqSubjectPublicKeyPem(). EC half is the wrong " +
                  "length.");
        throw new Error('the ' + alg + ' key\'s ECDSA half is ' +
                        trad.length + ' bytes, and a JOSE composite carries ' +
                        '0x04 || x || y (' + (1 + 2 * entry.ecField) +
                        ') or, from draft -03, x || y (' +
                        (2 * entry.ecField) + ') for this curve. Refused ' +
                        'rather than guessed at.');
      }
      pub = Buffer.concat([pub.subarray(0, mlLength), Buffer.from([0x04]),
                           trad]);
    }
  }
  const pem = stsCrypto.pqcX509PublicPem(entry.id, pub);
  log.debug("Leaving pqSubjectPublicKeyPem().");
  return pem;
}

// THE OTHER DIRECTION (#657): the AKP JWK of a post-quantum key a CERTIFICATE
// holds, for a key somebody else certified — `oid4vp.trustedIssuerCertificates`
// — so the Verifier can check a credential and a status list that issuer
// signed with it. `PQ_JOSE_IN_X509` read backwards. An ECDSA composite's
// point keeps its 0x04 prefix since #2545, because draft -07 carries it as
// X.509 does; it is still checked to be an uncompressed point on the
// curve's field. Answers null for a classical key (node reads that
// one), `{ alg, publicJwk }` for a post-quantum one with a JOSE name, and
// THROWS for a post-quantum key with none (an SLH-DSA parameter set this
// service does not speak in JOSE), naming it.
/**
 * Returns the AKP JWK of the post-quantum key a certificate holds.
 *
 * @param certificatePem - the certificate
 * @returns null for a classical key, else `{ alg, publicJwk }`
 * @throws Error, naming the algorithm, for a post-quantum key with no JOSE
 * algorithm here
 */
function pqJwkFromCertificate(certificatePem) {
  log.debug("Entering pqJwkFromCertificate().");
  const spki = stsCrypto.pqcX509DecodeSpki(new Uint8Array(
    certificateSpkiDer(String(certificatePem || ''))));
  if (!spki || !spki.alg) {
    log.debug("Leaving pqJwkFromCertificate(). Classical.");
    return null;
  }
  const alg = Object.keys(PQ_JOSE_IN_X509).filter(function (one) {
    return PQ_JOSE_IN_X509[one].id === spki.alg;
  })[0];
  if (!alg) {
    log.debug("Leaving pqJwkFromCertificate(). No JOSE name.");
    // `noJoseName` tells this refusal from a certificate that could not be
    // read at all, which a caller reports differently.
    const refused = /** @type {any} */ (new Error('the certificate holds a ' +
      spki.alg + ' key, which has no JOSE algorithm this service speaks.'));
    refused.noJoseName = true;
    throw refused;
  }
  let pub = Buffer.from(spki.pub);
  const entry = PQ_JOSE_IN_X509[alg];
  const composite = stsCrypto.PQC_X509_COMPOSITE_ALGS[entry.id];
  if (composite && entry.ecField) {
    const mlLength = stsCrypto.PQC_SIGNATURE_ALGS[composite.mldsa]
      .lengths.publicKey;
    const trad = pub.subarray(mlLength);
    if (trad.length !== 1 + 2 * entry.ecField || trad[0] !== 0x04) {
      log.debug("Leaving pqJwkFromCertificate(). EC half is not an " +
                "uncompressed point.");
      throw new Error('the certificate\'s ' + alg + ' key\'s ECDSA half is ' +
                      'not an uncompressed point on its curve.');
    }
  }
  log.debug("Leaving pqJwkFromCertificate(). " + alg);
  return { alg: alg,
           publicJwk: { kty: 'AKP', alg: alg, use: 'sig',
                        pub: pub.toString('base64url') } };
}

// ---------------------------------------------------------------------------
// CERTIFY A REALM'S POST-QUANTUM KEYS UNDER ITS JOSE ISSUING CA.
//
// `pqKeys` is the list `helpers.js` keeps on a key set — `{ alg, publicJwk }`
// is all that is read; a `privateKey` beside them is never touched.
//
// **IDEMPOTENT PER KEY**, and it has to be: it is reached from generation, from
// `certifyKeySet()` at startup and from a realm watcher, and the eleven keys
// are the same keys every time. A slot whose certificate is already over this
// key AND was issued by the Issuing CA that exists now is left alone; a slot
// over a DIFFERENT key is reissued and the old certificate is superseded at
// its issuer, because the key it vouched for is no longer the one this realm
// signs with.
//
// **IT ANSWERS AND DOES NOT THROW**, for `certify()`'s reason — a key that
// could not be certified still signs, and a startup path must not fail on it.
// ---------------------------------------------------------------------------
/**
 * Certifies a realm's post-quantum keys under its JOSE Issuing CA.
 *
 * Idempotent per key: a slot already over this key from the current Issuing
 * CA is left alone. Answers and does not throw.
 * @param realmId - the realm
 * @param pqKeys - the keys, `{ alg, publicJwk }` read from each
 * @param keepKids - kids whose displaced certificates are kept rather than
 *   superseded
 * @returns a promise of `{ ok, certified, unchanged, failed }`
 */
async function certifyPqKeys(realmId, pqKeys, keepKids) {
  log.debug('Entering certifyPqKeys(). realm=' + realmId);
  const id = realmIdOf(realmId);
  const list = Array.isArray(pqKeys) ? pqKeys : [];
  const row = rawRowFor(id);
  if (!row || !row.issuing || !row.issuing.jose) {
    log.debug('Leaving certifyPqKeys(). No branch for that realm.');
    return errorCodes.mark({ ok: false, certified: 0, unchanged: 0,
             errors: ['The "' + (id || 'default') + '" realm has no ' +
                      'certificate authority branch.'] }, 'STS-PKI-0008');
  }
  let certified = 0;
  let unchanged = 0;
  const failed = [];
  for (let i = 0; i < list.length; i++) {
    const one = list[i] || {};
    const alg = String(one.alg || '');
    let spkiPem = '';
    try {
      spkiPem = pqSubjectPublicKeyPem(alg, one.publicJwk);
    } catch (e) {
      failed.push('jose/' + alg + ': ' + e.message);
      continue;
    }
    const fingerprint = thumbprintOf(spkiPem);
    const pqKid = (one.publicJwk && one.publicJwk.kid) || '';
    // A key this slot displaced by a promotion keeps its certificate in its
    // own generation slot, and the promoted key's is adopted (#42).
    keepDisplacedCertificate(id, 'jose', alg, pqKid, keepKids);
    if (adoptGenerationCertificate(id, 'jose', alg, pqKid, spkiPem)) {
      unchanged += 1;
      continue;
    }
    const held = certificateFor(id, 'jose', alg);
    // Asked again after each `await`, and the branch may have gone by now: an
    // administrator's removal was a TypeError and a 500 here (#1472). With no
    // Issuing CA, `certify()` below reports the key as failed.
    const rowNow = rawRowFor(id);
    const issuingNow = ((rowNow && rowNow.issuing && rowNow.issuing.jose) ||
                        {}).certificatePem;
    if (held && !held.pinned && held.subjectKeyFingerprint === fingerprint &&
        (((held.chainPem || [])[0] === issuingNow && scopeChainsToRoot(id)) ||
         revokedForRotation(id, 'jose', held))) {
      unchanged += 1;
      continue;
    }
    const done = await certify(id, 'jose', {
      slot: alg, alg: alg, kid: pqKid,
      keyAlg: PQ_JOSE_IN_X509[alg].id.toLowerCase(),
      label: alg + ' signing key',
      commonName: 'JOSE signing (' + alg + ')',
      publicKeyPem: spkiPem,
      // A SIGNATURE KEY AND NOTHING ELSE. No keyEncipherment: none of these
      // eleven can encrypt or establish a key, and a keyUsage claiming so
      // would be refused by a strict validator for the right reason.
      keyUsage: ['digitalSignature', 'nonRepudiation']
    });
    if (!done.ok) {
      failed.push('jose/' + alg + ': ' + done.errors.join(' '));
      continue;
    }
    certified += 1;
    if (held && held.subjectKeyFingerprint !== fingerprint) {
      supersede(id, 'jose', held, 'the ' + alg + ' key it certified was ' +
                'replaced');
    }
  }
  if (failed.length) {
    log.warn(errorCodes.tag('STS-PKI-0031') + 'pki: the "' + id + '" realm ' +
             'has ' + (certified + unchanged) + ' certified post-quantum ' +
             'key(s) and ' + failed.length + ' that could not be ' +
             'certified: ' + failed.join('; ') + '. Those keys still SIGN — ' +
             'what they lack is a certificate chaining to this service\'s ' +
             'Root.');
  } else if (certified) {
    log.info('pki: ' + certified + ' post-quantum signing key(s) of the "' +
             id + '" realm are certified under its own JOSE Issuing CA' +
             (unchanged ? ' (' + unchanged + ' already were)' : '') + '.');
  }
  const verdict = { ok: !failed.length, certified: certified,
                    unchanged: unchanged, failed: failed };
  log.debug('Leaving certifyPqKeys(). ' + certified + ' certified, ' +
            unchanged + ' unchanged.');
  return failed.length ? errorCodes.mark(verdict, 'STS-PKI-0031') : verdict;
}

// ===========================================================================
// A REALM'S COMPOSITE XML SIGNING KEY'S CERTIFICATE (#2696). An XML surface
// that signs with ML-DSA-65-ES384 or ML-DSA-87-ES384 does so with a key the
// realm derives from its XML signing key (`helpers.js`,
// `xmlCompositeKeyFor()`), and its KeyInfo carries this certificate: an
// RFC 10073 subject key under the realm's XML Issuing CA, which stays a
// classical CA — a composite is a LEAF's key here and never an issuer's.
// Slot `xml/<alg>`, apart from every group member and per-algorithm key.
// Idempotent per key: a slot already over it is left alone, so two workers
// asking at once cost a second certificate over the same key at worst.
// ===========================================================================
/**
 * Certifies a realm's derived composite XML signing key (#2696).
 *
 * @param realmId - the realm
 * @param alg - `ML-DSA-65-ES384` or `ML-DSA-87-ES384`
 * @param publicJwk - the key's AKP JWK, with its kid
 * @returns a promise of `{ ok, unchanged }` or a refusal
 */
async function certifyXmlComposite(realmId, alg, publicJwk) {
  log.debug('Entering certifyXmlComposite(). ' + alg);
  const id = realmIdOf(realmId);
  const inX509 = PQ_JOSE_IN_X509[String(alg)];
  if (!inX509 || !/ES384$/.test(String(alg))) {
    log.debug('Leaving certifyXmlComposite(). Not an XML composite.');
    return errorCodes.mark({ ok: false, errors: ['"' + alg + '" is not a ' +
             'composite an XML surface signs with.'] }, 'STS-PKI-0330');
  }
  let spkiPem = '';
  try {
    spkiPem = pqSubjectPublicKeyPem(alg, publicJwk);
  } catch (e) {
    log.debug('Caught in certifyXmlComposite(): ' + ((e && e.message) || e));
    log.debug('Leaving certifyXmlComposite(). The key does not encode.');
    return errorCodes.mark({ ok: false, errors: ['The ' + alg + ' key ' +
             'could not be encoded: ' + e.message] }, 'STS-PKI-0330');
  }
  const slot = 'xml/' + alg;
  const kid = (publicJwk && publicJwk.kid) || '';
  const fingerprint = thumbprintOf(spkiPem);
  const held = certificateFor(id, 'xml', slot);
  if (held && !held.pinned && held.subjectKeyFingerprint === fingerprint) {
    log.debug('Leaving certifyXmlComposite(). Already certified.');
    return { ok: true, unchanged: true };
  }
  const done = await certify(id, 'xml', {
    slot: slot, alg: alg, kid: kid,
    keyAlg: inX509.id.toLowerCase(),
    label: alg + ' XML signing key (composite)',
    commonName: 'XML signing (' + alg + ')',
    publicKeyPem: spkiPem,
    keyUsage: ['digitalSignature', 'nonRepudiation']
  });
  if (!done.ok) {
    log.warn(errorCodes.tag('STS-PKI-0330') + 'pki: the "' + id + '" ' +
             'realm\'s ' + alg + ' XML signing key could not be certified: ' +
             (done.errors || []).join(' ') + ' The surfaces that chose it ' +
             'sign with saml.signatureAlgorithm until it is.');
    log.debug('Leaving certifyXmlComposite(). certify() refused.');
    return done;
  }
  if (held && held.subjectKeyFingerprint !== fingerprint) {
    supersede(id, 'xml', held, 'the ' + alg + ' XML key it certified was ' +
              'derived again');
  }
  log.info('pki: the "' + id + '" realm\'s ' + alg + ' XML signing key ' +
           'is certified under its XML Issuing CA (#2696).');
  log.debug('Leaving certifyXmlComposite().');
  return { ok: true, unchanged: false };
}

// ===========================================================================
// THE SIGNER GROUPS' CERTIFICATES (2026-09-26, #68).
//
// `common/signer_groups.js` pairs each group's classical key with an ML-DSA
// key; this issues ONE certificate per pair — the classical key in
// subjectPublicKeyInfo, the ML-DSA key in subjectAltPublicKeyInfo (ITU-T
// X.509 (2019) clause 9.8) — and one plain certificate for the SLH-DSA key,
// from the group's Issuing CA (JOSE, or XML for the `xml` group), under the
// slot `<group>/<slot>`. The Issuing CA's own alternative signature is added
// by `certify()` as it is to every leaf (phase 1).
//
// An ML-DSA member that HAS a partner gets no certificate of its own: its
// certificate is its partner's, which is what "collapsing by signing
// algorithm" means for the certificate count. Its slot is looked up through
// `pairedSlot`.
//
// Unchanged when the slot already holds a certificate over the same classical
// key AND the same alternative key under the current Issuing CA —
// `certifyPqKeys()`'s test, over both keys, so regenerating either half
// re-issues.
// ===========================================================================
/**
 * Certifies a realm's signer groups: one hybrid certificate per classical
 * and ML-DSA pair, and a plain one for the SLH-DSA key.
 *
 * A slot already over the same keys from the current Issuing CA is left
 * alone.
 * @param realmId - the realm
 * @param members - the signer group members, or a function answering the
 *   realm's members NOW, read once the branch exists and again before each
 *   certificate (see THE MEMBERS AT CERTIFICATION TIME, below)
 * @param attempt - how many times this call has started over; internal
 * @returns a promise of `{ ok, certified, unchanged, failed }`
 */
async function certifySignerGroups(realmId, members, attempt) {
  log.debug('Entering certifySignerGroups(). realm=' + realmId);
  const signerGroups = require('./signer_groups');
  const id = realmIdOf(realmId);
  // ---------------------------------------------------------------------
  // THE MEMBERS AT CERTIFICATION TIME, NOT AT GENERATION TIME (2026-10-20,
  // CI run 39464473145, `sts_signer_groups` in the `cluster` mode).
  //
  // Both nodes made a new realm's 42 group keys at once. Node B lost the
  // store's arbitration and ADOPTED node A's members at 18:37:45, and then
  // — at 18:37:52, once ensureScope() below had waited out the branch —
  // certified the members it had GENERATED, which nobody signs with. Its
  // certificates committed first, and the CA row's merge keeps the first
  // certificate in a slot (STS-KEYS-0057), so node A's certificates over the
  // keys every node now signs with were displaced, and the JWKS carried no
  // `x5c` for them for the three minutes the job waited. The generation is
  // the wrong moment to decide WHICH keys to certify, because the await below
  // and each `certify()` in the loop are where another node's set arrives. So
  // a caller that can say what the realm holds now passes that question, and
  // it is asked after the branch and before every certificate; members that
  // were replaced meanwhile stop the loop, and it starts over (twice at most)
  // on the members the realm holds.
  // ---------------------------------------------------------------------
  const resolve = typeof members === 'function' ? members : null;
  const tries = Number(attempt) || 0;
  const membersNow = function () {
    log.debug("Entering membersNow().");
    let answer = null;
    try {
      answer = resolve ? resolve() : members;
    } catch (e) {
      log.debug("Caught in membersNow(): " + ((e && e.message) || e));
      // A realm whose set cannot be read now: nothing to certify.
      answer = null;
    }
    log.debug("Leaving membersNow().");
    return Array.isArray(answer) ? answer : [];
  };
  const kidsOf = function (rows) {
    log.debug("Entering kidsOf().");
    log.debug("Leaving kidsOf().");
    return rows.map(function (one) {
      return String((one && one.publicJwk && one.publicJwk.kid) || '');
    }).sort().join(',');
  };
  let list = membersNow();
  // THE BRANCH FIRST. Group keys are made on a realm's first group signature,
  // which can come before its branch exists — a realm created at runtime and
  // switched at once — and a certification refused for want of an Issuing CA
  // is not retried by anything unless a later certifyKeySet() happens to run
  // after the keys arrived. `ensureScope()` builds it once, cluster-wide, or
  // answers at once when it is there.
  const before = rawRowFor(id);
  if (list.length && (!before || !before.issuing)) {
    try {
      await ensureScope(id);
    } catch (e) {
      log.debug('Caught in certifySignerGroups(): ' + ((e && e.message) || e));
      // The per-certificate refusals below say what is missing.
    }
    // The branch took a while to arrive, and another node's members may
    // have arrived with it.
    list = membersNow();
  }
  const listKids = kidsOf(list);
  const bySlot = {};
  list.forEach(function (one) {
    bySlot[one.slot] = one;
  });
  let certified = 0;
  let unchanged = 0;
  let replaced = false;
  const failed = [];
  for (let i = 0; i < list.length; i++) {
    const one = list[i] || {};
    if (resolve && kidsOf(membersNow()) !== listKids) {
      replaced = true;
      break;
    }
    // A partnered ML-DSA key's certificate is its partner's — EXCEPT in the
    // XML group, where an XML signature's KeyInfo and the SAML metadata carry
    // an X.509 certificate whose subjectPublicKeyInfo must be the signing key,
    // so each gets a plain RFC 9881 certificate of its own (rcbj's D7).
    if (one.kind === 'pq' && one.pairedSlot && one.group !== 'xml') {
      continue;
    }
    const grp = signerGroups.group(one.group);
    const ucId = grp ? grp.pkiUseCase : 'jose';
    const row = rawRowFor(id);
    if (!row || !row.issuing || !row.issuing[ucId]) {
      failed.push(one.slot + ': the realm has no ' + ucId + ' Issuing CA');
      continue;
    }
    let spkiPem = '';
    let altPem = null;
    try {
      spkiPem = one.kind === 'pq'
        ? pqSubjectPublicKeyPem(one.alg, one.publicJwk)
        : String(stsCrypto.exportSpkiPem(
                   stsCrypto.publicKeyFromJwk(one.publicJwk)));
      // The ALTERNATIVE key is a classical key's ML-DSA partner; an ML-DSA
      // key's own certificate (D7) carries none.
      const partner = one.pairedSlot && one.kind !== 'pq'
        ? bySlot[one.pairedSlot] : null;
      if (one.pairedSlot && one.kind !== 'pq' && !partner) {
        failed.push(one.slot + ': its partner ' + one.pairedSlot +
                    ' is missing');
        continue;
      }
      altPem = partner
        ? pqSubjectPublicKeyPem(partner.alg, partner.publicJwk) : null;
    } catch (e) {
      failed.push(one.slot + ': ' + e.message);
      continue;
    }
    const kid = (one.publicJwk && one.publicJwk.kid) || '';
    const held = certificateFor(id, ucId, one.slot);
    const issuingNow = (row.issuing[ucId] || {}).certificatePem;
    if (held && !held.pinned &&
        held.subjectKeyFingerprint === thumbprintOf(spkiPem) &&
        (held.altPublicKeyPem || null) === altPem &&
        (((held.chainPem || [])[0] === issuingNow && scopeChainsToRoot(id)) ||
         revokedForRotation(id, ucId, held))) {
      unchanged += 1;
      continue;
    }
    const keyAlg = one.kind === 'pq'
      ? PQ_JOSE_IN_X509[one.alg].id.toLowerCase()
      : (signerGroups.PAIRS.filter(function (pair) {
          return signerGroups.slotOf(one.group, pair.slot) === one.slot;
        })[0] || {}).keyAlg;
    const done = await certify(id, ucId, {
      slot: one.slot, alg: one.alg, kid: kid, keyAlg: keyAlg,
      label: one.slot + ' signing key' + (altPem ? ' (hybrid)' : ''),
      commonName: (grp ? grp.label : one.group) + ' (' + one.alg +
                  (altPem && partner(one) ? ' + ' + partner(one).alg : '') +
                  ')',
      publicKeyPem: spkiPem,
      altPublicKeyPem: altPem,
      keyUsage: ['digitalSignature', 'nonRepudiation']
    });
    if (!done.ok) {
      failed.push(one.slot + ': ' + done.errors.join(' '));
      continue;
    }
    certified += 1;
    if (held && held.subjectKeyFingerprint !== thumbprintOf(spkiPem)) {
      supersede(id, ucId, held, 'the ' + one.slot + ' key it certified ' +
                'was replaced');
    }
  }
  function partner(one) {
    log.debug("Entering partner().");
    log.debug("Leaving partner().");
    return one.pairedSlot ? bySlot[one.pairedSlot] : null;
  }
  if (replaced) {
    if (tries < 2) {
      log.info('pki: the "' + id + '" realm\'s signer-group keys were ' +
               'replaced by another process\'s while they were being ' +
               'certified (' + certified + ' certificate(s) issued over the ' +
               'old ones); certifying the members it holds now instead.');
      log.debug('Leaving certifySignerGroups(). Starting over.');
      return certifySignerGroups(realmId, members, tries + 1);
    }
    failed.push('the realm\'s signer-group keys kept being replaced while ' +
                'they were certified; the next certification of its key ' +
                'set certifies the ones it holds then');
  }
  if (failed.length) {
    log.warn(errorCodes.tag('STS-PKI-0031') + 'pki: the "' + id + '" realm ' +
             'has ' + (certified + unchanged) + ' certified signer-group ' +
             'key(s) and ' + failed.length + ' that could not be ' +
             'certified: ' + failed.join('; ') + '. Those keys still SIGN.');
  } else if (certified) {
    log.info('pki: ' + certified + ' signer-group certificate(s) of the "' +
             id + '" realm were issued, each classical key with its ML-DSA ' +
             'partner (hybrid)' +
             (unchanged ? ' (' + unchanged + ' already were)' : '') + '.');
  }
  const verdict = { ok: !failed.length, certified: certified,
                    unchanged: unchanged, failed: failed };
  log.debug('Leaving certifySignerGroups(). ' + certified + ' certified, ' +
            unchanged + ' unchanged.');
  return failed.length ? errorCodes.mark(verdict, 'STS-PKI-0031') : verdict;
}

// Certify one realm's signing keys under its JOSE and XML Issuing CAs.
//
// **THE RSA KEY IS CERTIFIED TWICE, ON PURPOSE.** It signs JWTs and it signs
// XML documents, and those are two use cases with two Issuing CAs — so it gets
// a certificate from each, with the same public key in both. A relying party
// that trusts this service for SAML has not thereby said anything about its
// OAuth tokens, and two certificates is how that stays sayable. It is also why
// the slot is per USE CASE rather than per key.
// ---------------------------------------------------------------------------
// A PROMOTION WITHOUT A SECOND CERTIFICATE (2026-09-22, #42). When a `next`
// key becomes current, the certificate it has been published with since it
// was minted — in its own generation slot — is the one it goes on being
// published with, so the plain slot takes THAT record rather than a fresh
// one. And the record the plain slot held, over the key that was just
// retired, moves to THAT key's own generation slot first, so a retired key
// keeps the certificate (and the `x5c`) a relying party already holds.
// ---------------------------------------------------------------------------
//
// **ONLY A KEY THAT IS STILL A GENERATION IS KEPT** (`keepKids`, the set's
// standby kids). A key promoted over is RETIRED and goes on verifying, so its
// certificate moves to its own slot; a key REPLACED — a restore, a key put in
// the slot by hand — is gone, so its certificate is left where it is for
// `certify()` to supersede, as it always was (`tests/pq_key_certification.js`
// E holds that half).
function keepDisplacedCertificate(id, useCaseId, slot, currentKid, keepKids) {
  log.debug("Entering keepDisplacedCertificate(). " + useCaseId + ':' + slot);
  const row = rawRowFor(id);
  const plain = row && row.certs && row.certs[slotKey(useCaseId, slot)];
  if (!plain || !plain.kid || plain.kid === String(currentKid || '')) {
    log.debug("Leaving keepDisplacedCertificate(). Nothing displaced.");
    return false;
  }
  if ((keepKids || []).indexOf(plain.kid) < 0) {
    log.debug("Leaving keepDisplacedCertificate(). Not a generation: left " +
              "to be superseded.");
    return false;
  }
  const own = slotKey(useCaseId, slot, plain.kid);
  const fresh = Object.assign({}, row);
  fresh.certs = Object.assign({}, row.certs);
  if (!fresh.certs[own]) {
    fresh.certs[own] = plain;
  }
  delete fresh.certs[slotKey(useCaseId, slot)];
  saveRow(id, fresh);
  log.debug("Leaving keepDisplacedCertificate(). Moved to " + own + ".");
  return true;
}

function adoptGenerationCertificate(id, useCaseId, slot, kid, publicKeyPem) {
  log.debug("Entering adoptGenerationCertificate(). " + useCaseId + ':' +
            slot);
  if (!kid) {
    log.debug("Leaving adoptGenerationCertificate(). No kid.");
    return false;
  }
  const row = rawRowFor(id);
  const own = row && row.certs && row.certs[slotKey(useCaseId, slot, kid)];
  const issuingNow = ((row && row.issuing && row.issuing[useCaseId]) || {})
    .certificatePem;
  if (!own || own.subjectKeyFingerprint !== thumbprintOf(publicKeyPem) ||
      (own.chainPem || [])[0] !== issuingNow) {
    log.debug("Leaving adoptGenerationCertificate(). None to adopt.");
    return false;
  }
  const plainKey = slotKey(useCaseId, slot);
  if (row.certs[plainKey] && row.certs[plainKey].serialHex === own.serialHex) {
    log.debug("Leaving adoptGenerationCertificate(). Already there.");
    return true;
  }
  const fresh = Object.assign({}, row);
  fresh.certs = Object.assign({}, row.certs);
  // THE RECORD THE PLAIN SLOT HELD STAYS KNOWN, as `certify()` keeps the one
  // it replaces (#185). It may be a later certificate over this same key — a
  // re-certification after the standby was issued — which
  // `keepDisplacedCertificate()` leaves where it is, because its kid is the
  // current one; overwritten with no record, its serial left the issued
  // register and the realm's responder answered `unknown` for a certificate
  // it had published (tests/signing_rotation.js J1, in the cluster mode).
  const displaced = row.certs[plainKey];
  if (displaced && displaced.serialHex &&
      pkiMerge.normalSerial(displaced.serialHex) !==
        pkiMerge.normalSerial(own.serialHex)) {
    const register = (fresh.issuedKeyPairs || []).slice();
    const wanted = pkiMerge.normalSerial(displaced.serialHex);
    if (!register.some(function (one) {
      return one && pkiMerge.normalSerial(one.serialHex) === wanted;
    })) {
      register.push(pkiMerge.displacedRecord(useCaseId + ':' + slot,
                                             displaced));
      // Bounded (#318): the newest few of a slot keep their PEMs.
      fresh.issuedKeyPairs = pkiMerge.trimPublished(register);
    }
  }
  fresh.certs[plainKey] = own;
  saveRow(id, fresh);
  log.debug("Leaving adoptGenerationCertificate(). Adopted.");
  return true;
}

// ---------------------------------------------------------------------------
// A CLASSICAL KEY'S CERTIFICATE IS KEPT FOR AS LONG AS IT IS STILL CURRENT
// (GitHub Actions run 45189343764, 2026-11-23).
//
// `certifyKeySet()` re-issued the RSA key's two certificates and every curve
// key's on every call, over keys that had not changed. It is called on every
// new generation (`helpers.js`'s `replaceGeneration()` -> `certifyLater()`),
// and the hourly `signing.rotate` mints a `next` key for any unit that lacks
// one — the post-quantum units, which arrive after the first run, lack one
// at the next hour. So at the first full hour of every product service the
// classical slots took new certificates and new SHA-256 fingerprints: the
// console's keys page, drawn before it, linked seven certificates (RS256 and
// the six curve keys) that `/admin/crypto-metadata` no longer held, and
// `sts_admin_console` failed in every mode with a store whenever its crawl
// crossed the hour. The post-quantum keys kept theirs, because
// `certifyPqKeys()` has always asked this question; this is that question
// for the keys it was never asked of.
//
// CURRENT is: the plain slot holds a record over THIS key (`kid` and the
// SubjectPublicKeyInfo's SHA-256), signed by the Issuing CA the branch holds
// now, on a branch that still chains to the Root, not pinned, not expired and
// not on its authority's revocation list. Anything else is certified again,
// exactly as before — a rebuilt branch, a reissued authority, a revoked
// certificate over a key the realm still signs with (`common/CLAUDE.md`,
// *What is still re-certified whatever was revoked*), and a new key.
// ---------------------------------------------------------------------------
// A CERTIFICATE REVOKED SO ITS KEY ROTATES IS NEVER REPLACED (#1392). An
// administrator revoked a live signing key's certificate; the revocation
// carries that key's kid (`pki_revocation.markRotation()`), and the key
// signs, and then verifies through its grace, under THAT certificate. A
// fresh one over the same key would say the key is good again while the
// rotation that replaces it is queued — any generation change in that
// window (the rotation's own next-key replace, a lazy unit, a restart)
// certifies the set. Whatever the authority now is, and whether or not the
// certificate has expired: it is not this key's to renew.
function revokedForRotation(id, useCaseId, held) {
  log.debug("Entering revokedForRotation().");
  if (!held || !held.serialHex || !held.kid) {
    log.debug("Leaving revokedForRotation(). No kid.");
    return false;
  }
  let entry = null;
  try {
    entry = require('./pki_revocation').isRevoked(id, useCaseId,
                                                  held.serialHex);
  } catch (e) {
    // No revocation module in this process: nothing here revoked it.
    log.debug("Caught in revokedForRotation(): " + ((e && e.message) || e));
    entry = null;
  }
  const answer = !!(entry && entry.rotates &&
                    String(entry.rotates) === String(held.kid));
  log.debug("Leaving revokedForRotation(). " + answer);
  return answer;
}

function heldCertificateIsCurrent(id, useCaseId, slot, kid, publicKeyPem) {
  log.debug("Entering heldCertificateIsCurrent(). " + useCaseId + ':' + slot);
  const held = certificateFor(id, useCaseId, slot);
  if (!held || held.pinned || !held.serialHex) {
    log.debug("Leaving heldCertificateIsCurrent(). None held, or pinned.");
    return false;
  }
  if (kid && held.kid !== String(kid)) {
    log.debug("Leaving heldCertificateIsCurrent(). Another key's.");
    return false;
  }
  let fingerprint = '';
  try {
    fingerprint = thumbprintOf(publicKeyPem);
  } catch (e) {
    log.debug("Caught in heldCertificateIsCurrent(): " +
              ((e && e.message) || e));
    log.debug("Leaving heldCertificateIsCurrent(). Unreadable key.");
    return false;
  }
  if (held.subjectKeyFingerprint !== fingerprint) {
    log.debug("Leaving heldCertificateIsCurrent(). Over another key.");
    return false;
  }
  if (revokedForRotation(id, useCaseId, held)) {
    log.debug("Leaving heldCertificateIsCurrent(). Revoked to rotate: kept.");
    return true;
  }
  const row = rawRowFor(id);
  const issuingNow = ((row && row.issuing && row.issuing[useCaseId]) || {})
    .certificatePem;
  if (!issuingNow || (held.chainPem || [])[0] !== issuingNow ||
      !scopeChainsToRoot(id)) {
    log.debug("Leaving heldCertificateIsCurrent(). Another authority.");
    return false;
  }
  const ends = new Date(held.notAfter).getTime();
  if (!(ends > Date.now())) {
    log.debug("Leaving heldCertificateIsCurrent(). Expired.");
    return false;
  }
  let revoked = null;
  try {
    revoked = require('./pki_revocation').isRevoked(id, useCaseId,
                                                    held.serialHex);
  } catch (e) {
    // No revocation module in this process (an in-process caller that never
    // loaded it): nothing here can have revoked the certificate.
    log.debug("Caught in heldCertificateIsCurrent(): " +
              ((e && e.message) || e));
    revoked = null;
  }
  if (revoked) {
    log.debug("Leaving heldCertificateIsCurrent(). Revoked.");
    return false;
  }
  log.debug("Leaving heldCertificateIsCurrent(). Current.");
  return true;
}

// ---------------------------------------------------------------------------
// THE STANDBY KEY GENERATIONS (2026-09-22, #42): the `next` key of each unit,
// published before it is promoted, and each retired key still verifying. Each
// is certified under its unit's Issuing CA in a slot of its own
// (`slotKey()`'s header), ONCE — a slot already holding a certificate over
// the same key from the current Issuing CA is left alone, as
// `certifyPqKeys()` leaves its keys.
// ---------------------------------------------------------------------------
/**
 * Certifies a realm's standby key generations (the `next` and retired keys)
 * each in a slot of its own, once.
 *
 * @param realmId - the realm
 * @param keys - the realm's key set
 * @returns a promise of `{ certified, failed }`
 */
async function certifyStandbyKeys(realmId, keys) {
  log.debug('Entering certifyStandbyKeys(). realm=' + realmId);
  const id = realmIdOf(realmId);
  const standby = (keys && keys.generations && keys.generations.standby) || [];
  let certified = 0;
  const failed = [];
  for (let i = 0; i < standby.length; i++) {
    const one = standby[i];
    // A BBS key (#49 P5) is not an X.509 subject: nothing to certify.
    if (one.kind === 'bbs') {
      continue;
    }
    // A signer-group pair's `next` or retired generation (#68): ONE hybrid
    // certificate over both halves, issued for the primary key; the
    // partnered ML-DSA key has none of its own.
    if (one.kind === 'group') {
      if (one.memberKind === 'pq' && one.pairedSlot && one.group !== 'xml') {
        continue;
      }
      const groupDone = await certifyStandbyGroupEntry(id, one, standby);
      if (groupDone === true) {
        certified += 1;
      } else if (groupDone) {
        failed.push(groupDone);
      }
      continue;
    }
    let publicPem = '';
    try {
      publicPem = one.kind === 'pq'
        ? pqSubjectPublicKeyPem(one.alg, one.publicJwk)
        : one.kind === 'rsa'
          ? stsCrypto.exportSpkiPem(stsCrypto.publicKeyOf(one.certPem))
          : stsCrypto.exportSpkiPem(
              stsCrypto.publicKeyFromJwk(one.publicJwk));
    } catch (e) {
      failed.push(one.unit + '@' + one.kid + ': ' + e.message);
      continue;
    }
    const row = rawRowFor(id) || {};
    const held = certificateFor(id, one.useCase, one.slot, one.kid);
    const issuingNow = ((row.issuing && row.issuing[one.useCase]) || {})
      .certificatePem;
    if (held && held.kid === one.kid &&
        held.subjectKeyFingerprint === thumbprintOf(publicPem) &&
        (((held.chainPem || [])[0] === issuingNow && scopeChainsToRoot(id)) ||
         revokedForRotation(id, one.useCase, held))) {
      continue;
    }
    const label = one.kind === 'rsa'
      ? (one.useCase === 'xml' ? 'XML signing (RS256)' : 'JOSE signing (RS256)')
      : (one.crv || one.alg) + ' signing key';
    const done = await certify(id, one.useCase, {
      slot: one.slot, alg: one.alg, crv: one.crv || '', kid: one.kid,
      generationSlot: true,
      keyAlg: one.kind === 'rsa' ? 'rsa-2048'
        : String(one.crv || one.alg).toLowerCase(),
      label: label + ', ' + one.role + ' generation',
      commonName: label, publicKeyPem: publicPem,
      keyUsage: one.kind === 'rsa'
        ? ['digitalSignature', 'nonRepudiation', 'keyEncipherment']
        : undefined
    });
    if (done.ok) {
      certified += 1;
    } else {
      failed.push(one.unit + '@' + one.kid + ': ' + done.errors.join(' '));
    }
  }
  log.debug('Leaving certifyStandbyKeys(). ' + certified + ' certified.');
  return { certified: certified, failed: failed };
}

// One signer-group standby entry's certificate (#68): the primary key in
// subjectPublicKeyInfo and, for a pair, the partner of the SAME generation
// (same unit, same role) in subjectAltPublicKeyInfo, in the entry's own
// generation slot. Resolves true when issued, null when already current, or
// a failure sentence.
async function certifyStandbyGroupEntry(id, one, standby) {
  log.debug('Entering certifyStandbyGroupEntry(). ' + one.unit + '@' +
            one.kid);
  const signerGroups = require('./signer_groups');
  let publicPem = '';
  let altPem = null;
  try {
    publicPem = one.memberKind === 'pq'
      ? pqSubjectPublicKeyPem(one.alg, one.publicJwk)
      : String(stsCrypto.exportSpkiPem(
                 stsCrypto.publicKeyFromJwk(one.publicJwk)));
    if (one.pairedSlot && one.memberKind !== 'pq') {
      const partner = standby.filter(function (other) {
        return other.unit === one.unit && other.role === one.role &&
               other.slot === one.pairedSlot;
      })[0];
      if (!partner) {
        log.debug('Leaving certifyStandbyGroupEntry(). No partner.');
        return one.unit + '@' + one.kid + ': its ' + one.role + ' partner ' +
               one.pairedSlot + ' is missing';
      }
      altPem = pqSubjectPublicKeyPem(partner.alg, partner.publicJwk);
    }
  } catch (e) {
    log.debug('Leaving certifyStandbyGroupEntry(). ' + e.message);
    return one.unit + '@' + one.kid + ': ' + e.message;
  }
  const row = rawRowFor(id) || {};
  const held = certificateFor(id, one.useCase, one.slot, one.kid);
  const issuingNow = ((row.issuing && row.issuing[one.useCase]) || {})
    .certificatePem;
  if (held && held.kid === one.kid &&
      held.subjectKeyFingerprint === thumbprintOf(publicPem) &&
      (held.altPublicKeyPem || null) === altPem &&
      (((held.chainPem || [])[0] === issuingNow && scopeChainsToRoot(id)) ||
       revokedForRotation(id, one.useCase, held))) {
    log.debug('Leaving certifyStandbyGroupEntry(). Already current.');
    return null;
  }
  const pairSpec = signerGroups.PAIRS.filter(function (pair) {
    return signerGroups.slotOf(one.group, pair.slot) === one.slot;
  })[0] || { keyAlg: '' };
  const done = await certify(id, one.useCase, {
    slot: one.slot, alg: one.alg, kid: one.kid, generationSlot: true,
    keyAlg: one.memberKind === 'pq'
      ? PQ_JOSE_IN_X509[one.alg].id.toLowerCase() : pairSpec.keyAlg,
    label: one.slot + ' signing key' + (altPem ? ' (hybrid)' : '') + ', ' +
           one.role + ' generation',
    commonName: one.slot + (altPem ? ' (hybrid)' : ''),
    publicKeyPem: publicPem, altPublicKeyPem: altPem,
    keyUsage: ['digitalSignature', 'nonRepudiation']
  });
  log.debug('Leaving certifyStandbyGroupEntry(). ok=' + done.ok);
  return done.ok ? true
    : one.unit + '@' + one.kid + ': ' + done.errors.join(' ');
}

// ---------------------------------------------------------------------------
// ONE CERTIFICATION OF A REALM'S KEY SET AT A TIME, IN THIS PROCESS
// (2026-11-23).
//
// A set made by a read is certified by `helpers.js`'s `certifyLater()`, not
// awaited; `pki.start()`, the realm watcher, a new generation and a request
// waiting for its `x5c` each ask too. Two of them in flight together each
// found a slot with no current certificate, each signed one, and the one that
// saved second replaced the first's — a certificate that had already been
// read, published or linked, gone a moment later (the in-process twin of the
// start-up race several processes run against the store, which the merge
// settles "first to commit wins"). Queued, the second finds the first's
// certificates current and keeps them (`heldCertificateIsCurrent()`).
// Nothing here calls back into a certification of the same realm, so the
// queue cannot wait on itself.
// ---------------------------------------------------------------------------
const keySetCertifications = new Map();

/**
 * Certifies every key in a realm's key set under its Issuing CAs: the RSA
 * key under JOSE and XML, the curve keys, the post-quantum keys and the
 * signer groups.
 *
 * One at a time per realm in this process; a certificate already current is
 * kept.
 * @param realmId - the realm
 * @param keys - the realm's key set
 * @returns a promise of `{ ok, certified, unchanged, failed }`
 */
function certifyKeySet(realmId, keys) {
  log.debug('Entering certifyKeySet(). realm=' + realmId);
  const id = realmIdOf(realmId);
  const before = keySetCertifications.get(id) || Promise.resolve();
  const mine = before.then(null, function (e) {
    log.debug("Caught in certifyKeySet(): " + ((e && e.message) || e));
  }).then(function () {
    return certifyKeySetNow(id, keys);
  });
  keySetCertifications.set(id, mine);
  const forget = function () {
    if (keySetCertifications.get(id) === mine) {
      keySetCertifications.delete(id);
    }
  };
  mine.then(forget, forget);
  log.debug('Leaving certifyKeySet(). Queued.');
  return mine;
}

async function certifyKeySetNow(realmId, keys) {
  log.debug('Entering certifyKeySetNow(). realm=' + realmId);
  const id = realmIdOf(realmId);
  if (!rawRowFor(id) || !rawRowFor(id).issuing) {
    log.debug('Leaving certifyKeySetNow(). No branch for that realm.');
    return errorCodes.mark({ ok: false, certified: 0,
             errors: ['The "' + (id || 'default') + '" realm has no ' +
                      'certificate authority branch.'] }, 'STS-PKI-0008');
  }
  let certified = 0;
  // Of those, the RSA and curve certificates already current and kept.
  let unchanged = 0;
  const failed = [];
  // The kids still generations of this set, whose certificates a promotion
  // moves aside rather than supersedes (`keepDisplacedCertificate()`).
  const keepKids = ((keys && keys.generations && keys.generations.standby) ||
                    []).map(function (one) {
    return String(one.kid);
  });

  // --- the RSA key, under JOSE and under XML -------------------------------
  let rsaPublicPem = '';
  try {
    rsaPublicPem = stsCrypto.exportSpkiPem(
      stsCrypto.publicKeyOf(keys.privateKeyPem));
  } catch (e) {
    log.error(errorCodes.tag('STS-PKI-0030') + 'pki: the "' + id + '" ' +
              'realm\'s signing key could not be read to certify ' +
              'it: ' + e.message);
    log.debug("Leaving certifyKeySetNow().");
    return errorCodes.mark({ ok: false, certified: 0, errors: [e.message] },
                           'STS-PKI-0030');
  }
  // THE XML USE CASE HAS A KEY OF ITS OWN SINCE 2026-09-22 (#42, D2): the
  // `xml` leaf is issued over `keys.xmlKey`, and over the RSA key above only
  // for a set that has none yet (it is backfilled on first use).
  let xmlPublicPem = rsaPublicPem;
  if (keys.xmlKey && keys.xmlKey.privateKeyPem) {
    try {
      xmlPublicPem = stsCrypto.exportSpkiPem(
        stsCrypto.publicKeyOf(keys.xmlKey.privateKeyPem));
    } catch (e) {
      log.debug("Caught in certifyKeySetNow(): " + ((e && e.message) || e));
      xmlPublicPem = rsaPublicPem;
    }
  }
  const rsaJobs = [
    { useCase: 'jose', slot: 'RS256', cn: 'JOSE signing (RS256)',
      publicKeyPem: rsaPublicPem, kid: keys.kid },
    { useCase: 'xml', slot: 'RS256', cn: 'XML signing (RS256)',
      publicKeyPem: xmlPublicPem,
      kid: keys.xmlKey && keys.xmlKey.kid ? keys.xmlKey.kid : keys.kid }
  ];
  for (let i = 0; i < rsaJobs.length; i++) {
    const job = rsaJobs[i];
    keepDisplacedCertificate(id, job.useCase, job.slot, job.kid, keepKids);
    if (adoptGenerationCertificate(id, job.useCase, job.slot, job.kid,
                                   job.publicKeyPem)) {
      certified += 1;
      continue;
    }
    // Still current: kept, so its fingerprint lives as long as the key.
    if (heldCertificateIsCurrent(id, job.useCase, job.slot, job.kid,
                                 job.publicKeyPem)) {
      certified += 1;
      unchanged += 1;
      continue;
    }
    const done = await certify(id, job.useCase, {
      slot: job.slot, alg: 'RS256', keyAlg: 'rsa-2048', kid: job.kid,
      label: job.cn, commonName: job.cn, publicKeyPem: job.publicKeyPem,
      // XML Signature and JWS are both DIGITAL SIGNATURES, and this key also
      // DECRYPTS — a JWE sent to this service, and an EncryptedID in a SAML
      // document — so it carries keyEncipherment as well. A certificate whose
      // keyUsage forbids the thing the key is actually used for is refused by
      // a strict validator and by nothing here, which is the worst of both.
      keyUsage: ['digitalSignature', 'nonRepudiation', 'keyEncipherment']
    });
    if (done.ok) {
      certified += 1;
    } else {
      failed.push(job.useCase + '/' + job.slot + ': ' + done.errors.join(' '));
    }
  }

  // --- the curve keys, under JOSE -----------------------------------------
  const extras = keys.extraKeys || [];
  for (let i = 0; i < extras.length; i++) {
    const one = extras[i];
    const jwk = one.publicJwk || {};
    const slot = jwk.crv ? (one.alg + ':' + jwk.crv) : one.alg;
    let publicPem = '';
    try {
      publicPem = String(stsCrypto.exportSpkiPem(
        stsCrypto.publicKeyFromJwk(jwk)));
    } catch (e) {
      failed.push('jose/' + slot + ': ' + e.message);
      continue;
    }
    keepDisplacedCertificate(id, 'jose', slot, jwk.kid, keepKids);
    if (adoptGenerationCertificate(id, 'jose', slot, jwk.kid, publicPem)) {
      certified += 1;
      continue;
    }
    if (heldCertificateIsCurrent(id, 'jose', slot, jwk.kid, publicPem)) {
      certified += 1;
      unchanged += 1;
      continue;
    }
    const done = await certify(id, 'jose', {
      slot: slot, alg: one.alg, crv: jwk.crv || '', kid: jwk.kid,
      keyAlg: (jwk.crv || '').toLowerCase(),
      label: (jwk.crv || one.alg) + ' signing key',
      commonName: 'JOSE signing (' + (jwk.crv || one.alg) + ')',
      publicKeyPem: publicPem
    });
    if (done.ok) {
      certified += 1;
    } else {
      failed.push('jose/' + slot + ': ' + done.errors.join(' '));
    }
  }

  // --- the post-quantum keys, under JOSE, WHERE THEY EXIST ------------------
  // They are made on first use, so a key set being certified at generation
  // usually has none yet and `helpers.js` certifies them when it makes them.
  // What reaches this line with them present is a set RESTORED from the store
  // or from a sibling process — which is exactly the set whose certificates
  // may predate a rebuilt branch, and `certifyPqKeys()` leaves alone the ones
  // that are still current.
  if (Array.isArray(keys.pqKeys) && keys.pqKeys.length) {
    const pq = await certifyPqKeys(id, keys.pqKeys, keepKids);
    certified += pq.certified || 0;
    (pq.failed || []).forEach(function (one) {
      failed.push(one);
    });
  }

  // --- the signer groups, WHERE THEY EXIST (#68) ------------------------
  // Made lazily like the post-quantum keys, and for their reason here: a set
  // reaching this line with them is a restored one.
  const groupMembers = keys.signerGroups || [];
  if (groupMembers.length) {
    const groups = await certifySignerGroups(id, groupMembers);
    certified += groups.certified || 0;
    (groups.failed || []).forEach(function (one) {
      failed.push(one);
    });
  }

  // --- every STANDBY key generation, in a slot of its own (#42) -----------
  const standby = await certifyStandbyKeys(id, keys);
  certified += standby.certified;
  standby.failed.forEach(function (one) {
    failed.push(one);
  });

  if (failed.length) {
    log.warn(errorCodes.tag('STS-PKI-0031') + 'pki: the "' + id +
             '" realm has ' + certified + ' ' +
             'certified signing key(s) ' +
             'and ' + failed.length + ' that could not be ' +
             'certified: ' + failed.join('; ') + '. Those keys still SIGN — ' +
             'what they lack is a certificate chaining to this service\'s ' +
             'Root.');
  } else {
    log.info('pki: the "' + id + '" realm\'s ' + certified + ' signing keys ' +
             'are certified under its own Intermediate CA — ' + extras.length +
             ' curve key(s) and the RSA key, which is certified twice ' +
             'because it signs both JWTs and XML documents. ' + unchanged +
             ' of the RSA and curve certificates were already current and ' +
             'were kept.');
  }
  log.debug('Leaving certifyKeySetNow(). ' + certified + ' certified.');
  const verdict = { ok: !failed.length, certified: certified,
                    unchanged: unchanged, failed: failed };
  log.debug("Leaving certifyKeySetNow().");
  return failed.length ? errorCodes.mark(verdict, 'STS-PKI-0031') : verdict;
}

// ---------------------------------------------------------------------------
// A KEY SET MADE BEFORE ITS REALM'S BRANCH EXISTS IS CERTIFIED ONCE THE
// BRANCH DOES (2026-11-04).
//
// `helpers.js`'s `certifyLater()` calls this when a realm's key set is made.
// It called `certifyKeySet()` directly, which answers STS-PKI-0008 for a realm
// with no branch yet — and nothing asked again. In one process that is
// harmless: the realm watcher builds the branch in the process that created
// the realm, finds that process holding the keys, and certifies them. **IN A
// CLUSTER IT IS NOT.** The keys are made by whichever process first has a
// request that needs them, the branch by whichever process first asks for it,
// and the watcher certifies only where it built the branch itself AND holds
// the keys. On 2026-11-04 (`sts_eudi_wallet_portal`, cluster mode) a realm's
// keys were made by one worker at 10:54:51.44 and its branch by another
// process at 10:54:53.29: nobody certified the classical keys, so every
// OpenID4VCI credential that realm issued went out with no `x5c` although
// `oid4vci.credentialCertificateHeader` is `x5c`, and a wallet verifying
// offline could not find the issuer's key. `tests/jose_certificate_header.js`
// had been working round the same gap ("ask once, as a restart would").
//
// **SO THIS ASKS FOR THE BRANCH FIRST**, through `ensureScope()` — the
// explicit ask the watcher's own comment allows: one build at a time in this
// process, one in the cluster (`oneBuildInTheCluster()` reads the store and
// adopts a build another process or node made, or waits for one in
// progress). Only where this process builds branches for runtime realms at
// all — `pki.start()` ran with `pki.autoBuild` on, which is when the watcher
// is subscribed. `npm test`'s in-process files, the parent project's jobs and
// a service with `pki.autoBuild` off get exactly the old answer.
//
// `stillCurrent`, where given, is asked after the wait: a key set this process
// held when it was made may have been replaced by a sibling's (first generator
// wins), and certifying a set nobody signs with would put a certificate over
// a discarded key into the plain slot. The process that made the winning set
// certifies it.
// ---------------------------------------------------------------------------
/**
 * Certifies a realm's key set, asking for the realm's certificate authority
 * branch first where it does not exist yet and this process builds branches.
 *
 * @param realmId - the realm
 * @param keys - the realm's key set
 * @param stillCurrent - optional: answers whether `keys` is still the set
 *   this process signs with, asked once the branch is in hand
 * @returns a promise of `certifyKeySet()`'s answer, or a refusal
 */
async function certifyKeySetWhenBranched(realmId, keys, stillCurrent) {
  log.debug('Entering certifyKeySetWhenBranched(). realm=' + realmId);
  const id = realmIdOf(realmId);
  const branched = function () {
    const row = rawRowFor(id);
    return !!(row && row.issuing);
  };
  if (!branched() && watching) {
    const made = await ensureScope(id);
    if (!made || !made.ok) {
      log.warn(errorCodes.tag('STS-PKI-0226') + 'pki: the "' +
               (id || 'default') + '" realm\'s signing keys were made before ' +
               'its certificate authority branch, and the branch could not ' +
               'be had: ' + ((made && made.errors) || []).join(' ') +
               ' They still SIGN — what they lack is a certificate chaining ' +
               'to this service\'s Root, so a token whose use case asks for ' +
               'x5c or x5u carries none.');
      log.debug('Leaving certifyKeySetWhenBranched(). No branch.');
      return errorCodes.mark({ ok: false, certified: 0,
        errors: ((made && made.errors) || []).slice() }, 'STS-PKI-0226');
    }
    if (typeof stillCurrent === 'function' && !stillCurrent()) {
      log.debug('Leaving certifyKeySetWhenBranched(). The set was replaced ' +
                'while the branch was awaited; its maker certifies the one ' +
                'that won.');
      return { ok: true, certified: 0, failed: [], replaced: true };
    }
  }
  log.debug('Leaving certifyKeySetWhenBranched().');
  return certifyKeySet(id, keys);
}


// ---------------------------------------------------------------------------
// THE REVOCATION POINTERS EVERY CERTIFICATE THIS SERVICE MINTS CARRIES
// (2026-09-11): where its CRL is, over http and ldap, and where its OCSP
// responder is.
//
// **THE ADDRESSES NAME THE ISSUER AND NOT THE SUBJECT**, which is the thing to
// get right: a certificate's cRLDistributionPoints says where the list that
// would revoke IT is published, and that list belongs to whoever signed it. So
// a leaf under the JOSE Issuing CA points at the JOSE CA's CRL, and the JOSE
// CA's own certificate points at its parent's.
//
// **`common/pki_revocation.js` IS REQUIRED LAZILY AND THAT IS DELIBERATE.**
// That module requires THIS one, so a require at the top of this file would
// close a cycle (rule 2) — node answers one with a half-initialised module
// whose exports are `undefined`, and the symptom would arrive later as
// "distributionPoints is not a function" from inside an issue.
function revocationExtensionsFor(scopeId, caId) {
  log.debug("Entering revocationExtensionsFor().");
  let points = null;
  try {
    points = require('./pki_revocation').distributionPoints(scopeId, caId);
  } catch (e) {
    log.debug("Caught in revocationExtensionsFor(): " +
              ((e && e.message) || e));
    log.debug("Leaving revocationExtensionsFor().");
    // No revocation module in this process. A certificate with no pointers is
    // what this service minted for its whole life until this date, so it is
    // issued exactly as it was rather than refused.
    return {};
  }
  log.debug("Leaving revocationExtensionsFor().");
  return {
    // BOTH SCHEMES, as separate distribution points rather than two names in
    // one. RFC 5280 section 4.2.1.13 makes each DistributionPoint an
    // ALTERNATIVE — a client picks one it can reach — and several names inside
    // ONE point are meant to be different addresses of the SAME list, which is
    // a claim about equivalence this service would rather not make about a
    // list signed on demand and a copy refreshed on a timer.
    //
    // **`ldaps://` WAS A THIRD UNTIL 2026-09-13**, and the HTTP address was
    // https. RFC 5280 section 8 says a CA SHOULD NOT write either scheme into
    // an extension — `common/pki_revocation.js`'s `httpBase()` carries the
    // argument — so the HTTP address names the plain revocation listener and
    // LDAPS is not named at all.
    cRLDistributionPoints: {
      present: true, critical: false,
      urls: [points.http, points.ldap]
    },
    authorityInfoAccess: {
      present: true, critical: false,
      entries: [{ method: 'ocsp', url: points.ocsp },
                // caIssuers: where the certificate that SIGNED this one can be
                // fetched, for a client that was sent an incomplete chain.
                { method: 'caIssuers', url: points.caIssuers }]
    }
  };
}

// ---------------------------------------------------------------------------
// **ANYTHING THIS SERVICE REPLACES GOES ON THE LIST THAT REVOKES IT
// (2026-09-11).**
//
// A rotation that left the old certificate valid would be the most misleading
// thing this hierarchy could do: an operator presses *Reissue* precisely
// because they no longer want the old key trusted, and until this date the
// only thing that happened was that a new certificate appeared beside it. The
// old one went on chaining to the same Root, for its whole validity period,
// with nothing anywhere saying otherwise.
//
// **THE REASON IS ALWAYS `superseded`** (RFC 5280 code 4), which is what the
// word means: a replacement was issued. `keyCompromise` is a different claim
// and only a person can make it, which is why the console's revoke pane asks.
//
// **IT IS REVOKED AT THE ISSUER THAT SIGNED IT**, not at the one replacing it
// — a serial is only unique within one authority, so putting a leaf's serial
// on the Intermediate's list would be an entry no validator ever consults.
// Lazily required for `revocationExtensionsFor()`'s reason.
function supersede(scopeId, caId, tier, note) {
  log.debug("Entering supersede().");
  if (!tier || !tier.serialHex) {
    log.debug("Leaving supersede().");
    return false;
  }
  try {
    const revocation = require('./pki_revocation');
    const done = revocation.revoke(scopeId, caId, {
      serialHex: tier.serialHex,
      reason: 'superseded',
      subject: tier.subject || '',
      note: note || ''
    });
    log.debug("Leaving supersede().");
    return !!done.ok;
  } catch (e) {
    // No revocation module in this process, or it refused. The replacement
    // still happens — a rotation that could be stopped by a bookkeeping
    // failure would be worse than one whose old certificate is not listed.
    log.warn(errorCodes.tag('STS-PKI-0033') + 'pki: ' + (tier.subject || 'a ' +
        'certificate') + ' ' +
             'was replaced and could not be put on a revocation ' +
             'list: ' + e.message);
    log.debug("Leaving supersede().");
    return false;
  }
}

// A PEM somebody pasted, as a PEM every tool will accept. The trim is for the
// textarea it arrives from — browsers add whitespace — and the trailing
// newline is put BACK because a PEM without one is refused by several readers
// that are perfectly happy with everything else about it, and because what is
// stored should be byte-identical to what the same key exports as. Trimming
// and not restoring it was a one-character difference that
// `tests/pki_hierarchy.js` caught by comparing what it supplied with what came
// back.
function tidyPem(text) {
  log.debug("Entering tidyPem().");
  const body = String(text || '').trim();
  log.debug("Leaving tidyPem().");
  return body ? body + '\n' : '';
}

// ===========================================================================
// EDITING THE HIERARCHY (2026-09-11): reissue one authority, renew what hangs
// under it, or replace either with material an operator supplied.
//
// **THE FOUR ARE DELIBERATELY DIFFERENT ACTS AND THE PAGE NAMES THEM APART.**
// They are easy to confuse and the consequences are not alike:
//
//   reissueUseCase()   a NEW KEY for one Issuing CA. Everything it had signed
//                      chains to nothing, so it re-certifies in the same act.
//   recertifyUseCase() the SAME authorities and the same keys, fresh
//                      certificates. A renewal: nothing stops verifying.
//   importCa()         an authority this service did not generate.
//   pinKeyPair()       a LEAF key an operator supplied, used instead of the
//                      one this service would have made.
// ===========================================================================

// ---------------------------------------------------------------------------
// WHAT A REBUILD MAY RE-MINT: ONLY A CERTIFICATE THAT IS STILL GOOD
// (2026-11-16).
//
// **THIS RE-MINTED EVERY SLOT, REVOKED ONES INCLUDED, AND THAT UNDID
// REVOCATION.** A slot is a person's or an application's TLS client or
// message-signing certificate, a pinned pair, a remote PEP's listener, the
// realm's own signing-key certificates. A renewal, a reissue and an import
// each issued a NEW certificate over the key of every one of them — and a new
// serial is on no list. So a person who revoked their laptop's certificate
// for `keyCompromise` had it back, valid, signed by the renewed authority,
// the next time an operator pressed *Renew certificates*; a hold became a
// certificate nobody had put on hold.
//
// **A REVOKED RECORD (ANY REASON, A HOLD INCLUDED) AND AN EXPIRED ONE ARE LEFT
// EXACTLY AS THEY ARE**: in their slot, under the authority that signed them,
// with their serial on that use case's list and its entry — reason and date —
// untouched. That is what keeps the revocation true wherever it can still be
// asked:
//
//   * a RENEWAL keeps the authority and its key, so its CRL and its OCSP
//     responder go on answering `revoked` for the serial, which is still in
//     the register (`issuedHere()`), for as long as the leaf could be valid;
//   * a REISSUE and an IMPORT replace the authority, and the replaced one is
//     SUPERSEDED on its Intermediate's list (`reissueUseCase()` always did;
//     `importCa()` does since this date), so a leaf it signed chains to a
//     revoked authority — refused by every validator that checks, whatever
//     the leaf's own status. The leaf's serial stays on the use case's list,
//     which the new authority's CRL carries.
//
// The predicate is `pki_merge.js`'s `notReMintable()`, the one the merge's
// orphan report asks too. The answer names what was left and why, so a
// console or a test can see it; the holder of a revoked certificate who still
// needs one issues a new one, which is what the portal and the console say.
// ---------------------------------------------------------------------------
/**
 * Splits one use case's recorded certificates into those a rebuild may
 * re-mint and those it must leave: revoked (any reason) or expired.
 *
 * @param scopeId - a realm id or `PROCESS_SCOPE`
 * @param useCaseId - the use case
 * @returns `{ held, skipped }`; `skipped` is `{ slot, serialHex, why }`
 */
function reMintable(scopeId, useCaseId) {
  log.debug('Entering reMintable(). scope=' + scopeId + ' use=' + useCaseId);
  const row = rawRowFor(String(scopeId)) || {};
  const now = Date.now();
  const held = [];
  const skipped = [];
  certificatesFor(scopeId, useCaseId).forEach(function (one) {
    const why = pkiMerge.notReMintable(row, one, now);
    if (why) {
      skipped.push({ slot: one.slot, serialHex: one.serialHex, why: why });
    } else {
      held.push(one);
    }
  });
  log.debug('Leaving reMintable(). ' + held.length + ' to re-mint, ' +
            skipped.length + ' left.');
  return { held: held, skipped: skipped };
}

// Re-mint everything one Issuing CA has certified that is still good, from
// whatever authority it now is. Shared by the reissue, the renewal and the
// import, which differ only in whether the authority changed first.
/**
 * Re-mints everything one Issuing CA has certified that is still good —
 * neither revoked nor expired — from whatever authority it now is.
 *
 * @param scopeId - a realm id or `PROCESS_SCOPE`
 * @param useCaseId - the use case
 * @param options - optional; `chosen`, a `reMintable()` answer taken before
 *   the caller changed anything (a reissue supersedes every leaf first)
 * @returns a promise of `{ ok, recertified, failed, skipped }`
 */
// Whether a recorded certificate lives in a generation slot of its own
// (`useCase:slot@kid`) rather than the plain slot the current key holds.
// A pinned signer always does. A standby key's certificate does too, and a
// renewal has to put it back there: writing it into the plain slot replaces
// the current key's certificate and leaves the next one on the old
// authority (#1392). No kid means the plain slot.
function generationSlotFor(scopeId, was) {
  log.debug("Entering generationSlotFor().");
  if (!was || !was.kid) {
    log.debug("Leaving generationSlotFor(). No kid.");
    return false;
  }
  if (was.pinnedSigner) {
    log.debug("Leaving generationSlotFor(). Pinned.");
    return true;
  }
  const row = rawRowFor(scopeId) || {};
  const certs = row.certs || {};
  const plain = slotKey(was.useCase, was.slot);
  const serial = pkiMerge.normalSerial(was.serialHex);
  let own = false;
  Object.keys(certs).forEach(function (key) {
    const one = certs[key];
    if (!one || key === plain) {
      return;
    }
    if (one.useCase !== was.useCase || one.slot !== was.slot) {
      return;
    }
    if (pkiMerge.normalSerial(one.serialHex) === serial) {
      own = true;
    }
  });
  log.debug("Leaving generationSlotFor(). " + own);
  return own;
}

async function recertifyUseCase(scopeId, useCaseId, options) {
  log.debug('Entering recertifyUseCase(). scope=' + scopeId + ' use=' +
            useCaseId);
  const id = String(scopeId);
  const uc = useCase(useCaseId);
  if (!uc) {
    log.debug("Leaving recertifyUseCase().");
    return errorCodes.mark({ ok: false,
             errors: ['"' + useCaseId + '" is not a use case. They are ' +
                      USE_CASE_IDS.join(', ') + '.'] }, 'STS-PKI-0022');
  }
  const chosen = (options && options.chosen) || reMintable(id, uc.id);
  const held = chosen.held;
  const skipped = chosen.skipped.slice();
  if (skipped.length) {
    log.info('pki: ' + skipped.length + ' certificate(s) under the ' +
             uc.label + ' Issuing CA of "' + (id || 'default') + '" were ' +
             'NOT re-minted, because each is revoked or expired and a new ' +
             'serial would undo that: ' + skipped.slice(0, 10)
               .map(function (one) {
                 return one.slot + ' (' + one.why + ')';
               }).join('; ') +
             (skipped.length > 10 ? '; and ' + (skipped.length - 10) +
                                    ' more' : '') + '.');
  }
  let done = 0;
  const failed = [];
  for (let i = 0; i < held.length; i++) {
    const was = held[i];
    // A PINNED SIGNER WITH THE OPERATOR'S OWN CERTIFICATE IS NOT OURS TO
    // RENEW (#263): its x5c is their chain, and a certificate of ours over
    // their key would change what relying parties pin behind their back.
    if (was.pinnedSigner && was.pinnedSigner.operatorCertificate) {
      continue;
    }
    // ASKED AGAIN BEFORE EACH SIGNATURE, for a renewal: every one is an
    // await, and a holder may revoke their certificate while the ones
    // before it are signed. Not for a caller that chose first — a reissue
    // has superseded every leaf by now, on purpose.
    const lateWhy = (options && options.chosen) ? ''
      : pkiMerge.notReMintable(rawRowFor(id), was);
    if (lateWhy) {
      skipped.push({ slot: was.slot, serialHex: was.serialHex,
                     why: lateWhy });
      continue;
    }
    // **THE PUBLIC KEY COMES FROM THE CERTIFICATE THAT IS BEING REPLACED**,
    // which is what makes this a renewal rather than a regeneration: the
    // subject key is read back out of the old certificate, so the new one is
    // over the same key and everything that verifies against the published
    // JWKS goes on verifying.
    //
    // **THE STORED SUBJECT KEY FIRST, WHERE THE RECORD HAS ONE (2026-09-13).**
    // A composite ML-DSA key is one node's OpenSSL cannot read, so the parse
    // below fails for it; the record carries the SubjectPublicKeyInfo it was
    // issued over, which is the same key by construction. The parse stays as
    // the fallback for a record written before that field existed.
    let publicPem = was.subjectPublicKeyPem || '';
    if (!publicPem) {
      try {
        publicPem = stsCrypto.exportSpkiPem(
          stsCrypto.parseCertificate(was.certificatePem).publicKey);
      } catch (e) {
        failed.push(was.slot + ': ' + e.message);
        continue;
      }
    }
    // A standby key's certificate lives in its own slot. A renewal that
    // wrote it into the plain slot would replace the current key's
    // certificate and leave the next one on the old authority (#1392).
    const ownSlot = generationSlotFor(id, was);
    const made = await certify(id, uc.id, {
      slot: was.slot, alg: was.alg, keyAlg: was.keyAlg,
      label: was.label, commonName: subjectCnOf(was.subject) || was.slot,
      publicKeyPem: publicPem,
      // A hybrid leaf stays hybrid across a renewal (#68).
      altPublicKeyPem: was.altPublicKeyPem || null,
      pinned: was.pinned, pinnedFrom: was,
      publicKeyPemStored: was.publicKeyPem,
      // A pinned signer (#263) is renewed IN ITS OWN SLOT, lifecycle and
      // all — the plain slot is the generated key's.
      pinnedSigner: was.pinnedSigner || undefined,
      kid: was.kid || undefined,
      generationSlot: ownSlot,
      // And a named leaf keeps its names (#230): see `issuedAs` in certify().
      // The subject and the holder's `urn:uuid:` ride with them, so a
      // person's directory-modeled TLS client certificate is still that
      // person after the branch is rebuilt.
      profile: (was.issuedAs && was.issuedAs.profile) || undefined,
      keyUsage: (was.issuedAs && was.issuedAs.keyUsage) || undefined,
      extensions: (was.issuedAs && was.issuedAs.extensions) || undefined,
      subject: (was.issuedAs && was.issuedAs.subject) || undefined,
      holderSubject: was.holderSubject || undefined
    });
    if (made.ok) {
      done += 1;
      // **THE CERTIFICATE THAT WAS REPLACED IS SUPERSEDED**, even though the
      // KEY is the same one. That is the point: two certificates over one key
      // with different validity windows are two documents, and the older one
      // is no longer what this service publishes — a relying party holding it
      // should be told.
      if (normalSerialsDiffer(was.serialHex, made.record.serialHex)) {
        supersede(id, uc.id, was, 'renewed');
      }
    } else {
      failed.push(was.slot + ': ' + made.errors.join(' '));
    }
  }
  if (failed.length) {
    log.warn(errorCodes.tag('STS-PKI-0032') + 'pki: ' + failed.length + ' ' +
        'certificate(s) under the ' + uc.label +
             ' Issuing CA could not be re-minted: ' + failed.join('; '));
  }
  log.debug('Leaving recertifyUseCase(). ' + done + ' re-minted.');
  return { ok: true, recertified: done, failed: failed, skipped: skipped };
}

// ---------------------------------------------------------------------------
// A SLOT A MERGE LEFT UNDER AN ISSUING CA THE ROW NO LONGER HOLDS, CERTIFIED
// AGAIN FROM THE ONE IT DOES (2026-09-24). `keystore.js` calls this, through
// `onOrphanedCertificates()`, in the one process whose write merged the row;
// `pki_merge.js`'s orphanedSlots() argues how such a slot arises and why it is
// reported rather than dropped.
//
// **A RENEWAL IN `recertifyUseCase()`'S SENSE, ONE SLOT AT A TIME**: the same
// key, read from the record, and the same key usage, read from the certificate
// being replaced — `certifyKeySet()` gives the RSA key `keyEncipherment`, and
// a re-issue that dropped it would be refused by a strict validator for the
// decryption the key actually does. The kid and a key generation's own slot
// are kept, so the certificate lands where it was. **NOTHING IS REVOKED**: the
// certificate replaced was signed by an Issuing CA the rebuild already
// superseded, whose own list is where it belongs, and `certify()` keeps its
// serial in the issued register (#185).
//
// Asked again per slot before signing, because the slot may have been
// certified from the live CA since the merge — by the rebuild's own re-mint,
// or by a second report of the same merge. **A REVOKED OR EXPIRED SLOT IS
// NEVER CERTIFIED AGAIN (2026-11-16)**, for `reMintable()`'s reason.
// ---------------------------------------------------------------------------
/**
 * Certifies again, from the Issuing CA the row now holds, the slots a merge
 * left under one it no longer holds.
 *
 * Keeps the key, key usage, kid and slot; revokes nothing.
 * @param scopeId - a realm id or `PROCESS_SCOPE`
 * @param slots - the orphaned slots
 * @returns a promise of `{ ok, recertified, failed }`
 */
async function recertifyOrphanedSlots(scopeId, slots) {
  log.debug('Entering recertifyOrphanedSlots(). scope=' + scopeId);
  const id = String(scopeId);
  let done = 0;
  const failed = [];
  let deferred = 0;
  for (let i = 0; i < (slots || []).length; i++) {
    const name = String(slots[i]);
    const row = rawRowFor(id) || {};
    const was = (row.certs || {})[name];
    const ca = was ? (row.issuing || {})[was.useCase] : null;
    if (!was || !ca || (was.chainPem || [])[0] === ca.certificatePem) {
      continue;
    }
    // NOT A REVOKED OR EXPIRED ONE (2026-11-16): `orphanedSlots()` no longer
    // reports one, and a caller handing one in anyway gets the same answer —
    // a new serial would undo the revocation (`reMintable()`'s header).
    if (pkiMerge.notReMintable(row, was)) {
      continue;
    }
    let publicPem = was.subjectPublicKeyPem || '';
    if (!publicPem) {
      try {
        publicPem = stsCrypto.exportSpkiPem(
          stsCrypto.parseCertificate(was.certificatePem).publicKey);
      } catch (e) {
        failed.push(name + ': ' + e.message);
        continue;
      }
    }
    let usages = null;
    try {
      usages = await keyUsageOf({ pem: was.certificatePem });
    } catch (e) {
      log.debug("Caught in recertifyOrphanedSlots(): " +
                ((e && e.message) || e));
      usages = null;
    }
    const made = await certify(id, was.useCase, {
      slot: was.slot, alg: was.alg, keyAlg: was.keyAlg,
      kid: was.kid || '',
      generationSlot: name !== slotKey(was.useCase, was.slot),
      label: was.label, commonName: subjectCnOf(was.subject) || was.slot,
      publicKeyPem: publicPem,
      altPublicKeyPem: was.altPublicKeyPem || null,
      keyUsage: usages && usages.length ? usages : undefined,
      pinned: was.pinned, pinnedFrom: was,
      publicKeyPemStored: was.publicKeyPem,
      pinnedSigner: was.pinnedSigner || undefined,
      // A named leaf keeps its names (#230): see `issuedAs` in certify().
      // The subject and the holder's `urn:uuid:` ride with them.
      profile: (was.issuedAs && was.issuedAs.profile) || undefined,
      extensions: (was.issuedAs && was.issuedAs.extensions) || undefined,
      subject: (was.issuedAs && was.issuedAs.subject) || undefined,
      holderSubject: was.holderSubject || undefined,
      // NOT THE PROCESS BRANCH REBUILT HERE (#3102): a merge orphans a slot
      // of the process row when another process's branch arrived over one
      // this process wrote, and where this process still holds the Root that
      // branch replaced, the branch does not chain to it. certify() would
      // then rebuild the branch under the OLD Root, in a process that is not
      // the one replacing it, and write it over the branch on its way — the
      // race repairBranch: false closes for the listener (certify()'s block,
      // 2026-09-13). The listener here never converged: it held the new Root
      // with a branch it had built under the old one. So it waits, as
      // certifyRegistered() does; the branch's arrival certifies the slot.
      repairBranch: id !== PROCESS_SCOPE
    });
    if (made.ok) {
      done += 1;
    } else if (made.deferred) {
      // Not a failure: certify() has said why at info.
      deferred += 1;
    } else {
      failed.push(name + ': ' + made.errors.join(' '));
    }
  }
  if (failed.length) {
    log.warn(errorCodes.tag('STS-PKI-0193') + 'pki: ' + failed.length +
             ' certificate(s) of "' + (id || 'default') + '" left under an ' +
             'Issuing CA it no longer holds could not be certified again: ' +
             failed.join('; '));
  } else if (done) {
    log.info('pki: ' + done + ' certificate(s) of "' + (id || 'default') +
             '" that a merge left under an Issuing CA it no longer holds ' +
             'were certified again from the live one.');
  }
  log.debug('Leaving recertifyOrphanedSlots(). ' + done + ' re-minted, ' +
            deferred + ' waiting for the branch.');
  return { ok: !failed.length, recertified: done, failed: failed,
           deferred: deferred };
}

keystore.onOrphanedCertificates(function (scopeId, slots) {
  Promise.resolve(recertifyOrphanedSlots(scopeId, slots)).catch(function (e) {
    log.error(errorCodes.tag('STS-PKI-0193') + 'pki: the certificates of "' +
              (scopeId || 'default') + '" left under an Issuing CA it no ' +
              'longer holds could not be certified again: ' +
              ((e && e.message) || e));
  });
});

// Two serials that are not the same certificate. Written out because a renewal
// that produced an identical serial — which cannot happen, but a future
// caller-supplied serial could — would otherwise revoke the certificate it had
// just issued.
// The scope the ROOT's own revocation list lives in, which is the service row.
// A function rather than the constant inline so that the one place this is
// asked reads as a question about where a list lives.
function pki_rootScopeOf() {
  log.debug("Entering pki_rootScopeOf().");
  log.debug("Leaving pki_rootScopeOf().");
  return SERVICE_SCOPE;
}

function normalSerialsDiffer(a, b) {
  log.debug("Entering normalSerialsDiffer().");
  const tidy = function (one) {
    log.debug("Entering tidy().");
    log.debug("Leaving tidy().");
    return String(one || '').toLowerCase().replace(/[^0-9a-f]/g, '')
      .replace(/^0+/, '');
  };
  log.debug("Leaving normalSerialsDiffer().");
  return tidy(a) !== tidy(b);
}

// The CN out of a subject string, so a renewal keeps the name the certificate
// had rather than falling back to the slot.
function subjectCnOf(subject) {
  log.debug("Entering subjectCnOf().");
  const found = /CN=([^,\n]+)/.exec(String(subject || ''));
  log.debug("Leaving subjectCnOf().");
  return found ? found[1].trim() : '';
}

// ===========================================================================
// A CA CERTIFICATE RENEWED OVER THE SAME KEY, BEFORE IT EXPIRES (#2220, ASVS
// 5.0.0 L3; key-management.md's Known gaps).
//
// Nothing renewed the Root, an Intermediate or an Issuing CA: each lived its
// 20, 10 or 5 years and then every chain under it stopped validating, unless
// somebody had pressed Replace the Root, Rebuild this branch or Reissue this
// CA first — and each of those is a NEW KEY, which is a different authority:
// a new Root is a new trust anchor everybody must be given, a rebuilt branch
// supersedes everything under it. So the scheduled renewal does the one
// thing none of them does: it issues the SAME authority a fresh certificate,
// over the SAME key and with the SAME subject, signed by its parent (a Root
// by itself). Everything follows from the key and the name not moving:
//
//   * **every certificate the authority signed still verifies**, against the
//     old certificate and the renewed one alike, because a path is built on
//     the issuer's name and checked with its key (RFC 5280 section 6.1); the
//     authorityKeyIdentifier a child carries is the key's, and unchanged;
//   * **a pin on the authority's key (its SubjectPublicKeyInfo) holds**, which
//     is the pin the signer truststore and every `*TrustAnchors` setting
//     compare by; a pin on the certificate's bytes is the one that moves, and
//     the renewal never removes the certificate it replaced (below);
//   * **paranoid PKI mode (#1360) keeps answering**: the certificate replaced
//     is not revoked — a renewal is not a supersession — and its serial stays
//     in the parent's register (`previous`, read by `pki_revocation.js`'s
//     `issuedList()`), so an OCSP question about a chain a client still holds
//     is answered `good` rather than `unknown`, until that certificate
//     expires.
//
// **A ROOT RENEWAL IS A TRUST-ANCHOR CHANGE AND IS PUBLISHED, NEVER SWAPPED IN
// SILENTLY.** The renewed Root is what `/pki/ca/service/root.cer` answers from
// then on; the Root it replaced stays published at
// `/pki/ca/service/root-previous.cer` until it expires, and every chain still
// validates against either. The lead is long (`pki.rootRenewalLeadDays`,
// three years) so that a relying party has the new certificate long before
// the old one expires. A renewal keeps the key, so an anchor installed by key
// keeps working through it; a NEW Root key is Replace the Root, which is an
// on-demand act and is held for a second administrator when
// `admin.dualControl` is on (`admin-core/dual_control.ts`, `buildPkiRoot`).
// This job is scheduled, not on demand, and has no Run now.
//
// **AN IMPORTED AUTHORITY IS THE OPERATOR'S**, as its key is: its renewal is
// theirs, and this renews none. **A RENEWAL THAT WOULD GAIN NOTHING IS NOT
// MADE**: a CA cannot outlive its parent, so an Intermediate inside its lead
// under a Root that expires first waits for the Root's renewal — which is
// why the job renews top down, Root first.
// ===========================================================================
const CA_RENEW_DAY_MS = CommonProperties.CA_RENEW_DAY_MS;
// The fewest days a renewal must add to an authority's expiry, or it is not
// made (a parent's own expiry clips it).
const CA_RENEW_MIN_GAIN_MS = CA_RENEW_DAY_MS;
// How many renewed-away certificates a tier keeps for the register.
const CA_RENEW_KEPT = CommonProperties.CA_RENEW_KEPT;

// The lead before expiry inside which a tier is renewed, in milliseconds.
function caRenewalLeadMs(tierName) {
  log.debug("Entering caRenewalLeadMs(). " + tierName);
  const days = Number(config.value(tierName === 'root'
    ? 'pki.rootRenewalLeadDays' : 'pki.caRenewalLeadDays'));
  log.debug("Leaving caRenewalLeadMs().");
  return days > 0 ? days * CA_RENEW_DAY_MS : 0;
}

// The validity a renewal of `tier` under `parent` would get, from `nowMs`:
// the configured lifetime of its tier (the profile's when 0), clipped to the
// parent's expiry, as `issueCaTier()` clips it.
function caRenewedValidity(tier, parent, nowMs) {
  log.debug("Entering caRenewedValidity().");
  const profile = stsCrypto.x509Profile(tier.tier === 'root' ? 'root-ca'
    : tier.tier === 'intermediate' ? 'intermediate-ca' : 'issuing-ca');
  const configured = configuredTierYears(tier.tier);
  const years = configured > 0 ? configured : profile.years;
  const notBefore = certificateInstant(nowMs);
  const notAfter = certificateInstant(notBefore.getTime());
  notAfter.setUTCFullYear(notAfter.getUTCFullYear() + years);
  if (parent && notAfter.getTime() > new Date(parent.notAfter).getTime()) {
    notAfter.setTime(new Date(parent.notAfter).getTime());
  }
  log.debug("Leaving caRenewedValidity().");
  return { notBefore: notBefore, notAfter: notAfter, profile: profile };
}

/**
 * Whether one CA tier is due for its scheduled renewal at `nowMs`: inside
 * its lead, not imported, and a renewal under its parent would extend it.
 * Pure. Answers `{ due, why }`.
 *
 * @param tier - the tier record
 * @param parent - its parent's tier record; null for the Root
 * @param nowMs - the time, in epoch milliseconds
 * @returns `{ due, why, notAfter }`
 */
function caTierDue(tier, parent, nowMs) {
  log.debug("Entering caTierDue().");
  const now = Number(nowMs) || Date.now();
  if (!tier || !tier.certificatePem ||
      !keystore.tierKeyPresent(tier, 'privateKeyPem')) {
    log.debug("Leaving caTierDue(). Nothing held.");
    return { due: false, why: 'nothing is held', notAfter: '' };
  }
  const ends = new Date(tier.notAfter).getTime();
  if (tier.imported) {
    log.debug("Leaving caTierDue(). Imported.");
    return { due: false, notAfter: tier.notAfter,
             why: 'it was imported, so its renewal is the operator\'s' };
  }
  // NEVER MORE THAN HALF ITS OWN LIFE: a CA made shorter than its lead
  // would otherwise be due from the day it was made, and renewed daily.
  const begins = new Date(tier.notBefore).getTime();
  const lead = Math.min(caRenewalLeadMs(tier.tier),
                        ends > begins ? (ends - begins) / 2 : 0);
  if (!(lead > 0) || ends - now > lead) {
    log.debug("Leaving caTierDue(). Not inside its lead.");
    return { due: false, notAfter: tier.notAfter,
             why: 'not due until ' +
                  new Date(ends - lead).toISOString() };
  }
  const renewed = caRenewedValidity(tier, parent, now);
  if (renewed.notAfter.getTime() < ends + CA_RENEW_MIN_GAIN_MS) {
    log.debug("Leaving caTierDue(). Clipped by its parent.");
    return { due: false, notAfter: tier.notAfter,
             why: 'its parent expires first, so a renewal would gain ' +
                  'nothing until the parent is renewed' };
  }
  log.debug("Leaving caTierDue(). Due.");
  return { due: true, notAfter: tier.notAfter,
           why: 'it expires ' + tier.notAfter + ', inside its renewal lead' };
}

/**
 * The CA tiers the scheduled renewal would look at now, top down — the
 * Root, then every scope's Intermediate, then their Issuing CAs — with
 * whether each is due.
 *
 * @param nowMs - the time; now when omitted
 * @returns `{ scope, tier, useCase, notAfter, due, why }` rows
 */
function caRenewalPlan(nowMs) {
  log.debug("Entering caRenewalPlan().");
  const out = [];
  const root = serviceRoot();
  if (root) {
    out.push(Object.assign({ scope: SERVICE_SCOPE, tier: 'root',
                             useCase: null },
                           caTierDue(root, null, nowMs)));
  }
  const scopes = [PROCESS_SCOPE].concat(knownScopes().filter(function (id) {
    return id !== PROCESS_SCOPE;
  }));
  scopes.forEach(function (scopeId) {
    const row = rawRowFor(scopeId);
    if (!row || !row.intermediate) {
      return;
    }
    out.push(Object.assign({ scope: scopeId, tier: 'intermediate',
                             useCase: null },
                           caTierDue(row.intermediate, root, nowMs)));
    Object.keys(row.issuing || {}).forEach(function (useCaseId) {
      out.push(Object.assign({ scope: scopeId, tier: 'issuing',
                               useCase: useCaseId },
                             caTierDue(row.issuing[useCaseId],
                                       row.intermediate, nowMs)));
    });
  });
  log.debug("Leaving caRenewalPlan(). " + out.length + " tier(s).");
  return out;
}

// The subject of a held certificate as the encoder takes it, read from the
// certificate itself so the renewal names exactly what its children name as
// their issuer.
function caSubjectOf(certificatePem) {
  log.debug("Entering caSubjectOf().");
  const read = stsCrypto.parseCertificate(certificatePem);
  const out = String(read.subject || '').split('\n').filter(Boolean)
    .map(function (line) {
      const at = line.indexOf('=');
      return { name: line.slice(0, at), value: line.slice(at + 1) };
    });
  log.debug("Leaving caSubjectOf(). " + out.length + " attribute(s).");
  return { attributes: out, text: String(read.subject || '') };
}

// The certificate a tier is renewed with: its own key, its own subject, its
// parent's signature (its own, for the Root), and the extensions
// `issueCaTier()` gives a tier of its kind.
async function issueRenewedCaCertificate(tier, parent, scopeId, nowMs) {
  log.debug("Entering issueRenewedCaCertificate(). " + tier.tier);
  const validity = caRenewedValidity(tier, parent, nowMs);
  const subject = caSubjectOf(tier.certificatePem);
  const publicKeyPem = tier.publicKeyPem ||
    stsCrypto.exportSpkiPem(
      stsCrypto.parseCertificate(tier.certificatePem).publicKey);
  const sigAlgId = signatureForIssuer(parent, tier.signatureAlg, tier.keyAlg);
  // A self-signed Root's alternative signature is its own: the tier itself,
  // asked without unsealing its key (#2361's follow-up).
  const altSigner = parent
    ? parent
    : (keystore.tierKeyPresent(tier, 'altPrivateKeyPem') ? tier : null);
  const kind = scopeKindOf(String(scopeId));
  const pathLen = tier.tier === 'intermediate' ? intermediatePathLen(kind)
    : tier.tier === 'issuing' ? issuingPathLen(tier.useCase)
    : validity.profile.pathLen;
  const issued = await issueSigned(parent || tier, altSigner, {
    subject: subject.attributes,
    subjectPublicKey: publicKeyPem,
    subjectAltPublicKey: tier.altPublicKeyPem || undefined,
    signatureAlg: sigAlgId,
    profile: validity.profile.id || (tier.tier === 'root' ? 'root-ca'
      : tier.tier === 'intermediate' ? 'intermediate-ca' : 'issuing-ca'),
    notBefore: validity.notBefore.toISOString(),
    notAfter: validity.notAfter.toISOString(),
    issuer: parent
      ? { certificatePem: parent.certificatePem, keyAlg: parent.keyAlg }
      : { keyAlg: tier.keyAlg },
    extensions: Object.assign({
      basicConstraints: { present: true, critical: true, ca: true,
                          pathLen: pathLen },
      keyUsage: { present: true, critical: true,
                  usages: validity.profile.keyUsage },
      subjectKeyIdentifier: { present: true },
      authorityKeyIdentifier: { present: true }
    }, parent
      ? revocationExtensionsFor(parent.scope || scopeId,
                                parent.useCase || parent.tier)
      : {})
  });
  // THE NAME MUST NOT MOVE: a renewal whose subject differs is another
  // authority, and every child would stop finding its issuer.
  const renewedSubject = caSubjectOf(issued.pem).text;
  if (renewedSubject !== subject.text) {
    log.debug("Leaving issueRenewedCaCertificate(). The subject moved.");
    throw errorCodes.mark(new Error('the renewed certificate\'s subject (' +
      renewedSubject.replace(/\n/g, ', ') + ') is not the one it renews (' +
      subject.text.replace(/\n/g, ', ') + ')'), 'STS-PKI-0311');
  }
  const previous = [{ serialHex: tier.serialHex, subject: tier.subject,
                      notBefore: tier.notBefore, notAfter: tier.notAfter,
                      certificatePem: tier.certificatePem,
                      renewedAt: Date.now() }]
    .concat(tier.previous || [])
    .filter(function (one) {
      return one && new Date(one.notAfter).getTime() > Date.now();
    }).slice(0, CA_RENEW_KEPT);
  log.debug("Leaving issueRenewedCaCertificate(). " + issued.serialHex);
  return Object.assign(withTierKeys({}, tier), tier, {
    serialHex: issued.serialHex,
    subject: issued.subject || tier.subject,
    notBefore: validity.notBefore.toISOString(),
    notAfter: validity.notAfter.toISOString(),
    certificatePem: issued.pem,
    signatureAlg: sigAlgId,
    altSignatureAlg: (altSigner &&
                      keystore.tierKeyPresent(altSigner,
                                              'altPrivateKeyPem') &&
                      altSigner.altKeyAlg) || tier.altSignatureAlg || null,
    thumbprint: thumbprintOf(issued.pem),
    renewedAt: Date.now(),
    previous: previous
  });
}

/**
 * Renews one CA tier's certificate over the same key and subject, signed by
 * its parent, and stores it; the certificate it replaces is kept, public
 * only, in the tier's `previous` (the register, and for the Root the
 * published `root-previous.cer`). One build of the scope at a time.
 *
 * @param scopeId - `SERVICE_SCOPE` for the Root, else a realm id or
 *   `PROCESS_SCOPE`
 * @param tierName - 'root', 'intermediate' or 'issuing'
 * @param useCaseId - the Issuing CA's use case, for 'issuing'
 * @param nowMs - the time; now when omitted
 * @returns a promise of `{ ok, tier, from, to }` or `{ ok: false, errors }`
 *   marked STS-PKI-0310
 */
function renewCaCertificate(scopeId, tierName, useCaseId, nowMs) {
  log.debug("Entering renewCaCertificate(). scope=" + scopeId + " tier=" +
            tierName + " use=" + (useCaseId || ''));
  const id = tierName === 'root' ? SERVICE_SCOPE : String(scopeId);
  log.debug("Leaving renewCaCertificate(). Queued behind any build.");
  return oneBuildAtATime(id, async function () {
    const root = serviceRoot();
    const row = tierName === 'root' ? serviceRow() : rawRowFor(id);
    const tier = tierName === 'root' ? root
      : tierName === 'intermediate' ? (row && row.intermediate)
      : (row && row.issuing && row.issuing[useCaseId]);
    const parent = tierName === 'root' ? null
      : tierName === 'intermediate' ? root : (row && row.intermediate);
    const verdict = caTierDue(tier, parent, nowMs);
    if (!verdict.due) {
      return { ok: true, renewed: false, why: verdict.why };
    }
    let renewed = null;
    try {
      renewed = await issueRenewedCaCertificate(tier, parent, id, nowMs);
    } catch (e) {
      log.error(errorCodes.tag(errorCodes.codeOf(e) || 'STS-PKI-0310') +
                'pki: the ' + (tier.label || tierName) + ' of "' +
                (id || 'default') + '" could not be renewed: ' + e.message +
                '. It goes on as it is, and expires ' + tier.notAfter + '.');
      return errorCodes.mark({ ok: false, errors: ['The ' +
        (tier.label || tierName) + ' could not be renewed: ' + e.message] },
        errorCodes.codeOf(e) || 'STS-PKI-0310');
    }
    // ON THE ROW AS IT IS NOW (buildScopeNow()'s reason): the issue above
    // awaited, and a revocation or a row adopted meanwhile must survive.
    if (tierName === 'root') {
      keystore.attachPki(SERVICE_SCOPE, Object.assign({}, serviceRow() || {},
                                                      { root: renewed }));
    } else {
      const now = Object.assign({}, rawRowFor(id) || row);
      if (tierName === 'intermediate') {
        now.intermediate = renewed;
      } else {
        now.issuing = Object.assign({}, now.issuing || {});
        now.issuing[useCaseId] = renewed;
      }
      delete now.tiers;
      saveRow(id, now);
    }
    // THE KEY'S CERTIFIED VALIDITY MOVES ON (#2354): a key in the HSM is
    // kept until the last certificate over it has expired.
    if (caKeyInHsm(renewed, 'privateKeyPem')) {
      rememberHsmCaKey(renewed.privateKeyPem, {
        scope: id, tier: tierName, useCase: useCaseId || null,
        label: String(tier.label || tierName),
        objectLabel: caKeyLabel({ scope: id, tier: tierName,
                                  useCase: useCaseId }),
        notAfter: renewed.notAfter });
    }
    log.info('pki: the ' + (tier.label || tierName) + ' of "' +
             (tierName === 'root' ? 'the service' : (id || 'default')) +
             '" was renewed over the same key and subject: serial ' +
             tier.serialHex + ' (expires ' + tier.notAfter + ') -> ' +
             renewed.serialHex + ' (expires ' + renewed.notAfter + ').' +
             (tierName === 'root'
               ? ' The Root it replaced is still published at ' +
                 '/pki/ca/service/root-previous.cer until it expires; give ' +
                 'relying parties the renewed one before then.' : ''));
    return { ok: true, renewed: true, tier: describeTier(renewed),
             from: { serialHex: tier.serialHex, notAfter: tier.notAfter },
             to: { serialHex: renewed.serialHex,
                   notAfter: renewed.notAfter } };
  });
}

/**
 * The Root certificates a renewal replaced that have not expired, newest
 * first, public only — what `/pki/ca/service/root-previous.cer` serves.
 *
 * @returns `{ serialHex, notAfter, certificatePem }` rows
 */
function previousRootCertificates() {
  log.debug("Entering previousRootCertificates().");
  const root = serviceRoot();
  const out = ((root && root.previous) || []).filter(function (one) {
    return one && one.certificatePem &&
           new Date(one.notAfter).getTime() > Date.now();
  }).map(function (one) {
    return { serialHex: one.serialHex, notAfter: one.notAfter,
             certificatePem: one.certificatePem };
  });
  log.debug("Leaving previousRootCertificates(). " + out.length + ".");
  return out;
}

// A NEW KEY for one Issuing CA, and everything under it re-certified from it.
/**
 * Gives one Issuing CA a new key and re-certifies everything under it.
 *
 * @param scopeId - a realm id or `PROCESS_SCOPE`
 * @param useCaseId - the use case
 * @param opts - optional: `altKeyAlg`, the alternative key algorithm the
 *   new authority holds (null for classical), overriding the tier's own and
 *   the setting — the re-key into the HSM passes the tier's, so it changes
 *   where the key lives and nothing else
 * @returns a promise of `{ ok: true, recertified, ... }` or
 *   `{ ok: false, errors }`
 */
async function reissueUseCase(scopeId, useCaseId, opts) {
  log.debug('Entering reissueUseCase(). scope=' + scopeId + ' use=' +
            useCaseId);
  const id = String(scopeId);
  const uc = useCase(useCaseId);
  if (!uc) {
    log.debug("Leaving reissueUseCase().");
    return errorCodes.mark({ ok: false,
             errors: ['"' + useCaseId + '" is not a use case. They are ' +
                      USE_CASE_IDS.join(', ') + '.'] }, 'STS-PKI-0022');
  }
  const row = rawRowFor(id);
  if (!row || !row.intermediate) {
    log.debug("Leaving reissueUseCase().");
    return errorCodes.mark({ ok: false,
             errors: ['That scope has no Intermediate CA to issue from. ' +
                      'Build its branch first.'] }, 'STS-PKI-0034');
  }
  if (useCasesFor(scopeKindOf(id)).every(function (
      one) { return one.id !== uc.id; })) {
    log.debug("Leaving reissueUseCase().");
    // Refused rather than built: a `tls` Issuing CA under a realm's
    // Intermediate would be a realm vouching for a socket every realm answers
    // on, which is the reason the use cases carry a scope at all.
    return errorCodes.mark({ ok: false,
             errors: ['The ' + uc.label + ' use case belongs to the ' +
                      uc.scope + ' scope and not to this one. ' +
                      (uc.scope === 'process'
                        ? 'It is under the process Intermediate, because the ' +
                          'sockets it certifies are shared by every realm.'
                        : 'It is under a realm\'s Intermediate.')] },
                           'STS-PKI-0035');
  }
  let made;
  try {
    made = await issueCaTier({
      tier: 'issuing', profile: 'issuing-ca', label: uc.label + ' CA',
      useCase: uc.id, scope: id,
      cn: (row.organisation || DEFAULT_ORGANISATION) + ' ' + uc.cn + ' (' +
          (scopeKindOf(id) === 'process' ? 'Process' : (id || 'default')) + ')',
      organisation: row.organisation || DEFAULT_ORGANISATION,
      country: row.country || '',
      // **THE ALGORITHM THIS AUTHORITY ALREADY HAD, not the branch's.** A
      // reissue replaces a key and nothing else; taking `row.keyAlg` here
      // would silently turn an EC SPIFFE authority into an RSA one on the
      // first rotation, which is a change of SVID signature algorithm that
      // nobody asked for and nothing would report.
      keyAlg: (row.issuing[uc.id] || {}).keyAlg || row.keyAlg,
      signatureAlg: (row.issuing[uc.id] || {}).signatureAlg ||
                    row.signatureAlg,
      // And the ALTERNATIVE algorithm it already had (#68), for the same
      // reason: null stays classical, a key stays the same family. A tier
      // built before the field existed takes the branch's, then the setting.
      altKeyAlg: (opts && opts.altKeyAlg !== undefined) ? opts.altKeyAlg
        : ((row.issuing[uc.id] || {}).altKeyAlg !== undefined)
        ? row.issuing[uc.id].altKeyAlg : row.altKeyAlg,
      // The same `pathLen` the branch build gives it. Left off here for a day
      // and it is the kind of omission nothing reports: the reissued SPIFFE
      // authority came back at `pathLen: 0`, every SVID went on verifying, and
      // only `NewDownstreamX509CA` broke.
      pathLen: issuingPathLen(uc.id),
      parent: row.intermediate
    });
  } catch (e) {
    log.error(errorCodes.tag('STS-PKI-0036') + 'pki: the ' + uc.label + ' ' +
        'Issuing CA could not be re-issued: ' +
              e.message);
    log.debug("Leaving reissueUseCase().");
    return errorCodes.mark({ ok: false,
             errors: ['That Issuing CA could not be re-issued: ' + e.message] },
                           'STS-PKI-0036');
  }
  // WHAT MAY BE RE-MINTED IS DECIDED FIRST (2026-11-16), before the line
  // below puts every leaf on the list as `superseded`: after it, a
  // certificate a person revoked and one that was merely replaced look alike.
  // `reMintable()`'s header argues why a revoked or expired one is left.
  const chosen = reMintable(id, uc.id);
  // THE OLD AUTHORITY IS SUPERSEDED, at the Intermediate that signed it — and
  // so is everything it had issued, at the old authority itself. Both are
  // done BEFORE the new one is stored, because `supersede()` reads the row and
  // the old certificates are what is being listed. A leaf already revoked
  // keeps its entry: `revoke()` is idempotent and the earlier entry wins.
  supersede(id, 'intermediate', row.issuing[uc.id],
            'replaced by a reissue of the ' + uc.label + ' Issuing CA');
  certificatesFor(id, uc.id).forEach(function (one) {
    supersede(id, uc.id, one,
              'its issuing authority was reissued, so this certificate ' +
              'chains to an authority that no longer exists');
  });
  const fresh = rawRowFor(id);
  fresh.issuing = Object.assign({}, fresh.issuing || {});
  fresh.issuing[uc.id] = made;
  saveRow(id, fresh);
  const again = await recertifyUseCase(id, uc.id, { chosen: chosen });
  log.info('pki: the ' + uc.label + ' Issuing CA in "' + (id || 'default') +
           '" was re-issued with a new key pair, and ' + again.recertified +
           ' certificate(s) under it were re-minted from it.');
  log.debug('Leaving reissueUseCase().');
  return { ok: true, recertified: again.recertified,
           ca: describeTier(made) };
}

// ---------------------------------------------------------------------------
// AN AUTHORITY THIS SERVICE DID NOT GENERATE.
//
// `useCaseId` of `root` replaces the service Root; anything else replaces one
// scope's Issuing CA. **Both are checked before anything is stored**: a CA
// whose certificate and key do not go together is a hierarchy that builds
// perfectly and issues certificates nothing can verify, and the failure would
// arrive at somebody else's relying party.
// ---------------------------------------------------------------------------
/**
 * Imports an authority this service did not generate: the service Root, or
 * one scope's Issuing CA.
 *
 * The certificate and key are checked to belong together before anything
 * is stored.
 * @param scopeId - a realm id or `PROCESS_SCOPE`
 * @param useCaseId - 'root' for the service Root, otherwise the use case
 * @param material - `{ certificatePem, privateKeyPem }`
 * @returns a promise of `{ ok: true, imported, ... }` or
 *   `{ ok: false, errors }`
 */
async function importCa(scopeId, useCaseId, material) {
  log.debug('Entering importCa(). scope=' + scopeId + ' use=' + useCaseId);
  // The Root is every realm's anchor, so it is replaced for the service and
  // not for a realm (#3269), whoever asks.
  if (useCaseId === 'root' && !isServiceOrDefault(scopeId)) {
    log.debug("Leaving importCa(). The Root, for a realm.");
    return errorCodes.mark({ ok: false,
             errors: ['The service Root is imported for the whole service: ' +
                      'ask for it in the default realm, or with the scope ' +
                      SERVICE_SCOPE + '.'] }, 'STS-PKI-0342');
  }
  const certificatePem = tidyPem((material || {}).certificatePem);
  const privateKeyPem = tidyPem((material || {}).privateKeyPem);
  if (!certificatePem || !privateKeyPem) {
    log.debug("Leaving importCa().");
    return errorCodes.mark({ ok: false,
             errors: ['Both the certificate and its private key are needed. ' +
                      'A certificate without its key is a trust anchor ' +
                      'rather than an authority — this service cannot issue ' +
                      'from it.'] }, 'STS-PKI-0037');
  }
  let cert;
  try {
    cert = stsCrypto.parseCertificate(certificatePem);
  } catch (e) {
    log.debug("Leaving importCa().");
    return errorCodes.mark({ ok: false,
             errors: ['That certificate could not be read: ' + e.message] },
                           'STS-PKI-0038');
  }
  let key;
  try {
    key = stsCrypto.privateKeyFrom(privateKeyPem);
  } catch (e) {
    log.debug("Leaving importCa().");
    return errorCodes.mark({ ok: false,
             errors: ['That private key could not be read: ' + e.message] },
                           'STS-PKI-0039');
  }
  // **THE PAIR HAS TO MATCH, AND THIS IS THE CHECK THAT MATTERS.** node
  // answers it directly, and without it an authority whose key belongs to a
  // different certificate would be stored, would issue, and would produce
  // certificates whose signature verifies against nothing.
  if (!stsCrypto.certificateHoldsPrivateKey(cert, key)) {
    log.debug("Leaving importCa().");
    return errorCodes.mark({ ok: false,
             errors: ['That private key does not belong to that certificate. ' +
                      'An authority whose key and certificate do not go ' +
                      'together issues certificates that verify nowhere, and ' +
                      'the failure arrives at somebody else\'s relying party.'] }, 'STS-PKI-0040');
  }
  if (!cert.ca) {
    log.debug("Leaving importCa().");
    return errorCodes.mark({ ok: false,
             errors: ['That certificate is not a CA — its basicConstraints ' +
                      'says cA:FALSE, so nothing it signs will be accepted ' +
                      'by a path validator. A leaf cannot be an issuing ' +
                      'authority.'] }, 'STS-PKI-0041');
  }
  // UNDER PARANOID PKI MODE (#1360): cA, keyCertSign, validity and pathLen, and
  // an Issuing CA chains to the service Root. Off, as before: a CA whose key
  // matches. Lazily: the door requires this module.
  const importedInForce = require('./certificate_trust')
    .assess('ca-import', {
      leaf: certificatePem, pinned: useCaseId === 'root',
      chain: useCaseId === 'root' ? [] :
        ((rawChainFor(scopeId) || {}).tiers || []).map(function (tier) {
          return tier.certificatePem;
        }).filter(Boolean)
    }, { realmId: realms.get(scopeId) ? scopeId : realms.DEFAULT_ID,
         variant: useCaseId === 'root' ? 'root' : undefined });
  const imported = await importedInForce;
  if (!imported.ok) {
    log.debug("Leaving importCa(). Paranoid: " + imported.code);
    return errorCodes.mark({ ok: false, errors: ['That authority is refused: ' +
             imported.why] }, imported.code);
  }
  const desc = await stsCrypto.keyMaterialDescribePublicPem(
    stsCrypto.exportSpkiPem(cert.publicKey));
  const record = {
    tier: useCaseId === 'root' ? 'root' : 'issuing',
    useCase: useCaseId === 'root' ? null : useCaseId,
    label: useCaseId === 'root' ? 'Root CA'
                                : ((useCase(useCaseId) ||
                                    {}).label || useCaseId) + ' ' +
                                    'CA',
    scope: String(scopeId),
    keyAlg: (desc && desc.id) || '',
    signatureAlg: defaultSignatureAlgorithmFor((desc && desc.id) || ''),
    subject: cert.subject.replace(/\n/g, ', '),
    serialHex: cert.serialNumber,
    notBefore: new Date(cert.validFrom).toISOString(),
    notAfter: new Date(cert.validTo).toISOString(),
    certificatePem: certificatePem,
    privateKeyPem: privateKeyPem,
    publicKeyPem: stsCrypto.exportSpkiPem(cert.publicKey),
    thumbprint: thumbprintOf(certificatePem),
    imported: true,
    createdAt: Date.now()
  };
  if (useCaseId === 'root') {
    const row = serviceRow() || {};
    keystore.attachPki(SERVICE_SCOPE, Object.assign({}, row, {
      version: 2, scope: SERVICE_SCOPE, root: record,
      organisation: row.organisation || DEFAULT_ORGANISATION,
      keyAlg: record.keyAlg, signatureAlg: record.signatureAlg,
      createdAt: Date.now()
    }));
    log.warn('pki: THE SERVICE ROOT WAS REPLACED BY AN IMPORTED CA — ' +
             record.subject + '. Every branch must be rebuilt under it or ' +
             'the tree does not chain to its own anchor.');
    log.debug("Leaving importCa().");
    return { ok: true, imported: describeTier(record),
             why: 'That CA is now this service\'s Root. **EVERY BRANCH MUST ' +
                  'BE REBUILT UNDER IT** — the Intermediates still hanging ' +
                  'from the old Root chain to nothing, and until they are ' +
                  'rebuilt every path check in this service fails. Press ' +
                  'Rebuild on each scope below.' };
  }
  const uc = useCase(useCaseId);
  if (!uc) {
    log.debug("Leaving importCa().");
    return errorCodes.mark({ ok: false,
             errors: ['"' + useCaseId + '" is not a use case, and `root` is ' +
                      'the only other thing that can be imported. The use ' +
                      'cases are ' + USE_CASE_IDS.join(', ') + '.'] },
                           'STS-PKI-0022');
  }
  const row = rawRowFor(scopeId);
  if (!row || !row.intermediate) {
    log.debug("Leaving importCa().");
    return errorCodes.mark({ ok: false,
             errors: ['That scope has no branch yet. Build it first — an ' +
                      'Issuing CA is imported INTO a branch.'] },
                           'STS-PKI-0034');
  }
  // -------------------------------------------------------------------------
  // **THE AUTHORITY BEING REPLACED IS SUPERSEDED (2026-11-16)**, at its
  // Intermediate, as a reissue's is. It was left VALID: still chaining to the
  // Intermediate and the Root, still vouching for every leaf it had signed —
  // a revoked one included — while its CRL address and its OCSP responder
  // came to answer for the imported authority instead (`unauthorized` about
  // anything the old one signed). A certificate somebody revoked under it was
  // then good to every relying party that could not ask any more. With the
  // old authority on its Intermediate's list, every leaf it signed chains to
  // a revoked authority, which is the one claim still published about it.
  //
  // Only the AUTHORITY goes on a list, so the leaves' own entries still tell
  // a revoked one from a good one, and `recertifyUseCase()` asks them itself.
  // Re-importing the authority already held is the same certificate and
  // supersedes nothing.
  // -------------------------------------------------------------------------
  const replaced = (row.issuing || {})[uc.id] || null;
  if (replaced && normalSerialsDiffer(replaced.serialHex, record.serialHex)) {
    supersede(scopeId, 'intermediate', replaced,
              'replaced by an imported ' + uc.label + ' Issuing CA');
  }
  const fresh = rawRowFor(scopeId) || row;
  fresh.issuing = Object.assign({}, fresh.issuing || {});
  fresh.issuing[uc.id] = record;
  saveRow(scopeId, fresh);
  const again = await recertifyUseCase(scopeId, uc.id);
  log.warn('pki: the ' + uc.label + ' Issuing CA in "' +
           (String(scopeId) || 'default') + '" was REPLACED BY AN IMPORTED ' +
           'CA — ' + record.subject + '. ' + again.recertified +
           ' certificate(s) were re-minted from it.');
  log.debug('Leaving importCa(). Imported.');
  return { ok: true, imported: describeTier(record),
           why: 'That CA is now the ' + uc.label + ' authority for this ' +
                'scope, and ' + again.recertified + ' certificate(s) were ' +
                're-minted from it. **IT IS NOT UNDER THIS SERVICE\'S ROOT** ' +
                'unless you issued it from one — so what it signs chains to ' +
                'YOUR anchor, which is the point of importing one, and this ' +
                'service\'s own Root no longer covers those certificates.' };
}

// ---------------------------------------------------------------------------
// A LEAF KEY PAIR AN OPERATOR SUPPLIED, used instead of the one this service
// would have generated.
//
// **THE CERTIFICATE IS OPTIONAL AND THAT IS THE INTERESTING HALF.** With one,
// the pair is used exactly as it was handed over — key and certificate
// together, chaining wherever the operator's own authority chains. Without
// one, this service ISSUES a certificate over the supplied public key from the
// use case's Issuing CA, which is what somebody who wants their own key under
// this service's Root is asking for.
// ---------------------------------------------------------------------------
/**
 * Pins a leaf key pair an operator supplied into a slot, in place of the
 * one this service would generate.
 *
 * With `pki.pinnedSigners` on in the realm, a `jose` or `xml` pin becomes a
 * real signer with a publication lead. Without a certificate, one is issued
 * over the key from the use case's Issuing CA.
 * @param scopeId - a realm id or `PROCESS_SCOPE`
 * @param useCaseId - the use case
 * @param slot - the slot, an algorithm
 * @param material - `{ privateKeyPem, certificatePem, chainPem }`, the
 *   certificate optional
 * @param options - `nowMs`, for a pinned signer
 * @returns a promise of `{ ok: true, why, ... }` or `{ ok: false, errors }`
 */
async function pinKeyPair(scopeId, useCaseId, slot, material, options) {
  log.debug('Entering pinKeyPair(). scope=' + scopeId + ' use=' + useCaseId +
            ' slot=' + slot);
  const uc = useCase(useCaseId);
  if (!uc) {
    log.debug("Leaving pinKeyPair().");
    return errorCodes.mark({ ok: false,
             errors: ['"' + useCaseId + '" is not a use case. They are ' +
                      USE_CASE_IDS.join(', ') + '.'] }, 'STS-PKI-0022');
  }
  if (!slot) {
    log.debug("Leaving pinKeyPair().");
    return errorCodes.mark({ ok: false,
             errors: ['Name the slot this key pair is for — the algorithm, ' +
                      'as it appears in the certified list (RS256, ' +
                      'ES256:P-256 and so on).'] }, 'STS-PKI-0042');
  }
  // **A REAL SIGNER WHERE THE REALM ASKED FOR ONE (2026-09-27, #263).** With
  // `pki.pinnedSigners` on in the scope's realm, a pin into a `jose` or `xml`
  // slot is a signing key and goes to `pinSigner()`, which never touches the
  // plain slot — the generated key keeps its certificate and goes on being
  // published, so what it signed goes on verifying. Everything below this is
  // the behaviour with the setting off, unchanged.
  if (PINNED_SIGNER_USE_CASES.indexOf(uc.id) >= 0 &&
      pinnedSignersOn(scopeId)) {
    log.debug("Leaving pinKeyPair(). A pinned signer.");
    return pinSigner(scopeId, uc, String(slot), material, options);
  }
  // **A SLOT THAT CERTIFIES A KEY THIS REALM SIGNS WITH IS REFUSED (#245).**
  // Nothing here signs with a pinned key — `pinnedKeyFor()` has no reader in
  // the service — so a pin in such a slot changed no signature. What it DID
  // change was the published set: the plain slot holds the CURRENT key's
  // certificate (`certify()`'s `kid`), a pin replaced it with a record over
  // another key and no kid, and the JWKS `x5c` and the SAML metadata of that
  // key lost their certificate until the next re-certification put it back
  // — a change to what relying parties pin, made silently and announced by
  // no signing-key-rotated. A slot nothing signs from is still pinnable.
  const occupied = certificateFor(scopeId, uc.id, slot);
  if (occupied && occupied.kid && !occupied.pinned) {
    log.debug("Leaving pinKeyPair(). The slot certifies a live key.");
    return errorCodes.mark({ ok: false,
             errors: ['The ' + uc.label + ' slot "' + slot + '" certifies ' +
                      'the key this realm signs with (kid ' + occupied.kid +
                      '). With pki.pinnedSigners off in this realm a pinned ' +
                      'key pair is not used to sign, so pinning it here ' +
                      'would only take that key\'s certificate out of the ' +
                      'published keys. Rotate the key on /admin/keys ' +
                      'instead, or turn pki.pinnedSigners on to sign with ' +
                      'a key of your own.'] }, 'STS-PKI-0206');
  }
  const privateKeyPem = tidyPem((material || {}).privateKeyPem);
  if (!privateKeyPem) {
    log.debug("Leaving pinKeyPair().");
    return errorCodes.mark({ ok: false, errors: ['A private key is needed.'] },
                           'STS-PKI-0043');
  }
  let key;
  let publicKeyPem;
  try {
    key = stsCrypto.privateKeyFrom(privateKeyPem);
    publicKeyPem = stsCrypto.exportSpkiPem(stsCrypto.publicKeyOf(key));
  } catch (e) {
    log.debug("Leaving pinKeyPair().");
    return errorCodes.mark({ ok: false,
             errors: ['That private key could not be read: ' + e.message] },
                           'STS-PKI-0039');
  }
  const certificatePem = tidyPem((material || {}).certificatePem);
  if (certificatePem) {
    let cert;
    try {
      cert = stsCrypto.parseCertificate(certificatePem);
    } catch (e) {
      log.debug("Leaving pinKeyPair().");
      return errorCodes.mark({ ok: false,
               errors: ['That certificate could not be read: ' + e.message] },
                             'STS-PKI-0038');
    }
    if (!stsCrypto.certificateHoldsPrivateKey(cert, key)) {
      log.debug("Leaving pinKeyPair().");
      return errorCodes.mark({ ok: false,
               errors: ['That private key does not belong to that ' +
                        'certificate.'] }, 'STS-PKI-0040');
    }
    // A pinned leaf's own fields, under paranoid PKI mode (#1360): a write is
    // not a use, so no path and no revocation, and that leaf's owner is the
    // operator whose choice it is to chain it.
    const pinTrust = require('./certificate_trust');
    if (pinTrust.applies('ca-import', realms.get(scopeId) ? scopeId :
                                      realms.DEFAULT_ID)) {
      const field = stsCrypto.certificateFieldProblem(cert, {
        role: 'leaf', mayBeCa: cert.subject === cert.issuer,
        keyUsage: ['digitalSignature'] });
      if (field) {
        log.debug("Leaving pinKeyPair(). Paranoid: " + field.code);
        return errorCodes.mark({ ok: false, errors: ['That certificate is ' +
                 'refused: ' + field.why] }, field.code);
      }
    }
    const row = rawRowFor(scopeId) || {};
    row.certs = Object.assign({}, row.certs || {});
    row.certs[slotKey(uc.id, slot)] = {
      slot: String(slot), useCase: uc.id, scope: String(scopeId),
      label: 'your ' + slot + ' key', alg: String(slot).split(':')[0],
      keyAlg: '', signatureAlg: '',
      subject: cert.subject.replace(/\n/g, ', '),
      serialHex: cert.serialNumber,
      notBefore: new Date(cert.validFrom).toISOString(),
      notAfter: new Date(cert.validTo).toISOString(),
      certificatePem: certificatePem,
      chainPem: [],
      thumbprint: thumbprintOf(certificatePem),
      pinned: true,
      privateKeyPem: privateKeyPem,
      publicKeyPem: publicKeyPem,
      createdAt: Date.now()
    };
    saveRow(scopeId, row);
    log.warn('pki: a key pair supplied by an operator is now the ' + uc.label +
             ' key for "' + slot + '" in "' + (String(scopeId) || 'default') +
             '", with a certificate they supplied too. It does NOT chain to ' +
             'this service\'s Root.');
    log.debug('Leaving pinKeyPair(). Pinned with a certificate.');
    return { ok: true,
             why: 'That key pair and its certificate are now what this ' +
                  'service uses for ' + uc.label + ' / ' + slot + '. **IT ' +
                  'DOES NOT CHAIN TO THIS SERVICE\'S ROOT** — it chains ' +
                  'wherever the certificate you supplied chains, which is ' +
                  'what supplying one means.' };
  }
  // No certificate: issue one over the supplied key from this scope's own
  // authority, which is what somebody who wants THEIR key under THIS service's
  // Root is asking for.
  const made = await certify(scopeId, uc.id, {
    slot: String(slot), alg: String(slot).split(':')[0],
    label: 'your ' + slot + ' key',
    commonName: uc.label + ' (' + slot + ', supplied key)',
    publicKeyPem: publicKeyPem,
    pinned: true, privateKeyPem: privateKeyPem, publicKeyPemStored: publicKeyPem
  });
  if (!made.ok) {
    log.debug('Leaving pinKeyPair(). The certification failed.');
    return made;
  }
  log.warn('pki: a key pair supplied by an operator is now the ' + uc.label +
           ' key for "' + slot + '" in "' + (String(scopeId) || 'default') +
           '", certified under this service\'s own ' + uc.label +
           ' Issuing CA.');
  log.debug('Leaving pinKeyPair(). Pinned and certified.');
  return { ok: true,
           why: 'That key pair is now what this service uses for ' + uc.label +
                ' / ' + slot + ', and it was CERTIFIED under this scope\'s ' +
                uc.label + ' Issuing CA — so it chains to this service\'s ' +
                'Root exactly as a key this service generated would.' };
}

// ===========================================================================
// A PINNED KEY PAIR AS A REAL SIGNER (2026-09-27, #263).
//
// Until this, nothing signed with a pinned key: `pinnedKeyFor()` had no
// reader, and #245 refused the one harmful case (a pin that replaced the
// published certificate of the key the realm signs with, STS-PKI-0206).
// rcbj's decision: make it a signer, OFF by default (`pki.pinnedSigners`,
// per realm), so a new installation still signs with the keys it generates
// and needs no step.
//
// **THE RECORD IS A GENERATION SLOT OF ITS OWN, NEVER THE PLAIN SLOT.** A
// pinned signer lives at `slotKey(useCase, slot, kid)` — `jose:ES256:P-256@
// sts-pinned-…` — beside the generated key's plain slot, which it never
// touches. So the generated key keeps its certificate and stays PUBLISHED
// while the pin signs: every token it signed before the pin verifies, and an
// unpin makes it the signer again at once with nothing new to publish. The
// slot is the `certs` map's, so the cluster merge takes it per slot like any
// other certificate (`pki_merge.js`), and it is sealed with the row under
// the key-encryption key wherever that outlives the process — the private key
// included, which is the one custody question a pin raises (`keystore.js`,
// `writePki()`). Every node reads it from the shared store.
//
// **`pinnedSigner` ON THE RECORD CARRIES THE LIFECYCLE**: when it was pinned,
// when it starts signing (`activatesAt`, `pki.pinnedSignerLeadMinutes` after
// the pin — #42's rule that a key is published before it signs), and, once
// unpinned or replaced, `retiredAt` and `retiredUntil` — the grace in which
// it goes on VERIFYING what it signed, after which `signing.retire` drops it
// (`dropRetiredPinnedSigners()`). No rotation job touches it: the operator
// owns its lifecycle, and its certificate's notAfter is its end.
//
// **WITH THE OPERATOR'S CERTIFICATE, THE `x5c` IS THE OPERATOR'S CHAIN**:
// `chainPem` holds what they supplied, leaf first and checked to link, and it
// need not reach this service's Root. `operatorCertificate` marks it, so a
// re-certification never replaces it with one of ours (`recertifyUseCase()`,
// and `pki_merge.js`'s orphanedSlots(), which would otherwise call a chain
// that is not ours an orphan). Without one, the key is certified here, as a
// generated key would be, and is renewed with its Issuing CA.
//
// **AN `xml` PIN IS ALSO THE REALM'S DECRYPTION KEY** (rcbj's extension of
// #263): one key pair, one certificate for both uses, as most identity
// providers publish — not a second slot, because two pins with two leads,
// two graces and two announcements would be two lifecycles for what a
// partner sees as one key. So the SAML 2.0 metadata's use="encryption"
// KeyDescriptor names the pin from the moment it is published (beside the
// generated key during the lead, alone once it signs), every decryption path
// tries it, and the key it displaces goes on DECRYPTING until
// `supersedesUntil` — the pin's activation plus the unit's grace — so
// anything encrypted to the old certificate in flight still opens. The key
// must suit RSA-OAEP key transport: the xml slot is RSA ≥ 2048 already, and
// an operator's certificate whose keyUsage lacks keyEncipherment is
// STS-PKI-0217.
//
// **THE SLOT IS AN ALGORITHM**, and the key must be the one it names
// (STS-PKI-0207): an RSA key of at least 2048 bits for RS256 (every RS* and
// PS* signature), the slot's curve for ES* and EdDSA, and the slot's own
// parameter set for ML-DSA and SLH-DSA — the post-quantum keys `pq_jose.js`
// signs with — and, since #2634, the hybrids ML-DSA-87-ES384 and
// ML-DSA-65-ES384. A signer-group slot (#68), any other composite, and an xml
// slot other than RS256 are refused (STS-PKI-0208): a group key is one half of
// a hybrid certificate. The composites WERE refused whole on the ground that
// their private-key encoding was not the one `pq_jose.js` signs with; since
// #2545 it is — RFC 10073's privateKey octets are the 32-byte ML-DSA seed and
// the traditional key's ECPrivateKey, `pq_jose.generate()`'s own layout — so
// a hybrid's PKCS#8 is read by `pqcX509.decodePkcs8()` and signs as it stands.
// The other composites stay refused because #2632 carries these two only.
// ===========================================================================
/**
 * The use cases whose pins become real signers when `pki.pinnedSigners` is
 * on.
 */
const PINNED_SIGNER_USE_CASES = ['jose', 'xml'];
const PINNED_KID_PREFIX = 'sts-pinned-';
const PINNED_CURVE_SLOTS = {
  'ES256:P-256': { type: 'ec', curve: 'prime256v1', alg: 'ES256',
                   crv: 'P-256' },
  'ES384:P-384': { type: 'ec', curve: 'secp384r1', alg: 'ES384',
                   crv: 'P-384' },
  'ES512:P-521': { type: 'ec', curve: 'secp521r1', alg: 'ES512',
                   crv: 'P-521' },
  'ES256K:secp256k1': { type: 'ec', curve: 'secp256k1', alg: 'ES256K',
                        crv: 'secp256k1' },
  'EdDSA:Ed25519': { type: 'ed25519', alg: 'EdDSA', crv: 'Ed25519' },
  'EdDSA:Ed448': { type: 'ed448', alg: 'EdDSA', crv: 'Ed448' }
};
const PINNED_PQ_SLOTS = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87',
                         'SLH-DSA-SHA2-128s', 'SLH-DSA-SHAKE-128s']
  .concat(algorithmRegistry.compositeJoseNames());
const PINNED_RSA_MIN_BITS = CommonProperties.PINNED_RSA_MIN_BITS;

// Is the setting on in the realm this scope names? Read INSIDE that realm,
// because the console may act on a realm other than the one the request
// arrived in (`SCOPED_ACTIONS`). The process branch signs nothing.
/**
 * Answers whether `pki.pinnedSigners` is on in the realm a scope names,
 * read inside that realm.
 *
 * @param scopeId - a realm id or `PROCESS_SCOPE` (which signs nothing)
 * @returns whether pins in that realm are signers
 */
function pinnedSignersOn(scopeId) {
  log.debug("Entering pinnedSignersOn().");
  if (scopeKindOf(scopeId) === 'process') {
    log.debug("Leaving pinnedSignersOn(). The process branch.");
    return false;
  }
  const realm = realms.get(realmIdOf(scopeId));
  if (!realm) {
    log.debug("Leaving pinnedSignersOn(). No such realm.");
    return false;
  }
  const on = !!realms.run(realm, function () {
    return config.value('pki.pinnedSigners');
  });
  log.debug("Leaving pinnedSignersOn(). " + on);
  return on;
}

// What a slot needs of a pinned key, or a refusal (STS-PKI-0208).
function pinnedSlotSpec(useCaseId, slot) {
  log.debug("Entering pinnedSlotSpec(). " + useCaseId + ':' + slot);
  if (slot === 'RS256') {
    log.debug("Leaving pinnedSlotSpec(). RSA.");
    return { kind: 'rsa', alg: 'RS256', crv: '' };
  }
  if (useCaseId === 'jose' && PINNED_CURVE_SLOTS[slot]) {
    const c = PINNED_CURVE_SLOTS[slot];
    log.debug("Leaving pinnedSlotSpec(). A curve.");
    return { kind: 'curve', alg: c.alg, crv: c.crv, type: c.type,
             curve: c.curve || '' };
  }
  if (useCaseId === 'jose' && PINNED_PQ_SLOTS.indexOf(slot) >= 0) {
    log.debug("Leaving pinnedSlotSpec(). Post-quantum.");
    return { kind: 'pq', alg: slot, crv: '' };
  }
  log.debug("Leaving pinnedSlotSpec(). Not a pinnable signer slot.");
  return errorCodes.mark({ ok: false,
           errors: ['"' + slot + '" is not a ' + useCaseId + ' slot a pinned ' +
                    'key can sign from. ' + (useCaseId === 'xml'
                      ? 'XML is signed with the RS256 slot\'s RSA key.'
                      : 'The slots are RS256, ' +
                        Object.keys(PINNED_CURVE_SLOTS).join(', ') + ', ' +
                        PINNED_PQ_SLOTS.join(', ') + '. A signer-group ' +
                        'slot is one half of a hybrid certificate, so it ' +
                        'cannot be pinned, and nor can a composite JOSE ' +
                        'has no name for.')] },
                         'STS-PKI-0208');
}

// Read the supplied private key as the slot's kind of key. Answers
// `{ ok, publicKeyPem, spkiDer }` or a refusal (STS-PKI-0039 unreadable,
// STS-PKI-0207 the wrong kind).
function readPinnedKey(spec, slot, privateKeyPem) {
  log.debug("Entering readPinnedKey(). " + slot);
  const wrong = function (why) {
    log.debug("Entering wrong().");
    log.debug("Leaving wrong().");
    return errorCodes.mark({ ok: false,
             errors: ['That key cannot sign from the "' + slot + '" slot: ' +
                      why] }, 'STS-PKI-0207');
  };
  if (spec.kind === 'pq') {
    let parsed = null;
    try {
      parsed = stsCrypto.pqcX509DecodePkcs8(pemToDer(privateKeyPem));
    } catch (e) {
      log.debug("Caught in readPinnedKey(): " + ((e && e.message) || e));
      log.debug("Leaving readPinnedKey(). Unreadable post-quantum key.");
      return errorCodes.mark({ ok: false,
               errors: ['That private key could not be read: ' +
                        e.message] }, 'STS-PKI-0039');
    }
    if (!parsed) {
      log.debug("Leaving readPinnedKey(). Not a post-quantum key.");
      return wrong('it is not a post-quantum key, and the slot is ' + slot +
                   '.');
    }
    // An X.509 id is the JOSE name for ML-DSA and SLH-DSA and RFC 10073's id
    // for a composite (`PQ_JOSE_IN_X509`), so the slot is compared in the
    // key's own spelling.
    const wanted = PQ_JOSE_IN_X509[spec.alg]
      ? PQ_JOSE_IN_X509[spec.alg].id
      : spec.alg;
    if (parsed.alg !== wanted) {
      log.debug("Leaving readPinnedKey(). Another parameter set.");
      return wrong('it is a ' + parsed.alg + ' key, and the slot is ' +
                   spec.alg + '.');
    }
    if (!parsed.priv) {
      log.debug("Leaving readPinnedKey(). No seed.");
      return wrong('it carries only the expanded ' + parsed.alg + ' key, ' +
                   'and the signer here takes the 32-byte seed (RFC 9881 ' +
                   'section 6\'s seed or both form).');
    }
    const pub = stsCrypto.pqcX509PublicFromPrivate(parsed.alg, parsed.priv);
    const publicKeyPem = stsCrypto.pqcX509PublicPem(parsed.alg, pub);
    log.debug("Leaving readPinnedKey(). " + parsed.alg + ".");
    return { ok: true, publicKeyPem: publicKeyPem,
             spkiDer: pemToDer(publicKeyPem) };
  }
  let key;
  try {
    key = stsCrypto.privateKeyFrom(privateKeyPem);
  } catch (e) {
    log.debug("Caught in readPinnedKey(): " + ((e && e.message) || e));
    log.debug("Leaving readPinnedKey(). Unreadable.");
    return errorCodes.mark({ ok: false,
             errors: ['That private key could not be read: ' + e.message] },
                           'STS-PKI-0039');
  }
  const type = key.asymmetricKeyType;
  const details = /** @type {any} */ (key.asymmetricKeyDetails || {});
  if (spec.kind === 'rsa') {
    if (type !== 'rsa') {
      log.debug("Leaving readPinnedKey(). Not RSA.");
      return wrong('it is a' + (type === 'ec' ? 'n ' : ' ') + type +
                   ' key, and RS256 signs with an RSA key (rsaEncryption; ' +
                   'an RSA-PSS-only key cannot sign RS256).');
    }
    if (Number(details.modulusLength) < PINNED_RSA_MIN_BITS) {
      log.debug("Leaving readPinnedKey(). Too small.");
      return wrong('it is ' + details.modulusLength + ' bits, and an RSA ' +
                   'signing key here is at least ' + PINNED_RSA_MIN_BITS +
                   ' (RFC 7518 section 3.3).');
    }
  } else if (type !== spec.type ||
             (spec.type === 'ec' && details.namedCurve !== spec.curve)) {
    log.debug("Leaving readPinnedKey(). The wrong curve.");
    return wrong('it is a' + (type === 'ec' ? 'n ' : ' ') + type + ' key' +
                 (details.namedCurve ? ' on ' + details.namedCurve : '') +
                 ', and the slot needs ' + spec.alg + ' on ' + spec.crv +
                 '.');
  }
  const publicKey = stsCrypto.publicKeyOf(key);
  log.debug("Leaving readPinnedKey(). " + type + ".");
  return { ok: true,
           publicKeyPem: String(stsCrypto.exportSpkiPem(publicKey)),
           spkiDer: stsCrypto.exportSpkiDer(publicKey) };
}

// The internal `kid` of a pinned key: derived from its SubjectPublicKeyInfo,
// for `makeStsKeys()`'s reason — a name derived from the key cannot name two
// keys. `keys.kidFormat` applies on the way out, as for every key here
// (`helpers.publishedKidFor()`).
function pinnedKidOf(spkiDer) {
  log.debug("Entering pinnedKidOf().");
  log.debug("Leaving pinnedKidOf().");
  return PINNED_KID_PREFIX +
    stsCrypto.digest('sha256', spkiDer, 'hex').slice(0, 12);
}

// The operator's certificate and chain, checked: the certificate holds the
// key, is valid NOW, and each certificate of the chain issued the one before.
// Answers `{ ok, chainPem, cert }` or a refusal.
function checkOperatorCertificate(certificatePem, chainText, spkiDer, nowMs) {
  log.debug("Entering checkOperatorCertificate().");
  let cert;
  try {
    cert = stsCrypto.parseCertificate(certificatePem);
  } catch (e) {
    log.debug("Caught in checkOperatorCertificate(): " +
              ((e && e.message) || e));
    log.debug("Leaving checkOperatorCertificate(). Unreadable.");
    return errorCodes.mark({ ok: false,
             errors: ['That certificate could not be read: ' + e.message] },
                           'STS-PKI-0038');
  }
  let held = null;
  try {
    held = certificateSpkiDer(certificatePem);
  } catch (e) {
    log.debug("Caught in checkOperatorCertificate(): " +
              ((e && e.message) || e));
    held = null;
  }
  if (!held || !Buffer.from(held).equals(Buffer.from(spkiDer))) {
    log.debug("Leaving checkOperatorCertificate(). Another key.");
    return errorCodes.mark({ ok: false,
             errors: ['That private key does not belong to that ' +
                      'certificate.'] }, 'STS-PKI-0040');
  }
  const from = new Date(cert.validFrom).getTime();
  const to = new Date(cert.validTo).getTime();
  if (!(from <= nowMs && nowMs < to)) {
    log.debug("Leaving checkOperatorCertificate(). Not valid now.");
    return errorCodes.mark({ ok: false,
             errors: ['That certificate is valid from ' + cert.validFrom +
                      ' to ' + cert.validTo + ', so it is not valid now, ' +
                      'and a relying party would refuse everything it ' +
                      'signed.'] }, 'STS-PKI-0210');
  }
  const pems = String(chainText || '')
    .match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) ||
    [];
  const chain = [];
  let below = cert;
  for (let i = 0; i < pems.length; i++) {
    let one;
    try {
      one = stsCrypto.parseCertificate(pems[i]);
    } catch (e) {
      log.debug("Caught in checkOperatorCertificate(): " +
                ((e && e.message) || e));
      log.debug("Leaving checkOperatorCertificate(). Unreadable chain.");
      return errorCodes.mark({ ok: false,
               errors: ['Certificate ' + (i + 1) + ' of the chain could not ' +
                        'be read: ' + e.message] }, 'STS-PKI-0209');
    }
    let signed = false;
    try {
      signed = below.checkIssued(one) &&
               stsCrypto.certificateSignedWith(below, one.publicKey);
    } catch (e) {
      // A post-quantum issuer node cannot read: the names must still link.
      log.debug("Caught in checkOperatorCertificate(): " +
                ((e && e.message) || e));
      signed = below.checkIssued(one);
    }
    if (!signed) {
      log.debug("Leaving checkOperatorCertificate(). A broken link.");
      return errorCodes.mark({ ok: false,
               errors: ['Certificate ' + (i + 1) + ' of the chain (' +
                        one.subject.replace(/\n/g, ', ') + ') did not ' +
                        'issue the certificate before it (' +
                        below.subject.replace(/\n/g, ', ') + '). The chain ' +
                        'is published leaf first as the key\'s x5c, so it ' +
                        'has to link.'] }, 'STS-PKI-0209');
    }
    chain.push(tidyPem(pems[i]));
    below = one;
  }
  log.debug("Leaving checkOperatorCertificate(). " + chain.length +
            " chain certificate(s).");
  return { ok: true, cert: cert, chainPem: chain };
}

// Every pinned-signer record of a scope, with its storage key. Internal.
function pinnedSignerRecords(scopeId) {
  log.debug("Entering pinnedSignerRecords().");
  const row = rawRowFor(scopeId);
  const certs = (row && row.certs) || {};
  const out = Object.keys(certs).filter(function (key) {
    return !!(certs[key] && certs[key].pinned && certs[key].pinnedSigner &&
              certs[key].kid);
  }).map(function (key) {
    return { key: key, record: certs[key] };
  });
  log.debug("Leaving pinnedSignerRecords(). " + out.length + ".");
  return out;
}

// A pinned signer's role at `nowMs`: `pending` (published, not yet signing),
// `active`, or `retired` (verifying through its grace).
function pinnedRoleOf(meta, nowMs) {
  log.debug("Entering pinnedRoleOf().");
  if (Number(meta.retiredAt) > 0) {
    log.debug("Leaving pinnedRoleOf(). Retired.");
    return 'retired';
  }
  log.debug("Leaving pinnedRoleOf().");
  return Number(meta.activatesAt) > nowMs ? 'pending' : 'active';
}

// ---------------------------------------------------------------------------
// THE PINNED SIGNERS OF A SCOPE, as views with NO private key: every one still
// published — pending, active, and retired within its grace — for the JWKS,
// the metadata, the verifiers and the console. `nowMs` is for tests.
// ---------------------------------------------------------------------------
/**
 * Lists a scope's pinned signers still published (pending, active, and
 * retired within their grace), as views with no private key.
 *
 * @param scopeId - a realm id
 * @param nowMs - the time to judge by, for tests
 * @returns the views
 */
function pinnedSignersFor(scopeId, nowMs) {
  log.debug("Entering pinnedSignersFor().");
  const now = Number(nowMs) || Date.now();
  const out = [];
  pinnedSignerRecords(realmIdOf(scopeId)).forEach(function (one) {
    const r = one.record;
    const meta = r.pinnedSigner;
    const role = pinnedRoleOf(meta, now);
    if (role === 'retired' && Number(meta.retiredUntil) <= now) {
      return;
    }
    const notAfterMs = new Date(r.notAfter).getTime();
    out.push({
      useCase: r.useCase, slot: r.slot, unit: r.useCase + ':' + r.slot,
      kid: r.kid, alg: meta.alg, crv: meta.crv || '', kind: meta.kind,
      role: role,
      pinnedAt: new Date(Number(meta.pinnedAt) || 0).toISOString(),
      activatesAt: new Date(Number(meta.activatesAt) || 0).toISOString(),
      retiredAt: Number(meta.retiredAt) > 0
        ? new Date(Number(meta.retiredAt)).toISOString() : '',
      retiredUntil: Number(meta.retiredUntil) > 0
        ? new Date(Number(meta.retiredUntil)).toISOString() : '',
      operatorCertificate: !!meta.operatorCertificate,
      supersedesUntil: Number(meta.supersedesUntil) > 0
        ? new Date(Number(meta.supersedesUntil)).toISOString() : '',
      subject: r.subject, serialHex: r.serialHex, notAfter: r.notAfter,
      expired: notAfterMs <= now,
      daysLeft: Math.floor((notAfterMs - now) / 86400000),
      thumbprint: r.thumbprint,
      certificatePem: r.certificatePem,
      chainPem: (r.chainPem || []).slice(),
      publicKeyPem: r.publicKeyPem,
      publicJwk: pinnedPublicJwk(meta, r.kid, r.publicKeyPem)
    });
  });
  log.debug("Leaving pinnedSignersFor(). " + out.length + ".");
  return out;
}

// ---------------------------------------------------------------------------
// THE PINS A WRITE OF `pki.pinnedSigners=false` WOULD SILENTLY DEMOTE (#263,
// the coordinator's follow-up). Turning the setting off while a realm holds a
// live or pending pin would make the generated key sign again with no
// `signing-key-rotated`, which is a change of signer nobody announced — so
// every door that can turn it off REFUSES instead (`config.js`'s
// `modeWriteProblem()`, STS-PKI-0215), and asks this. `realmId` is the realm
// the write lands in; `processWide` is a write to the service as a whole,
// which reaches the default realm and every realm that does not set the
// setting itself. Only a realm where the setting is ON now counts: writing
// "off" where it is already off changes no signer. Answers
// `[{ realm, unit, kid, role }]`.
// ---------------------------------------------------------------------------
/**
 * Lists the live or pending pins a write of `pki.pinnedSigners=false`
 * would silently demote, so the doors that could write it refuse instead.
 *
 * @param realmId - the realm the write lands in
 * @param processWide - whether the write is to the service as a whole
 * @returns `[{ realm, unit, kid, role }]`
 */
function pinsBlockingSignersOff(realmId, processWide) {
  log.debug("Entering pinsBlockingSignersOff(). realm=" + realmId);
  const ids = [];
  if (processWide) {
    realms.list().forEach(function (realm) {
      const own = Object.prototype.hasOwnProperty.call(realm.overrides || {},
                                                       'pki.pinnedSigners');
      if (realm.id === realms.DEFAULT_ID || !own) {
        ids.push(realm.id === realms.DEFAULT_ID ? '' : realm.id);
      }
    });
  } else {
    ids.push(realmId === realms.DEFAULT_ID ? '' : String(realmId || ''));
  }
  const out = [];
  ids.forEach(function (id) {
    if (!pinnedSignersOn(id)) {
      return;
    }
    pinnedSignersFor(id).filter(function (one) {
      return one.role !== 'retired';
    }).forEach(function (one) {
      out.push({ realm: id || realms.DEFAULT_ID, unit: one.unit,
                 kid: one.kid, role: one.role });
    });
  });
  log.debug("Leaving pinsBlockingSignersOff(). " + out.length + ".");
  return out;
}

// AT START, a write cannot be refused: `pki.pinnedSigners` may arrive off from
// the environment or the appconfig file over a store that holds pins. The
// realm then signs with its generated keys — pinnedSignersOn() says no — and
// this says so once per realm, with a code, so the change of signer is at
// least on the record (STS-PKI-0216). The pins are left where they are: an
// operator turning the setting back on gets them back.
/**
 * Logs, once per realm at start, the pins left unused because
 * `pki.pinnedSigners` arrived off (STS-PKI-0216).
 *
 * @param realmIds - the realms to check
 * @returns how many realms were reported
 */
function reportPinsWithSignersOff(realmIds) {
  log.debug("Entering reportPinsWithSignersOff().");
  let said = 0;
  (realmIds || []).forEach(function (raw) {
    const id = String(raw || '');
    if (scopeKindOf(id) === 'process' || !realms.get(realmIdOf(id)) ||
        pinnedSignersOn(id)) {
      return;
    }
    const held = pinnedSignersFor(id).filter(function (one) {
      return one.role !== 'retired';
    });
    if (!held.length) {
      return;
    }
    said += 1;
    log.warn(errorCodes.tag('STS-PKI-0216') + 'pki: the "' +
             (id || 'default') + '" realm holds ' + held.length +
             ' pinned signing key(s) (' + held.map(function (one) {
               return one.unit + ' ' + one.kid;
             }).join(', ') + ') but pki.pinnedSigners is OFF there at this ' +
             'start (the environment, the appconfig file or a stored ' +
             'override), so it signs with its GENERATED keys, and no ' +
             'signing-key-rotated was sent. Turn pki.pinnedSigners on to sign ' +
             'with them again, or unpin them on /admin/pki.');
  });
  log.debug("Leaving reportPinsWithSignersOff(). " + said + " realm(s).");
  return said;
}

// A pinned key's public JWK, `kid` and `use` set: an AKP JWK (RFC 9964) for a
// post-quantum key, node's export for the rest. RSA carries no `alg`, for
// the reason the generated RSA key's JWKS entry has none — it signs every
// RS* and PS* algorithm.
function pinnedPublicJwk(meta, kid, publicKeyPem) {
  log.debug("Entering pinnedPublicJwk(). " + kid);
  try {
    if (meta.kind === 'pq') {
      const spki = stsCrypto.pqcX509DecodeSpki(pemToDer(publicKeyPem));
      log.debug("Leaving pinnedPublicJwk(). AKP.");
      return { kty: 'AKP', alg: meta.alg, use: 'sig', kid: kid,
               pub: Buffer.from(spki.pub).toString('base64url') };
    }
    const jwk = /** @type {any} */ (stsCrypto.exportJwk(
      stsCrypto.publicKeyOf(publicKeyPem)));
    jwk.kid = kid;
    jwk.use = 'sig';
    if (meta.kind !== 'rsa') {
      jwk.alg = meta.alg;
    }
    log.debug("Leaving pinnedPublicJwk().");
    return jwk;
  } catch (e) {
    log.debug("Caught in pinnedPublicJwk(): " + ((e && e.message) || e));
    log.debug("Leaving pinnedPublicJwk(). Unreadable.");
    return null;
  }
}

// The pinned signer that SIGNS for a slot now, or null: on only where the
// realm's setting is, and only once its publication lead has passed.
/**
 * Answers the pinned signer that signs for a slot now: only where the
 * realm's setting is on and its publication lead has passed.
 *
 * @param scopeId - a realm id
 * @param useCaseId - the use case
 * @param slot - the slot, an algorithm
 * @param nowMs - the time to judge by
 * @returns the pinned signer's view, or null
 */
function activePinnedSigner(scopeId, useCaseId, slot, nowMs) {
  log.debug("Entering activePinnedSigner(). " + useCaseId + ':' + slot);
  if (!pinnedSignersOn(scopeId)) {
    log.debug("Leaving activePinnedSigner(). Off in this realm.");
    return null;
  }
  const found = pinnedSignersFor(scopeId, nowMs).filter(function (one) {
    return one.useCase === useCaseId && one.slot === String(slot) &&
           one.role === 'active';
  })[0] || null;
  log.debug("Leaving activePinnedSigner(). " + (found ? found.kid : 'None.'));
  return found;
}

// The SIGNING half of a pinned signer, leased from the row each time it is
// asked for rather than cached here: a KeyObject for a classical key, and the
// seed or raw secret `pq_jose.js` signs with for a post-quantum one. The row
// holds the key sealed, and `keystore.leaseTierKey()` opens it for the
// signature, keeping it `keys.caKeyIdleS` as it keeps a CA's; a copy held
// here would outlive that. Null where the record has no key or it will not
// parse.
/**
 * Reads the signing half of a pinned signer from the row, each time.
 *
 * @param scopeId - a realm id
 * @param useCaseId - the use case
 * @param slot - the slot, an algorithm
 * @param kid - the pinned key's kid
 * @returns a KeyObject for a classical key, the seed or secret for a
 *   post-quantum one, or null where there is no key or it will not parse
 */
function pinnedSigningKey(scopeId, useCaseId, slot, kid) {
  log.debug("Entering pinnedSigningKey(). " + useCaseId + ':' + slot);
  const found = certificateFor(realmIdOf(scopeId), useCaseId, slot, kid);
  if (!found || !found.pinned || !found.pinnedSigner ||
      !keystore.tierKeyPresent(found, 'privateKeyPem')) {
    log.debug("Leaving pinnedSigningKey(). None.");
    return null;
  }
  let lease = null;
  try {
    lease = keystore.leaseTierKey(found, 'privateKeyPem');
    if (found.pinnedSigner.kind === 'pq') {
      // `decodePkcs8()` answers a copy of the seed, so the leased DER can be
      // zeroed below.
      const parsed = stsCrypto.pqcX509DecodePkcs8(
        lease.form === 'bytes' ? lease.key : pemToDer(lease.key));
      log.debug("Leaving pinnedSigningKey(). Post-quantum.");
      return parsed && parsed.priv ? parsed.priv : null;
    }
    log.debug("Leaving pinnedSigningKey(). Classical.");
    // A KeyObject as it was leased. A classical key held as bytes (under a
    // label `CA_DER_TYPES` does not name) is parsed from its PEM.
    return stsCrypto.privateKeyFrom(lease.form === 'bytes'
      ? found.privateKeyPem : lease.key);
  } catch (e) {
    log.error(errorCodes.tag('STS-PKI-0214') + 'pki: the pinned ' +
              useCaseId + ' key ' + kid + ' for "' + slot + '" could not be ' +
              'read: ' + e.message);
    log.debug("Leaving pinnedSigningKey(). Unreadable.");
    return null;
  } finally {
    if (lease) {
      lease.release();
    }
  }
}

// ---------------------------------------------------------------------------
// PIN ONE — `pinKeyPair()`'s path when the realm's setting is on. `options`:
// `graceMs` (how long a pin this REPLACES goes on verifying), `leadMs` (the
// publication lead; the realm's `pki.pinnedSignerLeadMinutes` otherwise),
// `nowMs`. Answers `{ ok, why, signer: { unit, kid, activatesAt, replaced } }`.
// ---------------------------------------------------------------------------
async function pinSigner(scopeId, uc, slot, material, options) {
  log.debug('Entering pinSigner(). ' + uc.id + ':' + slot);
  const o = options || {};
  const id = realmIdOf(scopeId);
  const now = Number(o.nowMs) || Date.now();
  const spec = pinnedSlotSpec(uc.id, slot);
  if (!spec.kind) {
    log.debug("Leaving pinSigner(). Not a signer slot.");
    return spec;
  }
  const privateKeyPem = tidyPem((material || {}).privateKeyPem);
  if (!privateKeyPem) {
    log.debug("Leaving pinSigner(). No key.");
    return errorCodes.mark({ ok: false, errors: ['A private key is needed.'] },
                           'STS-PKI-0043');
  }
  const read = readPinnedKey(spec, slot, privateKeyPem);
  if (!read.ok) {
    log.debug("Leaving pinSigner(). The key was refused.");
    return read;
  }
  const kid = pinnedKidOf(read.spkiDer);
  let leadMs = Number(o.leadMs);
  if (!(leadMs >= 0)) {
    const realm = realms.get(id);
    leadMs = Number(realms.run(realm, function () {
      return config.value('pki.pinnedSignerLeadMinutes');
    })) * 60000;
  }
  // `supersedesUntil` (the xml unit's DECRYPTION half, see the header): the
  // key this pin displaces goes on decrypting until the pin has signed — and
  // been the published encryption key — for a whole grace.
  const meta = { alg: spec.alg, crv: spec.crv, kind: spec.kind,
                 pinnedAt: now, activatesAt: now + leadMs,
                 supersedesUntil: now + leadMs + Math.max(0,
                   Number(o.graceMs) || 0),
                 retiredAt: 0, retiredUntil: 0,
                 operatorCertificate: false };
  // THE SAME KEY PINNED AGAIN is not a new signer: refused rather than
  // written, so its lifecycle is not reset behind the operator's back.
  const already = pinnedSignerRecords(id).filter(function (one) {
    return one.record.useCase === uc.id && one.record.slot === slot &&
           one.record.kid === kid &&
           pinnedRoleOf(one.record.pinnedSigner, now) !== 'retired';
  })[0];
  if (already) {
    log.debug("Leaving pinSigner(). Already pinned.");
    return { ok: true, unchanged: true,
             why: 'That key is already pinned for ' + uc.label + ' / ' +
                  slot + ' (kid ' + kid + '); nothing changed.',
             signer: { unit: uc.id + ':' + slot, kid: kid,
                       activatesAt: new Date(Number(
                         already.record.pinnedSigner.activatesAt))
                         .toISOString(), replaced: '' } };
  }
  const certificatePem = tidyPem((material || {}).certificatePem);
  if (certificatePem) {
    const checked = checkOperatorCertificate(certificatePem,
                                             (material || {}).chainPem,
                                             read.spkiDer, now);
    if (!checked.ok) {
      log.debug("Leaving pinSigner(). The certificate was refused.");
      return checked;
    }
    // AN XML PIN ALSO DECRYPTS (see the header): XML Encryption's key
    // transport here is RSA-OAEP (or RSA 1.5 in development), so a
    // certificate whose keyUsage leaves out keyEncipherment is one a partner
    // may refuse to encrypt to — refused rather than published.
    if (uc.id === 'xml') {
      let usages = null;
      try {
        usages = await keyUsageOf({ pem: certificatePem });
      } catch (e) {
        log.debug("Caught in pinSigner(): " + ((e && e.message) || e));
        usages = null;
      }
      if (Array.isArray(usages) && usages.indexOf('keyEncipherment') < 0) {
        log.debug("Leaving pinSigner(). No keyEncipherment.");
        return errorCodes.mark({ ok: false,
                 errors: ['That certificate\'s keyUsage (' + usages.join(', ') +
                          ') does not include keyEncipherment. A key pinned ' +
                          'into the xml slot is also the key partners ' +
                          'ENCRYPT to (the SAML metadata\'s use="encryption" ' +
                          'KeyDescriptor, RSA-OAEP key transport), so its ' +
                          'certificate must allow key encipherment as well ' +
                          'as signatures.'] }, 'STS-PKI-0217');
      }
    }
    meta.operatorCertificate = true;
    const row = rawRowFor(id) || {};
    row.certs = Object.assign({}, row.certs || {});
    row.certs[slotKey(uc.id, slot, kid)] = {
      slot: slot, useCase: uc.id, scope: id,
      label: 'your ' + slot + ' signing key', alg: spec.alg,
      keyAlg: '', signatureAlg: '',
      subject: checked.cert.subject.replace(/\n/g, ', '),
      serialHex: checked.cert.serialNumber,
      notBefore: new Date(checked.cert.validFrom).toISOString(),
      notAfter: new Date(checked.cert.validTo).toISOString(),
      certificatePem: certificatePem,
      chainPem: checked.chainPem,
      thumbprint: thumbprintOf(certificatePem),
      subjectPublicKeyPem: read.publicKeyPem,
      subjectKeyFingerprint: thumbprintOf(read.publicKeyPem),
      kid: kid,
      pinned: true,
      pinnedSigner: meta,
      privateKeyPem: privateKeyPem,
      publicKeyPem: read.publicKeyPem,
      createdAt: now
    };
    saveRow(id, row);
  } else {
    const made = await certify(id, uc.id, {
      slot: slot, alg: spec.alg,
      label: 'your ' + slot + ' signing key',
      commonName: uc.label + ' (' + slot + ', pinned signing key)',
      publicKeyPem: read.publicKeyPem,
      kid: kid, generationSlot: true,
      // An xml pin decrypts too, so its certificate says so, as
      // certifyKeySet()'s for the generated XML key does.
      keyUsage: uc.id === 'xml'
        ? ['digitalSignature', 'nonRepudiation', 'keyEncipherment']
        : undefined,
      pinned: true, privateKeyPem: privateKeyPem,
      publicKeyPemStored: read.publicKeyPem,
      pinnedSigner: meta
    });
    if (!made.ok) {
      log.debug("Leaving pinSigner(). The certification failed.");
      return made;
    }
  }
  // THE PIN IT REPLACES, if there was one, RETIRES: it goes on verifying
  // what it signed through the grace the caller computed for the unit.
  const replaced = retirePinnedSigners(id, uc.id, slot, now,
                                       Number(o.graceMs) || 0, kid);
  // The generated next key was minted with the set, before this pin. It
  // is not the signer and must not stay published (#1392). The drop waits
  // out a mint that had already started, then removes what that mint
  // wrote. A failure leaves the pin: signing.rotate drops the key again.
  // helpers.js is required here, at the call, and not at load: this module
  // is a leaf, and a require of helpers at load would put the key-set
  // proxy behind a module whose only job is certificates.
  try {
    const helpers = require('./helpers');
    const dropped = await helpers.dropNextGenerations(id, {
      units: [uc.id + ':' + slot]
    });
    if (!dropped.ok) {
      log.debug('pinSigner(): the generated next key of ' + uc.id + ':' +
                slot + ' stayed (' + (dropped.why || 'refused') + ').');
    }
  } catch (e) {
    log.debug("Caught in pinSigner(): " + ((e && e.message) || e));
  }
  const activates = new Date(meta.activatesAt).toISOString();
  log.warn('pki: a key pair supplied by an operator is now the ' + uc.label +
           ' SIGNING key for "' + slot + '" in "' + (id || 'default') +
           '" (kid ' + kid + '), published now and signing from ' +
           activates + '. Its lifecycle is the operator\'s: it is not ' +
           'rotated, and it ends when its certificate does (' +
           (rawRowFor(id).certs[slotKey(uc.id, slot, kid)] || {}).notAfter +
           ').');
  log.debug('Leaving pinSigner(). Pinned ' + kid + '.');
  return { ok: true,
           why: 'That key pair is now this realm\'s ' + uc.label + ' ' +
                'signing key for ' + slot + ' (kid ' + kid + '). It is ' +
                'published from now and signs from ' + activates + '. ' +
                (meta.operatorCertificate
                  ? 'Its x5c is the certificate and chain you supplied, ' +
                    'which need not chain to this service\'s Root. '
                  : 'Its certificate was issued under this realm\'s ' +
                    uc.label + ' Issuing CA. ') +
                '**ITS LIFECYCLE IS YOURS**: it is never rotated, and ' +
                'relying parties refuse what it signs once its ' +
                'certificate expires. Unpin it to sign with the ' +
                'generated key again.',
           signer: { unit: uc.id + ':' + slot, kid: kid,
                     activatesAt: activates,
                     replaced: replaced.length ? replaced[0] : '' } };
}

// Retire every live pinned signer of a slot but `keepKid`: it stops signing
// and verifies until `now + graceMs`. Answers the kids retired.
function retirePinnedSigners(scopeId, useCaseId, slot, now, graceMs, keepKid) {
  log.debug("Entering retirePinnedSigners(). " + useCaseId + ':' + slot);
  const id = realmIdOf(scopeId);
  const live = pinnedSignerRecords(id).filter(function (one) {
    return one.record.useCase === useCaseId && one.record.slot === slot &&
           one.record.kid !== keepKid &&
           pinnedRoleOf(one.record.pinnedSigner, now) !== 'retired';
  });
  if (!live.length) {
    log.debug("Leaving retirePinnedSigners(). None.");
    return [];
  }
  const row = rawRowFor(id);
  const fresh = Object.assign({}, row);
  fresh.certs = Object.assign({}, row.certs);
  const kids = [];
  live.forEach(function (one) {
    const meta = Object.assign({}, one.record.pinnedSigner);
    // A pin that never signed (still in its lead) needs no grace.
    const signed = Number(meta.activatesAt) <= now;
    meta.retiredAt = now;
    meta.retiredUntil = now + (signed ? Math.max(0, graceMs) : 0);
    // The key by name: a held record's is sealed and not enumerable, and a
    // retired pin of the xml slot still decrypts through its grace.
    fresh.certs[one.key] = Object.assign(withTierKeys({}, one.record),
                                         one.record, { pinnedSigner: meta });
    kids.push(one.record.kid);
  });
  saveRow(id, fresh);
  log.debug("Leaving retirePinnedSigners(). " + kids.length + ".");
  return kids;
}

// ---------------------------------------------------------------------------
// UNPIN — the generated key signs again at once (it was published all along),
// and the pinned key retires through `options.graceMs` so what it signed goes
// on verifying. A slot holding an old-style pin (made with the setting off,
// in a slot nothing signs from) is simply forgotten, as before. Answers
// `{ ok, why, unpinned: [kid], signed }` or STS-PKI-0211.
// ---------------------------------------------------------------------------
/**
 * Unpins a slot: the generated key signs again at once and the pinned key
 * retires through `options.graceMs`.
 *
 * @param scopeId - a realm id or `PROCESS_SCOPE`
 * @param useCaseId - the use case
 * @param slot - the slot, an algorithm
 * @param options - `graceMs` and `nowMs`
 * @returns `{ ok, why, unpinned, signed }`, or a refusal (STS-PKI-0211)
 */
function unpinKeyPair(scopeId, useCaseId, slot, options) {
  log.debug('Entering unpinKeyPair(). ' + useCaseId + ':' + slot);
  const o = options || {};
  const id = realmIdOf(scopeId);
  const now = Number(o.nowMs) || Date.now();
  const uc = useCase(useCaseId);
  if (!uc) {
    log.debug("Leaving unpinKeyPair(). Unknown use case.");
    return errorCodes.mark({ ok: false,
             errors: ['"' + useCaseId + '" is not a use case. They are ' +
                      USE_CASE_IDS.join(', ') + '.'] }, 'STS-PKI-0022');
  }
  const live = pinnedSignerRecords(id).filter(function (one) {
    return one.record.useCase === uc.id && one.record.slot === String(slot) &&
           pinnedRoleOf(one.record.pinnedSigner, now) !== 'retired';
  });
  if (live.length) {
    const signed = live.some(function (one) {
      return pinnedRoleOf(one.record.pinnedSigner, now) === 'active';
    });
    const kids = retirePinnedSigners(id, uc.id, String(slot), now,
                                     Number(o.graceMs) || 0, '');
    log.warn('pki: the pinned ' + uc.label + ' signing key for "' + slot +
             '" in "' + (id || 'default') + '" (' + kids.join(', ') +
             ') was unpinned; the key this service generated signs again.');
    log.debug("Leaving unpinKeyPair(). Unpinned.");
    return { ok: true, unpinned: kids, signed: signed,
             why: 'The pinned key (' + kids.join(', ') + ') no longer ' +
                  'signs; the ' + uc.label + ' key this service generated ' +
                  'for ' + slot + ' signs again, and it was published all ' +
                  'along. ' + (signed
                    ? 'The pinned key stays published, and goes on ' +
                      'verifying what it signed, until ' +
                      new Date(now + (Number(o.graceMs) || 0)).toISOString() +
                      '.'
                    : 'It had not started signing, so it is gone at once.') };
  }
  const plain = certificateFor(id, uc.id, slot);
  if (plain && plain.pinned && !plain.pinnedSigner) {
    const gone = forgetCertificate(id, uc.id, slot);
    log.debug("Leaving unpinKeyPair(). An old-style pin forgotten.");
    return gone.ok
      ? { ok: true, unpinned: [], signed: false,
          why: 'The key pair pinned in ' + uc.label + ' / ' + slot +
               ' was removed. Nothing signed with it.' }
      : gone;
  }
  log.debug("Leaving unpinKeyPair(). Nothing pinned.");
  return errorCodes.mark({ ok: false,
           errors: ['Nothing is pinned in the ' + uc.label + ' slot "' +
                    slot + '".'] }, 'STS-PKI-0211');
}

// Drop every pinned signer whose grace has passed. Answers what was dropped,
// with its certificate's serial, for `signing.retire` to supersede on its
// Issuing CA's list where this service issued it.
/**
 * Drops every pinned signer whose grace has passed.
 *
 * @param scopeId - a realm id
 * @param nowMs - the time to judge by
 * @returns what was dropped, with each certificate's serial
 */
function dropRetiredPinnedSigners(scopeId, nowMs) {
  log.debug("Entering dropRetiredPinnedSigners().");
  const id = realmIdOf(scopeId);
  const now = Number(nowMs) || Date.now();
  const due = pinnedSignerRecords(id).filter(function (one) {
    const meta = one.record.pinnedSigner;
    return Number(meta.retiredAt) > 0 && Number(meta.retiredUntil) <= now;
  });
  if (!due.length) {
    log.debug("Leaving dropRetiredPinnedSigners(). None due.");
    return [];
  }
  const row = rawRowFor(id);
  const fresh = Object.assign({}, row);
  fresh.certs = Object.assign({}, row.certs);
  const out = due.map(function (one) {
    delete fresh.certs[one.key];
    return { useCase: one.record.useCase, slot: one.record.slot,
             kid: one.record.kid, serialHex: one.record.serialHex,
             subject: one.record.subject,
             operatorCertificate: !!one.record.pinnedSigner
               .operatorCertificate };
  });
  saveRow(id, fresh);
  log.info('pki: ' + out.length + ' unpinned signing key(s) of "' +
           (id || 'default') + '" passed their grace and were dropped: ' +
           out.map(function (one) {
             return one.kid;
           }).join(', ') + '.');
  log.debug("Leaving dropRetiredPinnedSigners(). " + out.length + ".");
  return out;
}

// ---------------------------------------------------------------------------
// KEY MATERIAL THAT IS NOT A REALM'S KEY SET, AND HOW IT GETS CERTIFIED.
//
// The signing keys are handed to `certifyKeySet()` by the one module that owns
// them. Everything else this service generates belongs to a module of its own
// — the TLS server certificates `tls/tls_server.js` makes, and whatever comes
// after them — and those modules REGISTER what they have here rather than
// being reached into.
//
// **IT IS A REGISTRATION AND NOT A REQUIRE, and rule 3e's test is why.** A
// `require('../tls/tls_server')` from this module would drag every `/tls`
// route into the router at whatever position this file is first required from
// — which is inside `common/app.js`'s own requires (through
// `revocation_status.js`), above everything. This file is a LEAF and must
// stay one.
//
// A registration carries a `publicKeyPem` FUNCTION rather than a string,
// because the material it names may not exist when the module registers: the
// TLS certificate is made lazily and `start()` is what asks for it.
// ---------------------------------------------------------------------------
const certifiable = [];

/**
 * Registers a key another module owns, to be certified by
 * `certifyRegistered()`.
 *
 * @param spec - `useCase`, `slot`, and a `publicKeyPem` function (the key
 *   may not exist yet when it registers); optionally `heldCertificate`, a
 *   function of that key answering `{ certificatePem, chainPem }` the owner
 *   already holds for it, presented again while it is current
 *   (`heldCertificateCurrent()`)
 * @returns true when registered, false (and logged) when refused
 */
function registerCertifiable(spec) {
  log.debug('Entering registerCertifiable(). ' + (spec && spec.useCase) + '/' +
            (spec && spec.slot));
  if (!spec || !useCase(spec.useCase) || !spec.slot ||
      typeof spec.publicKeyPem !== 'function') {
    log.error(errorCodes.tag('STS-PKI-0044') + 'pki: a key registration was ' +
              'refused — it needs a known use case, a slot and a ' +
              'publicKeyPem function. Got ' +
              JSON.stringify({ useCase: spec && spec.useCase,
                               slot: spec && spec.slot }) + '.');
    log.debug("Leaving registerCertifiable().");
    return false;
  }
  certifiable.push(spec);
  log.debug('Leaving registerCertifiable(). ' + certifiable.length +
            ' registration(s).');
  return true;
}

// ---------------------------------------------------------------------------
// A CERTIFICATE THE OWNER ALREADY HOLDS, AND WHETHER IT IS STILL THE ONE TO
// PRESENT (2026-10-08).
//
// `certifyRegistered()` used to issue a new certificate for every
// registration at every start. For the TLS listener that was harmless only
// while the KEY was made at every start too: a new key needs a new
// certificate. Since the listener keeps its key per node where minted state
// persists (`tls/tls_server.js`, *THE LISTENER KEY IS KEPT PER NODE*), a
// re-issue at a plain restart would present a new leaf over the same key —
// a new serial for nothing, and a `tls-certificate-changed` (`restarted`,
// #264) nobody needed.
//
// So a registration may carry `heldCertificate(publicKeyPem)`, answering the
// certificate and chain it holds for that key, and it is reused when ALL of
// these hold. Each is a reason a relying party would refuse the held one or
// a reason this service would no longer answer for it:
//
//   * **it is over the key being certified** — compared by
//     SubjectPublicKeyInfo, never by a name or a fingerprint the owner kept;
//   * **its chain IS the branch this process holds now** — the Issuing CA
//     and the Intermediate certificate for certificate, and the branch still
//     chains to the Root (`scopeChainsToRoot()`). The `certifyPqKeys()`
//     comparison, and for its reason: a Root or a branch rebuilt since makes
//     it a leaf of an authority nobody publishes any more;
//   * **it is in its validity and more than a third of it remains**, so a
//     service restarted now and then still renews a leaf well before a
//     client sees it expire;
//   * **this authority's register still knows its serial and has not revoked
//     it** (`pki_revocation.js`'s `issuedHere()` and `isRevoked()`): the
//     certificate names this service's OCSP responder, and one the register
//     forgot is a certificate the responder answers `unknown` about.
//
// Anything else is answered `{ current: false, why }` and the caller issues a
// new one, over the same key, as before. The owner decides what else makes
// its certificate stale — the names, the key usage — and answers null for it.
// ---------------------------------------------------------------------------
/**
 * Answers whether a certificate a registration already holds may be
 * presented again instead of issuing a new one.
 *
 * @param scopeId - a realm id or `PROCESS_SCOPE`
 * @param useCaseId - the use case it was issued under
 * @param held - `{ certificatePem, chainPem }`
 * @param publicKeyPem - the key being certified
 * @param options - optional; `renewWithinMs`, a lead before expiry inside
 *   which the certificate is due as well (#2220: the listener renewal job's
 *   `tls.serverCertificateRenewLeadDays`), on top of the third
 * @returns `{ current: true }`, or `{ current: false, why }`
 */
function heldCertificateCurrent(scopeId, useCaseId, held, publicKeyPem,
                                options) {
  log.debug('Entering heldCertificateCurrent(). scope=' + scopeId + ' use=' +
            useCaseId);
  const id = String(scopeId);
  const uc = useCase(useCaseId);
  if (!uc || !held || !held.certificatePem ||
      !Array.isArray(held.chainPem) || held.chainPem.length < 2) {
    log.debug('Leaving heldCertificateCurrent(). Nothing to compare.');
    return { current: false, why: 'nothing is held' };
  }
  const row = rawRowFor(id) || {};
  const issuing = (row.issuing || {})[uc.id];
  if (!issuing || !row.intermediate ||
      held.chainPem[0] !== issuing.certificatePem ||
      held.chainPem[1] !== row.intermediate.certificatePem) {
    log.debug('Leaving heldCertificateCurrent(). Another branch.');
    return { current: false,
             why: 'its chain is not the branch this process holds now' };
  }
  if (!scopeChainsToRoot(id)) {
    log.debug('Leaving heldCertificateCurrent(). The branch is stale.');
    return { current: false,
             why: 'the branch no longer chains to the Root' };
  }
  let read = null;
  try {
    read = stsCrypto.parseCertificate(held.certificatePem);
    const sameKey = stsCrypto.spkiDerOf(read.publicKey)
      .equals(stsCrypto.spkiDerOf(publicKeyPem));
    if (!sameKey) {
      log.debug('Leaving heldCertificateCurrent(). Another key.');
      return { current: false, why: 'it is over another key' };
    }
  } catch (e) {
    // Not a failure of anything: a certificate this process cannot read back
    // is simply not one to present again, and a new one is issued.
    log.debug('Caught in heldCertificateCurrent(): ' +
              ((e && e.message) || e));
    log.debug('Leaving heldCertificateCurrent(). Unreadable.');
    return { current: false, why: 'it could not be read' };
  }
  const from = new Date(read.validFrom).getTime();
  const to = new Date(read.validTo).getTime();
  const now = Date.now();
  if (!(from <= now) || !(to - now > (to - from) / 3)) {
    log.debug('Leaving heldCertificateCurrent(). Due for renewal.');
    return { current: false,
             why: 'less than a third of its validity remains' };
  }
  // THE LEAD AN OPERATOR ASKED FOR (#2220), where it is longer than the
  // third: a certificate inside it is renewed as one past the third is.
  const lead = Number(options && options.renewWithinMs) || 0;
  if (lead > 0 && !(to - now > lead)) {
    log.debug('Leaving heldCertificateCurrent(). Inside the renewal lead.');
    return { current: false,
             why: 'it expires within the renewal lead' };
  }
  const revocation = require('./pki_revocation');
  const serial = read.serialNumber;
  if (!revocation.issuedHere(id, uc.id, serial)) {
    log.debug('Leaving heldCertificateCurrent(). Not in the register.');
    return { current: false,
             why: 'the register no longer records its serial' };
  }
  if (revocation.isRevoked(id, uc.id, serial)) {
    log.debug('Leaving heldCertificateCurrent(). Revoked.');
    return { current: false, why: 'it is revoked' };
  }
  log.debug('Leaving heldCertificateCurrent(). Current.');
  return { current: true };
}

// Certify everything registered. Called from `start()`, before anything binds,
// which is what lets the main port and LDAPS open with a certificate that
// already chains to this service's Root rather than swapping one in afterwards.
//
// `opts.repairBranch === false` (2026-09-13) is handed to `certify()` for
// every registration: a branch that no longer chains to the Root is then left
// for the process rebuilding it rather than rebuilt here. See the block at the
// top of `certify()`; `tls_server.js`'s `reconcileWithHierarchy()` is the one
// caller that passes it.
/**
 * Certifies everything registered through `registerCertifiable()`.
 *
 * @param opts - `repairBranch: false` leaves a stale branch for the process
 *   rebuilding it; `renewWithinMs`, a lead before expiry inside which a held
 *   certificate is renewed too (#2220, `heldCertificateCurrent()`)
 * @returns a promise of how many registrations were certified
 */
async function certifyRegistered(opts) {
  log.debug('Entering certifyRegistered(). ' + certifiable.length +
            ' registration(s).');
  const repairBranch = !(opts && opts.repairBranch === false);
  const renewWithinMs = Number(opts && opts.renewWithinMs) || 0;
  let done = 0;
  for (let i = 0; i < certifiable.length; i++) {
    const one = certifiable[i];
    const scope = one.scope || PROCESS_SCOPE;
    let publicPem = '';
    try {
      publicPem = one.publicKeyPem();
    } catch (e) {
      log.error(errorCodes.tag('STS-PKI-0045') + 'pki: the ' + one.useCase +
          ' ' +
          'key "' + one.slot + '" ' +
                'could not be read to certify it: ' + e.message);
      continue;
    }
    if (!publicPem) {
      log.debug('certifyRegistered(): ' + one.slot + ' has no key yet.');
      continue;
    }
    // A CERTIFICATE THE OWNER ALREADY HOLDS FOR THIS KEY, presented again
    // where it is still current — see `heldCertificateCurrent()`, which is
    // also what refuses one from a branch a rebuilt hierarchy left behind.
    if (typeof one.heldCertificate === 'function') {
      let held = null;
      try {
        held = one.heldCertificate(publicPem);
      } catch (e) {
        // The owner could not say; a new certificate is issued, as before.
        log.debug('Caught in certifyRegistered(): ' +
                  ((e && e.message) || e));
        held = null;
      }
      const verdict = held
        ? heldCertificateCurrent(scope, one.useCase, held, publicPem,
                                 { renewWithinMs: renewWithinMs })
        : { current: false, why: 'nothing is held' };
      if (verdict.current) {
        log.info('pki: the ' + one.useCase + ' key "' + one.slot + '" ' +
                 'already holds a current certificate from this branch, ' +
                 'so it is presented again rather than re-issued.');
        done += 1;
        if (typeof one.onCertified === 'function') {
          try {
            one.onCertified(held.certificatePem, held.chainPem.slice());
          } catch (e) {
            log.error(errorCodes.tag('STS-PKI-0047') + 'pki: the ' +
                      one.useCase + ' key "' + one.slot + '" was ' +
                      'certified and the module that owns it threw on ' +
                      'being told: ' + e.message);
          }
        }
        continue;
      }
      if (held) {
        log.info('pki: the certificate the ' + one.useCase + ' key "' +
                 one.slot + '" holds is not presented again (' +
                 verdict.why + '); a new one is issued over the same key.');
      }
    }
    const made = await certify(scope, one.useCase, {
      slot: one.slot,
      alg: one.alg || '',
      keyAlg: one.keyAlg || '',
      label: one.label || one.slot,
      commonName: one.commonName || one.slot,
      publicKeyPem: publicPem,
      profile: one.profile,
      keyUsage: one.keyUsage,
      extensions: one.extensions,
      repairBranch: repairBranch
    });
    if (!made.ok && made.deferred) {
      // Not a failure: `certify()` has said why at info, and the caller asks
      // again when the branch it is waiting for arrives.
      continue;
    }
    if (!made.ok) {
      log.error(errorCodes.tag('STS-PKI-0046') + 'pki: the ' + one.useCase +
          ' ' +
          'key "' + one.slot + '" ' +
                'could not be ' +
                'certified: ' + made.errors.join(' ') + ' It still ' +
                'works — what it lacks is a certificate chaining to this ' +
                'service\'s Root.');
      continue;
    }
    done += 1;
    if (typeof one.onCertified === 'function') {
      try {
        one.onCertified(made.record.certificatePem,
                        made.record.chainPem.slice());
      } catch (e) {
        log.error(errorCodes.tag('STS-PKI-0047') + 'pki: the ' + one.useCase +
            ' ' +
            'key "' + one.slot + '" ' +
                  'was certified and the module that owns it threw on being ' +
                  'told: ' +
                  e.message);
      }
    }
  }
  log.debug('Leaving certifyRegistered(). ' + done + ' certified.');
  return done;
}

// ---------------------------------------------------------------------------
// WHAT `common/service_state.ts` CALLS (for `server.js` and for a request
// worker alike), after `keystore.start()` and before anything binds.
//
// **IT IS NEVER FATAL.** `persistence.start()` is the one place in this
// repository where a failure to open something stops the process, and its own
// header argues why it is the only one: a service that cannot reach its store
// answers WRONGLY. A service whose certificate authority could not be built
// answers correctly with self-signed keys, which is what this service did for
// its whole life until today — so a failure here is logged loudly and the
// service starts.
// ---------------------------------------------------------------------------
// The key-set provider `start()` was given, kept so that the realm watcher
// below can certify a realm created at RUNTIME. It is not a second mechanism:
// it is the same function, remembered, because the watcher fires long after
// the call that supplied it. See the `keySetFor` note in `start()` for why
// this module does not simply require `helpers.js`.
let keySetProvider = null;
// ---------------------------------------------------------------------------
// AND "DOES THIS PROCESS ALREADY HOLD THAT REALM'S KEYS", WHICH IS A DIFFERENT
// QUESTION FROM "GIVE ME THEM" (2026-09-12).
//
// **THE WATCHER BELOW SAID IT ASKED THE FIRST AND ASKED THE SECOND**, and in a
// dispatched service that cost a measurable defect rather than a wasted key
// generation — see the block at the `realms.onChange()` handler. `keySetFor()`
// is `helpers.stsKeysFor.of()`, which MAKES a key set when there is none; this
// one answers whether there is one and makes nothing.
//
// Absent — a caller that supplied only `keySetFor` — the watcher certifies
// NOTHING at realm-creation time and leaves the whole job to `helpers.js`'s
// `certifyLater()`, which is the direction that cannot race. That is the safe
// default on purpose: the failure mode of not asking is a certificate arriving
// a few milliseconds later, and the failure mode of asking wrongly is four
// processes holding four different signing keys for one realm.
// ---------------------------------------------------------------------------
let keySetHeldProvider = null;

// Is this a request worker (#613)? A function of its own because `start()`
// below names a local `process` (the process branch), which shadows node's.
function inRequestWorker() {
  log.debug("Entering inRequestWorker().");
  log.debug("Leaving inRequestWorker().");
  return !!process.env.STS_REQUEST_WORKER;
}

// The scopes whose CRLs `start()` left for `publishStartupCrls()` (#617):
// set by a front process's start, taken by the first publish after it.
let startupCrlScopes = null;

// ---------------------------------------------------------------------------
// THE START'S CRL PUBLICATION, ONCE THE LISTENER IS BOUND (#617). Called by
// `server.js`'s `announce()`, not awaited: every authority's list of the
// scopes `start()` remembered, signed and written into the directory one at
// a time with a turn of the event loop between lists (`publishAll()`), so a
// request arriving meanwhile is answered between two of them. A failure is
// logged and never fatal, as it was inside `start()`.
// ---------------------------------------------------------------------------
/**
 * Publishes into the directory the CRL of every authority `start()` built or
 * found, once; called after the listener binds.
 *
 * @returns a promise of how many lists were published; 0 when `start()` left
 *   nothing (a request worker, `pki.autoBuild` off) or it already ran
 */
async function publishStartupCrls() {
  log.debug("Entering publishStartupCrls().");
  const scopes = startupCrlScopes;
  startupCrlScopes = null;
  // Whatever `pki.autoBuild` says (#3228): a hierarchy built by hand holds
  // the revocations an earlier release kept as much as one built here.
  try {
    await require('./pki_revocation').adoptRootRevocations();
  } catch (e) {
    log.error(errorCodes.tag('STS-PKI-0340') + 'pki: the revocations kept ' +
              'by an earlier release could not be read: ' + e.message);
  }
  if (!scopes) {
    log.debug("Leaving publishStartupCrls(). Nothing was left for it.");
    return 0;
  }
  try {
    // A LIST THE DIRECTORY ALREADY HOLDS AS IT WOULD BE SIGNED NOW IS LEFT
    // ALONE (#639): `pki_revocation.js`, `stillCurrent()`.
    const counts = { kept: 0 };
    const published = await require('./pki_revocation').publishAll(scopes,
      { unlessCurrent: true, counts: counts });
    if (published || counts.kept) {
      log.info('pki: ' + published + ' certificate revocation ' +
               'list(s) were published into the directory, one per ' +
               'authority, at the `ldap://` address every ' +
               'certificate this service issues names; ' + counts.kept +
               ' the directory already held, current and as they would ' +
               'be signed now, were left as they were (#639).');
    }
    log.debug("Leaving publishStartupCrls(). " + published + " list(s).");
    return published;
  } catch (e) {
    log.error(errorCodes.tag('STS-PKI-0052') + 'pki: the revocation lists ' +
              'could not be published into the ' +
              'directory: ' + e.message + '. The HTTP distribution point ' +
              'still answers; the LDAP one does not.');
    log.debug("Leaving publishStartupCrls(). It failed.");
    return 0;
  }
}

/**
 * Builds the certificate hierarchy at startup, where there is none, and
 * certifies the keys this service already holds.
 *
 * A failure is logged and the service starts with self-signed keys;
 * `pki.autoBuild` off builds nothing.
 * @param opts - `realmIds`, and `keySetFor` and `keySetHeldFor`, the key-set
 *   providers the realm watcher uses
 * @returns a promise of `{ ok, built, ... }`
 */
async function start(opts) {
  log.debug('Entering pki.start().');
  const options = opts || {};
  if (typeof options.keySetFor === 'function') {
    keySetProvider = options.keySetFor;
  }
  if (typeof options.keySetHeldFor === 'function') {
    keySetHeldProvider = options.keySetHeldFor;
  }
  if (config.value('pki.autoBuild') === false) {
    log.info('pki: `pki.autoBuild` is off, so no certificate authority is ' +
             'built at startup and this service\'s own keys are self-signed ' +
             'until somebody presses Build on /admin/pki. That is what this ' +
             'service did before 2026-09-11.');
    reportPinsWithSignersOff([''].concat(options.realmIds || []));
    log.debug('Leaving pki.start(). Switched off.');
    return { ok: true, built: false };
  }
  const rooted = await ensureRoot({
    organisation: config.value('pki.organisation')
  });
  if (!rooted.ok) {
    log.error(errorCodes.tag('STS-PKI-0048') + 'pki: THE SERVICE HAS NO ROOT ' +
                                               'CA ' +
                                               '— ' + rooted.errors.join(' ') +
              ' Every key this service holds will be self-signed, which is ' +
              'what it did before 2026-09-11. Nothing else is affected.');
    log.debug('Leaving pki.start(). No Root.');
    return { ok: false, built: false, errors: rooted.errors };
  }
  // The process branch, for what belongs to no realm: TLS. (SPIFFE was here
  // too until its authority became realm-scoped.)
  const process = await ensureScope(PROCESS_SCOPE);
  if (!process.ok) {
    log.error(errorCodes.tag('STS-PKI-0049') + 'pki: the process branch ' +
                                               'could not be built — ' +
              (process.errors || []).join(' '));
  }
  // Every realm that exists NOW. A realm created later is caught by
  // `realms.onChange()`, which `helpers.js` wires up.
  const realmIds = (options.realmIds || []).slice();
  if (realmIds.indexOf('') < 0) {
    realmIds.unshift('');
  }
  let branches = 0;
  for (let i = 0; i < realmIds.length; i++) {
    const made = await ensureScope(realmIds[i]);
    if (made.ok) {
      branches += 1;
    } else {
      log.error(errorCodes.tag('STS-PKI-0050') + 'pki: the "' +
                (realmIds[i] || 'default') + '" ' +
                'realm\'s branch could not be built — ' +
                (made.errors || []).join(' '));
    }
  }
  // -------------------------------------------------------------------------
  // AND CERTIFY THE DEFAULT REALM'S KEYS HERE, BEFORE THE LISTENER BINDS.
  //
  // Every other realm's keys are certified when they are generated — lazily,
  // on first use, from `helpers.js`'s `certifyLater()`. The default realm is
  // the exception and it is the one worth making: it is the realm every
  // process has and every protocol answers in, so certifying it here means
  // there is no window at all in which this service publishes a self-signed
  // certificate to anybody.
  //
  // **A KEY-SET PROVIDER IS PASSED IN RATHER THAN REQUIRED**, because this
  // module must not require `helpers.js`: that file reaches for THIS one from
  // inside a property read (lazily, so there is no cycle), and a require in
  // the other direction at load time would put a certificate authority in
  // front of every in-process caller of helpers — the parent project's
  // Kerberos jobs among them.
  // -------------------------------------------------------------------------
  // Everything a module registered — the TLS server certificates, today.
  // Before the listener binds, so the socket opens with a certificate that
  // already chains rather than one swapped in afterwards.
  const registered = await certifyRegistered();
  let certified = registered;
  if (typeof options.keySetFor === 'function') {
    try {
      const keys = options.keySetFor('');
      if (keys) {
        const done = await certifyKeySet('', keys);
        certified += done.certified || 0;
      }
    } catch (e) {
      log.error(errorCodes.tag('STS-PKI-0051') + 'pki: the default realm\'s ' +
                'signing keys could not be ' +
                'certified: ' + e.message + '. They still SIGN — what they ' +
                'lack is a certificate chaining to this service\'s Root.');
    }
  }
  log.info('pki: the certificate authority is ready — one Root CA for the ' +
           'service, a process Intermediate, and ' + branches + ' realm ' +
           'branch(es). Every key pair this service generates is a leaf of ' +
           'it' +
           (certified ? ', and the default realm\'s ' + certified +
                        ' signing keys are certified under it' : '') + '.');
  // -------------------------------------------------------------------------
  // AND A REALM CREATED AFTERWARDS GETS A BRANCH TOO.
  //
  // `start()` builds what exists when it runs; a realm made at RUNTIME —
  // through `/admin/realms` or `POST /admin-api/realms/create` — appears after
  // it. Without this it would have no Intermediate, so its keys would be
  // certified by nothing and would publish the self-signed certificates they
  // were born with for ever, silently, while every realm created before it
  // chained correctly. That is exactly the kind of difference nobody looks
  // for.
  //
  // **IT IS SUBSCRIBED HERE AND NOT AT REQUIRE TIME**, which is the same
  // decision `persistence.js` makes about its own `realms.onChange()`
  // subscription read one way and the opposite the other: that module
  // subscribes when it is required, and this one when the SERVICE STARTS —
  // because `npm test`, the parent project's in-process Kerberos jobs and the
  // remote PEP container all require this file and none of them wants a
  // certificate authority built under a realm a test happened to create.
  // -------------------------------------------------------------------------
  watchRealms();
  // -------------------------------------------------------------------------
  // AND PUBLISH A CRL FOR EVERY AUTHORITY, INTO THE DIRECTORY, ONCE.
  //
  // Every certificate above names an `ldap://` distribution
  // point as well as an `http://` one, and a client that follows the `ldap://`
  // one reaches the embedded directory — where, until this line ran,
  // there was NO ENTRY AT ALL. An address published inside a certificate that
  // answers `LDAP_NO_SUCH_OBJECT` is worse than one that was never named: a
  // client configured to require a fresh CRL refuses the certificate, and the
  // reason it gives is about the directory rather than about revocation.
  //
  // The HTTP endpoint needs nothing of the kind — it builds on demand — and
  // that asymmetry is the point: a CRL is a DOCUMENT in LDAP and a RESPONSE
  // over HTTP, so one has to be put somewhere and the other does not.
  //
  // It is lazily required for `revocationExtensionsFor()`'s reason — that
  // module requires this one, so a require at load time would close a cycle
  // (rule 2) — and a failure is logged and never fatal: a service whose
  // directory would not take a CRL is a service that still issues.
  //
  // **AND ONCE A NODE, NOT ONCE A PROCESS (#613, 2026-10-13).** A request
  // worker started here as well, and every one of them signed and wrote the
  // same lists into the same shared directory — 279 on 8081, about 2 s of
  // each worker's start, and 279 change-log rows that every other process
  // then applied. A worker publishes none; what the front process or the
  // `pki.crl-directory-refresh` job writes reaches it through the change log
  // like every other directory write. The refresh job is still registered
  // here: it is a cluster job and runs on the leader alone.
  //
  // **AND AFTER THE LISTENER BINDS, NOT BEFORE IT (#617, 2026-10-14).** The
  // front process published here, inside `pki.start()`, and that was 4 s of
  // 8081's 18 s to its listener (279 lists) — before the first worker was
  // even forked. Nothing on the way to the socket reads the directory copy:
  // the HTTP distribution point signs on demand, the copy a restart finds is
  // the one the last run (or its refresh job) wrote, and a branch built at
  // this start is published by `publishScopeSoon()` from `saveRow()`. So the
  // scopes are only REMEMBERED here, and `server.js`'s `announce()` — the
  // listener's callback, where the post-quantum keys are warmed for the
  // same reason — calls `publishStartupCrls()`, not awaited. A worker that
  // starts meanwhile restores the previous lists and gets the new ones
  // through the change log.
  // -------------------------------------------------------------------------
  require('./pki_revocation').keepDirectoryCurrent();
  if (inRequestWorker()) {
    log.debug('pki: a request worker publishes no CRL into the directory at ' +
              'start; the front process does, once its listener is bound.');
  } else {
    startupCrlScopes = [PROCESS_SCOPE].concat(realmIds);
  }
  reportPinsWithSignersOff(realmIds);
  log.debug('Leaving pki.start(). ' + branches + ' realm branch(es), ' +
            certified + ' key(s) certified.');
  return { ok: true, built: true, branches: branches, certified: certified };
}

// Subscribe once. A second subscription would build a realm's branch twice —
// harmless, because `ensureScope()` is idempotent, and still two log lines
// saying a thing happened that happened once.
let watching = false;

function watchRealms() {
  log.debug("Entering watchRealms().");
  if (watching || typeof realms.onChange !== 'function') {
    log.debug("Leaving watchRealms().");
    return;
  }
  watching = true;
  // **THE ARGUMENTS ARE `(id, what)` AND NOT `(what, realm)`.** Written the
  // other way round it subscribes successfully, fires on every change and
  // matches nothing — a realm created at runtime gets no branch and there is
  // no error anywhere, which is the shape of defect this watcher exists to
  // prevent in the first place.
  realms.onChange(function (realmId, what, info) {
    if (what !== 'create' || !realmId) {
      return;
    }
    // -----------------------------------------------------------------
    // **A REALM THAT ARRIVED FROM ANOTHER PROCESS IS NOT BUILT HERE
    // (2026-09-12).** `persistence.js` restores a replicated realm through
    // `realms.create()`, so this watcher fired in EVERY process that learnt
    // of a new realm — and each built a branch of its own and published it,
    // last write winning. The process that created the realm had usually
    // issued from its branch by then, so the same "not signed by an Issuing
    // CA of that name" came back across processes that `oneBuildAtATime()`
    // removes within one. The branch is the creating process's to build;
    // the others adopt it over `keystore`'s PKI channel, which is immediate
    // where replication takes up to `persistence.pollInterval`. A process
    // that needs the branch before it arrives still gets one from
    // `ensureScope()` — an explicit ask, which is a different matter from a
    // watcher answering an event every process sees.
    // -----------------------------------------------------------------
    if (info && info.restored) {
      log.debug('pki: the "' + realmId + '" realm arrived from the store or ' +
                'another process; its branch is that process\'s to build.');
      return;
    }
    const id = realmId === realms.DEFAULT_ID ? '' : String(realmId);
    // ASYNCHRONOUS AND NOT AWAITED, for `helpers.js`'s `certifyLater()`
    // reason: a listener runs inside whatever act created the realm, and a
    // realm creation must not block on nine signatures. A failure is logged
    // by the builder and the realm exists either way — with self-signed keys,
    // which is what every realm had before this existed.
    Promise.resolve(ensureScope(id)).then(function (made) {
      if (!made.ok) {
        log.error(errorCodes.tag('STS-PKI-0053') + 'pki: the "' + id + '" ' +
                  'realm was created and its certificate authority branch ' +
                  'could not be built — ' +
                  (made.errors || []).join(' ') + ' Its keys will publish ' +
                  'the self-signed certificates they were born with.');
        return null;
      }
      if (made.existing || typeof keySetProvider !== 'function') {
        return null;
      }
      // ---------------------------------------------------------------
      // AND ITS KEYS — **IF THEY HAVE BEEN GENERATED ALREADY, WHICH IS
      // WHAT THIS COMMENT SAID WHILE THE LINE BELOW IT DID THE OPPOSITE
      // (2026-09-12).**
      //
      // `keySetProvider` is `helpers.stsKeysFor.of()`, and that MAKES a
      // key set when the process has none. So this line did not certify a
      // realm's keys, it CREATED them — in every process that saw the
      // realm appear, which in a dispatched service is the front process
      // and every request worker.
      //
      // **MEASURED, on a `--modes=dispatch` run of the whole suite:** a
      // realm created at 17:48:47.995 had FOUR key sets in four processes
      // within 95ms — kids 7223b2499bdb (pid 33), 5adaac82b8f3 (pid 40),
      // 2865074f6ea8 (pid 1) and ee9c19ca8208 (pid 34) — each generated,
      // each written to `sts_keys`, and each then arbitrated away by
      // `request_pool.js`'s first-generator-wins except the one that
      // happened to reach the front process first. They converge; what
      // they do not do is converge BEFORE answering, and every request
      // served inside that window carries a key set the service is about
      // to disown. It reached the suite as `sts_jwt_bearer_grant`
      // section 7 reading an RSA key from `/oauth2/jwks` on one worker
      // and posting an assertion encrypted to it to another: `oaep
      // decoding error`, which names nothing.
      //
      // **SO THIS ASKS AND DOES NOT TAKE.** Where a process already holds
      // the realm's keys — the one that created it, which generated them
      // on the way past — they are certified here. Where it does not,
      // nothing is made: the keys are built once, by whichever process
      // first has a REQUEST that needs them, published to the others, and
      // certified from the other direction by `helpers.js`'s
      // `certifyLater()`. The two are the same job reached from the two
      // directions a realm's keys and its branch can arrive in, and only
      // one of them can race.
      //
      // That also restores what `helpers.js` already says happens and had
      // stopped being true: *a realm created at runtime makes its keys on
      // first use*.
      // ---------------------------------------------------------------
      if (typeof keySetHeldProvider !== 'function' || !keySetHeldProvider(id)) {
        log.debug('pki: the "' + id + '" realm\'s branch is built and this ' +
                  'process holds no signing keys for it yet, so none are ' +
                  'certified here. certifyLater() does it when they are made.');
        return null;
      }
      return certifyKeySet(id, keySetProvider(id));
    }).then(function (done) {
      if (done && done.certified) {
        log.info('pki: the "' + id + '" realm was created, its branch was ' +
                 'built under the service Root, and its ' + done.certified +
                 ' signing keys were certified under it.');
      }
    }).catch(function (e) {
      log.error(errorCodes.tag('STS-PKI-0054') + 'pki: the "' + id + '" ' +
                'realm\'s certificate authority could not be set ' +
                'up: ' + e.message);
    });
  });
  log.debug('pki: watching for realms created at runtime.');
  log.debug("Leaving watchRealms().");
}

// Whether this process builds certificate authority branches for realms made
// at runtime: `pki.start()` ran with `pki.autoBuild` on and subscribed the
// realm watcher. A signer asks it before waiting for a certificate
// (`helpers.certificateHeaderForAsync()`): where it is false nothing here
// will ever certify a runtime realm's keys, so there is nothing to wait for.
/**
 * Answers whether this process builds certificate authority branches for
 * realms created at runtime (`pki.start()` ran with `pki.autoBuild` on).
 *
 * @returns true once the realm watcher is subscribed
 */
function buildsRealmBranches() {
  log.debug("Entering buildsRealmBranches().");
  log.debug("Leaving buildsRealmBranches(). " + watching);
  return watching;
}

// A scope's branch, built only if it is not there. The counterpart of
// `ensureRoot()` and for its reason: rebuilding a branch that exists would
// invalidate every certificate under it, and a restart in PRODUCT mode — where
// the branch is read back from the store — must not do that.
/**
 * Builds a scope's branch only if it is not there.
 *
 * Rebuilding a branch that exists would invalidate every certificate under
 * it, which a product-mode restart must not do.
 * @param scopeId - a realm id or `PROCESS_SCOPE`
 * @param opts - the build options
 * @returns a promise of the existing branch's or the build's answer
 */
async function ensureScope(scopeId, opts) {
  log.debug("Entering ensureScope().");
  log.debug("Leaving ensureScope().");
  // Nobody's operation: see above `ensureRoot()` (#1590 P3).
  return writeScope.independent(function () {
    return ensureScopeQueued(scopeId, opts);
  });
}

async function ensureScopeQueued(scopeId, opts) {
  log.debug("Entering ensureScopeQueued().");
  log.debug("Leaving ensureScopeQueued().");
  // Looked for INSIDE the queue — see `oneBuildAtATime()`. Looking first and
  // queueing the build afterwards is the race it exists to remove.
  return oneBuildAtATime(String(scopeId), function () {
    const wanted = useCasesFor(scopeKindOf(String(scopeId)));
    const complete = function () {
      log.debug("Entering complete().");
      const held = rawRowFor(scopeId);
      log.debug("Leaving complete().");
      return (held && held.intermediate && held.issuing &&
              wanted.every(function (uc) {
                return !!held.issuing[uc.id];
              }))
        ? { ok: true, existing: true, scope: describeScope(scopeId) }
        : null;
    };
    // THE CLUSTER'S BUILD, where there is one to take part in — see
    // `oneBuildInTheCluster()`. Present here and complete: nothing to ask.
    const already = complete();
    if (already) {
      return already;
    }
    return oneBuildInTheCluster(String(scopeId), ['intermediate', 'issuing'],
                                complete,
                                function () {
                                  return ensureScopeNow(scopeId, opts,
                                                        wanted);
                                });
  });
}

async function ensureScopeNow(scopeId, opts, wanted) {
  log.debug("Entering ensureScopeNow(). scope=" + scopeId);
  const row = rawRowFor(scopeId);
  // -----------------------------------------------------------------------
  // **A BRANCH MISSING ONLY A USE CASE ADDED SINCE IT WAS BUILT IS TOPPED
  // UP, NOT REBUILT (2026-09-13).** This fell through to `buildScopeNow()`
  // for any incomplete branch, which was right while "incomplete" could only
  // mean a build that failed half way. It stopped being the only meaning the
  // day a use case was added to `USE_CASES` (`pep-tls`): every branch already
  // in a PRODUCT-mode store is then incomplete on the next start, and a
  // rebuild replaces its Intermediate — superseding every Issuing CA under it
  // and every certificate those issued, the realm's JOSE and XML signing
  // certificates included — to add one authority nobody had used yet. That
  // is a restart revoking a realm's published chain, which is the one thing
  // this function's header says a restart must not do.
  //
  // **ONLY WHERE THE EXISTING INTERMEDIATE CAN SIGN WHAT IS MISSING.** A
  // missing Issuing CA that carries `pathLen: 0` fits under any Intermediate
  // this service has built (they are all at least 1); one needing room
  // beneath it (the way `spiffe` does) may not fit the depth the stored
  // Intermediate was issued with, and a CA it cannot sign is a chain every
  // path builder refuses — so that case rebuilds, as it always did.
  // -----------------------------------------------------------------------
  const missing = wanted.filter(function (uc) {
    return !(row && row.issuing && row.issuing[uc.id]);
  });
  if (row && row.intermediate && row.issuing && missing.length &&
      missing.length < wanted.length &&
      missing.every(function (uc) { return issuingPathLen(uc.id) === 0; })) {
    log.debug("Leaving ensureScopeNow(). A top-up.");
    return topUpScopeNow(String(scopeId), missing);
  }
  log.debug("Leaving ensureScopeNow(). A build.");
  return buildScopeNow(scopeId, opts || {
    organisation: config.value('pki.organisation')
  });
}

// The Issuing CAs a branch is missing, issued under the Intermediate it
// already has — see `ensureScope()` for when. Nothing that exists is touched,
// so nothing is superseded. A failure stores nothing and is reported whole,
// because a branch topped up with two of three missing authorities is the
// half-built state "a branch in one act, or none" exists to refuse.
async function topUpScopeNow(scopeId, missing) {
  log.debug('Entering topUpScopeNow(). scope=' + scopeId + ' missing=' +
            missing.map(function (uc) { return uc.id; }).join(','));
  const id = String(scopeId);
  const removalsAtStart = removalCount(id);
  const row = rawRowFor(id);
  const kind = scopeKindOf(id);
  const organisation = row.organisation || DEFAULT_ORGANISATION;
  const named = kind === 'process' ? 'Process' : (id || 'default');
  const made = {};
  for (let i = 0; i < missing.length; i++) {
    const uc = missing[i];
    // The branch's own algorithms, narrowed by the use case's preference the
    // way a build narrows them — so a topped-up authority is the one a fresh
    // build of this branch would have made.
    const forThis = algorithmsForUseCase(uc,
      { keyAlg: row.keyAlg, signatureAlg: row.signatureAlg }, {});
    try {
      made[uc.id] = await issueCaTier({
        tier: 'issuing', profile: 'issuing-ca', label: uc.label + ' CA',
        useCase: uc.id, scope: id,
        cn: organisation + ' ' + uc.cn + ' (' + named + ')',
        organisation: organisation, country: row.country || '',
        keyAlg: forThis.keyAlg, signatureAlg: forThis.signatureAlg,
        // The branch's own choice; a row built before #68 has none, and
        // undefined is the setting (issueCaTier()).
        altKeyAlg: row.altKeyAlg,
        pathLen: issuingPathLen(uc.id),
        years: tierYearsFrom(undefined, 'issuing'),
        parent: row.intermediate
      });
    } catch (e) {
      log.error(errorCodes.tag('STS-PKI-0007') + 'pki: the "' +
                (id || 'default') + '" branch was missing its ' + uc.label +
                ' Issuing CA and it could not be added: ' + e.message +
                '. Nothing was stored.');
      log.debug('Leaving topUpScopeNow(). The ' + uc.id + ' CA failed.');
      return errorCodes.mark({ ok: false,
               errors: ['The ' + uc.label + ' Issuing CA could not be ' +
                        'added to this branch: ' + e.message + '. Nothing ' +
                        'was stored.'] }, 'STS-PKI-0007');
    }
  }
  // Read again rather than written from `row`: issuing a tier awaits, and a
  // certificate certified meanwhile under an authority this branch already had
  // must not be overwritten by the copy read before the first await.
  const fresh = rawRowFor(id);
  fresh.issuing = Object.assign({}, fresh.issuing || {}, made);
  if (realmRemovedDuringBuild(id, kind, removalsAtStart)) {
    log.debug('Leaving topUpScopeNow(). The realm was removed meanwhile.');
    return { ok: false, code: 'STS-PKI-0218' };
  }
  saveRow(id, fresh);
  log.info('pki: the "' + (id || 'default') + '" branch was built before ' +
           Object.keys(made).length + ' use case(s) existed, so ' +
           Object.keys(made).join(', ') + ' was added under its existing ' +
           'Intermediate CA. Nothing already issued was replaced.');
  log.debug('Leaving topUpScopeNow().');
  return { ok: true, existing: true, toppedUp: Object.keys(made),
           scope: describeScope(id) };
}

// ---------------------------------------------------------------------------
// TWO OF THE REPORT'S SENTENCES, as a table (#543 phase 2b), so that the pki
// namespace can carry them and `common/server_prose.ts` refill an answer to
// `GET /admin-api/pki` in a console reader's language. Each is what
// `report()` wrote inline until #543, byte for byte. `revocation` is NOT
// here and stays English: it embeds `revocation_status.js`'s policy
// sentence, which is that module's prose and not this one's.
// ---------------------------------------------------------------------------
const REPORT_PROSE = Object.freeze({
  encoder: 'common/crypto_impl/x509.js — the parent project\'s own PKI code, ' +
    'byte-identical, over pkijs and asn1js. One encoder for this service and ' +
    'for that project\'s PKI / X.509 page.',
  residencyPersisted: 'The CA private keys are in the persistence store, ' +
    'sealed under the same key-encryption key as the signing keys, and ' +
    'survive a restart.',
  residencyMemory: 'The CA private keys are held in memory only. This ' +
    'service is in development mode, where key material is generated per ' +
    'start — a hierarchy built now is gone when this process exits.'
});

// The routes whose answers carry the pki namespace's prose (#543).
const PROSE_ROUTES = ['/admin-api/pki'];

/**
 * Extracts this module's part of the pki namespace (#543 phase 2b): what
 * each tier, use case, subject kind and purpose is, and the report's
 * sentences. A `label` is not harvested: it names a CA, and a subject kind's
 * and a purpose's label is drawn beside data that names the same thing.
 *
 * @returns key → English
 */
function prose() {
  log.debug("Entering prose().");
  // LAZILY: this module is required early, and server_prose.ts requires
  // helpers.js and crypto.js, which may still be loading.
  const harvest = require('./server_prose').harvest;
  const out = Object.assign({},
    harvest('pki.tiers', TIERS, ['what']),
    harvest('pki.useCases', USE_CASES, ['what']),
    harvest('pki.subjectKinds', SUBJECT_KINDS, ['what']),
    harvest('pki.purposes', PURPOSES, ['what']),
    harvest('pki.report', REPORT_PROSE, Object.keys(REPORT_PROSE)));
  log.debug("Leaving prose(). " + Object.keys(out).length);
  return out;
}

// ---------------------------------------------------------------------------
// THE REPORT `/admin/crypto-metadata` DRAWS. Every table in it is read from the
// module that performs the algorithm — which for the encoding is `x509.js`
// and for the hashing is `crypto.js` — rather than written here.
// That is `crypto_metadata.js`'s own rule applied to its newest family.
// ---------------------------------------------------------------------------
/**
 * Builds the report `/admin/crypto-metadata` draws, read from the modules
 * that perform each algorithm.
 *
 * @param realmId - the realm
 * @returns the report
 */
function report(realmId) {
  log.debug('Entering report().');
  const chain = describe(realmId);
  const out = {
    tiers: TIERS.map(function (one) {
      return { id: one.id, label: one.label, profile: one.profile,
               what: one.what,
               pathLen: (stsCrypto.x509Profile(one.profile) || {}).pathLen,
               keyUsage: (stsCrypto.x509Profile(one.profile) || {})
                 .keyUsage || [],
               years: (stsCrypto.x509Profile(one.profile) || {}).years };
    }),
    keyAlgorithms: keyAlgorithms(),
    // The choices for a tier's alternative key (#68), and `none`.
    alternativeKeyAlgorithms: alternativeKeyAlgs().concat([ALTERNATIVE_NONE]),
    signatureAlgorithms: ['rsa', 'ec', 'okp'].reduce(function (all, kind) {
      return all.concat(stsCrypto.x509SignatureAlgorithmsFor({ kind: kind })
        .map(function (id) {
          const spec = stsCrypto.x509SigAlg(id) || {};
          return { id: id, label: spec.label || id, weak: !!spec.weak,
                   kind: kind };
        }));
    }, []),
    encoder: REPORT_PROSE.encoder,
    // The two honest limits, said here so that every surface that draws this
    // report repeats them rather than each one deciding how to phrase it.
    // **THIS SENTENCE REVERSED ON 2026-09-11 AND THE OLD ONE IS WORTH KEEPING
    // IN VIEW**: it read *NONE. This service publishes no CRL and answers no
    // OCSP, so a certificate it issued is good until it expires.* Every
    // surface that draws this report repeated it, which is why it is one
    // string here rather than a paragraph on each page.
    //
    // What replaced it has to keep TWO CLAIMS APART that the old absence
    // made moot, and a reader who runs them together will draw the wrong
    // conclusion in the more dangerous direction: this service PUBLISHES
    // revocation, and it CONSULTS none.
    // **AND IT REVERSED A SECOND TIME ON 2026-09-12**, from *PUBLISHED, NOT
    // ENFORCED … WHAT THIS SERVICE DOES NOT DO IS CONSULT ONE … so a
    // certificate revoked here still gets in here*. The two claims are still
    // kept apart in the sentence — what is PUBLISHED and what is CONSULTED —
    // because they are still two pieces of work, and the second half is read
    // from `common/revocation_status.js` so it names the policy in force.
    revocation: 'PUBLISHED AND CONSULTED. Every certificate authority here ' +
             'signs a CRL (RFC 5280 section 5) and answers OCSP (RFC 6960), ' +
             'at /pki/crl/{scope}/{ca} and /pki/ocsp/{scope}/{ca}, and every ' +
             'certificate this service issues names its own over http and ' +
             'ldap. Anything replaced or rotated is put on ' +
             'the issuer\'s list as `superseded` automatically. WHAT A ' +
             'PRESENTED CERTIFICATE IS HELD TO: ' +
             require('./revocation_status').describePolicy().sentence +
             ' Removing the key pair from an application\'s entry is a THIRD ' +
             'thing again — it stops this service trusting an assertion ' +
             'signed with that key, and puts nothing on any list.',
    residency: keystore.persists() ? REPORT_PROSE.residencyPersisted
                                   : REPORT_PROSE.residencyMemory,
    chain: chain
  };
  log.debug('Leaving report().');
  return out;
}

// ===========================================================================
// SOMEBODY ELSE'S CERTIFICATES (#40, 2026-09-21): A PATH TO A CALLER'S TRUST
// ANCHORS, AND OPENSSH CERTIFICATES.
//
// Everything above this section is about the authority THIS service keeps.
// SPIFFE's node attestors verify certificates from authorities it does not
// keep — an operator's CA (x509pop), a DevID CA and a TPM manufacturer
// (tpm_devid), an SSH host CA (sshpop) — against anchors configured on the
// realm. They were written beside their attestors on the first day and moved
// here the same day, at rcbj's direction: every certificate path this
// service checks is checked in this module, and every signature in
// `crypto.js`.
//
// **`verifyPathToAnchors()` IS GO'S `x509.Certificate.Verify()`** with
// caller-supplied roots and `ExtKeyUsageAny`, because SPIRE is what the
// attestors copy. Since #201 it BACKTRACKS over every issuer whose name
// matches and whose key verifies — it took the first name match and stopped,
// until x509-limbo's path-building cases — checks each signature with the
// `x509.js`, which reads ML-DSA, SLH-DSA and composite signatures, and
// holds the path to `pathRuleProblem()` and `pathValidityProblem()`, the one
// set of RFC 5280 rules every path here is held to (see the section header
// above `pathRuleProblem()`). The path must end at a certificate in the
// anchors, which need not be self-signed (Go's roots are a pool, so a root's
// own signature is never asked about).
//
// **A CRITICAL EXTENSION THIS MODULE DOES NOT UNDERSTAND IS REFUSED** on any
// certificate — Go refuses those too — unless the caller names it
// (`opts.allowCritical`). **NAME CONSTRAINTS ARE EVALUATED since #201**; they
// were refused wholesale, which refused every legitimate constrained CA and
// was the one thing here that failed closed only because nothing was
// checked.
//
// **THE OPENSSH HALF** reads RFC 4251's wire types and OpenSSH's
// PROTOCOL.certkeys: ssh-rsa, ecdsa-sha2-nistp256/384/521, ssh-ed25519 and
// their -cert-v01 versions, an authorized_keys line, SHA-256 fingerprints,
// and `checkSshHostCertificate()`, which is `x/crypto/ssh`'s
// `CertChecker.CheckHostKey()`. DSA is refused; OpenSSH defines no
// post-quantum signature. Since #1955 P3 the two security-key (`sk-`) types
// PARSE — the SSH user CA certifies them — and still verify no signature.
// The same section ISSUES user certificates (`buildSshCertificate()`), builds
// a key revocation list (PROTOCOL.krl, `buildSshKrl()`) and reads a security
// key's enrolment attestation (PROTOCOL.u2f, `parseSshSkAttestation()`).
// ===========================================================================

// One certificate from DER: `{ der, pem, x509, sha1 }`, `sha1` being SPIRE's
// fingerprint (SHA-1 of the DER, lowercase hex). null when it is not one.
/**
 * Reads one certificate from DER.
 *
 * @param der - the DER bytes
 * @returns `{ der, pem, x509, sha1 }`, `sha1` being SPIRE's fingerprint
 *   (lowercase hex SHA-1 of the DER), or null when it is not a certificate
 */
function certificateFromDer(der) {
  log.debug("Entering certificateFromDer().");
  try {
    const x509cert = stsCrypto.parseCertificate(Buffer.from(der || []));
    log.debug("Leaving certificateFromDer().");
    return { der: Buffer.from(x509cert.raw), pem: x509cert.toString(),
             x509: x509cert,
             sha1: stsCrypto.sha1Digest('certificate-fingerprint',
                                        x509cert.raw, 'hex') };
  } catch (e) {
    log.debug("Caught in certificateFromDer(): " + ((e && e.message) || e));
    log.debug("Leaving certificateFromDer(). Not a certificate.");
    return null;
  }
}

// Every certificate in a PEM bundle. A block that does not parse is counted
// and skipped, never fatal, so one bad paste does not take the rest of an
// operator's anchors with it.
/**
 * Reads every certificate in a PEM bundle.
 *
 * A block that does not parse is counted and skipped, never fatal, so one
 * bad paste does not lose the rest of an operator's anchors.
 * @param pemText - the PEM text
 * @returns `{ certificates, unreadable }`, the certificates as
 *   `certificateFromDer()` makes them and the count of blocks skipped
 */
function certificateBundle(pemText) {
  log.debug("Entering certificateBundle().");
  const blocks = String(pemText || '').match(
    /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) || [];
  const certificates = [];
  let unreadable = 0;
  blocks.forEach(function (block) {
    const body = block.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
    const one = certificateFromDer(Buffer.from(body, 'base64'));
    if (one) {
      certificates.push(one);
    } else {
      unreadable++;
    }
  });
  log.debug("Leaving certificateBundle(). " + certificates.length +
            " certificate(s), " + unreadable + " unreadable.");
  return { certificates: certificates, unreadable: unreadable };
}

// WHAT AN OPERATOR'S TRUST ANCHORS ARE, for a page that shows them (#94): each
// certificate in a PEM bundle as a person reads it — subject, issuer,
// validity, whether it is a CA, its SHA-256 fingerprint — and how many blocks
// did not parse. The bundle is read by certificateBundle() above; this only
// describes it, so every page that shows an operator's pasted chain shows it
// the same way.
/**
 * Describes each certificate in a PEM bundle for a page: subject, issuer,
 * validity, CA or not, and SHA-256 fingerprint.
 *
 * @param pemText - the PEM text
 * @param nowMs - the instant `expired` and `notYetValid` are judged at
 * @returns `{ certificates, unreadable }`
 */
function describeCertificateBundle(pemText, nowMs) {
  log.debug("Entering describeCertificateBundle().");
  const now = typeof nowMs === 'number' ? nowMs : Date.now();
  const read = certificateBundle(pemText);
  const certificates = read.certificates.map(function (one) {
    const x = one.x509;
    const from = new Date(x.validFrom).getTime();
    const to = new Date(x.validTo).getTime();
    return {
      subject: String(x.subject || '').replace(/\n/g, ', '),
      issuer: String(x.issuer || '').replace(/\n/g, ', '),
      notBefore: new Date(from).toISOString(),
      notAfter: new Date(to).toISOString(),
      expired: to < now,
      notYetValid: from > now,
      ca: x.ca === true,
      selfSigned: String(x.subject) === String(x.issuer),
      sha256: String(x.fingerprint256 || '').toLowerCase()
    };
  });
  log.debug("Leaving describeCertificateBundle(). " + certificates.length +
            " certificate(s).");
  return { certificates: certificates, unreadable: read.unreadable };
}

// A certificate's SubjectPublicKeyInfo, read with pkijs so that a key node
// cannot read (a post-quantum one) is still there to describe —
// `stsCrypto.publicKeyFromSpki()` takes it. null when it cannot be read.
/**
 * Reads a certificate's SubjectPublicKeyInfo with pkijs.
 *
 * Works for a key node cannot read (a post-quantum one); the result is what
 * `stsCrypto.publicKeyFromSpki()` takes.
 * @param one - a certificate as `certificateFromDer()` makes it
 * @returns the SubjectPublicKeyInfo, or null when it cannot be read
 */
function spkiOf(one) {
  log.debug("Entering spkiOf().");
  try {
    const cert = pkijs.Certificate.fromBER(new Uint8Array(one.der));
    const der = Buffer.from(cert.subjectPublicKeyInfo.toSchema().toBER(false));
    log.debug("Leaving spkiOf().");
    return der;
  } catch (e) {
    log.debug("Caught in spkiOf(): " + ((e && e.message) || e));
    log.debug("Leaving spkiOf(). Unreadable.");
    return null;
  }
}

// The keyUsage bits a certificate states, by name, or null when it states
// none — Go's `KeyUsage` is zero then, which permits nothing.
/**
 * Lists the keyUsage bits a certificate states, by name.
 *
 * @param one - a certificate as `certificateFromDer()` makes it
 * @returns a promise of the names, or null when the certificate states no
 *   keyUsage (which, as Go reads it, permits nothing)
 */
async function keyUsageOf(one) {
  log.debug("Entering keyUsageOf().");
  const ku = (await extensionsOf(one)).filter(function (ext) {
    return ext.name === 'keyUsage';
  })[0];
  log.debug("Leaving keyUsageOf().");
  return ku && Array.isArray(ku.value) ? ku.value.slice(0) : null;
}

// The RSA modulus size of a certificate's key in bits; 0 for any other key.
/**
 * Answers the RSA modulus size of a certificate's key.
 *
 * @param one - a certificate as `certificateFromDer()` makes it
 * @returns the size in bits, or 0 for any key that is not RSA
 */
function rsaKeyBits(one) {
  log.debug("Entering rsaKeyBits().");
  let bits = 0;
  try {
    const key = one.x509.publicKey;
    if (key.asymmetricKeyType === 'rsa' ||
        key.asymmetricKeyType === 'rsa-pss') {
      bits = Number((key.asymmetricKeyDetails || {}).modulusLength || 0);
    }
  } catch (e) {
    log.debug("Caught in rsaKeyBits(): " + ((e && e.message) || e));
  }
  log.debug("Leaving rsaKeyBits(). " + bits);
  return bits;
}

// The described extensions of one certificate, from `x509.js`.
async function extensionsOf(one) {
  log.debug("Entering extensionsOf().");
  const described = await stsCrypto.x509DescribeCertificate(one.pem);
  log.debug("Leaving extensionsOf().");
  return (described && described.extensions) || [];
}

// The certificates a named source of anchors holds, as `certificateFromDer()`
// entries for the anchors and DER for the intermediates. `signer_truststore`
// requires this module, so it is reached lazily, as `revocation_status` is.
function namedAnchors(source, options) {
  log.debug("Entering namedAnchors(). " + source);
  let anchorDers = [];
  let intermediates = [];
  if (source === 'signer-truststore') {
    // THE USE CASE'S TRUSTSTORES (#2118): what the purpose's use case is
    // assigned, the signer truststore among them by default. A purpose with
    // no such use case keeps the signer truststore alone. Both are reached
    // lazily: each requires this module.
    const useCases = require('./truststore_use_cases');
    const row = useCases.forPurpose(options.purpose, options.variant);
    if (row && useCases.assignable(row)) {
      const resolved = require('./truststores').resolve(row.id, {
        realmId: options.realmId, expandSystem: true,
        context: Object.assign({ purpose: options.purpose },
                               options.trustContext || {})
      });
      anchorDers = resolved.anchors.map(function (pem) {
        return pemToDer(pem);
      });
      intermediates = resolved.intermediates.map(function (pem) {
        return pemToDer(pem);
      });
    } else {
      const held = require('./signer_truststore')
        .anchorsFor(options.realmId, options.purpose);
      anchorDers = held.anchors;
      intermediates = held.intermediates;
    }
  } else {
    anchorDers = trustAnchorsFor(options.realmId).map(function (pem) {
      return pemToDer(pem);
    });
  }
  const anchors = anchorDers.map(function (der) {
    return certificateFromDer(der);
  }).filter(Boolean);
  log.debug("Leaving namedAnchors(). " + anchors.length + " anchor(s).");
  return { anchors: anchors, intermediates: intermediates };
}

// ---------------------------------------------------------------------------
// WHO MAY ENTER A TRUSTSTORE (#1360, gap 5 of the audit): the one admission
// rule, for the signer truststore and the client-certificate truststore and
// the files beside each. An ANCHOR is a self-signed CA, whose self-signature
// verifies, within its validity, that may sign certificates. An INTERMEDIATE
// is a CA that chains to an anchor already held. A LEAF is refused from both:
// a leaf to pin goes on the entry or relationship that uses it, and a
// self-signed leaf in OpenSSL's store is an anchor for itself, which is the
// hole this closes. The validity and strength of an anchor are asked even
// though RFC 5280 relies on neither, because this is an administrator deciding
// what to trust from here on rather than a path being walked.
// ---------------------------------------------------------------------------
// The half of the rule that needs no engine: is this the kind of certificate
// the role asks for at all. `{ entry, facts, role, problem }`.
function anchorFieldsOf(cert, opts) {
  log.debug("Entering anchorFieldsOf().");
  let entry = null;
  try {
    const der = Buffer.isBuffer(cert) || cert instanceof Uint8Array ? cert :
      stsCrypto.parseCertificate(String(cert)).raw;
    entry = certificateFromDer(der);
  } catch (e) {
    log.debug("Caught in anchorFieldsOf(): " + ((e && e.message) || e));
  }
  if (!entry) {
    log.debug("Leaving anchorFieldsOf(). Not a certificate.");
    return { problem: { code: 'STS-PKI-0238', role: opts.role || '',
                        why: 'this is not an X.509 certificate' } };
  }
  const facts = stsCrypto.certificateFacts(entry.x509);
  const role = opts.role || (facts.selfIssued ? 'anchor' : 'intermediate');
  const out = { entry: entry, facts: facts, role: role, problem: null };
  if (!facts.ca) {
    out.problem = { code: 'STS-PKI-0234', role: role, why: '"' + facts.subject +
      '" is a leaf, not a certificate authority: a leaf to pin goes on the ' +
      'entry or relationship that uses it, never in a truststore' };
  } else if (role === 'anchor' && !facts.selfIssued) {
    out.problem = { code: 'STS-PKI-0228', role: role, why: '"' + facts.subject +
      '" is not self-signed, so it cannot be an anchor; add the Root it ' +
      'chains to, and this as an intermediate' };
  } else {
    const field = stsCrypto.certificateFieldProblem(entry.x509,
      { role: role, keyUsage: ['keyCertSign'], now: opts.now });
    if (field) {
      const codes = { validity: 'STS-PKI-0231',
                      'basic-constraints': 'STS-PKI-0229',
                      'key-usage': 'STS-PKI-0230' };
      out.problem = { code: codes[field.check] || 'STS-PKI-0232', role: role,
                      why: field.why };
    }
  }
  log.debug("Leaving anchorFieldsOf(). " + (out.problem ? out.problem.code :
                                            'holds'));
  return out;
}

/**
 * Holds a certificate to the admission rule of a truststore.
 *
 * @param cert - PEM text or DER bytes
 * @param options - `{ role: 'anchor'|'intermediate' (omitted: a self-issued
 *   certificate is an anchor, any other an intermediate), heldAnchors: the
 *   anchors an intermediate may chain to, as PEM or DER, heldIntermediates,
 *   now }`
 * @returns a promise of null, or `{ code, why, role }`
 */
async function anchorProblem(cert, options) {
  log.debug("Entering anchorProblem().");
  const opts = options || {};
  const read = anchorFieldsOf(cert, opts);
  if (read.problem) {
    log.debug("Leaving anchorProblem(). " + read.problem.code);
    return read.problem;
  }
  if (read.role === 'anchor' && !(await pathSigned(read.entry, read.entry))) {
    log.debug("Leaving anchorProblem(). The self-signature does not verify.");
    return { code: 'STS-PKI-0228', role: read.role, why: '"' +
             read.facts.subject + '" does not verify under its own key' };
  }
  if (read.role === 'intermediate') {
    const held = (opts.heldAnchors || []).map(function (one) {
      return certificateFromDer(typeof one === 'string' ?
        stsCrypto.parseCertificate(one).raw : one);
    }).filter(Boolean);
    const path = await verifyPathToAnchors(read.entry.der,
      opts.heldIntermediates || [], held, { now: opts.now });
    if (!path.ok) {
      log.debug("Leaving anchorProblem(). Reaches no held anchor.");
      return { code: 'STS-PKI-0233', role: read.role, why: '"' +
               read.facts.subject + '" chains to no anchor held here (' +
               path.reason + ')' };
    }
  }
  log.debug("Leaving anchorProblem(). Admitted as " + read.role + ".");
  return null;
}

/**
 * The same rule for the client-certificate truststore's synchronous doors: a
 * listener's context is rebuilt in the same tick, and the file is read at
 * require. The signature and the one hop go through node, so a key node cannot
 * read is held to the fields alone here; such an anchor is still only what
 * OpenSSL will build a path to.
 *
 * @param cert - PEM text or DER bytes
 * @param options - as `anchorProblem()`; `heldAnchors` are the certificates an
 *   intermediate may be issued by, directly
 * @returns null, or `{ code, why, role }`
 */
function anchorProblemSync(cert, options) {
  log.debug("Entering anchorProblemSync().");
  const opts = options || {};
  const read = anchorFieldsOf(cert, opts);
  if (read.problem) {
    log.debug("Leaving anchorProblemSync(). " + read.problem.code);
    return read.problem;
  }
  if (read.role === 'anchor') {
    let signed = true;
    try {
      signed = stsCrypto.certificateSignedWith(read.entry.x509,
                                               read.entry.x509.publicKey);
    } catch (e) {
      log.debug("Caught in anchorProblemSync(): " + ((e && e.message) || e));
    }
    if (!signed) {
      log.debug("Leaving anchorProblemSync(). Not self-signed.");
      return { code: 'STS-PKI-0228', role: read.role, why: '"' +
               read.facts.subject + '" does not verify under its own key' };
    }
  } else {
    const held = (opts.heldAnchors || []).map(function (one) {
      return { raw: typeof one === 'string' ?
        stsCrypto.parseCertificate(one).raw : one };
    });
    const direct = verifyIssuedDirectly(read.entry.der, held,
                                        { now: opts.now });
    if (!direct.ok) {
      log.debug("Leaving anchorProblemSync(). Reaches nothing held.");
      return { code: 'STS-PKI-0233', role: read.role, why: '"' +
               read.facts.subject + '" chains to nothing held here (' +
               direct.reason + ')' };
    }
  }
  log.debug("Leaving anchorProblemSync(). Admitted as " + read.role + ".");
  return null;
}


// Build and verify a path from `leafDer` through `intermediateDers` to one of
// `anchors` (certificateFromDer() answers). `opts.now` is milliseconds;
// `opts.skewMs` widens every validity window; `opts.allowCritical` names
// critical extensions not to refuse. Resolves `{ ok: true, chain }` — leaf
// first, the anchor last — or `{ ok: false, reason, check }`. Never rejects.
//
// **IT BACKTRACKS (#201).** Every issuer whose name matches and whose key
// verifies the certificate is a candidate, an anchor before an intermediate
// and one whose subjectKeyIdentifier matches the authorityKeyIdentifier
// before one that does not; a candidate path that fails a rule or the clock
// is abandoned for the next. The first version took the first issuer whose
// NAME matched and stopped there, so a cross-signed intermediate, a rolled
// key under the same name or an expired sibling refused a path that
// existed. Bounded by PATH_MAX_LENGTH and PATH_MAX_SIGNATURES, with no
// certificate — nor a second certificate with the same subject and key —
// used twice in one path, so a loop of cross-certificates ends.
/**
 * Builds and verifies a path from a leaf to one of the given anchors.
 *
 * @returns {Promise<{ ok: boolean, chain?: any[], reason?: string,
 *                     check?: string, policies?: string[] }>}
 */
async function verifyPathToAnchors(leafDer, intermediateDers, anchors, opts) {
  log.debug("Entering verifyPathToAnchors().");
  const options = opts || {};
  // A NAMED SOURCE OF ANCHORS (#1360): `signer-truststore` is the realm's
  // store, and what it holds as intermediates completes a chain; `realm` is
  // this service's Root. Answered through the same builder, with the source
  // recorded on the result.
  if (anchors === 'signer-truststore' || anchors === 'realm') {
    const named = namedAnchors(anchors, options);
    const result = /** @type {any} */ (await verifyPathToAnchors(leafDer,
      (intermediateDers || []).concat(named.intermediates), named.anchors,
      options));
    result.anchorSource = anchors;
    log.debug("Leaving verifyPathToAnchors(). Through " + anchors + ".");
    return result;
  }
  const leaf = certificateFromDer(leafDer);
  if (!leaf) {
    log.debug("Leaving verifyPathToAnchors(). No leaf.");
    return { ok: false, check: 'unusable',
             reason: 'the leaf is not an X.509 certificate' };
  }
  const intermediates = [];
  for (let i = 0; i < (intermediateDers || []).length; i++) {
    const one = certificateFromDer(intermediateDers[i]);
    if (!one) {
      log.debug("Leaving verifyPathToAnchors(). A bad intermediate.");
      return { ok: false, check: 'unusable',
               reason: 'intermediate certificate ' + i +
                       ' is not an X.509 certificate' };
    }
    intermediates.push(one);
  }
  const roots = anchors || [];
  if (!roots.length) {
    log.debug("Leaving verifyPathToAnchors(). No anchors.");
    return { ok: false, check: 'no-anchor',
             reason: 'no trust anchor is configured' };
  }
  const now = options.now === undefined ? Date.now() : options.now;
  const isAnchor = function (one) {
    log.debug("Entering isAnchor().");
    log.debug("Leaving isAnchor().");
    return roots.some(function (root) { return root.der.equals(one.der); });
  };
  // What the path has to hold before it is accepted: the rules, then the
  // clock. The first failure met is kept for the refusal when nothing holds.
  let firstFailure = null;
  // The user-constrained-policy-set of the path accepted (RFC 5280 section
  // 6.1.6), for a caller that asked for policies.
  let acceptedPolicies = [];
  const accept = function (path) {
    log.debug("Entering accept(). " + path.length + " certificate(s).");
    const problem = pathRuleProblem(path, options) ||
                    pathValidityProblem(path, now, options.skewMs);
    if (problem) {
      firstFailure = firstFailure || problem;
      log.debug("Leaving accept(). " + problem.check);
      return false;
    }
    acceptedPolicies = pathPolicyOutcome(path, options.policy)
      .userConstrainedPolicySet;
    log.debug("Leaving accept().");
    return true;
  };
  // A leaf that IS one of the anchors verifies as itself, as in Go.
  if (isAnchor(leaf)) {
    const alone = accept([leaf]);
    log.debug("Leaving verifyPathToAnchors(). The leaf is an anchor.");
    return alone ? { ok: true, chain: [leaf], policies: acceptedPolicies }
                 : { ok: false, check: firstFailure.check,
                     reason: firstFailure.why };
  }
  let signatures = 0;
  let exhausted = false;
  let unsigned = '';
  const identityOf = function (one) {
    log.debug("Entering identityOf().");
    const facts = pathFactsOf(one);
    const spki = facts.pk ? Buffer.from(facts.pk.subjectPublicKeyInfo
      .toSchema().toBER(false)).toString('hex') : one.der.toString('hex');
    log.debug("Leaving identityOf().");
    return facts.subjectRdns.join(',') + '|' + spki;
  };
  // The issuers of `top` worth trying, best first.
  const candidatesFor = function (top, path) {
    log.debug("Entering candidatesFor().");
    const facts = pathFactsOf(top);
    const inPath = path.map(identityOf);
    const out = roots.map(function (one) {
      return { one: one, anchor: true };
    }).concat(intermediates.filter(function (one) {
      return !isAnchor(one);
    }).map(function (one) {
      return { one: one, anchor: false };
    })).filter(function (candidate) {
      const theirs = pathFactsOf(candidate.one);
      return !theirs.problem &&
             theirs.subjectRdns.join(',') === facts.issuerRdns.join(',') &&
             inPath.indexOf(identityOf(candidate.one)) < 0;
    });
    const rank = function (candidate) {
      log.debug("Entering rank().");
      const theirs = pathFactsOf(candidate.one);
      const keyed = facts.authorityKeyIdentifier && theirs.keyIdentifier &&
                    facts.authorityKeyIdentifier === theirs.keyIdentifier;
      log.debug("Leaving rank().");
      return (candidate.anchor ? 0 : 2) + (keyed ? 0 : 1);
    };
    out.sort(function (a, b) { return rank(a) - rank(b); });
    log.debug("Leaving candidatesFor(). " + out.length + ".");
    return out;
  };
  const extend = async function (path) {
    log.debug("Entering extend(). " + path.length + " certificate(s).");
    if (path.length >= PATH_MAX_LENGTH) {
      exhausted = true;
      log.debug("Leaving extend(). Too long.");
      return null;
    }
    const top = path[path.length - 1];
    const candidates = candidatesFor(top, path);
    for (let c = 0; c < candidates.length; c++) {
      if (signatures >= PATH_MAX_SIGNATURES) {
        exhausted = true;
        log.debug("Leaving extend(). Out of signature checks.");
        return null;
      }
      signatures++;
      const candidate = candidates[c];
      if (!(await pathSigned(top, candidate.one))) {
        unsigned = unsigned || 'the signature on "' + pathSubjectOf(top) +
                   '" does not verify under the key of "' +
                   pathSubjectOf(candidate.one) + '", the only certificate ' +
                   'that names itself as its issuer';
        continue;
      }
      const longer = path.concat([candidate.one]);
      if (candidate.anchor) {
        if (accept(longer)) {
          log.debug("Leaving extend(). Anchored.");
          return longer;
        }
        continue;
      }
      const found = await extend(longer);
      if (found) {
        log.debug("Leaving extend(). Found below.");
        return found;
      }
    }
    log.debug("Leaving extend(). Nothing from here.");
    return null;
  };
  let chain = null;
  try {
    chain = await extend([leaf]);
  } catch (e) {
    log.debug("Caught in verifyPathToAnchors(): " + ((e && e.message) || e));
    log.debug("Leaving verifyPathToAnchors(). The builder threw.");
    return { ok: false, check: 'unusable',
             reason: 'the path could not be built: ' +
                     ((e && e.message) || e) };
  }
  if (chain) {
    // A FOREIGN hybrid path (#68): a wrong alternative signature is refused;
    // an absent or uncheckable one is the issuer's business — see
    // `alternativeProblem()`. Asked of the path the builder accepted.
    const altPems = chain.map(function (one) {
      return one.pem;
    });
    const altProblem = await alternativeProblem(altPems,
      await stsCrypto.x509VerifyChain(altPems), { required: false });
    if (altProblem) {
      log.debug("Leaving verifyPathToAnchors(). A wrong alternative " +
                "signature.");
      return { ok: false, check: 'alternative-signature',
               reason: alternativeSentence(altProblem,
                                           pathSubjectOf(chain[altProblem.index])) };
    }
    log.debug("Leaving verifyPathToAnchors(). " + chain.length +
              " certificate(s).");
    return { ok: true, chain: chain, policies: acceptedPolicies };
  }
  if (firstFailure) {
    log.debug("Leaving verifyPathToAnchors(). " + firstFailure.check);
    return { ok: false, check: firstFailure.check, reason: firstFailure.why };
  }
  const leafFacts = pathFactsOf(leaf);
  if (leafFacts.problem) {
    log.debug("Leaving verifyPathToAnchors(). An unusable leaf.");
    return { ok: false, check: 'unusable',
             reason: '"' + pathSubjectOf(leaf) + '" ' + leafFacts.problem };
  }
  log.debug("Leaving verifyPathToAnchors(). No path.");
  return { ok: false,
           check: exhausted ? 'exhausted' : (unsigned ? 'signature'
                                                      : 'no-path'),
           reason: exhausted
             ? 'no path to a configured trust anchor was found within ' +
               PATH_MAX_LENGTH + ' certificates and ' + PATH_MAX_SIGNATURES +
               ' signature checks'
             : (unsigned || 'no path from "' + pathSubjectOf(leaf) +
                            '" to a configured trust anchor') };
}

// ---------------------------------------------------------------------------
// THE CHAIN OPENSSL VERIFIED, HELD TO THE SAME RULES (#201).
//
// Two surfaces here let OpenSSL build and verify a path — the main port's
// client certificate (`socket.authorized`) and every outbound request
// (`common/outbound_tls.ts`) — and x509-limbo found OpenSSL accepting paths
// the rules above refuse: a nameConstraints on an end entity, an empty or
// malformed constraint, a malformed name under a constraint, a wildcard that
// reaches into an excluded subtree (CVE-2025-61727), a root with no
// basicConstraints. OpenSSL is not replaced — it still builds the path,
// checks every signature and the clock — and what it verified is then asked
// these rules too. `peer` is node's DETAILED peer certificate
// (`getPeerCertificate(true)`), whose `issuerCertificate` links are the chain
// node reports, ending at the anchor. Answers `pathRuleProblem()`'s verdict
// or null; a chain it cannot read is left to OpenSSL's answer.
// ---------------------------------------------------------------------------
/**
 * Holds a chain OpenSSL already verified to this module's path rules.
 *
 * Used for the main port's client certificate and every outbound request,
 * where OpenSSL was found to accept paths these rules refuse. A chain that
 * cannot be read is left to OpenSSL's answer.
 * @param peer - node's detailed peer certificate
 *   (`getPeerCertificate(true)`), linked through `issuerCertificate`
 * @returns `pathRuleProblem()`'s verdict, or null when the chain passes
 */
function peerChainProblem(peer) {
  log.debug("Entering peerChainProblem().");
  const path = [];
  const seen = {};
  let current = peer;
  while (current && current.raw && path.length < PATH_MAX_LENGTH) {
    const key = String(current.fingerprint256 || path.length);
    if (seen[key]) {
      break;
    }
    seen[key] = true;
    const one = certificateFromDer(current.raw);
    if (!one) {
      log.debug("Leaving peerChainProblem(). Unreadable.");
      return null;
    }
    path.push(one);
    current = current.issuerCertificate;
  }
  if (!path.length) {
    log.debug("Leaving peerChainProblem(). No certificate.");
    return null;
  }
  const problem = pathRuleProblem(path, {});
  log.debug("Leaving peerChainProblem(). " +
            (problem ? problem.check : 'It holds.'));
  return problem;
}

// ---------------------------------------------------------------------------
// THE SYNCHRONOUS DOOR (#201): is `leaf` issued, directly, by one of
// `authorities`, and does the two-certificate path hold the rules above?
//
// For the doors that answer inside a synchronous handler and deliberately
// walk no chain — the SPIRE Server API's caller check (`spiffe_auth.ts`,
// whose SVIDs this service's Issuing CA signs directly) and an OpenID4VCI
// key attestation's `x5c` (`vc_issuer.ts`). They used node's
// `checkIssued()` and `verify()` and nothing else, so a leaf that was
// itself a CA, carried a critical extension nothing reads or sat outside a
// name constraint was accepted. The signature is node's, so an authority
// with a key OpenSSL cannot read (a post-quantum one) verifies nothing
// here; the asynchronous `verifyPathToAnchors()` is the door for those.
//
// `authorities` are `{ certificate: X509Certificate, ... }` or DER/PEM;
// `opts` as `verifyPathToAnchors()`. `{ ok: true, index }` — which authority
// — or `{ ok: false, check, reason }`.
// ---------------------------------------------------------------------------
/**
 * Checks, synchronously, that a leaf is issued directly by one of the given
 * authorities and that the two-certificate path holds the path rules.
 *
 * Uses node's signature check, so an authority with a key OpenSSL cannot
 * read (a post-quantum one) verifies nothing here; `verifyPathToAnchors()`
 * is the door for those.
 * @param leafDer - the leaf certificate, DER or PEM
 * @param authorities - `{ certificate: X509Certificate }` entries, or DER
 *   or PEM
 * @param opts - options as `verifyPathToAnchors()` takes them
 * @returns `{ ok: true, index }` naming the authority, or
 *   `{ ok: false, check, reason }`
 */
function verifyIssuedDirectly(leafDer, authorities, opts) {
  log.debug("Entering verifyIssuedDirectly().");
  const options = opts || {};
  const leaf = certificateFromDer(leafDer);
  if (!leaf) {
    log.debug("Leaving verifyIssuedDirectly(). No leaf.");
    return { ok: false, check: 'unusable',
             reason: 'the certificate is not an X.509 certificate' };
  }
  let firstFailure = null;
  let signedByAny = false;
  const entryOf = function (given) {
    log.debug("Entering entryOf().");
    let entry = null;
    if (given && given.certificate && given.certificate.raw) {
      entry = certificateFromDer(given.certificate.raw);
    } else if (given && given.raw) {
      entry = certificateFromDer(given.raw);
    } else if (Buffer.isBuffer(given)) {
      entry = certificateFromDer(given);
    } else if (typeof given === 'string') {
      entry = certificateFromDer(pemToDer(given));
    }
    log.debug("Leaving entryOf().");
    return entry;
  };
  for (let i = 0; i < (authorities || []).length; i++) {
    const authority = entryOf(authorities[i]);
    if (!authority) {
      continue;
    }
    let signed = false;
    try {
      signed = leaf.x509.checkIssued(authority.x509) &&
               stsCrypto.certificateSignedWith(leaf.x509,
                                               authority.x509.publicKey);
    } catch (e) {
      // `verify` throws for a key of the wrong type — the ordinary case when
      // the authorities hold an EC and an RSA key. It did not sign this.
      log.debug("Caught in verifyIssuedDirectly(): " +
                ((e && e.message) || e));
      signed = false;
    }
    if (!signed) {
      continue;
    }
    signedByAny = true;
    const path = [leaf, authority];
    const problem = pathRuleProblem(path, options) ||
                    pathValidityProblem(path, options.now === undefined
                      ? Date.now() : options.now, options.skewMs);
    if (!problem) {
      log.debug("Leaving verifyIssuedDirectly(). Authority " + i + ".");
      return { ok: true, index: i, chain: path };
    }
    firstFailure = firstFailure || problem;
  }
  if (firstFailure) {
    log.debug("Leaving verifyIssuedDirectly(). " + firstFailure.check);
    return { ok: false, check: firstFailure.check,
             reason: firstFailure.why };
  }
  log.debug("Leaving verifyIssuedDirectly(). Nothing signed it.");
  return { ok: false, check: signedByAny ? 'unusable' : 'no-path',
           reason: 'no authority given issued and signed "' +
                   pathSubjectOf(leaf) + '"' };
}


// ----- A certificate's serial, as a status list keys it (#256) --------------
//
// Google's Android key attestation status list keys each entry by the
// certificate's serial number in lower-case hexadecimal with no leading
// zeros; `risk_datasets.androidSerialKey()` normalises the list's side the
// same way. '' for bytes that are not a certificate.
/**
 * Returns a certificate's serial number as lower-case hexadecimal with no
 * leading zeros.
 *
 * @param {Buffer|string} der - the certificate, DER bytes or PEM
 * @returns {string} the serial, or '' for a value that is not a certificate
 */
function certificateSerialHex(der) {
  log.debug("Entering certificateSerialHex().");
  let out = '';
  try {
    const cert = stsCrypto.parseCertificate(
      typeof der === 'string' ? der : Buffer.from(der || []));
    out = String(cert.serialNumber || '').toLowerCase()
      .replace(/^0+(?=.)/, '');
  } catch (e) {
    log.debug("Caught in certificateSerialHex(): " + ((e && e.message) || e));
    out = '';
  }
  log.debug("Leaving certificateSerialHex().");
  return out;
}

// ----- WebAuthn attestation certificates (#105) -----------------------------
//
// What `authn/webauthn_attestation.ts` asks of an attestation certificate —
// sections 8.2.1 (packed), 8.3.1 (tpm), 8.4.1 (android-key), 8.6
// (fido-u2f) and 8.8 (apple) of WebAuthn Level 3 — read here with pkijs
// because every certificate question this service asks is answered in this
// module (rcbj, 2026-09-21). The EXTENSION VALUES WebAuthn defines are
// decoded by `crypto.js`'s section 10; this answers only the certificate's
// own fields and hands the raw values over.

// Subject attribute types by OID, for the four section 8.2.1 names.
const SUBJECT_TYPES = { '2.5.4.6': 'C', '2.5.4.10': 'O', '2.5.4.11': 'OU',
                        '2.5.4.3': 'CN' };

// `{ version, subject: { C, O, OU, CN }, subjectEmpty, ca, eku: [oids],
// extensions: { oid: { critical, value } }, sanDirectoryTypes: [oids],
// publicKeyJwk, keyType, curve }` for a DER certificate, or null when it is
// not one. `version` is X.509's (3 for v3). `ca` is null when there is no
// basicConstraints. `sanDirectoryTypes` are the attribute types inside the
// directoryName entries of subjectAltName, which is where a TPM AIK
// certificate names its TPM (TCG EK Credential Profile section 3.2.9).
/**
 * Reads the facts of a WebAuthn attestation certificate.
 *
 * `sanDirectoryTypes` are the attribute types inside subjectAltName's
 * directoryName entries, where a TPM AIK certificate names its TPM.
 * @param der - the certificate's DER
 * @returns `{ version, subject, subjectEmpty, ca, eku, extensions,
 *   sanDirectoryTypes, publicKeyJwk, keyType, curve }`, or null when it is
 *   not a certificate
 */
function attestationCertificateFacts(der) {
  log.debug("Entering attestationCertificateFacts().");
  let cert = null;
  try {
    cert = pkijs.Certificate.fromBER(new Uint8Array(Buffer.from(der || [])));
  } catch (e) {
    log.debug("Caught in attestationCertificateFacts(): " +
              ((e && e.message) || e));
    log.debug("Leaving attestationCertificateFacts(). Not a certificate.");
    return null;
  }
  // OpenSSL may refuse a certificate whose key it cannot load. pkijs has
  // already read it; the key is recovered from the SubjectPublicKeyInfo.
  let node = null;
  try {
    node = stsCrypto.parseCertificate(Buffer.from(der || []));
  } catch (e) {
    log.debug("Caught in attestationCertificateFacts(): " +
              ((e && e.message) || e));
    node = null;
  }
  const subject = {};
  (cert.subject.typesAndValues || []).forEach(function (tv) {
    const name = SUBJECT_TYPES[tv.type];
    if (name) {
      subject[name] = String(tv.value.valueBlock.value);
    }
  });
  const extensions = {};
  let ca = null;
  let eku = [];
  let sanDirectoryTypes = [];
  (cert.extensions || []).forEach(function (ext) {
    extensions[ext.extnID] = {
      critical: !!ext.critical,
      value: Buffer.from(ext.extnValue.valueBlock.valueHexView) };
    try {
      switch (ext.extnID) {
        case '2.5.29.19':
          ca = !!(ext.parsedValue && ext.parsedValue.cA);
          break;
        case '2.5.29.37':
          eku = ((ext.parsedValue && ext.parsedValue.keyPurposes) || [])
            .map(String);
          break;
        case '2.5.29.17':
          ((ext.parsedValue && ext.parsedValue.altNames) || [])
            .forEach(function (name) {
              if (name.type === 4 && name.value &&
                  Array.isArray(name.value.typesAndValues)) {
                name.value.typesAndValues.forEach(function (tv) {
                  sanDirectoryTypes.push(String(tv.type));
                });
              }
            });
          break;
      }
    } catch (e) {
      log.debug("Caught in attestationCertificateFacts(): " +
                ((e && e.message) || e));
      // An extension pkijs could not parse is reported as present, with no
      // parsed meaning; the caller's check then fails on what it needed.
    }
  });
  let publicKeyJwk = null;
  let keyType = '';
  let curve = '';
  if (node) {
    try {
      keyType = String(node.publicKey.asymmetricKeyType || '');
      curve = String((node.publicKey.asymmetricKeyDetails || {})
        .namedCurve || '');
      publicKeyJwk = stsCrypto.exportJwk(node.publicKey);
    } catch (e) {
      log.debug("Caught in attestationCertificateFacts(): " +
                ((e && e.message) || e));
      // The certificate parsed and its key did not export. A post-quantum
      // key is an AKP JWK from the SPKI, below.
    }
  }
  if (!publicKeyJwk) {
    try {
      const spki = Buffer.from(cert.subjectPublicKeyInfo.toSchema()
        .toBER(false));
      const decoded = stsCrypto.pqcX509DecodeSpki(new Uint8Array(spki));
      if (decoded && decoded.pub && decoded.alg) {
        // RFC 9964: { kty, alg, pub }, pub the raw key octets. The same
        // shape a COSE ML-DSA credential key is stored as, so a thumbprint
        // of the two is a thumbprint of the same members. A key this does
        // not know stays without a JWK, and a caller comparing keys finds
        // no match.
        publicKeyJwk = stsCrypto.pqcAkpPublicJwk(decoded.alg, decoded.pub);
        keyType = 'akp';
      }
    } catch (e) {
      log.debug("Caught in attestationCertificateFacts(): " +
                ((e && e.message) || e));
    }
  }
  const subjectText = node ? String(node.subject || '')
    : ['CN', 'O', 'OU', 'C'].filter(function (name) {
      return subject[name];
    }).map(function (name) {
      return name + '=' + subject[name];
    }).join(', ');
  log.debug("Leaving attestationCertificateFacts().");
  return { version: Number(cert.version) + 1, subject: subject,
           subjectEmpty: !(cert.subject.typesAndValues || []).length,
           ca: ca, eku: eku, extensions: extensions,
           sanDirectoryTypes: sanDirectoryTypes, publicKeyJwk: publicKeyJwk,
           keyType: keyType, curve: curve,
           pem: node ? node.toString()
             : certificatePemOf(Buffer.from(der || []).toString('base64')),
           subjectText: subjectText,
           subjectAltName: node ? String(node.subjectAltName || '') : '' };
}

// THE DEVICE SERIAL AN ENTERPRISE ATTESTATION CERTIFICATE CARRIES (#532).
// WebAuthn Level 3 section 5.4.7 and CTAP 2.1 section 7.1 say enterprise
// attestation may carry "uniquely identifying information" and leave where
// to the vendor. Two places are read, in this order:
//
//   * the subject's serialNumber attribute (2.5.4.5, RFC 4519 section 2.31),
//     the X.500 attribute for exactly this, which a vendor that follows the
//     certificate profiles uses;
//   * Yubico's device serial extension, 1.3.6.1.4.1.41482.13.1, a DER
//     INTEGER (Yubico's enterprise attestation documentation), written in
//     decimal as the key's printed serial is.
//
// Any other vendor's location is not read, and the certificate answers null,
// which the passkey policy refuses where it binds serials — a serial this
// service cannot read cannot be bound to anybody.
const YUBICO_SERIAL_OID = '1.3.6.1.4.1.41482.13.1';
/**
 * Reads the device serial from an enterprise attestation certificate.
 *
 * @param der - the certificate's DER
 * @returns `{ serial, source }` — `subject-serialNumber` or
 *   `yubico-extension` — or null when neither place holds one
 */
function attestationDeviceSerial(der) {
  log.debug("Entering attestationDeviceSerial().");
  let cert = null;
  try {
    cert = pkijs.Certificate.fromBER(new Uint8Array(Buffer.from(der || [])));
  } catch (e) {
    log.debug("Caught in attestationDeviceSerial(): " +
              ((e && e.message) || e));
    log.debug("Leaving attestationDeviceSerial(). Not a certificate.");
    return null;
  }
  const named = (cert.subject.typesAndValues || []).filter(function (tv) {
    return tv.type === '2.5.4.5';
  })[0];
  const text = named ? String(named.value.valueBlock.value || '').trim() : '';
  if (text && /^[\x21-\x7e]{1,64}$/.test(text)) {
    log.debug("Leaving attestationDeviceSerial(). The subject's.");
    return { serial: text, source: 'subject-serialNumber' };
  }
  const ext = (cert.extensions || []).filter(function (one) {
    return one.extnID === YUBICO_SERIAL_OID;
  })[0];
  if (ext) {
    try {
      const raw = Buffer.from(ext.extnValue.valueBlock.valueHexView);
      const parsed = asn1js.fromBER(new Uint8Array(raw));
      const block = parsed.result;
      if (parsed.offset !== -1 && block instanceof asn1js.Integer) {
        const bytes = Buffer.from(block.valueBlock.valueHexView);
        // A non-negative INTEGER of at most 16 octets, in decimal.
        if (bytes.length && !(bytes[0] & 0x80) && bytes.length <= 16) {
          log.debug("Leaving attestationDeviceSerial(). Yubico's.");
          return { serial: BigInt('0x' + bytes.toString('hex')).toString(10),
                   source: 'yubico-extension' };
        }
      }
    } catch (e) {
      log.debug("Caught in attestationDeviceSerial(): " +
                ((e && e.message) || e));
      // An extension that does not decode carries no serial; null below.
    }
  }
  log.debug("Leaving attestationDeviceSerial(). None.");
  return null;
}

// WHO MADE THE AUTHENTICATOR (#3146): the subject's organizationName, which
// WebAuthn Level 3 section 8.2.1 requires of a packed attestation
// certificate as the "Legal name of the Authenticator vendor". A serial is
// unique per maker only, so the hardware token register needs both. The
// caller believes it only once the attestation is trusted, as it does the
// serial.
/**
 * Reads the authenticator maker's name from an attestation certificate.
 *
 * @param der - the certificate's DER
 * @returns the subject's organizationName, or '' when there is none
 */
function attestationVendorName(der) {
  log.debug("Entering attestationVendorName().");
  try {
    const cert = pkijs.Certificate.fromBER(
      new Uint8Array(Buffer.from(der || [])));
    const named = (cert.subject.typesAndValues || []).filter(function (tv) {
      return tv.type === '2.5.4.10';
    })[0];
    const out = named
      ? String(named.value.valueBlock.value || '').trim().slice(0, 128) : '';
    log.debug("Leaving attestationVendorName().");
    return out;
  } catch (e) {
    log.debug("Caught in attestationVendorName(): " +
              ((e && e.message) || e));
    log.debug("Leaving attestationVendorName(). Not a certificate.");
    return '';
  }
}

// An attestation certificate's key identifier as the FIDO Metadata Service
// lists it (`attestationCertificateKeyIdentifiers`, FIDO Metadata Statement
// section 4): the hex SHA-1 of the subjectPublicKey BIT STRING's value,
// RFC 5280 section 4.2.1.2 method (1). How a fido-u2f authenticator, which
// has no AAGUID, is found in MDS. '' when the certificate cannot be read.
/**
 * Computes an attestation certificate's key identifier as the FIDO Metadata
 * Service lists it: the hex SHA-1 of the subjectPublicKey BIT STRING's value.
 *
 * @param der - the certificate's DER
 * @returns the identifier, or '' when the certificate cannot be read
 */
function attestationKeyIdentifier(der) {
  log.debug("Entering attestationKeyIdentifier().");
  try {
    const cert = pkijs.Certificate.fromBER(new Uint8Array(Buffer.from(der)));
    const bits = Buffer.from(cert.subjectPublicKeyInfo.subjectPublicKey
      .valueBlock.valueHexView);
    log.debug("Leaving attestationKeyIdentifier().");
    return stsCrypto.sha1Digest('key-identifier', bits, 'hex');
  } catch (e) {
    log.debug("Caught in attestationKeyIdentifier(): " +
              ((e && e.message) || e));
    log.debug("Leaving attestationKeyIdentifier(). Unreadable.");
    return '';
  }
}

// THE SIGNATURE ALGORITHM AN ATTESTATION CERTIFICATE IS SIGNED WITH (#941):
// the OID of its outer signatureAlgorithm (RFC 5280 section 4.1.1.2), and
// what this service calls it — the post-quantum registry's name for ML-DSA
// (RFC 9881), SLH-DSA (RFC 9909) and composite ML-DSA (the LAMPS composite
// draft), `x509.js`'s id for a classical one (`sha256-ecdsa`,
// `sha384-rsa`, `ed25519`). `x509.sigAlgForOid()` is the one table of
// those OIDs; this function only reads the certificate and asks it. It
// says what the ISSUER signed with, which is the question #941 asks of a
// chain: an ML-DSA attestation key certified under an ECDSA root is a
// chain a quantum adversary forges at the root. RSASSA-PSS names its hash
// in its parameters, which are not read here: it is `rsassa-pss`, with no
// hash, rather than a guess. An OID nobody here knows is named by the OID.
const ATTESTATION_PQ_FAMILIES = ['ML-DSA', 'SLH-DSA', 'Composite ML-DSA'];
/**
 * Says which signature algorithm a certificate was signed with (#941).
 *
 * @param der - the certificate's DER
 * @returns `{ algorithm, oid, family, postQuantum, composite }`, or null
 *   when it is not a certificate
 */
function attestationSignatureAlgorithm(der) {
  log.debug("Entering attestationSignatureAlgorithm().");
  let oid = '';
  try {
    const cert = pkijs.Certificate.fromBER(new Uint8Array(Buffer.from(der)));
    oid = String(cert.signatureAlgorithm.algorithmId || '');
  } catch (e) {
    log.debug("Caught in attestationSignatureAlgorithm(): " +
              ((e && e.message) || e));
    log.debug("Leaving attestationSignatureAlgorithm(). Unreadable.");
    return null;
  }
  const spec = stsCrypto.x509SigAlgForOid(oid) || null;
  let algorithm = oid;
  let family = 'unknown';
  if (spec && spec.kind === 'pqc') {
    const entry = stsCrypto.pqcX509Alg(spec.pqc) || {};
    algorithm = String(entry.name || spec.pqc);
    family = String(spec.family || entry.family || 'unknown');
  } else if (spec) {
    algorithm = String(spec.id);
    family = String(spec.kind);
  } else if (oid === PATH_RSASSA_PSS) {
    algorithm = 'rsassa-pss';
    family = 'rsa';
  }
  log.debug("Leaving attestationSignatureAlgorithm(). " + algorithm);
  return { algorithm: algorithm, oid: oid, family: family,
           postQuantum: ATTESTATION_PQ_FAMILIES.indexOf(family) >= 0,
           composite: family === 'Composite ML-DSA' };
}

// ----- OpenSSH --------------------------------------------------------------

const SSH_CERT_SUFFIX = '-cert-v01@openssh.com';
// SSH_CERT_TYPE_HOST (PROTOCOL.certkeys).
/**
 * SSH_CERT_TYPE_HOST, the certificate type of an SSH host certificate
 * (PROTOCOL.certkeys).
 */
const SSH_HOST_CERT = CommonProperties.SSH_HOST_CERT;
// Go's CertTimeInfinity, and the largest time Go treats as a time.
const SSH_FOREVER = BigInt('0xffffffffffffffff');
const SSH_LATEST = BigInt('0x7fffffffffffffff');
const SSH_CURVES = {
  'nistp256': { crv: 'P-256', node: 'prime256v1', hash: 'sha256', bytes: 32 },
  'nistp384': { crv: 'P-384', node: 'secp384r1', hash: 'sha384', bytes: 48 },
  'nistp521': { crv: 'P-521', node: 'secp521r1', hash: 'sha512', bytes: 66 }
};

// A reader over RFC 4251's types. Every read throws on a short buffer, and
// the parser's caller turns that into its refusal.
function sshReader(bytes) {
  log.debug("Entering sshReader().");
  const buf = Buffer.from(bytes || []);
  let at = 0;
  // A HOT PATH: the reader's methods carry no Entering/Leaving pair. They
  // run once per field of every key and certificate parsed, and a pair each
  // would drown the log in lines that say nothing the parser's own do not.
  const reader = {
    take: function (n) {
      if (n < 0 || at + n > buf.length) {
        // error-code: none — a parse failure, refused by the caller under
        // its own code
        throw new Error('the SSH structure is truncated');
      }
      const out = buf.subarray(at, at + n);
      at += n;
      return out;
    },
    uint32: function () {
      return reader.take(4).readUInt32BE(0);
    },
    uint64: function () {
      return reader.take(8).readBigUInt64BE(0);
    },
    string: function () {
      return reader.take(reader.uint32());
    },
    text: function () {
      return reader.string().toString('utf8');
    },
    // An mpint's magnitude, without the sign byte OpenSSH adds.
    mpint: function () {
      const raw = reader.string();
      let start = 0;
      while (start < raw.length - 1 && raw[start] === 0) start++;
      return raw.subarray(start);
    },
    position: function () {
      return at;
    },
    rest: function () {
      return reader.take(buf.length - at);
    },
    done: function () {
      return at === buf.length;
    }
  };
  log.debug("Leaving sshReader().");
  return reader;
}

// A key component as a JWK carries it.
function sshBase64Url(value) {
  log.debug("Entering sshBase64Url().");
  log.debug("Leaving sshBase64Url().");
  return Buffer.from(value).toString('base64url');
}

// The public fields of one SSH key type, as node key material.
function sshKeyFields(type, reader) {
  log.debug("Entering sshKeyFields(). type=" + type);
  const b64u = sshBase64Url;
  if (type === 'ssh-rsa') {
    const e = reader.mpint();
    const n = reader.mpint();
    log.debug("Leaving sshKeyFields(). RSA.");
    return { key: stsCrypto.publicKeyFromJwk(
      { kty: 'RSA', n: b64u(n), e: b64u(e) }), curve: '' };
  }
  const ecdsa = /^ecdsa-sha2-(nistp256|nistp384|nistp521)$/.exec(type);
  if (ecdsa) {
    const curve = reader.text();
    const q = reader.string();
    const spec = SSH_CURVES[ecdsa[1]];
    if (curve !== ecdsa[1] || q[0] !== 4 || q.length !== 1 + 2 * spec.bytes) {
      log.debug("Leaving sshKeyFields(). A bad point.");
      // error-code: none — see sshReader()
      throw new Error('the ECDSA key is not an uncompressed ' + curve +
                      ' point');
    }
    log.debug("Leaving sshKeyFields(). ECDSA.");
    return { curve: ecdsa[1], key: stsCrypto.publicKeyFromJwk(
      { kty: 'EC', crv: spec.crv,
        x: b64u(q.subarray(1, 1 + spec.bytes)),
        y: b64u(q.subarray(1 + spec.bytes)) }) };
  }
  if (type === 'ssh-ed25519') {
    const pk = reader.string();
    if (pk.length !== 32) {
      log.debug("Leaving sshKeyFields(). A bad Ed25519 key.");
      // error-code: none — see sshReader()
      throw new Error('an Ed25519 key is 32 bytes');
    }
    log.debug("Leaving sshKeyFields(). Ed25519.");
    return { key: stsCrypto.publicKeyFromJwk(
      { kty: 'OKP', crv: 'Ed25519', x: b64u(pk) }), curve: '' };
  }
  // THE TWO SECURITY-KEY TYPES (#1955 P3, PROTOCOL.u2f): the key a FIDO
  // authenticator holds, and the APPLICATION it was made for (the RP ID the
  // authenticator hashed, `ssh:` by default). Read so the SSH user CA can
  // certify them; `verifySshSignature()` still verifies no signature BY one,
  // since a security key's signature carries flags and a counter no caller
  // here reads, so a host key or an authority of these types is refused
  // exactly as before.
  if (type === 'sk-ecdsa-sha2-nistp256@openssh.com') {
    const curve = reader.text();
    const q = reader.string();
    const application = reader.text();
    const spec = SSH_CURVES.nistp256;
    if (curve !== 'nistp256' || q[0] !== 4 || q.length !== 1 + 2 * spec.bytes) {
      log.debug("Leaving sshKeyFields(). A bad security-key point.");
      // error-code: none — see sshReader()
      throw new Error('the security-key ECDSA key is not an uncompressed ' +
                      'nistp256 point');
    }
    log.debug("Leaving sshKeyFields(). A security-key ECDSA key.");
    return { curve: 'nistp256', sk: true, application: application,
             key: stsCrypto.publicKeyFromJwk(
               { kty: 'EC', crv: spec.crv,
                 x: b64u(q.subarray(1, 1 + spec.bytes)),
                 y: b64u(q.subarray(1 + spec.bytes)) }) };
  }
  if (type === 'sk-ssh-ed25519@openssh.com') {
    const pk = reader.string();
    const application = reader.text();
    if (pk.length !== 32) {
      log.debug("Leaving sshKeyFields(). A bad security-key Ed25519 key.");
      // error-code: none — see sshReader()
      throw new Error('an Ed25519 key is 32 bytes');
    }
    log.debug("Leaving sshKeyFields(). A security-key Ed25519 key.");
    return { key: stsCrypto.publicKeyFromJwk(
      { kty: 'OKP', crv: 'Ed25519', x: b64u(pk) }), curve: '', sk: true,
             application: application };
  }
  // THIS SERVICE'S OWN NAME. OpenSSH defines no ML-DSA key type. The body
  // is the raw public key, the same shape as ssh-ed25519's one string.
  // There is no node key: a caller verifies with the raw bytes.
  if (type === 'ssh-mldsa-65') {
    const pk = reader.string();
    if (pk.length !== 1952) {
      log.debug("Leaving sshKeyFields(). A bad ML-DSA-65 key.");
      // error-code: none — see sshReader()
      throw new Error('an ML-DSA-65 SSH key is 1952 bytes');
    }
    log.debug("Leaving sshKeyFields(). ML-DSA-65.");
    return { key: null, raw: pk, curve: '', pq: true };
  }
  log.debug("Leaving sshKeyFields(). Unsupported.");
  // error-code: none — see sshReader()
  throw new Error('the SSH key type ' + type + ' is not supported (ssh-rsa, ' +
                  'ecdsa-sha2-nistp256/384/521, ssh-ed25519, ssh-mldsa-65 ' +
                  'and the two security-key types are)');
}

// A packed list of name-value pairs (critical options, extensions).
function sshOptions(bytes) {
  log.debug("Entering sshOptions().");
  const reader = sshReader(bytes);
  const out = {};
  while (!reader.done()) {
    const name = reader.text();
    const data = reader.string();
    out[name] = data.length ? sshReader(data).text() : '';
  }
  log.debug("Leaving sshOptions().");
  return out;
}

// A public key blob or a certificate blob, as `ssh.ParsePublicKey()`. A key
// is `{ type, key, curve, blob }`; a certificate adds `certType`, `nonce`,
// `serial`, `kind`, `keyId`, `principals`, `validAfter`, `validBefore`,
// `criticalOptions`, `extensions`, `signatureKey`, `signature` and `signed`
// (the bytes the authority signed). Throws on anything unreadable.
/**
 * Parses an SSH public key blob or certificate blob, as Go's
 * `ssh.ParsePublicKey()`.
 *
 * @param blob - the wire-format bytes
 * @returns `{ type, key, curve, blob, raw }` for a key (`raw` is the
 *   ML-DSA public key); a certificate adds its fields, `signatureKey`,
 *   `signature` and `signed` (the signed bytes)
 * @throws Error on anything unreadable
 */
function parseSshPublicKey(blob) {
  log.debug("Entering parseSshPublicKey().");
  const bytes = Buffer.from(blob || []);
  const reader = sshReader(bytes);
  const type = reader.text();
  if (type.slice(-SSH_CERT_SUFFIX.length) !== SSH_CERT_SUFFIX) {
    const fields = sshKeyFields(type, reader);
    if (!reader.done()) {
      log.debug("Leaving parseSshPublicKey(). Trailing bytes.");
      // error-code: none — see sshReader()
      throw new Error('trailing bytes after the SSH public key');
    }
    log.debug("Leaving parseSshPublicKey(). A key.");
    // raw is the ML-DSA public key. Classical algorithms leave it unset
    // and carry the key in `key` instead.
    return { type: type, key: fields.key, curve: fields.curve, blob: bytes,
             raw: fields.raw || null, sk: !!fields.sk,
             application: fields.application || '' };
  }
  const keyType = type.slice(0, -SSH_CERT_SUFFIX.length);
  const nonce = reader.string();
  const fields = sshKeyFields(keyType, reader);
  const serial = reader.uint64();
  const kind = reader.uint32();
  const keyId = reader.text();
  const principalReader = sshReader(reader.string());
  const principals = [];
  while (!principalReader.done()) principals.push(principalReader.text());
  const validAfter = reader.uint64();
  const validBefore = reader.uint64();
  const criticalOptions = sshOptions(reader.string());
  const extensions = sshOptions(reader.string());
  reader.string();
  const signatureKeyBlob = reader.string();
  const signedLength = reader.position();
  const signatureReader = sshReader(reader.string());
  if (!reader.done()) {
    log.debug("Leaving parseSshPublicKey(). Trailing bytes.");
    // error-code: none — see sshReader()
    throw new Error('trailing bytes after the SSH certificate');
  }
  const signatureKey = parseSshPublicKey(signatureKeyBlob);
  if (signatureKey.certType) {
    log.debug("Leaving parseSshPublicKey(). A certificate signed one.");
    // error-code: none — see sshReader()
    throw new Error('a certificate\'s signature key cannot itself be a ' +
                    'certificate');
  }
  const format = signatureReader.text();
  const signatureBlob = signatureReader.string();
  const rest = signatureReader.rest();
  log.debug("Leaving parseSshPublicKey(). A certificate.");
  return {
    type: keyType, certType: type, key: fields.key, curve: fields.curve,
    raw: fields.raw || null, sk: !!fields.sk,
    application: fields.application || '',
    blob: bytes, nonce: nonce, serial: serial, kind: kind, keyId: keyId,
    principals: principals, validAfter: validAfter, validBefore: validBefore,
    criticalOptions: criticalOptions, extensions: extensions,
    signatureKey: signatureKey,
    signature: { format: format, blob: signatureBlob, rest: rest },
    signed: bytes.subarray(0, signedLength)
  };
}

// One authorized_keys line — `[options] type base64 [comment]` — as a key,
// or null for a line that is not one.
/**
 * Parses one authorized_keys line (`[options] type base64 [comment]`).
 *
 * @param line - the line
 * @returns the key as `parseSshPublicKey()` answers, or null for a line that
 *   is not one
 */
function parseSshAuthorizedKey(line) {
  log.debug("Entering parseSshAuthorizedKey().");
  const text = String(line || '').trim();
  if (!text || text.charAt(0) === '#') {
    log.debug("Leaving parseSshAuthorizedKey(). Not a key.");
    return null;
  }
  const fields = text.match(/"(?:[^"\\]|\\.)*"|\S+/g) || [];
  for (let i = 0; i < fields.length - 1; i++) {
    if (!/^(ssh-|ecdsa-|sk-)/.test(fields[i]) &&
        fields[i].indexOf('@openssh.com') < 0) {
      continue;
    }
    try {
      const key = parseSshPublicKey(Buffer.from(fields[i + 1], 'base64'));
      if (key.type === fields[i] || key.certType === fields[i]) {
        log.debug("Leaving parseSshAuthorizedKey().");
        return key;
      }
    } catch (e) {
      log.debug("Caught in parseSshAuthorizedKey(): " +
                ((e && e.message) || e));
    }
  }
  log.debug("Leaving parseSshAuthorizedKey(). Unreadable.");
  return null;
}

// `ssh.FingerprintSHA256()` without its prefix: unpadded base64 of the
// SHA-256 of the key blob.
/**
 * Computes `ssh.FingerprintSHA256()` without its prefix.
 *
 * @param key - a parsed key with `blob`
 * @returns unpadded base64 of the SHA-256 of the key blob
 */
function sshFingerprint(key) {
  log.debug("Entering sshFingerprint().");
  log.debug("Leaving sshFingerprint().");
  return stsCrypto.digest('sha256', key.blob, 'base64').replace(/=+$/, '');
}

/**
 * Names what makes an SSH signature too weak to rely on: SHA-1 (the
 * `ssh-rsa` format; RFC 8332's rsa-sha2-256 and rsa-sha2-512 are not), or an
 * RSA key under 2048 bits.
 *
 * @param key - a parsed SSH key
 * @param signature - `{ format, blob }`
 * @returns '' when neither, otherwise which
 */
function sshWeakness(key, signature) {
  log.debug("Entering sshWeakness().");
  let weak = '';
  if (key && key.type === 'ssh-rsa') {
    const modulus = stsCrypto.exportJwk(key.key).n;
    if (signature && signature.format === 'ssh-rsa') {
      weak = 'the signature is over SHA-1 (ssh-rsa)';
    } else if (Buffer.from(modulus, 'base64url').length * 8 <
               CommonProperties.RSA_MIN_BITS) {
      weak = 'the RSA key is shorter than ' + CommonProperties.RSA_MIN_BITS +
        ' bits';
    }
  }
  log.debug("Leaving sshWeakness(). " + weak);
  return weak;
}

// Does `signature` (`{ format, blob }`) over `data` verify under the SSH key?
// The formats Go's `Verify()` accepts for each key type and no others:
// ssh-rsa (SHA-1), rsa-sha2-256 and rsa-sha2-512; the curve's own hash for
// ECDSA, whose blob is two mpints; ssh-ed25519.
/**
 * Verifies an SSH signature over data under an SSH key.
 *
 * Accepts only the formats Go's `Verify()` accepts for the key type.
 * @param key - a parsed SSH key
 * @param data - the signed bytes
 * @param signature - `{ format, blob }`
 * @param options - `strongOnly: true` refuses SHA-1 and an RSA key under
 *   2048 bits (ASVS 5.0.0 11.4.3), as `sshWeakness()` names them
 * @returns a promise of whether the signature verifies
 */
async function verifySshSignature(key, data, signature, options) {
  log.debug("Entering verifySshSignature(). " + key.type + " / " +
            (signature && signature.format));
  if (!signature || !signature.blob) {
    log.debug("Leaving verifySshSignature(). No signature.");
    return false;
  }
  if (options && options.strongOnly && sshWeakness(key, signature)) {
    log.debug("Leaving verifySshSignature(). Too weak.");
    return false;
  }
  if (key.type === 'ssh-rsa') {
    const hash = { 'ssh-rsa': 'sha1', 'rsa-sha2-256': 'sha256',
                   'rsa-sha2-512': 'sha512' }[signature.format];
    const ok = !!hash && await stsCrypto.verifyRawSignature(
      { family: 'rsa-pkcs1', hash: hash }, key.key, data, signature.blob);
    log.debug("Leaving verifySshSignature(). RSA " + ok);
    return ok;
  }
  if (key.curve) {
    if (signature.format !== key.type) {
      log.debug("Leaving verifySshSignature(). Wrong format for the curve.");
      return false;
    }
    const spec = SSH_CURVES[key.curve];
    let raw = null;
    try {
      const inner = sshReader(signature.blob);
      raw = stsCrypto.ecdsaIntegersToP1363(spec.node, inner.mpint(),
                                           inner.mpint());
    } catch (e) {
      log.debug("Caught in verifySshSignature(): " + ((e && e.message) || e));
    }
    const ok = !!raw && await stsCrypto.verifyRawSignature(
      { family: 'ecdsa', hash: spec.hash, encoding: 'p1363' }, key.key, data,
      raw);
    log.debug("Leaving verifySshSignature(). ECDSA " + ok);
    return ok;
  }
  if (key.type === 'ssh-ed25519' && signature.format === 'ssh-ed25519') {
    const ok = await stsCrypto.verifyRawSignature({ family: 'eddsa' },
                                                  key.key, data,
                                                  signature.blob);
    log.debug("Leaving verifySshSignature(). Ed25519 " + ok);
    return ok;
  }
  log.debug("Leaving verifySshSignature(). Refused.");
  return false;
}

// `CertChecker.CheckHostKey(principal + ':22', …)`: resolves '' when the host
// certificate is acceptable, otherwise why not.
/**
 * Checks an SSH host certificate as Go's
 * `CertChecker.CheckHostKey(principal + ':22', ...)` does.
 *
 * @param cert - the parsed certificate
 * @param principal - the host name it must be valid for
 * @param authorities - the trusted certificate authority keys
 * @param nowSeconds - the time to check validity at
 * @param options - `strongOnly`, as `verifySshSignature()` takes it
 * @returns a promise of '' when acceptable, otherwise the reason it is not
 */
async function checkSshHostCertificate(cert, principal, authorities,
                                       nowSeconds, options) {
  log.debug("Entering checkSshHostCertificate().");
  if (cert.kind !== SSH_HOST_CERT) {
    log.debug("Leaving checkSshHostCertificate(). Not a host cert.");
    return 'ssh: certificate presented as a host key has type ' + cert.kind;
  }
  const authority = sshFingerprint(cert.signatureKey);
  if (!(authorities || []).some(function (one) {
    return sshFingerprint(one) === authority;
  })) {
    log.debug("Leaving checkSshHostCertificate(). Unknown authority.");
    return 'ssh: no authorities for hostname: ' + principal;
  }
  const critical = Object.keys(cert.criticalOptions).filter(function (name) {
    return name !== 'source-address';
  });
  if (critical.length) {
    log.debug("Leaving checkSshHostCertificate(). Critical option.");
    return 'ssh: unsupported critical option "' + critical[0] +
           '" in certificate';
  }
  if (cert.principals.length && cert.principals.indexOf(principal) < 0) {
    log.debug("Leaving checkSshHostCertificate(). Principal.");
    return 'ssh: principal "' + principal + '" not in the set of valid ' +
           'principals for given certificate';
  }
  const now = BigInt(Math.floor(nowSeconds));
  if (cert.validAfter > SSH_LATEST || now < cert.validAfter) {
    log.debug("Leaving checkSshHostCertificate(). Not yet valid.");
    return 'ssh: cert is not yet valid';
  }
  if (cert.validBefore !== SSH_FOREVER &&
      (cert.validBefore > SSH_LATEST || now >= cert.validBefore)) {
    log.debug("Leaving checkSshHostCertificate(). Expired.");
    return 'ssh: cert has expired';
  }
  if (!(await verifySshSignature(cert.signatureKey, cert.signed,
                                 cert.signature, options))) {
    log.debug("Leaving checkSshHostCertificate(). Signature.");
    return 'ssh: certificate signature does not verify';
  }
  log.debug("Leaving checkSshHostCertificate(). Accepted.");
  return '';
}

// ----- OpenSSH: ISSUING (#1955 P3) ------------------------------------------
//
// THE SSH USER CERTIFICATE AUTHORITY'S PRIMITIVES. `ssh/ssh_ca.ts` holds the
// realm's authority and decides what a certificate says; this section only
// WRITES the wire formats — PROTOCOL.certkeys' -cert-v01 certificate,
// PROTOCOL.krl's key revocation list — and reads a security key's enrolment
// attestation (PROTOCOL.u2f). Every signature is `crypto.js`'s
// (`signRawSignature()`), and the authority signs with ssh-ed25519,
// ecdsa-sha2-nistp256/384/521 or RFC 8332's rsa-sha2-256 and rsa-sha2-512,
// NEVER `ssh-rsa` (SHA-1), which OpenSSH itself has refused by default since
// 8.8.
//
// OPENSSH DEFINES NO POST-QUANTUM USER CERTIFICATE. A second authority,
// `sshUserCaPqc`, signs with this service's own `ssh-mldsa-65` (a raw
// ML-DSA-65 public key and a raw signature, the ssh-ed25519 shape) when the
// runtime can generate one. The line `/pki/ssh-user-ca` publishes by default
// is always the classical authority: a peer's TrustedUserCAKeys file cannot
// be asked to parse an algorithm OpenSSH does not name. The ML-DSA
// authority's line is published BESIDE it, at the same path with
// `?algorithm=ssh-mldsa-65`, so a server built to verify it has a key to
// trust; stock OpenSSH verifies no ML-DSA certificate yet.
// `pki.sshUserCaPqcOnly` changes what a NEW certificate is signed with, and
// REFUSES (STS-PKI-0297) rather than issue a classical certificate when the
// ML-DSA authority does not exist, as `openpgp.pqcOnly` and
// `webauthn.pqcOnly` refuse rather than fall back.
// ---------------------------------------------------------------------------

const SSH_USER_CA_USE_CASE = 'ssh-user-ca';
const SSH_USER_CA_LIFETIME_MAX_S = CommonProperties.SSH_USER_CA_LIFETIME_MAX_S;

/**
 * Ensures this realm has one SSH user CA, coordinated through the PKI row.
 *
 * @param scopeId - the realm
 * @returns `{ ok, ca }`, or a marked refusal
 */
async function sshUserCaForAsync(scopeId) {
  log.debug("Entering sshUserCaForAsync().");
  const id = realmIdOf(scopeId);
  const existing = function () {
    const row = rawRowFor(id);
    return row && row.sshUserCa
      ? { ok: true, ca: row.sshUserCa } : null;
  };
  try {
    // THE AUTHORITY THIS PROCESS ALREADY HOLDS IS THE ANSWER, and a build
    // waits behind any other build of it here (`ensureRoot()`'s shape).
    // `oneBuildInTheCluster()` consults `existing` only when it coordinates
    // with other nodes; with nothing to coordinate (memory mode) it runs the
    // build at once, so every call made a NEW CA key and saved it over the
    // last: a certificate was signed by one key and /pki/ssh-user-ca then
    // published another (sts_ssh_user_ca.js, run 45143091785).
    const build = async function () {
      log.debug("Entering build(). sshUserCa");
      const key = await generateSshCaKey(sshClassicalCaAlgorithm());
      const row = Object.assign({}, rawRowFor(id) || {}, {
        sshUserCa: {
          algorithm: key.algorithm,
          privateKeyPem: key.privatePem,
          publicBlobB64: key.publicBlob.toString('base64'),
          publicLine: key.publicLine,
          fingerprint: key.fingerprint,
          createdAt: new Date().toISOString()
        }
      });
      saveRow(id, row);
      log.debug("Leaving build(). sshUserCa");
      // As it is held now, sealed, rather than the row built above.
      return { ok: true, ca: (rawRowFor(id) || row).sshUserCa };
    };
    const answer = await oneBuildAtATime(SSH_USER_CA_USE_CASE + ':' + id,
      function () {
        return existing() ||
          oneBuildInTheCluster(id, 'sshUserCa', existing, build,
                               { claim: SSH_USER_CA_USE_CASE + ':' + id,
                                 label: 'the realm\'s SSH user CA' });
      });
    if (answer && answer.ok) {
      // The sibling is best-effort. A runtime that cannot generate ML-DSA
      // keeps the classical authority and does not fail the realm.
      await ensureSshUserCaPqc(id);
    }
    log.debug("Leaving sshUserCaForAsync(). " +
              (answer && answer.ok ? 'Ready.' : 'Refused.'));
    return answer;
  } catch (e) {
    log.error(errorCodes.tag('STS-PKI-0290') + 'pki: the "' +
              (id || 'default') + '" realm\'s SSH user CA could not be ' +
              'made: ' + ((e && e.message) || e));
    log.debug("Leaving sshUserCaForAsync(). Failed.");
    return errorCodes.mark({ ok: false, errors: [
      'The realm\'s SSH user certificate authority could not be made.'
    ] }, 'STS-PKI-0290');
  }
}

/**
 * Answers the realm's OpenSSH `TrustedUserCAKeys` line.
 *
 * @param scopeId - the realm
 * @returns `{ ok, publicLine, fingerprint, pqcPublicLine,
 *   pqcFingerprint }`, or a marked refusal
 */
async function sshUserCaPublicKeyAsync(scopeId) {
  log.debug("Entering sshUserCaPublicKeyAsync().");
  const answer = await sshUserCaForAsync(scopeId);
  if (!answer || !answer.ok || !answer.ca) {
    log.debug("Leaving sshUserCaPublicKeyAsync(). Refused.");
    return answer;
  }
  const row = rawRowFor(realmIdOf(scopeId)) || {};
  const pqc = row.sshUserCaPqc;
  log.debug("Leaving sshUserCaPublicKeyAsync().");
  // `publicLine` is the classical key only. `pqcPublicLine` is the ML-DSA
  // sibling, published at the same path with `?algorithm=ssh-mldsa-65`
  // (`pki/pki_service.ts`), never concatenated onto the classical body.
  return { ok: true, publicLine: answer.ca.publicLine,
           fingerprint: answer.ca.fingerprint,
           pqcPublicLine: pqc ? pqc.publicLine : '',
           pqcFingerprint: pqc ? pqc.fingerprint : '' };
}

// THE REGISTER OF ISSUED SSH CERTIFICATES (`common/ssh_issued.ts`, the
// #1955 review): a store of its own, reached at the moment of use (it
// requires the realms and the cache registry). Until the review the serials
// were a member of the PKI row, `sshIssued`, which every issuance rewrote
// whole; what is on the row is still read (backwards compatibility), and
// nothing new is written there.
function sshIssuedRegister() {
  log.debug("Entering sshIssuedRegister().");
  log.debug("Leaving sshIssuedRegister().");
  return require('./ssh_issued');
}

/**
 * The OpenSSH certificate extensions a realm's user certificates carry
 * (`pki.sshUserCertificateExtensions`): the names PROTOCOL.certkeys
 * defines, in the order given, an unknown name dropped. The default is
 * `ssh-keygen`'s own set.
 *
 * @returns the extension names
 */
function sshUserCertificateExtensions() {
  log.debug("Entering sshUserCertificateExtensions().");
  const raw = config.value('pki.sshUserCertificateExtensions');
  const asked = Array.isArray(raw) ? raw.map(String)
    : String(raw === undefined || raw === null ? '' : raw).split(',');
  const out = [];
  asked.map(function (one) {
    return String(one).trim();
  }).forEach(function (one) {
    if (SSH_USER_EXTENSIONS.indexOf(one) >= 0 && out.indexOf(one) < 0) {
      out.push(one);
    }
  });
  log.debug("Leaving sshUserCertificateExtensions(). " + out.length);
  return out;
}

/**
 * The extensions PROTOCOL.certkeys defines for a user certificate.
 */
const SSH_USER_EXTENSIONS = ['no-touch-required', 'permit-X11-forwarding',
  'permit-agent-forwarding', 'permit-port-forwarding', 'permit-pty',
  'permit-user-rc'];

/**
 * Issues and records a short-lived SSH user certificate.
 *
 * @param scopeId - the realm
 * @param spec - `{ subjectBlob, principals, ownerSubject, lifetimeS,
 *   hardwareBound, evidence, extensions }` — `extensions` the names the
 *   certificate carries, the realm's `pki.sshUserCertificateExtensions`
 *   where omitted
 * @returns `{ ok, line, serialHex, validAfter, validBefore, pqcLine,
 *   pqcSerialHex }`, or a refusal
 */
async function issueSshUserCertificateAsync(scopeId, spec) {
  log.debug("Entering issueSshUserCertificateAsync().");
  const id = realmIdOf(scopeId);
  const s = spec || {};
  let subject;
  try {
    subject = parseSshPublicKey(s.subjectBlob);
  } catch (e) {
    log.debug("Caught in issueSshUserCertificateAsync(): " +
              ((e && e.message) || e));
    log.debug("Leaving issueSshUserCertificateAsync(). Invalid key.");
    return errorCodes.mark({ ok: false, errors: [
      'The SSH public key is not a supported OpenSSH public key.'
    ] }, 'STS-PKI-0289');
  }
  const principals = Array.isArray(s.principals) ? s.principals : [];
  const validPrincipals = principals.length > 0 &&
    principals.length <= 64 &&
    principals.every(function (principal) {
      return typeof principal === 'string' && principal.length > 0 &&
        principal.length <= 256 && !/[\u0000-\u001f\u007f]/.test(principal);
    }) && new Set(principals).size === principals.length;
  if (!subject || subject.certType || !validPrincipals) {
    log.debug("Leaving issueSshUserCertificateAsync(). Invalid request.");
    return errorCodes.mark({ ok: false, errors: [
      'A public key and at least one permitted principal are required.'
    ] }, 'STS-PKI-0289');
  }
  const seconds = Number(s.lifetimeS);
  if (!Number.isInteger(seconds) || seconds < 60 ||
      seconds > SSH_USER_CA_LIFETIME_MAX_S) {
    log.debug("Leaving issueSshUserCertificateAsync(). Lifetime.");
    return errorCodes.mark({ ok: false, errors: [
      'The SSH certificate lifetime is outside the allowed range.'
    ] }, 'STS-PKI-0289');
  }
  const caAnswer = await sshUserCaForAsync(id);
  if (!caAnswer || !caAnswer.ok || !caAnswer.ca) {
    log.debug("Leaving issueSshUserCertificateAsync(). No CA.");
    return caAnswer;
  }
  const pqcAnswer = await ensureSshUserCaPqc(id);
  const pqcCa = pqcAnswer && pqcAnswer.ok ? pqcAnswer.ca : null;
  // pqcOnly signs the new certificate with the ML-DSA authority and nothing
  // else. Where that authority does not exist (a runtime that cannot
  // generate ML-DSA, ssh-mldsa-65 off the algorithm list, or a failed
  // build) the request is REFUSED: a switch that says post-quantum only
  // does not quietly hand out a classical certificate, the rule
  // openpgp.pqcOnly and webauthn.pqcOnly follow. Alongside issues both
  // when it can, and the classical one alone when it cannot.
  if (sshUserCaPqcOnly() && !pqcCa) {
    log.warn(errorCodes.tag('STS-PKI-0297') + 'pki: the "' +
             (id || 'default') + '" realm has pki.sshUserCaPqcOnly on and ' +
             'no ML-DSA SSH user CA (' + (stsCrypto.mlDsaAvailable()
               ? (sshPqCaWanted() ? 'it could not be made'
                                  : 'ssh-mldsa-65 is not in ' +
                                    'pki.sshUserCaAlgorithms')
               : 'this runtime cannot generate ML-DSA') +
             '), so no SSH user certificate was issued.');
    log.debug("Leaving issueSshUserCertificateAsync(). No ML-DSA CA.");
    return errorCodes.mark({ ok: false, errors: [
      'SSH user certificates are post-quantum only in this realm, and its ' +
      'ML-DSA certificate authority is not available.'
    ] }, 'STS-PKI-0297');
  }
  const onlyPqc = sshUserCaPqcOnly();
  const beside = sshUserCaAlongside() && !!pqcCa;
  const cas = [];
  if (!onlyPqc) {
    cas.push({ ca: caAnswer.ca, member: 'sshUserCa' });
  }
  if (onlyPqc || beside) {
    cas.push({ ca: pqcCa, member: 'sshUserCaPqc' });
  }
  // THE EXTENSIONS (the #1955 review): a certificate issued with none lets
  // its holder open no shell — OpenSSH grants no pty, forwarding or rc
  // without them — so the realm's list, ssh-keygen's own set by default.
  const extensions = Array.isArray(s.extensions)
    ? s.extensions.filter(function (one) {
      return SSH_USER_EXTENSIONS.indexOf(String(one)) >= 0;
    }).map(String)
    : sshUserCertificateExtensions();
  const now = Math.floor(Date.now() / 1000);
  const validAfter = now - 30;
  const validBefore = now + seconds;
  let signed = [];
  try {
    signed = cas.map(function (one) {
      const serial = nextSshUserSerial();
      const serialHex = serial.toString(16);
      // THE AUTHORITY'S KEY IS LEASED FOR THIS SIGNATURE, as
      // `issueSigned()` does for an X.509 one: a KeyObject, or the ML-DSA
      // seed's bytes, zeroed once the certificate is signed.
      const lease = keystore.leaseTierKey(one.ca,
        keystore.tierKeyPresent(one.ca, 'privateSeedB64')
          ? 'privateSeedB64' : 'privateKeyPem');
      let certificate = null;
      try {
        certificate = buildSshCertificate({
          subjectBlob: subject.blob, serial: serial,
          keyId: 'sts:' + serialHex, principals: principals,
          validAfter: validAfter, validBefore: validBefore,
          criticalOptions: {}, extensions: extensions,
          caAlgorithm: one.ca.algorithm,
          caPrivateKey: lease.key,
          caPublicBlob: Buffer.from(one.ca.publicBlobB64, 'base64')
        });
      } finally {
        lease.release();
      }
      return { line: certificate.line, serialHex: serialHex,
               member: one.member };
    });
  } catch (e) {
    log.error(errorCodes.tag('STS-PKI-0290') + 'pki: an SSH user ' +
              'certificate could not be signed: ' + ((e && e.message) || e));
    log.debug("Leaving issueSshUserCertificateAsync(). Failed.");
    return errorCodes.mark({ ok: false, errors: [
      'The SSH user certificate could not be issued.'
    ] }, 'STS-PKI-0290');
  }
  // RECORDED, ONE ROW PER CERTIFICATE, BEFORE IT IS ANSWERED (the register's
  // header): a certificate the register did not keep could not be revoked.
  const rows = signed.map(function (one) {
    return {
      serialHex: one.serialHex, keyType: subject.type,
      keyFingerprint: sshFingerprint(subject),
      ownerSubject: String(s.ownerSubject || ''),
      principals: principals.slice(),
      issuedAt: new Date(now * 1000).toISOString(),
      notAfter: new Date(validBefore * 1000).toISOString(),
      hardwareBound: s.hardwareBound === true,
      evidence: s.evidence ? String(s.evidence) : '',
      extensions: extensions.slice(),
      caMember: one.member,
      // The certificate itself, public (#2050): what the holder's entry
      // carries in `stsSshUserCertificate`, and what the entries job writes
      // back where that write failed.
      certificate: one.line
    };
  });
  let kept = false;
  try {
    kept = await sshIssuedRegister().record(id, rows);
  } catch (e) {
    log.debug("Caught in issueSshUserCertificateAsync(): " +
              ((e && e.message) || e));
    kept = false;
  }
  if (!kept && keystore.persists()) {
    log.error(errorCodes.tag('STS-PKI-0290') + 'pki: an SSH user ' +
              'certificate was signed but its serial could not be ' +
              'recorded.');
    log.debug("Leaving issueSshUserCertificateAsync(). Store failed.");
    return errorCodes.mark({ ok: false, errors: [
      'The SSH user certificate could not be recorded.'
    ] }, 'STS-PKI-0290');
  }
  log.debug("Leaving issueSshUserCertificateAsync(). Issued.");
  const primary = signed[0];
  const extra = signed.length > 1 ? signed[1] : null;
  const pqc = extra || (onlyPqc ? primary : null);
  return { ok: true, line: primary.line, serialHex: primary.serialHex,
           validAfter: validAfter, validBefore: validBefore,
           pqcLine: pqc ? pqc.line : '',
           pqcSerialHex: pqc ? pqc.serialHex : '',
           extensions: extensions.slice() };
}

/**
 * A person's SSH user certificates that have not expired, newest first:
 * the register's, and those the PKI row recorded before the #1955 review.
 *
 * @param scopeId - the realm
 * @param ownerSubject - the person's subject (`urn:uuid:...`)
 * @returns a promise of the rows
 */
async function sshUserCertificatesOfAsync(scopeId, ownerSubject) {
  log.debug("Entering sshUserCertificatesOfAsync().");
  const id = realmIdOf(scopeId);
  const owner = String(ownerSubject || '');
  if (!owner) {
    log.debug("Leaving sshUserCertificatesOfAsync(). Nobody.");
    return [];
  }
  const nowMs = Date.now();
  const fresh = await sshIssuedRegister().ofOwner(id, owner, nowMs);
  const seen = {};
  fresh.forEach(function (one) {
    seen[pkiMerge.normalSerial(one.serialHex)] = true;
  });
  const legacy = ((rawRowFor(id) || {}).sshIssued || [])
    .filter(function (one) {
      const at = new Date(one.notAfter).getTime();
      return one.ownerSubject === owner &&
        !seen[pkiMerge.normalSerial(one.serialHex)] &&
        (!Number.isFinite(at) || at > nowMs);
    });
  const out = fresh.concat(legacy).sort(function (a, b) {
    return String(b.issuedAt || '').localeCompare(String(a.issuedAt || ''));
  });
  log.debug("Leaving sshUserCertificatesOfAsync(). " + out.length);
  return out;
}

/**
 * The SSH user certificates the realm's PKI row recorded before the #1955
 * review (`sshIssued`), read from the store's row first: what
 * `common/ssh_issued.ts`'s backfill copies into its register and onto the
 * holders' entries (#2050). Nothing is written to the row.
 *
 * @param scopeId - the realm
 * @returns a promise of the rows, as recorded
 */
async function legacySshUserCertificatesAsync(scopeId) {
  log.debug("Entering legacySshUserCertificatesAsync().");
  const id = realmIdOf(scopeId);
  await keystore.refreshPki(id);
  const rows = ((rawRowFor(id) || {}).sshIssued || []).slice();
  log.debug("Leaving legacySshUserCertificatesAsync(). " + rows.length);
  return rows;
}

/**
 * Revokes an issued SSH certificate and refreshes the KRL cache.
 *
 * @param scopeId - the realm
 * @param serialHex - the certificate serial as hexadecimal
 * @param ownerSubject - when given, the serial must belong to this subject
 * @returns `{ ok, certificate }`, or a marked refusal
 */
async function revokeSshUserCertificateAsync(scopeId, serialHex,
                                             ownerSubject) {
  log.debug("Entering revokeSshUserCertificateAsync().");
  const id = realmIdOf(scopeId);
  const serial = String(serialHex || '').toLowerCase().replace(/^0+/, '');
  if (!/^[0-9a-f]{1,16}$/.test(serial)) {
    log.debug("Leaving revokeSshUserCertificateAsync(). Invalid serial.");
    return errorCodes.mark({ ok: false, errors: [
      'The SSH certificate serial is not valid.'
    ] }, 'STS-PKI-0291');
  }
  const unknown = function () {
    log.debug("Entering unknown().");
    log.debug("Leaving unknown().");
    return errorCodes.mark({ ok: false, errors: [
      'The SSH certificate serial was not issued by this realm.'
    ] }, 'STS-PKI-0291');
  };
  const unsettled = function () {
    log.debug("Entering unsettled().");
    log.error(errorCodes.tag('STS-PKI-0290') + 'pki: an SSH user ' +
              'certificate was marked revoked but the store did not settle ' +
              'the change.');
    log.debug("Leaving unsettled().");
    return errorCodes.mark({ ok: false, errors: [
      'The SSH certificate revocation could not be recorded.'
    ] }, 'STS-PKI-0290');
  };
  const register = sshIssuedRegister();
  const held = await register.get(id, serial);
  let certificate = null;
  if (held) {
    if (ownerSubject !== undefined &&
        held.ownerSubject !== String(ownerSubject)) {
      log.debug("Leaving revokeSshUserCertificateAsync(). Another's.");
      return unknown();
    }
    const marked = await register.markRevoked(id, serial,
                                              new Date().toISOString());
    if (!marked.ok && keystore.persists()) {
      log.debug("Leaving revokeSshUserCertificateAsync(). Store failed.");
      return unsettled();
    }
    certificate = held;
  } else {
    // A CERTIFICATE ISSUED BEFORE THE REVIEW, on the PKI row. The row this
    // process holds may be behind another node's (the #1955 review): read
    // the store's first, as the KRL build does.
    await keystore.refreshPki(id);
    const row = rawRowFor(id) || {};
    const issued = row.sshIssued || [];
    const index = issued.findIndex(function (one) {
      return pkiMerge.normalSerial(one.serialHex) === serial &&
        (ownerSubject === undefined ||
         one.ownerSubject === String(ownerSubject));
    });
    if (index < 0) {
      log.debug("Leaving revokeSshUserCertificateAsync(). Unknown serial.");
      return unknown();
    }
    certificate = issued[index];
    if (!issued[index].revokedAt) {
      const next = Object.assign({}, row);
      next.sshIssued = issued.slice();
      next.sshIssued[index] = Object.assign({}, issued[index], {
        revokedAt: new Date().toISOString()
      });
      saveRow(id, next);
      const outcome = await keystore.pkiSettled(id);
      if (keystore.persists() && (!outcome || !outcome.ok)) {
        log.debug("Leaving revokeSshUserCertificateAsync(). Store failed.");
        return unsettled();
      }
    }
    // OFF ITS HOLDER'S ENTRY (#2050), where the backfill had copied it
    // there before the register held it; the register is authoritative and
    // its entries job takes it off where this cannot.
    await register.leaveEntry(id, String(certificate.ownerSubject || ''),
                              serial);
  }
  const krl = await buildSshUserKrlAsync(id);
  if (!krl || !krl.ok) {
    log.debug("Leaving revokeSshUserCertificateAsync(). KRL failed.");
    return krl;
  }
  log.debug("Leaving revokeSshUserCertificateAsync(). Revoked.");
  return { ok: true, certificate: certificate };
}

/**
 * Revokes every live SSH certificate backed by one lost hardware credential.
 *
 * @param scopeId - the realm
 * @param fingerprint - `sshFingerprint()` of the public key
 * @returns `{ ok, revoked }`, or a marked failure
 */
async function revokeSshUserKeyAsync(scopeId, fingerprint) {
  log.debug("Entering revokeSshUserKeyAsync().");
  const id = realmIdOf(scopeId);
  const wanted = String(fingerprint || '');
  const now = new Date();
  const unsettled = function () {
    log.debug("Entering unsettled().");
    log.error(errorCodes.tag('STS-PKI-0290') + 'pki: SSH certificates for ' +
              'a lost hardware key were marked revoked but the store did ' +
              'not settle the change.');
    log.debug("Leaving unsettled().");
    return errorCodes.mark({ ok: false, errors: [
      'The SSH certificate revocation could not be recorded.'
    ] }, 'STS-PKI-0290');
  };
  let revoked = 0;
  // THE REGISTER'S, by the key's index.
  const register = sshIssuedRegister();
  const live = await register.ofKey(id, wanted, now.getTime());
  for (const one of live) {
    if (one.revokedAt) {
      continue;
    }
    const marked = await register.markRevoked(id, one.serialHex,
                                              now.toISOString());
    if (!marked.ok && keystore.persists()) {
      log.debug("Leaving revokeSshUserKeyAsync(). Store failed.");
      return unsettled();
    }
    revoked += 1;
  }
  // AND THOSE ON THE PKI ROW FROM BEFORE THE REVIEW, the store's row read
  // first (the #1955 review: the one this process holds may be behind).
  await keystore.refreshPki(id);
  const row = rawRowFor(id) || {};
  const issued = (row.sshIssued || []).slice();
  let legacy = 0;
  for (let i = 0; i < issued.length; i++) {
    const expires = new Date(issued[i].notAfter).getTime();
    if (issued[i].keyFingerprint !== wanted || issued[i].revokedAt ||
        (Number.isFinite(expires) && expires <= now.getTime())) {
      continue;
    }
    issued[i] = Object.assign({}, issued[i], {
      revokedAt: now.toISOString()
    });
    legacy += 1;
    // Off its holder's entry (#2050), as above.
    await register.leaveEntry(id, String(issued[i].ownerSubject || ''),
                              String(issued[i].serialHex || ''));
  }
  if (legacy) {
    saveRow(id, Object.assign({}, row, { sshIssued: issued }));
    const outcome = await keystore.pkiSettled(id);
    if (keystore.persists() && (!outcome || !outcome.ok)) {
      log.debug("Leaving revokeSshUserKeyAsync(). Store failed.");
      return unsettled();
    }
  }
  revoked += legacy;
  if (!revoked) {
    log.debug("Leaving revokeSshUserKeyAsync(). Nothing live.");
    return { ok: true, revoked: 0 };
  }
  const krl = await buildSshUserKrlAsync(id);
  if (!krl || !krl.ok) {
    log.debug("Leaving revokeSshUserKeyAsync(). KRL failed.");
    return krl;
  }
  log.debug("Leaving revokeSshUserKeyAsync(). " + revoked + '.');
  return { ok: true, revoked: revoked };
}

/**
 * Builds a current OpenSSH KRL, refreshing the persisted cache when needed:
 * the revoked certificates of the register and of the PKI row (before the
 * #1955 review), the expired ones left off.
 *
 * @param scopeId - the realm
 * @returns `{ ok, bytes }`, or null before a CA exists
 */
async function buildSshUserKrlAsync(scopeId) {
  log.debug("Entering buildSshUserKrlAsync().");
  const id = realmIdOf(scopeId);
  await keystore.refreshPki(id);
  const row = rawRowFor(id) || {};
  const ca = row.sshUserCa;
  if (!ca) {
    log.debug("Leaving buildSshUserKrlAsync(). No CA.");
    return null;
  }
  const now = Math.floor(Date.now() / 1000);
  let fresh = [];
  try {
    fresh = await sshIssuedRegister().revoked(id, now * 1000);
  } catch (e) {
    log.error(errorCodes.tag('STS-PKI-0290') + 'pki: the SSH user KRL ' +
              'could not read the issued register: ' +
              ((e && e.message) || e));
    log.debug("Leaving buildSshUserKrlAsync(). No register.");
    return errorCodes.mark({ ok: false, errors: [
      'The SSH user key revocation list could not be built.'
    ] }, 'STS-PKI-0290');
  }
  const legacy = (row.sshIssued || []).filter(function (one) {
    const expires = new Date(one.notAfter).getTime();
    return !!one.revokedAt &&
      (!one.notAfter || !Number.isFinite(expires) || expires > now * 1000);
  });
  const bySerial = {};
  legacy.concat(fresh).forEach(function (one) {
    bySerial[pkiMerge.normalSerial(one.serialHex)] = one.caMember ||
      'sshUserCa';
  });
  const serials = Object.keys(bySerial).sort();
  const pqcCa = row.sshUserCaPqc;
  const classicalSerials = [];
  const pqcSerials = [];
  serials.forEach(function (one) {
    if (bySerial[one] === 'sshUserCaPqc') {
      pqcSerials.push(one);
    } else {
      classicalSerials.push(one);
    }
  });
  const digest = stsCrypto.digest('sha256',
    ca.fingerprint + ':' + classicalSerials.join(',') + '|' +
    ((pqcCa && pqcCa.fingerprint) || '') + ':' + pqcSerials.join(','),
    'hex');
  if (row.sshKrl && row.sshKrl.digest === digest &&
      row.sshKrl.bytesB64) {
    log.debug("Leaving buildSshUserKrlAsync(). Cached.");
    return { ok: true, bytes: Buffer.from(row.sshKrl.bytesB64, 'base64') };
  }
  try {
    const previous = Number((row.sshKrl || {}).version) || 0;
    const version = Math.max(now, previous + 1);
    const authorities = [];
    if (classicalSerials.length) {
      authorities.push({
        caBlob: Buffer.from(ca.publicBlobB64, 'base64'),
        serials: classicalSerials.map(function (one) {
          return BigInt('0x' + one);
        })
      });
    }
    if (pqcCa && pqcSerials.length) {
      authorities.push({
        caBlob: Buffer.from(pqcCa.publicBlobB64, 'base64'),
        serials: pqcSerials.map(function (one) {
          return BigInt('0x' + one);
        })
      });
    }
    const bytes = buildSshKrl({
      version: BigInt(version), generatedAt: BigInt(now),
      comment: 'Iya-STS SSH user CA',
      authorities: authorities,
      keySha256: []
    });
    saveRow(id, Object.assign({}, row, { sshKrl: {
      digest: digest, bytesB64: bytes.toString('base64'),
      version: version, generatedAt: now
    } }));
    // THE CACHE IS A CACHE (#2092). The KRL is derived from the register
    // and the row, both already recorded, so a cache that did not reach the
    // store loses nothing: the next build makes the same list again. It was
    // a 503 (STS-PKI-0290) until #2092, and in a product realm on a store
    // that keeps nothing no write is ever queued, so EVERY first fetch was
    // refused and the second answered from the cache this process held —
    // an sshd refreshing RevokedKeys at that moment kept a stale KRL. The
    // failure is recorded and what was built is answered.
    const outcome = await keystore.pkiSettled(id);
    if (keystore.persists() && (!outcome || !outcome.ok)) {
      log.warn(errorCodes.tag('STS-PKI-0299') + 'pki: the "' +
               (id || 'default') + '" realm\'s SSH user KRL was built and ' +
               'is answered, but its cache could not be persisted (' +
               (outcome ? String(outcome.error || 'the write failed')
                 : 'no write reached the store') + '); the next build ' +
               'makes it again.');
    }
    log.debug("Leaving buildSshUserKrlAsync(). Built.");
    return { ok: true, bytes: bytes };
  } catch (e) {
    log.error(errorCodes.tag('STS-PKI-0290') + 'pki: the SSH user KRL ' +
              'could not be built: ' + ((e && e.message) || e));
    log.debug("Leaving buildSshUserKrlAsync(). Failed.");
    return errorCodes.mark({ ok: false, errors: [
      'The SSH user key revocation list could not be built.'
    ] }, 'STS-PKI-0290');
  }
}

/** SSH_CERT_TYPE_USER (PROTOCOL.certkeys). */
const SSH_USER_CERT = 1;

/**
 * The signature algorithms the SSH user CA may sign with, each with the key
 * it needs and how it signs.
 */
const SSH_CA_ALGORITHMS = {
  'ssh-ed25519': { kind: 'ed25519', keyType: 'ssh-ed25519',
                   scheme: { family: 'eddsa' } },
  'ecdsa-sha2-nistp256': { kind: 'ec', curve: 'prime256v1',
                           keyType: 'ecdsa-sha2-nistp256', bytes: 32,
                           scheme: { family: 'ecdsa', hash: 'sha256',
                                     encoding: 'p1363' } },
  'ecdsa-sha2-nistp384': { kind: 'ec', curve: 'secp384r1',
                           keyType: 'ecdsa-sha2-nistp384', bytes: 48,
                           scheme: { family: 'ecdsa', hash: 'sha384',
                                     encoding: 'p1363' } },
  'ecdsa-sha2-nistp521': { kind: 'ec', curve: 'secp521r1',
                           keyType: 'ecdsa-sha2-nistp521', bytes: 66,
                           scheme: { family: 'ecdsa', hash: 'sha512',
                                     encoding: 'p1363' } },
  'rsa-sha2-256': { kind: 'rsa', keyType: 'ssh-rsa', bits: 3072,
                    scheme: { family: 'rsa-pkcs1', hash: 'sha256' } },
  'rsa-sha2-512': { kind: 'rsa', keyType: 'ssh-rsa', bits: 3072,
                    scheme: { family: 'rsa-pkcs1', hash: 'sha512' } },
  // OpenSSH defines no such type. The wire form is this service's own:
  // one string of the raw ML-DSA-65 public key, and a raw signature, the
  // ssh-ed25519 shape. It is never the published TrustedUserCAKeys line.
  'ssh-mldsa-65': { kind: 'pq', keyType: 'ssh-mldsa-65', jose: 'ML-DSA-65',
                    publicBytes: 1952,
                    scheme: { family: 'pq', alg: 'ML-DSA-65' } }
};

/**
 * The SSH user CA algorithms this realm configured, in order, dropping a
 * name the table does not know. `ssh-rsa` is not in the table.
 *
 * @returns the names
 */
function sshUserCaAlgorithmList() {
  log.debug("Entering sshUserCaAlgorithmList().");
  const configured = config.value('pki.sshUserCaAlgorithms');
  const names = Array.isArray(configured) ? configured : [];
  const out = [];
  names.forEach(function (name) {
    if (SSH_CA_ALGORITHMS[name] && out.indexOf(name) < 0) {
      out.push(name);
    }
  });
  log.debug("Leaving sshUserCaAlgorithmList(). " + out.join(','));
  return out;
}

/**
 * The first classical algorithm in the configured list. The published
 * OpenSSH line is this algorithm's key, never `ssh-mldsa-65`. A list that
 * names only the post-quantum algorithm still publishes ssh-ed25519.
 *
 * @returns an SSH_CA_ALGORITHMS name whose kind is not `pq`
 */
function sshClassicalCaAlgorithm() {
  log.debug("Entering sshClassicalCaAlgorithm().");
  const list = sshUserCaAlgorithmList();
  let name = 'ssh-ed25519';
  for (let i = 0; i < list.length; i++) {
    if (SSH_CA_ALGORITHMS[list[i]].kind !== 'pq') {
      name = list[i];
      break;
    }
  }
  log.debug("Leaving sshClassicalCaAlgorithm(). " + name);
  return name;
}

/**
 * Whether the configured list asks for the ML-DSA authority at all.
 *
 * @returns true when `ssh-mldsa-65` is on the list
 */
function sshPqCaWanted() {
  log.debug("Entering sshPqCaWanted().");
  const wanted = sshUserCaAlgorithmList().indexOf('ssh-mldsa-65') >= 0;
  log.debug("Leaving sshPqCaWanted(). " + wanted);
  return wanted;
}

/**
 * Whether a new certificate is signed only by the ML-DSA authority.
 * `pqcOnly` wins when both switches were set from the environment.
 *
 * @returns the switch
 */
function sshUserCaPqcOnly() {
  log.debug("Entering sshUserCaPqcOnly().");
  const on = config.value('pki.sshUserCaPqcOnly') === true;
  log.debug("Leaving sshUserCaPqcOnly(). " + on);
  return on;
}

/**
 * Whether a new certificate is issued twice, classically and with ML-DSA.
 * Ignored while `pqcOnly` is on.
 *
 * @returns the switch
 */
function sshUserCaAlongside() {
  log.debug("Entering sshUserCaAlongside().");
  const on = config.value('pki.sshUserCaPqcAlongsideClassical') === true &&
    !sshUserCaPqcOnly();
  log.debug("Leaving sshUserCaAlongside(). " + on);
  return on;
}

/**
 * A fresh positive certificate serial.
 *
 * @returns the serial
 */
function nextSshUserSerial() {
  log.debug("Entering nextSshUserSerial().");
  let serial = BigInt('0x' + stsCrypto.randomBytes(8).toString('hex')) &
               BigInt('0x7fffffffffffffff');
  if (serial === BigInt(0)) {
    serial = BigInt(1);
  }
  log.debug("Leaving nextSshUserSerial().");
  return serial;
}

// RFC 4251's types, written. A HOT PATH for a certificate's every field: no
// Entering/Leaving pair, as `sshReader()`'s methods have none.
function sshUint32(n) {
  const out = Buffer.alloc(4);
  out.writeUInt32BE(Number(n) >>> 0, 0);
  return out;
}

// A HOT PATH (as sshUint32()): no Entering/Leaving pair.
function sshUint64(n) {
  const out = Buffer.alloc(8);
  out.writeBigUInt64BE(BigInt(n), 0);
  return out;
}

// A HOT PATH (as sshUint32()): no Entering/Leaving pair.
function sshString(bytes) {
  const b = Buffer.isBuffer(bytes) ? bytes : Buffer.from(String(bytes), 'utf8');
  return Buffer.concat([sshUint32(b.length), b]);
}

// An mpint from a big-endian magnitude: no leading zeros, and a zero byte
// in front where the high bit would read as negative. A HOT PATH (as
// sshUint32()): no Entering/Leaving pair.
function sshMpint(magnitude) {
  let b = Buffer.from(magnitude || []);
  while (b.length && b[0] === 0) b = b.subarray(1);
  if (b.length && (b[0] & 0x80)) b = Buffer.concat([Buffer.from([0]), b]);
  return sshString(b);
}

/**
 * The SSH public key blob of a node public key (or private key): ssh-ed25519,
 * ecdsa-sha2-nistp256/384/521 or ssh-rsa.
 *
 * @param key - a KeyObject or a PEM
 * @returns `{ type, blob, line }`, `line` the `type base64` form
 * @throws Error for any other kind of key
 */
function sshPublicKeyOf(key) {
  log.debug("Entering sshPublicKeyOf().");
  const pub = stsCrypto.publicKeyOf(key);
  const jwk = stsCrypto.exportJwk(pub);
  let type = '';
  let body = null;
  if (jwk.kty === 'OKP' && jwk.crv === 'Ed25519') {
    type = 'ssh-ed25519';
    body = sshString(Buffer.from(jwk.x, 'base64url'));
  } else if (jwk.kty === 'EC') {
    const curve = { 'P-256': 'nistp256', 'P-384': 'nistp384',
                    'P-521': 'nistp521' }[jwk.crv];
    if (!curve) {
      log.debug("Leaving sshPublicKeyOf(). An unsupported curve.");
      // error-code: none — a programming error; the CA makes its own keys
      throw new Error('the curve ' + jwk.crv + ' has no SSH key type');
    }
    type = 'ecdsa-sha2-' + curve;
    body = Buffer.concat([sshString(curve), sshString(Buffer.concat([
      Buffer.from([4]), Buffer.from(jwk.x, 'base64url'),
      Buffer.from(jwk.y, 'base64url')]))]);
  } else if (jwk.kty === 'RSA') {
    type = 'ssh-rsa';
    body = Buffer.concat([sshMpint(Buffer.from(jwk.e, 'base64url')),
                          sshMpint(Buffer.from(jwk.n, 'base64url'))]);
  } else {
    log.debug("Leaving sshPublicKeyOf(). Unsupported.");
    // error-code: none — a programming error; the CA makes its own keys
    throw new Error('a ' + jwk.kty + ' key has no SSH key type here');
  }
  const blob = Buffer.concat([sshString(type), body]);
  log.debug("Leaving sshPublicKeyOf(). " + type);
  return { type: type, blob: blob, line: type + ' ' + blob.toString('base64') };
}

/**
 * Makes a new key for the SSH user CA, on libuv's thread pool.
 *
 * @param algorithm - one of SSH_CA_ALGORITHMS
 * @returns a promise of `{ algorithm, privatePem, publicBlob, publicLine,
 *   fingerprint }`
 * @throws Error for an algorithm not on the list
 */
async function generateSshCaKey(algorithm) {
  log.debug("Entering generateSshCaKey(). " + algorithm);
  const spec = SSH_CA_ALGORITHMS[algorithm];
  if (!spec) {
    log.debug("Leaving generateSshCaKey(). Unknown algorithm.");
    // error-code: none — the caller refused it under its own code
    throw new Error('the SSH CA algorithm ' + algorithm + ' is not one of ' +
                    Object.keys(SSH_CA_ALGORITHMS).join(', '));
  }
  if (spec.kind === 'pq') {
    if (!stsCrypto.mlDsaAvailable()) {
      log.debug("Leaving generateSshCaKey(). ML-DSA is unavailable.");
      throw new Error('this runtime cannot generate an ML-DSA SSH CA key');
    }
    const pair = stsCrypto.generatePqKeyPair(spec.jose);
    if (pair.pub.length !== spec.publicBytes) {
      log.debug("Leaving generateSshCaKey(). Wrong public key.");
      throw new Error('an ' + algorithm + ' public key is ' +
                      spec.publicBytes + ' octets; this one is ' +
                      pair.pub.length);
    }
    const pq = sshPqPublicKey(algorithm, pair.pub);
    log.debug("Leaving generateSshCaKey(). " + algorithm);
    return { algorithm: algorithm, privatePem: '', privateSeed: pair.priv,
             publicBlob: pq.blob, publicLine: pq.line,
             fingerprint: sshFingerprint({ blob: pq.blob }) };
  }
  const options = spec.kind === 'ec' ? { namedCurve: spec.curve }
    : (spec.kind === 'rsa' ? { modulusLength: spec.bits } : {});
  const pair = await stsCrypto.generateKeyPairAsync(spec.kind, options);
  const pub = sshPublicKeyOf(pair.publicKey);
  log.debug("Leaving generateSshCaKey().");
  return { algorithm: algorithm, privateSeed: null,
           privatePem: String(stsCrypto.exportPkcs8Pem(pair.privateKey)),
           publicBlob: pub.blob, publicLine: pub.line,
           fingerprint: sshFingerprint({ blob: pub.blob }) };
}

/**
 * The ssh-ed25519-shaped public blob of a raw ML-DSA public key.
 *
 * @param algorithm - `ssh-mldsa-65`
 * @param rawPublic - the raw public key
 * @returns `{ type, blob, line }`
 */
function sshPqPublicKey(algorithm, rawPublic) {
  log.debug("Entering sshPqPublicKey(). " + algorithm);
  const raw = Buffer.from(rawPublic);
  const blob = Buffer.concat([sshString(algorithm), sshString(raw)]);
  log.debug("Leaving sshPqPublicKey().");
  return { type: algorithm, blob: blob,
           line: algorithm + ' ' + blob.toString('base64') };
}

/**
 * Ensures the ML-DSA sibling authority when the algorithm list names it
 * and this runtime can generate the key. A failure here is recorded and
 * swallowed: the classical authority still issues.
 *
 * @param scopeId - the realm
 * @returns `{ ok, ca }`, or null when there is no sibling
 */
async function ensureSshUserCaPqc(scopeId) {
  log.debug("Entering ensureSshUserCaPqc().");
  const id = realmIdOf(scopeId);
  if (!sshPqCaWanted() || !stsCrypto.mlDsaAvailable()) {
    log.debug("Leaving ensureSshUserCaPqc(). Not offered.");
    return null;
  }
  const existing = function () {
    const row = rawRowFor(id);
    return row && row.sshUserCaPqc
      ? { ok: true, ca: row.sshUserCaPqc } : null;
  };
  try {
    // HELD ALREADY IS THE ANSWER, for `sshUserCaForAsync()`'s reason: with
    // nothing to coordinate the cluster build runs at once, every time.
    const build = async function () {
      log.debug("Entering build(). sshUserCaPqc");
      const key = await generateSshCaKey('ssh-mldsa-65');
      const row = Object.assign({}, rawRowFor(id) || {}, {
        sshUserCaPqc: {
          algorithm: key.algorithm,
          privateSeedB64: key.privateSeed.toString('base64'),
          publicBlobB64: key.publicBlob.toString('base64'),
          publicLine: key.publicLine,
          fingerprint: key.fingerprint,
          createdAt: new Date().toISOString()
        }
      });
      saveRow(id, row);
      log.debug("Leaving build(). sshUserCaPqc");
      return { ok: true, ca: (rawRowFor(id) || row).sshUserCaPqc };
    };
    const answer = await oneBuildAtATime(SSH_USER_CA_USE_CASE + '-pqc:' + id,
      function () {
        return existing() ||
          oneBuildInTheCluster(id, 'sshUserCaPqc', existing, build,
            { claim: SSH_USER_CA_USE_CASE + '-pqc:' + id,
              label: 'the realm\'s post-quantum SSH user CA' });
      });
    log.debug("Leaving ensureSshUserCaPqc(). " +
              (answer && answer.ok ? 'Ready.' : 'Absent.'));
    return answer;
  } catch (e) {
    log.error(errorCodes.tag('STS-PKI-0290') + 'pki: the "' +
              (id || 'default') + '" realm\'s post-quantum SSH user CA ' +
              'could not be made, so certificates stay classical: ' +
              ((e && e.message) || e));
    log.debug("Leaving ensureSshUserCaPqc(). Failed.");
    return null;
  }
}

/**
 * An SSH signature (`string format, string blob`) over data, made by the CA.
 *
 * @param algorithm - one of SSH_CA_ALGORITHMS
 * @param privateKey - the CA's private key (a KeyObject or a PEM)
 * @param data - the bytes signed
 * @returns the signature structure's bytes
 */
function sshSign(algorithm, privateKey, data) {
  log.debug("Entering sshSign(). " + algorithm);
  const spec = SSH_CA_ALGORITHMS[algorithm];
  if (!spec) {
    log.debug("Leaving sshSign(). Unknown algorithm.");
    // error-code: none — a programming error; the CA checked its algorithm
    throw new Error('the SSH CA algorithm ' + algorithm + ' is unknown');
  }
  let raw;
  if (spec.kind === 'pq') {
    const seed = Buffer.isBuffer(privateKey) ? privateKey
      : Buffer.from(String(privateKey || ''), 'base64');
    raw = stsCrypto.signRawSignature(spec.scheme, seed, data);
  } else {
    const key = stsCrypto.privateKeyFrom(privateKey);
    raw = stsCrypto.signRawSignature(spec.scheme, key, data);
  }
  let blob = raw;
  if (spec.kind === 'ec') {
    blob = Buffer.concat([sshMpint(raw.subarray(0, spec.bytes)),
                          sshMpint(raw.subarray(spec.bytes))]);
  }
  log.debug("Leaving sshSign().");
  return Buffer.concat([sshString(algorithm), sshString(blob)]);
}

// A packed option list (PROTOCOL.certkeys): names in lexical order, each
// followed by its data, itself a string holding a string where the option
// has a value, and an empty string where it has none.
function sshOptionList(options) {
  log.debug("Entering sshOptionList().");
  const names = Object.keys(options || {}).sort();
  const out = Buffer.concat(names.map(function (name) {
    const value = options[name];
    return Buffer.concat([sshString(name), sshString(
      value === '' || value === null || value === undefined
        ? Buffer.alloc(0) : sshString(String(value)))]);
  }));
  log.debug("Leaving sshOptionList(). " + names.length);
  return out;
}

/**
 * Writes and signs an OpenSSH user certificate (PROTOCOL.certkeys,
 * -cert-v01@openssh.com) for a public key.
 *
 * @param spec - `{ subjectBlob, serial (BigInt), keyId, principals,
 *   validAfter, validBefore (seconds), criticalOptions ({ name: value }),
 *   extensions ([names]), caAlgorithm, caPrivateKey, caPublicBlob }`
 * @returns `{ blob, certType, line }`
 */
function buildSshCertificate(spec) {
  log.debug("Entering buildSshCertificate().");
  const subject = sshReader(spec.subjectBlob);
  const keyType = subject.text();
  const keyFields = subject.rest();
  const certType = keyType.replace(/@openssh\.com$/, '') + SSH_CERT_SUFFIX;
  const extensions = {};
  (spec.extensions || []).forEach(function (name) {
    extensions[String(name)] = '';
  });
  const signed = Buffer.concat([
    sshString(certType),
    sshString(stsCrypto.randomBytes(32)),
    keyFields,
    sshUint64(spec.serial),
    sshUint32(SSH_USER_CERT),
    sshString(String(spec.keyId || '')),
    sshString(Buffer.concat((spec.principals || []).map(function (p) {
      return sshString(String(p));
    }))),
    sshUint64(spec.validAfter),
    sshUint64(spec.validBefore),
    sshString(sshOptionList(spec.criticalOptions)),
    sshString(sshOptionList(extensions)),
    sshString(Buffer.alloc(0)),
    sshString(Buffer.from(spec.caPublicBlob))
  ]);
  const signature = sshSign(spec.caAlgorithm, spec.caPrivateKey, signed);
  const blob = Buffer.concat([signed, sshString(signature)]);
  log.debug("Leaving buildSshCertificate(). " + certType);
  return { blob: blob, certType: certType,
           line: certType + ' ' + blob.toString('base64') };
}

// PROTOCOL.krl's constants.
const KRL_MAGIC = BigInt('0x5353484b524c0a00');
const KRL_FORMAT_VERSION = 1;
const KRL_SECTION_CERTIFICATES = 1;
const KRL_SECTION_FINGERPRINT_SHA256 =
  CommonProperties.KRL_SECTION_FINGERPRINT_SHA256;
const KRL_SECTION_CERT_SERIAL_LIST =
  CommonProperties.KRL_SECTION_CERT_SERIAL_LIST;

/**
 * Writes an OpenSSH key revocation list (PROTOCOL.krl): for each authority,
 * its revoked certificate serials, and the SHA-256 fingerprints of keys
 * revoked outright (every certificate for such a key is refused by sshd,
 * whatever its serial). Unsigned: OpenSSH reads a KRL's signature section
 * and verifies nothing by it, and sshd trusts the file it is pointed at.
 *
 * @param spec - `{ version, generatedAt (seconds), comment, authorities:
 *   [{ caBlob, serials: [BigInt] }], keySha256: [Buffer] }`
 * @returns the KRL's bytes
 */
function buildSshKrl(spec) {
  log.debug("Entering buildSshKrl().");
  const parts = [sshUint64(KRL_MAGIC), sshUint32(KRL_FORMAT_VERSION),
                 sshUint64(spec.version || 0), sshUint64(spec.generatedAt || 0),
                 sshUint64(0), sshString(Buffer.alloc(0)),
                 sshString(String(spec.comment || ''))];
  (spec.authorities || []).forEach(function (one) {
    const serials = (one.serials || []).map(function (n) {
      return BigInt(n);
    }).filter(function (n) {
      return n > BigInt(0);
    }).sort(function (a, b) {
      return a < b ? -1 : (a > b ? 1 : 0);
    });
    if (!serials.length) {
      return;
    }
    const sub = Buffer.concat([Buffer.from([KRL_SECTION_CERT_SERIAL_LIST]),
      sshString(Buffer.concat(serials.map(sshUint64)))]);
    parts.push(Buffer.from([KRL_SECTION_CERTIFICATES]), sshString(
      Buffer.concat([sshString(Buffer.from(one.caBlob)),
                     sshString(Buffer.alloc(0)), sub])));
  });
  const fps = (spec.keySha256 || []).map(function (b) {
    return Buffer.from(b);
  }).filter(function (b) {
    return b.length === 32;
  }).sort(Buffer.compare);
  if (fps.length) {
    parts.push(Buffer.from([KRL_SECTION_FINGERPRINT_SHA256]),
               sshString(Buffer.concat(fps.map(sshString))));
  }
  log.debug("Leaving buildSshKrl().");
  return Buffer.concat(parts);
}

/**
 * Reads an OpenSSH key revocation list: the sections `buildSshKrl()` writes,
 * and the others counted and skipped.
 *
 * @param bytes - the KRL
 * @returns `{ version, generatedAt, comment, authorities: [{ caBlob,
 *   serials }], keySha256, skipped }`
 * @throws Error on anything that is not a KRL
 */
function parseSshKrl(bytes) {
  log.debug("Entering parseSshKrl().");
  const r = sshReader(bytes);
  if (r.uint64() !== KRL_MAGIC || r.uint32() !== KRL_FORMAT_VERSION) {
    log.debug("Leaving parseSshKrl(). Not a KRL.");
    // error-code: none — see sshReader()
    throw new Error('not an OpenSSH KRL (format 1)');
  }
  const out = { version: r.uint64(), generatedAt: r.uint64(), flags: r.uint64(),
                comment: '', authorities: [], keySha256: [], skipped: 0 };
  r.string();
  out.comment = r.text();
  while (!r.done()) {
    const type = r.take(1)[0];
    const data = sshReader(r.string());
    if (type === KRL_SECTION_CERTIFICATES) {
      const one = { caBlob: Buffer.from(data.string()), serials: [] };
      data.string();
      while (!data.done()) {
        const sub = data.take(1)[0];
        const body = sshReader(data.string());
        if (sub === KRL_SECTION_CERT_SERIAL_LIST) {
          while (!body.done()) one.serials.push(body.uint64());
        } else {
          out.skipped++;
        }
      }
      out.authorities.push(one);
    } else if (type === KRL_SECTION_FINGERPRINT_SHA256) {
      while (!data.done()) out.keySha256.push(Buffer.from(data.string()));
    } else {
      out.skipped++;
    }
  }
  log.debug("Leaving parseSshKrl().");
  return out;
}

/**
 * Reads a security key's enrolment attestation as `ssh-keygen -O
 * write-attestation` writes it (PROTOCOL.u2f, `ssh-sk-attest-v01`): the
 * attestation certificate, the enrolment signature and the authenticator
 * data. The older `ssh-sk-attest-v00`, written before OpenSSH 8.4, carries
 * no authenticator data and cannot be verified, so it is refused.
 *
 * @param bytes - the file's bytes
 * @returns `{ version, certificate, signature, authData }`, `authData` the
 *   raw authenticator data (unwrapped from its CBOR byte string)
 * @throws Error on anything else
 */
function parseSshSkAttestation(bytes) {
  log.debug("Entering parseSshSkAttestation().");
  const r = sshReader(bytes);
  const version = r.text();
  if (version !== 'ssh-sk-attest-v01') {
    log.debug("Leaving parseSshSkAttestation(). " + version.slice(0, 32));
    // error-code: none — see sshReader()
    throw new Error(version === 'ssh-sk-attest-v00'
      ? 'an ssh-sk-attest-v00 attestation (OpenSSH before 8.4) carries no ' +
        'authenticator data, so it cannot be verified'
      : 'not an ssh-sk-attest-v01 attestation');
  }
  const certificate = Buffer.from(r.string());
  const signature = Buffer.from(r.string());
  let authData = Buffer.from(r.string());
  r.uint32();
  r.string();
  if (!r.done()) {
    log.debug("Leaving parseSshSkAttestation(). Trailing bytes.");
    // error-code: none — see sshReader()
    throw new Error('trailing bytes after the attestation');
  }
  // libfido2's `fido_cred_authdata_ptr()` is the CBOR encoding: a byte
  // string (major type 2) around the raw authenticator data.
  if (authData.length && (authData[0] >> 5) === 2) {
    const info = authData[0] & 0x1f;
    const head = info < 24 ? 1 : (info === 24 ? 2 : (info === 25 ? 3
      : (info === 26 ? 5 : 0)));
    const length = info < 24 ? info : (info === 24 ? authData[1]
      : (info === 25 ? authData.readUInt16BE(1)
        : (info === 26 ? authData.readUInt32BE(1) : -1)));
    if (!head || head + length !== authData.length) {
      log.debug("Leaving parseSshSkAttestation(). A bad CBOR wrapper.");
      // error-code: none — see sshReader()
      throw new Error('the authenticator data is not one CBOR byte string');
    }
    authData = authData.subarray(head);
  }
  log.debug("Leaving parseSshSkAttestation().");
  return { version: version, certificate: certificate, signature: signature,
           authData: authData };
}

/**
 * Whether an SSH key and a node public key (a certificate's) are the same
 * key, compared as SubjectPublicKeyInfo.
 *
 * @param sshKey - a parsed SSH key (`parseSshPublicKey()`)
 * @param publicKey - a KeyObject, a PEM or a certificate's key
 * @returns true when they are one key
 */
function sshKeyMatches(sshKey, publicKey) {
  log.debug("Entering sshKeyMatches().");
  let same = false;
  try {
    const a = stsCrypto.exportSpkiDer(stsCrypto.publicKeyOf(sshKey.key));
    const b = stsCrypto.exportSpkiDer(stsCrypto.publicKeyOf(publicKey));
    same = Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;
  } catch (e) {
    log.debug("Caught in sshKeyMatches(): " + ((e && e.message) || e));
    same = false;
  }
  log.debug("Leaving sshKeyMatches(). " + same);
  return same;
}

// ----- The clouds' published signing certificates (#40 phase three) ---------
//
// `pki_cloud_anchors.json` is GENERATED from SPIRE's own embedded tables (its
// `_provenance` member says from which files): AWS's per-region certificates
// for instance identity documents, RSA-2048 (PKCS#7 signatures) and RSA-1024
// (the older raw signature, with one default for most regions), and the four
// roots Azure's attested documents chain to. They are public certificates,
// shipped the way SPIRE ships them, and never edited by hand.
//
// **AN AWS CERTIFICATE HERE IS A KEY HOLDER, NOT A PATH.** SPIRE verifies an
// identity document's signature with the region's certificate's public key
// and asks nothing about the certificate's own validity — AWS's default
// RSA-1024 certificate expired on 2024-06-05 and still verifies the older
// signature form in SPIRE — so `awsIidCertificate()` answers a certificate
// and the caller uses its key. Azure's roots ARE a path's anchors
// (`verifyPathToAnchors()`).
let cloudAnchors = null;
function cloudAnchorTable() {
  log.debug("Entering cloudAnchorTable().");
  if (!cloudAnchors) {
    cloudAnchors = require('./pki_cloud_anchors.json');
  }
  log.debug("Leaving cloudAnchorTable().");
  return cloudAnchors;
}

// The AWS certificate for `region` and `keyType` ('rsa2048' | 'rsa1024'), as
// certificateFromDer() answers, or null — RSA-2048 has no fallback and an
// unknown region is refused, RSA-1024 falls back to AWS's default, as SPIRE.
/**
 * Answers the AWS instance identity document certificate for a region.
 *
 * RSA-2048 has no fallback and an unknown region is refused; RSA-1024 falls
 * back to AWS's default certificate, as SPIRE does.
 * @param region - the AWS region
 * @param keyType - 'rsa2048' or 'rsa1024'
 * @returns the certificate as `certificateFromDer()` answers, or null
 */
function awsIidCertificate(region, keyType) {
  log.debug("Entering awsIidCertificate(). " + region + "/" + keyType);
  const table = cloudAnchorTable();
  const pem = keyType === 'rsa2048'
    ? table.awsRsa2048[String(region || '')]
    : (table.awsRsa1024[String(region || '')] || table.awsRsa1024Default);
  log.debug("Leaving awsIidCertificate(). " + (pem ? 'found' : 'none'));
  return pem ? certificateBundle(pem).certificates[0] || null : null;
}

// The roots an Azure attested document's signing certificate must chain to.
/**
 * Answers the roots an Azure attested document's signing certificate must
 * chain to.
 *
 * @returns the root certificates
 */
function azureImdsRoots() {
  log.debug("Entering azureImdsRoots().");
  log.debug("Leaving azureImdsRoots().");
  return certificateBundle(cloudAnchorTable().azureRoots.join('\n'))
    .certificates;
}

// ----- A device key's attestation roots (#164 phase 2, 2026-09-26) ----------
//
// Android Key Attestation and Apple App Attest each chain to ONE vendor's
// root, and both vendors publish them: `pki_device_anchors.json` is
// GENERATED from those publications (its `_provenance` says which URLs), as
// `pki_cloud_anchors.json` is from SPIRE's. **Each certificate is PINNED by
// the SHA-256 of its DER**, recomputed here at load: a certificate that does
// not match its pin is not used, logged under STS-DEVICE-0027 — so a hand
// edit of the file, or a merge that mangled a line, fails CLOSED to a smaller
// anchor set rather than to one nobody reviewed. They are public certificates
// and not key material; rcbj's rule about key material in git is about keys
// and the test CAs, which are generated at test time.
//
// **WHY SHIPPED, WHEN `webauthn.attestationTrustAnchors` SHIPS NOTHING.**
// A WebAuthn authenticator's roots come from the FIDO Metadata Service,
// which #105 imports; nothing plays that part for a phone's key store. An
// empty default would make every Android and Apple key self-asserted, and
// refused in product, until an operator went and found two certificates
// every deployment needs. The TPM set is the opposite case — dozens of
// manufacturers, and an operator knows which it buys — so nothing is
// shipped for it (`devices.tpmTrustAnchors`).
//
// A realm's setting, when it holds any certificate, REPLACES the shipped set
// for that kind: a test configures its own generated root, and an operator
// who wants to drop a vendor can.
let deviceAnchors = null;
const DEVICE_ANCHOR_KINDS = ['androidKeyAttestation', 'appleAppAttest'];

function deviceAnchorTable() {
  log.debug("Entering deviceAnchorTable().");
  if (!deviceAnchors) {
    const raw = require('./pki_device_anchors.json');
    const table = {};
    DEVICE_ANCHOR_KINDS.forEach(function (kind) {
      table[kind] = (raw[kind] || []).filter(function (row) {
        const one = certificateBundle(row.pem).certificates[0] || null;
        const digest = one ? stsCrypto.digest('sha256', one.der, 'hex') : '';
        if (!one || digest !== String(row.sha256 || '').toLowerCase()) {
          log.error(errorCodes.tag('STS-DEVICE-0027') + 'pki: the shipped ' +
                    kind + ' anchor "' + String(row.subject || '') + '" ' +
                    'does not match its pinned SHA-256 and is not used.');
          return false;
        }
        return true;
      }).map(function (row) {
        return String(row.pem);
      });
    });
    deviceAnchors = table;
  }
  log.debug("Leaving deviceAnchorTable().");
  return deviceAnchors;
}

// The anchors a device key attestation of `kind` ('androidKeyAttestation',
// 'appleAppAttest' or 'tpm') must chain to, as certificateFromDer()
// answers, and where they came from: `{ anchors, source }`, `source` being
// 'configured', 'shipped' or 'none'.
/**
 * Answers the anchors a device key attestation must chain to, and where
 * they came from.
 *
 * @param kind - 'androidKeyAttestation', 'appleAppAttest' or 'tpm'
 * @param configuredPem - the operator's configured anchors, a PEM bundle
 * @returns `{ anchors, source }`, `source` being 'configured', 'shipped'
 *   or 'none'
 */
function deviceAttestationAnchors(kind, configuredPem) {
  log.debug("Entering deviceAttestationAnchors(). " + kind);
  const configured = certificateBundle(configuredPem).certificates;
  if (configured.length) {
    log.debug("Leaving deviceAttestationAnchors(). Configured.");
    return { anchors: configured, source: 'configured' };
  }
  const shipped = DEVICE_ANCHOR_KINDS.indexOf(kind) >= 0
    ? certificateBundle(deviceAnchorTable()[kind].join('\n')).certificates
    : [];
  log.debug("Leaving deviceAttestationAnchors(). " + shipped.length +
            " shipped.");
  return { anchors: shipped, source: shipped.length ? 'shipped' : 'none' };
}

// The shipped set, described for Protocols → Device registration: subject,
// expiry and pin of each, per kind. Never a certificate's text.
/**
 * Describes the shipped device attestation anchors for Protocols → Device
 * registration: subject, expiry and pin of each, per kind.
 *
 * Never includes a certificate's text.
 * @returns the description, per kind
 */
function describeDeviceAnchors() {
  log.debug("Entering describeDeviceAnchors().");
  const raw = require('./pki_device_anchors.json');
  const usable = deviceAnchorTable();
  const out = {};
  DEVICE_ANCHOR_KINDS.forEach(function (kind) {
    out[kind] = (raw[kind] || []).map(function (row) {
      return { subject: String(row.subject || ''),
               notAfter: String(row.notAfter || ''),
               sha256: String(row.sha256 || ''),
               used: usable[kind].indexOf(String(row.pem)) >= 0 };
    });
  });
  log.debug("Leaving describeDeviceAnchors().");
  return out;
}

// ----- YubiKey PIV key attestation anchors (#1955 P2) ------------------------
//
// A PIV key attestation (`common/piv_attestation.ts`) is a certificate for a
// slot's key, signed by the key's factory "f9" attestation certificate, which
// chains to a Yubico PIV root: "Yubico PIV Root CA Serial 263751" for firmware
// before 5.7.4, and "Yubico Attestation Root 1" through the PIV intermediates
// for 5.7.4 and later. Both roots and the PIV intermediates are SHIPPED, in
// `pki_piv_anchors.json`, generated from Yubico's publications and PINNED by
// the SHA-256 of each DER exactly as `pki_device_anchors.json` is (above): a
// row that does not match its pin is not used, logged under STS-PIV-0001.
// Shipped, not empty, for the device anchors' reason: the default must work
// for the one vendor whose attestation format this verifies, and a realm's
// `piv.attestationAnchors`, when it holds any certificate, REPLACES the roots
// (a test configures its own generated root; an operator may drop one).
//
// The intermediates are NOT anchors: they are offered to the path builder
// beside the ones a request carried, because `ykman piv keys attest` and
// `ykman piv certificates export f9` export only the two certificates on the
// key, and a 5.7.4 key's f9 certificate is two intermediates below its root.
// A configured anchor set replaces the roots and keeps these, which chain to
// nothing but Yubico's own root and so cannot widen a configured set.
let pivAnchors = null;
const PIV_ANCHOR_KINDS = ['yubicoPivAttestation', 'yubicoPivIntermediate'];

function pivAnchorTable() {
  log.debug("Entering pivAnchorTable().");
  if (!pivAnchors) {
    const raw = require('./pki_piv_anchors.json');
    const table = {};
    PIV_ANCHOR_KINDS.forEach(function (kind) {
      table[kind] = (raw[kind] || []).filter(function (row) {
        const one = certificateBundle(row.pem).certificates[0] || null;
        const digest = one ? stsCrypto.digest('sha256', one.der, 'hex') : '';
        if (!one || digest !== String(row.sha256 || '').toLowerCase()) {
          log.error(errorCodes.tag('STS-PIV-0001') + 'pki: the shipped ' +
                    kind + ' certificate "' + String(row.subject || '') +
                    '" does not match its pinned SHA-256 and is not used.');
          return false;
        }
        return true;
      }).map(function (row) {
        return String(row.pem);
      });
    });
    pivAnchors = table;
  }
  log.debug("Leaving pivAnchorTable().");
  return pivAnchors;
}

/**
 * Answers the anchors a YubiKey PIV key attestation must chain to, the
 * shipped intermediates offered to the path builder, and where the anchors
 * came from.
 *
 * @param configuredPem - the realm's `piv.attestationAnchors`, a PEM bundle
 * @returns `{ anchors, intermediates, source }`, `source` being
 *   'configured', 'shipped' or 'none'; each certificate as
 *   `certificateBundle()` answers it
 */
function pivAttestationAnchors(configuredPem) {
  log.debug("Entering pivAttestationAnchors().");
  const table = pivAnchorTable();
  const intermediates = certificateBundle(
    table.yubicoPivIntermediate.join('\n')).certificates;
  const configured = certificateBundle(configuredPem).certificates;
  if (configured.length) {
    log.debug("Leaving pivAttestationAnchors(). Configured.");
    return { anchors: configured, intermediates: intermediates,
             source: 'configured' };
  }
  const shipped = certificateBundle(
    table.yubicoPivAttestation.join('\n')).certificates;
  log.debug("Leaving pivAttestationAnchors(). " + shipped.length +
            " shipped.");
  return { anchors: shipped, intermediates: intermediates,
           source: shipped.length ? 'shipped' : 'none' };
}

/**
 * Describes the shipped PIV attestation certificates: subject, expiry and
 * pin of each, per kind. Never a certificate's text.
 *
 * @returns the description, per kind
 */
function describePivAnchors() {
  log.debug("Entering describePivAnchors().");
  const raw = require('./pki_piv_anchors.json');
  const usable = pivAnchorTable();
  const out = {};
  PIV_ANCHOR_KINDS.forEach(function (kind) {
    out[kind] = (raw[kind] || []).map(function (row) {
      return { subject: String(row.subject || ''),
               notAfter: String(row.notAfter || ''),
               sha256: String(row.sha256 || ''),
               used: usable[kind].indexOf(String(row.pem)) >= 0 };
    });
  });
  log.debug("Leaving describePivAnchors().");
  return out;
}

// ----- YubiKey OpenPGP key attestation anchors (#3148) -----------------------
//
// The same arrangement for `common/openpgp_attestation.ts`, in
// `pki_openpgp_anchors.json`: "Yubico OpenPGP Attestation CA" before firmware
// 5.7.4, and "Yubico Attestation Root 1" through the OPGP intermediates from
// it. A row that does not match its pin is not used, STS-OPENPGP-0048.
let openpgpAnchors = null;
const OPENPGP_ANCHOR_KINDS = ['yubicoOpenpgpAttestation',
                              'yubicoOpenpgpIntermediate'];

function openpgpAnchorTable() {
  log.debug("Entering openpgpAnchorTable().");
  if (!openpgpAnchors) {
    const raw = require('./pki_openpgp_anchors.json');
    const table = {};
    OPENPGP_ANCHOR_KINDS.forEach(function (kind) {
      table[kind] = (raw[kind] || []).filter(function (row) {
        const one = certificateBundle(row.pem).certificates[0] || null;
        const digest = one ? stsCrypto.digest('sha256', one.der, 'hex') : '';
        if (!one || digest !== String(row.sha256 || '').toLowerCase()) {
          log.error(errorCodes.tag('STS-OPENPGP-0048') + 'pki: the shipped ' +
                    kind + ' certificate "' + String(row.subject || '') +
                    '" does not match its pinned SHA-256 and is not used.');
          return false;
        }
        return true;
      }).map(function (row) {
        return String(row.pem);
      });
    });
    openpgpAnchors = table;
  }
  log.debug("Leaving openpgpAnchorTable().");
  return openpgpAnchors;
}

/**
 * Answers the anchors a YubiKey OpenPGP key attestation must chain to, the
 * shipped intermediates, and where the anchors came from.
 *
 * @param configuredPem - the realm's `openpgp.attestationAnchors`, a PEM
 *   bundle, which replaces the shipped roots
 * @returns `{ anchors, intermediates, source }`, as
 *   `pivAttestationAnchors()` answers them
 */
function openpgpAttestationAnchors(configuredPem) {
  log.debug("Entering openpgpAttestationAnchors().");
  const table = openpgpAnchorTable();
  const intermediates = certificateBundle(
    table.yubicoOpenpgpIntermediate.join('\n')).certificates;
  const configured = certificateBundle(configuredPem).certificates;
  if (configured.length) {
    log.debug("Leaving openpgpAttestationAnchors(). Configured.");
    return { anchors: configured, intermediates: intermediates,
             source: 'configured' };
  }
  const shipped = certificateBundle(
    table.yubicoOpenpgpAttestation.join('\n')).certificates;
  log.debug("Leaving openpgpAttestationAnchors(). " + shipped.length +
            " shipped.");
  return { anchors: shipped, intermediates: intermediates,
           source: shipped.length ? 'shipped' : 'none' };
}

// ----- The FIDO Metadata Service's BLOB (#62 P5, 2026-09-22) ----------------
//
// FIDO MDS3 (FIDO Metadata Service v3.0, section 3.1.8) publishes one signed
// JWT — the "BLOB" — whose payload lists every certified authenticator model
// and what is currently known about it: its certification level, and whether
// it has been REVOKED or its keys reported compromised. Section 3.1.8's steps,
// as this verifies them:
//
//   * the header's `x5c` is the signing chain, leaf first; it is required;
//   * the chain must end at the FIDO root — which FIDO documents as
//     GlobalSign Root CA - R3 — or at an anchor the operator configured
//     (`risk.mdsTrustAnchors`, a PEM bundle). **The root is not shipped**:
//     with no anchor configured it is found in node's own root store
//     (`tls.rootCertificates`, the bundle every HTTPS request here already
//     trusts), by name — so nothing FIDO-specific is in this repository;
//   * the signature must verify under the leaf's key, with one of the
//     algorithms section 3.1.7 allows, named here rather than read off the
//     token (`verifyCompactJws()`'s rule);
//   * revocation of every certificate in the chain (step 5) is the CALLER's
//     next step, through `revocation_status.verdictFor()` — it fetches, and
//     this does not;
//   * the payload's `no` and `nextUpdate` are answered for the caller's
//     rollback and staleness checks.
//
// Answers `{ ok: true, header, payload, chainPems }` or `{ ok: false,
// reason }`. Never rejects. `chainPems` is the path that VERIFIED, leaf
// first and the anchor last — not the x5c, which FIDO ends below the root —
// so a revocation walk over it ends at the anchor; under the override it is
// the x5c as presented.
//
// **`opts.overrideSignature`** is an administrator's act on one upload,
// never the download job's: FIDO has published a BLOB whose signature or
// chain does not verify, and the operator has decided to load it anyway.
// It lets exactly three failures through — no anchor, no path to one, a
// signature that does not verify — and answers `{ ok: true, overridden:
// reason, ... }` with the payload read WITHOUT its signature, so the caller
// can record that it was never verified and why. A token that is not a JWS
// with an `x5c`, or whose payload is not a BLOB, is refused all the same:
// the override is about trust, not about reading something that is not one.
// ---------------------------------------------------------------------------
const MDS_ALGORITHMS = ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512',
                        'ES256', 'ES384', 'ES512', 'EdDSA'];

// The anchors a BLOB's chain must end at: the operator's, or FIDO's root out
// of node's own root store.
/**
 * Answers the anchors a FIDO MDS3 BLOB's chain must end at.
 *
 * @param anchorsPem - the operator's configured anchors, a PEM bundle
 * @returns those anchors, or with none configured FIDO's root (GlobalSign
 *   Root CA - R3) found in node's own root store
 */
function fidoMdsRoots(anchorsPem) {
  log.debug("Entering fidoMdsRoots().");
  if (String(anchorsPem || '').trim()) {
    log.debug("Leaving fidoMdsRoots(). The operator's.");
    return certificateBundle(anchorsPem).certificates;
  }
  const system = certificateBundle(require('tls').rootCertificates.join('\n'))
    .certificates.filter(function (one) {
      return /CN=GlobalSign\b/.test(String(one.x509.subject)) &&
             /OU=GlobalSign Root CA - R3/.test(String(one.x509.subject));
    });
  log.debug("Leaving fidoMdsRoots(). " + system.length + " from node's " +
            "root store.");
  return system;
}

/**
 * Verifies a FIDO MDS3 BLOB as section 3.1.8 of the specification asks.
 *
 * Checks the `x5c` chain to an anchor and the signature; revocation of the
 * chain is left to the caller. `opts.overrideSignature` lets an
 * administrator load a BLOB whose anchor, path or signature fails, and the
 * answer then says so in `overridden`. Never rejects.
 * @param token - the BLOB, a compact JWS
 * @param opts - `anchorsPem`, `now` and `overrideSignature`
 * @returns a promise of `{ ok: true, header, payload, chainPems }` or
 *   `{ ok: false, reason }`
 */
async function verifyFidoMdsBlob(token, opts) {
  log.debug("Entering verifyFidoMdsBlob().");
  const options = opts || {};
  const text = String(token || '').trim();
  const parts = text.split('.');
  if (parts.length !== 3) {
    log.debug("Leaving verifyFidoMdsBlob(). Not a JWT.");
    return { ok: false, reason: 'the BLOB is not a compact JWS (it has ' +
             parts.length + ' part(s), not 3)' };
  }
  let header = null;
  try {
    header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
  } catch (e) {
    log.debug("Caught in verifyFidoMdsBlob(): " + ((e && e.message) || e));
    log.debug("Leaving verifyFidoMdsBlob(). Unreadable header.");
    return { ok: false, reason: 'the BLOB\'s header is not JSON' };
  }
  const x5c = Array.isArray(header && header.x5c) ? header.x5c : [];
  if (!x5c.length) {
    log.debug("Leaving verifyFidoMdsBlob(). No x5c.");
    return { ok: false, reason: 'the BLOB\'s header carries no x5c: MDS3 ' +
             'section 3.1.7 signs it with a certificate chain' };
  }
  const ders = x5c.map(function (one) {
    return Buffer.from(String(one), 'base64');
  });
  let failure = '';
  const anchors = fidoMdsRoots(options.anchorsPem);
  let verified = null;
  // The path that verified, ANCHOR INCLUDED: FIDO's x5c stops below the
  // root, so the revocation walk handed only the x5c found the top
  // certificate's issuer "neither held here nor in the chain that was
  // presented" and hard-fail refused every genuine BLOB (2026-09-26).
  let pathChain = null;
  if (!require('./certificate_trust').anchorsAvailable('fido-mds', anchors)) {
    failure = 'no FIDO MDS trust anchor: none is configured ' +
      '(risk.mdsTrustAnchors) and GlobalSign Root CA - R3 is not in this ' +
      'node\'s root store';
  } else {
    // Through the door, lazily (it requires this module), so paranoid PKI mode
    // asks the same checks of this signer as of any other (#1360).
    const path = await require('./certificate_trust')
      .path('fido-mds', ders[0], ders.slice(1), anchors,
            { now: options.now, siteAsksRevocation: true,
              // FIDO's signer certificate carries its RSA-2048 key (#3005).
              rfcRsaFloor: config.value('risk.mdsAcceptRsa2048') !== false });
    if (!path.ok) {
      failure = 'the BLOB\'s signing chain does not verify: ' + path.reason;
    } else {
      pathChain = path.chain || null;
      try {
        // FIDO'S KEY, NOT A PARTNER'S (#3005): held to RFC 7518's 2048
        // rather than keys.peerRsaMinBits while risk.mdsAcceptRsa2048 is
        // on, because FIDO signs every BLOB with RSA-2048 and nobody
        // deploying this service chooses otherwise.
        verified = stsCrypto.verifyCompactJws(text,
                                              certificateFromDer(ders[0]).pem,
                                              { algorithms: MDS_ALGORITHMS,
                                                rfcRsaFloor: config.value(
                                                  'risk.mdsAcceptRsa2048') !==
                                                  false });
      } catch (e) {
        log.debug("Caught in verifyFidoMdsBlob(): " +
                  ((e && e.message) || e));
        failure = 'the BLOB\'s signature does not verify under its signing ' +
          'certificate: ' + ((e && e.message) || e);
      }
    }
  }
  if (failure && !options.overrideSignature) {
    log.debug("Leaving verifyFidoMdsBlob(). " + failure);
    return { ok: false, reason: failure };
  }
  let payload = null;
  if (failure) {
    // THE OVERRIDE: the payload as it stands, its signature unverified.
    try {
      payload = JSON.parse(Buffer.from(parts[1], 'base64url')
        .toString('utf8'));
    } catch (e) {
      log.debug("Caught in verifyFidoMdsBlob(): " + ((e && e.message) || e));
      // Not JSON is not a BLOB, and the check below says so.
      payload = null;
    }
  } else {
    payload = (verified && (verified.claims || verified.payload)) || null;
  }
  if (!payload || typeof payload !== 'object' ||
      !Array.isArray(payload.entries) || !isFinite(Number(payload.no))) {
    log.debug("Leaving verifyFidoMdsBlob(). Not a BLOB payload.");
    return { ok: false, reason: 'the payload is not an MDS3 BLOB: it needs ' +
             'a serial number (no) and a list of entries' };
  }
  let chainPems = [];
  try {
    chainPems = (!failure && pathChain && pathChain.length)
      ? pathChain.map(function (one) {
        return one.pem;
      })
      : ders.map(function (der) {
        return certificateFromDer(der).pem;
      });
  } catch (e) {
    log.debug("Caught in verifyFidoMdsBlob(): " + ((e && e.message) || e));
    // Only reachable under the override: a verified chain parsed already.
    chainPems = [];
  }
  if (failure) {
    log.debug("Leaving verifyFidoMdsBlob(). NOT verified, overridden, no=" +
              payload.no + ".");
    return { ok: true, overridden: failure, header: header,
             payload: payload, chainPems: chainPems };
  }
  log.debug("Leaving verifyFidoMdsBlob(). Verified, no=" + payload.no + ".");
  return { ok: true, header: header, payload: payload, chainPems: chainPems };
}


// ----- sigstore signing certificates and their SCTs (#170) ----------------
//
// What `spiffe/spiffe_sigstore.ts` asks of a Fulcio (keyless cosign)
// signing certificate, answered here because every certificate question
// this service asks is answered in this module. The path itself is
// `verifyPathToAnchors()` above, at the certificate's own notBefore — cosign's
// `TrustedCert()`, which treats the certificate as trusted forever and checks
// instead that the SIGNATURE was made inside its window.

// Fulcio's extension OIDs (sigstore/fulcio docs/oid-info.md): the OIDC
// issuer, deprecated raw form and the DER UTF8String that replaced it.
const OID_FULCIO_ISSUER_V1 = '1.3.6.1.4.1.57264.1.1';
const OID_FULCIO_ISSUER_V2 = '1.3.6.1.4.1.57264.1.8';
// RFC 6962's embedded SignedCertificateTimestampList.
const OID_SCT_LIST = '1.3.6.1.4.1.11129.2.4.2';
const OID_CODE_SIGNING = '1.3.6.1.5.5.7.3.3';

// A signing certificate's facts: `{ subject, issuer, codeSigning, notBefore,
// notAfter, spki }`, `subject` being the first non-empty subjectAltName in
// the order sigstore's `GetSubjectAlternateNames()` lists them (DNS, email,
// IP, URI, then an otherName's value) — SPIRE's `extractSubject()` — and
// `issuer` the OIDC issuer extension, the UTF8String form first. null when
// the bytes are not a certificate.
/**
 * Reads the facts of a sigstore signing certificate.
 *
 * `subject` is the first non-empty subjectAltName in sigstore's order and
 * `issuer` the OIDC issuer extension, as SPIRE's `extractSubject()` does.
 * @param der - the certificate's DER bytes
 * @returns `{ subject, issuer, codeSigning, notBefore, notAfter, spki }`,
 *   or null when the bytes are not a certificate
 */
function sigstoreSignerFacts(der) {
  log.debug("Entering sigstoreSignerFacts().");
  let cert = null;
  let node = null;
  try {
    cert = pkijs.Certificate.fromBER(new Uint8Array(Buffer.from(der || [])));
    node = stsCrypto.parseCertificate(Buffer.from(der || []));
  } catch (e) {
    log.debug("Caught in sigstoreSignerFacts(): " + ((e && e.message) || e));
    log.debug("Leaving sigstoreSignerFacts(). Not a certificate.");
    return null;
  }
  const names = { dns: [], email: [], ip: [], uri: [], other: [] };
  let issuerV1 = '';
  let issuerV2 = '';
  let codeSigning = false;
  (cert.extensions || []).forEach(function (ext) {
    try {
      if (ext.extnID === '2.5.29.17') {
        ((ext.parsedValue && ext.parsedValue.altNames) || [])
          .forEach(function (name) {
            if (name.type === 2) names.dns.push(String(name.value));
            if (name.type === 1) names.email.push(String(name.value));
            if (name.type === 6) names.uri.push(String(name.value));
            if (name.type === 7 && name.value && name.value.valueBlock) {
              const ip = Buffer.from(name.value.valueBlock.valueHexView);
              names.ip.push(ip.length === 4 ? Array.from(ip).join('.')
                                            : ip.toString('hex'));
            }
            if (name.type === 0 && name.value) {
              const inner = name.value.value;
              const block = inner && (inner.valueBlock ||
                                      (inner[0] && inner[0].valueBlock));
              if (block && typeof block.value === 'string') {
                names.other.push(block.value);
              }
            }
          });
      } else if (ext.extnID === '2.5.29.37') {
        codeSigning = ((ext.parsedValue && ext.parsedValue.keyPurposes) || [])
          .map(String).indexOf(OID_CODE_SIGNING) >= 0;
      } else if (ext.extnID === OID_FULCIO_ISSUER_V1) {
        issuerV1 = Buffer.from(ext.extnValue.valueBlock.valueHexView)
          .toString('utf8');
      } else if (ext.extnID === OID_FULCIO_ISSUER_V2) {
        const raw = Buffer.from(ext.extnValue.valueBlock.valueHexView);
        // asn1js declares `result` as the union of every block kind, most of
        // which have no string value; the check below is what narrows it.
        const read = /** @type {any} */ (asn1js.fromBER(new Uint8Array(raw)));
        if (read.offset !== -1 && read.result && read.result.valueBlock &&
            typeof read.result.valueBlock.value === 'string') {
          issuerV2 = read.result.valueBlock.value;
        }
      }
    } catch (e) {
      // An extension pkijs could not read contributes nothing, and the
      // caller's check fails on what it needed.
      log.debug("Caught in sigstoreSignerFacts(): " + ((e && e.message) || e));
    }
  });
  const subject = names.dns.concat(names.email, names.ip, names.uri,
                                   names.other).filter(Boolean)[0] || '';
  let spki = null;
  try {
    spki = Buffer.from(cert.subjectPublicKeyInfo.toSchema().toBER(false));
  } catch (e) {
    log.debug("Caught in sigstoreSignerFacts(): " + ((e && e.message) || e));
  }
  log.debug("Leaving sigstoreSignerFacts(). " + subject);
  return { subject: subject, issuer: issuerV2 || issuerV1,
           codeSigning: codeSigning,
           notBefore: Date.parse(node.validFrom),
           notAfter: Date.parse(node.validTo), spki: spki,
           pem: node.toString() };
}

// RFC 6962 section 3.2: the precertificate TBS an embedded SCT signs is the
// leaf's TBS without the SCT list extension. null when it cannot be built.
function precertificateTbs(cert) {
  log.debug("Entering precertificateTbs().");
  try {
    cert.extensions = (cert.extensions || []).filter(function (ext) {
      return ext.extnID !== OID_SCT_LIST;
    });
    const tbs = Buffer.from(cert.encodeTBS().toBER(false));
    log.debug("Leaving precertificateTbs().");
    return tbs;
  } catch (e) {
    log.debug("Caught in precertificateTbs(): " + ((e && e.message) || e));
    log.debug("Leaving precertificateTbs(). Unbuildable.");
    return null;
  }
}

// THE EMBEDDED SCTs OF A SIGNING CERTIFICATE (cosign's `VerifyEmbeddedSCT()`,
// sigstore-go's `VerifySignedCertificateTimestamp()` with a threshold of
// one): every SCT in the leaf's list is parsed, and the answer is ok when at
// least one is from a CT log in `logs` (`[{ logIdHex, spki, startMs,
// endMs }]`), was made inside that log key's window, and verifies over the
// precertificate entry — version 0, certificate_timestamp, the timestamp,
// precert_entry, SHA-256 of the ISSUER's SubjectPublicKeyInfo, the TBS
// without the list, the SCT's extensions. Resolves `{ ok, why }`.
/**
 * Verifies the embedded SCTs of a signing certificate against known CT logs.
 *
 * The answer is ok when at least one SCT is from a log in `logs`, made
 * inside that log key's window, and verifies over the precertificate entry
 * (cosign's `VerifyEmbeddedSCT()` with a threshold of one).
 * @param leafDer - the signing certificate's DER
 * @param issuerDer - its issuer's DER, whose SubjectPublicKeyInfo the
 *   precertificate entry names
 * @param logs - the trusted logs, `[{ logIdHex, spki, startMs, endMs }]`
 * @returns a promise of `{ ok, why }`
 */
async function verifyEmbeddedScts(leafDer, issuerDer, logs) {
  log.debug("Entering verifyEmbeddedScts().");
  let leaf = null;
  let issuer = null;
  try {
    leaf = pkijs.Certificate.fromBER(new Uint8Array(Buffer.from(leafDer)));
    issuer = pkijs.Certificate.fromBER(new Uint8Array(Buffer.from(issuerDer)));
  } catch (e) {
    log.debug("Caught in verifyEmbeddedScts(): " + ((e && e.message) || e));
    log.debug("Leaving verifyEmbeddedScts(). Unreadable.");
    return { ok: false, why: 'the certificate or its issuer could not be ' +
             'read' };
  }
  const ext = (leaf.extensions || []).filter(function (one) {
    return one.extnID === OID_SCT_LIST;
  })[0];
  if (!ext) {
    log.debug("Leaving verifyEmbeddedScts(). None.");
    return { ok: false, why: 'certificate does not include required ' +
             'embedded SCT' };
  }
  let list = null;
  try {
    // The same union as above; an OCTET STRING has the hex view, and any
    // other block throws here and is refused below.
    const read = /** @type {any} */ (asn1js.fromBER(new Uint8Array(
      Buffer.from(ext.extnValue.valueBlock.valueHexView))));
    list = Buffer.from(read.result.valueBlock.valueHexView);
  } catch (e) {
    log.debug("Caught in verifyEmbeddedScts(): " + ((e && e.message) || e));
  }
  if (!list || list.length < 2 || list.readUInt16BE(0) !== list.length - 2) {
    log.debug("Leaving verifyEmbeddedScts(). A malformed list.");
    return { ok: false, why: 'the embedded SCT list is malformed' };
  }
  const tbs = precertificateTbs(leaf);
  let issuerKeyHash = null;
  try {
    issuerKeyHash = stsCrypto.digest('sha256', Buffer.from(
      issuer.subjectPublicKeyInfo.toSchema().toBER(false)));
  } catch (e) {
    log.debug("Caught in verifyEmbeddedScts(): " + ((e && e.message) || e));
  }
  if (!tbs || !issuerKeyHash) {
    log.debug("Leaving verifyEmbeddedScts(). No entry to verify.");
    return { ok: false, why: 'the precertificate entry could not be built' };
  }
  const tbsLength = Buffer.alloc(3);
  tbsLength.writeUIntBE(tbs.length, 0, 3);
  const problems = [];
  let at = 2;
  while (at + 2 <= list.length) {
    const size = list.readUInt16BE(at);
    const sct = list.subarray(at + 2, at + 2 + size);
    at += 2 + size;
    if (sct.length !== size || size < 47 || sct[0] !== 0) {
      problems.push('an SCT that is not version 1');
      continue;
    }
    const logId = sct.subarray(1, 33).toString('hex');
    const timestamp = Number(sct.readBigUInt64BE(33));
    const extLength = sct.readUInt16BE(41);
    const extensions = sct.subarray(43, 43 + extLength);
    let p = 43 + extLength;
    if (p + 4 > sct.length) {
      problems.push('a truncated SCT');
      continue;
    }
    const sigLength = sct.readUInt16BE(p + 2);
    const signature = sct.subarray(p + 4, p + 4 + sigLength);
    p += 4 + sigLength;
    if (p !== sct.length || signature.length !== sigLength) {
      problems.push('a truncated SCT signature');
      continue;
    }
    const trusted = (logs || []).filter(function (one) {
      return String(one.logIdHex || '').toLowerCase() === logId;
    })[0];
    if (!trusted) {
      problems.push('an SCT from a CT log not in the trust root (' + logId +
                    ')');
      continue;
    }
    if ((trusted.startMs && timestamp < trusted.startMs) ||
        (trusted.endMs && timestamp > trusted.endMs)) {
      problems.push('an SCT made outside its log key\'s validity');
      continue;
    }
    const time = Buffer.alloc(8);
    time.writeBigUInt64BE(BigInt(timestamp));
    const extLen = Buffer.alloc(2);
    extLen.writeUInt16BE(extensions.length);
    const signed = Buffer.concat([Buffer.from([0, 0]), time,
                                  Buffer.from([0, 1]), issuerKeyHash,
                                  tbsLength, tbs, extLen, extensions]);
    if (await stsCrypto.verifyWithPublicKey(trusted.spki, signed,
                                            signature)) {
      log.debug("Leaving verifyEmbeddedScts(). Verified by " + logId);
      return { ok: true, why: '' };
    }
    problems.push('an SCT whose signature does not verify under its log');
  }
  log.debug("Leaving verifyEmbeddedScts(). None verified.");
  return { ok: false, why: 'no embedded SCT verified: ' +
           (problems.join('; ') || 'the list is empty') };
}

/**
 * The certificate authority this service maintains: one Root for the
 * service, an Intermediate per trust realm (and one for the process), and
 * an Issuing CA per use case under each.
 *
 * It keeps no store of its own (its rows are the keystore's `pki:` rows),
 * certifies every key pair this service generates, verifies presented
 * paths, and holds the object store `/admin/pki` issues into.
 * @namespace
 */
// ---------------------------------------------------------------------------
// THE X.509 ENGINE'S DOORS, for what lives outside this file (#1368).
// tests/crypto_centralised.js holds everything else to them.
// ---------------------------------------------------------------------------
/**
 * Checks each link of a chain, leaf first.
 *
 * @param pems - the certificates, leaf first
 * @returns a promise of the links, each with `signatureValid`
 */
function verifyChain(pems) {
  log.debug("Entering verifyChain().");
  log.debug("Leaving verifyChain().");
  return stsCrypto.x509VerifyChain(pems);
}

/**
 * Issues a certificate for a hierarchy this file does not hold, such as the
 * SPIFFE fallback authority: self-signed where `spec` names `issuerPrivateKey`,
 * else under `spec.issuer`.
 *
 * @param spec - what `x509.issueCertificate()` takes
 * @returns a promise of the issued certificate
 */
function issueOutsideHierarchy(spec) {
  log.debug("Entering issueOutsideHierarchy().");
  log.debug("Leaving issueOutsideHierarchy().");
  return stsCrypto.x509IssueCertificate(spec);
}

/**
 * A CSR's proof of possession: whether it verifies under the key it asks to
 * certify. The one rule for every key family, held to
 * `pki.acceptedSignatureAlgorithms` before any key is used.
 *
 * @param csr - the parsed pkijs request
 * @param spkiPem - the public key it asks to certify
 * @param desc - that key's description
 * @returns a promise of whether it is proven
 */
async function csrProofOfPossession(csr, spkiPem, desc) {
  log.debug("Entering csrProofOfPossession(). kind=" + desc.kind);
  const oid = csr.signatureAlgorithm.algorithmId;
  const unaccepted = stsCrypto.signaturePolicy.acceptX509Cause(oid);
  if (unaccepted) {
    log.warn(errorCodes.tag(unaccepted.code) + unaccepted.message);
    log.debug("Leaving csrProofOfPossession(). Not accepted here.");
    return false;
  }
  const tbs = csr.tbsView ? Buffer.from(csr.tbsView)
    : Buffer.from(csr.encodeTBS().toBER(false));
  const signature = Buffer.from(csr.signatureValue.valueBlock.valueHexView);
  const sig = stsCrypto.x509SigAlgForOid(oid);
  if (sig && sig.kind === 'pqc') {
    const ok = await stsCrypto.x509VerifyBytes(sig, spkiPem, signature, tbs);
    log.debug("Leaving csrProofOfPossession(). pqc=" + ok);
    return !!ok;
  }
  if (desc.kind === 'okp') {
    const ok = stsCrypto.signatureValid(null, tbs,
                                        stsCrypto.publicKeyOf(spkiPem),
                                        signature);
    log.debug("Leaving csrProofOfPossession(). Ed25519=" + ok);
    return !!ok;
  }
  const ok = await stsCrypto.pkijsVerifyCertificationRequest(csr);
  log.debug("Leaving csrProofOfPossession(). pkijs=" + ok);
  return !!ok;
}

/**
 * Refuses a write that would turn on both SSH user-CA switches. The same
 * shape as a passkey lane: one narrows a new certificate to ML-DSA, the
 * other issues a classical certificate beside it.
 *
 * @param key - the setting being written
 * @param parsed - its parsed value
 * @param inRealm - unused; the switches are not process-only
 * @param beside - a companion setting's value as this write leaves it
 * @returns `{ problem, code }`, or null
 */
function sshUserCaLaneWriteRule(key, parsed, inRealm, beside) {
  log.debug("Entering sshUserCaLaneWriteRule(). " + key);
  const other = key === 'pki.sshUserCaPqcAlongsideClassical'
    ? 'pki.sshUserCaPqcOnly'
    : (key === 'pki.sshUserCaPqcOnly'
      ? 'pki.sshUserCaPqcAlongsideClassical' : '');
  // A rule runs for every write. beside('') throws "no such setting"
  // and a throwing rule refuses nothing (STS-CORE-0149).
  if (!other || parsed !== true) {
    log.debug("Leaving sshUserCaLaneWriteRule().");
    return null;
  }
  const otherOn = typeof beside === 'function'
    ? beside(other) === true : config.value(other) === true;
  if (!otherOn) {
    log.debug("Leaving sshUserCaLaneWriteRule().");
    return null;
  }
  log.debug("Leaving sshUserCaLaneWriteRule(). Refused.");
  return { code: 'STS-PKI-0296',
           problem: '"' + key + '" cannot be on while "' + other +
             '" is: post-quantum only signs a new certificate with the ' +
             'ML-DSA authority, and a classical certificate beside one ' +
             'needs both. Turn "' + other + '" off first.' };
}

config.addWriteRule(sshUserCaLaneWriteRule);

// THE ACT THAT REPLACED THE ROOT AND REBUILT THE PROCESS BRANCH UNDER IT
// (#3102), said to the request answering it: `admin-ui/pki_admin.ts`'s
// `rebuildEveryScope()` calls this once the process branch is rebuilt, and
// `keystore.listenerRootReplaced()` marks the answer, which the front
// process holds until its listener chains to the new Root. Nothing else
// calls it: an act that moves the Root and leaves the branches (import-ca,
// `ensureRoot()`) has no new listener chain coming.
//
// **AND WHICH ROOT IT REPLACED (#3102's fourth review).** The front process
// tells a later act's Root from the one this act replaced; the Root it held
// when its own wait began is not that one when another act's Root reached it
// first (two build-roots back to back on two workers), and the wait then
// ran its whole budget and warned STS-WORKER-0060 for nothing.
/**
 * Says, in the answering request's context, that its act replaced the
 * service Root and rebuilt the process branch under it.
 *
 * @param replacedRoot - the SHA-256 fingerprint of the Root the act
 *   replaced (`buildRoot()`'s `replaced`, read under its claim), or ''
 *   when unknown
 */
function listenerRootReplaced(replacedRoot) {
  log.debug('Entering listenerRootReplaced().');
  keystore.listenerRootReplaced(replacedRoot || '');
  log.debug('Leaving listenerRootReplaced().');
}

/**
 * The SHA-256 fingerprint of the service Root this process holds, as node
 * spells it, or '' when it holds none (or one that will not parse).
 *
 * @returns the fingerprint
 */
function serviceRootFingerprint() {
  log.debug('Entering serviceRootFingerprint().');
  log.debug('Leaving serviceRootFingerprint().');
  return rootFingerprintOf(serviceRoot());
}

/**
 * The SHA-256 fingerprint of a Root tier, as node spells it, or ''.
 *
 * @param root - a Root tier (`{ certificatePem }`), or nothing
 * @returns the fingerprint
 */
function rootFingerprintOf(root) {
  log.debug('Entering rootFingerprintOf().');
  let fingerprint = '';
  try {
    if (root && root.certificatePem) {
      fingerprint = String(stsCrypto.parseCertificate(root.certificatePem)
        .fingerprint256 || '');
    }
  } catch (e) {
    // No Root, or one that will not parse: nothing to name.
    log.debug('Caught in rootFingerprintOf(): ' + ((e && e.message) || e));
    fingerprint = '';
  }
  log.debug('Leaving rootFingerprintOf().');
  return fingerprint;
}

module.exports = {
  // #2634: the post-quantum JOSE slots a pinned key may sign from.
  PINNED_PQ_SLOTS: PINNED_PQ_SLOTS,
  verifyChain: verifyChain,
  issueOutsideHierarchy: issueOutsideHierarchy,
  csrProofOfPossession: csrProofOfPossession,
  authorityCode: authorityCode,
  // --- the console prose (#543) ---
  PROSE_ROUTES: PROSE_ROUTES,
  prose: prose,
  // --- sigstore signing certificates (#170) ---
  sigstoreSignerFacts: sigstoreSignerFacts,
  verifyEmbeddedScts: verifyEmbeddedScts,
  // --- somebody else's certificates (#40) ---
  certificateFromDer: certificateFromDer,
  certificateBundle: certificateBundle,
  describeCertificateBundle: describeCertificateBundle,
  rsaKeyBits: rsaKeyBits,
  spkiOf: spkiOf,
  keyUsageOf: keyUsageOf,
  verifyPathToAnchors: verifyPathToAnchors,
  anchorProblem: anchorProblem,
  anchorProblemSync: anchorProblemSync,
  pemToDer: pemToDer,
  pathSigned: pathSigned,
  pathValidityProblem: pathValidityProblem,
  verifyIssuedDirectly: verifyIssuedDirectly,
  peerChainProblem: peerChainProblem,
  pathFactsOf: pathFactsOf,
  pathPolicyOutcome: pathPolicyOutcome,
  pathRuleProblem: pathRuleProblem,
  // --- WebAuthn attestation certificates (#105) ---
  attestationCertificateFacts: attestationCertificateFacts,
  attestationDeviceSerial: attestationDeviceSerial,
  attestationVendorName: attestationVendorName,
  certificateSerialHex: certificateSerialHex,
  attestationKeyIdentifier: attestationKeyIdentifier,
  attestationSignatureAlgorithm: attestationSignatureAlgorithm,
  // --- the FIDO MDS3 BLOB (#62 P5) ---
  fidoMdsRoots: fidoMdsRoots,
  verifyFidoMdsBlob: verifyFidoMdsBlob,
  SSH_HOST_CERT: SSH_HOST_CERT,
  parseSshPublicKey: parseSshPublicKey,
  parseSshAuthorizedKey: parseSshAuthorizedKey,
  sshFingerprint: sshFingerprint,
  verifySshSignature: verifySshSignature,
  sshWeakness: sshWeakness,
  checkSshHostCertificate: checkSshHostCertificate,
  // --- the SSH user CA's wire formats (#1955 P3) ---
  SSH_USER_CERT: SSH_USER_CERT,
  SSH_CA_ALGORITHMS: SSH_CA_ALGORITHMS,
  sshClassicalCaAlgorithm: sshClassicalCaAlgorithm,
  sshUserCaLaneWriteRule: sshUserCaLaneWriteRule,
  sshPublicKeyOf: sshPublicKeyOf,
  sshPqPublicKey: sshPqPublicKey,
  generateSshCaKey: generateSshCaKey,
  buildSshCertificate: buildSshCertificate,
  buildSshKrl: buildSshKrl,
  parseSshKrl: parseSshKrl,
  parseSshSkAttestation: parseSshSkAttestation,
  sshKeyMatches: sshKeyMatches,
  sshUserCaPublicKeyAsync: sshUserCaPublicKeyAsync,
  issueSshUserCertificateAsync: issueSshUserCertificateAsync,
  revokeSshUserCertificateAsync: revokeSshUserCertificateAsync,
  revokeSshUserKeyAsync: revokeSshUserKeyAsync,
  legacySshUserCertificatesAsync: legacySshUserCertificatesAsync,
  buildSshUserKrlAsync: buildSshUserKrlAsync,
  sshUserCertificatesOfAsync: sshUserCertificatesOfAsync,
  sshUserCertificateExtensions: sshUserCertificateExtensions,
  SSH_USER_EXTENSIONS: SSH_USER_EXTENSIONS,
  awsIidCertificate: awsIidCertificate,
  azureImdsRoots: azureImdsRoots,
  deviceAttestationAnchors: deviceAttestationAnchors,
  describeDeviceAnchors: describeDeviceAnchors,
  pivAttestationAnchors: pivAttestationAnchors,
  describePivAnchors: describePivAnchors,
  openpgpAttestationAnchors: openpgpAttestationAnchors,
  TIERS: TIERS,
  TIER_IDS: TIER_IDS,
  // A GETTER, so a reader of `pki.MAX_OBJECTS` sees `pki.maxStoredObjects`.
  /**
   * The object store's current cap, as `maxObjects()` answers it.
   */
  get MAX_OBJECTS() {
    log.debug("Entering MAX_OBJECTS().");
    log.debug("Leaving MAX_OBJECTS().");
    return maxObjects();
  },
  maxObjects: maxObjects,
  roomForObject: roomForObject,
  leafLifetimeDays: leafLifetimeDays,
  tierYearsFrom: tierYearsFrom,
  // The hierarchy's new shape (2026-09-11): one Root for the service, an
  // Intermediate per scope, and an Issuing CA per use case.
  SERVICE_SCOPE: SERVICE_SCOPE,
  PROCESS_SCOPE: PROCESS_SCOPE,
  USE_CASES: USE_CASES,
  USE_CASE_IDS: USE_CASE_IDS,
  useCase: useCase,
  useCasesFor: useCasesFor,
  scopeKindOf: scopeKindOf,
  serviceRoot: serviceRoot,
  serviceRootFingerprint: serviceRootFingerprint,
  // The service row as held, as `rawRowFor()` answers a scope's — for the
  // register of CA keys in the HSM (#2354) and its test.
  serviceRow: serviceRow,
  hasRoot: hasRoot,
  // Whether a scope's Intermediate carries the current Root's signature, for
  // `tls_server.js`'s reconcile (2026-09-13): the front process of a dispatched
  // service waits for a branch that does not, rather than building one.
  scopeChainsToRoot: scopeChainsToRoot,
  buildRoot: buildRoot,
  ensureRoot: ensureRoot,
  buildsSettled: buildsSettled,
  buildScope: buildScope,
  scopeBuildChecks: scopeBuildChecks,
  repairBranch: repairBranch,
  listenerRootReplaced: listenerRootReplaced,
  ensureScope: ensureScope,
  describeScope: describeScope,
  describeTree: describeTree,
  caKeysInHsm: caKeysInHsm,
  // A composite CA key in the HSM (#2637), for tests/pkcs11_composite.js.
  caKeyPair: caKeyPair,
  caKeyLocation: caKeyLocation,
  caKeysReport: caKeysReport,
  // Superseded CA keys in the HSM, destroyed after a grace (#2354).
  hsmCaKeyPlan: hsmCaKeyPlan,
  sweepHsmCaKeys: sweepHsmCaKeys,
  destroySupersededHsmCaKey: destroySupersededHsmCaKey,
  currentHsmCaKeys: currentHsmCaKeys,
  rekeyIntoHsmProblem: rekeyIntoHsmProblem,
  describeTier: describeTier,
  // The certificate register.
  certify: certify,
  // The organisation and country a leaf is named with, including the
  // `iya-sts` fallback `describeScope()` does not apply.
  leafNameFacts: leafNameFacts,
  // Issue WITHOUT recording, for a caller that owns what comes out — see
  // `issueUnder()`'s header. `spiffe/spiffe_ca.ts` is the caller.
  issueUnder: issueUnder,
  // The door ACME, EST and SCEP sign through — `issueUnder()` plus the
  // profile's extensions, the family CA's CDP/AIA and a record OCSP reads.
  issueEnrolled: issueEnrolled,
  describeIssuer: describeIssuer,
  certifyKeySet: certifyKeySet,
  certifyKeySetWhenBranched: certifyKeySetWhenBranched,
  buildsRealmBranches: buildsRealmBranches,
  certifyStandbyKeys: certifyStandbyKeys,
  // The eleven post-quantum keys per realm, under its JOSE Issuing CA
  // (2026-09-13) — and the one translation that makes that possible, exported
  // so the test can hold it against both readings.
  certifyPqKeys: certifyPqKeys,
  certifyXmlComposite: certifyXmlComposite,
  PQ_JOSE_IN_X509: PQ_JOSE_IN_X509,
  pqSubjectPublicKeyPem: pqSubjectPublicKeyPem,
  pqJwkFromCertificate: pqJwkFromCertificate,
  registerCertifiable: registerCertifiable,
  // Whether a certificate a registration holds may be presented again
  // (2026-10-08): `certifyRegistered()` asks it, and the tests.
  heldCertificateCurrent: heldCertificateCurrent,
  certifyRegistered: certifyRegistered,
  // Editing the hierarchy: a new key for one authority, a renewal under the
  // same one, and the two doors for material an operator supplied.
  reissueUseCase: reissueUseCase,
  // A CA certificate renewed over the same key, on the scheduler (#2220).
  caTierDue: caTierDue,
  caRenewalPlan: caRenewalPlan,
  renewCaCertificate: renewCaCertificate,
  previousRootCertificates: previousRootCertificates,
  recertifyUseCase: recertifyUseCase,
  recertifyOrphanedSlots: recertifyOrphanedSlots,
  importCa: importCa,
  pinKeyPair: pinKeyPair,
  // A pinned key pair as a real signer (#263).
  unpinKeyPair: unpinKeyPair,
  pinnedSignersOn: pinnedSignersOn,
  pinnedSignersFor: pinnedSignersFor,
  activePinnedSigner: activePinnedSigner,
  pinnedSigningKey: pinnedSigningKey,
  dropRetiredPinnedSigners: dropRetiredPinnedSigners,
  pinsBlockingSignersOff: pinsBlockingSignersOff,
  reportPinsWithSignersOff: reportPinsWithSignersOff,
  PINNED_SIGNER_USE_CASES: PINNED_SIGNER_USE_CASES,
  certificatesFor: certificatesFor,
  issuedKeyPairsFor: issuedKeyPairsFor,
  // The displaced JOSE certificates an `x5u` may still name (#318), for
  // `jose_certificate_header.js`'s `chainPemFor()`.
  displacedCertificatesFor: displacedCertificatesFor,
  certificateFor: certificateFor,
  describeCertificate: describeCertificate,
  pinnedKeyFor: pinnedKeyFor,
  publishedCertificateFor: publishedCertificateFor,
  forgetCertificate: forgetCertificate,
  detachCertificate: detachCertificate,
  issueTlsServerKeyPair: issueTlsServerKeyPair,
  // The realm's KDC certificate and a client certificate's PKINIT facts
  // (#179).
  issueKdcKeyPair: issueKdcKeyPair,
  KDC_KEY_ALGS: KDC_KEY_ALGS,
  DEFAULT_KDC_KEY_ALG: DEFAULT_KDC_KEY_ALG,
  PKINIT_SAN_OID: PKINIT_SAN_OID,
  pkinitCertificateFacts: pkinitCertificateFacts,
  certifyVerifierKey: certifyVerifierKey,
  credentialSignerCertificateCurrent: credentialSignerCertificateCurrent,
  certifyCredentialSigner: certifyCredentialSigner,
  verifierCertificateFor: verifierCertificateFor,
  MAX_VERIFIER_CERTIFICATES: MAX_VERIFIER_CERTIFICATES,
  TLS_SERVER_KEY_ALGS: TLS_SERVER_KEY_ALGS,
  LISTENER_TLS_KEY_ALGS: LISTENER_TLS_KEY_ALGS,
  DEFAULT_TLS_SERVER_KEY_ALG: DEFAULT_TLS_SERVER_KEY_ALG,
  // Startup. `common/service_state.ts` calls it, for `server.js` and a
  // request worker, after `keystore.start()` and before anything binds.
  start: start,
  publishStartupCrls: publishStartupCrls,
  SUBJECT_KINDS: SUBJECT_KINDS,
  SUBJECT_KIND_IDS: SUBJECT_KIND_IDS,
  subjectKindFor: subjectKindFor,
  PURPOSES: PURPOSES,
  PURPOSE_IDS: PURPOSE_IDS,
  purposeFor: purposeFor,
  DEFAULT_KEY_ALG: DEFAULT_KEY_ALG,
  DEFAULT_SIG_ALG: DEFAULT_SIG_ALG,
  keyAlgorithms: keyAlgorithms,
  signingKeyAlgorithms: signingKeyAlgorithms,
  signingKeyFamily: signingKeyFamily,
  defaultSigningKeyAlg: defaultSigningKeyAlg,
  signatureAlgorithms: signatureAlgorithms,
  alternativeKeyAlgs: alternativeKeyAlgs,
  // Whether an alternative key's signatures fit the process listener's
  // certificate list (#1421). Null when they do. Exported so a test can
  // ask without building a branch.
  processListenerAltSignatureProblem: processListenerAltSignatureProblem,
  listenerUnreadableKeyAlg: listenerUnreadableKeyAlg,
  listenerDefaultKeyAlg: listenerDefaultKeyAlg,
  certifySignerGroups: certifySignerGroups,
  alternativeProblem: alternativeProblem,
  defaultSignatureAlgorithmFor: defaultSignatureAlgorithmFor,
  // What a build would sign with, decided before any key is made — exported
  // for `tests/mode_weak_settings.js` (#181), which asks it about SHA-1 in
  // each mode without building a hierarchy to find out.
  algorithmsFrom: algorithmsFrom,
  buildChain: buildChain,
  hasChain: hasChain,
  describe: describe,
  chainPemFor: chainPemFor,
  chainThroughRoot: chainThroughRoot,
  trustAnchorsFor: trustAnchorsFor,
  useCaseChainPems: useCaseChainPems,
  issueSigningKeyPair: issueSigningKeyPair,
  certifySigningRequest: certifySigningRequest,
  CSR_SIGNING_KEY_ALGS: CSR_SIGNING_KEY_ALGS,
  issueEncryptionKeyPair: issueEncryptionKeyPair,
  FEDERATION_CLIENT_KEY_ALGS: FEDERATION_CLIENT_KEY_ALGS,
  issueFederationClientKeyPair: issueFederationClientKeyPair,
  ENCRYPTION_KEY_ALGS: ENCRYPTION_KEY_ALGS,
  APPLICATION_ENCRYPTION_KEY_ALGS: APPLICATION_ENCRYPTION_KEY_ALGS,
  registerCertificate: registerCertificate,
  verifyLeaf: verifyLeaf,
  // The signer certificate's chain, validated wherever an RFC 7523 or RFC 7522
  // signature is (2026-09-13), and the one sentence a door logs about it.
  verifySignerChain: verifySignerChain,
  signerChainSummary: signerChainSummary,
  clearChain: clearChain,
  // The object store and the issuer list, which `common/pki_authoring.ts`
  // reads. They are here rather than there because the ROW is this module's —
  // see THE OBJECT STORE above.
  // The row accessors, for `common/pki_revocation.js`. They are exported
  // rather than that module keeping its own copy of the store for the reason
  // this file keeps no store of its own: two readers of one keystore row is
  // one reader too many, and the second is the one that goes stale.
  rawRowFor: rawRowFor,
  saveRow: saveRow,
  recordOnRow: recordOnRow,
  knownScopes: knownScopes,
  objects: objects,
  objectFor: objectFor,
  putObject: putObject,
  removeObject: removeObject,
  clearObjects: clearObjects,
  issuers: issuers,
  issuerFor: issuerFor,
  issuerIsTheRoots: issuerIsTheRoots,
  chainAuthorityFor: chainAuthorityFor,
  isServiceOrDefault: isServiceOrDefault,
  // Whether an issuer holds a key, asked without unsealing it (#2361's
  // follow-up).
  issuerHoldsKey: issuerHoldsKey,
  // For the Certificate Workbench's own issue: an issuer's keys leased for
  // the one certificate.
  issueSigned: issueSigned,
  thumbprintOf: thumbprintOf,
  // THE CLUSTER'S BUILD AND READ (2026-09-14, #46), for a module that keeps
  // something in a scope's row which one node must make for all of them —
  // `scep/scep_ra.ts`'s RA certificate. `refreshScope()` lands this process's
  // queued writes of the row and takes what the store holds.
  oneBuildInTheCluster: oneBuildInTheCluster,
  isBusyRefusal: isBusyRefusal,
  setBuildWaitMs: setBuildWaitMs,
  /**
   * Lands this process's queued writes of a scope's row and takes what the
   * store holds, where the store arbitrates.
   *
   * @param scopeId - the scope
   * @returns a promise of the keystore's adoption answer, or of null where
   *   the store does not arbitrate
   */
  refreshScope: function (scopeId) {
    log.debug("Entering refreshScope().");
    log.debug("Leaving refreshScope().");
    return coordinatesPkiBuilds()
      ? keystore.refreshPki(String(scopeId))
      : Promise.resolve(null);
  },
  report: report
};

// DECLARED AT REQUIRE TIME (cluster/CLAUDE.md). The Root, the Intermediates
// and the Issuing CAs are built once for the cluster — one build of a scope at
// a time across nodes, the store read before and after the claim, a tier first
// writer wins in the merge — and a row another node wrote is adopted and
// reconciled with the listener (`keystore.applyStoredChange()`,
// `request_pool.js`'s `hierarchyArrived()`).
capabilities.provide('pki.agreement');
