// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: mode.js
//
// ---------------------------------------------------------------------------
// WHAT THIS SERVICE IS: A MOCK, OR AN IDENTITY PROVIDER.
//
// **THE ONE PLACE EITHER ANSWER IS GIVEN.** Every surface that used to decide
// for itself whether a credential was required asks here instead, and the three
// settings that used to decide separately — `admin.authRequired`,
// `scim.authRequired`, `spiffe.authRequired` — are gone. They were not "partial
// security"; they were one question with four answers, and a deployment that
// required a credential at SCIM and not at the console was unsecured with a
// longer configuration file.
//
// ---------------------------------------------------------------------------
// THE TWO MODES, AND WHAT ACTUALLY DIFFERS.
//
// **`development` IS EVERY RELEASE OF THIS SERVICE BEFORE 2026-09-06** and is
// the default, so an unedited process behaves exactly as it always did. That is
// not a legacy compatibility shim — it is the mode that makes this thing
// USEFUL: a client is exercised by a server that says yes, and a test suite
// that had to provision a credential for every one of seventeen protocol
// families before it could assert anything about a protocol would spend its
// life on setup.
//
// **`product` runs THE SAME PROTOCOL IMPLEMENTATIONS with the permissiveness
// taken out.** Not a different code path per protocol, and that distinction is
// the whole architecture: what changes is the answer to a handful of policy
// questions, all of them asked here. If a future change adds a behaviour that
// exists in one mode and not the other, it belongs behind a predicate in this
// file rather than behind an `if` at the call site — otherwise "what does
// product mode do" becomes a question you answer by reading the whole service.
//
// ---------------------------------------------------------------------------
// THE FOUR THINGS PRODUCT MODE REQUIRES, which are the four rcbj named.
//
//   1. REAL AUTHENTICATION. A presented password is verified against the hashed
//      `userPassword` on the person's directory entry, at every door that takes
//      one: the sign-in screen, an LDAP bind, a WS-Security UsernameToken, SCIM
//      Basic. `common/credentials.ts` performs it; this file decides whether it
//      is asked.
//   2. EVERY REFERENCED OBJECT EXISTS ALREADY. Nothing is created because it
//      was named — not a user, not an application, not a service principal, not
//      an authorization server. An unknown name is a refusal, which is what
//      makes the register a statement about the deployment rather than a log of
//      what has been tried.
//   3. EVERY OAUTH 2.0 / OIDC APPLICATION THAT DECLARED A CONFIDENTIAL METHOD
//      AUTHENTICATES WITH IT — and a PUBLIC client is allowed (2026-09-17).
//      It said *there are no public clients in product mode* until then, which
//      made this service unable to exercise the single commonest kind of OAuth
//      client there is: a browser or native application that cannot keep a
//      secret. What replaced the refusal is the compliance the specifications
//      ask for instead of a secret — product mode now ENFORCES THE OAUTH 2.0
//      SECURITY BCP (RFC 9700), so a public client is held to PKCE with S256,
//      exact redirect-URI matching, a transaction-specific challenge, refresh
//      tokens that rotate, and no response type that issues a token from the
//      authorization endpoint. A public client may use the authorization code
//      and refresh grants and NOT the client credentials or resource owner
//      password grants, which the specifications define for confidential
//      clients (RFC 6749 section 4.4) and deprecate outright (RFC 9700
//      section 2.4).
//   4. `/admin-api` IS GATED. It was ungated in development on purpose — it
//      is what the tests drive and the way back in when nobody holds a role —
//      and that is a total authentication bypass which cannot survive into a
//      product. Since 2026-09-09 an OAuth 2.0 access token is required in BOTH
//      modes (`adminApi.authRequired`, on by default); what this file decides
//      is whether that setting may be turned OFF — in development it may, and
//      the API is then open; in product it is ignored and the token is
//      required (#446). See `opensManagementApi()`.
//
// ---------------------------------------------------------------------------
// IT IS PER TRUST REALM, and that is worth stating because it is unusual.
//
// `global.mode` is an ordinary RUNTIME row, so a realm may carry one of its
// own — and it is NOT `realmRuntime`, which `config.js` argues at the row:
// nothing about the mode is a property of a listener, so one process can serve
// a development realm and a product realm at once. A client can then be
// exercised against both without a second service — which is the same
// argument that made RFC 9700 mode a realm rather than a second instance.
//
// **WHAT IS NOT PER REALM IS ISOLATION**, and the two must not be confused. A
// trust realm is fully isolated from every other in BOTH modes; the mode says
// how hard the doors are, not whose doors they are.
//
// ---------------------------------------------------------------------------
// A LIBRARY (rule 3). It registers no route, so its position in the require
// order is not a position. It requires only `config`, which requires only two
// leaves here, and `error_codes`, which requires nothing (since #104, for the
// code of an ignored value), so it is a LEAF and must stay one: everything
// above it may require it and it may never require any of them back. Every
// predicate takes no argument and reads the AMBIENT realm, exactly as
// `config.value()` does.
// ---------------------------------------------------------------------------

const config = require('./config');
// A leaf that requires nothing here, for the code of an ignored value.
const errorCodes = require('./error_codes');

// This module's own logger rather than the shared one in helpers.js, which
// requires this module: a require back would close a cycle. So the level is
// read the way the crypto_impl modules read theirs: STS_LOG_LEVEL, then
// CONFIG_FILE's logLevel, then info.
let logLevelProblem = null;
const log = require('bunyan').createLogger({
  name: 'sts-mode',
  level: (function () {
    if (process.env.STS_LOG_LEVEL) {
      return process.env.STS_LOG_LEVEL;
    }
    try {
      return require(process.env.CONFIG_FILE).logLevel || 'info';
    } catch (e) {
      logLevelProblem = e;
      return 'info';
    }
  })()
});
if (logLevelProblem) {
  log.debug('No log level from CONFIG_FILE, so info: ' +
            logLevelProblem.message);
}

/**
 * The value of `global.mode` for development mode: `development`.
 */
const DEVELOPMENT = 'development';
/**
 * The value of `global.mode` for product mode: `product`.
 */
const PRODUCT = 'product';

// The mode of the realm this request is in. Read through `config.value()` and
// never cached, because it is runtime-settable and per realm — a cached answer
// would be the mode of whichever realm happened to ask first.
/**
 * Reads the ambient realm's mode, never cached, since it is runtime-settable
 * and per realm.
 *
 * @returns `product` or `development`; anything else reads as `development`
 */
function current() {
  log.debug("Entering current().");
  const value = String(config.value('global.mode') || DEVELOPMENT);
  log.debug("Leaving current().");
  return value === PRODUCT ? PRODUCT : DEVELOPMENT;
}

/**
 * Tells whether the ambient realm is in product mode. A call site asks a named
 * predicate instead.
 *
 * @returns true in product mode
 */
function isProduct() {
  log.debug("Entering isProduct().");
  log.debug("Leaving isProduct().");
  return current() === PRODUCT;
}

/**
 * Tells whether the ambient realm is in development mode.
 *
 * @returns true in development mode
 */
function isDevelopment() {
  log.debug("Entering isDevelopment().");
  log.debug("Leaving isDevelopment().");
  return current() === DEVELOPMENT;
}

// ---------------------------------------------------------------------------
// THE PREDICATES. One per policy question, named for the QUESTION and not for
// the mode, so that a call site reads as what it is checking rather than as
// which mode it is in — `if (mode.verifiesCredentials())` says why the branch
// exists where `if (mode.isProduct())` says only when.
//
// They are all `isProduct()` today and that is not a reason to collapse them.
// The moment one of them wants a setting of its own, or a third mode arrives,
// the call sites do not move.
// ---------------------------------------------------------------------------

// Is a presented password actually checked? Development checks none, in any
// protocol — the one exception being Kerberos, which cannot be permissive that
// way because the password IS the key, and whose permissiveness therefore lives
// in the KDC's account policy instead. See kerberos/CLAUDE.md.
/**
 * Tells whether a presented password is actually checked, in any protocol.
 * Kerberos checks the key in both modes.
 *
 * @returns true in product mode
 */
function verifiesCredentials() {
  log.debug("Entering verifiesCredentials().");
  log.debug("Leaving verifiesCredentials().");
  return isProduct();
}

// May a SPIFFE Workload API caller's OWN claims about itself be matched as
// selectors (`spiffe.acceptAssertedSelectors`, the `x-sts-workload-selector`
// header)? (#40, 2026-09-21.) Development says yes when that setting is on:
// it is how a client's "these selectors matched" path is exercised without a
// real attestor. Product says no whatever the setting says — a selector the
// caller wrote is a claim nothing checked, and a registration entry written
// for `unix:uid:0` must not be had by typing it into a header.
/**
 * Tells whether a SPIFFE Workload API caller's own asserted selectors may be
 * matched (`spiffe.acceptAssertedSelectors`).
 *
 * @returns true in development mode
 */
function believesAssertedSelectors() {
  log.debug("Entering believesAssertedSelectors().");
  log.debug("Leaving believesAssertedSelectors().");
  return !isProduct();
}

// Must the SPIFFE Workload API's Unix socket be ATTESTED to be served at all?
// (#40, 2026-09-21.) Product says yes: without the native module that reads a
// caller's credentials, every process that can reach the socket would get
// whatever the transport selectors match, so the socket is not served.
// Development serves it and says, on GET /spiffe, that nothing is attested.
/**
 * Tells whether the SPIFFE Workload API's Unix socket must be attested to be
 * served at all.
 *
 * @returns true in product mode
 */
function requiresWorkloadAttestation() {
  log.debug("Entering requiresWorkloadAttestation().");
  log.debug("Leaving requiresWorkloadAttestation().");
  return isProduct();
}

// May the SPIFFE Workload API be served over TCP to callers nothing attests
// (#166, 2026-09-23)? The Workload Endpoint specification section 3: "TCP
// transport MUST NOT be used unless the underlying network allows the
// Workload Endpoint server to strongly authenticate the workload based on
// source IP address". A TCP connection has no peer process to ask, so the
// source address is the only identity it can carry, and whether the network
// guarantees it is something this service cannot observe. Development says
// yes: the port is how a client in another container reaches it, and GET
// /spiffe says nothing on it is attested. Product says no — the port is not
// bound (STS-SPIFFE-0120) — unless the operator DECLARES the section 3
// condition with `spiffe.workloadTcpSourceAuthenticated`, and then only on a
// named address, never the wildcard (STS-SPIFFE-0121).
// `spiffe/spiffe_auth.ts`'s `workloadTcpPosture()` asks it.
/**
 * Tells whether the SPIFFE Workload API may be served over TCP to callers
 * nothing attests; product binds it only where
 * `spiffe.workloadTcpSourceAuthenticated` declares the network authenticates
 * source addresses.
 *
 * @returns true in development mode
 */
function servesUnattestedWorkloadTcp() {
  log.debug("Entering servesUnattestedWorkloadTcp().");
  log.debug("Leaving servesUnattestedWorkloadTcp().");
  return !isProduct();
}

// May a SPIFFE registration entry select its workload on NOTHING THAT
// IDENTIFIES ONE (#166, 2026-09-23) — no selector at all, or only the
// `transport:` and `endpoint:` a caller reached? Such an entry matches every
// caller of a transport, which is the unattested identity #40 closed for the
// socket, arriving through the registry instead. Development says yes: it is
// how a client reaches an SVID with no attestor, and what an invented entry
// carries. Product says no: it is refused at every door that creates or
// updates an entry (STS-SPIFFE-0122) — as SPIRE refuses an entry with an
// empty selector list — and one already in the registry (written while the
// realm was in development) answers nobody (STS-SPIFFE-0123).
// `spiffe/spiffe_registry.ts` asks it.
/**
 * Tells whether a SPIFFE registration entry may select its workload on nothing
 * that identifies one: no selector, or only `transport:` and `endpoint:`.
 *
 * @returns true in development mode
 */
function registersUnidentifyingEntries() {
  log.debug("Entering registersUnidentifyingEntries().");
  log.debug("Leaving registersUnidentifyingEntries().");
  return !isProduct();
}

// May `spiffe.attestWorkloads` OFF answer a Workload API caller with entries
// its selectors do not match (#104, 2026-09-23)? Development says yes: off is
// the answer this service gave before selectors decided anything, and a
// client's "I was handed every identity" path is exercised with it. Product
// says no whatever the setting says — every caller would be handed every
// registration entry, which makes #40's attestation meaningless — so the
// Workload API narrows on selectors there always.
/**
 * Tells whether `spiffe.attestWorkloads` off may answer a Workload API caller
 * with entries its selectors do not match.
 *
 * @returns true in development mode
 */
function servesUnattestedEntries() {
  log.debug("Entering servesUnattestedEntries().");
  log.debug("Leaving servesUnattestedEntries().");
  return !isProduct();
}

// May the OpenID4VP Verifier accept a credential of THIS realm that carries
// no status reference, or an `ldp_vc` whose presentation withheld its
// `credentialStatus` (#165, 2026-09-23)? `oid4vp.requireStatusReference`
// `off` is the setting that says so, and only development honours it: a
// credential with no reference is one that can never be shown to have been
// revoked, and for a credential this realm issued — every one of which
// carries a reference — its absence means the holder hid it. Product reads
// `off` as the default, `all` (`valueInForce()`, logged once, STS-CORE-0106),
// and refuses to write it (the `onlyWhile` marker, STS-CORE-0103).
// `own-only`, which relaxes the rule for FOREIGN credentials alone, is allowed
// in both modes, with the warning its description carries.
/**
 * Tells whether the OpenID4VP Verifier may accept a credential of this realm
 * that carries no status reference (`oid4vp.requireStatusReference` off).
 *
 * @returns true in development mode
 */
function acceptsCredentialsWithoutStatus() {
  log.debug("Entering acceptsCredentialsWithoutStatus().");
  log.debug("Leaving acceptsCredentialsWithoutStatus().");
  return !isProduct();
}

// May a caller on the SPIRE Server API's Unix socket be the `local` entity
// with nothing verified but the socket's existence (#104, 2026-09-23)?
// `spiffe.trustLocalSocket` (on by default) is SPIRE's own model — the local
// caller is trusted and the socket's filesystem permissions are the boundary.
// Development trusts the socket as it always did. Product VERIFIES the
// boundary instead of assuming it: the socket must have been made 0600 and
// must sit in a directory other users cannot reach, and the peer's kernel uid
// (SO_PEERCRED, `spiffe/spiffe_peer.ts`) must be this service's own. A caller
// failing either is not `local`, and needs an administrator's X509-SVID on
// the TCP port like anybody else. `spiffe/spiffe_auth.ts` asks it.
/**
 * Tells whether a caller on the SPIRE Server API's Unix socket is the `local`
 * entity with nothing verified but the socket's existence; product verifies the
 * socket's permissions and the peer's uid.
 *
 * @returns true in development mode
 */
function trustsUnverifiedLocalSocket() {
  log.debug("Entering trustsUnverifiedLocalSocket().");
  log.debug("Leaving trustsUnverifiedLocalSocket().");
  return !isProduct();
}

// May a DELIBERATE DEFECT make a response wrong (#104, 2026-09-23)? Three
// settings exist to spoil something on purpose, so that a client's handling of
// a wrong answer can be exercised against a server that is otherwise right:
// `oauth2.breakIdTokenNonce` (a wrong nonce in every ID Token),
// `ssf.breakSetSignature` (one character of every SET's signature changed) and
// `ssf.legacySubClaim` (the `sub` claim RFC 8417 discourages, beside
// `sub_id`). Development honours them. Product does not: each is IGNORED
// where it is read — the mode can be flipped at runtime, so the read is the
// guard — said once per process (STS-CORE-0106, `valueInForce()` below), and
// refused on write (the `onlyWhile` marker, STS-CORE-0103).
//
// TWO MORE SINCE #181 (2026-09-23), each already called a deliberate defect
// by its own description: `risc.googleSubjectType`, which writes the
// `subject_type` member RISC 1.0 section 3.1 says new services MUST NOT use,
// and `krb5.clockOffset`, which moves the KDC's clock so that a skew failure
// can be produced on purpose. A product KDC's clock is the machine's.
/**
 * Tells whether a setting that spoils a response on purpose (a wrong nonce, a
 * broken SET signature, a discouraged claim, a moved KDC clock) is honoured.
 *
 * @returns true in development mode
 */
function spoilsOnPurpose() {
  log.debug("Entering spoilsOnPurpose().");
  log.debug("Leaving spoilsOnPurpose().");
  return !isProduct();
}

// May a BROKEN ALGORITHM be used (#181, 2026-09-23)? Two are offered here
// because deployed peers still demand them and a client library is entitled
// to be tested against one: SHA-1 in a signature, and RSAES-PKCS1-v1_5 key
// transport, which Bleichenbacher's adaptive chosen-ciphertext attack is
// against — XML Encryption 1.1 section 5.1 lists it with no requirement
// level and a security note, and section 6.1.2 recommends RSA-OAEP instead.
// Development uses them where a setting says to. Product never does:
//
//   * `saml.signatureAlgorithm` `rsa-sha1` — what this service SIGNS XML with;
//   * `saml2.keyTransportAlgorithm` `rsa-1_5` — how it wraps a content key,
//     and the same value on an application's `saml2KeyTransportAlgorithm`;
//   * `saml.allowSha1Signatures` on — accepting SHA-1 in a signature it
//     VERIFIES, on every XML path (SAML, WS-Trust, WS-Federation, RFC 7522);
//   * `pki.signatureAlgorithm` `sha1-rsa` / `sha1-ecdsa` — a certificate
//     authority signing with SHA-1, and a build form naming either;
//   * an XML element encrypted TO this service with `rsa-1_5` — the unwrap
//     that is the decryption oracle — which no setting governs.
//
// Each value is IGNORED where it is read (STS-CORE-0106) and refused on
// write (STS-CORE-0103); the stronger values of each setting stay allowed.
// JOSE's `RSA1_5` is refused in both modes already (`common/crypto.js`).
//
// AND RIPEMD-160 SINCE #2584 (2026-12-10), which no setting turns on: an XML
// SignatureMethod or DigestMethod in it is accepted in development and
// refused in product (STS-KEYS-0275), unless the operator names it in
// `saml.acceptedSignatureAlgorithms` or `saml.acceptedDigestAlgorithms`
// (`signature_policy.ts`'s `refusesWeak()`). SHA-224 and SHA3-224 joined it
// with #3037 (2026-12-19, ASVS 5.0.0 11.4.3): their 112 bits of collision
// resistance are under the 256-bit hash a signature is owed. And #3070 the
// same day: a TLS client certificate chain with a signature over either is
// treated as unverified in product (`tls/tls_server.js`,
// `demoteWeakHashChain()`; STS-TLS-0104), and such an X509-SVID refused
// (STS-SPIFFE-0160). No list admits one there.
//
// AND THREE MORE SINCE #202 (2026-09-24), which no setting governs: a JWS
// verified with an RSA key under 2048 bits or an HMAC key shorter than its
// hash output — RFC 7518 sections 3.3 and 3.2 say MUST — and an XML ECDSA
// signature on a curve weaker than P-256 are refused in product and
// accepted in development (`crypto.js`'s rsaKeyProblem(), hmacKeyProblem()
// and xmlEcdsaCurveProblem(); REQUIREMENTS `jose-key-sizes` and
// `xml-ecdsa-curves`).
//
// TWO MORE SINCE #182 (2026-09-23):
//
//   * `scim.digestMd5` on — MD5 in SCIM's HTTP Digest. RFC 7616 section 3.3
//     keeps MD5 for backward compatibility only, and it is collision-broken.
//     Product offers no Digest at all (`scim/scim_auth.ts`, STS-SCIM-0056),
//     so the value is moot there; it is marked so that it cannot be stored
//     meaning something it does not do, and its default is now OFF in
//     development too.
//   * the `23` (rc4-hmac) in `krb5.enctypes`, beside the RFC 8429 and RFC
//     6649 numbers the codec does not implement (1, 2, 3, 16, 24), which the
//     marker names for the day it does. RFC 8429 deprecates RC4-HMAC: its
//     key is the unsalted NT hash, and RC4 is broken. The marker is on the
//     ELEMENT, not the list (`allowsValue()` below), because the default
//     keeps `23` so a development KDC exercises an RC4 client out of the box:
//     a product KDC reads the list without it, derives and stores no RC4 key,
//     opens nothing sealed under one, and answers a request that offers
//     nothing else KDC_ERR_ETYPE_NOSUPP (`kerberos/krb5_principals.js`).
/**
 * Tells whether a broken algorithm may be used where a setting asks: SHA-1
 * signatures, RSA PKCS#1 v1.5 key transport, MD5 in HTTP Digest, rc4-hmac, and
 * undersized JOSE keys and weak XML ECDSA curves; and whether a weak signature
 * row no list names (RIPEMD-160, SHA-224, SHA3-224) is accepted (#2584,
 * #3037), and a TLS client certificate chain signed over SHA-224 or SHA3-224
 * verified (#3070).
 *
 * @returns true in development mode
 */
function usesBrokenAlgorithms() {
  log.debug("Entering usesBrokenAlgorithms().");
  log.debug("Leaving usesBrokenAlgorithms().");
  return !isProduct();
}

// Are this service's cookies `__Host-` / `__Secure-` on the wire (#1441, ASVS
// 5.0.0 3.3.1)? `common/cookie_wire.ts` asks. Development keeps the plain names
// a person reads in a browser's tools and a test reads out of a jar.
/**
 * Tells whether cookies carry a `__Host-` or `__Secure-` prefix over TLS.
 *
 * @returns true in product mode
 */
function prefixesCookies() {
  log.debug("Entering prefixesCookies().");
  log.debug("Leaving prefixesCookies().");
  return isProduct();
}

// May the main port run in cleartext (#1457, ASVS 5.0.0 12.2.1)?
/**
 * Answers why this process must not start, where product mode has the main
 * port in cleartext.
 *
 * @param useHttps - whether the main port is HTTPS
 * @returns the reason, or '' where it may start
 */
function cleartextStartupProblem(useHttps) {
  log.debug("Entering cleartextStartupProblem().");
  log.debug("Leaving cleartextStartupProblem().");
  return isProduct() && !useHttps
    ? 'global.https is off, and product mode serves its main port over TLS ' +
      'only (ASVS 5.0.0 12.2.1). Unset STS_HTTPS, or use development mode.'
    : '';
}

// May a client that declares no grant types use any grant (#1453, ASVS 5.0.0
// 10.4.4)? RFC 7591 section 2 makes authorization_code the default.
/**
 * Tells whether a client with no grant list is limited to the code flow.
 *
 * @returns true in product mode where an operator turned the
 *   authn.allowOptionalAttestedHardware default off
 */
function narrowsUndeclaredGrants() {
  log.debug("Entering narrowsUndeclaredGrants().");
  log.debug("Leaving narrowsUndeclaredGrants().");
  return isProduct() && config.value('oauth2.allowUndeclaredGrants') !== true;
}

// Does an EMPTY `oauthResponseMode` list stand for the modes the client's
// response types derive (ASVS 5.0.0 10.4.12; rcbj, 2026-11-30: "Derive at
// request time")? Product says yes, unless the realm's
// `oauth2.emptyResponseModesMeanAny` restores "empty means any" for a
// deployment that needs it; development says no — a client is exercised in
// every mode there. `oauth2.ts`'s vetAuthorizationRequest() asks it, and the
// console's OAuth block says which answer applies.
/**
 * Tells whether a client listing no response modes is held to the ones its
 * response types derive.
 *
 * @returns true in product mode where an operator turned the
 *   authn.allowOptionalAttestedHardware default off
 */
function derivesEmptyResponseModes() {
  log.debug("Entering derivesEmptyResponseModes().");
  log.debug("Leaving derivesEmptyResponseModes().");
  return isProduct() &&
    config.value('oauth2.emptyResponseModesMeanAny') !== true;
}

// Does SCEP answer here (#1455, ASVS 5.0.0 11.3.1)? RFC 8894 needs ciphers
// product otherwise refuses.
/**
 * Tells whether SCEP may answer in the ambient realm.
 *
 * @returns true in development, and in product where an operator opted in
 */
function answersScep() {
  log.debug("Entering answersScep().");
  log.debug("Leaving answersScep().");
  return !isProduct() || config.value('scep.allowInProduct') === true;
}

// Does ending a session revoke the access tokens issued on it (#1449, ASVS
// 5.0.0 7.4.1)? Development leaves them, so a client can be exercised against
// a token that outlives its session.
/**
 * Tells whether a sign-out revokes the access tokens issued on the session.
 *
 * @returns true in product mode
 */
function revokesAccessTokensAtSignOut() {
  log.debug("Entering revokesAccessTokensAtSignOut().");
  log.debug("Leaving revokesAccessTokensAtSignOut().");
  return isProduct();
}

// Is a default-named bootstrap administrator replaced by a generated name
// (#1447, ASVS 5.0.0 6.3.2)? `common/bootstrap_name.ts` asks.
/**
 * Tells whether a default bootstrap name gives way to a generated one.
 *
 * @returns true in product mode where an operator turned the
 *   authn.allowOptionalAttestedHardware default off
 */
function generatesBootstrapName() {
  log.debug("Entering generatesBootstrapName().");
  log.debug("Leaving generatesBootstrapName().");
  return isProduct() && config.value('admin.allowDefaultUsername') !== true;
}

// Is a sign-in step tied to the browser that first asks about it (#1454, ASVS
// 5.0.0 14.2.1)? `authn/authn_api.ts` asks.
/**
 * Tells whether a sign-in step answers only one browser.
 *
 * @returns true in product mode
 */
function bindsSignInSteps() {
  log.debug("Entering bindsSignInSteps().");
  log.debug("Leaving bindsSignInSteps().");
  return isProduct();
}

// Does an act two-person approval holds wait for a second administrator
// (#3670, rcbj 2026-12-30)? Development runs every such act on one
// administrator's word, with an audit row saying nobody approved it, so a
// suite or a person trying the service alone is never left waiting; product
// holds it while `admin.dualControl` is on. `admin-core/dual_control.ts` and
// the directory's two doors (`ldap/ldap_server.js`) ask.
/**
 * Tells whether an act two-person approval holds waits for a second
 * administrator.
 *
 * @returns true in product mode
 */
function asksSecondAdministrator() {
  log.debug("Entering asksSecondAdministrator().");
  log.debug("Leaving asksSecondAdministrator().");
  return isProduct();
}

// May a disallowed hash be used where a protocol still calls for one (#1469,
// ASVS 5.0.0 11.4.1)? The capability stays, behind a setting, for compatibility.
/**
 * Tells whether SHA-1 and MD5 may be used in OAEP, PKINIT and S4U2Self.
 *
 * @returns true in development, and in product where an operator opted in
 */
function allowsLegacyHashes() {
  log.debug("Entering allowsLegacyHashes().");
  log.debug("Leaving allowsLegacyHashes().");
  return !isProduct() || config.value('crypto.allowLegacyHashes') === true;
}

// Are sign-in step ids kept out of what a server is sent (#1454, ASVS 5.0.0
// 14.2.1)? `common/step_address.ts` and the sign-in pages ask.
/**
 * Tells whether a sign-in step's id travels in the fragment and a header.
 *
 * @returns true in product mode
 */
function hidesStepIds() {
  log.debug("Entering hidesStepIds().");
  log.debug("Leaving hidesStepIds().");
  return isProduct();
}

// Does a credential with no scope need a console role at SCIM and Shared
// Signals (#1473, ASVS 5.0.0 8.2.1, 8.2.2)?
/**
 * Tells whether a person with no scope needs a role at SCIM and SSF.
 *
 * @returns true in product mode where an operator turned the
 *   authn.allowOptionalAttestedHardware default off
 */
function restrictsUnscopedPeople() {
  log.debug("Entering restrictsUnscopedPeople().");
  log.debug("Leaving restrictsUnscopedPeople().");
  return isProduct() && config.value('security.allowUnscopedPeople') !== true;
}

// Is a second factor required of everybody (#1490, ASVS 5.0.0 6.3.3)?
/**
 * Tells whether everybody needs a second factor, whatever the policy says.
 *
 * @returns true in product mode where an operator turned the
 *   authn.allowOptionalAttestedHardware default off
 */
function requiresSecondFactorOfEveryone() {
  log.debug("Entering requiresSecondFactorOfEveryone().");
  log.debug("Leaving requiresSecondFactorOfEveryone().");
  return isProduct() && config.value('authn.allowOptionalSecondFactor') !== true;
}

// Is a phishing-resistant hardware factor required of a browser sign-in
// (#2547, ASVS 5.0.0 6.3.3 Level 3)? The stored policy is unchanged. Product
// asks only where an operator turned authn.allowOptionalAttestedHardware
// off: it is on by default since rcbj's decision of 2026-12-09 (#2573), so
// every second factor accepted before #2547 still is.
/**
 * Tells whether a browser sign-in needs a phishing-resistant hardware
 * factor the person acts on, whatever the stored policy says.
 *
 * @returns true in product mode where an operator turned the
 *   authn.allowOptionalAttestedHardware default off
 */
function requiresAttestedHardwareOfEveryone() {
  log.debug("Entering requiresAttestedHardwareOfEveryone().");
  log.debug("Leaving requiresAttestedHardwareOfEveryone().");
  return isProduct() &&
    config.value('authn.allowOptionalAttestedHardware') !== true;
}

// Must an administrator state how a person was verified before clearing their
// second factor (#1504, ASVS 5.0.0 6.4.4)?
/**
 * @returns true when clearing a factor needs a stated proof of identity
 */
function requiresEvidenceToClearFactor() {
  log.debug("Entering requiresEvidenceToClearFactor().");
  log.debug("Leaving requiresEvidenceToClearFactor().");
  return isProduct();
}

/**
 * @returns true when a repeated token parameter is refused
 */
function refusesRepeatedTokenParameters() {
  log.debug("Entering refusesRepeatedTokenParameters().");
  log.debug("Leaving refusesRepeatedTokenParameters().");
  return isProduct();
}

// Is a SAML, WS-Federation or federation parameter given more than once — in
// the query, in the body, or in both — refused (#3041, ASVS 5.0.0 15.3.7)?
// Development merges them, the body winning; `common/protocol_repeats.ts`.
/**
 * @returns true when a repeated protocol parameter is refused
 */
function refusesRepeatedProtocolParameters() {
  log.debug("Entering refusesRepeatedProtocolParameters().");
  log.debug("Leaving refusesRepeatedProtocolParameters().");
  return isProduct();
}

/**
 * @returns true when forwarded addresses need a list of trusted proxies
 */
function requiresTrustedProxyRanges() {
  log.debug("Entering requiresTrustedProxyRanges().");
  log.debug("Leaving requiresTrustedProxyRanges().");
  return isProduct();
}

/**
 * @returns true when an internal error's text is kept from the caller
 */
function hidesFailureDetail() {
  log.debug("Entering hidesFailureDetail().");
  log.debug("Leaving hidesFailureDetail().");
  return isProduct();
}

/**
 * @returns true when a partner's Logout Token must carry logout+jwt
 */
function requiresTypedLogoutToken() {
  log.debug("Entering requiresTypedLogoutToken().");
  log.debug("Leaving requiresTypedLogoutToken().");
  return isProduct() &&
    config.value('federation.allowUntypedLogoutToken') !== true;
}

// Does this service show its exact build — the version, build number, build
// instant and commit — where someone other than an administrator reads it
// (#2142, ASVS 5.0.0 13.4.6)? Development answers yes, so a bug report from
// any page names its build; product answers no, so an anonymous caller or a
// partner learns nothing that narrows down which defects this build carries.
// `security.publishBuildInfo` forces either answer. The console and
// /admin-api never ask: an administrator always sees the build.
/**
 * Tells whether the exact build is shown beyond administrators: on the page
 * footer and shells, in the sign-in, portal and reports APIs and their
 * documents, and in the outbound User-Agent.
 *
 * @returns true in development mode, false in product mode, unless
 *   `security.publishBuildInfo` is `on` or `off`
 */
function publishesBuildDetail() {
  log.debug("Entering publishesBuildDetail().");
  const forced = String(config.value('security.publishBuildInfo') || 'auto');
  if (forced === 'on' || forced === 'off') {
    log.debug("Leaving publishesBuildDetail(). Forced " + forced + ".");
    return forced === 'on';
  }
  log.debug("Leaving publishesBuildDetail().");
  return !isProduct();
}

/**
 * @returns true when request logs leave out credentials and bodies
 */
function redactsRequestLog() {
  log.debug("Entering redactsRequestLog().");
  log.debug("Leaving redactsRequestLog().");
  return isProduct();
}

/**
 * @returns true when a default database password stops the service
 */
function refusesDefaultDatabasePassword() {
  log.debug("Entering refusesDefaultDatabasePassword().");
  log.debug("Leaving refusesDefaultDatabasePassword().");
  return isProduct() &&
    config.value('persistence.allowDefaultDatabasePassword') !== true;
}

/**
 * @returns true when a PSKC seed file carrying its secrets in plaintext is
 *   refused (#1955 P4), unless pskc.allowPlaintextImport is on
 */
function refusesPlaintextSeedFiles() {
  log.debug("Entering refusesPlaintextSeedFiles().");
  log.debug("Leaving refusesPlaintextSeedFiles().");
  return isProduct() && config.value('pskc.allowPlaintextImport') !== true;
}

/**
 * @returns true when a YubiKey CSV carrying its AES keys in plaintext is
 *   refused (#1955 P5), unless yubiotp.allowPlaintextImport is on
 */
function refusesPlaintextYubiCsv() {
  log.debug("Entering refusesPlaintextYubiCsv().");
  log.debug("Leaving refusesPlaintextYubiCsv().");
  return isProduct() &&
    config.value('yubiotp.allowPlaintextImport') !== true;
}

/**
 * @returns true when the key-encryption keys and the database passwords must
 *   come from a secret store or a key management service, not from a file on
 *   the host or the connection string (ASVS 5.0.0 13.3.1)
 */
function requiresSecretStore() {
  log.debug("Entering requiresSecretStore().");
  log.debug("Leaving requiresSecretStore().");
  return isProduct() &&
    config.value('secrets.allowLocalSecrets') !== true;
}

/**
 * @returns true when a syslog destination must use tls
 */
function refusesPlainSyslog() {
  log.debug("Entering refusesPlainSyslog().");
  log.debug("Leaving refusesPlainSyslog().");
  return isProduct() &&
    config.value('audit.allowPlainSyslog') !== true;
}

/**
 * @returns true when ES256K is used only if keys.signingAlgorithms lists it
 */
function omitsUnapprovedSigningCurves() {
  log.debug("Entering omitsUnapprovedSigningCurves().");
  log.debug("Leaving omitsUnapprovedSigningCurves().");
  return isProduct();
}

// THE LOCAL DATABASE IS AN AUDIT EXPORT TARGET (rcbj, 2026-12-09, #2572).
// While auditExport.localDatabase is on, the default, the log this service
// keeps in its own store counts as where the log goes, so a realm with no
// enabled destination is neither refused at start nor warned about: a
// default product install behaves as it did before #2403 and #2510. Off,
// both predicates below are exactly #2510's. Whether the store keeps the
// log across a restart is not asked here (rcbj: nothing changes from the
// original behaviour); the console and the setting say so instead.
/**
 * @returns true when the audit log this service keeps in its own store
 *   counts as an audit export target
 */
function countsLocalAuditDatabase() {
  log.debug("Entering countsLocalAuditDatabase().");
  log.debug("Leaving countsLocalAuditDatabase().");
  return config.value('auditExport.localDatabase') !== false;
}

/**
 * @returns true when a realm with no audit destination is warned about
 */
function warnsWithoutAuditDestination() {
  log.debug("Entering warnsWithoutAuditDestination().");
  log.debug("Leaving warnsWithoutAuditDestination().");
  return isProduct() && !countsLocalAuditDatabase();
}

/**
 * @returns true when a product realm with no audit export destination must
 *   not start (ASVS 5.0.0 16.4.3). Not while the local database counts as
 *   the target (auditExport.localDatabase, the default); otherwise the
 *   waiver is auditExport.allowNone.
 */
function requiresAuditDestination() {
  log.debug("Entering requiresAuditDestination().");
  log.debug("Leaving requiresAuditDestination().");
  return isProduct() && !countsLocalAuditDatabase() &&
    config.value('auditExport.allowNone') !== true;
}

/**
 * @returns true when an inbound assertion must name its audience
 */
function refusesAssertionWithoutAudience() {
  log.debug("Entering refusesAssertionWithoutAudience().");
  log.debug("Leaving refusesAssertionWithoutAudience().");
  return isProduct() &&
    config.value('federation.allowAssertionWithoutAudience') !== true;
}

/**
 * @returns true when a token whose sub no longer resolves is refused
 */
function refusesTokenForGoneSubject() {
  log.debug("Entering refusesTokenForGoneSubject().");
  log.debug("Leaving refusesTokenForGoneSubject().");
  return isProduct();
}

/**
 * Tells whether a token whose issuer says it did not verify its subject
 * (`sts_unverified_subject`) is refused at the doors that act for the person
 * it names: the account, management and report APIs, SCIM, Shared Signals,
 * grant management, the UMA protection API and OpenID4VCI issuance.
 *
 * @returns true in product mode
 */
function refusesUnverifiedSubjects() {
  log.debug("Entering refusesUnverifiedSubjects().");
  log.debug("Leaving refusesUnverifiedSubjects().");
  return isProduct();
}

/**
 * @returns the least scrypt parallelism a new password is hashed with
 */
function minScryptParallelism() {
  log.debug("Entering minScryptParallelism().");
  log.debug("Leaving minScryptParallelism().");
  return isProduct() ? 3 : 1;
}

// Must a malware scanner be reached over TLS (#1501, ASVS 5.0.0 12.3.1)?
/**
 * @returns true when a plain icap:// address may not be used
 */
function requiresTlsToMalwareScanner() {
  log.debug("Entering requiresTlsToMalwareScanner().");
  log.debug("Leaving requiresTlsToMalwareScanner().");
  return isProduct() && config.value('malwareScan.allowCleartext') !== true;
}

// Are new RSA keys made at 3072 bits where no setting says (#1491, ASVS 5.0.0
// 11.2.3)?
/**
 * The size of a new RSA key that no setting names.
 *
 * @returns 3072 in product mode, 2048 otherwise
 */
function defaultRsaBits() {
  log.debug("Entering defaultRsaBits().");
  log.debug("Leaving defaultRsaBits().");
  return isProduct() ? 3072 : 2048;
}

// Must every code-flow client use PKCE (#1495, ASVS 5.0.0 10.4.6)?
/**
 * Tells whether a confidential client must also use PKCE.
 *
 * @returns true in product mode where an operator turned the
 *   authn.allowOptionalAttestedHardware default off
 */
function requiresPkceOfEveryClient() {
  log.debug("Entering requiresPkceOfEveryClient().");
  log.debug("Leaving requiresPkceOfEveryClient().");
  return isProduct() &&
    config.value('oauth2.allowConfidentialWithoutPkce') !== true;
}

// May JWE use AES-CBC with HMAC (#1486, ASVS 5.0.0 11.3.2)?
/**
 * Tells whether JWE's CBC-HMAC content encryption is available.
 *
 * @returns true in development, and in product where an operator opted in
 */
function allowsCbcJwe() {
  log.debug("Entering allowsCbcJwe().");
  log.debug("Leaving allowsCbcJwe().");
  return !isProduct() || config.value('crypto.allowCbcJwe') === true;
}

// May a cryptographic operation run on an implementation no industry
// validation covers (#2617, ASVS 5.0.0 11.2.1)? TurboSHAKE128/256, the HPKE
// KDFs 0x0012 and 0x0013, run in `@noble/hashes`, because OpenSSL 3.5 has no
// TurboSHAKE. They are not broken — which is why this is not
// `usesBrokenAlgorithms()` — but nothing validated computes them, so product
// does not use them (`common/crypto.js`'s `hpkeKeySchedule()`,
// STS-KEYS-0281). No setting turns them on: no JWE alg this service offers
// names them, and an opt-in would be a door for nothing.
/**
 * Tells whether an operation may run on an unvalidated implementation.
 *
 * @returns true in development mode
 */
function usesUnvalidatedImplementations() {
  log.debug("Entering usesUnvalidatedImplementations().");
  log.debug("Leaving usesUnvalidatedImplementations().");
  return !isProduct();
}

// Is a file an administrator names held to `security.fileRoots` (#1481,
// ASVS 5.0.0 5.3.2)? `common/outbound_tls.ts` asks.
/**
 * Tells whether a named CA file is confined to the certificate directories.
 *
 * @returns true in product mode
 */
function confinesNamedFiles() {
  log.debug("Entering confinesNamedFiles().");
  log.debug("Leaving confinesNamedFiles().");
  return isProduct();
}

// How long past `exp` a GNAP user assertion is honoured (#1474, ASVS 5.0.0
// 9.2.1). RFC 9635 section 2.4 permits a grace and does not ask for one, so
// product takes none unless an operator set one.
/**
 * The grace on an expired GNAP user assertion, in seconds.
 *
 * @returns the setting, or 0 in product where nobody set it
 */
function expiredAssertionGraceS() {
  log.debug("Entering expiredAssertionGraceS().");
  const key = 'gnap.assertionMaxAgeS';
  const source = String(config.sourceOf(key));
  log.debug("Leaving expiredAssertionGraceS().");
  return isProduct() && /^default/.test(source)
    ? 0 : (Number(config.value(key)) || 0);
}

// May a request be allowed when no access decision could be made (#1450, ASVS
// 5.0.0 8.2.1)? `common/access_gate.ts` asks at each such fault.
/**
 * Tells whether a fault in the access gate allows the request.
 *
 * @returns true in development mode
 */
function failsOpenOnPolicyFault() {
  log.debug("Entering failsOpenOnPolicyFault().");
  log.debug("Leaving failsOpenOnPolicyFault().");
  return !isProduct();
}

// A listener certificate this service minted, as the data `report()` carries
// on its row (#1457, ASVS 5.0.0 12.2.2). It does not stop the service, so a new
// install stays self-contained; it must show.
function certificateWaivers() {
  log.debug("Entering certificateWaivers().");
  log.debug("Leaving certificateWaivers().");
  return config.value('tls.certificateFile') ? [] : [
    { requirement: 'public-certificate', section: 'ASVS 5.0.0 12.2.2',
      level: 'MUST', setting: 'tls.certificateFile' }];
}

// A product realm whose client that declares no scopes is given more than
// `openid` (#1589, ASVS 5.0.0 10.4.11 "only the scopes it requires"), as the
// data `report()` carries on the `declared-scopes` row: `legacy` is what an
// upgraded store keeps (postgres/upgrade-1.1.0.sql), and it must show until
// an operator has declared each client's scopes and moved the setting.
function undeclaredScopeWaivers() {
  log.debug("Entering undeclaredScopeWaivers().");
  const value = String(config.value('oauth2.undeclaredClientScopes') ||
                       'openid');
  log.debug("Leaving undeclaredScopeWaivers(). " + value);
  return value === 'openid' ? [] : [
    { requirement: 'least-scopes-by-default', section: 'ASVS 5.0.0 10.4.11',
      level: 'MUST', setting: 'oauth2.undeclaredClientScopes' }];
}

// S/MIME MAIL WITHOUT INTEGRITY PROTECTION (#2124, ASVS 5.0.0 11.3.3):
// `mail.smimeContentEncryption` `aes256-cbc` sends the CBC EnvelopedData a
// reader cannot tell was changed, for a recipient whose mail client cannot
// read AuthEnvelopedData. Carried on the `smime-authenticated-encryption`
// row as data, in product, so it shows until an operator moves the setting
// back. The value is the ambient realm's, as `report()` is.
function smimeCbcWaivers() {
  log.debug("Entering smimeCbcWaivers().");
  const value = String(config.value('mail.smimeContentEncryption') ||
                       'aes256-gcm');
  log.debug("Leaving smimeCbcWaivers(). " + value);
  return value !== 'aes256-cbc' ? [] : [
    { requirement: 'authenticated-mail-encryption',
      section: 'ASVS 5.0.0 11.3.3', level: 'MUST',
      setting: 'mail.smimeContentEncryption' }];
}

// THE AUDIT LOG NOT APPEND-ONLY HERE (#1616, ASVS 5.0.0 16.4.2): the
// database role this service connects as can change `sts_audit`, as the
// last probe of the table found (`persistence/audit_store.js`). Carried on
// the `audit-append-only` row; nothing where the log is not written there.
function auditAppendOnlyWaivers() {
  log.debug("Entering auditAppendOnlyWaivers().");
  let probe = null;
  try {
    const store = require('../persistence/audit_store');
    probe = store.active() ? store.lastProbe() : null;
  } catch (e) {
    log.debug("Caught in auditAppendOnlyWaivers(): " +
              ((e && e.message) || e));
    probe = null;
  }
  log.debug("Leaving auditAppendOnlyWaivers().");
  const out = probe && probe.present && probe.writable ? [
    { requirement: 'audit-append-only', section: 'ASVS 5.0.0 16.4.2',
      level: 'MUST', setting: 'persistence.databaseUrl' }] : [];
  // #2403: the functions without their thirty-day floor — a store that ran
  // an earlier copy of the upgrade script — and since #2585 without the
  // realm removal time the database records itself (the table, its trigger,
  // and the functions on the server's clock with `pg_temp` last). On
  // MariaDB the procedures' COMMENT is the marker (a body is the definer's
  // to read). `false` only: a driver that cannot say answers nothing.
  if (probe && probe.present && probe.functions && probe.floor === false) {
    out.push({ requirement: 'audit-retention-floor',
               section: 'ASVS 5.0.0 16.4.2', level: 'MUST',
               setting: 'persistence.databaseUrl' });
  }
  return out;
}

// NO AUDIT EXPORT DESTINATION (#2403, ASVS 5.0.0 16.4.3): carried on the
// `audit-export-destination` row as not met in a product realm whose audit
// export is off or has no enabled destination, while
// auditExport.localDatabase is off (#2572). The process is up only
// because auditExport.allowNone is on; otherwise it did not start (#2510).
// Lazily: `audit_export.ts` requires this file. A module that cannot answer
// reports nothing.
function auditExportWaivers() {
  log.debug("Entering auditExportWaivers().");
  let without = false;
  try {
    without = !!require('./audit_export').withoutDestination();
  } catch (e) {
    log.debug("Caught in auditExportWaivers(): " + ((e && e.message) || e));
    without = false;
  }
  log.debug("Leaving auditExportWaivers(). " + without);
  return without ? [
    { requirement: 'audit-export-destination', section: 'ASVS 5.0.0 16.4.3',
      level: 'SHOULD', setting: 'auditExport.enabled' }] : [];
}

// AN ACCESS TYPE STORED BEFORE A STRICTER WRITE RULE (#2220, ASVS 5.0.0
// 1.3.12): a definition whose JSON Schema uses a keyword outside the subset,
// or a `pattern` of the exponential shape, is still used as stored, and
// carried on the `access-type-schemas` row as data — one entry per type,
// naming the application and the attribute — so it shows in either mode
// until somebody rewrites it. The catalogue is the one requests read
// (`authorization_details.ts`'s `declaredTypes()`, kept per registry
// version), so this costs no scan of its own; at most fifty are listed.
function accessTypeSchemaWaivers() {
  log.debug("Entering accessTypeSchemaWaivers().");
  const out = [];
  try {
    const applications = require('./applications');
    const declared = require('../oauth-oidc/authorization_details')
      .declaredTypes() || {};
    Object.keys(declared).sort().forEach(function (type) {
      const one = declared[type] || {};
      if (out.length >= 50 || !one.source ||
          !applications.accessTypeWriteProblem(one.source)) {
        return;
      }
      out.push({ requirement: 'access-type-schema-subset',
                 section: 'ASVS 5.0.0 1.3.12', level: 'MUST',
                 setting: String(one.identifier) +
                          ': oauthAuthorizationDetailsType ' + type });
    });
  } catch (e) {
    log.debug("Caught in accessTypeSchemaWaivers(): " +
              ((e && e.message) || e));
  }
  log.debug("Leaving accessTypeSchemaWaivers(). " + out.length);
  return out;
}

// HSTS PRELOAD ASKED FOR AND WITHHELD (#2165, ASVS 5.0.0 3.7.4):
// `security.hstsPreload` on with `security.hstsIncludeSubDomains` off, so
// `common/cookie_wire.ts` sends the header without `preload` — the list
// accepts a host only when its header covers every subdomain. Carried on the
// `strict-transport-security` row, in product (which alone sends the header),
// naming the setting that has to change.
function hstsPreloadWaivers() {
  log.debug("Entering hstsPreloadWaivers().");
  const withheld = !!config.value('security.hstsPreload') &&
    !config.value('security.hstsIncludeSubDomains');
  log.debug("Leaving hstsPreloadWaivers(). " + withheld);
  return withheld ? [
    { requirement: 'hsts-preload', section: 'ASVS 5.0.0 3.7.4',
      level: 'SHOULD', setting: 'security.hstsIncludeSubDomains' }] : [];
}

// The switches that turn access decisions off in this process, as the data
// `report()` carries on the row they qualify: a product operator may need one
// to recover from a policy that denies its own repair, and it must show.
function accessEnforcementWaivers() {
  log.debug("Entering accessEnforcementWaivers().");
  const off = ['xacml.enforceAccess', 'roles.enforceIssuance'].filter(
    function (key) {
      return config.value(key) === false;
    });
  log.debug("Leaving accessEnforcementWaivers().");
  return off.map(function (key) {
    return { requirement: 'access-by-policy', section: 'ASVS 5.0.0 8.2.1',
             level: 'MUST', setting: key };
  });
}

// May a response over TLS go out without Strict-Transport-Security (#1438,
// ASVS 5.0.0 3.4.1)? HSTS binds a whole host name, every port of it, and takes
// away the click-through on a certificate a browser does not trust. On a
// development machine that host is `localhost` and the certificate is this
// service's own, and the pin would outlast the container, so development does
// not send it.
/**
 * Tells whether a response over TLS may omit Strict-Transport-Security.
 *
 * @returns true in development mode
 */
function omitsStrictTransportSecurity() {
  log.debug("Entering omitsStrictTransportSecurity().");
  log.debug("Leaving omitsStrictTransportSecurity().");
  return !isProduct();
}

// May a SAML assertion or a SAML 1.1 Response go out UNSIGNED (#181,
// 2026-09-23)? Development says yes where `saml2.signAssertion`,
// `saml11.signAssertion` or `saml11.signResponse` is off, or an application
// overrides one of them off: a relying party that accepts an unsigned
// assertion has a hole, and this is how it is found.
//
// Product signs all three, and the decision is the specifications':
//
//   * SAML 2.0 (saml-profiles-2.0-os sections 4.1.3.5 and 4.1.4.5): the
//     assertions in a Response delivered by the HTTP POST binding MUST be
//     signed; over the Artifact binding they MAY be. The approved errata let
//     a signature over the Response stand in for the assertion's. Product
//     signs the ASSERTION whatever the binding: that satisfies both texts,
//     and an assertion that leaves its Response — resolved by artifact, held
//     for AssertionIDReference, presented as an RFC 7522 grant — carries the
//     only signature it will ever have. `saml2.signResponse` off stays
//     allowed, because with the assertion signed the profile asks for no
//     more.
//   * SAML 1.1 (oasis-sstc-saml-bindings-1.1 section 4.1.2.4): in the
//     Browser/POST profile "the SAML response MUST be digitally signed" and
//     the assertions in it MAY be. So `saml11.signResponse` off is a
//     non-conforming Browser/POST response and is development's; and the
//     assertion is signed too, for the reason the 2.0 one is.
/**
 * Tells whether a SAML assertion or a SAML 1.1 Response may go out unsigned
 * where a setting or an application turns signing off.
 *
 * @returns true in development mode
 */
function issuesUnsignedAssertions() {
  log.debug("Entering issuesUnsignedAssertions().");
  log.debug("Leaving issuesUnsignedAssertions().");
  return !isProduct();
}

// May the SPIFFE Workload API serve a call that does not carry the
// `workload.spiffe.io: true` metadata header (#181, 2026-09-23)? The
// SPIFFE Workload Endpoint specification section 3 says a server MUST
// refuse one. Development honours `spiffe.requireSecurityHeader` off, which
// is how something other than the header is tested with a client that does
// not send it; product always refuses.
/**
 * Tells whether the SPIFFE Workload API may serve a call without the
 * `workload.spiffe.io: true` metadata header (`spiffe.requireSecurityHeader`
 * off).
 *
 * @returns true in development mode
 */
function servesWithoutSecurityHeader() {
  log.debug("Entering servesWithoutSecurityHeader().");
  log.debug("Leaving servesWithoutSecurityHeader().");
  return !isProduct();
}

// May a user, application, service principal or authorization server be created
// because something NAMED it? Development says yes and that is most of what
// makes it a mock: a client can point at this service with any client_id and
// get a working exchange.
/**
 * Tells whether a user, application, service principal or authorization server
 * may be created because something named it.
 *
 * @returns true in development mode
 */
function autoCreates() {
  log.debug("Entering autoCreates().");
  log.debug("Leaving autoCreates().");
  return !isProduct();
}

// Must an OAuth 2.0 / OpenID Connect application that DECLARED A CONFIDENTIAL
// METHOD present its credential and have it verify? (2026-09-17.)
//
// **THIS IS NOT "MUST EVERY CLIENT HOLD A SECRET" ANY MORE, AND THE RENAME IS
// THE CHANGE.** It was `requiresClientSecret()` and it answered a question
// about every client; product mode refused a client registered
// `token_endpoint_auth_method=none` at the token endpoint and at PAR, so this
// service could not exercise a browser or native application at all in the
// mode a deployment runs in. A PUBLIC CLIENT IS NOW ALLOWED. What product mode
// requires of it is not a secret it cannot keep — it is the compliance the
// specifications ask for INSTEAD of one, which is
// `enforcesOauthSecurityBcp()` below.
//
// What is unchanged is the other half, and it is the half that was doing the
// security work: a client whose registration declares a confidential method —
// which is every method but `none`, RFC 7591 section 2's default applying
// where a registration omitted it — must present that credential and it must
// verify. `oauth-oidc/oauth2_bcp.js`'s `isConfidential()` is the one test for
// which kind a client is, and its header says why it must stay one function.
/**
 * Tells whether an OAuth 2.0 client that declared a confidential authentication
 * method must present that credential and have it verify. A public client is
 * allowed in both modes.
 *
 * @returns true in product mode
 */
function requiresConfidentialClientAuthentication() {
  log.debug("Entering requiresConfidentialClientAuthentication().");
  log.debug("Leaving requiresConfidentialClientAuthentication().");
  return isProduct();
}

// Does this service enforce the OAuth 2.0 Security Best Current Practice
// (RFC 9700) whatever `oauth2.rfc9700` says? (2026-09-17.)
//
// **PRODUCT MODE IMPLIES THE BCP, AND THAT IS WHAT MAKES A PUBLIC CLIENT SAFE
// TO ALLOW.** The two go together and were decided together: what a
// confidential client proves with a credential, a public client proves with
// PKCE, an exactly-matched redirect URI, a challenge that cannot be replayed
// and a refresh token that rotates. Allowing the one without the other would
// have made product mode LESS compliant than `oauth2.rfc9700` mode, which is
// the opposite of what product mode is for.
//
// **A REALM CANNOT TURN IT OFF.** `oauth2.rfc9700` is `realmRuntime`, so a
// realm may turn the mode ON while the process is not in it; product mode is
// the process's and is a FLOOR under every realm. A realm that could opt out
// of the BCP in product mode would be a realm that could opt out of the only
// thing holding its public clients together.
//
// It is read by `oauth2_bcp.js`'s `enabled()` and by
// `sender_constraints.js`'s `rotationRequired()`, which reads the same
// sources directly rather than calling `enabled()` (it is required BY that
// module). `tests/public_clients_product.js` sections 0a and 0d assert both
// answer yes in product mode, which is what catches this predicate reaching
// one of them and not the other.
/**
 * Tells whether the OAuth 2.0 Security BCP (RFC 9700) is enforced whatever
 * `oauth2.rfc9700` says. A floor under every realm; a realm cannot turn it off.
 *
 * @returns true in product mode
 */
function enforcesOauthSecurityBcp() {
  log.debug("Entering enforcesOauthSecurityBcp().");
  log.debug("Leaving enforcesOauthSecurityBcp().");
  return isProduct();
}

// ---------------------------------------------------------------------------
// FIVE MORE QUESTIONS, ADDED 2026-09-12 BY AN AUDIT FOR WHAT WAS HARD-CODED.
//
// Every one of them was a development-mode behaviour written as a LITERAL at a
// call site — a fixture password, a persona surname, an ungated switch — with
// no mode check, so product mode shipped it unchanged. The rule at the top of
// this file is that a behaviour existing in one mode and not the other belongs
// behind a predicate here; these are the ones that had not been put here.
// ---------------------------------------------------------------------------

// Is a service created with DEMONSTRATION DATA in it? The directory's three
// people and their groups, the Kerberos fixture accounts and their literal
// long-term keys, the SPIFFE registry's sample entries, and the credential
// attributes generated onto every person. A product deployment starts empty
// apart from what it was configured with, because a fixture account with a
// password printed in this repository is an account anybody can use.
/**
 * Tells whether a service is created with demonstration data: the directory's
 * people and groups, the Kerberos fixture accounts, the SPIFFE sample entries.
 *
 * @returns true in development mode
 */
function seedsDemoData() {
  log.debug("Entering seedsDemoData().");
  log.debug("Leaving seedsDemoData().");
  return !isProduct();
}

// Does this service DESCRIBE ITSELF as a test double? (#543's review.) The
// service metadata document (`GET /admin-api/sts-metadata`) carries a
// `testDouble` member so that a reader of an endpoint list cannot take it for
// a claim that every one of those endpoints checks what it is handed. It was
// the literal `true` and said so in product mode too, where passwords are
// verified and access tokens validated — the one place the document was
// wrong about the service that served it. The console's index asks it too
// (#753): its *What it deliberately does not do* is almost all about what
// development mode does not check, so it is drawn only where this answers
// yes.
// And the three documents the authorization server's metadata links to
// (`/docs`, `/policy`, `/tos`, #2402): development's text says no
// credential is verified and the data is test data; product's does not.
/**
 * Tells whether the service describes itself as a test double, one that
 * checks no password and validates no access token: the service metadata
 * document's `testDouble`, and the console index's list of what it does not
 * do.
 *
 * @returns true in development mode
 */
function describesItselfAsTestDouble() {
  log.debug("Entering describesItselfAsTestDouble().");
  log.debug("Leaving describesItselfAsTestDouble().");
  return !isProduct();
}

// Does this service ROTATE its signing keys on a schedule? (2026-09-22, #42.)
// Product keeps a key set for as long as the store does, so a key that is
// never replaced is a key whose compromise never ends; each unit gets a
// `next` key, published before it signs anything, promoted by `signing.rotate`
// and kept verifying through its grace after. Development makes its keys anew
// at every start and has nothing to rotate — a rotation there would only
// churn the documents a client is being pointed at.
/**
 * Tells whether the signing keys are rotated on a schedule.
 *
 * @returns true in product mode
 */
function rotatesSigningKeys() {
  log.debug("Entering rotatesSigningKeys().");
  log.debug("Leaving rotatesSigningKeys().");
  return isProduct();
}

// Is each trust realm's krbtgt key ROTATED on a schedule? (2026-09-23, #169.)
// Product keeps a random krbtgt key sealed on the directory entry
// `krbtgt/<REALM>@<REALM>`, and a key that is never replaced is a golden
// ticket whose compromise never ends; `krb5.krbtgt-rotate` replaces it every
// `krb5.krbtgtRotationIntervalDays`, keeping the version it replaced for the
// longest a TGT under it can live. Development derives its krbtgt from the
// published `krb5.krbtgtPassword` so a reader can open a TGT, and a scheduled
// rotation there would take that away behind their back — a rotation BY HAND
// (`/admin/kerberos/principals`) is allowed in both modes.
/**
 * Tells whether each trust realm's krbtgt key is rotated on a schedule. A
 * rotation by hand is allowed in both modes.
 *
 * @returns true in product mode
 */
function rotatesKerberosKeys() {
  log.debug("Entering rotatesKerberosKeys().");
  log.debug("Leaving rotatesKerberosKeys().");
  return isProduct();
}

// Is a realm's krbtgt key DERIVED FROM `krb5.krbtgtPassword`? (2026-09-23,
// #169.) Development: yes, from the published default, which is what lets
// the fixtures and a reader decrypt every TGT this KDC issues. Product: no —
// the key is RANDOM (RFC 3961 random-to-key for every enctype), made once
// per realm and kept sealed on the directory, because a key derived from a
// password somebody chose is a weaker key than the KDC can make, and Active
// Directory has never let an operator choose it either. The setting carries
// the `onlyWhile` marker on this predicate, so a value set in product is
// ignored where it is read.
/**
 * Tells whether a realm's krbtgt key is derived from `krb5.krbtgtPassword`;
 * product makes it random.
 *
 * @returns true in development mode
 */
function derivesKrbtgtFromPassword() {
  log.debug("Entering derivesKrbtgtFromPassword().");
  log.debug("Leaving derivesKrbtgtFromPassword().");
  return !isProduct();
}

// Does the KDC key its own ACCEPTOR'S SPN at random when krb5.servicePassword
// is empty or the published default? (2026-10-12.) Product refuses both
// passwords (STS-KRB-0060, STS-KRB-0061), and until this a base installation's
// acceptor therefore accepted no ticket until an operator invented a password
// for an SPN no other KDC issues. Product now makes a random key for the SPN,
// sealed on its application entry as an operator's create-service would, once
// for the cluster — and a password an operator sets wins over it. Development
// keeps building the account from the published password, so a reader can
// derive the key; its empty password still means no account.
/**
 * Tells whether the acceptor's SPN is keyed at random when its configured
 * password is empty or the published default.
 *
 * @returns true in product mode
 */
function generatesAcceptorKey() {
  log.debug("Entering generatesAcceptorKey().");
  log.debug("Leaving generatesAcceptorKey().");
  return isProduct();
}

// Is an EXPIRED client secret refused? (2026-09-22, #49 P5.) Product refuses
// it at the token endpoint wherever a secret is checked; development accepts
// it and says so, because a test fixture registered with a short
// oauth2.clientSecretLifetimeDays must not stop working half-way through a
// run nobody meant to be about secrets.
/**
 * Tells whether an expired client secret is refused at the token endpoint.
 *
 * @returns true in product mode
 */
function refusesExpiredClientSecrets() {
  log.debug("Entering refusesExpiredClientSecrets().");
  log.debug("Leaving refusesExpiredClientSecrets().");
  return isProduct();
}

// May a claim VALUE be invented where the store holds none? A persona surname,
// an address at a domain nobody owns with `email_verified: true`, a generated
// birthdate in a signed credential, an `@example.com` subject in a security
// event sent to a real receiver. Development invents them so a client has
// something to parse; product OMITS what it does not know, because an invented
// fact a relying party believes is worse than an absent one it can handle.
/**
 * Tells whether a claim value may be invented where the store holds none;
 * product omits what it does not know.
 *
 * @returns true in development mode
 */
function inventsClaimValues() {
  log.debug("Entering inventsClaimValues().");
  log.debug("Leaving inventsClaimValues().");
  return !isProduct();
}

// May a person be created without what the realm's attribute policy requires
// (#396)? `common/attribute_policy.ts` holds a realm's list of the attributes
// every person must carry — `uid`, `cn` and `sn` always, `givenName` and
// `mail` by default — and development creates a person without them, as it
// creates one at a sign-in with nothing typed: a client under test needs a
// subject, and a fixture that had to describe somebody in full before it
// could exist would be the same refusal at every door for nothing. Product
// refuses the create, and an edit that would take a required value away.
/**
 * Tells whether a person may be created, or edited, without the attributes
 * the realm's attribute policy requires.
 *
 * @returns true in development mode
 */
function createsIncompletePeople() {
  log.debug("Entering createsIncompletePeople().");
  log.debug("Leaving createsIncompletePeople().");
  return !isProduct();
}

// May a remote PEP's reverse proxy be reached by a browser over plain http
// (#1760)? Its `publicBaseUrl` is where the session mechanism's sign-in
// comes back with an authorization code and where its Secure session cookie
// lives, so product holds it to https (`xacml/xacml_pep_proxy.ts`,
// STS-XACML-0188). Development allows http so a laptop stack needs no
// listener certificate for the proxy.
/**
 * Tells whether a remote PEP's reverse proxy may name a plain-http public
 * origin.
 *
 * @returns true in development mode
 */
function servesProxyBrowsersInTheClear() {
  log.debug("Entering servesProxyBrowsersInTheClear().");
  log.debug("Leaving servesProxyBrowsersInTheClear().");
  return !isProduct();
}

// May a response be delivered to an address the REQUEST named and no
// registration did? A SAML AssertionConsumerServiceURL, a SAML 1.1 `shire`, a
// WS-Federation `wreply`, a wallet URL on a query string. Development accepts
// any absolute URL on purpose — it is how a client under test is pointed at
// this service without registering first. Product delivers only to an address
// on the application's own entry, which is the difference between an identity
// provider and a signed-assertion forwarding service.
/**
 * Tells whether a response may be delivered to an address the request named and
 * no registration did.
 *
 * @returns true in development mode
 */
function acceptsUnregisteredAddresses() {
  log.debug("Entering acceptsUnregisteredAddresses().");
  log.debug("Leaving acceptsUnregisteredAddresses().");
  return !isProduct();
}

// Is the host a request arrived under one of this service's own names,
// whatever it is? An assertion another party signed — an RFC 7523 or RFC 7522
// grant, a token-exchange assertion, a client assertion, a JWT-SVID — is
// accepted only when it names THIS service, and with no public base URL
// pinned, the names it is checked against are built from the request's base.
// Development takes that base as it comes, which is how one process answers
// under every container name it is reached by. Product counts it only when
// its host is one this service names itself by (`helpers.ownAudiences()`).
/**
 * Tells whether the base a request arrived under counts as one of this
 * service's own audiences whatever its host is.
 *
 * @returns true in development mode
 */
function takesAnyRequestHostAsOwn() {
  log.debug("Entering takesAnyRequestHostAsOwn().");
  log.debug("Leaving takesAnyRequestHostAsOwn().");
  return !isProduct();
}

// Are the TEST CONTROLS open to anybody who can reach the port? Reading the
// Kerberos fixture passwords off /krb5/principals (until #595 deleted it),
// signing somebody ELSE out with
// ?username=, registering an OAuth client with no initial credential, asking a
// SAML 1.1 attribute authority about any named person. Each exists so a test
// can drive a state; in product each is either refused or behind the credential
// the equivalent administrative operation already requires.
/**
 * Tells whether the test controls (adding a trust anchor, reading fixture
 * passwords, signing somebody else out and the like) are open to anybody who
 * can reach the port.
 *
 * @returns true in development mode
 */
function opensTestControls() {
  log.debug("Entering opensTestControls().");
  log.debug("Leaving opensTestControls().");
  return !isProduct();
}

// Must a CELL hold a key-encryption key of its own (#98, 2026-09-28)? What a
// cell stores of its own — the people homed there and what it mints — is
// sealed under a key that lives only in the cell, so a copy of its rows
// opens in no other. Product answers yes and a cell without one does not
// start (STS-CELL-0003). Development answers no: a test of cells on one
// machine is allowed one key for everything, which is also what single-cell
// mode always does.
/**
 * Tells whether a service deployed as cells must hold a cell
 * key-encryption key in each cell.
 *
 * @returns true in product mode
 */
function requiresCellKek() {
  log.debug("Entering requiresCellKek().");
  log.debug("Leaving requiresCellKek().");
  return isProduct();
}

// Does the console's BOOTSTRAP WINDOW open the console to anybody who signs in
// (2026-09-22, #103)? Until a realm's bootstrap administrator first signs in
// to `/admin` — or, where none was seeded, while its roster is empty — the
// window grants the console roles to every signed-in person while
// `admin.openWhenEmpty` is on. Development answers yes: a new stack must be
// drivable by whoever signs in first, and every job signs in under a random
// name. Product answers no, and there is no setting that says otherwise: the
// window made anybody who could sign in BY ANY METHOD — a federation partner's
// assertion, a trusted certificate, a wallet, a Kerberos ticket — an
// administrator of the whole service until the operator arrived. So in
// product only the roster decides, the bootstrap account's roles are honoured
// from a PASSWORD sign-in alone until it has claimed the console, and a
// realm with nobody on its roster is closed, reachable again through
// `POST /admin-api/rbac/grant`. Read in the realm whose window it is, which
// `admin-ui/admin_rbac.ts` binds. See `admin-ui/CLAUDE.md` 8a.
/**
 * Tells whether the console's bootstrap window grants the console roles to
 * every signed-in person while `admin.openWhenEmpty` is on.
 *
 * @returns true in development mode
 */
function opensConsoleToAnyone() {
  log.debug("Entering opensConsoleToAnyone().");
  log.debug("Leaving opensConsoleToAnyone().");
  return !isProduct();
}

// Is a write over the DIRECTORY'S OWN SOCKET authorized against the identity
// that bound? Product mode: an anonymous connection writes nothing, an
// administrator (Admin Write, in the default realm) writes anything, and a
// person may modify only the attributes `ldap.selfWritableAttributes` names on
// their own entry. Development binds any DN with any password, so the bound DN
// proves nothing and a check keyed on it would refuse the suite while
// protecting nothing. `ldap/ldap_server.js`'s `directoryWriteRefusal()` argues
// the rule.
/**
 * Tells whether a write over the directory's own socket is authorized against
 * the identity that bound.
 *
 * @returns true in product mode
 */
function authorizesDirectoryWrites() {
  log.debug("Entering authorizesDirectoryWrites().");
  log.debug("Leaving authorizesDirectoryWrites().");
  return isProduct();
}

// Is a READ over the directory's own socket authorized against the identity
// that bound (#106, 2026-09-23)? Product mode: an administrator (Admin Read,
// Admin Write or Security Administrator — the default realm's roster over every
// realm, a realm's own
// over that realm) reads everything in scope; anybody else reads their OWN
// entry, the attributes `ldap.directoryReadableAttributes` names of other
// people (none by default), the groups they are a member of, and the
// containers; applications, federations, policies and the rest are invisible,
// and an invisible entry answers noSuchObject as a missing one does. A DN that
// does not name a person cannot bind at all. Development binds any DN with any
// password, so the bound DN proves nothing and a check keyed on it would hide
// the directory from the suite while protecting nothing — the write half's
// reason. `ldap/directory_read_policy.ts` is the rule table.
/**
 * Tells whether a read over the directory's own socket is authorized against
 * the identity that bound.
 *
 * @returns true in product mode
 */
function authorizesDirectoryReads() {
  log.debug("Entering authorizesDirectoryReads().");
  log.debug("Leaving authorizesDirectoryReads().");
  return isProduct();
}

// ---------------------------------------------------------------------------
// THE DIRECTORY'S OWN SOCKET, READ SIDE AND BIND SIDE (2026-09-12).
//
// node-ldapjs is a protocol library and decides nothing: it records the DN a
// bind named on the connection and leaves every question about what that
// connection may then do to the handlers. `authorizesDirectoryWrites()` above
// answers the write half. These five answer the rest, and they are five rather
// than one because each is a different question an operator reading
// /admin/mode asks, and each is refused with a different LDAP result code.
// `ldap/ldap_server.js`'s *THE DIRECTORY'S READ AND BIND SECURITY* block argues
// all of them. Development answers no to every one: every bind succeeds there,
// so a bound DN proves nothing and a check keyed on it protects nothing.
// ---------------------------------------------------------------------------

// Must a connection BIND AS SOMEBODY before it may read? Product: an anonymous
// or unauthenticated simple bind is refused (RFC 4513 sections 5.1.1 and 5.1.2
// both permit a server to), and a search or compare on a connection that never
// bound is refused — the root DSE excepted, because a client reads it to find
// out where to bind.
/**
 * Tells whether a connection to the directory must bind as somebody before it
 * may read (the root DSE excepted).
 *
 * @returns true in product mode
 */
function requiresDirectoryBind() {
  log.debug("Entering requiresDirectoryBind().");
  log.debug("Leaving requiresDirectoryBind().");
  return isProduct();
}

// Are CREDENTIAL ATTRIBUTES withheld from every reader of the socket? Product:
// a password hash, a client secret, a private key, a TOTP secret, a recovery
// code, an activation token and a Kerberos key never leave in a search, a
// filter cannot see them (or it would be an oracle, one character at a time),
// and a compare against one is refused. An administrator is not excepted: the
// console and the management API read them through this module's functions,
// and nothing needs them on the wire.
/**
 * Tells whether credential attributes are withheld from every reader of the
 * directory's socket, in searches, filters and compares.
 *
 * @returns true in product mode
 */
function withholdsDirectorySecrets() {
  log.debug("Entering withholdsDirectorySecrets().");
  log.debug("Leaving withholdsDirectorySecrets().");
  return isProduct();
}

// May a client WRITE an attribute the directory maintains itself —
// createTimestamp, modifyTimestamp, entryDN? Product: no, not even an
// administrator, because a timestamp anybody can set is not evidence of when
// anything happened.
/**
 * Tells whether the attributes the directory maintains itself (createTimestamp,
 * modifyTimestamp, entryDN) are refused to every writer.
 *
 * @returns true in product mode
 */
function protectsOperationalAttributes() {
  log.debug("Entering protectsOperationalAttributes().");
  log.debug("Leaving protectsOperationalAttributes().");
  return isProduct();
}

// Must a bind that carries a password arrive over TLS? Product: a simple bind
// on the plain listener is answered confidentialityRequired before the password
// is looked at, since by then it has already crossed the network in the clear.
/**
 * Tells whether a directory bind that carries a password must arrive over TLS.
 *
 * @returns true in product mode
 */
function requiresConfidentialDirectoryBinds() {
  log.debug("Entering requiresConfidentialDirectoryBinds().");
  log.debug("Leaving requiresConfidentialDirectoryBinds().");
  return isProduct();
}

// Are FAILED binds rate limited? Product: failures are counted per bind DN and
// per address in `common/websecurity.ts`'s buckets, and a caller over either
// limit is refused before its password is checked — so a correct guess during a
// lockout is refused like a wrong one and teaches nothing. A SUCCESSFUL bind is
// never counted, because a connection pool binds on every connection it opens.
/**
 * Tells whether failed directory binds are rate limited per bind DN and per
 * address.
 *
 * @returns true in product mode
 */
function limitsDirectoryBindFailures() {
  log.debug("Entering limitsDirectoryBindFailures().");
  log.debug("Leaving limitsDirectoryBindFailures().");
  return isProduct();
}

// May a response go out WEAKER than the caller or the registration asked for?
// An assertion an application is configured to have encrypted, or a WS-Trust
// token requested with an encryption certificate, that cannot be encrypted —
// development sends it in the clear and says so loudly, because refusing to
// issue would hide the defect a client author is trying to see. Product
// refuses: a document the deployment said must be confidential and was not is a
// leak, however loudly it is logged. Not `opensTestControls()`, which the first
// version used for want of this: that one is about who may DRIVE a switch, and
// this one is about what a response is allowed to lose on the way out.
/**
 * Tells whether a response may go out weaker than asked for, such as an
 * assertion that was to be encrypted sent in the clear.
 *
 * @returns true in development mode
 */
function sendsWeakerThanAsked() {
  log.debug("Entering sendsWeakerThanAsked().");
  log.debug("Leaving sendsWeakerThanAsked().");
  return !isProduct();
}

// When a presented certificate's REVOCATION STATUS cannot be established — a
// foreign CRL that cannot be fetched, does not verify or is stale — is the
// certificate refused? This is what `pki.revocationCheck=auto` resolves to:
// product answers yes (hard-fail), development answers no (soft-fail).
//
// **SOFT-FAIL IS THE WEAKNESS AN ATTACKER USES**: somebody holding a revoked
// certificate who can block the fetch turns "revoked" into "unknown", and
// soft-fail waves "unknown" through. A product closes that. Development keeps
// soft-fail because what it refuses is then exactly what somebody REVOKED —
// both modes consult this service's own register, which has no network in it
// and cannot make a good certificate fail. `common/revocation_status.js`
// argues all of it.
/**
 * Tells whether a presented certificate whose revocation status cannot be
 * established is refused: what `pki.revocationCheck=auto` resolves to
 * (hard-fail in product).
 *
 * @returns true in product mode
 */
function refusesUnknownRevocationStatus() {
  log.debug("Entering refusesUnknownRevocationStatus().");
  log.debug("Leaving refusesUnknownRevocationStatus().");
  return isProduct();
}

// Is a certificate NOBODY CAN REVOKE refused (#174, 2026-09-23)? One issued by
// an authority this service does not hold — by a CA, not self-signed, and
// without RFC 9608's noRevAvail — that names no CRL distribution point and no
// OCSP responder. This is what `pki.revocationRequireDistributionPoint=auto`
// resolves to: product answers yes, development answers no.
//
// **IT IS NOT `refusesUnknownRevocationStatus()` AGAIN**, and the difference is
// the argument. That one is about a status that could not be FETCHED, where an
// attacker who blocks the fetch is the threat. This one is about a certificate
// with nothing to fetch at all, where no attacker is needed: a stolen key under
// such an authority is good until the certificate expires, whatever its issuer
// or this service does. RFC 5280 section 4.2.1.13 only RECOMMENDS the
// extension, which is the cost — a private CA that publishes nothing is
// refused in product until it does, or until an operator sets the setting to
// `off`, whose description carries the warning. Development accepts it because
// what a client author points a stack here to watch is their own flow, and a
// test CA with no list is the usual first thing they build.
/**
 * Tells whether a certificate nobody can revoke (no CRL distribution point, no
 * OCSP responder, no noRevAvail) is refused: what
 * `pki.revocationRequireDistributionPoint=auto` resolves to.
 *
 * @returns true in product mode
 */
function refusesUnrevocableCertificates() {
  log.debug("Entering refusesUnrevocableCertificates().");
  log.debug("Leaving refusesUnrevocableCertificates().");
  return isProduct();
}

// Is every X.509 certificate this service relies on held to the FULL set of
// checks — a path to an anchor it was told about, validity, revocation, the
// basicConstraints, keyUsage and extendedKeyUsage the use case asks, and the
// pin rule — through the one validation door (#1360, 2026-11-06)? This is
// what `pki.paranoid=auto` resolves to: product answers yes, development no.
//
// **DEVELOPMENT IS LEFT EXACTLY AS IT WAS, BY rcbj's DECISION (2026-11-06).**
// The audit behind #1360 found pinned certificates never validity-checked,
// revocation skipped on outbound peers and attestors, EKU never a path rule,
// and anchor admission checking nothing; paranoid PKI mode closes each of
// those, per use case, and a product deployment gets all of it by default. A
// development stack is where a client author points a half-built client, and
// the certificate it presents is usually the first one they ever minted, so
// development keeps every site's behaviour as the audit recorded it and an
// operator who wants the checks there switches the master on. The per-use-case
// rows (`pki.paranoid<UseCase>`) are consulted only while the master is in
// force, and each one off is exactly today's behaviour for that use case.
// `common/certificate_trust.ts` is the door and argues the rest.
/**
 * Tells whether paranoid PKI mode is in force: what `pki.paranoid=auto`
 * resolves to (on in product, off in development).
 *
 * @returns true in product mode
 */
function enforcesParanoidPki() {
  log.debug("Entering enforcesParanoidPki().");
  log.debug("Leaving enforcesParanoidPki().");
  return isProduct();
}

// Is an identity assertion (ID-JAG) refused to a client that proves no key,
// and one that names no key refused at redemption (#3513, rcbj 2026-12-28)?
// This is what `oauth2.identityAssertionBinding=auto` resolves to. The
// assertion is carried from one organization to another, and an unbound one is
// good in anybody's hands until it expires. Development issues and takes one
// without a key, so a client can be built a step at a time; one that proves a
// key gets it bound in both modes.
/**
 * Tells whether an identity assertion has to be bound to a key: what
 * `oauth2.identityAssertionBinding=auto` resolves to (on in product, off in
 * development).
 *
 * @returns true in product mode
 */
function bindsIdentityAssertions() {
  log.debug("Entering bindsIdentityAssertions().");
  log.debug("Leaving bindsIdentityAssertions().");
  return isProduct();
}

// Are a person's or an application's outstanding OAuth tokens REVOKED the
// moment an authorization they carry is taken away: a role, a role or group
// membership, a delegated permission, an application's permission or allowed
// scope (ASVS 5.0.0 8.3.2, 2026-11-30)? This is what
// `oauth2.revokeOnAuthorizationChange=auto` resolves to: product answers yes,
// development no. Development keeps what a client author met before: a
// token carries what it was issued with until it expires, and the CAEP
// token-claims-change is the only reaction. `on` revokes there too.
// `oauth-oidc/authorization_revocation.ts` is the door and argues the rest.
/**
 * Tells whether an authorization taken away revokes the tokens carrying it:
 * what `oauth2.revokeOnAuthorizationChange=auto` resolves to (on in product,
 * off in development).
 *
 * @returns true in product mode
 */
function revokesTokensOnAuthorizationChange() {
  log.debug("Entering revokesTokensOnAuthorizationChange().");
  log.debug("Leaving revokesTokensOnAuthorizationChange().");
  return isProduct();
}

// Does every TLS listener this process holds STAPLE an OCSP response for its
// certificate (#2254, ASVS 5.0.0 12.1.4)? This is what `tls.ocspStapling=auto`
// resolves to: product answers yes, development no. A staple never fails a
// handshake (`tls/ocsp_stapling.ts`), so the cost of it is a signature per
// refresh and the bytes in a handshake a client asked for them in; development
// leaves the handshake as a client author first met it, and `on` staples there.
/**
 * Tells whether the listeners staple OCSP: what `tls.ocspStapling=auto`
 * resolves to (on in product, off in development).
 *
 * @returns true in product mode
 */
function staplesOcsp() {
  log.debug("Entering staplesOcsp().");
  log.debug("Leaving staplesOcsp().");
  return isProduct();
}

// Does a PERSON need a compliant registered device to be issued a credential
// for the administrative surface — a token to the console or one carrying an
// admin:* scope (#2179, 2026-11-24, ASVS 5.0.0 8.4.2)? This is what
// `devices.requireCompliantDeviceForAdmin=auto` resolves to: product answers
// yes, development no. Development keeps the console reachable from whatever
// browser a client author has open, as it keeps every device rule off; a
// product deployment's administrators are the people the control is for.
// The requirement is ARMED per realm on first proof, so turning it on cannot
// lock a realm out: `common/admin_device_requirement.ts` argues it.
/**
 * Tells whether the administrative surface requires a compliant registered
 * device: what `devices.requireCompliantDeviceForAdmin=auto` resolves to (on
 * in product, off in development).
 *
 * @returns true in product mode
 */
function requiresCompliantDeviceForAdmin() {
  log.debug("Entering requiresCompliantDeviceForAdmin().");
  log.debug("Leaving requiresCompliantDeviceForAdmin().");
  return isProduct();
}

// Does a GNAP key proved by MUTUAL TLS need a certificate a trusted authority
// issued, rather than one merely registered (#107, 2026-09-23)? This is what
// `gnap.mtlsTrust=auto` resolves to: product answers yes (`pki`), development
// answers no (`pinned`).
//
// RFC 9635 section 7.3.2 allows both: the verifier compares the certificate
// with the key it expected, and "in many instances ... will not do a full
// certificate chain validation", the trust coming from "a static registration
// or trust-on-first-use". Section 11.4 is why product takes the other one: "an
// AS using PKI to validate the MTLS connection would need to ensure that the
// presented certificate was issued by a trusted certificate authority", and
// only that model lets a key be "revoked and rotated through management at the
// certificate authority without requiring additional registration or
// management at the AS". A pinned self-signed certificate can be withdrawn
// only by editing the entry that pins it. Development keeps `pinned` because a
// client under test brings the self-signed certificate it generated a minute
// ago. REVOCATION IS CONSULTED IN BOTH, whatever this answers:
// `gnap/gnap_proof.ts` argues it.
/**
 * Tells whether a GNAP key proved by mutual TLS needs a certificate a trusted
 * authority issued: what `gnap.mtlsTrust=auto` resolves to (`pki` in product,
 * `pinned` in development).
 *
 * @returns true in product mode
 */
function requiresPkiForGnapMtls() {
  log.debug("Entering requiresPkiForGnapMtls().");
  log.debug("Leaving requiresPkiForGnapMtls().");
  return isProduct();
}

// Must an ACME or EST request arrive over TLS (2026-09-13)? RFC 8555 section
// 6.1 says ACME MUST be HTTPS and RFC 7030 section 3.2 puts EST on TLS by
// definition, so product answers yes and refuses a request that reached the
// main port as plain HTTP. Development answers, logs that it did, and is how a
// client under test reaches a service started with STS_HTTPS=false. SCEP is
// not asked: its messages are signed and encrypted CMS and RFC 8894 section
// 2.1 runs it over plain HTTP on purpose.
/**
 * Tells whether an ACME or EST request must arrive over TLS.
 *
 * @returns true in product mode
 */
function requiresEnrollmentTls() {
  log.debug("Entering requiresEnrollmentTls().");
  log.debug("Leaving requiresEnrollmentTls().");
  return isProduct();
}

// May a caller that does not authenticate introspect a token at
// /oauth2/introspect (2026-09-13)? RFC 7662 section 2.1 says the endpoint MUST
// require some form of authorization, and development answers yes anyway: the
// suites and every client under test introspect with nothing but the token,
// and a refusal there removes the case they run. Product answers no — an open
// introspection endpoint tells anybody holding a token string who it belongs
// to and what it may do.
//
// **AN RFC 9701 JWT RESPONSE IS NOT ASKED THIS**, and must not be: that
// response names the resource server that asked in its `aud`, so it needs an
// authenticated caller in every mode, and section 5 says to refuse one that is
// not. `oauth-oidc/oauth2.ts`'s `introspectEndpoint()` makes both decisions.
/**
 * Tells whether a caller that does not authenticate may introspect a token for
 * an RFC 7662 JSON answer. An RFC 9701 JWT answer needs an authenticated caller
 * in every mode.
 *
 * @returns true in development mode
 */
function opensIntrospection() {
  log.debug("Entering opensIntrospection().");
  log.debug("Leaving opensIntrospection().");
  return !isProduct();
}

// May a caller that does not authenticate revoke a token at /oauth2/revoke
// (#102, 2026-09-22)? RFC 7009 section 2.1 has the server first validate "the
// client credentials (in case of a confidential client)" and then whether the
// token "was issued to the client making the revocation request" — and
// development answers yes anyway, for `opensIntrospection()`'s reason: the
// suites and every client under test revoke with nothing but the token, and a
// refusal there removes the case they run. Product answers no: a confidential
// client must present a credential that verifies, a public one must name a
// registered `client_id`, and either may revoke only its own token. A token
// issued to somebody else is refused `invalid_grant` there.
//
// **A CREDENTIAL THAT IS PRESENTED IS VERIFIED IN BOTH MODES**, which is where
// this differs from introspection: a client under test that authenticates at
// the revocation endpoint should meet section 2.1's refusals, the wrong-secret
// 401 and another client's token, rather than a quiet 200.
// `oauth-oidc/oauth2.ts`'s `revokeRequest()` makes both decisions.
/**
 * Tells whether a caller that does not authenticate may revoke a token. A
 * credential that is presented is verified in both modes.
 *
 * @returns true in development mode
 */
function opensRevocation() {
  log.debug("Entering opensRevocation().");
  log.debug("Leaving opensRevocation().");
  return !isProduct();
}

// Does an OpenID4VCI endpoint — the credential, deferred credential and
// notification endpoints — accept an access token this realm CANNOT VERIFY
// (2026-09-18)? OID4VCI lets the authorization server be somebody else, so
// development reads such a token's claims unverified and issues what it can,
// which is what lets a wallet under test point at this issuer with a token from
// anywhere. Product refuses it (`invalid_token`), and refuses a token this
// realm revoked: a credential is a signed statement about somebody, and
// signing one for whoever can reach the port — with nothing verified about who
// asked — is issuing to strangers.
/**
 * Tells whether the OpenID4VCI endpoints accept an access token this realm
 * cannot verify.
 *
 * @returns true in development mode
 */
function acceptsUnverifiedIssuerTokens() {
  log.debug("Entering acceptsUnverifiedIssuerTokens().");
  log.debug("Leaving acceptsUnverifiedIssuerTokens().");
  return !isProduct();
}

// Does the OpenID4VCI credential endpoint issue a configuration the access
// token does NOT authorize (#2583, ASVS 5.0.0 10.3.2)? OpenID4VCI 1.0
// section 8.2 has a wallet name a `credential_configuration_id` whose
// `scope` it asked for, or one its `authorization_details` named. Product
// issues only that: a token whose `scope` does not carry the configuration's
// scope, and whose `authorization_details` has no `openid_credential` entry
// for it, is refused `unknown_credential_configuration`. Development issues
// whatever exists, because it reads a token from ANY authorization server
// unverified (`acceptsUnverifiedIssuerTokens()`), and such a token's
// `scope` names that server's scopes, not this issuer's — checking claims
// nobody verified would refuse a wallet under test and protect nothing.
/**
 * Tells whether the OpenID4VCI credential endpoint issues a credential
 * configuration the access token does not authorize.
 *
 * @returns true in development mode
 */
function issuesUnauthorizedCredentialConfigurations() {
  log.debug("Entering issuesUnauthorizedCredentialConfigurations().");
  log.debug("Leaving issuesUnauthorizedCredentialConfigurations().");
  return !isProduct();
}

// Does the RFC 8693 token exchange accept a `subject_token` or `actor_token`
// this realm CANNOT VERIFY (2026-09-21)? Development says yes: it reads the
// name out of a token from anywhere and exchanges it, which is what lets a
// client under test drive the grant with a token some other issuer minted.
// Product says no. The subject_token is the WHOLE of what the grant asks for —
// there is no browser, password or consent anywhere in it — so an unverified
// one is a token for whoever the caller wrote into a JWT it signed itself, or
// did not sign at all. Until this predicate existed product exchanged exactly
// that, and the page saying every door verifies its tokens was wrong about
// this one. `oauth-oidc/oauth2.ts`'s token-exchange branch asks it.
/**
 * Tells whether the RFC 8693 token exchange accepts a `subject_token` or
 * `actor_token` this realm cannot verify.
 *
 * @returns true in development mode
 */
function exchangesUnverifiedTokens() {
  log.debug("Entering exchangesUnverifiedTokens().");
  log.debug("Leaving exchangesUnverifiedTokens().");
  return !isProduct();
}

// Does THIS SERVICE DECIDE who may act for whom at the two delegating doors
// that had no policy — WS-Trust `OnBehalfOf` / `ActAs` and the RFC 8693 token
// exchange (#108, 2026-09-23)? Product says yes: `common/delegation_policy.ts`
// is asked with the intermediary, the subject and the targets, and a refusal
// is a refusal — `wst:RequestFailed`, `invalid_request` or `invalid_target`.
// Development says no, and still ASKS: the answer is written on the act's row
// on `/admin/delegation` as "would have been refused", which is Kerberos's
// development fixtures' arrangement and `exchangesUnverifiedTokens()`'s. The
// same predicate refuses an exchange that WIDENS the verified subject_token's
// scope, because that is the same question — what may a middle tier obtain in
// somebody else's name — asked about the scope rather than the party.
// `may_act` is NOT behind it: a subject_token naming its authorized actor is
// honoured in every mode, because the token itself asks for it.
/**
 * Tells whether the delegation policy's refusal is enforced at WS-Trust
 * `OnBehalfOf` / `ActAs` and RFC 8693 token exchange; development asks and
 * records it.
 *
 * @returns true in product mode
 */
function authorizesDelegation() {
  log.debug("Entering authorizesDelegation().");
  log.debug("Leaving authorizesDelegation().");
  return isProduct();
}

// Does the authorization server issue a scope the client never DECLARED
// (#110, 2026-09-22)? Development says yes: a client under test asks for
// whatever word it likes and is given it, which is what lets it be driven with
// no registration at all. Product says no. RFC 6749 section 3.3 lets an
// authorization server hold a request to its own policy, and RFC 7591 section
// 2 names the policy — `scope` is the list "that the client can use when
// requesting access tokens" — so a client is issued only what its
// `oauthAllowedScope` lists, or, where it lists nothing, the documented
// default set `oauth2.undeclaredClientScopes` chooses (#1589: `openid` alone
// since 1.2.0; `legacy` was OpenID Connect's six and this realm's OpenID4VCI
// scopes). A
// scope naming an application or a delegated permission keeps its own rules.
// **This service's own protected scopes are NOT behind this predicate**:
// `admin:*`, the SCIM and Shared Signals scopes and the debugger permission
// are held to the declaration in both modes (`common/scope_policy.ts`).
/**
 * Tells whether the authorization server issues a scope the client never
 * declared. This service's own protected scopes are held to the declaration in
 * both modes.
 *
 * @returns true in development mode
 */
function grantsUndeclaredScopes() {
  log.debug("Entering grantsUndeclaredScopes().");
  log.debug("Leaving grantsUndeclaredScopes().");
  return !isProduct();
}

// Is something issued to an application through a protocol family it is not
// declared for (2026-10-01)? Development says yes: a client is exercised by
// whatever protocol a tester points at it, and `appAllowedProtocol` is a
// description there. Product says no: the declaration is the administrator's
// statement of which protocols the application speaks, and the issuance
// policy's `protocol-not-declared` rule refuses the rest. An application
// declared for nothing is not refused in either mode. `issuance_gate.js`
// asks it, to decide whether the policy must be asked where the role
// question is switched off.
/**
 * Tells whether an issuance through a protocol family the application is not
 * declared for goes ahead.
 *
 * @returns true in development mode
 */
function issuesThroughUndeclaredProtocols() {
  log.debug("Entering issuesThroughUndeclaredProtocols().");
  log.debug("Leaving issuesThroughUndeclaredProtocols().");
  return !isProduct();
}

// Is a GNAP access right of a type NO resource server declares granted
// (#432 phase 4, 2026-10-03)? Development says yes: a client is exercised with
// whatever right a tester types, and a type nobody catalogued is still a
// right RFC 9635 section 8 lets an API define for itself. Product says no:
// the access-type catalogue (`oauthAuthorizationDetailsType` on the resource
// application) is the administrator's statement of which kinds of access
// exist, and the issuance policy's `gnap-type-not-catalogued` rule refuses
// the rest at the grant endpoint (STS-GNAP-0810). RFC 9396 is NOT behind this
// predicate: section 5 makes an unknown authorization_details type a refusal
// in every mode, and `authorization_details.ts` refuses it so. A reference
// string (section 8.1) is a different question:
// `gnap.unknownAccessReferences`.
// The policy reads the realm's mode itself; this is the same question asked
// for the pages that SAY which answer applies (the console's Access types tab).
/**
 * Tells whether a GNAP access right of a type no resource server declares in
 * the access-type catalogue is granted.
 *
 * @returns true in development mode
 */
function grantsUncataloguedAccess() {
  log.debug("Entering grantsUncataloguedAccess().");
  log.debug("Leaving grantsUncataloguedAccess().");
  return !isProduct();
}

// Is a delegated permission the client has NOT been granted honoured anyway
// (#110, 2026-09-22)? Development says yes unless
// `oauth2.delegatedPermissionsEnforced` is set, because a client is exercised
// by both answers. Product says no whatever the setting says: a permission is
// a statement that one application may act on another's API, and issuing it to
// a client nobody granted it makes the grant decorative. The setting now only
// turns enforcement ON in development.
/**
 * Tells whether a delegated permission the client has not been granted is
 * honoured; in development `oauth2.delegatedPermissionsEnforced` turns
 * enforcement on.
 *
 * @returns true in development mode
 */
function honoursUngrantedPermissions() {
  log.debug("Entering honoursUngrantedPermissions().");
  log.debug("Leaving honoursUngrantedPermissions().");
  return !isProduct();
}

// Does the sign-in screen ENROL a security key for a passwordless sign-in that
// names somebody holding none (2026-09-21)? Development says yes — "enrol on
// first use", so a tester can reach a passkey sign-in with no set-up — and the
// first person to claim a name gets it, which the screen says. Product says
// no. Nothing on that path proves who is asking: no password is read, and the
// only other check was that the name EXISTS, so anybody who knew a username
// could register their own authenticator as that person's primary credential
// and be signed in as them, for good. In product a primary key is added only
// where the person has already proved who they are — `/portal/keys` behind a
// session, an activation link, or an operator. `authn/authn.ts` asks it.
/**
 * Tells whether the sign-in screen enrols a security key for a passwordless
 * sign-in naming somebody who holds none.
 *
 * @returns true in development mode
 */
function enrolsKeysOnFirstUse() {
  log.debug("Entering enrolsKeysOnFirstUse().");
  log.debug("Leaving enrolsKeysOnFirstUse().");
  return !isProduct();
}

// Does the named passwordless sign-in hide whether the name typed holds a
// passkey (ASVS 5.0.0 6.3.8, 2026-11-30)? Product says yes: every name gets
// an assertion ceremony — a holder's passkeys, or decoy credential ids
// derived from the name — and a failed answer is refused in one sentence
// whoever it was for, the check that failed going to the log and the audit
// row. Development says no: it enrols a passkey on first use, so the screen
// already shows who holds one, and naming the check that failed is what a
// tester is there to read. `authn/authn.ts` asks it.
/**
 * Tells whether a failed passwordless sign-in is answered in one sentence,
 * so that it does not say whether the name holds a passkey.
 *
 * @returns true in product mode
 */
function hidesPasskeyHolders() {
  log.debug("Entering hidesPasskeyHolders().");
  log.debug("Leaving hidesPasskeyHolders().");
  return isProduct();
}

// Does a SIOPv2 `did:web` subject enrolled BEFORE #693 — so with no key
// thumbprint pinned on its enrolment — sign in with whatever key its document
// names today, and have that key pinned on the spot (2026-10-20, #693)?
// Development says yes, trust on first use, with a log line and an audit row,
// so an enrolment a tester made last week keeps working. Product says no: the
// key the document names now is whoever controls that host now, and nothing
// recorded says it is the key the person or the administrator enrolled, so
// the sign-in is refused (STS-VC-0127) and the person enrols again by a fresh
// proof. A did:web enrolled since #693 always carries its pin, and a key the
// pin does not name is refused in both modes (STS-VC-0126). `oid4vc/siop.ts`
// asks it.
/**
 * Tells whether a `did:web` self-issued subject enrolled with no pinned key
 * is pinned to the key it signs in with the first time (trust on first use).
 *
 * @returns true in development mode
 */
function pinsSelfIssuedKeysOnFirstUse() {
  log.debug("Entering pinsSelfIssuedKeysOnFirstUse().");
  log.debug("Leaving pinsSelfIssuedKeysOnFirstUse().");
  return !isProduct();
}

// May a PERSON'S PUBLISHED did:web be minted on the address the request
// arrived at, when no public base URL is pinned (#1291)? The DID is FIXED
// when it is created and stored on the person's entry, so whatever base it
// is built on becomes part of a stored identifier for good. Development
// says yes and builds it on the request's base (`helpers.baseUrlOf()`), so a
// tester reaching the service as localhost can publish one. Product says no:
// a `Host` header must never become part of a stored identifier, so creating
// one is refused (STS-VC-0168) until `global.publicBaseUrl` (or the
// verifiable credentials application's advertised listener) pins the base.
// `oid4vc/person_did.ts` asks it.
// `common/profile_photo.ts` asks it (#719): a photo's address goes into tokens
// and onto the entry, so it is the same question as the DID's.
/**
 * Tells whether a profile photo's address may be built on the request's own
 * base URL when no public base URL is pinned.
 *
 * @returns true in development mode
 */
function mintsPhotoAddressesOnRequestAddress() {
  log.debug("Entering mintsPhotoAddressesOnRequestAddress().");
  log.debug("Leaving mintsPhotoAddressesOnRequestAddress().");
  return !isProduct();
}

/**
 * Tells whether a person's published `did:web` may be minted on the request's
 * own base URL when no public base URL is pinned.
 *
 * @returns true in development mode
 */
function mintsPersonDidsOnRequestAddress() {
  log.debug("Entering mintsPersonDidsOnRequestAddress().");
  log.debug("Leaving mintsPersonDidsOnRequestAddress().");
  return !isProduct();
}

// May a WebAuthn registration's ATTESTATION STATEMENT go unverified (#105,
// 2026-09-23)? `webauthn.attestationPolicy`'s default, `by-mode`, asks it:
// development records the statement's format and verifies nothing, as it
// always did — a client under test is entitled to send a statement nobody
// could verify and watch what the relying party does with it. Product
// verifies every statement that arrives (`verify-if-present`) and refuses
// one that does not verify. `off` is the setting that says "verify nothing",
// and only development honours it: product reads it as `by-mode`
// (`valueInForce()`, STS-CORE-0106) and refuses to write it (the `onlyWhile`
// marker, STS-CORE-0103). `authn/webauthn_attestation.ts` asks it.
/**
 * Tells whether a WebAuthn attestation statement may go unverified, as
 * `webauthn.attestationPolicy` `by-mode` or `off` asks.
 *
 * @returns true in development mode
 */
function acceptsUnverifiedAttestation() {
  log.debug("Entering acceptsUnverifiedAttestation().");
  log.debug("Leaving acceptsUnverifiedAttestation().");
  return !isProduct();
}

// May a DEVICE KEY be registered on the word of whoever presents it (#164
// decision 9, phase 2, 2026-09-26)? A key the device or its owner PRESENTS —
// a JWK proven on `/portal/devices`, a linked WebAuthn credential, a
// certificate request over EST or SCEP — carries an attestation statement or
// it does not, and a statement that does not verify against this realm's
// trust anchors proves nothing about where the key lives. Development
// registers such a key and records it `self-asserted`, because a client under
// test has no TPM, no StrongBox and no Secure Enclave. Product REFUSES it
// (STS-DEVICE-0024): a device register that anybody's software key can join
// is a register of claims. **An ADMINISTRATOR entering a key by value is not
// asked** — that is an administrator's act, recorded `proof: admin` and
// self-asserted in both modes, as SIOPv2's by-value enrolment is (#129).
// `common/device_enrolment.ts` and `common/cert_enrollment.ts` ask it.
/**
 * Tells whether a device key presented without a verifying attestation may be
 * registered, recorded as self-asserted. An administrator's entry by value is
 * not asked.
 *
 * @returns true in development mode
 */
function acceptsUnattestedDeviceKeys() {
  log.debug("Entering acceptsUnattestedDeviceKeys().");
  log.debug("Leaving acceptsUnattestedDeviceKeys().");
  return !isProduct();
}

// Must a TPM key attestation in a device certificate request be FRESH (#257,
// 2026-10-06)? draft-ietf-lamps-csr-attestation section 6.2 lets the CA
// "ignore attestations that are stale, or whose freshness cannot be
// determined", and draft-ietf-lamps-attestation-freshness gives EST a /nonce
// for the TPM to sign as TPM2_Certify's qualifyingData, which comes back as
// TPMS_ATTEST's extraData. Without it a captured statement — which says
// nothing more than that SOME TPM certified this key once — could be sent
// again, in a new request for the same key, by whoever holds the key now.
// Development records such a statement's freshness UNPROVEN and keeps its
// level, because a client under test may have no nonce exchange (and SCEP
// has none at all). Product REFUSES it (STS-DEVICE-0050).
// `common/cert_enrollment.ts` asks it.
/**
 * Tells whether a TPM key attestation must carry a live nonce this realm
 * issued (EST /nonce) for a device certificate to be issued.
 *
 * @returns true in product mode
 */
function requiresFreshKeyAttestation() {
  log.debug("Entering requiresFreshKeyAttestation().");
  log.debug("Leaving requiresFreshKeyAttestation().");
  return isProduct();
}

// Is an Android attestation whose REVOCATION could not be checked — no
// current Android attestation status list (#256), never fetched, failing, or
// stale — refused as unattested? Development records it attested with the
// reason, whatever the setting, because a client under test reaches no
// Google. Product does the same unless `devices.androidRevocationRequired`
// is on (off by default, so an install that cannot reach Google still
// attests), and then records the chain self-asserted — which
// `acceptsUnattestedDeviceKeys()` then refuses for a device key, and which
// makes a WebAuthn `android-key` statement untrusted.
// `common/attestation_revocation.ts` asks it.
/**
 * Tells whether an Android attestation whose revocation status could not be
 * checked is treated as unattested.
 *
 * @returns true in product mode with devices.androidRevocationRequired on
 */
function refusesUncheckedAttestationRevocation() {
  log.debug("Entering refusesUncheckedAttestationRevocation().");
  log.debug("Leaving refusesUncheckedAttestationRevocation().");
  return isProduct() &&
         config.value('devices.androidRevocationRequired') === true;
}

// Is a hardware credential refused while this process has not heard what the
// others wrote, so that a device reported lost at another node may be missing
// here (#3147; rcbj, 2026-12-23)? Product says yes: not knowing whether a
// device was stolen is not knowing that it was not. Development says no and
// answers from what it holds, so an outage does not stop a client under
// test. A block register that CANNOT BE READ refuses in both modes and is
// not this question. `common/device_blocks.ts` asks it, and
// `mgmt-api/hardware_tokens_api.ts` for the page that says so.
/**
 * Tells whether a passkey, client certificate or imported code token is
 * refused while this process cannot tell which devices were reported lost at
 * other nodes.
 *
 * @returns true in product mode
 */
function refusesWhileDeviceReportsUnheard() {
  log.debug("Entering refusesWhileDeviceReportsUnheard().");
  log.debug("Leaving refusesWhileDeviceReportsUnheard().");
  return isProduct();
}

// Is a hardware device that holds one person's credential refused to anybody
// else (#3168; rcbj, 2026-12-23)? Product says yes, unless the realm's
// passkey policy allows sharing: one holder's loss report takes every
// holder's credentials on the device. Development says no, so one test key
// can be registered to several test people. `common/hardware_tokens.ts` asks
// it.
/**
 * Tells whether a credential is refused on a hardware device that already
 * holds another person's.
 *
 * @returns true in product mode
 */
function refusesSharedHardware() {
  log.debug("Entering refusesSharedHardware().");
  log.debug("Leaving refusesSharedHardware().");
  return isProduct();
}

// May a password alone open a PASSWORD-ONLY DOOR for a person who holds, or
// is required to hold, a second factor (#101, 2026-09-22)? An LDAP simple
// bind, a WS-Security UsernameToken, SCIM and SSF HTTP Basic and EST Basic
// each authenticate with a password and have nowhere to ask for anything
// more (RFC 4513 section 5.1.3, the UsernameToken Profile, RFC 7617, RFC 7030
// section 3.2.3). So the rule comes from the ACCOUNT: NIST SP 800-63B section
// 4.2 puts an account bound to two factors at AAL2, and a verifier that takes
// one of them alone brings it down to AAL1. Development accepts the password
// there, as it accepts every password. Product refuses the person's own
// password at those doors — answered exactly as a wrong one — and accepts an
// APP PASSWORD scoped to the door instead (`common/app_passwords.ts`).
// `common/credentials.ts` asks it, in `secondFactorRefusal()`.
/**
 * Tells whether a password alone opens a password-only door (LDAP bind,
 * UsernameToken, SCIM, SSF and EST Basic) for a person who holds, or must hold,
 * a second factor; product accepts an app password there instead.
 *
 * @returns true in development mode
 */
function acceptsPasswordAloneFromSecondFactorAccounts() {
  log.debug("Entering acceptsPasswordAloneFromSecondFactorAccounts().");
  log.debug("Leaving acceptsPasswordAloneFromSecondFactorAccounts().");
  return !isProduct();
}

// May the KDC issue a ticket-granting ticket on a PASSWORD ALONE to a person
// who holds, or is required to hold, a second factor (#173, 2026-09-22)? The
// AS exchange is the sixth password door #101 found, and the one that CAN ask
// for more: RFC 6113 FAST carries RFC 6560 OTP pre-authentication, so a
// person proves their password AND their authenticator app's code in one AS
// exchange. Development says yes, as it accepts every password. Product says
// no: an AS-REQ pre-authenticated with the password alone (PA-ENC-TIMESTAMP,
// or FAST's PA-ENCRYPTED-CHALLENGE) is refused KDC_ERR_POLICY — AFTER the
// password verified, so a wrong one is still KDC_ERR_PREAUTH_FAILED and the
// refusal tells nobody without the password anything. `kerberos/krb5_kdc.js`
// asks it, through the key source (`kerberos/krb5_person_keys.ts`).
/**
 * Tells whether the KDC issues a ticket-granting ticket on a password alone to
 * a person who holds, or must hold, a second factor.
 *
 * @returns true in development mode
 */
function issuesTicketsOnPasswordAlone() {
  log.debug("Entering issuesTicketsOnPasswordAlone().");
  log.debug("Leaving issuesTicketsOnPasswordAlone().");
  return !isProduct();
}

// Is a person's Kerberos key derived below the iteration count a new one
// gets refused at the AS once the realm's grace has passed (#2618, rcbj's
// decision 1; ASVS 5.0.0 11.4.2)? Product says yes, after
// krb5.s2kIterationsGraceDays from the realm's first start of 1.2.0
// (`kerberos/krb5_s2k_grace.js`). Development never refuses one: its keys
// are made at RFC 8009's own count, and a client there is exercised against
// whatever it holds.
/**
 * Tells whether the KDC refuses a person's key derived below the count a
 * new key would get, once the realm's grace has passed.
 *
 * @returns true in product mode
 */
function refusesOutdatedKerberosKeys() {
  log.debug("Entering refusesOutdatedKerberosKeys().");
  log.debug("Leaving refusesOutdatedKerberosKeys().");
  return isProduct();
}

// Must a Kerberos trust FILTER SIDS to be used at all (#430, rcbj's decision
// 4)? Product says yes: a trust record with `quarantined` off would let the
// partner assert any SID it likes in a PAC this realm re-signs, and
// `kerberos/krb5_trusts.ts` does not honour one — unless the realm turns
// krb5.requireSidFilteringInProduct off, which is the operator saying so.
// Development uses such a record, as it uses every other configuration, so
// a client can be exercised against an unfiltered trust.
/**
 * Tells whether a Kerberos trust must filter SIDs (`quarantined`) to be
 * honoured, where the realm has not turned krb5.requireSidFilteringInProduct
 * off.
 *
 * @returns true in product mode
 */
function requiresSidFilteringOnTrusts() {
  log.debug("Entering requiresSidFilteringOnTrusts().");
  log.debug("Leaving requiresSidFilteringOnTrusts().");
  return isProduct();
}

// Does a way back into an account that asks for no passkey — a password
// reset link, an activation link, a recovery code, an emailed code or link —
// restore access to applications at once, for a person who holds a passkey
// (#724, 2026-10-19)? It is the DEFAULT of the passkey policy's
// `recoveryAssurance` row, never a rule of its own: a realm's row says
// otherwise in either mode. Development says yes (`any`), what this service
// did before the row existed. Product says no (`not-weaker`): the session a
// recovery leads to may only register a passkey satisfying the profile, and
// reaches no application until a passkey has signed the person in — rcbj's
// decision on #724, 2026-10-19 ("not-weaker in product is fine for now").
// `common/passkey_policy.ts` asks it for the built-in default.
/**
 * Tells whether an account recovery restores access before a passkey has
 * signed the person in, by default (`recoveryAssurance: any`).
 *
 * @returns true in development mode
 */
function recoversWeakerThanPasskeys() {
  log.debug("Entering recoversWeakerThanPasskeys().");
  log.debug("Leaving recoversWeakerThanPasskeys().");
  return !isProduct();
}

// May a federation partner's asserted NAME be matched straight onto an
// existing local person, which is `fedSubjectPolicy: any-existing` (#109,
// 2026-09-22)? Development says yes — it is what this service did before the
// policy existed, and a client whose partner sends only a name can still be
// exercised. Product says no, whatever the relationship says: OpenID Connect
// Core section 5.7 makes `iss` and `sub` the only claims a relying party may
// rely on as a stable identifier, and a name match lets any partner whose
// signature verifies sign in any local account it can name — `admin`
// included. `federation/federation_sp.ts` refuses such a sign-in
// (STS-FED-0094) and `federation/federation.js` refuses setting the value
// (STS-FED-0095).
/**
 * Tells whether a federation partner's asserted name may be matched onto an
 * existing local person (`fedSubjectPolicy: any-existing`).
 *
 * @returns true in development mode
 */
function matchesFederatedNames() {
  log.debug("Entering matchesFederatedNames().");
  log.debug("Leaving matchesFederatedNames().");
  return !isProduct();
}

// Does a NEW service-provider relationship create a directory entry for a
// partner's subject nobody has linked (#358)? Development says yes — a mock
// pointed at a partner is there to see the person arrive. Product says no:
// a partner is the one source of identities whose volume this service does
// not control, and creating them is the operator's act (`fedAutocreateUsers`
// written TRUE), not the default. A relationship that already stores TRUE
// or FALSE is that value in both modes; this predicate is only what a
// missing one, and a relationship created now, means.
/**
 * Tells whether a new federation relationship creates entries for unlinked
 * subjects (`fedAutocreateUsers`). A stored TRUE or FALSE wins in both modes.
 *
 * @returns true in development mode
 */
function defaultsFederatedAutocreate() {
  log.debug("Entering defaultsFederatedAutocreate().");
  log.debug("Leaving defaultsFederatedAutocreate().");
  return !isProduct();
}

// May a federation partner's SAML LogoutRequest or LogoutResponse arrive
// UNSIGNED (#167)? saml-profiles-2.0-os section 4.4.4.1 says a logout message
// on the HTTP-Redirect or HTTP-POST binding MUST be signed, and a signature
// that is present is verified in every mode. What development may relax is
// ABSENCE, and only on a relationship whose `fedRequireSignedLogout` is set
// off: a partner under test that cannot sign yet is otherwise impossible to
// point at this service. Product refuses the unsigned message whatever the
// relationship says — an unsigned LogoutRequest is anybody signing anybody
// out — and refuses the setting too (STS-FED-0132).
/**
 * Tells whether a federation partner's SAML logout message may arrive unsigned
 * on a relationship whose `fedRequireSignedLogout` is off. A present signature
 * is verified in every mode.
 *
 * @returns true in development mode
 */
function acceptsUnsignedFederatedLogout() {
  log.debug("Entering acceptsUnsignedFederatedLogout().");
  log.debug("Leaving acceptsUnsignedFederatedLogout().");
  return !isProduct();
}

// May a federation partner send an assertion or an ID Token IN CLEAR through
// the browser (#168)? A SAML 2.0 Response, a WS-Federation wresult and an
// OpenID Connect `id_token` by form_post all cross the user agent, its history
// and every TLS-terminating proxy on the way, and what they carry — a NameID,
// mail, groups — is personal data. Since #168 every relationship publishes an
// encryption key a partner can encrypt to. Development accepts plaintext, so a
// partner under test needs no key set up; product refuses it (STS-FED-0140)
// unless the relationship says `fedAllowUnencrypted`, whose documentation
// carries the warning. An ID Token redeemed over the back channel never
// crosses the browser and is not asked about.
/**
 * Tells whether a federation partner may send an assertion or ID Token in clear
 * through the browser; product requires `fedAllowUnencrypted` for that.
 *
 * @returns true in development mode
 */
function acceptsUnencryptedFederatedAssertions() {
  log.debug("Entering acceptsUnencryptedFederatedAssertions().");
  log.debug("Leaving acceptsUnencryptedFederatedAssertions().");
  return !isProduct();
}

// May the OpenID4VP Verifier certify the HOST A REQUEST ARRIVED AT as the
// dNSName of its `x509_san_dns` Client Identifier (#230), when neither
// `oid4vp.x509DnsName` nor `global.publicBaseUrl` names one? Development
// answers yes, which is what lets the bar door answer under every name a
// container stack reaches it by. Product answers no and refuses the request
// (STS-VC-0110): the Response URI is built from the same host, so whoever
// sent the Host header would be handed a Request Object this realm signed,
// under a certificate a wallet trusts, sending presentations to a host of
// their choosing.
/**
 * Tells whether the OpenID4VP Verifier may certify the host a request arrived
 * at as its `x509_san_dns` name when no setting names one.
 *
 * @returns true in development mode
 */
function certifiesRequestHost() {
  log.debug("Entering certifiesRequestHost().");
  log.debug("Leaving certifiesRequestHost().");
  return !isProduct();
}

// May a request object be UNSIGNED — `alg: none` — at the authorization
// endpoint (2026-09-13)? RFC 9101 section 4 says a request object is signed, or
// signed and then encrypted, and nothing else; OpenID Connect Core section 6.1
// still allows `none`, and a great many clients send one. Development accepts
// it — unless `oauth2.requireSignedRequestObject`, the client's
// `oauthRequireSignedRequestObject` or the authorization server's profile says a
// signed one is required, which RFC 9101 section 10.5 says turns `none` away —
// because a client under test that has only met a strict server has never run
// the code it is trying to debug. Product refuses it: an unsigned request
// object is query parameters with extra steps, and anybody can write one.
/**
 * Tells whether an unsigned (`alg: none`) request object is accepted at the
 * authorization endpoint, where nothing else requires a signed one.
 *
 * @returns true in development mode
 */
function acceptsUnsignedRequestObjects() {
  log.debug("Entering acceptsUnsignedRequestObjects().");
  log.debug("Leaving acceptsUnsignedRequestObjects().");
  return !isProduct();
}

// May a registered `request_uri` be dialled over plain HTTP, or answer with a
// media type other than `application/oauth-authz-req+jwt` or `application/jwt`
// (2026-09-13)? RFC 9101 section 5.2 makes a request_uri HTTPS and section 10.4
// asks the server to check what comes back. Development allows both, logged,
// because a client under test commonly serves its request object from a local
// listener with no certificate; product refuses both. What is fetched is ONLY
// ever a URI the client REGISTERED — `oauth-oidc/request_object.ts` argues that
// half, and no mode changes it.
/**
 * Tells whether a registered `request_uri` may be fetched over plain HTTP or
 * answer with another media type.
 *
 * @returns true in development mode
 */
function acceptsLooseRequestUris() {
  log.debug("Entering acceptsLooseRequestUris().");
  log.debug("Leaving acceptsLooseRequestUris().");
  return !isProduct();
}

// May a SAML 2.0 service provider's AuthnRequest — or LogoutRequest — arrive
// UNSIGNED (2026-09-17, #37)? This is what `saml2.requireSignedAuthnRequests`'s
// default, `auto`, resolves to. Development answers yes: most service
// providers under test send unsigned requests, and a refusal there removes the
// case they run. Product answers no — an unsigned request is an
// AssertionConsumerServiceURL, a NameIDPolicy and a RelayState anybody can
// write, and saml-profiles-2.0-os section 4.4.3.1 asks for a logout message to
// be authenticated. A signature that is PRESENT is verified against the
// service provider's registered certificate in BOTH modes, whatever this
// answers; `saml/request_signature.ts` argues why that half is not a mode.
/**
 * Tells whether a SAML 2.0 AuthnRequest or LogoutRequest may arrive unsigned:
 * what `saml2.requireSignedAuthnRequests` `auto` resolves to. A present
 * signature is verified in both modes.
 *
 * @returns true in development mode
 */
function acceptsUnsignedSamlRequests() {
  log.debug("Entering acceptsUnsignedSamlRequests().");
  log.debug("Leaving acceptsUnsignedSamlRequests().");
  return !isProduct();
}

// May an assertion be ENCRYPTED to a certificate nobody confirmed (2026-09-17,
// #37)? The certificate off a signed AuthnRequest's `ds:KeyInfo` is recorded
// as OBSERVED (`samlObservedSigningCertificate`) and is never a trust anchor
// for a signature in either mode. Development still encrypts to it when the
// entry holds no other certificate, which is the zero-configuration behaviour
// SAML 2.0 encryption has had since 2026-08-27. Product does not: the key in a
// request anybody can send is a key anybody can hold, and encrypting an
// assertion to it hands the assertion to whoever sent the request.
/**
 * Tells whether an assertion may be encrypted to a certificate only observed on
 * a signed AuthnRequest, when the entry holds no other.
 *
 * @returns true in development mode
 */
function encryptsToObservedCertificates() {
  log.debug("Entering encryptsToObservedCertificates().");
  log.debug("Leaving encryptsToObservedCertificates().");
  return !isProduct();
}

// May a Metadata Query (MDQ) lookup REGISTER a SAML 2.0 service provider
// nobody registered, on an answer no trust anchor verified (2026-09-23, #112)?
// A request from an unknown entityID starts a lookup (`saml/sp_metadata.ts`'s
// `queueMdqLookup()`), so what the answer may do is decided by whoever sends
// an AuthnRequest — anybody. Development answers yes: a service provider under
// test is registered by the responder the moment it asks, which is the
// zero-configuration behaviour MDQ has had since the #37 follow-up. Product
// answers no. A lookup a REQUEST started is not made at all for an unknown
// entityID unless the realm has `saml2.metadataTrustAnchors`, and then the
// answer registers the entity only when its signature verifies against one of
// them (draft-young-md-query-25 section 6.1 and draft-young-md-query-saml-25
// section 4.1 put a response's integrity in a signature the requester checks
// against a key it already holds). An OPERATOR's import is refused too with no
// anchor, unless `saml2.mdqImportWithoutAnchors` says otherwise. An entry that
// already exists is refreshed from MDQ as before in both modes.
/**
 * Tells whether a Metadata Query lookup may register a SAML 2.0 service
 * provider nobody registered, on an answer no trust anchor verified.
 *
 * @returns true in development mode
 */
function registersFromMetadataQuery() {
  log.debug("Entering registersFromMetadataQuery().");
  log.debug("Leaving registersFromMetadataQuery().");
  return !isProduct();
}

// Does this identity provider PUBLISH itself to a service provider nobody
// registered (2026-09-23, #112)? `/saml2/metadata/{sp}` and
// `/saml11/metadata/{rp}` mint a signed document naming an identity provider
// of its own for the segment, and the SSO, SLO and artifact endpoints under
// that segment answer for it. Development answers yes — a service provider
// can be pointed here before anything is provisioned, which is the mock's
// decision 1 in both profiles. Product answers no: every one of those paths
// is a 404 for a name that is not a registered service provider (SAML 2.0) or
// relying party (SAML 1.1), so this service signs no document about a party
// an operator never agreed to serve. The unscoped `/saml2/metadata` and
// `/saml11/metadata` are unchanged. A per-SP document is this service's own
// extension (SAML Metadata 2.0 section 4.1 defines one document per entity),
// so the 404 breaks no specification.
/**
 * Tells whether the per-provider SAML metadata and endpoints answer for a
 * service provider or relying party nobody registered.
 *
 * @returns true in development mode
 */
function publishesMetadataForUnregisteredProviders() {
  log.debug("Entering publishesMetadataForUnregisteredProviders().");
  log.debug("Leaving publishesMetadataForUnregisteredProviders().");
  return !isProduct();
}

// Does this service ISSUE a token to an application nobody registered
// (#496, rcbj 2026-10-06)? A WS-Trust AppliesTo and a WS-Federation wtrealm
// name the relying party a token is FOR. Development answers yes: a token is
// issued for any of them under the shared entityID, and the protocol's
// `seen()` files the application, which is how a relying party can be pointed
// here before anything is provisioned. Product answers no: an application
// nobody registered (no `appRegisteredBy` — an entry `seen()` filed in
// development is not a registration) is refused before anything is issued or
// recorded, in that protocol's own vocabulary, and an RST naming no AppliesTo
// at all is refused with it, because a token with no audience is one every
// relying party would be entitled to accept. The rule is rcbj's on #496: in
// product an unregistered application gets nothing but a 404 or its
// protocol's own "unknown application" error.
// The same question is asked of every door where a request names an
// application (#496, widened by rcbj the same day): an OAuth 2.0 client and
// an RFC 8693 target, a SAML service provider or relying party, a GNAP
// client — each refusing in its own protocol's words, each with its own row
// in REQUIREMENTS below. And (#505) of the two doors that name the party a
// token is FOR by an address rather than a client: an RFC 8707 resource and
// a GNAP access right's locations, through `common/registered_targets.ts`.
/**
 * Tells whether a token may be issued for an application nobody registered
 * (a WS-Trust AppliesTo, a WS-Federation wtrealm, an OAuth client, a SAML
 * service provider, a GNAP client, the target an RFC 8707 resource or a GNAP
 * location names), or for no application.
 *
 * @returns true in development mode
 */
function issuesToUnregisteredApplications() {
  log.debug("Entering issuesToUnregisteredApplications().");
  log.debug("Leaving issuesToUnregisteredApplications().");
  return !isProduct();
}

// Does this process embed the identity protocol debugger (2026-09-13)?
// `debugger.enabled` decides where it says `on` or `off`; its default, `auto`,
// is this predicate's own answer: yes in development, where the debugger is
// the other half of what this service is for, and no in product, where an
// operator should turn on a network relay deliberately rather than find one.
// Read against the DEFAULT realm's mode, because the listener and the child
// process belong to the process and not to a realm. See debugger/CLAUDE.md.
/**
 * Tells whether this process embeds the identity protocol debugger:
 * `debugger.enabled` where it says `on` or `off`, and under `auto` yes in
 * development.
 *
 * @returns true when the debugger is embedded
 */
function embedsProtocolDebugger() {
  log.debug("Entering embedsProtocolDebugger().");
  const asked = String(config.value('debugger.enabled') || 'auto');
  if (asked === 'on' || asked === 'off') {
    log.debug("Leaving embedsProtocolDebugger(). debugger.enabled=" + asked);
    return asked === 'on';
  }
  log.debug("Leaving embedsProtocolDebugger(). auto.");
  return isDevelopment();
}

// May the embedded debugger's api dial anything other than this service
// (2026-09-13)? Development answers yes — the debugger's own address guard
// still applies, with private networks allowed, which is how it reaches a
// Keycloak or a KDC beside this stack. Product answers no: the api child is
// handed an ALLOW-LIST of this service's own addresses plus
// `debugger.allowedDestinations`, because a relay that dials a caller's URL
// from inside an identity provider's network is the thing to not ship.
/**
 * Tells whether the embedded debugger's api is limited to an allow-list of this
 * service's own addresses and `debugger.allowedDestinations`.
 *
 * @returns true in product mode
 */
function limitsDebuggerDestinations() {
  log.debug("Entering limitsDebuggerDestinations().");
  log.debug("Leaving limitsDebuggerDestinations().");
  return isProduct();
}

// May an outbound request reach an address inside this service's own network
// without `security.outboundAllowedHosts` judging it? Development answers yes:
// a resource on localhost is the ordinary thing to dial there, and the
// connection is not pinned. Product answers no, and `listsInternalAddresses()`
// hands the question to the list (#2587): a loopback, private, link-local or
// reserved address is dialled only when an entry admits it — `private` and
// `loopback` by default — whoever named it, and a connection that is dialled
// is pinned to the address that was checked. An unlisted public IP is a
// separate question: the list refuses one in both modes, and `*` does not
// name it (`blocksPublicIpEndpoints()` is the product pin path for an address
// the list allowed). The hosts of this service's own risk downloads are
// exempt, and a cloud metadata address is refused in product either way.
/**
 * Tells whether an outbound request may reach an address inside this
 * service's own network without the outbound host list judging it.
 *
 * @returns true in development mode
 */
function dialsInternalAddresses() {
  log.debug("Entering dialsInternalAddresses().");
  log.debug("Leaving dialsInternalAddresses().");
  return !isProduct();
}

// Is a loopback, private, link-local or reserved address dialled only when
// `security.outboundAllowedHosts` admits it — by a group (`private`,
// `loopback`, `link-local`, `reserved`), a CIDR or the address itself
// (#2587)? Product answers yes, and resolves a name once and judges every
// address it resolves to. Development answers no and dials every internal
// address unpinned, as it always did: a narrow list written there for a
// test still reaches the listener on localhost.
/**
 * Tells whether an internal address is dialled only when the outbound host
 * list admits it.
 *
 * @returns true in product mode
 */
function listsInternalAddresses() {
  log.debug("Entering listsInternalAddresses().");
  const listed = isProduct();
  log.debug("Leaving listsInternalAddresses(). " + listed);
  return listed;
}

/**
 * Tells whether product pins, and refuses, a literal public IP the
 * outbound list did not have to refuse on its own.
 *
 * The list refuses an unlisted public IP in both modes, and `*` does not
 * name one. A host name the list allowed that resolves to a public address
 * is still dialled. The hosts of this service's own risk downloads are
 * exempt in `federation/federation_http.ts`. Development does not pin.
 *
 * @returns true in product mode
 */
function blocksPublicIpEndpoints() {
  log.debug("Entering blocksPublicIpEndpoints().");
  const blocked = isProduct();
  log.debug("Leaving blocksPublicIpEndpoints(). " + blocked);
  return blocked;
}

// May an outbound request go out over TLS WITHOUT verifying the certificate
// of whoever answers (#171, 2026-09-23)? Four families send something across
// the network to an address somebody configured or registered — GNAP's push
// finish, SSF push delivery, federation's back channels and the XACML PEP
// nudge — and each has a `…SkipTlsVerification` setting for the one case it
// exists for: a listener on a developer's machine with a certificate nothing
// trusts. Development answers yes and the setting is honoured, with a warning
// on every request. Product answers no: the setting is IGNORED (logged once
// with the family's code) and refused on write, because RFC 9635 section
// 11.1, RFC 8935 and BCP 195 (RFC 9325) all require the peer to be
// authenticated, and an unverified session gives none of that protection. A
// private CA is reached with the family's `…CaFile` instead, with
// verification on. SPIRE's `skip_kubelet_verification`
// (`spiffe.k8sSkipKubeletVerification`) asks this too. `common/outbound_tls.ts`
// is the one place it is asked.
/**
 * Tells whether a family's `…SkipTlsVerification` setting is honoured, so an
 * outbound request goes out without verifying the peer's certificate.
 *
 * @returns true in development mode
 */
function skipsOutboundTlsVerification() {
  log.debug("Entering skipsOutboundTlsVerification().");
  log.debug("Leaving skipsOutboundTlsVerification().");
  return !isProduct();
}

// WHICH SUITES AN OUTBOUND TLS CONNECTION OFFERS BY DEFAULT (ASVS 5.0.0
// 12.1.2, 2026-12-01). `outboundTls.defaultProfile`'s `auto` is the built-in
// `forward-secret` profile in product — the TLS 1.3 suites and the four ECDHE
// AES-GCM TLS 1.2 suites, hybrid ML-KEM groups first — and `node-default` in
// development, which sets nothing and so offers node's own list, as every
// outbound connection did before. `common/outbound_tls_profiles.ts` asks.
// THE PROCESS'S MODE, NEVER THE AMBIENT REALM'S: outbound connections are
// pooled across realms (undici per origin, the database, the secret store),
// so a connection a development realm opened would be lent to a product
// realm's request. A product realm in a development process names
// `forward-secret` in `outboundTls.defaultProfile` instead.
/**
 * Tells whether `auto`, the default outbound TLS profile, restricts the
 * suites to the forward-secret AEAD ones.
 *
 * @returns true when the process (the default realm) is in product mode
 */
function restrictsOutboundTlsSuites() {
  log.debug("Entering restrictsOutboundTlsSuites().");
  log.debug("Leaving restrictsOutboundTlsSuites().");
  return String(config.processValue('global.mode') || DEVELOPMENT) ===
    PRODUCT;
}

// May an outbound request go out over PLAIN HTTP to an address that is not
// this host (#171)? The same four families, each with a `…AllowHttp` setting.
// Development answers yes where that setting is on. Product answers no, and
// the one exception is decided by the family, not here: GNAP's push finish may
// still go to a loopback address, because RFC 9635 section 2.5.2.1 (and RFC
// 8252 for native clients) names loopback as a legitimate place for a client
// instance to listen — `STS-GNAP-0103`'s rule, unchanged. SSF, federation and
// XACML have no such text and refuse plain http outright in product.
/**
 * Tells whether an outbound request may go out over plain HTTP where the
 * family's `…AllowHttp` setting is on. A family may still allow loopback in
 * product.
 *
 * @returns true in development mode
 */
function dialsPlainHttpOutbound() {
  log.debug("Entering dialsPlainHttpOutbound().");
  log.debug("Leaving dialsPlainHttpOutbound().");
  return !isProduct();
}

// Is a message the mail channel sends KEPT and shown on the console instead
// of sent (#63)? Development answers yes: `mail.transport` `default` is the
// capture transport there, and `capture` may be chosen outright. Product
// answers no: `default` sends through the transport whose settings are
// configured, or nothing (common/mail.ts, `resolveTransport()`), and
// `capture` is refused on write and at
// start (STS-MAIL-0003), because a captured message keeps its body and a
// password reset link on Monitoring → Mail is a credential shown to whoever
// may read that page.
/**
 * Tells whether a message the mail channel sends may be kept and shown on the
 * console instead of sent.
 *
 * @returns true in development mode
 */
function capturesMail() {
  log.debug("Entering capturesMail().");
  log.debug("Leaving capturesMail().");
  return !isProduct();
}

// May a secret push destination be a FILE on this container's disk (#221 P3)?
// rcbj's answer 5 on #221: the file destination is for development mode only.
// Development answers yes — it is how the test suite exercises a rotation
// without a secrets manager. Product answers no: a destination naming
// `file` is reported unusable, and a push to it is refused
// (STS-SECDEST-0006), because a password written to the service's own disk
// is not in a secrets manager.
/**
 * Tells whether a secret push destination may write a file on this
 * container's disk rather than to a secrets manager.
 *
 * @returns true in development mode
 */
function acceptsFileSecretDestinations() {
  log.debug("Entering acceptsFileSecretDestinations().");
  log.debug("Leaving acceptsFileSecretDestinations().");
  return !isProduct();
}

// May a link this service MAILS be built on the listener's configured address
// when `global.publicBaseUrl` is empty (#63)? Never on the request's — a link
// in a message is not answered to whoever asked, so a `Host` header it came
// from would let anybody choose where a password reset link points. Development
// answers yes and builds https://<global.host or localhost>:<global.port>;
// product answers no and refuses to mail a link at all until the operator
// pins the public base URL (STS-MAIL-0015).
/**
 * Tells whether a mailed link may be built on the listener's configured address
 * when `global.publicBaseUrl` is empty; never on the request's.
 *
 * @returns true in development mode
 */
function mailsLinksFromListenerAddress() {
  log.debug("Entering mailsLinksFromListenerAddress().");
  log.debug("Leaving mailsLinksFromListenerAddress().");
  return !isProduct();
}

// Is an RFC 9728 protected resource metadata document that fails a MUST a
// client applies accepted with a warning (2026-09-13)? Two of them: section
// 3.3's `resource` matching the well-known URL the document was fetched from,
// and section 2's https scheme for a resource identifier. Development warns
// and imports; product refuses. A document that is MALFORMED — the wrong JSON
// types, no `resource` — is refused in both, because shape is not a mode.
/**
 * Tells whether an RFC 9728 protected resource metadata document that fails a
 * MUST a client applies is imported with a warning. A malformed one is refused
 * in both modes.
 *
 * @returns true in development mode
 */
function acceptsNonconformingResourceMetadata() {
  log.debug("Entering acceptsNonconformingResourceMetadata().");
  log.debug("Leaving acceptsNonconformingResourceMetadata().");
  return !isProduct();
}

// May `adminApi.authRequired` be turned OFF, opening the management API to
// anybody who can reach the port (#446, 2026-10-05)? Since 2026-09-09 that
// setting — on by default, in both modes — puts an access token in front of
// `/admin-api`. Development may turn it off: it is what a test drives and the
// way back in when nobody can mint a token. **Product may not.** Until #446
// product fell back to the console's session and roles with the setting off
// (`gatesManagementApi()`, #411); the console is becoming a static
// application whose only gate IS this API's, so a setting that opened the
// API would open the console with it, and a console session is no longer a
// thing to fall back on. The row carries the `onlyWhile` marker on this
// predicate: `false` is refused on write in product (STS-CORE-0103) and
// ignored where it is read (`valueInForce()`, STS-CORE-0106). The way back
// in for a product deployment is `adminApi.clientSecret`, pinned before the
// start.
/**
 * Tells whether `adminApi.authRequired` may be turned off, which opens the
 * management API to anybody who can reach the port.
 *
 * @returns true in development mode
 */
function opensManagementApi() {
  log.debug("Entering opensManagementApi().");
  log.debug("Leaving opensManagementApi().");
  return !isProduct();
}

// ---------------------------------------------------------------------------
// THE FOUR GATES THAT WERE ALREADY ON, AND WHY THE MODE DOES NOT MOVE THEM.
//
// **`admin.authRequired`, `scim.authRequired`, `spiffe.authRequired` and
// `ssf.authRequired` ALL DEFAULTED TO `true`.** They existed so that an
// operator could turn a gate OFF, which is a thing a mock wants and a product
// must not offer — so what "moving them to the mode" means is that the gate is
// now UNCONDITIONAL and the setting that could disable it is gone.
//
// **THEY RETURN `true` IN BOTH MODES, AND THAT IS THE POINT RATHER THAN AN
// OVERSIGHT.** A first draft had them answer `isProduct()`, which turned four
// gates OFF in development and was caught within the hour by the console suite
// — a reader's form POST answered 303 where it must answer 403, because with
// the gate off everybody may do everything. Development mode is what this
// service always did, and what it always did was require a sign-in at all four.
//
// **WHAT THE MODE ACTUALLY CHANGES AT THESE DOORS IS `verifiesCredentials()`.**
// The gate asks who you are in both modes; only in product mode is the answer
// checked. That is the distinction the whole file exists to keep: a turnstile
// and a lock are different, and this service has always had the turnstile.
// ---------------------------------------------------------------------------

// Is a sign-on session and a role required at the console? Was
// `admin.authRequired`, which defaulted to on.
/**
 * Tells whether a sign-on session and a role are required at the console:
 * always.
 *
 * @returns true in both modes
 */
function gatesConsole() {
  log.debug("Entering gatesConsole().");
  log.debug("Leaving gatesConsole().");
  return true;
}

// Is a credential required at /scim/v2? Was `scim.authRequired`, on by default,
// because those endpoints create and DELETE accounts.
/**
 * Tells whether a credential is required at `/scim/v2`: always.
 *
 * @returns true in both modes
 */
function gatesScim() {
  log.debug("Entering gatesScim().");
  log.debug("Leaving gatesScim().");
  return true;
}

// Is a credential required at the Shared Signals endpoints? Was
// `ssf.authRequired`, on by default. A stream is an agreement to be SENT
// security events about people, so an ungated one is a subscription anybody can
// take out.
/**
 * Tells whether a credential is required at the Shared Signals endpoints:
 * always.
 *
 * @returns true in both modes
 */
function gatesSharedSignals() {
  log.debug("Entering gatesSharedSignals().");
  log.debug("Leaving gatesSharedSignals().");
  return true;
}

// Is an X509-SVID over mutual TLS required at the SPIRE Server API? Was
// `spiffe.authRequired`, on by default, because what comes out of that surface
// is a credential another service will believe.
//
// **The Workload API is deliberately NOT on this list and must never be**: its
// specification says it MUST NOT authenticate a caller, because a workload has
// no root of trust until that call gives it one. What it lacks there is
// ATTESTATION, not authentication, and no mode changes that.
/**
 * Tells whether an X509-SVID over mutual TLS is required at the SPIRE Server
 * API: always. The Workload API is deliberately not gated.
 *
 * @returns true in both modes
 */
function gatesSpireServerApi() {
  log.debug("Entering gatesSpireServerApi().");
  log.debug("Leaving gatesSpireServerApi().");
  return true;
}

// Does a risk decision only OBSERVE (#62 P3, 2026-09-22)? Development says
// yes unless `risk.enforceInDevelopment` is set: the issuance policy is asked
// with the risk facts and what it decides is recorded, and the roles alone
// decide the issuance — a client under test from a fresh container, a new
// address and an unfamiliar TLS stack would otherwise be asked for a second
// factor it has never heard of. Product says no: a Deny the policy's risk
// obligation carries is kept. The RULES are policy (`ou=policies`); this is
// only whether their risk Deny is kept. `risk/risk_engine.ts` asks it.
/**
 * Tells whether a risk decision only observes: the policy's risk Deny is
 * recorded, and the roles alone decide the issuance.
 *
 * @returns true in development mode
 */
function observesRiskOnly() {
  log.debug("Entering observesRiskOnly().");
  log.debug("Leaving observesRiskOnly().");
  return !isProduct();
}

// Does a RECEIVER here refuse a Security Event Token whose signature does
// not verify (#117, 2026-09-23)? Product says yes, whatever
// `ssf.receiveRequireSignature` says: an unverified SET was an
// unauthenticated write into a stored inbox, and since #62 the console and
// portal ACT on what they receive (they act only on a verified one, but a
// product inbox should not hold forgeries either). Development keeps the
// debugger's posture — accept it and say why it did not verify, which is the
// question a person testing a transmitter is asking — unless the setting
// turns the refusal on. `ssf/ssf_receivers.ts` and `ssf/ssf_transmitters.ts`
// ask it.
/**
 * Tells whether a receiver here refuses a Security Event Token whose signature
 * does not verify.
 *
 * @returns true in product mode, or where `ssf.receiveRequireSignature` is on
 */
function refusesUnverifiedSignals() {
  log.debug("Entering refusesUnverifiedSignals().");
  log.debug("Leaving refusesUnverifiedSignals().");
  return isProduct() || config.value('ssf.receiveRequireSignature') === true;
}

// Does a surface's reaction to a RECEIVED signal only OBSERVE (#62,
// 2026-09-22)? This service's own console and portal receive the CAEP and
// RISC events it transmits, and the `signal-response` policy decides which
// of them end the surface's own sessions for the person named. Development
// records what the policy permitted and ends nothing, unless
// `ssf.actOnSignalsInDevelopment` is on — a suite driving the console emits
// events about the very people it is signed in as. Product takes them.
// `ssf/ssf_receivers.ts` asks it.
/**
 * Tells whether a surface's reaction to a received signal only observes, ending
 * no session.
 *
 * @returns true in development mode unless `ssf.actOnSignalsInDevelopment` is
 * on
 */
function observesSignalsOnly() {
  log.debug("Entering observesSignalsOnly().");
  log.debug("Leaving observesSignalsOnly().");
  return !isProduct() &&
         config.value('ssf.actOnSignalsInDevelopment') !== true;
}

// ---------------------------------------------------------------------------
// WHAT THE MODE CHANGES, as data rather than as prose — so that /admin/mode,
// GET /admin-api/mode and this file cannot come to disagree about what product
// mode does. The page renders this; nothing writes the list twice.
// ---------------------------------------------------------------------------
/**
 * What the mode changes, as data: one row per requirement with its `id`,
 * `what`, the `development` and `product` behaviour and `where` it is enforced.
 * `/admin/mode` and the management API render it.
 */
const REQUIREMENTS = [
  { id: 'cell-key',
    what: 'Each cell of a service deployed as cells seals what it stores ' +
          'under a key of its own',
    development: 'A cell with no keys.cellKekProvider seals its rows under ' +
                 'the service key-encryption key, so its rows would open in ' +
                 'any cell — acceptable for cells tested on one machine.',
    product: 'A cell with no cell key does not start (STS-CELL-0003). The ' +
             'people homed in a cell and what it mints are sealed under a ' +
             'key that lives only in its region, and opens in no other ' +
             'cell (#98). Single-cell mode is unaffected.',
    where: 'persistence/persistence.js, common/keystore.js' },
  { id: 'credentials',
    what: 'A presented password is verified',
    development: 'No password is checked in any protocol. The sign-in screen ' +
                 'accepts anything, an LDAP bind accepts any DN with any ' +
                 'password, a WS-Security UsernameToken is read for its name ' +
                 'and not its secret, SCIM Basic passes on any pair, and ' +
                 'WS-Trust issues to a caller that presented nothing or an ' +
                 'unsigned SAML assertion.',
    product: 'Verified against the hashed `userPassword` on the person\'s ' +
             'directory entry, at every one of those doors. A person with no ' +
             '`userPassword` set cannot sign in at all. The OAuth 2.0 ' +
             'password grant does not exist in product mode, which implies ' +
             'RFC 9700 mode (section 2.4). ' +
             'WS-Trust requires a credential, and accepts an assertion only ' +
             'when this realm signed it and it is inside its Conditions.',
    where: 'common/credentials.ts, ws-trust/wstrust.ts, oauth-oidc/oauth2.ts' },
  { id: 'credential-issuer-tokens',
    what: 'An OpenID4VCI endpoint accepts only an access token this realm ' +
          'can verify',
    development: 'The credential, deferred credential and notification ' +
                 'endpoints accept any access token and read its claims ' +
                 'unverified — OpenID4VCI lets the authorization server be ' +
                 'somebody else — so a wallet can be pointed at this issuer ' +
                 'with a token from anywhere.',
    product: 'A token that does not verify against this realm\'s signing ' +
             'key, or that this realm revoked, is refused invalid_token ' +
             '(HTTP 401) before anything is issued.',
    where: 'oid4vc/vc_issuer.ts, oauth-oidc/dpop.ts' },
  { id: 'credential-configuration-authorized',
    what: 'The credential endpoint issues only a configuration the access ' +
          'token authorizes',
    development: 'A credential_configuration_id this issuer offers is ' +
                 'issued on any access token, because a token from another ' +
                 'authorization server is read unverified and its scope ' +
                 'names that server\'s scopes.',
    product: 'The token\'s scope must carry the configuration\'s scope, ' +
             'or its authorization_details an openid_credential entry for ' +
             'that credential_configuration_id; otherwise the request is ' +
             'refused unknown_credential_configuration (HTTP 400, ' +
             'STS-VC-0188) and nothing is issued (#2583).',
    where: 'oid4vc/vc_issuer.ts' },
  { id: 'unverified-signals',
    what: 'A received Security Event Token whose signature does not verify ' +
          'is refused',
    development: 'The console\'s and portal\'s own ' +
                 'receivers accept it, record it and say why it did not ' +
                 'verify — the debugger\'s posture — unless ' +
                 'ssf.receiveRequireSignature is on. Nothing acts on it. A ' +
                 'federation partner\'s Shared Signals, pushed to ' +
                 '/federation/signals/{id} or polled, are treated the same: ' +
                 'an unverified SET is recorded on the relationship\'s ' +
                 'inbox as unverified and acted on in no way, unless ' +
                 'ssf.receiveRequireSignature is on.',
    product: 'The console\'s and portal\'s receivers answer 400 ' +
             'invalid_key, whatever ssf.receiveRequireSignature says ' +
             '(#117), and keep it on their inbox marked refused. ' +
             'A federation partner\'s unverified SET is refused ' +
             'invalid_key too — HTTP 400 to a push to ' +
             '/federation/signals/{id}, and in setErrs on the next poll ' +
             'request for a polled one — kept on the relationship\'s inbox ' +
             'marked refused, and never acted on.',
    where: 'ssf/ssf_receivers.ts, ssf/ssf_transmitters.ts' },
  { id: 'signal-reactions',
    what: 'What this service\'s own console and portal do with a CAEP or ' +
          'RISC event they receive is done',
    development: 'A verified event is recorded on the surface\'s signal ' +
                 'inbox with what the signal-response policy permitted, and ' +
                 'nothing is ended, unless ssf.actOnSignalsInDevelopment is ' +
                 'on.',
    product: 'A verified event the signal-response policy permits — ' +
             'session-revoked, credential-change, a RISC account or ' +
             'credential event, a risk-level-change to HIGH, by default — ' +
             'ends the receiving surface\'s own sessions for the person it ' +
             'names. An unverified event is never acted on in either mode.',
    // The policy is xacml_signal_pep.ts's; ssf_transmitters.ts asks the
    // same predicate before a federation partner's signal is acted on.
    where: 'ssf/ssf_receivers.ts, xacml/xacml_signal_pep.ts, ' +
           'ssf/ssf_transmitters.ts' },
  { id: 'risk-decisions',
    what: 'The issuance policy\'s decisions on the RISK of an ' +
          'authentication are enforced',
    development: 'Every sign-in is assessed and the issuance policy is ' +
                 'asked with its risk facts, and what it decides is recorded ' +
                 'on the assessment — but a risk Deny is set aside and the ' +
                 'roles alone decide, unless risk.enforceInDevelopment is on.',
    product: 'A risk Deny is kept: an authentication the policy refuses on ' +
             'risk (HIGH, by default) is refused, and one it asks a step-up ' +
             'of (MEDIUM) is asked for a second factor or a security key ' +
             'where the door can ask, and refused where it cannot. When a ' +
             'person\'s risk changes, the reactions the risk-response ' +
             'policy permits are taken — ending everything at HIGH, RISC ' +
             'credential-compromise; development announces the change and ' +
             'records the rest as observed.',
    where: 'risk/risk_engine.ts, xacml/xacml_role_pep.ts, ' +
           'common/issuance_gate.js, authn/authn.ts' },
  { id: 'token-exchange-tokens',
    what: 'An RFC 8693 token exchange accepts only a subject_token and ' +
          'actor_token this realm can verify',
    development: 'A subject_token this realm cannot verify is read for its ' +
                 'name and exchanged anyway, and an actor_token is read and ' +
                 'never verified, so a client can drive the grant with a ' +
                 'token from any issuer.',
    product: 'Both must verify against this realm\'s signing key, be ' +
             'unexpired and not revoked, or the exchange is refused ' +
             'invalid_request (HTTP 400, RFC 8693 section 2.2.2).',
    where: 'oauth-oidc/oauth2.ts' },
  // #108 (2026-09-23). `may_act` is not a row: it is honoured in both modes.
  { id: 'delegation-policy',
    what: 'Who may act for whom is decided at WS-Trust OnBehalfOf / ActAs ' +
          'and the RFC 8693 token exchange',
    development: 'Every delegation is issued. The policy is still asked and ' +
                 'its answer is recorded on the act on /admin/delegation as ' +
                 '"would have been refused: ...", and an exchange may ask ' +
                 'for a scope wider than its subject_token\'s.',
    product: 'The issuance policy decides (#186), from the delegation ' +
             'attributes (appAllowedToDelegateTo, appAllowedToActOnBehalfOf, ' +
             'appDelegationSubjectGroup, appDelegationSemantics, ' +
             'appNotDelegated on application entries; stsNotDelegated, ' +
             'stsDelegationSemantics, delegation.protectedGroups and the ' +
             'console roster for people). A refusal is ' +
             'invalid_request or invalid_target (RFC 8693 section 2.2.2) or ' +
             'a wst:RequestFailed SOAP Fault (WS-Trust 1.4 section 11). A ' +
             'person acts only holding delegation.actorRole, and ' +
             'an exchange may not widen its subject_token\'s scope ' +
             '(invalid_scope).',
    where: 'common/delegation_policy.ts, oauth-oidc/oauth2.ts, ' +
           'ws-trust/wstrust.ts' },
  // #110 (2026-09-22). The protected scopes are not a row: they are held to
  // the declaration in both modes, which is what a mode does not change.
  { id: 'declared-scopes',
    what: 'A client is issued only the scopes it declared',
    development: 'Any scope a client asks for is issued, whatever its ' +
                 '`oauthAllowedScope` lists. In BOTH modes admin:read, ' +
                 'admin:write, the SCIM and Shared Signals scopes and the ' +
                 'debugger permission are issued only to a client whose ' +
                 '`oauthAllowedScope` lists them.',
    product: 'A scope outside the client\'s `oauthAllowedScope` is refused ' +
             'invalid_scope at the authorization, pushed authorization and ' +
             'token endpoints (STS-OAUTH-0578) and taken off a refresh or an ' +
             'exchange. A client that lists nothing gets what ' +
             'oauth2.undeclaredClientScopes says: openid alone by default ' +
             '(ASVS 5.0.0 10.4.11); identity adds profile, email, address ' +
             'and phone; legacy, what an upgraded store keeps, adds ' +
             'offline_access and this realm\'s OpenID4VCI scopes too. A ' +
             'scope naming an application or a delegated permission keeps ' +
             'its own rules.',
    where: 'common/scope_policy.ts, oauth-oidc/oauth2.ts, ' +
           'gnap/gnap_grants.ts' },
  { id: 'declared-protocols',
    what: 'An application is issued nothing through a protocol it is not ' +
          'declared for',
    development: 'appAllowedProtocol is a description: a token, assertion ' +
                 'or ticket is issued whichever protocol asked.',
    product: 'The issuance policy\'s protocol-not-declared rule refuses an ' +
             'issuance through a protocol family the application is not ' +
             'declared for (STS-XACML-0084): an ID Token to an application ' +
             'declared for OAuth 2.0 alone, a SAML assertion to one ' +
             'declared for OpenID Connect. An application declared for ' +
             'nothing is not refused.',
    where: 'common/issuance_gate.js, xacml/xacml_role_pep.ts, ' +
           'xacml/xacml_templates.ts' },
  // #2220 (ASVS 5.0.0 1.3.12): the same in both modes; what a realm still
  // holds from before the rule is carried as data, accessTypeSchemaWaivers().
  { id: 'access-type-schemas',
    what: 'An access type\'s JSON Schema is held to a subset, and each ' +
          'of its patterns to a bound',
    development: 'A definition written through the console or the ' +
                 'management API keeps its schema to the keywords a limits ' +
                 'schema may use, and every pattern to the bound on a ' +
                 'regular expression; anything else is refused ' +
                 '(STS-REG-0374). One stored before that rule is still ' +
                 'used as stored, and this row reports ASVS 5.0.0 1.3.12 ' +
                 'as not met for it.',
    product: 'The same.',
    where: 'common/applications.js, common/pattern_safety.js' },
  { id: 'uncatalogued-access',
    what: 'A GNAP access right is granted only of a type the access-type ' +
          'catalogue declares',
    development: 'A right of a type no resource application declares ' +
                 '(oauthAuthorizationDetailsType) is granted as the client ' +
                 'asked for it.',
    product: 'The issuance policy\'s gnap-type-not-catalogued rule refuses ' +
             'it at the grant endpoint (request_denied, STS-GNAP-0810). RFC ' +
             '9396 authorization_details refuse an undeclared type in both ' +
             'modes, as section 5 requires.',
    where: 'gnap/gnap_rights.ts, xacml/xacml_templates.ts, ' +
           'oauth-oidc/authorization_details.ts' },
  { id: 'delegated-permissions',
    what: 'A delegated permission is issued only to a client granted it',
    development: 'An ungranted permission is honoured and recorded as ' +
                 'ungranted, unless oauth2.delegatedPermissionsEnforced is ' +
                 'on.',
    product: 'Refused invalid_scope (STS-OAUTH-0155) whatever ' +
             'oauth2.delegatedPermissionsEnforced says: the grant is ' +
             '`oauthDelegatedPermission` on the client\'s entry.',
    where: 'oauth-oidc/oauth2.ts, common/app_permissions.ts' },
  { id: 'federated-name-match',
    what: 'A federation partner signs in only the person its subject is ' +
          'linked to',
    development: 'A relationship may set fedSubjectPolicy to any-existing, ' +
                 'which matches the name the partner asserted straight onto ' +
                 'a local person — any person, an administrator included ' +
                 'unless fedMayAssertAdministrators is off (the default). ' +
                 'Every other policy behaves as it does in product.',
    product: 'any-existing is refused, at the relationship (STS-FED-0095) ' +
             'and at the sign-in (STS-FED-0094). A partner signs in the ' +
             'entry its (issuer, subject) is linked to; an unlinked subject ' +
             'naming an existing person must first sign in here as that ' +
             'person (link-at-first-sign-in, the default), or is refused ' +
             '(pre-linked). Development and product both keep the rules and ' +
             'the console-administrator refusal.',
    where: 'federation/federation_sp.ts, federation/federation_links.ts, ' +
           'federation/federation.js' },
  { id: 'federated-autocreate',
    what: 'A new federation relationship creates a directory entry for a ' +
          'partner subject nobody has linked',
    development: 'fedAutocreateUsers is written TRUE when the relationship ' +
                 'is created, and a relationship that does not store the ' +
                 'attribute creates. A stored FALSE still creates nobody.',
    product: 'fedAutocreateUsers is written FALSE when the relationship is ' +
             'created, and a missing attribute creates nobody ' +
             '(STS-FED-0090). A relationship that already stores TRUE keeps ' +
             'creating until it is edited. link-at-first-sign-in still ' +
             'links an existing mapped person in both modes.',
    where: 'common/mode.js, federation/federation.js, ' +
           'federation/federation_sp.ts' },
  { id: 'federated-logout-signature',
    what: 'A federation partner\'s SAML sign-out is signed by that partner',
    development: 'A relationship whose fedRequireSignedLogout is set off ' +
                 'accepts an UNSIGNED LogoutRequest or LogoutResponse from ' +
                 'its partner. A signature that is present is verified ' +
                 'against fedSigningCertificate exactly as in product, and ' +
                 'the setting is on for every relationship unless somebody ' +
                 'turns it off.',
    product: 'Every SAML logout message from a partner must be signed and ' +
             'verify against the relationship\'s certificate ' +
             '(saml-profiles-2.0-os section 4.4.4.1): an unsigned one is ' +
             'refused (STS-FED-0115) whatever fedRequireSignedLogout says, ' +
             'and turning the setting off is refused (STS-FED-0132).',
    where: 'federation/federation_slo.ts, federation/federation.js' },
  { id: 'federated-assertion-encryption',
    what: 'A federation partner\'s assertion or front-channel ID Token is ' +
          'encrypted to the relationship\'s own key',
    development: 'A SAML 2.0 or WS-Federation assertion, or an OpenID ' +
                 'Connect id_token by form_post, is accepted in clear. One ' +
                 'that IS encrypted is decrypted and held to the same ' +
                 'algorithm list as in product.',
    product: 'A plaintext assertion or front-channel ID Token is refused ' +
             '(STS-FED-0140) unless the relationship sets ' +
             'fedAllowUnencrypted, which is documented with a warning. ' +
             'AES-CBC, rsa-1_5 and RSA1_5 are refused in both modes ' +
             '(STS-FED-0139).',
    where: 'federation/federation_encryption.ts, federation/federation_sp.ts' },
  { id: 'passkey-first-use',
    what: 'The sign-in screen does not enrol a passkey for somebody ' +
          'who has not proved who they are',
    development: 'A passwordless sign-in naming somebody who holds no ' +
                 'passkey enrols one on the spot, with no password read ' +
                 '— the first person to claim a name gets it.',
    product: 'It is refused. A passkey is added on /portal/keys behind ' +
             'a session, by an activation link, or by an operator.',
    where: 'authn/authn.ts' },
  // ASVS 5.0.0 6.3.8 (2026-11-30).
  { id: 'passkey-holders-hidden',
    what: 'A passwordless sign-in does not say whether the name typed ' +
          'holds a passkey',
    development: 'A name holding no passkey is offered the enrolment ' +
                 'ceremony, so the screen shows which names hold one, and ' +
                 'a failed passkey is refused naming the check that failed.',
    product: 'Every name gets an assertion ceremony: a holder\'s ' +
             'passkeys, or credential ids derived from the name that no ' +
             'authenticator holds. A failed answer is refused in one ' +
             'sentence either way, and the check that failed is recorded ' +
             'in the log and the audit log.',
    where: 'authn/authn.ts' },
  // #693 (2026-10-20).
  { id: 'siop-did-web-pin',
    what: 'A did:web self-issued subject signs in only with a key pinned ' +
          'when it was enrolled',
    development: 'A did:web enrolled before key pinning, with no key ' +
                 'pinned, signs in with the key its document names on its ' +
                 'next sign-in, and that key is pinned then (trust on first ' +
                 'use), with a log line and an audit row.',
    product: 'That sign-in is refused (STS-VC-0127), audited, and the ' +
             'person enrols the DID again by proving it on ' +
             '/portal/self-issued. In both modes a key the pin does not ' +
             'name is refused (STS-VC-0126).',
    where: 'oid4vc/siop.ts' },
  // #1291 (2026-11-03).
  { id: 'photo-address-base',
    what: 'A profile photo\'s address is built on the pinned public base URL',
    development: 'With no public base URL pinned, a photo set on /portal or ' +
                 'copied from a federation partner is addressed on the host ' +
                 'the request arrived at, and tokens carry that address.',
    product: 'Setting one is refused (STS-PORTAL-0635), and a partner\'s is ' +
             'not copied (STS-FED-0220), until global.publicBaseUrl pins ' +
             'the base: a Host header never becomes part of an address a ' +
             'token carries.',
    where: 'common/profile_photo.ts' },
  { id: 'person-did-base',
    what: 'A person\'s published did:web is minted on the pinned public ' +
          'base URL',
    development: 'With no public base URL pinned, a DID published from ' +
                 '/portal/self-issued is built on the address the request ' +
                 'arrived at, and that address is part of the DID for good.',
    product: 'Publishing one is refused (STS-VC-0168) until ' +
             'global.publicBaseUrl, or the advertised listener of the ' +
             'verifiable credentials application, pins the base: a Host ' +
             'header never becomes part of a stored identifier.',
    where: 'oid4vc/person_did.ts' },
  // #105 (2026-09-23).
  { id: 'webauthn-attestation',
    what: 'A security key\'s attestation statement is verified before the ' +
          'key is registered',
    development: 'webauthn.attestationPolicy is by-mode, which here is ' +
                 'off: the statement\'s format is recorded and nothing in ' +
                 'it is checked. verify-if-present and require-trusted are ' +
                 'there to set.',
    product: 'by-mode is verify-if-present: every statement is verified by ' +
             'its WebAuthn Level 3 section 8 procedure (all eight formats), ' +
             'its chain checked against the realm\'s anchors and the FIDO ' +
             'Metadata Service\'s roots, its revocation consulted, and a ' +
             'model MDS reports compromised refused. none and self ' +
             'attestation are accepted and recorded as untrusted. off is ' +
             'refused on write and read as by-mode.',
    where: 'authn/webauthn_attestation.ts, common/credentials.ts, ' +
           'authn/authn.ts' },
  // #101 (2026-09-22). Until #1135 only a key enrolled in the `mfa` role
  // counted here and in `kerberos-second-factor`; a passkey has no role
  // since, so any passkey counts where a passkey is accepted as a second
  // factor (`credentials.passwordOnlyDoors()`).
  { id: 'second-factor-doors',
    what: 'A person who holds or must hold a second factor is refused their ' +
          'password alone at the password-only doors',
    development: 'An LDAP simple bind, a WS-Security UsernameToken, SCIM and ' +
                 'SSF HTTP Basic and EST Basic accept the password as they ' +
                 'accept every password; the sign-in screen still asks for ' +
                 'the second factor.',
    product: 'At those five doors the person\'s own password is refused — ' +
             'answered exactly as a wrong password, and counted against the ' +
             'rate limit as one (STS-AUTHN-0213 on the audit row and in the ' +
             'log only) — whenever they hold an authenticator app or any ' +
             'passkey where the realm (or the authentication policy the ' +
             'application names) accepts a passkey as a second factor, or ' +
             'a second factor is required of them (stsMfaRequired, the ' +
             'authentication policy). An APP PASSWORD they made on ' +
             '/portal/app-passwords, scoped to the door, is accepted ' +
             'instead. authn.passwordAloneDoors names doors that ' +
             'accept the password anyway, which lowers every such person to ' +
             'one factor there.',
    where: 'common/credentials.ts, common/app_passwords.ts' },
  { id: 'kerberos-sid-filtering',
    what: 'A Kerberos trust is honoured only while it filters SIDs',
    development: 'A trust record with quarantined off is used like any ' +
                 'other: tickets are referred through it and accepted from ' +
                 'it, and a PAC arriving across it is filtered as its ' +
                 'trust boundary says, without the quarantine\'s rule ' +
                 'that only the trusted domain\'s SIDs pass.',
    product: 'A trust record with quarantined off refers nobody and ' +
             'accepts nothing (STS-KRB-0229 names why) while ' +
             'krb5.requireSidFilteringInProduct is on, which is the ' +
             'default. Turning that setting off on the realm is the ' +
             'operator accepting the partner\'s SIDs.',
    where: 'kerberos/krb5_trusts.ts, kerberos/krb5_kdc.js' },
  { id: 'kerberos-key-iterations',
    what: 'A person\'s Kerberos key derived with fewer iterations than ' +
          'krb5.s2kIterations asks is refused after a grace period',
    development: 'Every stored key is used, whatever count it was made ' +
                 'with.',
    product: 'From krb5.s2kIterationsGraceDays (90 by default) after the ' +
             'realm first ran 1.2.0, an AS-REQ answered with such an ' +
             'AES-SHA2 key is refused KDC_ERR_KEY_EXPIRED (23), ' +
             'STS-KRB-0268, and the person is told to sign in on the web ' +
             'once, which derives the key again. The AES-SHA1 keys ' +
             'krb5.allowSha1Enctypes keeps stay at 4096.',
    where: 'kerberos/krb5_person_keys.ts, kerberos/krb5_s2k_grace.js, ' +
           'kerberos/krb5_kdc.js' },
  { id: 'kerberos-second-factor',
    what: 'A person who holds or must hold a second factor gets no Kerberos ' +
          'ticket on a password alone',
    development: 'The KDC issues a TGT to an AS-REQ pre-authenticated with ' +
                 'the password alone (PA-ENC-TIMESTAMP, or FAST\'s ' +
                 'PA-ENCRYPTED-CHALLENGE), as it takes every password.',
    product: 'That AS-REQ is refused KDC_ERR_POLICY (12), STS-KRB-0135, ' +
             'after the password verified (a wrong one is still ' +
             'KDC_ERR_PREAUTH_FAILED), whenever the person holds an ' +
             'authenticator app or any passkey where the realm (or the ' +
             'authentication policy the application names) accepts a ' +
             'passkey as a second factor, or a second factor is required ' +
             'of them. A person with an authenticator app gets a ticket ' +
             'through RFC 6113 FAST armor ' +
             'with RFC 6560 OTP pre-authentication — password and code in ' +
             'one exchange — and it carries the RFC 8129 indicator `otp`. An ' +
             'app password is never a Kerberos key.',
    where: 'kerberos/krb5_kdc.js, kerberos/krb5_fast.ts' },
  // #724 (2026-10-19).
  { id: 'recovery-assurance',
    what: 'An account recovery is no weaker than the passkey it replaces, ' +
          'by default',
    development: 'The passkey policy\'s recoveryAssurance defaults to any: ' +
                 'a password reset link, an activation link, a recovery ' +
                 'code or an emailed code or link restores access at once, ' +
                 'whatever passkey the person holds.',
    product: 'It defaults to not-weaker: for a person who holds a passkey, ' +
             'the first sign-in after a recovery that is not a passkey ' +
             'sign-in reaches no application (STS-AUTHN-0381). The sign-in ' +
             'screen asks them to register a passkey that satisfies the ' +
             'passkey policy, and then to sign in with it. A realm\'s own ' +
             'row says otherwise in either mode.',
    where: 'common/passkey_policy.ts, authn/authn.ts, ' +
           'portal/account_reset.ts' },
  { id: 'resource-metadata-import',
    what: 'An RFC 9728 protected resource metadata import is held to the ' +
          'rules a client of the document follows',
    development: 'A document fetched from a URL is imported with a warning ' +
                 'when its `resource` does not match the well-known URL it ' +
                 'came from (section 3.3) or is not https, and the URL may ' +
                 'resolve to loopback or a private address.',
    product: 'Both are refused. A private, loopback, link-local or ' +
             'reserved address is dialled, and the connection pinned to ' +
             'the address that was checked, only when ' +
             'security.outboundAllowedHosts admits it, as it admits ' +
             'private and loopback by default. A literal public IP ' +
             'address is not dialled. A cloud metadata address is not ' +
             'dialled. A malformed document is refused in both modes.',
    where: 'oauth-oidc/protected_resource_metadata.ts' },
  { id: 'mail',
    what: 'Mail is sent, not kept; a mailed link names the pinned public ' +
          'address',
    development: 'mail.transport `default` is the CAPTURE transport: every ' +
                 'message is kept with its body and shown on Monitoring → ' +
                 'Mail rather than sent, unless a real transport is ' +
                 'configured. A mailed link is built on ' +
                 'global.publicBaseUrl, or on the listener\'s configured ' +
                 'host and port when that is empty — never on the request.',
    product: '`default` is the transport whose settings are configured, ' +
             'and `off` when none is or more than one is (STS-MAIL-0248). ' +
             '`capture` is refused on write and at ' +
             'start (STS-MAIL-0003), because a captured password reset link ' +
             'is a credential on the console. A named transport that ' +
             'cannot be built stops the service starting (STS-MAIL-0002); ' +
             'a configured one `default` found is logged instead ' +
             '(STS-MAIL-0249). A ' +
             'link is mailed only when global.publicBaseUrl is set ' +
             '(STS-MAIL-0015).',
    where: 'common/mail.ts' },
  { id: 'secret-destinations',
    what: 'A service account\'s rotated password is pushed to a secrets ' +
          'manager, never to this container\'s disk',
    development: 'A secret push destination may be a FILE: a push writes ' +
                 'the password into an existing file under the ' +
                 'destination\'s directory, which is how the test suite ' +
                 'exercises a rotation without a secrets manager.',
    product: 'A destination naming `file` is reported unusable and a push ' +
             'to it is refused (STS-SECDEST-0006). AWS Secrets Manager, ' +
             'Google Cloud Secret Manager, Azure Key Vault and a Vault or ' +
             'OpenBao KV version 2 engine remain, each over verified TLS ' +
             'with the destination\'s own write credential (#221).',
    where: 'common/secrets.js, common/secret_destinations.ts' },
  { id: 'outbound-tls',
    what: 'An outbound request verifies the certificate of whoever answers, ' +
          'and does not go out over plain http',
    development: 'GNAP push finishes, SSF push deliveries, federation\'s ' +
                 'back channels and XACML PEP nudges honour their ' +
                 '…SkipTlsVerification settings (verification off, warned on ' +
                 'every request) and their …AllowHttp settings (plain http to ' +
                 'any host). SPIRE\'s spiffe.k8sSkipKubeletVerification is ' +
                 'honoured too.',
    product: 'Every …SkipTlsVerification setting, and ' +
             'spiffe.k8sSkipKubeletVerification, is IGNORED — logged once ' +
             'with its code — and refused on write through /admin and ' +
             '/admin-api (STS-CORE-0103); a private CA is reached through ' +
             'the family\'s …CaFile with verification on. Plain http is ' +
             'refused for SSF, federation and XACML whatever …AllowHttp ' +
             'says, and allowed for a GNAP push finish only to a loopback ' +
             'address (RFC 9635 section 2.5.2.1). That loopback push is ' +
             'delivered when security.outboundAllowedHosts admits ' +
             'loopback, as it does by default, and refused by the ' +
             'outbound address rules otherwise (#1614, #2587).',
    where: 'common/outbound_tls.ts, gnap/gnap_http.ts, ssf/ssf_http.ts, ' +
           'federation/federation_http.ts, xacml/xacml_pep_http.ts, ' +
           'spiffe/spiffe_workload_attestor_k8s.ts' },
  // #104 (2026-09-23).
  { id: 'deliberate-defects',
    what: 'A deliberate defect does not make a response wrong',
    development: 'oauth2.breakIdTokenNonce puts a wrong nonce in every ID ' +
                 'Token that should carry one, ssf.breakSetSignature changes ' +
                 'one character of every SET\'s signature, ' +
                 'ssf.legacySubClaim adds the `sub` claim RFC 8417 ' +
                 'discourages beside `sub_id`, risc.googleSubjectType writes ' +
                 'the `subject_type` member RISC 1.0 section 3.1 says new ' +
                 'services MUST NOT use, and krb5.clockOffset moves the ' +
                 'KDC\'s clock — each while it is set, so that a client\'s ' +
                 'handling of a wrong answer can be exercised.',
    product: 'All five are IGNORED where they are read — a realm switched ' +
             'to product with one still stored answers correctly, on the ' +
             'machine\'s clock — logged once per process (STS-CORE-0106), ' +
             'and refused on write through /admin, /admin-api and a ' +
             'realm\'s settings (STS-CORE-0103).',
    where: 'common/mode.js, oauth-oidc/oauth2.ts, ssf/ssf_events.js, ' +
           'ssf/risc.ts, kerberos/krb5_kdc.js, kerberos/krb5_principals.js, ' +
           'kerberos/krb5_fast.ts' },
  // #181 (2026-09-23).
  { id: 'broken-algorithms',
    what: 'No broken algorithm is used: SHA-1 in a signature, or RSA ' +
          'PKCS#1 v1.5 key transport',
    development: 'saml.signatureAlgorithm rsa-sha1 signs every XML ' +
                 'signature with SHA-1, saml2.keyTransportAlgorithm rsa-1_5 ' +
                 '(or an application\'s saml2KeyTransportAlgorithm) wraps ' +
                 'an encrypted assertion\'s key with RSAES-PKCS1-v1_5, ' +
                 'saml.allowSha1Signatures on accepts SHA-1 in a signature ' +
                 'this service verifies, pki.signatureAlgorithm sha1-rsa or ' +
                 'sha1-ecdsa (or a build form naming either) makes a ' +
                 'certificate authority sign with SHA-1, and an XML element ' +
                 'encrypted to this service with rsa-1_5 is unwrapped, and ' +
                 'scim.digestMd5 on offers and accepts MD5 in SCIM\'s HTTP ' +
                 'Digest. Every one is off unless set. A RIPEMD-160, ' +
                 'SHA-224 or SHA3-224 XML signature or DigestMethod is ' +
                 'accepted and recorded as weak. A TLS client certificate ' +
                 'chain with a SHA-224 or SHA3-224 signature verifies.',
    product: 'Each weak value is IGNORED where it is read (logged once, ' +
             'STS-CORE-0106) and refused on write (STS-CORE-0103, and ' +
             'STS-REG-0193 on an application): XML is signed with the ' +
             'default rsa-sha256, keys are wrapped with rsa-oaep (and ' +
             'rsa-oaep-mgf1p only with crypto.allowLegacyHashes on), a ' +
             'SHA-1 signature is refused, a CA build or key pair naming ' +
             'SHA-1 is refused (STS-PKI-0191) and one inherited from a ' +
             'branch built in development is replaced by the key\'s ' +
             'default, and an rsa-1_5 EncryptedKey is ' +
             'refused before it is unwrapped (STS-KEYS-0070) — XML ' +
             'Encryption 1.1 section 6.1.2. scim.digestMd5 is moot, product ' +
             'offering no Digest at all (STS-SCIM-0056). The stronger ' +
             'values of every setting stay available. JOSE RSA1_5 is ' +
             'refused in both modes. A RIPEMD-160, SHA-224 or SHA3-224 XML ' +
             'signature or DigestMethod is refused (STS-KEYS-0275) unless ' +
             'saml.acceptedSignatureAlgorithms or ' +
             'saml.acceptedDigestAlgorithms names it, and accepted then with ' +
             'a warning logged once (STS-KEYS-0276). A TLS client ' +
             'certificate chain with a SHA-224 or SHA3-224 signature is ' +
             'treated as unverified (STS-TLS-0104), and such an X509-SVID ' +
             'is refused (STS-SPIFFE-0160), unless ' +
             'tls.acceptSha224ClientCertificates is on, when each is ' +
             'accepted and logged once as weak (STS-TLS-0105).',
    where: 'saml/document_settings.ts, saml/saml2_sso.ts, common/crypto.js, ' +
           'common/signature_policy.ts, common/pki.js, ' +
           'common/applications.js, scim/scim_auth.ts, tls/tls_server.js, ' +
           'spiffe/spiffe_auth.ts, common/forwarded_client_certificate.ts' },
  // #202 (2026-09-24), found by C2SP Wycheproof's json_web_key vectors.
  { id: 'jose-key-sizes',
    what: 'A JWS is verified only with a key of the size RFC 7518 requires',
    development: 'An RSA key under 2048 bits (RFC 7518 section 3.3, RFC ' +
                 '8230 section 5 for COSE) and an HMAC key shorter than its ' +
                 'hash output (RFC 7518 section 3.2) — a short ' +
                 'client_secret under client_secret_jwt — still verify, so ' +
                 'a client holding one can be exercised. WEAKER THAN THE ' +
                 'SPECIFICATION: both are MUSTs.',
    product: 'Both are refused at the signature check, in the shared ' +
             'verifier, in verifyJws() and (RSA) for a WebAuthn key. A new ' +
             'peer RSA key under keys.peerRsaMinBits (3072 by default, ' +
             'NIST SP 800-57) is also refused; this service\'s own keys ' +
             'are held to 2048, a WebAuthn key is held to 2048 while ' +
             'webauthn.acceptRsa2048 is on (off by default in product) ' +
             'and to keys.peerRsaMinBits while it is off, and a key of at ' +
             'least 2048 bits already registered keeps verifying while ' +
             'keys.peerRsaHonourGrandfathered is on (off by default since ' +
             '1.3.0). A ' +
             'minted client_secret is 48 random bytes by default ' +
             '(oauth2.registeredSecretBytes), long enough for HS512. In ' +
             'BOTH modes an empty HMAC key, an RSA exponent below 3 or even ' +
             '(a forgery, not a weak key), an RSA modulus with the ROCA ' +
             'fingerprint (CVE-2017-15361), a JWK whose use is not "sig" ' +
             'or whose key_ops lack "verify", and a segment that is not ' +
             'canonical base64url are refused.',
    where: 'common/crypto.js' },
  // #1533, #1577 (signing), ASVS 5.0.0 11.6.1 (verifying).
  { id: 'unapproved-curves',
    what: 'secp256k1 is used only where a list names it',
    development: 'ES256K is signed with, offered and accepted like any ' +
                 'other algorithm.',
    product: 'ES256K is not signed with or offered unless ' +
             'keys.signingAlgorithms lists it, and a signature in it is ' +
             'refused unless keys.acceptedSigningAlgorithms or ' +
             'keys.signingAlgorithms lists it (cose.acceptedAlgorithms for ' +
             'COSE). The published algorithm lists, DPoP\'s among them, ' +
             'leave it out.',
    where: 'common/signature_policy.ts' },
  { id: 'xml-ecdsa-curves',
    what: 'An XML ECDSA signature is verified only on a curve of at least ' +
          '256 bits',
    development: 'A key on any curve node reads verifies — secp160, ' +
                 'secp192, secp224 among them — so a partner on one can be ' +
                 'exercised. WEAKER THAN NIST SP 800-57\'s 112-bit floor for ' +
                 'the smallest of them.',
    product: 'Only P-256, P-384, P-521 and brainpoolP256r1 and larger ' +
             'verify, and secp256k1 where keys.acceptedSigningAlgorithms or ' +
             'keys.signingAlgorithms names ES256K; any other curve is ' +
             'refused (STS-KEYS-0077) and a certificate on one is not ' +
             'registered.',
    where: 'common/crypto.js' },
  // #2404 (ASVS 5.0.0 11.2.3), with the review of #2408's upgrade step.
  { id: 'xml-rsa-floor',
    what: 'An XML signature is verified only with an RSA key of at least ' +
          'saml.xmlSignatureMinRsaBits',
    development: 'No floor (saml.xmlSignatureMinRsaBits is 0), so a partner ' +
                 'holding a 1024-bit key can be exercised.',
    product: 'An RSA key under 3072 bits is refused (STS-KEYS-0255) and a ' +
             'certificate with one is not registered (STS-KEYS-0256), ' +
             'unless its digest is in saml.xmlSignatureRsaExemptKeys. A key ' +
             'registered before 1.2.0 keeps verifying through 1.2.x while ' +
             'saml.xmlSignatureRsaHonourGrandfathered is on; each is listed ' +
             'below.',
    where: 'common/crypto.js, common/xml_rsa_grandfathered.js' },
  // #182 (2026-09-23).
  { id: 'kerberos-deprecated-enctypes',
    what: 'No Kerberos key, ticket or exchange uses an enctype RFC 8429 ' +
          'deprecates (rc4-hmac)',
    development: 'krb5.enctypes is 18,17,20,19,23 by default: every account ' +
                 'has an rc4-hmac key beside its AES keys, the rc4only ' +
                 'fixture has nothing else, and a client offering only 23 ' +
                 'gets a ticket — so an RC4 client can be exercised.',
    product: 'The list is read WITHOUT 23 (logged once, STS-CORE-0106) and ' +
             'a write naming it is refused (STS-CORE-0103). No RC4 key is ' +
             'derived, stored or put in a keytab for krbtgt, a service or a ' +
             'person; a key or a ticket of that enctype is never used; an ' +
             'AS-REQ or TGS-REQ offering nothing else is refused ' +
             'KDC_ERR_ETYPE_NOSUPP (STS-KRB-0156); an RC4 session key or ' +
             'subkey in a TGS-REQ, an AP-REQ or FAST armor is refused ' +
             '(STS-KRB-0157, 0158, 0159). AES is what is left.',
    where: 'kerberos/krb5_principals.js, kerberos/krb5_kdc.js, ' +
           'kerberos/krb5_service.js, kerberos/krb5_fast.ts' },
  // #1453, #1455, #1456, #1457 (ASVS 5.0.0 Level 1).
  { id: 'main-port-https',
    what: 'The main port is HTTPS',
    development: 'STS_HTTPS=false runs the main port in cleartext.',
    product: 'A process with global.https off does not start ' +
             '(STS-CORE-0167). The plain-HTTP revocation and SCEP ' +
             'listener stays, as RFC 5280, RFC 5019 and RFC 8894 expect.',
    where: 'server.js' },
  // #1453, #1455, #1456, #1457 (ASVS 5.0.0 Level 1).
  { id: 'public-certificate',
    what: 'The listener certificate is publicly trusted',
    development: 'This service\'s own certificate authority mints it.',
    product: 'Set tls.certificateFile to a publicly trusted chain. A ' +
             'certificate this service minted does not stop it starting, ' +
             'and is shown on this row.',
    where: 'common/mode.js' },
  // #1453, #1455, #1456, #1457 (ASVS 5.0.0 Level 1).
  { id: 'legacy-ciphers',
    what: 'SCEP, XML encryption and Kerberos avoid legacy ciphers',
    development: 'SCEP answers, and XML encryption may use AES-CBC, and ' +
                 'Kerberos offers enctypes 17 and 18.',
    product: 'SCEP answers only with scep.allowInProduct on ' +
             '(STS-SCEP-0067). XML encryption selects and accepts AES-GCM ' +
             'only (STS-KEYS-0195). Kerberos uses 19 and 20 unless ' +
             'krb5.allowSha1Enctypes is on.',
    where: 'scep/scep.ts, common/crypto.js, common/config.js' },
  // #1453, #1455, #1456, #1457 (ASVS 5.0.0 Level 1).
  { id: 'declared-grants',
    what: 'A client uses only the grants it needs',
    development: 'A client that declares no grant types may use any grant.',
    product: 'A client that declares no grant types may use ' +
             'authorization_code and refresh_token alone, unless ' +
             'oauth2.allowUndeclaredGrants is on (STS-OAUTH-0598).',
    where: 'oauth-oidc/oauth2.ts' },
  // ASVS 5.0.0 10.4.12 (rcbj, 2026-11-30).
  { id: 'derived-response-modes',
    what: 'A client listing no response modes uses only the ones its ' +
          'response types need',
    development: 'A client whose oauthResponseMode lists nothing may use ' +
                 'any response mode the server offers.',
    product: 'A client whose oauthResponseMode lists nothing is held at the ' +
             'authorization endpoint to the modes its response types ' +
             'derive (code where it declares none), as a new client\'s list ' +
             'is written, unless oauth2.emptyResponseModesMeanAny is on ' +
             '(STS-OAUTH-1016). Nothing stored changes.',
    where: 'oauth-oidc/oauth2.ts, common/applications.js' },
  // #1447 (ASVS 5.0.0 6.3.2).
  { id: 'no-default-admin-name',
    what: 'No account carries a default administrator name',
    development: 'The bootstrap administrator is admin, which every test and ' +
                 'walkthrough signs in as.',
    product: 'A bootstrap administrator named admin, root, sa or ' +
             'administrator, or with no name, is given an unpredictable ' +
             'generated name, printed with its password at first start, ' +
             'unless admin.allowDefaultUsername is on.',
    where: 'common/bootstrap_name.ts' },
  // #1469 (ASVS 5.0.0 11.4.1).
  { id: 'legacy-hashes',
    what: 'Disallowed hashes are not used',
    development: 'OAEP over SHA-1, the SHA-1 PKINIT key derivation and the ' +
                 'HMAC-MD5 checksum of S4U2Self are available.',
    product: 'They are off unless crypto.allowLegacyHashes is on. TOTP ' +
             'remains HMAC-SHA-1 by default, for authenticator ' +
             'compatibility, and PKINIT keeps the SHA-1 paChecksum RFC ' +
             '4556 defines.',
    where: 'common/crypto.js, kerberos/krb5_pkinit.ts, kerberos/krb5_kdc.js' },
  // #1481 (ASVS 5.0.0 5.3.2).
  // ASVS 5.0.0 12.1.2.
  { id: 'outbound-tls-suites',
    what: 'An outbound TLS connection offers only forward-secret suites',
    development: 'With outboundTls.defaultProfile at auto, a connection no ' +
                 'rule maps offers Node.js\'s own list, which includes RSA ' +
                 'key exchange and CBC suites for TLS 1.2.',
    product: 'With outboundTls.defaultProfile at auto, a connection no rule ' +
             'maps uses the built-in forward-secret profile: TLS 1.2 or ' +
             '1.3, the TLS 1.3 suites and the four ECDHE AES-GCM TLS 1.2 ' +
             'suites, hybrid ML-KEM groups first. A partner that speaks ' +
             'nothing else is reached by mapping it to a wider profile in ' +
             'outboundTls.rules.',
    where: 'common/outbound_tls_profiles.ts' },
  { id: 'named-file-roots',
    what: 'A named file must be in an allowed directory',
    development: 'A file an administrator names is read from wherever it says.',
    product: 'A file is read only if its real path is inside a directory ' +
             'security.fileRoots lists, and the answer does not say why a ' +
             'path failed.',
    where: 'common/outbound_tls.ts' },
  // #1490 (ASVS 5.0.0 6.3.3).
  { id: 'second-factor-everyone',
    what: 'A second factor is required of everybody',
    development: 'The authentication policy decides, and by default only ' +
                 'those who hold a second factor are asked for it.',
    product: 'Everybody needs a second factor, whatever the policy says, ' +
             'unless authn.allowOptionalSecondFactor is on.',
    where: 'common/authn_policy.ts' },
  // #2547 (ASVS 5.0.0 6.3.3, Level 3); opt-in since #2573.
  { id: 'attested-hardware-everyone',
    what: 'A phishing-resistant hardware factor is required of everybody',
    development: 'The authentication policy decides, and by default a ' +
                 'hardware factor is not required.',
    product: 'The authentication policy decides, as in development, ' +
             'while authn.allowOptionalAttestedHardware is on, the ' +
             'default. With it off, a browser sign-in needs a passkey, ' +
             'security key or smart card the person acts on. ' +
             'Federation, the built-in administrator and a program ' +
             'session are not asked.',
    where: 'authn/authn.ts' },
  // #1504 (ASVS 5.0.0 6.4.4).
  { id: 'factor-clear-evidence',
    what: 'Clearing a second factor needs a stated proof of identity',
    development: 'An administrator may clear a factor by naming the person.',
    product: 'An administrator must say how the person\'s identity was ' +
             'verified. The statement goes on the audit row.',
    where: 'admin-core/admin_actions.ts' },
  { id: 'strict-protocol-input',
    what: 'Protocol input is held to the strict reading',
    development: 'A repeated token parameter takes its last value, a ' +
                 'partner\'s Logout Token needs no explicit type, forwarded ' +
                 'addresses are believed from anyone when global.trustProxy ' +
                 'is on with no list, and an internal error\'s text reaches ' +
                 'the caller.',
    product: 'A repeated token parameter is refused, a partner\'s Logout ' +
             'Token must be typed logout+jwt unless ' +
             'federation.allowUntypedLogoutToken is on, forwarded ' +
             'addresses need global.trustedProxies, and an internal ' +
             'error\'s text stays in the log.',
    where: 'common/mode.js' },
  { id: 'repeated-protocol-parameters',
    what: 'A SAML, WS-Federation or federation request gives each parameter ' +
          'once',
    development: 'A parameter repeated in the query string or the body, or ' +
                 'given in both, is merged: the body wins over the query, ' +
                 'and the last of a repeated form field counts.',
    product: 'It is refused with HTTP 400 (STS-CORE-0173): on the ' +
             'protocol\'s error page at an endpoint that has one, as ' +
             'invalid_request at the back-channel logout endpoint, and as ' +
             'plain text on every other path under /saml2, /saml11 and ' +
             '/wsfed.',
    where: 'common/protocol_repeats.ts' },
  { id: 'no-known-secrets',
    what: 'Logs and the database hold no well-known secrets',
    development: 'At debug level the log carries whole requests and ' +
                 'responses, and the database may use a demonstration ' +
                 'password.',
    product: 'Request logs leave out credentials and bodies at every ' +
             'level, a signed token or assertion is logged by its size and ' +
             'digest only, and a default database password stops the ' +
             'service unless persistence.allowDefaultDatabasePassword is ' +
             'on.',
    where: 'common/helpers.js, persistence/persistence.js' },
  // #1955 P4: `refusesPlaintextSeedFiles()`.
  { id: 'plaintext-seed-files',
    what: 'A vendor\'s token seed file must be encrypted',
    development: 'A PSKC seed file whose token secrets are in plaintext is ' +
                 'imported like an encrypted one.',
    product: 'A PSKC seed file whose token secrets are in plaintext is ' +
             'refused unless pskc.allowPlaintextImport is on; an encrypted ' +
             'one is opened with the key or password given with the upload, ' +
             'which is never stored.',
    where: 'common/pskc.ts, common/oath_tokens.ts' },
  // #1955 P5: `refusesPlaintextYubiCsv()`.
  { id: 'plaintext-yubiotp-csv',
    what: 'A YubiKey OTP seed file must not be a list of AES keys',
    development: 'A CSV of serial, public id, private id and AES key is ' +
                 'imported like any other inventory file.',
    product: 'That CSV is refused unless yubiotp.allowPlaintextImport is ' +
             'on. The keys are sealed once the file is accepted, and the ' +
             'file itself is not kept.',
    where: 'common/yubiotp.ts, common/yubiotp_store.ts' },
  // ASVS 5.0.0 13.3.1.
  // ASVS 5.0.0 7.6.2.
  { id: 'sso-consent',
    what: 'Single sign-on asks before it signs a person in to an application',
    development: 'SAML 2.0, SAML 1.1 and WS-Federation sign a person in from ' +
                 'their session without asking.',
    product: 'A person is asked once per application before SAML 2.0, SAML ' +
             '1.1 or WS-Federation signs them in to it, and the answer is ' +
             'kept. saml2.ssoConsent, saml11.ssoConsent and ' +
             'wsfed.ssoConsent turn it off per protocol, and an ' +
             'application\'s own value overrides them.',
    where: 'common/sso_consent.ts' },
  // #2142 (ASVS 5.0.0 13.4.6).
  { id: 'build-detail',
    what: 'The exact build is shown only to administrators',
    development: 'Every page footer, the sign-in, portal and reports APIs ' +
                 'and their OpenAPI documents carry the version, build ' +
                 'number, build time and commit, and the User-Agent of ' +
                 'every request this service makes names the version.',
    product: 'None of them carries the build: the footer has no version ' +
             'line, an OpenAPI document names the API\'s own version, and ' +
             'the User-Agent is the product name alone. The console and ' +
             'the management API still show the build. ' +
             'security.publishBuildInfo set to on shows it again.',
    where: 'common/page_footer.ts, common/page_locale.ts, ' +
           'common/version.js, authn/authn_api.ts, ' +
           'account-api/account_api.ts' },
  { id: 'secrets-from-store',
    what: 'Backend secrets come from a secret store',
    development: 'The key-encryption key may be a file, and the database ' +
                 'password may be in a file or in the connection string.',
    product: 'The key-encryption keys come from a secret store or a key ' +
             'management service, and a database password from a secret ' +
             'store. A file or a password in the connection string stops ' +
             'the service unless secrets.allowLocalSecrets is on. A ' +
             'previous key-encryption key may still be a file, so that a ' +
             'deployment can move off one.',
    where: 'common/secrets.js, persistence/persistence.js' },
  { id: 'audit-destination',
    what: 'The audit log should leave this service',
    development: 'Nothing is said about audit export.',
    product: 'Add an audit export destination, so that a copy of the log ' +
             'is out of reach of a compromise here. Until one exists the ' +
             'service logs a warning for that realm.',
    where: 'common/audit_export.ts' },
  // #1616 (ASVS 5.0.0 16.4.2).
  { id: 'audit-append-only',
    what: 'The audit log cannot be changed through the service\'s own ' +
          'database credential',
    development: 'Where minted state persists (request workers or several ' +
                 'nodes, or keys.source=persisted) the log is written as in ' +
                 'product. Otherwise it is in memory and goes with the ' +
                 'process.',
    product: 'Each event is one sealed row of sts_audit, where the ' +
             'service\'s database role may add and read rows and nothing ' +
             'else; old rows leave only through the table owner\'s ' +
             'retention function, which keeps at least 1000 in each realm. ' +
             'Where the role can change the table — it owns it, or holds ' +
             'UPDATE, DELETE or TRUNCATE on it — this is reported as not ' +
             'met (STS-AUDIT-0019) and the service runs.',
    where: 'persistence/audit_store.js, postgres/schema.sql, ' +
           'mariadb/schema.sql' },
  // #2510 (ASVS 5.0.0 16.4.3): product does not start unless the waiver
  // is on. With the waiver, reported as #2403 did. #2572: the local
  // database counts as the target by default, and then neither applies.
  { id: 'audit-export-destination',
    what: 'The audit log has a target: this service\'s own database or ' +
          'a destination outside it',
    development: 'Nothing is said when no audit export destination is ' +
                 'enabled.',
    product: 'The audit log this service keeps in its own store counts ' +
             'as the target while auditExport.localDatabase is on, the ' +
             'default; only a postgres or MariaDB store keeps it across ' +
             'a restart. With that setting off, a realm whose audit ' +
             'export is off, or that has no enabled destination, does ' +
             'not start unless auditExport.allowNone is on. With that ' +
             'waiver the gap is reported as not met here, on the Audit ' +
             'export page and in GET /admin-api/audit-export ' +
             '(withoutDestination), and logged once per process ' +
             '(STS-AUDIT-0017).',
    where: 'common/audit_export.ts' },
  // #1501 (ASVS 5.0.0 12.3.1).
  { id: 'malware-scan-tls',
    what: 'Files reach the malware scanner encrypted',
    development: 'An icap:// or icaps:// address may be used.',
    product: 'Only an icaps:// address is used, unless ' +
             'malwareScan.allowCleartext is on.',
    where: 'common/malware_scan.ts' },
  // #1491 (ASVS 5.0.0 7.3.1, 11.2.3).
  { id: 'session-key-defaults',
    what: 'Sessions and RSA keys have stricter defaults',
    development: 'A session has no idle timeout, and new RSA keys are 2048 ' +
                 'bits.',
    product: 'A session ends after 30 idle minutes and new RSA keys are ' +
             '3072 bits, unless a setting says otherwise.',
    where: 'common/config.js, common/helpers.js' },
  // #1493 (ASVS 5.0.0 16.2.5).
  { id: 'bootstrap-password-file',
    what: 'The bootstrap password stays out of the log',
    development: 'The generated password is written to the service log.',
    product: 'It is written to a file only this service can read, and the ' +
             'log says where, unless admin.logBootstrapPassword is on. A ' +
             'trust realm\'s file adds a hyphen and the realm id to that ' +
             'name. A later start deletes a file once the password in it no ' +
             'longer opens its account.',
    where: 'common/credentials.ts' },
  // #1495 (ASVS 5.0.0 10.4.6).
  { id: 'pkce-every-client',
    what: 'Every client must use PKCE',
    development: 'A confidential client that sends no code_challenge is only ' +
                 'logged.',
    product: 'It is refused unless oauth2.allowConfidentialWithoutPkce is ' +
             'on.',
    where: 'oauth-oidc/oauth2_bcp.js' },
  // #1486 (ASVS 5.0.0 11.3.2).
  { id: 'jwe-cbc',
    what: 'JWE content encryption is AES-GCM only',
    development: 'A128CBC-HS256, A192CBC-HS384 and A256CBC-HS512 are offered ' +
                 'and accepted, and A128CBC-HS256 is the default.',
    product: 'Only AES-GCM is offered or accepted, and it is used where a ' +
             'client names no enc, unless crypto.allowCbcJwe is on.',
    where: 'common/crypto.js, common/applications.js' },
  // #2617 (ASVS 5.0.0 11.2.1).
  { id: 'unvalidated-implementations',
    what: 'Cryptography runs on validated implementations',
    development: 'The HPKE KDFs TurboSHAKE128 and TurboSHAKE256, which run ' +
                 'in JavaScript because OpenSSL has none, may be used. No ' +
                 'JWE alg this service offers names them.',
    product: 'They are refused before any secret reaches them ' +
             '(STS-KEYS-0281). Every HPKE KDF a JWE alg here names is ' +
             'HKDF or SHAKE256 on OpenSSL, so nothing else changes.',
    where: 'common/crypto.js' },
  // #2124 (ASVS 5.0.0 11.3.3). The same in both modes; what product adds is
  // the report, carried on this row by `smimeCbcWaivers()`.
  { id: 'smime-authenticated-encryption',
    what: 'S/MIME mail is authenticated encryption',
    development: 'Mail encrypted to an S/MIME certificate is an ' +
                 'AuthEnvelopedData under AES-256-GCM, unless ' +
                 'mail.smimeContentEncryption is aes256-cbc, which sends ' +
                 'an EnvelopedData under AES-256-CBC with no integrity ' +
                 'protection. Nothing is reported either way.',
    product: 'The same, and while mail.smimeContentEncryption is ' +
             'aes256-cbc this row reports ASVS 5.0.0 11.3.3 as not met.',
    where: 'common/crypto.js, common/mail_transports.ts' },
  // #1473 (ASVS 5.0.0 8.2.1, 8.2.2).
  { id: 'unscoped-people',
    what: 'A person needs a role at SCIM and Shared Signals',
    development: 'Any authenticated person may read and write, whatever ' +
                 'scheme they used.',
    product: 'A scheme that carries no scope needs Admin Read to read and ' +
             'Admin Write to write, unless security.allowUnscopedPeople ' +
             'is on. OAuth scopes and an application certificate work as ' +
             'before.',
    where: 'scim/scim_auth.ts, ssf/ssf_auth.ts' },
  // #1441 (ASVS 5.0.0 3.3.1).
  { id: 'prefixed-cookies',
    what: 'Every cookie carries a __Host- or __Secure- prefix',
    development: 'Cookies keep their plain names (sts_session and the rest), ' +
                 'which a person reads in browser tools.',
    product: 'Over TLS every cookie is __Host- prefixed, or __Secure- ' +
             'where it carries a Domain, and an unprefixed one is ' +
             'ignored. The prefix is applied once, by the process holding ' +
             'the socket.',
    where: 'common/cookie_wire.ts' },
  // #2491. A default and not a predicate: a realm may store another value.
  { id: 'transaction-identifiers',
    what: 'A marked operation needs a transaction identifier of its own',
    development: 'transactions.enforce is warn by default: a marked ' +
                 'operation sent without an Iya-Transaction-ID runs, and ' +
                 'the audit log records transaction.missing. An identifier ' +
                 'that is sent is redeemed once, and a second use is ' +
                 'refused.',
    product: 'transactions.enforce is on by default: a marked operation ' +
             'sent without an Iya-Transaction-ID is refused with 400 and ' +
             'nothing is done. An administrator may set warn or off in a ' +
             'realm, and a store upgraded from 1.1.x keeps warn until ' +
             'somebody changes it.',
    where: 'common/transactions.ts, common/config.js' },
  // #2518 (ASVS 5.0.0 3.7.3). A default too.
  { id: 'protocol-leaving-notice',
    what: 'A protocol redirect that leaves this service asks the person ' +
          'first',
    development: 'security.protocolLeavingNotice is off by default: the ' +
                 'browser goes to the relying party or the federation ' +
                 'partner at once.',
    product: 'security.protocolLeavingNotice is on by default: a browser ' +
             'that would leave stops on a page that shows the address, ' +
             'with Continue and Cancel, and nothing is delivered until ' +
             'Continue. A program that sends no browser navigation headers ' +
             'is sent on, and so is an address of this service. An ' +
             'administrator may turn it off in a realm.',
    where: 'common/redirect_notice.ts, common/config.js' },
  // #1450 (ASVS 5.0.0 8.2.1).
  { id: 'access-decisions-fail-closed',
    what: 'An access decision that cannot be made is a refusal',
    development: 'A decider that throws, an empty answer, or a check naming ' +
                 'no resource or action allows the request and is logged, so ' +
                 'a half-loaded development process still answers.',
    product: 'Each of those is a refusal (STS-XACML-0051, 0181, 0182). ' +
             'xacml.enforceAccess and roles.enforceIssuance remain as the ' +
             'way back from a policy that denies its own repair, and one ' +
             'turned off is shown on this row.',
    where: 'common/access_gate.ts' },
  // #1438 (ASVS 5.0.0 3.4.1).
  { id: 'strict-transport-security',
    what: 'Every response over TLS tells a browser to use only HTTPS ' +
          '(Strict-Transport-Security)',
    development: 'The header is not sent: HSTS binds every port of a host ' +
                 'name and removes the click-through on an untrusted ' +
                 'certificate, and on localhost that would outlast the ' +
                 'container.',
    product: 'Every response that arrived over TLS carries ' +
             'Strict-Transport-Security: max-age=31536000 (RFC 6797). A ' +
             'response on the plain-HTTP revocation and SCEP listener ' +
             'never does.',
    where: 'common/app.js' },
  { id: 'signed-assertions',
    what: 'Every SAML assertion is signed, and every SAML 1.1 Response',
    development: 'saml2.signAssertion, saml11.signAssertion and ' +
                 'saml11.signResponse off — service-wide or on one ' +
                 'application — send an unsigned assertion or an unsigned ' +
                 'SAML 1.1 Response, which is how a relying party that ' +
                 'accepts one is found.',
    product: 'All three are IGNORED where they are read (STS-CORE-0106) ' +
             'and refused on write (STS-CORE-0103; STS-REG-0193 on an ' +
             'application). A SAML 2.0 assertion is signed whatever the ' +
             'binding (saml-profiles-2.0-os 4.1.3.5 and 4.1.4.5 require it ' +
             'over POST), and a SAML 1.1 Response is signed ' +
             '(oasis-sstc-saml-bindings-1.1 4.1.2.4 requires it in ' +
             'Browser/POST), with its assertion. saml2.signResponse off ' +
             'stays allowed: with the assertion signed, the profile asks ' +
             'for no more.',
    where: 'saml/saml2_sso.ts, saml/saml11_sso.ts, common/applications.js' },
  { id: 'workload-security-header',
    what: 'A Workload API call without the workload.spiffe.io header is ' +
          'refused',
    development: 'spiffe.requireSecurityHeader is on by default, as in ' +
                 'product; off serves a call without the header.',
    product: 'Always refused (the SPIFFE Workload Endpoint specification ' +
             'section 3, an SSRF hardening measure): off is IGNORED where ' +
             'it is read (STS-CORE-0106) and refused on write ' +
             '(STS-CORE-0103).',
    where: 'spiffe/spiffe_grpc.ts' },
  { id: 'credential-status-reference',
    what: 'A presented credential must carry a status reference',
    development: 'oid4vp.requireStatusReference is all by default, as in ' +
                 'product: every credential presented to the OpenID4VP ' +
                 'Verifier must name a status that resolves VALID, unless ' +
                 'its trusted issuer is listed in ' +
                 'oid4vp.statusOptionalIssuers. own-only exempts foreign ' +
                 'credentials, and off — development only — accepts one of ' +
                 'this realm\'s own with no reference, and an ldp_vc whose ' +
                 'presentation withheld its credentialStatus.',
    product: 'off is IGNORED where it is read (logged once, STS-CORE-0106) ' +
             'and refused on write (STS-CORE-0103): a credential of this ' +
             'realm with no status reference, or an ldp_vc that did not ' +
             'disclose its credentialStatus, is always refused. own-only ' +
             'and the per-issuer exemption are allowed.',
    where: 'oid4vc/vc_verifier.ts, oid4vc/vc_status.ts' },
  { id: 'weaker-responses',
    what: 'A response may go out weaker than asked',
    development: 'An assertion or token that should have been encrypted and ' +
                 'could not be is sent in the clear, with a warning.',
    product: 'Refused.',
    where: 'saml/saml2_sso.ts, ws-trust/wstrust.ts' },
  { id: 'objects',
    what: 'A referenced object must already exist',
    development: 'A user, application, service principal or authorization ' +
                 'server is created the first time something names it, which ' +
                 'is what lets a client point at this service with any ' +
                 'identifier and get a working exchange.',
    product: 'An unknown name is REFUSED. Everything must be created ahead ' +
             'of time, through the console, /admin-api, SCIM or an LDAP add.',
    where: 'ldap/ldap_server.js, kerberos/krb5_principals.js, ' +
           'common/applications.js, oauth-oidc/authorization_servers.ts, ' +
           'spiffe/spiffe_workload.ts, scim/scim_auth.ts' },
  { id: 'key-material',
    what: 'Signing keys survive a restart',
    development: 'A new signing key is generated on every start and held in ' +
                 'memory. A token does not survive a restart — which is what ' +
                 'makes this service disposable, and the `kid` is derived ' +
                 'from the key material so two instances can never publish ' +
                 'one name over two keys.',
    product: 'Generated ONCE and read back from the persistence store — ' +
             'which product mode therefore requires — encrypted with ' +
             'AES-256-GCM under a key this service never generates and never ' +
             'stores, read from a mounted file, AWS Secrets Manager, GCP ' +
             'Secret Manager, Azure Key Vault or HashiCorp Vault.',
    where: 'common/keystore.js, common/secrets.js' },
  { id: 'client-secret',
    what: 'An OAuth 2.0 / OIDC application authenticates as what it ' +
          'registered as',
    development: 'Nothing is required of anybody: a client may send nothing ' +
                 'but a client_id, whatever its registration declares.',
    product: 'A CONFIDENTIAL client — one whose registration declares any ' +
             'token_endpoint_auth_method but "none", which includes a ' +
             'registration that declared none at all (RFC 7591 section 2 ' +
             'defaults it to client_secret_basic) — must present that ' +
             'credential and it must verify. A PUBLIC client (an explicit ' +
             'token_endpoint_auth_method=none) is ALLOWED and presents ' +
             'nothing, which is correct; what it is held to instead is the ' +
             'row below. It was "there are no public clients" until ' +
             '2026-09-17.',
    where: 'oauth-oidc/oauth2.ts, oauth-oidc/oauth2_bcp.js, ' +
           'oauth-oidc/client_auth.js' },
  { id: 'oauth-security-bcp',
    what: 'The OAuth 2.0 Security BCP (RFC 9700) is enforced',
    development: 'Only where oauth2.rfc9700 or oauth2.oauth21 is set, per ' +
                 'process or per realm. Off, this service answers a request ' +
                 'the BCP would refuse — which is how a client is exercised ' +
                 'against both answers.',
    product: 'ALWAYS, whatever those settings say, and a realm cannot turn ' +
             'it off. PKCE with S256 required of a public client, exact ' +
             'redirect-URI matching, no open redirect, no http redirect URI ' +
             'off the loopback, a challenge or nonce that cannot be ' +
             'replayed, a nonce with any id_token, no response type that ' +
             'issues an access token from the authorization endpoint, and ' +
             'refresh tokens that rotate with reuse detection. It is what a ' +
             'public client is held to INSTEAD of a credential, and it is ' +
             'why one can be allowed at all (2026-09-17).',
    where: 'common/mode.js, oauth-oidc/oauth2_bcp.js, ' +
           'oauth-oidc/sender_constraints.js' },
  { id: 'public-client-grants',
    what: 'Which grants a public client may use',
    development: 'Every grant this service offers, to anybody.',
    product: 'The authorization code and refresh grants, and not the client ' +
             'credentials grant (RFC 6749 section 4.4 defines it for ' +
             'confidential clients; OAuth 2.1 section 4.2 says so outright) ' +
             'or the resource owner password grant (RFC 9700 section 2.4: ' +
             'it MUST NOT be used). A confidential client is unaffected.',
    where: 'oauth-oidc/oauth2.ts' },
  { id: 'introspection',
    what: 'A caller of /oauth2/introspect authenticates, and hears only ' +
          'of tokens meant for it',
    development: 'An RFC 7662 JSON introspection answers anybody who holds ' +
                 'the token string, with no client credential. An RFC 9701 ' +
                 'JWT response (Accept: application/token-introspection+jwt) ' +
                 'is the exception in both modes: its aud names the resource ' +
                 'server that asked, so that caller must authenticate as a ' +
                 'client with a credential on file, and is refused 400 ' +
                 'invalid_client otherwise. Such a caller is held to what ' +
                 'product holds it to: a token that is not meant for it is ' +
                 'answered active: false.',
    product: 'Every introspection request must authenticate as a client ' +
             'with a credential that verifies — client_secret_basic or post, ' +
             'a client assertion, or an RFC 8705 certificate — and is ' +
             'refused ' +
             '401 invalid_client otherwise (400 for a JWT request, RFC 9701 ' +
             'section 5). It is told of a token issued to itself, one whose ' +
             'aud names it, and an access token for this service\'s own ' +
             'resources. Any other token, and a refresh token of another ' +
             'client, is answered active: false, as an invalid one is.',
    where: 'oauth-oidc/oauth2.ts, oauth-oidc/introspection_jwt.ts' },
  { id: 'revocation',
    what: 'A caller of /oauth2/revoke authenticates, and revokes only its ' +
          'own token',
    development: 'An RFC 7009 revocation with no client credential revokes ' +
                 'any access or refresh token this realm issued, for anybody ' +
                 'who holds the token string. A caller that DOES present a ' +
                 'credential is held to what product holds it to: a ' +
                 'credential that does not verify is refused 401 ' +
                 'invalid_client, and a token issued to another client ' +
                 'is refused invalid_grant.',
    product: 'Every revocation request must come from a client: a ' +
             'confidential one presents a credential that verifies (the ' +
             'token endpoint\'s methods), a public one names its registered ' +
             'client_id, and anything else is refused 401 invalid_client ' +
             '(RFC 7009 section 2.1). A token issued to another client is ' +
             'refused 400 invalid_grant and nothing is revoked.',
    where: 'oauth-oidc/oauth2.ts' },
  { id: 'oid4vp-x509-host',
    what: 'The OpenID4VP Verifier\'s x509_san_dns name is configured, never ' +
          'taken from a request',
    development: 'With oid4vp.x509DnsName empty and global.publicBaseUrl ' +
                 'not pinned, the Verifier certifies the host a request ' +
                 'arrived at (one certificate per name, sixteen at most a ' +
                 'realm) and names it as its x509_san_dns Client ' +
                 'Identifier.',
    product: 'The name is oid4vp.x509DnsName, or the host of ' +
             'global.publicBaseUrl; with neither, an x509_san_dns request is ' +
             'refused (STS-VC-0110) — the Response URI is built from the ' +
             'same host, so a Host header would choose where a signed, ' +
             'trusted request sends presentations. x509_hash needs no name ' +
             'and is unaffected.',
    where: 'oid4vc/vc_verifier.ts, common/pki.js' },
  { id: 'request-objects',
    what: 'A JWT-secured authorization request is signed, and a request_uri ' +
          'is HTTPS',
    development: 'A request object signed with `none` (OpenID Connect Core ' +
                 '6.1) is accepted unless a signed one is required — by ' +
                 'oauth2.requireSignedRequestObject, the client\'s entry or ' +
                 'the authorization server\'s profile. A registered ' +
                 'request_uri may be plain http and may answer with any ' +
                 'media type; both are logged.',
    product: 'A request object must be signed (RFC 9101 section 4) and is ' +
             'refused invalid_request_object otherwise. A registered ' +
             'request_uri must be https and must answer ' +
             'application/oauth-authz-req+jwt or application/jwt, or the ' +
             'request is refused invalid_request_uri, as it is when its ' +
             'host resolves to a loopback, private, link-local or ' +
             'reserved address. In both modes a request_uri is fetched ' +
             'only when the client registered it.',
    where: 'oauth-oidc/request_object.ts' },
  // 2026-09-09: `adminApi.authRequired` (on by default, both modes) put an
  // access token in front of this surface. Since #446 (2026-10-05) product
  // ignores the setting turned off, where it fell back to the console's
  // session and roles until then.
  { id: 'management-api',
    what: '/admin-api requires an access token and a role',
    development: 'An OAuth 2.0 access token carrying admin:read or ' +
                 'admin:write, while adminApi.authRequired is on (the ' +
                 'default). With it off: open. It is what the tests drive ' +
                 'and the way back in when nobody holds a role — which also ' +
                 'means anybody who can reach this port can grant themselves ' +
                 'the console roles through it.',
    product: 'The same access token, always. adminApi.authRequired=false ' +
             'is refused on write and ignored where it is stored: this ' +
             'API\'s gate is the console\'s only gate, so nothing may open ' +
             'it. The way back in is adminApi.clientSecret, pinned before ' +
             'the start.',
    where: 'mgmt-api/admin_api.ts' },
  { id: 'console',
    what: '/admin requires a sign-in and a role',
    development: 'Required — and it always was; the setting that could turn ' +
                 'it off is gone. The sign-in behind it checks no password, ' +
                 'so what the gate proves is that somebody typed a name that ' +
                 'holds a role.',
    product: 'Required, and the sign-in behind it verifies the credential.',
    where: 'admin-ui/admin.ts' },
  // #103 (2026-09-22). The row the `console` row above cannot state: WHO may
  // use the console before anybody has taken charge of it.
  { id: 'console-bootstrap-window',
    what: 'The console is not opened to everybody before its bootstrap ' +
          'administrator arrives',
    development: 'Until a realm\'s bootstrap administrator first signs in ' +
                 'to /admin — or, where none was seeded, while the roster ' +
                 'is empty — every signed-in person holds the console ' +
                 'roles in that realm (all three in the default realm, ' +
                 'Admin Read and Admin Write in a trust realm), ' +
                 'while admin.openWhenEmpty is on. Any ' +
                 'sign-in by that account closes the window.',
    product: 'Nobody holds a role because of the window, whatever ' +
             'admin.openWhenEmpty says: only the roster decides. Until the ' +
             'bootstrap administrator has claimed the console, its roles are ' +
             'honoured only from a PASSWORD sign-in through its own realm ' +
             '(amr pwd, verified here, not a federation partner, a ' +
             'certificate, a wallet or a Kerberos ticket), and only that ' +
             'sign-in claims it (STS-ADMIN-0796); the debugger and a ' +
             'session\'s certificate-enrollment authority wait for the ' +
             'claim. A realm with no bootstrap administrator and an empty ' +
             'roster is closed and logged at startup (STS-ADMIN-0798); ' +
             'POST /admin-api/rbac/grant is the way in.',
    where: 'admin-ui/admin_rbac.ts, admin-core/admin_views.ts, ' +
           'admin-ui/admin.ts, debugger/debugger_access.ts, ' +
           'common/cert_enrollment.ts' },
  { id: 'certificate-enrollment',
    what: 'ACME and EST require TLS; an enrollment credential is verified',
    development: 'ACME (/enroll/acme) and EST (/.well-known/est) answer over ' +
                 'plain HTTP as well and log that they did. An EST password ' +
                 'is not checked (the credentials row) and an application\'s ' +
                 'client secret is not required. An ACME External Account ' +
                 'Binding MAC and a SCEP challenge password ARE verified, and ' +
                 'who a certificate may be issued for is enforced exactly as ' +
                 'in product: yourself, or anybody in the realm if you hold ' +
                 'Admin Write.',
    product: 'A request that did not arrive over TLS is refused ' +
             '(STS-ENROLL-0060). EST verifies the directory password and ' +
             'requires the client secret. Everything else is as in ' +
             'development.',
    where: 'common/cert_enrollment.ts, acme/, est/, scep/' },
  { id: 'scim',
    what: '/scim/v2 requires a credential',
    development: 'Required in one of RFC 7644 section 2\'s six schemes — and ' +
                 'it always was — with none of them verified beyond its shape.',
    product: 'Required and verified. HTTP Digest is not offered, because RFC ' +
             '7616 needs the password or its hash and a scrypt hash can ' +
             'check neither; a HOBA key may be registered only by the ' +
             'signed-in owner of an existing account, and registering one ' +
             'never creates an account.',
    where: 'scim/scim_auth.ts' },
  { id: 'shared-signals',
    what: '/ssf requires a credential',
    development: 'Required in one of the schemes the endpoints accept — and ' +
                 'it always was — none verified beyond its shape.',
    product: 'Required and verified: a Basic credential is checked against ' +
             'the person\'s userPassword, and ssf.authBasic removes the ' +
             'scheme.',
    where: 'ssf/ssf_auth.ts' },
  { id: 'demo-data',
    what: 'A new service contains demonstration data',
    development: 'The directory is seeded with three people, two groups, a ' +
                 'bind account, and the remote-pep-1 and xacml-user-1 ' +
                 'identities in the two XACML role groups; the KDC with ' +
                 'fixture accounts, delegation rules and a trusted realm ' +
                 'whose passwords are written in its source; the SPIFFE ' +
                 'registry with sample entries; and every person is given ' +
                 'generated credential attributes.',
    product: 'None of it. The directory, the principal database and the ' +
             'registry hold what was configured or provisioned, and nothing ' +
             'else — the two XACML role groups exist and are empty, and the ' +
             'KDC refuses to build krbtgt or its service account on the ' +
             'passwords published in this repository.',
    where: 'ldap/ldap_server.js, kerberos/krb5_principals.js, ' +
           'spiffe/spiffe_registry.ts' },
  { id: 'test-double',
    what: 'The service describes itself as a test double',
    development: '`testDouble` is true in GET /admin-api/sts-metadata: this ' +
                 'service checks no password and validates no access ' +
                 'token, and an endpoint list must not read as a claim that ' +
                 'it does. The console index draws What it deliberately ' +
                 'does not do.',
    product: '`testDouble` is false: passwords are verified and access ' +
             'tokens validated, and the document says so. The console ' +
             'index does not draw that list.',
    where: 'sts_metadata.ts, admin-ui/admin.ts' },
  { id: 'claim-values',
    what: 'A claim value may be invented',
    development: 'A token names a persona — family name `Mock`, an address ' +
                 'at sts.example with email_verified true — a credential ' +
                 'fills an absent attribute with a generated value, and a ' +
                 'security event names an @example.com subject, and a ' +
                 'person with no recorded identity verification is answered ' +
                 'one under the trust framework `urn:sts:demo` (OpenID ' +
                 'Connect for Identity Assurance 1.0, #127).',
    product: 'A value comes from the person\'s directory entry or is ' +
             'omitted; `verified_claims` are released only from a ' +
             'verification recorded on the entry, and email_verified is ' +
             'true only for a verified address: one the person proved ' +
             'through a mailed link (#63), or one a trusted source wrote — ' +
             'an administrator (the console, /admin-api, or an LDAP write ' +
             'holding Admin Write), SCIM, or a federation partner that did ' +
             'not say email_verified false (#64).',
    where: 'common/helpers.js, oauth-oidc/oauth2.ts, oid4vc/vc_claims.ts, ' +
           'ssf/ssf_subjects.js, ssf/risc.ts, ' +
           'common/identity_assurance.js' },
  // 2026-10-19 (#396).
  { id: 'required-attributes',
    what: 'A person carries the attributes the realm\'s attribute policy ' +
          'requires',
    development: 'The policy is stored and drawn on Directory > Policies ' +
                 'and not enforced: a person may be created with no more ' +
                 'than a username, and an edit may empty any attribute ' +
                 'but cn and sn.',
    product: 'A create that leaves a required attribute without a value is ' +
             'refused (STS-LDAP-0162) at every door — the console, ' +
             '/admin-api, SCIM, an LDAP add (objectClassViolation, 65), a ' +
             'HOBA registration and the bulk import (STS-LDAP-0163) — and a ' +
             'federated first sign-in whose partner did not supply one ' +
             'creates nobody (STS-FED-0158). An edit that would take a ' +
             'required value away is refused (STS-LDAP-0164). uid, cn and ' +
             'sn are always required; givenName and mail by default. A ' +
             'person who already lacked one is not refused a sign-in or an ' +
             'edit of something else.',
    where: 'common/attribute_policy.ts, ldap/ldap_server.js, ' +
           'ldap/person_editor.ts, scim/scim.ts, scim/scim_auth.ts, ' +
           'persistence/bulk_import.js' },
  { id: 'saml-request-signatures',
    what: 'A SAML 2.0 service provider\'s request is signed',
    development: 'An unsigned AuthnRequest or LogoutRequest is accepted ' +
                 '(saml2.requireSignedAuthnRequests=auto) unless the service ' +
                 'provider\'s consumed metadata says AuthnRequestsSigned. A ' +
                 'signature that IS present is verified against the service ' +
                 'provider\'s registered certificate and refused if it does ' +
                 'not verify; with no registered certificate it is recorded ' +
                 'as not verified. The certificate a request carries in its ' +
                 'KeyInfo is recorded as OBSERVED — never a trust anchor — ' +
                 'and an assertion may still be encrypted to it when the ' +
                 'entry holds no other certificate.',
    product: 'An unsigned AuthnRequest or LogoutRequest is refused ' +
             '(STS-SAML-0063). A signature is verified exactly as in ' +
             'development, and one with no registered certificate to check ' +
             'it against is refused as unsigned. An OBSERVED certificate is ' +
             'not encrypted to until an operator confirms it on the SAML 2.0 ' +
             'page or with POST /admin-api/saml2/confirm-signing-certificate.',
    where: 'saml/request_signature.ts, saml/saml2_sso.ts' },
  { id: 'saml-metadata-query',
    what: 'A Metadata Query lookup registers only a service provider an ' +
          'operator or a trust anchor vouched for',
    development: 'A request from an unknown entityID starts an MDQ lookup ' +
                 '(saml2.mdqBaseUrl), and an answer that describes that ' +
                 'entity creates the application entry, held to ' +
                 'saml2.metadataTrustAnchors only when any are set. The ' +
                 'Import from MDQ action does the same with or without ' +
                 'anchors.',
    product: 'A lookup started by a request is not made for an unknown ' +
             'entityID when the realm has no saml2.metadataTrustAnchors ' +
             '(STS-SAML-0080); with anchors the answer creates the entry ' +
             'only when its signature verifies against one of them ' +
             '(STS-SAML-0081). An operator\'s Import from MDQ with no anchor ' +
             'is refused (STS-SAML-0084) unless ' +
             'saml2.mdqImportWithoutAnchors is on. The refused entityIDs ' +
             'are listed on the SAML 2.0 page and GET /admin-api/saml2 ' +
             '(mdqRefused).',
    where: 'saml/sp_metadata.ts, saml/saml2_sso.ts' },
  { id: 'saml-unregistered-providers',
    what: 'Per-provider SAML metadata and endpoints answer only for a ' +
          'registered provider',
    development: 'GET /saml2/metadata/{sp} and /saml11/metadata/{rp} mint a ' +
                 'signed document for any name, and the SSO, SLO, artifact ' +
                 'and responder endpoints under {sp} or {rp} answer for it.',
    product: 'Each of those paths answers 404 for a name that is not a ' +
             'registered SAML 2.0 service provider (STS-SAML-0082) or SAML ' +
             '1.1 relying party (STS-SAML-0083). The unscoped documents are ' +
             'unchanged.',
    where: 'saml/saml2_sso.ts, saml/saml11_sso.ts' },
  { id: 'unregistered-applications',
    what: 'A token is issued only for a registered application (#496)',
    development: 'A WS-Trust RST is answered for any AppliesTo, and for none ' +
                 '(a token with no audience restriction); a WS-Federation ' +
                 'wsignin1.0 for any wtrealm. Each is issued under the ' +
                 'shared entityID, and the application is filed in the ' +
                 'register by its first sighting.',
    product: 'An RST whose AppliesTo resolves to no registered application ' +
             '(appRegisteredBy unset — a sighting is not a registration) is ' +
             'refused with wst:InvalidScope (STS-WSTRUST-0030), and one with ' +
             'no AppliesTo with wst:InvalidRequest (STS-WSTRUST-0031), for ' +
             'every token type and OnBehalfOf / ActAs, before the requester ' +
             'is authenticated or anything is recorded. A wsignin1.0 whose ' +
             'wtrealm names no registered relying party is refused with a ' +
             '404 page (STS-WSFED-0021) before the sign-in screen.',
    where: 'ws-trust/wstrust.ts, ws-federation/wsfed.ts' },
  { id: 'unregistered-oauth-clients',
    what: 'An OAuth 2.0 client is served only when registered (#496)',
    development: 'The authorization endpoint asks nothing about the ' +
                 'client_id beyond its redirect URIs, and the token ' +
                 'endpoint files a client it has seen before refusing it. ' +
                 'An RFC 8693 audience a sighting filed is a target, and an ' +
                 'assertion\'s audience naming one is a relying party.',
    product: 'An authorization request or PAR naming a client_id nobody ' +
             'registered (appRegisteredBy unset — a sighting is not a ' +
             'registration) is a 400 on this server, never redirected ' +
             '(STS-OAUTH-0947; none named: STS-OAUTH-0948); a token request ' +
             'naming one is 401 invalid_client (STS-OAUTH-0949) before it ' +
             'is counted or recorded. An RFC 8693 audience or resource ' +
             'naming an unregistered application is the policy\'s ' +
             'unregistered-target (invalid_target, STS-OAUTH-0793), and an ' +
             'exchanged assertion\'s audience must be a registered ' +
             'application under any-declared-relying-party.',
    where: 'oauth-oidc/oauth2.ts, common/delegation_policy.ts, ' +
           'oauth-oidc/exchange_assertions.ts' },
  { id: 'unregistered-saml-providers',
    what: 'A SAML service provider or relying party is answered only when ' +
          'registered (#496)',
    development: 'An AuthnRequest, a LogoutRequest and a SAML 1.1 browser ' +
                 'flow are answered for any Issuer; the signature check ' +
                 'records it, and an entry a sighting filed counts as a ' +
                 'service provider on the per-SP paths.',
    product: 'An AuthnRequest whose Issuer is no registered SAML 2.0 ' +
             'service provider (appRegisteredBy unset — a sighting is not ' +
             'a registration) is a 403 page before its signature is ' +
             'checked (STS-SAML-0103; only a Metadata Query lookup for an ' +
             'unknown entityID is still queued, under the trust-anchor ' +
             'rule); a LogoutRequest from one ends nothing (STS-SAML-0104); ' +
             'a SAML 1.1 flow for an unregistered relying party is a 403 ' +
             'page (STS-SAML-0105). The per-SP paths, the attribute ' +
             'authority and the SAML 1.1 responder count only a registered ' +
             'entry, and an MDQ lookup treats an unregistered entry as ' +
             'unknown.',
    where: 'saml/saml2_sso.ts, saml/saml11_sso.ts, saml/sp_metadata.ts' },
  { id: 'unregistered-gnap-clients',
    what: 'A GNAP client or resource server is served only when ' +
          'registered (#496)',
    development: 'An unknown proved key is made an application entry on ' +
                 'first sight, and that entry\'s key and instance ' +
                 'identifier are accepted from then on.',
    product: 'An unknown key is refused (STS-GNAP-0082), and so is a key or ' +
             'an instance identifier belonging to an entry nobody ' +
             'registered (appRegisteredBy unset — one created on first ' +
             'sight is not a registration): 401 invalid_client or ' +
             'invalid_resource_server (STS-GNAP-0902), before the entry is ' +
             'sighted again or anything is issued.',
    where: 'gnap/gnap_grants.ts' },
  { id: 'return-addresses',
    what: 'A response goes where the request says',
    development: 'Any absolute URL a SAML AuthnRequest, a SAML 1.1 shire, a ' +
                 'WS-Federation wreply or a wallet link names is used, ' +
                 'registered or not — and an address a sighting writes onto ' +
                 'an application entry (or a callback the console or portal ' +
                 'learns from a Host header) is MARKED as observed on ' +
                 'appReturnAddressObserved.',
    product: 'Only an address registered on the application\'s own entry — ' +
             'and a sighting never adds one. An address still marked as ' +
             'observed is NOT registered: development put it there and it is ' +
             'refused until an operator confirms it on the application\'s ' +
             'page or with POST /admin-api/applications/confirm-address ' +
             '(STS-REG-0049). Addresses recorded before sightings were ' +
             'marked carry no mark and still need reviewing before a realm ' +
             'is switched. The console\'s and the portal\'s own callbacks ' +
             'are not learnt from a request\'s Host header (set ' +
             'global.publicBaseUrl), and a WebAuthn RP ID that does not fit ' +
             'the host refuses the ceremony instead of falling back to it.',
    where: 'saml/saml2_sso.ts, saml/saml11_sso.ts, ws-federation/wsfed.ts, ' +
           'oid4vc/vc_offers.ts, oid4vc/vc_verifier.ts, ' +
           'common/applications.js, common/oidc_rp.ts, authn/authn.ts' },
  { id: 'test-controls',
    what: 'Test controls are open',
    development: 'Signing another person out with ' +
                 '?username=, open dynamic client registration, the SAML ' +
                 '1.1 attribute authority and HOBA key registration all ' +
                 'answer anybody, a refused SCIM Digest challenge prints ' +
                 'the shared password, and the console\'s restore-kerberos ' +
                 'clears a Kerberos sign-out instant.',
    product: 'Each is refused, or requires the credential its administrative ' +
             'equivalent already requires. A sign-out naming anybody but the ' +
             'signed-in caller is refused whatever logout.anyUser says. ' +
             'restore-kerberos is refused on the console and on ' +
             '/admin-api alike, so a Kerberos sign-out stands until the ' +
             'latest a ticket from before it could be valid. ' +
             'Dynamic client registration is refused unless ' +
             'oauth2.openRegistration is on — or the registration carries a ' +
             'software statement this realm trusts (it issued it, or an ' +
             'application declares its issuer) and ' +
             'oauth2.softwareStatementOpensRegistration is on, which is the ' +
             'operator deciding who may register by deciding whose ' +
             'statements to trust.',
    where: 'oauth-oidc/oauth2.ts, logout/logout.ts, saml/saml11_sso.ts, ' +
           'scim/scim_auth.ts, admin-core/admin_actions.ts' },
  { id: 'directory-writes',
    what: 'A write to the directory over LDAP is authorized',
    development: 'Any connection may add, modify, rename or delete any entry ' +
                 'in any realm, anonymous ones included — which is what lets ' +
                 'a test drive the raw socket with no setup.',
    product: 'An anonymous connection writes nothing. A connection bound as ' +
             'somebody holding Admin Write — in the default realm\'s ' +
             'directory, and not merely because no role has a member yet — ' +
             'writes anything. Anybody else may modify only their OWN entry, ' +
             'and only the attributes ldap.selfWritableAttributes names; a ' +
             'userPassword among them still meets the password policy. The ' +
             'refusal is LDAP result code 50, insufficientAccessRights. What ' +
             'this does not cover is READING: see directory-reads and ' +
             'directory-read-authorization.',
    where: 'ldap/ldap_server.js' },
  { id: 'directory-reads',
    what: 'A read of the directory over LDAP requires a bind, and never ' +
          'returns a credential',
    development: 'Any connection, anonymous or never bound, may search and ' +
                 'compare every entry and read every attribute but a ' +
                 'Kerberos key, and may write createTimestamp, ' +
                 'modifyTimestamp and entryDN like any other attribute.',
    product: 'A search or compare on a connection that has not bound as ' +
             'somebody is refused with result code 50, ' +
             'insufficientAccessRights — the root DSE excepted, which a ' +
             'client reads to find out where to bind. Credential attributes ' +
             '(userPassword, pwdHistory, client secrets, registration access ' +
             'tokens, private keys, TOTP secrets, recovery codes, activation ' +
             'tokens and Kerberos keys) are never returned by a search, are ' +
             'invisible to a search FILTER so that it cannot be used as an ' +
             'oracle, and cannot be compared against; an administrator is ' +
             'not excepted. createTimestamp, modifyTimestamp and entryDN ' +
             'cannot be written by anybody, with result code 19, ' +
             'constraintViolation.',
    where: 'ldap/ldap_server.js' },
  // PAID 2026-09-23 (#106): it was NOT_YET's row of the same id, *any
  // connection that has bound as somebody may search and compare every entry
  // in the realm its base names*.
  { id: 'directory-read-authorization',
    what: 'A read of the directory over LDAP is authorized against the ' +
          'identity that bound',
    development: 'Any connection sees every entry and every attribute but a ' +
                 'Kerberos key, and any DN binds — an application\'s ' +
                 'included — which is what lets a test drive the raw socket ' +
                 'with no setup.',
    product: 'Somebody holding Admin Read, Admin Write or Security ' +
             'Administrator — on the default ' +
             'realm\'s roster, which reaches every realm, or on a realm\'s ' +
             'own, which reaches that realm — reads every entry in scope. ' +
             'Anybody else reads their OWN entry whole; of another person, ' +
             'only the attributes ldap.directoryReadableAttributes names ' +
             '(none by default, so another person is not there at all); a ' +
             'group only if they are a member of it, and then its cn, ' +
             'description and objectClass (its members too with ' +
             'ldap.groupMembersReadable); and the containers, by name. ' +
             'Applications, federations, policies, roles, trust anchors and ' +
             'SPIFFE registrations are invisible to them. An entry the ' +
             'reader ' +
             'may not see answers noSuchObject (32) exactly as a missing one ' +
             'does, an attribute they may not read is absent from the result ' +
             'AND to a search filter, and a compare against one is refused ' +
             'with 50. A bind DN that does not name a person — an ' +
             'application\'s, a federation\'s — is refused with 49 before ' +
             'its ' +
             'password is read. The root DSE and a base read of a CRL entry ' +
             'stay open, and credentials stay withheld from everybody.',
    where: 'ldap/ldap_server.js, ldap/directory_read_policy.ts' },
  { id: 'directory-binds',
    what: 'An LDAP bind is confidential, authenticated and rate limited',
    development: 'Every bind succeeds but one with the password "invalid", ' +
                 'on 389 and 636 alike, anonymous and unauthenticated ones ' +
                 'included, with no limit on how many fail.',
    product: 'An anonymous bind is refused with result code 48, ' +
             'inappropriateAuthentication, and a DN with an empty password ' +
             'with 53, unwillingToPerform (RFC 4513 sections 5.1.1 and ' +
             '5.1.2). A bind carrying a password on the plain listener is ' +
             'refused with 13, confidentialityRequired, before the password ' +
             'is read — use LDAPS, or turn ldap.plainListener off. FAILED ' +
             'binds are counted per bind DN and per address against ' +
             'security.rateLimitPerIdentity and security.rateLimitPerAddress ' +
             'within security.rateLimitWindowS, and a caller over either is ' +
             'refused with 53 before its password is checked; a successful ' +
             'bind clears its own DN\'s counter, never its address\'s, and ' +
             'is never counted.',
    where: 'ldap/ldap_server.js, common/websecurity.ts' },
  { id: 'spire',
    what: 'The SPIRE Server API requires an X509-SVID',
    development: 'Required over mutual TLS and authorized against SPIRE\'s ' +
                 'own per-method table; anybody may ask the local socket to ' +
                 'mint the SVID that gets them in.',
    product: 'The same, over a registry that no longer mints an entry for ' +
             'whoever asks.',
    where: 'spiffe/spiffe_auth.ts' },
  // #104 (2026-09-23): SPIRE's model, with the boundary verified.
  { id: 'spire-local-socket',
    what: 'A caller on the SPIRE Server API\'s Unix socket is the trusted ' +
          '`local` entity only where the socket\'s boundary holds',
    development: 'Every caller on the socket is `local` while ' +
                 'spiffe.trustLocalSocket is on (the default): the socket\'s ' +
                 'filesystem permissions are assumed to be the boundary, as ' +
                 'a real spire-server assumes.',
    product: 'The boundary is VERIFIED per connection: the socket must have ' +
             'been made 0600 and sit in a directory with no group or other ' +
             'bits (STS-SPIFFE-0117), and the peer\'s kernel uid, read with ' +
             'SO_PEERCRED through the native module, must be this ' +
             'service\'s own (STS-SPIFFE-0118; unreadable, STS-SPIFFE-0119). ' +
             'A caller failing either is not `local` and needs an ' +
             'administrator\'s X509-SVID on the TCP port.',
    where: 'spiffe/spiffe_auth.ts, spiffe/spiffe_grpc.ts, ' +
           'spiffe/spiffe_server.ts' },
  // #40 (2026-09-21): what node and workload attestation check, by mode.
  { id: 'spiffe-node-attestation',
    what: 'SPIFFE node attestation (AttestAgent)',
    development: 'Every type is VERIFIED by its attestor or refused — ' +
                 'join_token, x509pop, sshpop, tpm_devid, k8s_psat, ' +
                 'http_challenge, aws_iid, gcp_iit, azure_imds — as the ' +
                 'realm lists in spiffe.nodeAttestors.',
    product: 'The same; nothing about node attestation differs by mode.',
    where: 'spiffe/spiffe_node_attestation.ts' },
  { id: 'spiffe-workload-attestation',
    what: 'SPIFFE workload attestation (the Workload API Unix socket)',
    development: 'A caller\'s kernel credentials and process are read at ' +
                 'connect (spiffe.workloadAttestors: unix, docker, k8s) where ' +
                 'the native module is built; without it the socket is served ' +
                 'on transport selectors alone and says so. Asserted ' +
                 'selectors are believed when spiffe.acceptAssertedSelectors ' +
                 'is on, and spiffe.attestWorkloads off answers every caller ' +
                 'with every entry.',
    product: 'Without the native module the Workload API socket is NOT ' +
             'served. Asserted selectors are never believed, and a caller ' +
             'is answered only with the entries its selectors match, ' +
             'whatever spiffe.attestWorkloads says; both settings are ' +
             'ignored where they are read (logged once, STS-CORE-0106) and ' +
             'refused on write (STS-CORE-0103).',
    where: 'spiffe/spiffe_peer.ts, spiffe/spiffe_auth.ts, ' +
           'spiffe/spiffe_workload.ts' },
  // #166 (2026-09-23): the Workload API over TCP, and what an entry must
  // select.
  { id: 'spiffe-workload-tcp',
    what: 'The SPIFFE Workload API over TCP (spiffe.workloadPort)',
    development: 'Served on spiffe.grpcHost, the wildcard included. A TCP ' +
                 'caller is not attested — there is no peer process to ask — ' +
                 'and is identified by its transport, the endpoint it ' +
                 'reached and its source address.',
    product: 'NOT SERVED (STS-SPIFFE-0120) unless ' +
             'spiffe.workloadTcpSourceAuthenticated declares that the ' +
             'network authenticates source addresses (Workload Endpoint ' +
             'section 3), and then only on a named address: a wildcard ' +
             'spiffe.grpcHost is refused (STS-SPIFFE-0121). A realm switched ' +
             'to product with the port already bound refuses every call on ' +
             'it with the same codes.',
    where: 'spiffe/spiffe_auth.ts, spiffe/spiffe_server.ts, ' +
           'spiffe/spiffe_grpc.ts' },
  { id: 'spiffe-entry-selectors',
    what: 'A SPIFFE registration entry selects something that identifies a ' +
          'workload',
    development: 'Any selectors, none included: an entry on transport:tcp ' +
                 'alone is issued to every TCP caller, and an invented entry ' +
                 'carries exactly that.',
    product: 'An entry with no selector, or only transport: and endpoint: ' +
             'ones, is refused at the console, /admin-api and the SPIRE ' +
             'Server API (STS-SPIFFE-0122; INVALID_ARGUMENT per item there), ' +
             'and one already in the registry answers no caller ' +
             '(STS-SPIFFE-0123). A peer: selector matches the source address ' +
             'exactly — no prefixes, as in SPIRE.',
    where: 'spiffe/spiffe_registry.ts, spiffe/spiffe_workload.ts' },
  // 2026-09-12. The one row here whose two columns differ in what is REFUSED
  // for a reason that is not "development checks nothing": both modes consult
  // the register, and the difference is what an UNREACHABLE foreign CRL costs.
  { id: 'revocation-check',
    what: 'A presented certificate is checked for revocation',
    development: 'SOFT-FAIL (pki.revocationCheck=auto). A certificate this ' +
                 'service issued is looked up in its own register, the whole ' +
                 'chain, and a revoked one is refused; one from another ' +
                 'authority is checked with the OCSP responder and the CRL ' +
                 'it names, and a status that cannot be fetched or verified ' +
                 'is accepted and reported.',
    product: 'HARD-FAIL (pki.revocationCheck=auto). The same lookups, and a ' +
             'foreign certificate whose status cannot be fetched, verified ' +
             'or trusted as fresh — or that its issuer\'s responder does not ' +
             'know — is REFUSED too: an attacker who can block a fetch ' +
             'cannot turn "revoked" into "accepted". So is one whose only ' +
             'list or responder is at an address this service is ' +
             'configured not to dial (plain ldap: under pki.revocationLdap' +
             '=ldaps, any ldap with it off, a relative name without ' +
             'pki.revocationLdapDirectory; STS-PKI-0188): the issuer ' +
             'published a list and this service\'s own policy is what ' +
             'stopped it being read.',
    where: 'common/revocation_status.js, tls/tls_server.js, ' +
           'oauth-oidc/mtls.js, oauth-oidc/client_auth.js, ' +
           'scim/scim_auth.ts, spiffe/spiffe_auth.ts, common/pki.js' },
  // #174, 2026-09-23. A row of its own rather than a sentence on the one
  // above, because it is a different predicate answering a different question:
  // not "what if the status could not be fetched" but "what if there is
  // nothing to fetch at all".
  { id: 'revocation-unrevocable',
    what: 'A foreign certificate whose issuer names no CRL and no OCSP ' +
          'responder',
    development: 'ACCEPTED (pki.revocationRequireDistributionPoint=auto), ' +
                 'and the verdict says it could not be checked: there is ' +
                 'no fetch an attacker could block, and a client author\'s ' +
                 'test CA with no list is the usual first thing they build.',
    product: 'REFUSED under hard-fail (pki.revocationRequireDistributionPoint' +
             '=auto, STS-PKI-0190): a certificate issued by a CA — not ' +
             'self-signed — that names no distribution point and no ' +
             'responder can never be revoked, so a stolen key under it is ' +
             'good until it expires. One carrying RFC 9608 noRevAvail is ' +
             'accepted, because its issuer declared that no revocation ' +
             'information exists (section 4 skips the check). Setting ' +
             'the setting to off accepts the rest, with a warning.',
    where: 'common/revocation_status.js' },
  // #1360, 2026-11-06. One row for the master switch of paranoid PKI mode;
  // the per-use-case rows are settings, drawn with their state on
  // /admin/pki/trust rather than listed here one by one.
  { id: 'paranoid-pki',
    what: 'Every X.509 certificate relied on is held to the full checks ' +
          '(path, validity, revocation, usage fields) through one door',
    development: 'OFF (pki.paranoid=auto): every use case behaves as it did ' +
                 'before #1360 — a pinned certificate is not validity-' +
                 'checked, revocation is not consulted for an outbound peer, ' +
                 'an attestor or a partner\'s signer, and extendedKeyUsage ' +
                 'is asked only where a site asks it by hand. Set ' +
                 'pki.paranoid=on to exercise the checks here.',
    product: 'ON (pki.paranoid=auto): common/certificate_trust.ts holds ' +
             'every certificate — at a TLS handshake in either direction, ' +
             'under a signature, as an encryption recipient, in an ' +
             'attestation — to a path to an anchor this service was told ' +
             'about (the client or signer truststore, the realm\'s CA, a ' +
             'family\'s own setting), validity at now, revocation, and the ' +
             'basicConstraints, keyUsage and extendedKeyUsage its use case ' +
             'asks; a check the use case never ran is a refusal. One ' +
             'pki.paranoid<UseCase> row per use case restores that use ' +
             'case\'s earlier behaviour when off, and is drawn red on ' +
             '/admin/pki/trust (STS-PKI-0239).',
    where: 'common/certificate_trust.ts, common/pki.js, common/crypto.js, ' +
           'common/signer_truststore.ts' },
  // #3513, 2026-12-28.
  { id: 'identity-assertion-binding',
    what: 'An identity assertion (ID-JAG) is issued to, and redeemed by, a ' +
          'client that proves a key, and is bound to it',
    development: 'OFF (oauth2.identityAssertionBinding=auto): one is issued ' +
                 'and redeemed without a key. A client that proves a key ' +
                 'gets it bound. Set it to required to exercise the rule ' +
                 'here.',
    product: 'ON (oauth2.identityAssertionBinding=auto): a request with no ' +
             'DPoP proof and no client certificate is refused ' +
             '(STS-AGENT-0940), and so is an assertion that names no key ' +
             '(STS-AGENT-0948). Set it to optional to accept both.',
    where: 'oauth-oidc/identity_assertion_issue.ts, ' +
           'oauth-oidc/agent_platform_grant.ts' },
  // #2179, 2026-11-24. The administrative surface's device requirement.
  { id: 'admin-compliant-device',
    what: 'A person\'s credential for the administrative surface (the ' +
          'console, an admin:* scope) needs a compliant registered device',
    development: 'OFF (devices.requireCompliantDeviceForAdmin=auto): an ' +
                 'administrator signs in to the console from any browser, ' +
                 'as before. Set it to on to exercise the rule here.',
    product: 'ON (devices.requireCompliantDeviceForAdmin=auto): the ' +
             'issuance policy\'s device-required-admin rule refuses, at ' +
             'the token endpoint, every console token and every person\'s ' +
             'admin:* token that did not come from a compliant registered ' +
             'device of their own (STS-DEVICE-0054). It is ARMED per realm ' +
             'the first time a console administrator is issued one from ' +
             'a compliant device, and until then every administrator is ' +
             'admitted, so an install with no compliant device is never ' +
             'locked out; once armed it stays armed, and a program (the ' +
             'deployment\'s management credential) is the way back in. ' +
             'Directory > Devices says whether this realm is armed.',
    where: 'common/admin_device_requirement.ts, common/issuance_gate.js, ' +
           'xacml/xacml_templates.ts' },
  // ASVS 5.0.0 8.3.2, 2026-11-30. An authorization taken away revokes the
  // tokens that carry it.
  { id: 'authorization-change-revocation',
    what: 'Taking a role, a membership or a permission away revokes the ' +
          'outstanding tokens that carry it',
    development: 'OFF (oauth2.revokeOnAuthorizationChange=auto): a token ' +
                 'keeps what it was issued with until it expires, and the ' +
                 'CAEP token-claims-change is the only reaction. Set ' +
                 'oauth2.revokeOnAuthorizationChange=on to revoke here.',
    product: 'ON (oauth2.revokeOnAuthorizationChange=auto): a role or a ' +
             'role membership taken from a person, a person leaving a ' +
             'group, a delegated permission revoked, a permission removed ' +
             'from its resource or an allowed scope removed revokes the ' +
             'affected access and refresh tokens at once, found through ' +
             'the token register\'s index, so introspection, the refresh ' +
             'grant and this service\'s own resource servers refuse them. ' +
             'A JWT access token a third party validates by its signature ' +
             'alone is not reached; the CAEP signal is still sent.',
    where: 'oauth-oidc/authorization_revocation.ts, common/admin_stats.js, ' +
           'ldap/ldap_server.js, common/applications.js' },
  // #2254, 2026-11-25. OCSP stapling on this service's own listeners.
  { id: 'ocsp-stapling',
    what: 'Every TLS listener staples an OCSP response for the certificate ' +
          'it presents',
    development: 'OFF (tls.ocspStapling=auto): a client that asks for the ' +
                 'certificate status gets none, as before, and checks the ' +
                 'responder named in the certificate itself if it checks ' +
                 'at all. Set tls.ocspStapling=on to staple here.',
    product: 'ON (tls.ocspStapling=auto): the main port, LDAPS, the ' +
             'debugger and every custom listener staple the answer this ' +
             'service\'s own OCSP responder gives for their certificate, ' +
             'made in the process holding the socket and refreshed before ' +
             'its nextUpdate. A certificate from an outside authority is ' +
             'not stapled, and a staple that cannot be made leaves the ' +
             'handshake without one (STS-TLS-0079), never failed.',
    where: 'tls/ocsp_stapling.ts, common/pki_revocation.js' },
  // 2026-09-13. The embedded protocol debugger. Its GATE is not on this page
  // because it does not move: an access token carrying the debugger
  // permission, issued only to a console administrator, in both modes.
  { id: 'gnap-mtls-trust',
    what: 'A GNAP key proved by mutual TLS is a certificate a trusted ' +
          'authority issued to the client',
    development: 'PINNED (gnap.mtlsTrust=auto): the TLS client certificate ' +
                 'must be the one the key names — by thumbprint, or the ' +
                 'same public key — and a self-signed one is accepted (RFC ' +
                 '9635 section 7.3.2). No chain is built. A certificate this ' +
                 'service or another authority REVOKED is refused all the ' +
                 'same (pki.revocationCheck).',
    product: 'PKI (gnap.mtlsTrust=auto, RFC 9635 section 11.4): the ' +
             'certificate must build a chain to the client truststore, pass ' +
             'the revocation check, and be BOUND to the client\'s ' +
             'application entry — issued to it by this realm\'s TLS client ' +
             'authority, or carrying the one RFC 8705 subject parameter the ' +
             'entry registers (oauthTlsClientAuth*). A new certificate from ' +
             'the authority is accepted without re-registration, and its ' +
             'thumbprint is recorded on the entry. gnap.mtlsTrust=pinned ' +
             'turns this off for a realm; an entry may ask for pki where the ' +
             'realm does not, never the reverse.',
    where: 'gnap/gnap_proof.ts, gnap/gnap_grants.ts, common/applications.js' },
  { id: 'protocol-debugger',
    what: 'The identity protocol debugger is embedded, and what its api may ' +
          'dial',
    development: 'ON (debugger.enabled=auto): its own listener ' +
                 '(debugger.port) serves the debugger UI and forwards /api to ' +
                 'a child process. The api dials whatever a signed-in ' +
                 'administrator asks it to, including private networks.',
    product: 'OFF unless debugger.enabled=on. When on, the api child is ' +
             'handed an ALLOW-LIST — this service\'s own addresses and ' +
             'debugger.allowedDestinations — and refuses every other ' +
             'destination, raw sockets included.',
    where: 'debugger/debugger_server.ts, debugger/debugger_api_process.ts' },
  // 2026-09-22 (#49 P5).
  { id: 'client-secret-expiry',
    what: 'An expired client secret',
    development: 'ACCEPTED where a secret is checked, with an audit row ' +
                 'saying it had expired.',
    product: 'REFUSED at the token endpoint (invalid_client, ' +
             'STS-OAUTH-0558), and as a client_secret_jwt key, once the ' +
             'expiry on that secret\'s record on oauthClientSecret has ' +
             'passed. An application may hold several secrets, each with ' +
             'its own expiry; a rotation moves the live ones to expire after ' +
             'oauth2.clientSecretOverlapS.',
    where: 'oauth-oidc/client_auth.js, common/applications.js' },
  // 2026-09-22 (#42). It was NOT_YET's `key-overlap` — "a rotation has NO
  // OVERLAP" — until key GENERATIONS gave every unit a next key published
  // before it signs and retired keys that verify through their grace.
  { id: 'signing-key-rotation',
    what: 'Signing keys are rotated, with an overlap',
    development: 'NOT ROTATED: the keys are made anew at every start. Every ' +
                 'unit still carries its generations, so a next or retired ' +
                 'key made by hand is published and verifies as in product.',
    product: 'Every unit (realm, use case, algorithm) holds a NEXT key, ' +
             'published in the JWKS, the SAML and WS-Federation metadata ' +
             'and /crypto/metadata before it signs anything, promoted every ' +
             'signing.rotationIntervalDays by the signing.rotate job; the key ' +
             'it replaces goes on verifying for signing.retiredKeyGraceDays ' +
             'or the longest token lifetime, whichever is longer.',
    where: 'common/helpers.js, common/keystore.js, common/pki.js, ' +
           'pki/crypto_metadata_document.ts' },
  // 2026-09-23 (#169). It was the last sentence of NOT_YET's `kerberos-keys`
  // — "the krbtgt key has no rotation and so no previous version".
  { id: 'krbtgt-key',
    what: 'Each trust realm\'s krbtgt key: where it comes from, and its ' +
          'rotation',
    development: 'DERIVED from krb5.krbtgtPassword (the published default), ' +
                 'so a reader can decrypt every TGT, and NOT rotated on a ' +
                 'schedule. A rotation by hand on /admin/kerberos/principals ' +
                 'works here too: it replaces the derived key with a random ' +
                 'stored one for as long as the directory holds it.',
    product: 'RANDOM — RFC 3961 random-to-key for every enctype in ' +
             'krb5.enctypes — made once per realm, sealed on the directory ' +
             'entry krbtgt/<REALM>@<REALM> and never shown; ' +
             'krb5.krbtgtPassword is ignored. The krb5.krbtgt-rotate job ' +
             'replaces it every krb5.krbtgtRotationIntervalDays, keeping the ' +
             'version it replaced for the longest a TGT under it can live ' +
             '(renewals included), and never rotates while that window is ' +
             'still open. "Rotate and invalidate" is Active Directory\'s ' +
             'double reset in one act: nothing is kept and every TGT in the ' +
             'realm is refused KRB_AP_ERR_BADKEYVER.',
    where: 'kerberos/krb5_person_keys.ts, kerberos/krb5_krbtgt_rotation.ts, ' +
           'kerberos/krb5_principals.js' },
  // 2026-10-12: a base installation's acceptor keyed without a password.
  { id: 'kerberos-acceptor-key',
    what: 'The key the Kerberos acceptor decrypts tickets with when ' +
          'krb5.servicePassword is empty or the published default',
    development: 'DERIVED from the published krb5.servicePassword, so a ' +
                 'reader can derive it; an empty password creates no ' +
                 'account and the acceptor accepts no ticket.',
    product: 'RANDOM — a key per enctype in krb5.enctypes for the SPN ' +
             'krb5.servicePrincipal names, made once per realm at the start ' +
             '(or when the acceptor first asks), sealed on the application ' +
             'entry <spn>@<REALM> and never shown. Rotate it at ' +
             '/admin/kerberos/principals for a keytab. A ' +
             'krb5.servicePassword of the operator\'s own wins over it.',
    where: 'kerberos/krb5_person_keys.ts, kerberos/krb5_principals.js' },
  // 2026-09-26 (#164 decision 9, phase 2).
  { id: 'unattested-device-keys',
    what: 'A device key presented without a verifiable attestation is ' +
          'refused',
    development: 'A key proven on /portal/devices (a JWK proof, a linked ' +
                 'WebAuthn credential) or certified over EST or SCEP for a ' +
                 'device is registered with no attestation, or with one ' +
                 'that does not chain to devices.*TrustAnchors, and ' +
                 'recorded self-asserted.',
    product: 'Such a key is refused (STS-DEVICE-0024): only an Android Key ' +
             'Attestation, an Apple App Attest statement, a TPM key ' +
             'attestation or a WebAuthn attestation that verified and ' +
             'chained to an anchor registers a key. An administrator ' +
             'entering a key by value is an administrator\'s act and is ' +
             'accepted in both modes, recorded proof admin, self-asserted.',
    where: 'common/device_enrolment.ts, common/cert_enrollment.ts' },
  // 2026-10-06 (#256).
  { id: 'android-attestation-revocation',
    what: 'An Android attestation whose revocation could not be checked is ' +
          'not trusted, where the realm says so',
    development: 'With no current Android attestation status list (never ' +
                 'downloaded, the download failing, or stale) an Android ' +
                 'chain is recorded attested, its revocation UNCHECKED, ' +
                 'whatever devices.androidRevocationRequired says. A chain ' +
                 'the list revokes or suspends is self-asserted in both ' +
                 'modes.',
    product: 'The same by default. With devices.androidRevocationRequired ' +
             'on, an unchecked chain is recorded self-asserted: a device key ' +
             'is then refused (STS-DEVICE-0024) and a WebAuthn android-key ' +
             'statement untrusted.',
    where: 'common/attestation_revocation.ts' },
  // 2026-12-23 (#3147).
  { id: 'device-reports-heard',
    what: 'A hardware credential is refused while this node cannot tell ' +
          'which devices were reported lost at other nodes',
    development: 'A node that has read none of the other nodes\' changes ' +
                 'for a minute, or whose change-log pull is switched off, ' +
                 'answers from the reports it holds, so a device reported ' +
                 'lost elsewhere since then still signs in here.',
    product: 'Such a node refuses sign-ins and enrolments with a passkey, a ' +
             'client certificate or an imported code token until it reads ' +
             'the others\' changes again (STS-HWTOKEN-0019). A list of ' +
             'blocked devices that cannot be read refuses in both modes.',
    where: 'common/device_blocks.ts' },
  // 2026-12-23 (#3168).
  { id: 'one-person-per-device',
    what: 'A hardware device holds the credentials of one person',
    development: 'Several people may register credentials on one security ' +
                 'key or smart card.',
    product: 'A device whose attestation names its serial is refused to a ' +
             'second person while it holds somebody else\'s credential ' +
             '(STS-HWTOKEN-0026), unless allowSharedDevices is on in the ' +
             'realm\'s default passkey policy. A device several people held ' +
             'before keeps working for them and takes no new holder.',
    where: 'common/hardware_tokens.ts' },
  // 2026-10-06 (#257).
  { id: 'fresh-key-attestation',
    what: 'A TPM key attestation in a device certificate request must be ' +
          'fresh',
    development: 'A TPM2_Certify statement whose extraData is not a live ' +
                 'nonce issued at EST /nonce to the same client and cookie ' +
                 '(none fetched, expired, already spent, another client\'s, ' +
                 'or a request over SCEP, which has no nonce operation) ' +
                 'keeps its level and is recorded with freshness UNPROVEN ' +
                 'and the reason. A nonce that matches is spent.',
    product: 'Such a statement is refused (STS-DEVICE-0050): a captured ' +
             'attestation replayed in a new request for the same key is ' +
             'not a key made and held in a TPM now. A device certificate ' +
             'with a TPM attestation is therefore issued over EST only, ' +
             'after /nonce (draft-ietf-lamps-attestation-freshness section ' +
             '5.1).',
    where: 'common/cert_enrollment.ts, common/device_enrolment.ts, est/est.ts' },
  // 2026-11-14 (#1760).
  { id: 'pep-proxy-origin',
    what: 'A remote PEP\'s reverse proxy is reached by a browser over https',
    development: 'A proxy configuration may name a plain-http publicBaseUrl, ' +
                 'so a stack on one machine needs no listener certificate ' +
                 'for the proxy.',
    product: 'A publicBaseUrl that is not https is refused (STS-XACML-0188): ' +
             'the session mechanism\'s sign-in returns an authorization code ' +
             'there and its session cookie is Secure.',
    where: 'xacml/xacml_pep_proxy.ts' },
  { id: 'second-administrator',
    what: 'An act two-person approval holds waits for a second ' +
          'administrator',
    development: 'With admin.dualControl on, every such act runs when its ' +
                 'one administrator asks, and the audit log records that ' +
                 'nobody else approved it and why (STS-ADMIN-1161). LDAP ' +
                 'and SCIM make the changes they refuse in product.',
    product: 'With admin.dualControl on, the act is held until a second, ' +
             'different administrator approves it. It still runs on one ' +
             'word when nobody else could decide it, as in a fresh ' +
             'configuration with one administrator (STS-ADMIN-0976).',
    where: 'admin-core/dual_control.ts, ldap/ldap_server.js' },
  // 2026-12-29.
  { id: 'own-audiences',
    what: 'An assertion another party signed is accepted only when it names ' +
          'this service',
    development: 'With no public base URL pinned, the base a request ' +
                 'arrived under counts as this service\'s own, whatever its ' +
                 'host, so one process answers under every name it is ' +
                 'reached by. Where no base is pinned, a Host that is not ' +
                 'a bare host[:port] is refused at these doors ' +
                 '(STS-OAUTH-1132, STS-FED-0276).',
    product: 'A pinned base (global.publicBaseUrl, a listener\'s ' +
             'publicBaseUrl, global.mtlsBaseUrl) and a pinned oauth2.issuer ' +
             'are this service\'s own. With none pinned, the request\'s base ' +
             'counts only when its host is one tls.hostnames (a *. entry ' +
             'covering one label) or tls.ips covers, or the host of a ' +
             'pinned base, on one of this service\'s ports. That is the ' +
             'audience of an RFC 7523 or RFC 7522 grant (and the ' +
             'Recipient), of an RFC 8693 assertion or actor token, of a ' +
             'client assertion, of a Client Attestation PoP, of an ' +
             'OpenID Federation registration and of a JWT-SVID; the ' +
             'Audience, Recipient and Destination of a partner\'s SAML or ' +
             'WS-Federation response to a relationship with no ' +
             'fedLocalEntityId, and, whatever the relationship holds, ' +
             'the Destination of its sign-out message and the address ' +
             'an OAuth 2.0, OpenID Connect, OpenID 2.0, Discourse or AT ' +
             'Protocol answer returns to (STS-FED-0276); and the names ' +
             'WS-Trust answers to as an audience.',
    where: 'common/helpers.js (ownAudiences), oauth-oidc/oauth2.ts, ' +
           'oauth-oidc/exchange_assertions.ts, ' +
           'oauth-oidc/client_auth.js, oidfed/oidfed_registration.ts, ' +
           'federation/federation_sp.ts, federation/federation_slo.ts, ' +
           'ws-trust/wstrust.ts' }
];

// WHAT PRODUCT MODE STILL DOES NOT DO. Named here rather than left to be
// discovered, because a mode called `product` invites the assumption that
// everything in it is production-grade, and three things were not — all three
// narrowed or paid since, and NOT_YET below is the current list:
//
//   * ~~NO REVOCATION IS CHECKED ON A CLIENT CERTIFICATE~~ — **PAID ON
//     2026-09-12.** It read "there is no OCSP responder and no CRL fetch, in
//     either mode". The responder arrived on 2026-09-11 and the check on
//     2026-09-12 (`common/revocation_status.js`), with OCSP for a FOREIGN
//     certificate and delta and indirect CRLs the same day; what remains is
//     in NOT_YET below.
//   * ~~NOTHING THIS SERVICE MINTS SURVIVES A RESTART~~ — **PAID ON
//     2026-09-06 and left here as the record of it.** It read "in either
//     mode, because the signing key is regenerated on every start; a product
//     deployment needs key persistence and rotation, and that is a feature
//     rather than a mode". Both halves arrived that day: `keystore.js`
//     persists the keys in product mode, and with the premise gone
//     `persistence_minted.js` persists the sessions, tokens, codes,
//     artifacts, tickets, counters and audit log beside them. DEVELOPMENT
//     MODE IS UNCHANGED and the sentence is still true of it, which is why
//     it is qualified here rather than deleted.
//   * ~~A KERBEROS ACCOUNT POLICY IS STILL PERMISSIVE~~ — **REWRITTEN ON
//     2026-09-12.** It read "every seeded principal shares one password;
//     product mode does not give the existing ones distinct long-term keys".
//     Product mode now seeds no fixture principals at all; what is left is
//     the `kerberos-keys` row in NOT_YET below.
/**
 * What product mode does not yet do, as data, reported beside `REQUIREMENTS`.
 */
const NOT_YET = [
  // **THIS ROW NARROWED ON 2026-09-11 AND DID NOT GO AWAY.** It read *there
  // is no OCSP responder and no CRL fetch*; the first half stopped being true
  // that day — every authority in `/admin/pki` signs a CRL and answers OCSP —
  // and the SECOND half is what this row was always about and is unchanged.
  // Publishing revocation and consulting it are different pieces of work, and
  // a row deleted because half of it was done would have quietly removed the
  // half that is still outstanding.
  // **AND IT NARROWED AGAIN ON 2026-09-12, AND AGAIN DID NOT GO AWAY.** It
  // read *revocation is PUBLISHED and never CONSULTED*: a certificate revoked
  // on /admin/pki still authenticated here. `common/revocation_status.js`
  // consults it now at every door that accepts a presented certificate, and
  // the REQUIREMENTS row above says what each mode refuses. What is left is
  // the three things that file does not do, which are what this row is about.
  // **AND A THIRD TIME THE SAME DAY.** It named three things outstanding: OCSP
  // for a foreign certificate, indirect and delta CRLs, and a registered key.
  // The first two are consulted now — the responder a certificate names, with
  // delegated-responder validation, and delta and indirect lists with their
  // issuing distribution point — and what is left is narrower than either.
  { id: 'certificate-revocation',
    what: 'Revocation is CONSULTED for a presented certificate (see the ' +
          'requirement above) and for a REGISTERED one when it verifies ' +
          'something — the register, the OCSP responder (a delegated ' +
          'responder\'s own status included) and the CRL a foreign ' +
          'certificate names, over http, https and ldaps, delta CRLs merged, ' +
          'indirect CRLs read per issuer with their signer fetched from the ' +
          'list\'s caIssuers address where nothing here holds it. What ' +
          'remains is limits rather than work: a BARE key registered with no ' +
          'certificate (a JWK without x5c) names no issuer and no list, so ' +
          'only taking it off the entry stops it verifying; plain ldap: is ' +
          'dialled only when pki.revocationLdap allows it; a distribution ' +
          'point named relative to its CRL issuer is used only with ' +
          'pki.revocationLdapDirectory set and every RDN single-valued; and ' +
          'LDAPS 636 asks for no client certificate, so nothing there is ' +
          'consulted.' },
  // **THE SPIFFE HALF OF THIS ROW NARROWED ON 2026-09-11.** It said "the TLS
  // server certificate and the SPIFFE authorities, which belong to their own
  // modules and are shared across realms" — and the SPIFFE X.509 authority is
  // `common/pki.js`'s SPIFFE Issuing CA now, per realm, in the same sealed
  // `pki:` row family as the rest of the hierarchy, so in product mode it
  // survives a restart. The JWT authority does not: it has no certificate and
  // no hierarchy to hang from, so there is nothing for the keystore to keep it
  // beside.
  //
  // **AND THE POST-QUANTUM HALF CAME OFF IT ON 2026-09-12**, though the row
  // kept its id: `helpers.js`'s `pqKeysForAsync()` writes a realm's eleven
  // post-quantum keys into its stored key set (`keystore.remember()`), and a
  // restore puts them back — see common/CLAUDE.md, *THE POST-QUANTUM HALF WAS
  // WRITTEN AND NEVER READ BACK*. The id is an identifier a client may match
  // on, so it was not renamed.
  { id: 'post-quantum-keys',
    what: 'The TLS server certificate and the SPIFFE JWT authority are NOT ' +
          'persisted, in either mode: they belong to their own modules and ' +
          'are made again at every start (unless tls.certificateFile ' +
          'supplies the certificate). A realm\'s eleven post-quantum ' +
          'keys came off this row on 2026-09-12 — in product mode they are ' +
          'written with the realm\'s key set and restored with it — and the ' +
          'SPIFFE X.509 authority on 2026-09-11: it is this realm\'s SPIFFE ' +
          'Issuing CA under the service Root, so it persists in product mode ' +
          'exactly as the rest of the certificate authority does.' },
  { id: 'key-never-in-memory',
    what: 'A private key is DECRYPTED IN THIS PROCESS while it signs. Since ' +
          '2026-09-06 what is resident between signatures is the ciphertext, ' +
          'and `keys.plaintextRetention` decides how long the plaintext ' +
          'lives — but the key-encryption key is resident too, so this ' +
          'narrows the value of a SNAPSHOT (a core dump, a swapped page, a ' +
          'debugger attached for a moment) and defends against nothing that ' +
          'can read this memory at a moment of its choosing and wait for the ' +
          'next signature. A key that this process genuinely cannot read is ' +
          'an HSM, or a KMS that signs on your behalf, and is a different ' +
          'design rather than a setting. A JavaScript string also cannot be ' +
          'wiped: the decrypt buffer is zeroed and everything made out of it ' +
          'is released rather than erased.' },
  // **REWRITTEN 2026-09-12.** It read *product mode stops the KDC creating
  // principals on demand; it does not give the seeded ones distinct long-term
  // keys — they still share `krb5.userPassword`*. Product mode now seeds no
  // fixture principals at all, so there are no shared keys left to describe —
  // and what that exposed is the larger gap, which is this row now.
  { id: 'kerberos-keys',
    what: 'Product mode creates no fixture principals, no trusted realm and ' +
          'nothing on demand, and refuses the published service password. ' +
          'Directory people authenticate to the product KDC with ' +
          'keys derived from their own password when it is set or verified, ' +
          'sealed on their entry (`stsKrb5Keys`); service principals get ' +
          'random keys and a keytab shown once at ' +
          '/admin/kerberos/principals. A person\'s keytab (#59) is derived ' +
          'from a password in hand — their own on /portal/kerberos, or one ' +
          'an administrator sets with "Reset password and download keytab" ' +
          '— and never read out of storage. A password change or a ' +
          'rotation keeps ' +
          'the version it replaced — at most krb5.retainedKeyVersions, each ' +
          'for krb5.retainedKeyTtlS — so a ticket issued under it is still ' +
          'accepted until it could have expired, while pre-authentication ' +
          'and issuance use the current key only; "Drop previous versions" ' +
          'ends that window. The krbtgt key is random, stored and rotated ' +
          'since 2026-09-23 (the krbtgt-key requirement above). Since ' +
          '2026-09-15 each trust realm whose krb5.enabled ' +
          'is on has a KDC, a Kerberos realm and keys of its own, on the ' +
          'shared port.' },
  // `vci-request-encryption-key` WAS HERE AND WAS PAID ON 2026-09-12. The
  // OpenID4VCI request-encryption key is a member of each realm's key set now
  // (`helpers.js`'s `makeStsKeys()`), so it is per realm, travels to request
  // workers over the key channel with the rest of the set, and persists
  // wherever the signing keys do. What is left is the race every key-set
  // enrichment already has: two separate service instances on one store adding
  // a key to an OLD stored set at the same moment.
  // `truststore-door` WAS HERE AND WAS PAID IN TWO STEPS ON 2026-09-12: first
  // the gated door (/admin/tls/trust, POST /admin-api/tls/trust/{add,remove}),
  // then persistence — a runtime anchor is written to ou=trustAnchors in the
  // default realm's directory, restored before any listener binds, and
  // re-applied when another process changes the container. What is left is
  // narrower and is the directory's: any LDAP client allowed to write
  // ou=trustAnchors can add an anchor — which is Admin Write since the
  // `directory-writes` requirement, and nobody else can read the container
  // since `directory-read-authorization` (2026-09-23, #106).
  // `directory-authorization` WAS HERE AND ITS WRITE HALF WAS PAID ON
  // 2026-09-12 — see the `directory-writes` requirement above — and it was
  // narrowed the same day when `directory-reads` landed, to
  // `directory-read-authorization`: *any connection that has bound as somebody
  // may search and compare every entry in the realm its base names and read
  // every other attribute on it*. THAT WAS PAID ON 2026-09-23 (#106) — see the
  // `directory-read-authorization` requirement above.
];

// ---------------------------------------------------------------------------
// A SETTING THE MODE DOES NOT ALLOW, AS IT IS IN FORCE (#104, 2026-09-23).
//
// A row in `config.js` carrying `onlyWhile: '<predicate>'` may hold a value
// other than its default only while that predicate answers true. The WRITE is
// refused there (`modeWriteProblem()`, STS-CORE-0103); this is the READ, and
// the read is the guard, because `global.mode` is itself a runtime setting and
// a realm can be switched to product with a development-only value still
// stored. So a reader asks `valueInForce(key)` rather than `config.value(key)`
// and gets the row's DEFAULT whenever the predicate says no — with a warning,
// once per process and setting, naming it (STS-CORE-0106). "Once" is a set of
// at most one entry per marked row, bounded by the table, so it is not a cache
// in `common/cache_registry.js`'s sense and not periodic work.
//
// The four `…SkipTlsVerification` rows and SPIRE's kubelet skip carry the
// marker too and are read through `common/outbound_tls.ts`, which says so
// with each family's own code; nothing else reads them.
// ---------------------------------------------------------------------------
const ignoredAnnounced = new Set();
let rowsByKey = null;

// The configuration row for `key`, or null. Indexed on first use: `config.js`
// is loaded before this file, and its table does not change after.
function rowOf(key) {
  log.debug("Entering rowOf(). key=" + key);
  if (!rowsByKey) {
    rowsByKey = {};
    config.SETTINGS.forEach(function (row) {
      rowsByKey[row.key] = row;
    });
  }
  log.debug("Leaving rowOf().");
  return rowsByKey[key] || null;
}

// Does the mode allow `key` to hold `value`? True for a row with no marker,
// for the row's default, and wherever the marker's predicate answers true.
/**
 * Tells whether the mode allows a setting to hold a value: true for a row with
 * no `onlyWhile` marker, for the row's default, and wherever the marker's
 * predicate answers true.
 *
 * A list is judged element by element against `onlyWhileValues`.
 *
 * @param key - the setting
 * @param value - the value
 * @returns true when allowed
 */
function allowsValue(key, value) {
  log.debug("Entering allowsValue(). key=" + key);
  const row = rowOf(key);
  if (!row || !row.onlyWhile) {
    log.debug("Leaving allowsValue(). Unmarked.");
    return true;
  }
  // A LIST (#182, 2026-09-23): `krb5.enctypes` is a csv row, and what is
  // development-only is an ELEMENT of it — `23`, rc4-hmac — not the list.
  // So a list is allowed when none of its elements is one the marker names,
  // and is judged element by element even when it is the default, because
  // that row's default carries `23` on purpose (development exercises RC4 out
  // of the box) and product must not inherit it. `marked()` below is the one
  // reading of which elements those are, shared with `productValue()`.
  if (Array.isArray(value) && Array.isArray(row.onlyWhileValues)) {
    if (!marked(row, value).length) {
      log.debug("Leaving allowsValue(). No element the marker names.");
      return true;
    }
  } else if (value === row.dflt) {
    log.debug("Leaving allowsValue(). The default.");
    return true;
  } else if (Array.isArray(row.onlyWhileValues) &&
             row.onlyWhileValues.indexOf(value) < 0) {
    // `onlyWhileValues` narrows the marker to the values it names (#165): an
    // enum whose weaker values are not all development-only —
    // `oid4vp.requireStatusReference`'s `own-only` is allowed in product, its
    // `off` is not. A row without it marks every value but the default.
    log.debug("Leaving allowsValue(). A value the marker does not name.");
    return true;
  }
  const predicate = module.exports[row.onlyWhile];
  if (typeof predicate !== 'function') {
    // A marker naming no predicate is a defect in config.js; refusing the
    // value is the direction that cannot loosen anything.
    log.debug("Leaving allowsValue(). The marker names no predicate.");
    return false;
  }
  const allowed = !!predicate();
  log.debug("Leaving allowsValue(). " + allowed);
  return allowed;
}

// The value of `key` as the ambient realm's mode lets it be: the setting's own
// value, or its default where the mode refuses a development-only value.
/**
 * Reads a setting as the ambient realm's mode lets it be: its own value, or
 * what product reads a development-only value as.
 *
 * An ignored value is logged once per process (STS-CORE-0106).
 *
 * @param key - the setting
 * @returns the value in force
 */
function valueInForce(key) {
  log.debug("Entering valueInForce(). key=" + key);
  log.debug("Leaving valueInForce().");
  return inForce(key, config.value(key), key);
}

// The same for a value that came from somewhere OTHER than the setting — an
// application entry's override of it (#181: `saml2SignAssertion`,
// `saml2KeyTransportAlgorithm` …, read by `applications.settingFor()`).
// `source` names where it came from in the warning, and is part of what is
// said once, so the setting and each overriding attribute are each said once
// per process: still a set bounded by the table's rows and the schema's
// attributes, never by how many entries carry one.
/**
 * Returns a value from anywhere, such as an application's override of a
 * setting, as the mode lets it be.
 *
 * A refused value is read as the default (a list as itself without the marked
 * elements) and logged once per process and source (STS-CORE-0106).
 *
 * @param key - the setting the value is governed by
 * @param value - the value
 * @param source - where it came from, for the warning
 * @returns the value in force
 */
function inForce(key, value, source) {
  log.debug("Entering inForce(). key=" + key);
  if (allowsValue(key, value)) {
    log.debug("Leaving inForce(). As set.");
    return value;
  }
  const row = rowOf(key);
  const read = productValue(row, value);
  const said = key + '|' + String(source || key);
  if (!ignoredAnnounced.has(said)) {
    ignoredAnnounced.add(said);
    log.warn(errorCodes.tag('STS-CORE-0106') + 'mode: ' +
             (source && source !== key ? source + ' (overriding ' + key +
                                         ')' : key) +
             // A list names the ELEMENTS ignored (#182) — the default of
             // `krb5.enctypes` carries one, and "is set to" would say
             // somebody set it.
             (Array.isArray(value) && Array.isArray(row.onlyWhileValues)
               ? ' names ' + JSON.stringify(marked(row, value)) + ', which ' +
                 'is IGNORED, '
               : ' is set to ' + JSON.stringify(value) + ' and is IGNORED, ') +
             'because this realm is in product mode (global.mode=product): ' +
             writeRefusalReason(row.onlyWhile) + ' It is read as ' +
             JSON.stringify(read) + ' until it is reset. Said once per ' +
             'process.');
  }
  log.debug("Leaving inForce(). The product reading.");
  return read;
}

// The elements of a LIST value that a row's `onlyWhileValues` names (#182),
// compared as text: a csv row's value is an array of strings, and a caller
// asking about one enctype passes a number.
function marked(row, list) {
  log.debug("Entering marked(). key=" + row.key);
  const unless = row.onlyWhileValuesUnless;
  const names = (row.onlyWhileValues || []).concat(
    unless && config.value(unless.setting) !== true ? unless.values : []
  ).map(String);
  log.debug("Leaving marked().");
  return list.filter(function (one) {
    return names.indexOf(String(one)) >= 0;
  });
}

// WHAT A VALUE THE MODE REFUSES IS READ AS. For a single value that is the
// row's default, which is the product value by construction (#104). For a
// LIST (#182) it is the list WITHOUT the elements the marker names, in the
// order it was written — a product realm whose `krb5.enctypes` says
// `18,17,23` uses 18 and 17 — and where nothing would be left, the default
// without them, so a product KDC is never configured into offering nothing.
function productValue(row, value) {
  log.debug("Entering productValue(). key=" + row.key);
  if (!(Array.isArray(value) && Array.isArray(row.onlyWhileValues))) {
    log.debug("Leaving productValue(). The default.");
    return row.dflt;
  }
  const withheld = marked(row, value);
  const kept = value.filter(function (one) {
    return withheld.indexOf(one) < 0;
  });
  if (kept.length) {
    log.debug("Leaving productValue(). " + kept.length + " element(s).");
    return kept;
  }
  const fallback = config.parseAs(row.key, row.dflt);
  const dflt = fallback.ok && Array.isArray(fallback.value) ?
    fallback.value : [];
  log.debug("Leaving productValue(). The default's elements.");
  return dflt.filter(function (one) {
    return marked(row, [one]).length === 0;
  });
}

// WHY a marked row's value is not allowed, by the predicate the row names:
// the sentence the write refusal and the ignored-value warning both end with.
const WRITE_REFUSALS = {
  skipsOutboundTlsVerification:
    'verifying the certificate of whoever answers an outbound request is ' +
    'not optional there. Name a private CA in the matching CA file setting ' +
    'instead.',
  spoilsOnPurpose:
    'a deliberate defect may not make a response wrong there. Exercise a ' +
    'client against it in a development realm.',
  believesAssertedSelectors:
    'a selector a workload asserts about itself is a claim nothing checked, ' +
    'and product never believes one.',
  servesUnattestedEntries:
    'the Workload API answers a caller only with the registration entries ' +
    'its attested selectors match there, never with every entry.',
  acceptsCredentialsWithoutStatus:
    'a credential this realm issued that shows no status reference could ' +
    'be one that was revoked, so the Verifier requires one there. own-only ' +
    'is allowed, and oid4vp.statusOptionalIssuers exempts a trusted issuer ' +
    'that publishes no status.',
  usesBrokenAlgorithms:
    'SHA-1 signatures, RSA PKCS#1 v1.5 key transport, MD5 in HTTP Digest ' +
    'and the Kerberos enctypes RFC 8429 deprecates (rc4-hmac) are broken, ' +
    'and product never uses any of them. The stronger values are allowed.',
  issuesUnsignedAssertions:
    'every SAML assertion, and every SAML 1.1 Response, is signed there ' +
    '(saml-profiles-2.0-os 4.1.4.5, oasis-sstc-saml-bindings-1.1 4.1.2.4). ' +
    'Exercise a relying party against an unsigned one in a development ' +
    'realm.',
  acceptsUnverifiedAttestation:
    'every WebAuthn attestation statement that arrives is verified there, ' +
    'and a forged one is refused rather than recorded. verify-if-present ' +
    'and require-trusted are allowed.',
  servesWithoutSecurityHeader:
    'the SPIFFE Workload Endpoint specification (section 3) says a call ' +
    'without the workload.spiffe.io header MUST be refused.',
  derivesKrbtgtFromPassword:
    'the krbtgt key is random there, made once per realm and kept sealed ' +
    'on the directory, so no password is read for it.',
  opensManagementApi:
    'the management API always requires an access token there, because ' +
    'its gate is the admin console\'s only gate; pin adminApi.clientSecret ' +
    'before the start to be able to mint one.'
};

// What a marked row whose predicate has no sentence above ends with.
const DEFAULT_WRITE_REFUSAL = 'the setting is for development mode only.';

/**
 * Explains why a development-only value is not allowed in product, by the
 * predicate its row names.
 *
 * @param predicate - the name of the row's `onlyWhile` predicate
 * @returns the sentence the write refusal and the ignored-value warning end
 * with
 */
function writeRefusalReason(predicate) {
  log.debug("Entering writeRefusalReason(). " + predicate);
  log.debug("Leaving writeRefusalReason().");
  return WRITE_REFUSALS[predicate] || DEFAULT_WRITE_REFUSAL;
}

// Every row carrying the `onlyWhile` marker, with the value the ambient realm
// holds and the value IN FORCE — which differ exactly where a development-only
// value is stored in a product realm (#181). Read through `allowsValue()`
// rather than `valueInForce()`, so drawing the page logs nothing.
function developmentOnlySettings() {
  log.debug("Entering developmentOnlySettings().");
  const rows = config.SETTINGS.filter(function (row) {
    return !!row.onlyWhile;
  }).map(function (row) {
    const stored = config.value(row.key);
    const allowed = allowsValue(row.key, stored);
    return { key: row.key, group: row.group, predicate: row.onlyWhile,
             developmentOnlyValues: Array.isArray(row.onlyWhileValues) ?
               row.onlyWhileValues.slice() : null,
             default: row.dflt, value: stored,
             inForce: allowed ? stored : productValue(row, stored),
             ignored: !allowed,
             why: writeRefusalReason(row.onlyWhile) };
  });
  log.debug("Leaving developmentOnlySettings(). " + rows.length + " row(s).");
  return rows;
}

// THE KEYS GRANDFATHERED UNDER THE XML RSA FLOOR (#2404), as the
// requirement's `waived` rows: each names the partners, the key's size and
// the exempt-key value that keeps it after 1.2.x. Lazily: the record's
// module requires this one's neighbours, and a page drawn before it loaded
// lists nothing.
/**
 * The grandfathered keys as waived rows of `xml-rsa-floor`.
 *
 * @returns the rows
 */
function xmlRsaGrandfatheredWaivers() {
  log.debug("Entering xmlRsaGrandfatheredWaivers().");
  let view = null;
  try {
    view = require('./xml_rsa_grandfathered').view('');
  } catch (e) {
    log.debug("Caught in xmlRsaGrandfatheredWaivers(): " +
              ((e && e.message) || e));
  }
  if (!view || !view.honoured) {
    log.debug("Leaving xmlRsaGrandfatheredWaivers(). None.");
    return [];
  }
  // People are COUNTED here and never named (the review of #2408, B3): a
  // username on the mode page is a person's data on a service page; the
  // console's user page shows each person's own.
  const people = Number(view.people) > 0 ? [{
    requirement: view.people + ' stored certificate(s) on people: RSA ' +
      'keys under the XML signature floor, kept after 1.2.x only through ' +
      'saml.xmlSignatureRsaExemptKeys',
    section: 'ASVS 5.0.0 11.2.3',
    setting: 'saml.xmlSignatureRsaHonourGrandfathered'
  }] : [];
  log.debug("Leaving xmlRsaGrandfatheredWaivers().");
  return people.concat(view.keys.map(function (one) {
    return {
      requirement: one.partners.map(function (partner) {
        return partner.kind + ' ' + partner.name;
      }).join(', ') + ': ' + one.bits + '-bit RSA key; add ' +
        one.exemptValue + ' to saml.xmlSignatureRsaExemptKeys to keep it ' +
        'after 1.2.x',
      section: 'ASVS 5.0.0 11.2.3',
      setting: 'saml.xmlSignatureRsaHonourGrandfathered'
    };
  }));
}

// The whole answer, for the console page (`GET /admin/mode`), the management
// API (`GET /admin-api/mode`) and the metadata report. One function so the
// three cannot disagree; `admin-ui/mode_admin.ts` draws it and adds nothing.
/**
 * Reports the mode for the console page, the management API and the metadata
 * report.
 *
 * @returns the mode, each requirement with what is in force, every
 * development-only setting with its stored and in-force values, and `NOT_YET`
 */
function report() {
  log.debug("Entering report().");
  const product = isProduct();
  log.debug("Leaving report().");
  // #1295: what an administrator waived of the BCP in this realm, carried on
  // the row it qualifies as DATA (ids and a setting's name, no sentence), so
  // the prose namespace below is unchanged and the page says it in the
  // reader's language. `oauth2_bcp.js` is required LAZILY: it requires this
  // file at load.
  const waived = require('../oauth-oidc/oauth2_bcp').waivers();
  const accessOff = product ? accessEnforcementWaivers() : [];
  const certificate = product ? certificateWaivers() : [];
  const scopes = product ? undeclaredScopeWaivers() : [];
  const auditLog = auditAppendOnlyWaivers();
  const auditExport = product ? auditExportWaivers() : [];
  const smime = product ? smimeCbcWaivers() : [];
  const preload = product ? hstsPreloadWaivers() : [];
  const accessTypes = accessTypeSchemaWaivers();
  const grandfathered = xmlRsaGrandfatheredWaivers();
  return {
    mode: current(),
    isProduct: product,
    requirements: REQUIREMENTS.map(function (row) {
      const extra = row.id === 'oauth-security-bcp' && waived.length
        ? { waived: waived }
        : row.id === 'access-decisions-fail-closed' && accessOff.length
          ? { waived: accessOff }
          : row.id === 'public-certificate' && certificate.length
            ? { waived: certificate }
            : row.id === 'declared-scopes' && scopes.length
              ? { waived: scopes }
              : row.id === 'audit-append-only' && auditLog.length
                ? { waived: auditLog }
                : row.id === 'smime-authenticated-encryption' &&
                    smime.length
                  ? { waived: smime }
                  : row.id === 'strict-transport-security' &&
                      preload.length
                    ? { waived: preload }
                    : row.id === 'access-type-schemas' &&
                        accessTypes.length
                      ? { waived: accessTypes }
                      : row.id === 'audit-export-destination' &&
                          auditExport.length
                        ? { waived: auditExport }
                        : row.id === 'xml-rsa-floor' &&
                            grandfathered.length
                          ? { waived: grandfathered } : {};
      return Object.assign({ inForce: product ? row.product :
                                      row.development },
                           row, extra);
    }),
    developmentOnlySettings: developmentOnlySettings(),
    notYet: NOT_YET
  };
}

// ---------------------------------------------------------------------------
// THE MODE NAMESPACE OF THE SERVER'S PROSE (#543 phase 2b). `GET
// /admin-api/mode` answers `report()`, and what it carries that is prose is
// this file's: each requirement's `what`, `development` and `product` (and
// `inForce`, which is one of the two copied, so the exact match finds it), each
// NOT_YET row's `what`, and each development-only setting's `why` — a
// WRITE_REFUSALS sentence, which is also the end of the write REFUSAL and the
// ignored-value warning. Those two stay English: the refusal is answered on
// other routes and the warning is written to the log, and a phrase is matched
// only on the routes listed here. `where` is file paths, every `id` a code.
// ---------------------------------------------------------------------------
/**
 * The `/admin-api` routes whose answers carry this file's prose (#543).
 */
const PROSE_ROUTES = ['/admin-api/mode'];

/**
 * Extracts the mode namespace (#543 phase 2b): the requirements, NOT_YET and
 * the sentence a development-only setting's `why` carries.
 *
 * `server_prose` is required here, LAZILY: `helpers.js` requires this file at
 * load and `server_prose` requires `helpers.js`.
 *
 * @returns key → English
 */
function prose() {
  log.debug("Entering prose().");
  const harvest = require('./server_prose').harvest;
  const out = {};
  Object.assign(out, harvest('mode.requirements', REQUIREMENTS,
                             ['what', 'development', 'product']));
  Object.assign(out, harvest('mode.notYet', NOT_YET, ['what']));
  Object.assign(out, harvest('mode.why', WRITE_REFUSALS,
                             Object.keys(WRITE_REFUSALS)));
  out['mode.why.default'] = DEFAULT_WRITE_REFUSAL;
  log.debug("Leaving prose(). " + Object.keys(out).length);
  return out;
}

/**
 * The one place development and product mode are told apart: a predicate per
 * policy question, named for the question.
 *
 * Every predicate reads the ambient realm's `global.mode`. Also the settings a
 * mode forbids a value of, and the report `/admin/mode` draws.
 *
 * @namespace
 */
module.exports = {
  DEVELOPMENT: DEVELOPMENT,
  PRODUCT: PRODUCT,
  current: current,
  isProduct: isProduct,
  isDevelopment: isDevelopment,
  verifiesCredentials: verifiesCredentials,
  autoCreates: autoCreates,
  believesAssertedSelectors: believesAssertedSelectors,
  requiresWorkloadAttestation: requiresWorkloadAttestation,
  servesUnattestedEntries: servesUnattestedEntries,
  acceptsCredentialsWithoutStatus: acceptsCredentialsWithoutStatus,
  servesUnattestedWorkloadTcp: servesUnattestedWorkloadTcp,
  registersUnidentifyingEntries: registersUnidentifyingEntries,
  trustsUnverifiedLocalSocket: trustsUnverifiedLocalSocket,
  spoilsOnPurpose: spoilsOnPurpose,
  requiresConfidentialClientAuthentication:
    requiresConfidentialClientAuthentication,
  enforcesOauthSecurityBcp: enforcesOauthSecurityBcp,
  opensManagementApi: opensManagementApi,
  seedsDemoData: seedsDemoData,
  describesItselfAsTestDouble: describesItselfAsTestDouble,
  rotatesSigningKeys: rotatesSigningKeys,
  rotatesKerberosKeys: rotatesKerberosKeys,
  derivesKrbtgtFromPassword: derivesKrbtgtFromPassword,
  generatesAcceptorKey: generatesAcceptorKey,
  refusesExpiredClientSecrets: refusesExpiredClientSecrets,
  inventsClaimValues: inventsClaimValues,
  createsIncompletePeople: createsIncompletePeople,
  acceptsUnregisteredAddresses: acceptsUnregisteredAddresses,
  takesAnyRequestHostAsOwn: takesAnyRequestHostAsOwn,
  servesProxyBrowsersInTheClear: servesProxyBrowsersInTheClear,
  requiresCellKek: requiresCellKek,
  opensTestControls: opensTestControls,
  opensConsoleToAnyone: opensConsoleToAnyone,
  authorizesDirectoryWrites: authorizesDirectoryWrites,
  authorizesDirectoryReads: authorizesDirectoryReads,
  requiresDirectoryBind: requiresDirectoryBind,
  withholdsDirectorySecrets: withholdsDirectorySecrets,
  protectsOperationalAttributes: protectsOperationalAttributes,
  requiresConfidentialDirectoryBinds: requiresConfidentialDirectoryBinds,
  limitsDirectoryBindFailures: limitsDirectoryBindFailures,
  sendsWeakerThanAsked: sendsWeakerThanAsked,
  refusesUnknownRevocationStatus: refusesUnknownRevocationStatus,
  refusesUnrevocableCertificates: refusesUnrevocableCertificates,
  enforcesParanoidPki: enforcesParanoidPki,
  bindsIdentityAssertions: bindsIdentityAssertions,
  staplesOcsp: staplesOcsp,
  revokesTokensOnAuthorizationChange:
    revokesTokensOnAuthorizationChange,
  requiresCompliantDeviceForAdmin: requiresCompliantDeviceForAdmin,
  requiresPkiForGnapMtls: requiresPkiForGnapMtls,
  requiresEnrollmentTls: requiresEnrollmentTls,
  opensIntrospection: opensIntrospection,
  opensRevocation: opensRevocation,
  acceptsUnverifiedIssuerTokens: acceptsUnverifiedIssuerTokens,
  issuesUnauthorizedCredentialConfigurations:
    issuesUnauthorizedCredentialConfigurations,
  exchangesUnverifiedTokens: exchangesUnverifiedTokens,
  authorizesDelegation: authorizesDelegation,
  grantsUndeclaredScopes: grantsUndeclaredScopes,
  issuesThroughUndeclaredProtocols: issuesThroughUndeclaredProtocols,
  grantsUncataloguedAccess: grantsUncataloguedAccess,
  honoursUngrantedPermissions: honoursUngrantedPermissions,
  enrolsKeysOnFirstUse: enrolsKeysOnFirstUse,
  hidesPasskeyHolders: hidesPasskeyHolders,
  pinsSelfIssuedKeysOnFirstUse: pinsSelfIssuedKeysOnFirstUse,
  mintsPersonDidsOnRequestAddress: mintsPersonDidsOnRequestAddress,
  mintsPhotoAddressesOnRequestAddress: mintsPhotoAddressesOnRequestAddress,
  acceptsUnverifiedAttestation: acceptsUnverifiedAttestation,
  acceptsUnattestedDeviceKeys: acceptsUnattestedDeviceKeys,
  refusesUncheckedAttestationRevocation: refusesUncheckedAttestationRevocation,
  refusesWhileDeviceReportsUnheard: refusesWhileDeviceReportsUnheard,
  refusesSharedHardware: refusesSharedHardware,
  requiresFreshKeyAttestation: requiresFreshKeyAttestation,
  acceptsPasswordAloneFromSecondFactorAccounts:
    acceptsPasswordAloneFromSecondFactorAccounts,
  issuesTicketsOnPasswordAlone: issuesTicketsOnPasswordAlone,
  requiresSidFilteringOnTrusts: requiresSidFilteringOnTrusts,
  refusesOutdatedKerberosKeys: refusesOutdatedKerberosKeys,
  recoversWeakerThanPasskeys: recoversWeakerThanPasskeys,
  matchesFederatedNames: matchesFederatedNames,
  defaultsFederatedAutocreate: defaultsFederatedAutocreate,
  acceptsUnsignedFederatedLogout: acceptsUnsignedFederatedLogout,
  acceptsUnencryptedFederatedAssertions: acceptsUnencryptedFederatedAssertions,
  acceptsUnsignedRequestObjects: acceptsUnsignedRequestObjects,
  certifiesRequestHost: certifiesRequestHost,
  acceptsLooseRequestUris: acceptsLooseRequestUris,
  acceptsUnsignedSamlRequests: acceptsUnsignedSamlRequests,
  encryptsToObservedCertificates: encryptsToObservedCertificates,
  registersFromMetadataQuery: registersFromMetadataQuery,
  publishesMetadataForUnregisteredProviders:
    publishesMetadataForUnregisteredProviders,
  issuesToUnregisteredApplications: issuesToUnregisteredApplications,
  embedsProtocolDebugger: embedsProtocolDebugger,
  limitsDebuggerDestinations: limitsDebuggerDestinations,
  dialsInternalAddresses: dialsInternalAddresses,
  listsInternalAddresses: listsInternalAddresses,
  blocksPublicIpEndpoints: blocksPublicIpEndpoints,
  skipsOutboundTlsVerification: skipsOutboundTlsVerification,
  restrictsOutboundTlsSuites: restrictsOutboundTlsSuites,
  dialsPlainHttpOutbound: dialsPlainHttpOutbound,
  capturesMail: capturesMail,
  acceptsFileSecretDestinations: acceptsFileSecretDestinations,
  mailsLinksFromListenerAddress: mailsLinksFromListenerAddress,
  acceptsNonconformingResourceMetadata: acceptsNonconformingResourceMetadata,
  gatesConsole: gatesConsole,
  gatesScim: gatesScim,
  gatesSharedSignals: gatesSharedSignals,
  gatesSpireServerApi: gatesSpireServerApi,
  observesRiskOnly: observesRiskOnly,
  observesSignalsOnly: observesSignalsOnly,
  refusesUnverifiedSignals: refusesUnverifiedSignals,
  usesBrokenAlgorithms: usesBrokenAlgorithms,
  omitsStrictTransportSecurity: omitsStrictTransportSecurity,
  failsOpenOnPolicyFault: failsOpenOnPolicyFault,
  restrictsUnscopedPeople: restrictsUnscopedPeople,
  confinesNamedFiles: confinesNamedFiles,
  allowsCbcJwe: allowsCbcJwe,
  usesUnvalidatedImplementations: usesUnvalidatedImplementations,
  requiresPkceOfEveryClient: requiresPkceOfEveryClient,
  requiresSecondFactorOfEveryone: requiresSecondFactorOfEveryone,
  requiresAttestedHardwareOfEveryone: requiresAttestedHardwareOfEveryone,
  requiresTlsToMalwareScanner: requiresTlsToMalwareScanner,
  minScryptParallelism: minScryptParallelism,
  refusesTokenForGoneSubject: refusesTokenForGoneSubject,
  refusesUnverifiedSubjects: refusesUnverifiedSubjects,
  refusesAssertionWithoutAudience: refusesAssertionWithoutAudience,
  countsLocalAuditDatabase: countsLocalAuditDatabase,
  warnsWithoutAuditDestination: warnsWithoutAuditDestination,
  requiresAuditDestination: requiresAuditDestination,
  omitsUnapprovedSigningCurves: omitsUnapprovedSigningCurves,
  refusesPlainSyslog: refusesPlainSyslog,
  refusesDefaultDatabasePassword: refusesDefaultDatabasePassword,
  refusesPlaintextSeedFiles: refusesPlaintextSeedFiles,
  refusesPlaintextYubiCsv: refusesPlaintextYubiCsv,
  requiresSecretStore: requiresSecretStore,
  redactsRequestLog: redactsRequestLog,
  publishesBuildDetail: publishesBuildDetail,
  requiresTypedLogoutToken: requiresTypedLogoutToken,
  hidesFailureDetail: hidesFailureDetail,
  requiresTrustedProxyRanges: requiresTrustedProxyRanges,
  refusesRepeatedTokenParameters: refusesRepeatedTokenParameters,
  refusesRepeatedProtocolParameters: refusesRepeatedProtocolParameters,
  requiresEvidenceToClearFactor: requiresEvidenceToClearFactor,
  defaultRsaBits: defaultRsaBits,
  expiredAssertionGraceS: expiredAssertionGraceS,
  hidesStepIds: hidesStepIds,
  allowsLegacyHashes: allowsLegacyHashes,
  bindsSignInSteps: bindsSignInSteps,
  asksSecondAdministrator: asksSecondAdministrator,
  generatesBootstrapName: generatesBootstrapName,
  revokesAccessTokensAtSignOut: revokesAccessTokensAtSignOut,
  cleartextStartupProblem: cleartextStartupProblem,
  narrowsUndeclaredGrants: narrowsUndeclaredGrants,
  derivesEmptyResponseModes: derivesEmptyResponseModes,
  answersScep: answersScep,
  certificateWaivers: certificateWaivers,
  prefixesCookies: prefixesCookies,
  accessEnforcementWaivers: accessEnforcementWaivers,
  smimeCbcWaivers: smimeCbcWaivers,
  hstsPreloadWaivers: hstsPreloadWaivers,
  issuesUnsignedAssertions: issuesUnsignedAssertions,
  servesWithoutSecurityHeader: servesWithoutSecurityHeader,
  allowsValue: allowsValue,
  valueInForce: valueInForce,
  inForce: inForce,
  writeRefusalReason: writeRefusalReason,
  REQUIREMENTS: REQUIREMENTS,
  NOT_YET: NOT_YET,
  report: report,
  PROSE_ROUTES: PROSE_ROUTES,
  prose: prose
};
