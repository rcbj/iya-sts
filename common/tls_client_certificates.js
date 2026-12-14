// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// common/tls_client_certificates.js — A PERSON'S TLS CLIENT CERTIFICATE, ISSUED
// BY THE PERSON (2026-09-13).
//
// `/portal/signing-key` hands a signed-in person an RFC 7523 and an RFC 7522
// key pair already. This is the third thing on that page and the first whose
// use is a HANDSHAKE rather than a document: a key pair and an X.509
// certificate carrying `clientAuth`, which the person installs in a browser
// and presents on this service's main port, where `GET /tls/sign-in` signs
// them in. (It was the 8443 and 9443 listeners until they were deleted on
// 2026-09-16.)
//
// THREE HALVES, AND THEY ARE ONE MODULE BECAUSE THEY ARE ONE RULE READ THREE
// WAYS:
//
//   1. ISSUE — from the realm's `tls-client` Issuing CA, through
//      `pki.certify()`, so the certificate is in the register (OCSP answers
//      `good`, the revocation pane on /admin/pki offers it, a rebuilt branch
//      supersedes it) and names that authority's CRL and responder. The
//      private key is handed back ONCE and this module keeps no copy.
//   2. PACKAGE — a password-protected PKCS#12 and a PEM key and chain, through
//      `common/crypto_impl/key_material.js`'s `exportKeyPair()` (asked
//      through `crypto.exportCertificateKeyPair()` since #2647), which is the
//      exporter `/admin/keys` and the Certificate Workbench
//      already use. One exporter, so a `.p12` from here imports exactly as one
//      from those pages does.
//   3. RECOGNISE — `identityOf()`, the gate every door that turns a verified
//      client certificate into an identity asks.
//
// ---------------------------------------------------------------------------
// WHY THE GATE EXISTS AT ALL, AND IT IS THE SECURITY POINT OF THE FEATURE.
//
// A certificate this service issues is useless at a listener unless the
// listener trusts its chain, and the client truststore every listener shares
// (`tls/tls_server.js`) was EMPTY by default — anchors arrived only through
// its runtime door (`/admin-api/tls/trust` today). So since this module it
// trusts the SERVICE ROOT as well (`trustAnchorPem()`, behind
// `tls.trustIssuedClientCertificates`), which reaches the main port. OpenSSL
// will not end a path at an Intermediate or an Issuing CA without a
// partial-chain flag node does not expose, so the anchor HAS to be the Root.
//
// **AND THE ROOT VOUCHES FOR EVERY KEY PAIR THIS SERVICE HAS EVER ISSUED.** An
// application's RFC 7523 key pair carries no extended key usage, which OpenSSL
// reads as "any purpose"; its CN is a client_id. An X509-SVID carries
// `clientAuth`. With the Root trusted and nothing else changed, every one of
// them would complete a handshake as a VERIFIED client certificate, start a
// sign-on session for its common name, and resolve to a directory entry at the
// XACML and SCIM doors. That is the widening this gate refuses.
//
// SO A CHAIN THROUGH A HELD AUTHORITY IS AN IDENTITY ONLY WHEN ALL OF THIS IS
// TRUE, and otherwise it is reported as `issuedHere` and `accepted: false`:
//
//   * the leaf was signed by a realm Issuing CA in `IDENTITY_USE_CASES` (below)
//     — found by NAME AND SIGNATURE through `revocation_status.js`'s walk,
//     because two authorities here share a subject and only the key tells
//     them apart;
//   * it carries `clientAuth` in its extended key usage;
//   * its subjectAltName names exactly ONE `urn:sts:person:` or
//     `urn:sts:application:` entry, which is the identity;
//   * for this module's own `tls-client` authority, that name is also the CN
//     — `issue()` writes both from one name, so a leaf whose CN and SAN
//     disagree is somebody else's construction and is refused rather than
//     believed on its CN.
//
// A chain through NO authority this process holds is an anchor somebody
// installed through /admin-api/tls/trust — an OUTSIDE authority. It is
// answered `issuedHere: false`, and since #1061 (rcbj, 2026-10-27) it is an
// identity ONLY when the caller asks (`{ stored: true }`) and it is, byte for
// byte, a leaf stored in `userCertificate` on EXACTLY ONE entry of the realm —
// see STORED, below. It is never read by its common name or subject.
//
// ---------------------------------------------------------------------------
// THE REALM IS THE ISSUING CA'S.
//
// A socket is shared by every realm and has no path to put a realm in. A
// certificate from `acme`'s `tls-client` Issuing CA therefore names its realm
// by WHO SIGNED IT, and `identityOf()` answers `realm`. `GET /tls/sign-in`
// starts the session in that realm; the doors that read a certificate under an
// ambient realm refuse a certificate from another realm's authority
// (`checkSocket()`), for the reason `pki.verifyLeaf()` requires this realm's
// own Intermediate on an assertion's path.
// ===========================================================================

// This service's one cryptographic module (#453): the register slot's random
// part, the memo's digest and the leaf's parse, and since #2647 the key
// algorithms, the key pair and its keystore export (`key_material.js`'s) and
// the X.509 engine's name attributes. `helpers.js` loads it first.
const crypto = require('./crypto');
const { log } = require('./helpers');
const config = require('./config');
const realms = require('./realms');
const errorCodes = require('./error_codes');
const cacheRegistry = require('./cache_registry');
const pki = require('./pki');
// THE HOLDER'S NAME, DEFINED ONCE (#1827): `common/subject_urn.ts`.
const SubjectUrn = require('./subject_urn');
const HttpStatus = require('./http_status');
// CAEP credential-change when this file changes a person's credential
// (#145), through `ssf/account_signals.ts` — required LAZILY, when an event
// is due. This file is loaded from `app.js`'s own chain, before the
// composition root defers instance building
// (`common/instance_slot.ts`), and requiring that module here at load time
// built its default instance too early for the root to install its own.
function accountSignals() {
  log.debug('Entering accountSignals().');
  log.debug('Leaving accountSignals().');
  return require('../ssf/account_signals');
}

/**
 * The use case of the realm Issuing CA these certificates come from.
 */
const USE_CASE = 'tls-client';

// What a browser and every TLS stack worth talking to will present: RSA and the
// two NIST curves every client library signs a CertificateVerify with. The
// Edwards and post-quantum keys `pki.js` can generate are not in any browser's
// client-certificate support, and a certificate that installs and is then never
// offered is the worst version of this feature. RSA 2048 is the default because
// it is the one every certificate store on every operating system imports.
/**
 * The key algorithms a TLS client certificate is issued with: the ones
 * browsers present.
 */
const KEY_ALGS = ['rsa-2048', 'rsa-3072', 'ec-p256', 'ec-p384'];
/**
 * The key algorithm used when none is asked for.
 */
const DEFAULT_KEY_ALG = 'rsa-2048';
// A MESSAGE-SIGNING CERTIFICATE IS NO BROWSER'S (#2601), so the reason above
// does not bind it: what signs it is a WS-Security client, and the
// post-quantum signatures XML Signature names (ML-DSA, under
// draft-eastlake-rfc9231bis-xmlsec-uris) are what WS-Trust verifies a
// request with. RSA 2048 stays the default.
/**
 * The key algorithms a message-signing certificate is issued with: the
 * TLS client ones and ML-DSA's three parameter sets.
 */
// AND RFC 10073'S TWO ML-DSA + ECDSA P-384 COMPOSITES SINCE #2696 (rcbj,
// 2026-12-12): a request signed with one is verified only on an XML surface
// that lists it (`wstrust.xmlComposites`), under a provisional identifier.
// The Issuing CA that signs the certificate stays classical.
const MESSAGE_SIGNING_KEY_ALGS = KEY_ALGS.concat(
  ['ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87', 'mldsa65-ecdsa-p384-sha512',
   'mldsa87-ecdsa-p384-sha512']);

// The two RFC 5280 reasons a person can honestly give about their own
// certificate. `cessationOfOperation` is "I stopped using it"; `keyCompromise`
// is "somebody else may have the key". The others are an authority's to state.
/**
 * The two RFC 5280 reasons a holder may give when revoking their own
 * certificate.
 */
const REVOCATION_REASONS = ['cessationOfOperation', 'keyCompromise'];

// ---------------------------------------------------------------------------
// THE AUTHORITIES WHOSE clientAuth LEAVES ARE IDENTITIES, AND ONLY THESE.
//
// `tls-client` is this module's own. `acme`, `est` and `scep` are the three
// enrollment protocols' (`common/cert_enrollment.ts`, the same day), whose
// leaves are issued to a directory entry and name it in a `urn:sts:person:` or
// `urn:sts:application:` subjectAltName — a certificate somebody enrolled for a
// TLS client is exactly as much an identity as one issued on the portal. What
// stays OUT is every authority that issues keys for a purpose that is not
// "this is who is connecting": JOSE and XML signing, the assertion key pairs,
// SPIFFE (whose identities are SPIFFE IDs at the SPIRE Server API, not people
// at a sign-in), this service's own TLS server certificates (`tls`) and a
// remote PEP's.
// ---------------------------------------------------------------------------
/**
 * The authorities whose clientAuth leaves are identities: this module's own
 * and the three enrollment protocols'.
 */
const IDENTITY_USE_CASES = ['tls-client', 'acme', 'est', 'scep'];

// The three enrollment protocols' authorities, whose leaves are recorded on
// the entry they were issued to (`cert_enrollment.ts`) rather than here.
const ENROLLMENT_FAMILIES = ['acme', 'est', 'scep'];

// ---------------------------------------------------------------------------
// TWO PURPOSES SINCE #521 (rcbj, 2026-10-28), AND A LEAF SERVES ONE.
//
// A WS-Trust requester may sign its RST (a WS-Security 1.1 signature over
// the SOAP Body and the Timestamp) instead of presenting a password or a
// token, and the certificate it signs with maps to a directory entry by THIS
// module's rules — #520's "one mapping, never a second". What differs is
// which certificates count, and that is a PURPOSE:
//
//   * `tls-client` — what every door before #521 asks: a leaf from an
//     authority in `IDENTITY_USE_CASES` carrying `clientAuth`, or (asked with
//     `stored`) an outside leaf stored in `userCertificate` on one entry;
//   * `message-signing` — a leaf from the realm's `message-signing` Issuing
//     CA (`pki.js`), `digitalSignature` in its keyUsage, no extended key
//     usage asked for; or an outside leaf stored on one entry exactly as
//     above, whose keyUsage says `digitalSignature` (`signingIdentityOf()`).
//
// NEITHER ACCEPTS THE OTHER'S LEAVES: a `message-signing` leaf has no
// clientAuth and its authority is not in `IDENTITY_USE_CASES`, so no TLS door
// reads it as anybody; and a TLS client certificate is not from the
// `message-signing` authority, so a signed RST is not authenticated by one.
// rcbj's decision on #521 was an authority of its own, for `tls-client`'s
// reason in `pki.js`: every authority here chains to one Root, so "may sign a
// request as its holder" is sayable only as WHICH authority issued it.
// ---------------------------------------------------------------------------
/**
 * The use case of the realm Issuing CA message-signing certificates come
 * from (#521).
 */
const MESSAGE_SIGNING_USE_CASE = 'message-signing';

// What each purpose issues, and how it is spoken of. `capCodes` and
// `notHeldCodes` are by holder kind, as `KINDS` keeps them for `tls-client`.
const PURPOSES = {
  'tls-client': {
    useCase: 'tls-client', noun: 'TLS client certificate',
    profile: 'tls-client', clientAuth: true, stem: 'tls-client',
    keyAlgs: KEY_ALGS,
    settings: { person: 'pki.personTlsClientCertificateMax',
                application: 'pki.applicationTlsClientCertificateMax' },
    capCodes: { person: 'STS-PKI-0170', application: 'STS-PKI-0180' },
    notHeldCodes: { person: 'STS-PKI-0171', application: 'STS-PKI-0181' }
  },
  'message-signing': {
    useCase: MESSAGE_SIGNING_USE_CASE, noun: 'message-signing certificate',
    profile: 'digital-signature', clientAuth: false, stem: 'message-signing',
    keyAlgs: MESSAGE_SIGNING_KEY_ALGS,
    settings: { person: 'pki.messageSigningCertificateMax',
                application: 'pki.messageSigningCertificateMax' },
    capCodes: { person: 'STS-PKI-0220', application: 'STS-PKI-0220' },
    notHeldCodes: { person: 'STS-PKI-0221', application: 'STS-PKI-0221' }
  }
};

function purposeOf(purpose) {
  log.debug("Entering purposeOf().");
  const id = purpose === undefined || purpose === null || purpose === ''
    ? 'tls-client' : String(purpose);
  log.debug("Leaving purposeOf().");
  return PURPOSES[id] ? id : null;
}

// ---------------------------------------------------------------------------
// A LEAF THE REALM WOULD REFUSE IS NOT ISSUED (#2595, rcbj 2026-12-10: "when
// a minimum RSA key size is required, we shouldn't issue or accept
// keys/certs like this"). A product realm issued an RSA-2048 message-signing
// certificate, and the first WS-Trust request signed with it was refused
// (STS-WSTRUST-0045, under saml.xmlSignatureMinRsaBits). #2543 made the same
// rule for `pki.issueSigningKeyPair()`; this is its twin for the two
// purposes this module issues, each held to every floor its USE meets:
//
//   * `tls-client` — presented at a handshake and validated as a peer
//     certificate, `crypto.js`'s `certificateKeyStrengthProblem()`:
//     keys.peerRsaMinBits, in every mode (that check is not mode-gated);
//   * `message-signing` — that door again (its chain is validated as a
//     peer's), and the WS-Security signature it makes is XML, so
//     saml.xmlSignatureMinRsaBits as well; the stricter one is named.
//
// Read in the realm the leaf is issued in, per call, so a floor changed at
// the console applies to the next issue and two realms never share an
// answer. A NEW issue is never grandfathered: the grandfather records hold
// keys that were registered before a floor, and this key does not exist yet.
// ---------------------------------------------------------------------------
// The RSA floors that apply to a purpose, each `{ name, bits }`, read in the
// ambient realm.
function rsaFloorsOf(purposeId) {
  log.debug("Entering rsaFloorsOf(). " + purposeId);
  // keys.peerRsaMinBits is never read under the RFC floor (crypto.js's
  // `peerRsaFloorBits()`), and a certificate under 2048 is refused anyway.
  const peer = Math.floor(Number(config.value('keys.peerRsaMinBits')));
  const floors = [{ name: 'keys.peerRsaMinBits',
                    bits: peer > 2048 ? peer : 2048 }];
  if (purposeId === MESSAGE_SIGNING_USE_CASE) {
    const xml = Math.floor(Number(
      config.value('saml.xmlSignatureMinRsaBits')));
    floors.push({ name: 'saml.xmlSignatureMinRsaBits',
                  bits: xml > 0 ? xml : 0 });
  }
  log.debug("Leaving rsaFloorsOf().");
  return floors;
}

/**
 * The strictest RSA floor a leaf of one purpose is held to wherever it is
 * used, in a realm.
 *
 * @param realmId - the realm; the ambient realm when absent
 * @param purpose - 'tls-client' (the default) or 'message-signing'
 * @returns `{ name, bits }`: the setting that binds and its value
 */
function rsaFloorFor(realmId, purpose) {
  log.debug("Entering rsaFloorFor().");
  const purposeId = purposeOf(purpose) || 'tls-client';
  const strictest = inScope(scopeOf(realmId), function () {
    return rsaFloorsOf(purposeId).reduce(function (best, one) {
      return one.bits > best.bits ? one : best;
    });
  });
  log.debug("Leaving rsaFloorFor(). " + strictest.bits + " bits.");
  return strictest;
}

/**
 * The key algorithms a leaf of one purpose may be issued with in a realm:
 * the purpose's `keyAlgs` less every RSA size under the floor its use is
 * held to (`MESSAGE_SIGNING_KEY_ALGS` adds ML-DSA, #2601). What
 * the console's and the portal's pickers offer.
 *
 * @param realmId - the realm; the ambient realm when absent
 * @param purpose - 'tls-client' (the default) or 'message-signing'
 * @returns the ids, in `KEY_ALGS`'s order
 */
function keyAlgorithmsFor(realmId, purpose) {
  log.debug("Entering keyAlgorithmsFor().");
  const floor = rsaFloorFor(realmId, purpose);
  // The purpose's own list: a message-signing leaf may be ML-DSA too
  // (#2601), which no RSA floor touches.
  const own = PURPOSES[purposeOf(purpose) || 'tls-client'].keyAlgs;
  const out = own.filter(function (id) {
    const desc = crypto.certificateKeyAlgorithm(id);
    return !desc || desc.kind !== 'rsa' ||
           Number(desc.bits || 0) >= floor.bits;
  });
  log.debug("Leaving keyAlgorithmsFor(). " + out.length + " admitted.");
  return out;
}

/**
 * The key algorithm a leaf of one purpose is issued with when none is
 * named: `DEFAULT_KEY_ALG` where the realm admits it, else the smallest RSA
 * size it admits (the family a certificate store imports most readily),
 * else the first admitted algorithm.
 *
 * @param realmId - the realm; the ambient realm when absent
 * @param purpose - 'tls-client' (the default) or 'message-signing'
 * @returns the id
 */
function defaultKeyAlgFor(realmId, purpose) {
  log.debug("Entering defaultKeyAlgFor().");
  const admitted = keyAlgorithmsFor(realmId, purpose);
  const rsa = admitted.filter(function (id) {
    return (crypto.certificateKeyAlgorithm(id) || {}).kind === 'rsa';
  });
  const out = admitted.indexOf(DEFAULT_KEY_ALG) >= 0 ? DEFAULT_KEY_ALG
    : (rsa[0] || admitted[0] || DEFAULT_KEY_ALG);
  log.debug("Leaving defaultKeyAlgFor(). " + out);
  return out;
}

/**
 * Why a key algorithm would be refused for a leaf of one purpose in a
 * realm, because its RSA key is under a floor that leaf's use is held to;
 * '' when it would not.
 *
 * @param realmId - the realm; the ambient realm when absent
 * @param purpose - 'tls-client' (the default) or 'message-signing'
 * @param keyAlgId - a key algorithm id, `rsa-3072`
 * @returns the sentence, or ''
 */
function keyAlgFloorProblem(realmId, purpose, keyAlgId) {
  log.debug("Entering keyAlgFloorProblem(). " + keyAlgId);
  const desc = crypto.certificateKeyAlgorithm(String(keyAlgId || ''));
  if (!desc || desc.kind !== 'rsa') {
    log.debug("Leaving keyAlgFloorProblem(). Not RSA.");
    return '';
  }
  const purposeId = purposeOf(purpose) || 'tls-client';
  const floor = rsaFloorFor(realmId, purposeId);
  if (Number(desc.bits || 0) >= floor.bits) {
    log.debug("Leaving keyAlgFloorProblem(). At or above the floor.");
    return '';
  }
  const admitted = keyAlgorithmsFor(realmId, purposeId);
  log.debug("Leaving keyAlgFloorProblem(). Under " + floor.bits + ".");
  return 'A ' + desc.id + ' ' + PURPOSES[purposeId].noun + ' is not ' +
    'issued: this realm refuses an RSA key under ' + floor.bits + ' bits (' +
    floor.name + ') wherever such a certificate is used, so every use of ' +
    'it would be refused. Choose ' +
    (admitted.length ? admitted.join(', ') : 'another key algorithm') +
    ', or lower ' + floor.name + ' for this realm.';
}

// The use cases whose register this module keeps by slot.
const SLOTTED_USE_CASES = ['tls-client', MESSAGE_SIGNING_USE_CASE];

const CLIENT_AUTH_OID = '1.3.6.1.5.5.7.3.2';
/**
 * The subjectAltName URI prefix naming a person who is not a service account.
 * A service account's is `SubjectUrn.SERVICE_ACCOUNT` (#1827), chosen at
 * issue by `holderUrn()`.
 */
const PERSON_URN = SubjectUrn.PERSON;
/**
 * The subjectAltName URI prefix naming an application.
 */
const APPLICATION_URN = SubjectUrn.APPLICATION;
/**
 * The shortest password a PKCS#12 file is protected with.
 */
const CommonProperties = require('./properties');
const PKCS12_PASSWORD_MIN = CommonProperties.PKCS12_PASSWORD_MIN;

// ---------------------------------------------------------------------------
// TWO KINDS OF HOLDER SINCE 2026-09-13, AND THE SLOT SAYS WHICH.
//
// A person holds one to sign in from a browser; an APPLICATION holds one to
// authenticate at the token endpoint under RFC 8705 section 2.1 and to bind
// its access tokens under section 3. Issued from the same `tls-client` Issuing
// CA, with the same clientAuth, because they are the same kind of credential
// — what differs is the urn: the subjectAltName carries, and that is what
// every door reads. `KINDS` is the one table of the two spellings.
// ---------------------------------------------------------------------------
const KINDS = {
  person: { slot: 'person:', urn: PERSON_URN,
            setting: 'pki.personTlsClientCertificateMax',
            capCode: 'STS-PKI-0170', notHeldCode: 'STS-PKI-0171' },
  application: { slot: 'application:', urn: APPLICATION_URN,
                 setting: 'pki.applicationTlsClientCertificateMax',
                 capCode: 'STS-PKI-0180', notHeldCode: 'STS-PKI-0181' }
};

// ---------------------------------------------------------------------------
// THE SLOT NAMES THE HOLDER, AND THAT IS WHERE "WHOSE CERTIFICATE" LIVES.
//
// `pki.certify()` records a certificate under `<use case>:<slot>`, so a slot of
// `person:<username>:<random>` is one record per certificate, several per
// person, and a holder that can be read back without a second store. A second
// store — an attribute on the person's entry — would be a second answer to
// "which certificates does alice hold" that a rebuilt branch, a revocation on
// /admin/pki and a realm purge would each have to remember to update.
// ---------------------------------------------------------------------------
function kindOf(kind) {
  log.debug("Entering kindOf().");
  const id = kind === undefined || kind === null || kind === ''
    ? 'person' : String(kind);
  log.debug("Leaving kindOf().");
  return KINDS[id] ? id : null;
}

function slotFor(holder, kind) {
  log.debug("Entering slotFor().");
  const k = kindOf(kind) || 'person';
  log.debug("Leaving slotFor().");
  return KINDS[k].slot + String(holder) + ':' +
    crypto.randomBytes(6).toString('hex');
}

// ---------------------------------------------------------------------------
// THE NAME A HOLDER'S LEAF CARRIES (#1827, rcbj 2026-11-16).
//
// An application's is `urn:sts:application:<id>`. A person's is
// `urn:sts:person:<name>` — unless the entry is a SERVICE ACCOUNT now, when
// it is `urn:sts:sa:<name>`: "underneath, it's a regular user object", so
// every door reads it as the person, and the spelling says which kind of
// person. Asked of the directory at the act (`service_accounts.ts`, reached
// LAZILY — this module is required by `pki.js`'s neighbours and must not pull
// the register in at load), in the realm the leaf is issued in. A leaf issued
// before the entry became one keeps `urn:sts:person:`, which is read for ever.
// ---------------------------------------------------------------------------
/**
 * Returns the URI subjectAltName a holder's leaf names it by.
 *
 * @param realmId - the realm (the ambient one when empty)
 * @param kind - 'person' or 'application'
 * @param holder - the username or the application's identifier
 * @returns the URI
 */
function holderUrn(realmId, kind, holder) {
  log.debug("Entering holderUrn().");
  const k = kindOf(kind) || 'person';
  if (k !== 'person') {
    log.debug("Leaving holderUrn(). An application.");
    return SubjectUrn.forHolder(k, holder);
  }
  const flagged = isServiceAccountIn(realmId, holder);
  log.debug("Leaving holderUrn(). " + (flagged ? 'sa' : 'person'));
  return SubjectUrn.forPerson(holder, flagged);
}

/**
 * Says whether a person is a service account now, in a realm.
 *
 * @param realmId - the realm (the ambient one when empty)
 * @param username - the person
 * @returns true for a service account; false otherwise and where nothing
 *   can say
 */
function isServiceAccountIn(realmId, username) {
  log.debug("Entering isServiceAccountIn().");
  let out = false;
  try {
    const realm = realmId ? realms.get(String(realmId)) : null;
    const ask = function () {
      return require('./service_accounts')
        .isServiceAccountName(String(username)) === true;
    };
    out = realm ? realms.run(realm, ask) : ask();
  } catch (e) {
    log.debug("Caught in isServiceAccountIn(): " + ((e && e.message) || e));
    out = false;
  }
  log.debug("Leaving isServiceAccountIn(). " + out);
  return out;
}

// `{ kind, id }` for a slot this module wrote, or null.
/**
 * Reads the holder out of a register slot this module wrote.
 *
 * @param slot - the slot, `person:<id>:<random>` or `application:<id>:<random>`
 * @returns `{ kind, id }`, or null when the slot is not one of this module's
 */
function slotHolder(slot) {
  log.debug("Entering slotHolder().");
  const text = String(slot || '');
  const found = /^(person|application):(.+):[0-9a-f]{12}$/.exec(text);
  log.debug("Leaving slotHolder().");
  return found ? { kind: found[1], id: found[2] } : null;
}

// The PERSON a slot names, or null — what every caller before applications
// could hold one asked, and still asks.
/**
 * Reads the person a register slot names.
 *
 * @param slot - the slot
 * @returns the username, or null when the slot names no person
 */
function holderOfSlot(slot) {
  log.debug("Entering holderOfSlot().");
  const holder = slotHolder(slot);
  log.debug("Leaving holderOfSlot().");
  return holder && holder.kind === 'person' ? holder.id : null;
}

function scopeOf(realmId) {
  log.debug("Entering scopeOf().");
  const id = realmId ? String(realmId) : realms.currentId();
  log.debug("Leaving scopeOf().");
  return id;
}

// The `urn:uuid:` subject of the person a name belongs to now in a realm, or
// '' where nobody has it or no directory answers (a process with none).
function currentSubjectOf(scope, username) {
  log.debug("Entering currentSubjectOf().");
  const realm = realms.get(scope);
  let subject = '';
  try {
    subject = realm && username ? String(realms.run(realm, function () {
      return require('./helpers').subjectForName(username);
    }) || '') : '';
  } catch (e) {
    log.debug("Caught in currentSubjectOf(): " + ((e && e.message) || e));
    // No directory to ask: the caller matches by name, as before subjects.
    subject = '';
  }
  log.debug("Leaving currentSubjectOf(). " + (subject ? 'Found.' : 'None.'));
  return subject;
}

function maxPerPerson() {
  log.debug("Entering maxPerPerson().");
  log.debug("Leaving maxPerPerson().");
  return Number(config.value('pki.personTlsClientCertificateMax'));
}

/**
 * Answers the most valid certificates one holder of a kind may hold.
 *
 * @param kind - 'person' or 'application'; a person when absent
 * @param purpose - 'tls-client' (the default) or 'message-signing' (#521)
 * @returns the configured cap
 */
function maxPerHolder(kind, purpose) {
  log.debug("Entering maxPerHolder().");
  const k = kindOf(kind) || 'person';
  const p = PURPOSES[purposeOf(purpose) || 'tls-client'];
  log.debug("Leaving maxPerHolder().");
  return Number(config.value(p.settings[k]));
}

// ---------------------------------------------------------------------------
// WHAT A HOLDER HOLDS, AS AN INDEX (ASVS 5.0.0 5.2.4, rcbj's decision on
// #2373). The cap counted the holder's VALID certificates, read by walking
// every certificate the realm's Issuing CA had minted. Two things were wrong
// with that: a revoked certificate is kept in the register until it expires,
// so revoking and issuing again grew what a holder held past the cap for as
// long as the revoked ones lived; and the walk's cost grew with the realm.
//
// So the cap counts EVERY UNEXPIRED certificate a holder has been issued,
// revoked included, and reads it from `holderIndex`: one row per holder and
// purpose, `{ serials: { <serial>: <notAfter ms> } }`, keyed by the person's
// `urn:uuid:` subject (by the slot's name for a record written before
// subjects were recorded, and for an application). A row holds at most what
// its holder may (plus what an over-cap holder held before this rule: they
// keep it, and are refused only the next one), so reading it is a constant
// cost; expired serials are dropped whenever a row is written.
//
// THE INDEX IS FILLED ONCE PER REALM AND PURPOSE from the register
// (`backfill()`), OFF THE REQUEST PATH (#2373's review): the first issuance
// that finds no marker starts the walk, in slices that give the event loop
// its turn, and does not wait for it. **No issuance walks the register
// (#2373's follow-up)**: a register of at most `BACKFILL_SLICE` records is
// filled at once, a bounded read, and past that the issuance is REFUSED,
// STS-PKI-0324 (503), until the walk lands — a count from a walk per
// issuance was a cost growing with the whole realm. A marker row says the
// walk was made; two processes making it at once write the same rows.
// **In a service of several cells a cell files only the people whose
// entries it holds** — the index is a cell's store — and every application
// (an application is the whole service's). **A certificate replaced in the
// act that issued its successor is skipped by the walk**: its revocation
// entry's note says so (`REPLACED_NOTE`), the register's record being
// `pki.js`'s, so a walk made again (a marker lost to a restore or a cell
// move) does not count it again.
//
// ONE ISSUANCE PER HOLDER AT A TIME, ACROSS EVERY NODE: `holder_lock.js`,
// the lock every capped door takes (its header argues the release after the
// MINTED commit, which this index is). A second issuance for the same
// holder while one is running is refused, STS-PKI-0317 (HTTP 429); a store
// that cannot be asked refuses too (STS-PKI-0318).
//
// A ROTATION IS EXEMPT (rcbj's decision on #2373): an issuance that names,
// in `replaces`, valid certificates of the same holder and purpose counts
// as if they were gone, and revokes them after the new one is noted, under
// the same lock; each one revoked leaves the index, so it stops counting at
// once. A serial that is not a valid certificate of the holder's refuses
// the issuance before anything is made (STS-PKI-0320). One whose revocation
// fails keeps counting (`notReplaced`). A certificate revoked on its own
// counts until it expires.
//
// A CERTIFICATE MADE AND NOT NOTED: the row carries `pending` (the instant)
// while a certification is in flight; an issuance that finds one older than
// the lock's life revokes what the register says was issued to the holder
// since and the index does not hold (STS-PKI-0322), and one whose lock ran
// out before the note revokes what it made (STS-PKI-0319).
//
// A REVOCATION THIS MODULE OWES IS WRITTEN DOWN BEFORE IT IS MADE (#2373's
// follow-up), in `tls_client_certificates.owed` (cell tier): the replaced
// certificates of a rotation, in the same turn as the new certificate's
// note, so a process that stops between the two leaves them owed rather
// than valid; a certificate made after its holder's lock ran out, or by an
// issuance that stopped, whose revocation failed; and the in-flight mark
// itself. The cluster job `pki.tls-owed-revocations` makes each one with
// nobody acting (`drainOwed()`), and a revocation that fails is logged,
// STS-PKI-0325, and stays owed.
// ---------------------------------------------------------------------------
const holderIndex = realms.map({ persist: 'tls_client_certificates.held' });
// THE WALK'S MARKER, a row of the same persisted map. It carries no NUL
// (2026-12-08): it was `'\u0000backfilled|'`, a key no postgres text column
// can hold, so the marker was dropped at every flush and, since #2454, the
// issuance that wrote it was answered 500 (STS-STORE-0183). `#` cannot
// begin a row's key, which is `<purpose>|<kind>|<holder>`. A store that
// never held the old marker walks once more, which merges what it holds.
const BACKFILLED = '#backfilled|';
const BACKFILL_SLICE = CommonProperties.BACKFILL_SLICE;
const backfillsRunning = {};
const holderLockModule = require('./holder_lock');

// The index's work is done in the realm the certificate belongs to.
function inScope(scope, fn) {
  log.debug("Entering inScope().");
  const realm = realms.get(scope);
  log.debug("Leaving inScope().");
  return realm ? realms.run(realm, fn) : fn();
}

function holderRowKey(purposeId, kind, id) {
  log.debug("Entering holderRowKey().");
  log.debug("Leaving holderRowKey().");
  return String(purposeId) + '|' + String(kind) + '|' + String(id);
}

// A row's serials still unexpired at `now`, as a fresh object.
function liveSerials(row, now) {
  log.debug("Entering liveSerials().");
  const out = {};
  const held = (row && row.serials) || {};
  Object.keys(held).forEach(function (serial) {
    if (Number(held[serial]) > now) {
      out[serial] = Number(held[serial]);
    }
  });
  log.debug("Leaving liveSerials().");
  return out;
}

// ONE HOLDER'S ROW, PRUNED (#2373's follow-up): a serial whose expiry has
// passed leaves the row, and its record leaves the register where the row
// knows its slot (RFC 5280 section 3.3 lets a list forget an expired
// certificate). The work is one holder's, so it is bounded by what that
// holder may hold; this replaced a walk of the whole register on every
// issuance. A row filled before slots were kept drops the serial and leaves
// the record.
function prunedRow(scope, purposeId, row, now) {
  log.debug("Entering prunedRow().");
  const held = (row && row.serials) || {};
  const known = (row && row.slots) || {};
  const serials = {};
  const slots = {};
  Object.keys(held).forEach(function (serial) {
    if (Number(held[serial]) > now) {
      serials[serial] = Number(held[serial]);
      if (known[serial]) {
        slots[serial] = String(known[serial]);
      }
    } else if (known[serial]) {
      // ONLY THE RECORD THE ROW MEANS (#2382's follow-up): the slot's
      // record is forgotten when it carries this serial, as
      // `makeOwedRevocation()` checks before it revokes through a slot.
      const useCase = PURPOSES[purposeId].useCase;
      const record = registerRecordsOf(scope)[useCase + ':' +
                                              String(known[serial])];
      try {
        if (record && record.serialHex &&
            revocation().normalSerial(record.serialHex) ===
            revocation().normalSerial(serial)) {
          pki.forgetCertificate(scope, useCase, String(known[serial]));
        }
      } catch (e) {
        log.debug("Caught in prunedRow(): " + ((e && e.message) || e));
      }
    }
  });
  log.debug("Leaving prunedRow().");
  return Object.assign({}, row || {}, { serials: serials, slots: slots });
}

// Prunes the holder's rows that hold an expired serial (above).
function pruneHolder(scope, purposeId, kind, username) {
  log.debug("Entering pruneHolder().");
  const now = Date.now();
  inScope(scope, function () {
    holderKeysOf(scope, purposeId, kind, username).forEach(function (rowKey) {
      const row = holderIndex.get(rowKey);
      const held = (row && row.serials) || {};
      if (Object.keys(held).some(function (serial) {
        return !(Number(held[serial]) > now);
      })) {
        holderIndex.set(rowKey, prunedRow(scope, purposeId, row, now));
      }
    });
  });
  log.debug("Leaving pruneHolder().");
}

// One certificate written into its holder's row, with the slot its register
// record is under; expired ones pruned.
function noteHeldCertificate(scope, purposeId, kind, key, serialHex,
                             notAfter, slot) {
  log.debug("Entering noteHeldCertificate().");
  const until = new Date(notAfter).getTime();
  if (!key || !serialHex || !(until > Date.now())) {
    log.debug("Leaving noteHeldCertificate(). Nothing to note.");
    return;
  }
  inScope(scope, function () {
    const rowKey = holderRowKey(purposeId, kind, key);
    const row = prunedRow(scope, purposeId, holderIndex.get(rowKey),
                          Date.now());
    row.serials[String(serialHex)] = until;
    if (slot) {
      row.slots[String(serialHex)] = String(slot);
    }
    holderIndex.set(rowKey, row);
  });
  log.debug("Leaving noteHeldCertificate().");
}

// The holder's live serials with the slots the rows know, by normalised
// serial: what a rotation's `replaces` is checked against.
function heldSlotsOf(scope, purposeId, kind, username) {
  log.debug("Entering heldSlotsOf().");
  const now = Date.now();
  const out = {};
  inScope(scope, function () {
    holderKeysOf(scope, purposeId, kind, username).forEach(function (rowKey) {
      const row = holderIndex.get(rowKey) || {};
      const held = row.serials || {};
      Object.keys(held).forEach(function (serial) {
        if (Number(held[serial]) > now) {
          out[revocation().normalSerial(serial)] = {
            serialHex: serial, slot: String((row.slots || {})[serial] || '') };
        }
      });
    });
  });
  log.debug("Leaving heldSlotsOf().");
  return out;
}

// Whether a person's entry is in THIS cell's directory: a cell files only
// its own people (the header). One process, or one cell: everybody is.
function homedHere(scope, kind, id) {
  log.debug("Entering homedHere().");
  if (kind !== 'person') {
    log.debug("Leaving homedHere(). An application.");
    return true;
  }
  let multi = false;
  try {
    multi = !!require('./cells').isMulti();
  } catch (e) {
    log.debug("Caught in homedHere(): " + ((e && e.message) || e));
    multi = false;
  }
  if (!multi) {
    log.debug("Leaving homedHere(). One cell.");
    return true;
  }
  const here = inScope(scope, function () {
    const name = /^urn:uuid:/i.test(String(id))
      ? String(require('./helpers').nameForSubject(String(id)) || '')
      : String(id);
    return !!name && require('./person_assertions').entryExists(name);
  });
  log.debug("Leaving homedHere(). " + here);
  return here;
}

// THE NOTE A REPLACED CERTIFICATE'S REVOCATION CARRIES: the mark the walk
// skips by (above).
const REPLACED_NOTE = 'replaced in the act that issued serial ';

// The serials on the use case's revocation list that a rotation replaced.
function replacedSerialsOf(scope, purposeId) {
  log.debug("Entering replacedSerialsOf().");
  const out = {};
  let entries = [];
  try {
    entries = revocation().listFor(scope, PURPOSES[purposeId].useCase) || [];
  } catch (e) {
    log.debug("Caught in replacedSerialsOf(): " + ((e && e.message) || e));
    entries = [];
  }
  entries.forEach(function (one) {
    if (one && String(one.note || '').indexOf(REPLACED_NOTE) === 0) {
      out[revocation().normalSerial(one.serialHex)] = true;
    }
  });
  log.debug("Leaving replacedSerialsOf().");
  return out;
}

// The register's records, as the row holds them: no record is copied and
// none sorted.
function registerRecordsOf(scope) {
  log.debug("Entering registerRecordsOf().");
  const row = pki.rawRowFor(scope);
  log.debug("Leaving registerRecordsOf().");
  return (row && row.certs) || {};
}

// Whether the realm's register holds at most `BACKFILL_SLICE` records,
// counted no further than one past it.
function registerIsSmall(scope) {
  log.debug("Entering registerIsSmall().");
  const certs = registerRecordsOf(scope);
  let seen = 0;
  for (const key in certs) {
    if (Object.prototype.hasOwnProperty.call(certs, key)) {
      seen += 1;
      if (seen > BACKFILL_SLICE) {
        log.debug("Leaving registerIsSmall(). No.");
        return false;
      }
    }
  }
  log.debug("Leaving registerIsSmall(). Yes.");
  return true;
}

// Some of the register's records read into rows, by holder.
function fillFrom(scope, purposeId, certs, keys, now, replaced, rows) {
  log.debug("Entering fillFrom().");
  keys.forEach(function (key) {
    const one = certs[key];
    if (!one) {
      return;
    }
    const holder = slotHolder(one.slot);
    const until = new Date(one.notAfter).getTime();
    // An EXPIRED record is filed too, with its slot, so the holder's next
    // issuance prunes it from the register (`prunedRow()`); it is counted
    // by nobody (`liveSerials()`).
    if (!holder || !one.serialHex || !(until > 0)) {
      return;
    }
    if (replaced[revocation().normalSerial(one.serialHex)]) {
      return;
    }
    const id = holder.kind === 'person' && one.holderSubject
      ? String(one.holderSubject) : holder.id;
    if (!homedHere(scope, holder.kind, holder.id)) {
      return;
    }
    const rowKey = holderRowKey(purposeId, holder.kind, id);
    rows[rowKey] = rows[rowKey] || { serials: {}, slots: {} };
    rows[rowKey].serials[String(one.serialHex)] = until;
    rows[rowKey].slots[String(one.serialHex)] = String(one.slot);
  });
  log.debug("Leaving fillFrom().");
}

// Some of the filled rows merged into the index.
function writeRows(scope, rows, rowKeys) {
  log.debug("Entering writeRows().");
  inScope(scope, function () {
    rowKeys.forEach(function (rowKey) {
      const held = holderIndex.get(rowKey) || {};
      holderIndex.set(rowKey, Object.assign({}, held, {
        serials: Object.assign({}, held.serials || {}, rows[rowKey].serials),
        slots: Object.assign({}, held.slots || {}, rows[rowKey].slots) }));
    });
  });
  log.debug("Leaving writeRows().");
}

// The marker that says the walk was made.
function markFilled(scope, purposeId, now) {
  log.debug("Entering markFilled().");
  inScope(scope, function () {
    holderIndex.set(BACKFILLED + purposeId, { at: now });
  });
  log.debug("Leaving markFilled().");
}

// The rows written and the marker set, at once: a small register's.
function writeFilled(scope, purposeId, rows, now) {
  log.debug("Entering writeFilled().");
  writeRows(scope, rows, Object.keys(rows));
  markFilled(scope, purposeId, now);
  log.debug("Leaving writeFilled().");
}

// Everything written so far committed before the next slice is written
// (#2382's follow-up), so a large walk is many bounded flushes rather than
// one; a store with no commit to wait for gives the loop its turn.
async function committedSoFar() {
  log.debug("Entering committedSoFar().");
  try {
    const persistence = require('../persistence/persistence');
    if (typeof persistence.commitThrough === 'function' &&
        typeof persistence.writeGeneration === 'function') {
      await persistence.commitThrough(persistence.writeGeneration());
      log.debug("Leaving committedSoFar(). Committed.");
      return;
    }
  } catch (e) {
    log.debug("Caught in committedSoFar(): " + ((e && e.message) || e));
  }
  await new Promise(function (resolve) {
    setImmediate(resolve);
  });
  log.debug("Leaving committedSoFar().");
}

// A large walk's rows written a slice of holders at a time, each slice
// committed before the next, and the marker last: a walk that stops part
// way is made again whole, and its rows written twice are the same rows.
async function writeFilledSliced(scope, purposeId, rows, now) {
  log.debug("Entering writeFilledSliced().");
  const rowKeys = Object.keys(rows);
  for (let i = 0; i < rowKeys.length; i += BACKFILL_SLICE) {
    writeRows(scope, rows, rowKeys.slice(i, i + BACKFILL_SLICE));
    await committedSoFar();
  }
  markFilled(scope, purposeId, now);
  log.debug("Leaving writeFilledSliced().");
}

// The use case's keys in the register: names, not records.
function registerKeysOf(certs, purposeId) {
  log.debug("Entering registerKeysOf().");
  const prefix = PURPOSES[purposeId].useCase + ':';
  log.debug("Leaving registerKeysOf().");
  return Object.keys(certs).filter(function (key) {
    return key.indexOf(prefix) === 0;
  });
}

// THE ONE WALK: the register read into the index, once per realm and
// purpose, a slice of records at a time with the loop given its turn
// between them, and never on a request's path (`heldSerials()` starts it
// and does not wait).
async function backfill(scope, purposeId) {
  log.debug("Entering backfill().");
  const marker = BACKFILLED + purposeId;
  if (inScope(scope, function () {
    return holderIndex.get(marker);
  })) {
    log.debug("Leaving backfill(). Already filled.");
    return;
  }
  const now = Date.now();
  const replaced = replacedSerialsOf(scope, purposeId);
  const certs = registerRecordsOf(scope);
  const keys = registerKeysOf(certs, purposeId);
  const rows = {};
  for (let i = 0; i < keys.length; i += BACKFILL_SLICE) {
    fillFrom(scope, purposeId, certs, keys.slice(i, i + BACKFILL_SLICE), now,
             replaced, rows);
    await new Promise(function (resolve) {
      setImmediate(resolve);
    });
  }
  await writeFilledSliced(scope, purposeId, rows, now);
  log.info('tls: the ' + purposeId + ' holder index of "' + scope + '" was ' +
           'filled from the register (' + Object.keys(rows).length +
           ' holder(s)).');
  log.debug("Leaving backfill().");
}

// A register small enough to read at once is filled at once: a bounded
// read, so the first issuance in a new realm is not refused.
function fillNowIfSmall(scope, purposeId) {
  log.debug("Entering fillNowIfSmall().");
  if (!registerIsSmall(scope)) {
    log.debug("Leaving fillNowIfSmall(). Too large.");
    return false;
  }
  const now = Date.now();
  const certs = registerRecordsOf(scope);
  const rows = {};
  fillFrom(scope, purposeId, certs, registerKeysOf(certs, purposeId), now,
           replacedSerialsOf(scope, purposeId), rows);
  writeFilled(scope, purposeId, rows, now);
  log.debug("Leaving fillNowIfSmall(). Filled.");
  return true;
}

/**
 * Fills a realm's holder index again from its register, as after a restore
 * that kept the register and lost the index: the purpose's rows and marker
 * are dropped and the walk is made, a replaced certificate skipped.
 *
 * @param realmId - the realm; the ambient realm when absent
 * @param purpose - 'tls-client' (the default) or 'message-signing'
 * @returns a promise that settles when the walk has been made
 */
async function refill(realmId, purpose) {
  log.debug("Entering refill().");
  const scope = scopeOf(realmId);
  const purposeId = purposeOf(purpose) || 'tls-client';
  inScope(scope, function () {
    Array.from(holderIndex.keys()).map(String).forEach(function (key) {
      if (key.indexOf(purposeId + '|') === 0 ||
          key === BACKFILLED + purposeId) {
        holderIndex.delete(key);
      }
    });
  });
  await backfill(scope, purposeId);
  log.debug("Leaving refill().");
}

// Starts the walk once per realm and purpose in this process, and never
// waits for it.
function startBackfill(scope, purposeId) {
  log.debug("Entering startBackfill().");
  const key = String(scope) + '|' + purposeId;
  if (backfillsRunning[key]) {
    log.debug("Leaving startBackfill(). Already running.");
    return;
  }
  backfillsRunning[key] = true;
  backfill(scope, purposeId).catch(function (e) {
    log.warn('tls: the ' + purposeId + ' holder index of "' + scope + '" ' +
             'could not be filled: ' + ((e && e.message) || e) + '. The ' +
             'next issuance starts it again.');
  }).then(function () {
    delete backfillsRunning[key];
  });
  log.debug("Leaving startBackfill().");
}

// The holder's index row keys: by subject and by name for a person.
function holderKeysOf(scope, purposeId, kind, username) {
  log.debug("Entering holderKeysOf().");
  const keys = [holderRowKey(purposeId, kind, String(username || ''))];
  if (kind === 'person') {
    const subject = currentSubjectOf(scope, String(username || ''));
    if (subject) {
      keys.unshift(holderRowKey(purposeId, kind, subject));
    }
  }
  log.debug("Leaving holderKeysOf().");
  return keys;
}

// The serials one holder's rows count now; null while the index is not
// filled and the register is too large to read at once (the walk is
// started, and the caller refuses, STS-PKI-0324).
function heldSerials(scope, purposeId, kind, username) {
  log.debug("Entering heldSerials().");
  const now = Date.now();
  const seen = {};
  const filled = inScope(scope, function () {
    return !!holderIndex.get(BACKFILLED + purposeId);
  }) || fillNowIfSmall(scope, purposeId);
  if (!filled) {
    startBackfill(scope, purposeId);
    log.debug("Leaving heldSerials(). The index is being filled.");
    return null;
  }
  inScope(scope, function () {
    holderKeysOf(scope, purposeId, kind, username).forEach(function (rowKey) {
      Object.assign(seen, liveSerials(holderIndex.get(rowKey), now));
    });
  });
  log.debug("Leaving heldSerials().");
  return seen;
}

// A serial taken out of a holder's rows: a certificate replaced in the act
// that issued its successor, which stops counting at once.
function forgetHeldSerial(scope, purposeId, kind, username, serialHex) {
  log.debug("Entering forgetHeldSerial().");
  inScope(scope, function () {
    holderKeysOf(scope, purposeId, kind, username).forEach(function (rowKey) {
      const row = holderIndex.get(rowKey);
      if (row && row.serials && row.serials[String(serialHex)] !== undefined) {
        const kept = prunedRow(scope, purposeId, row, Date.now());
        delete kept.serials[String(serialHex)];
        delete kept.slots[String(serialHex)];
        holderIndex.set(rowKey, kept);
      }
    });
  });
  log.debug("Leaving forgetHeldSerial().");
}

// The in-flight marker on the holder's first row: set before a
// certification, with the SLOT the certificate will be recorded under
// (#2382's follow-up), cleared after the note. The slot is chosen before
// the certification, so a crash between the two leaves a mark that names
// the one register record to look at.
function markPending(scope, purposeId, kind, username, startedAt, slot) {
  log.debug("Entering markPending().");
  inScope(scope, function () {
    const rowKey = holderKeysOf(scope, purposeId, kind, username)[0];
    const row = Object.assign({}, holderIndex.get(rowKey) || { serials: {} });
    if (startedAt) {
      row.pending = startedAt;
      row.pendingSlot = String(slot || '');
      owedIndex.set(settleKey(purposeId, kind, username), {
        what: 'settle', purposeId: purposeId, kind: kind,
        holder: String(username || ''), since: startedAt,
        slot: String(slot || '') });
    } else {
      delete row.pending;
      delete row.pendingSlot;
      owedIndex.delete(settleKey(purposeId, kind, username));
    }
    holderIndex.set(rowKey, row);
  });
  log.debug("Leaving markPending().");
}

// A marker older than the lock's life names an issuance whose process
// stopped: the one register record its slot names, if the certification
// got that far and the index does not hold it, is revoked. ONE RECORD,
// read by its key (#2382's follow-up): this read the whole register, at an
// issuance and once per `settle|` row in the job. A mark written before the
// slot was kept names no record; it is cleared, and logged, because
// finding its certificate would take the walk.
function settleCrashedIssuance(scope, purposeId, kind, username) {
  log.debug("Entering settleCrashedIssuance().");
  const rowKey = holderKeysOf(scope, purposeId, kind, username)[0];
  const row = inScope(scope, function () {
    return holderIndex.get(rowKey);
  });
  const since = Number(row && row.pending);
  if (!since || Date.now() - since < holderLockModule.TTL_MS) {
    log.debug("Leaving settleCrashedIssuance(). Nothing crashed.");
    return 0;
  }
  const indexed = {};
  inScope(scope, function () {
    holderKeysOf(scope, purposeId, kind, username).forEach(function (key) {
      Object.assign(indexed, ((holderIndex.get(key) || {}).serials) || {});
    });
  });
  let revoked = 0;
  const slot = String((row && row.pendingSlot) || '');
  const one = slot
    ? registerRecordsOf(scope)[PURPOSES[purposeId].useCase + ':' + slot]
    : null;
  if (!slot) {
    log.warn(errorCodes.tag('STS-PKI-0322') + 'tls: an issuance to ' +
             username + ' stopped before it was recorded, and its mark ' +
             'predates the slot it would name, so no certificate is ' +
             'looked for; the mark is cleared.');
  } else if (one && one.serialHex &&
             indexed[String(one.serialHex)] === undefined) {
    const done = makeOwedRevocation(scope, oweRevocation(scope, {
      purposeId: purposeId, kind: kind, holder: username,
      serialHex: one.serialHex, subject: one.subject, quiet: true,
      note: 'issued to ' + username + ' by an issuance that stopped ' +
            'before it was recorded' }));
    log.warn(errorCodes.tag('STS-PKI-0322') + 'tls: a ' +
             PURPOSES[purposeId].noun + ' issued to ' + username +
             ' (serial ' + one.serialHex + ') by an issuance that ' +
             'stopped was ' + (done ? 'revoked.'
                                    : 'NOT revoked yet; it is owed.'));
    if (done) {
      revoked += 1;
    }
  }
  markPending(scope, purposeId, kind, username, 0);
  log.debug("Leaving settleCrashedIssuance(). " + revoked);
  return revoked;
}

/**
 * Counts the unexpired certificates a holder has been issued for a purpose,
 * revoked ones included, from the holder index (ASVS 5.0.0 5.2.4, #2373).
 *
 * @param realmId - the realm; the ambient realm when absent
 * @param username - the holder's username or application identifier
 * @param kind - 'person' or 'application'; a person when absent
 * @param purpose - 'tls-client' (the default) or 'message-signing'
 * @returns how many the cap counts, or null while the realm's index is
 *   being filled (STS-PKI-0324): not yet known, never a number standing in
 *   for one
 */
function heldCount(realmId, username, kind, purpose) {
  log.debug("Entering heldCount().");
  const scope = scopeOf(realmId);
  const purposeId = purposeOf(purpose) || 'tls-client';
  const k = kindOf(kind) || 'person';
  const held = heldSerials(scope, purposeId, k, String(username || ''));
  log.debug("Leaving heldCount().");
  return held ? Object.keys(held).length : null;
}

// The rows of a deleted holder: a holder made again under the name inherits
// nothing (#1612), so its count starts from nothing too.
function forgetHolderRows(scope, kind, id, subject) {
  log.debug("Entering forgetHolderRows().");
  inScope(scope, function () {
    Object.keys(PURPOSES).forEach(function (purposeId) {
      holderIndex.delete(holderRowKey(purposeId, kind, id));
      if (subject) {
        holderIndex.delete(holderRowKey(purposeId, kind, subject));
      }
    });
  });
  log.debug("Leaving forgetHolderRows().");
}

// One issuance per holder at a time, across every node (above): the lock
// every capped door takes, keyed by purpose, kind and the holder's name.
function holderLock(scope, purposeId, kind, username) {
  log.debug("Entering holderLock().");
  log.debug("Leaving holderLock().");
  return holderLockModule.acquire({ realm: String(scope || ''), kind: 'tls',
    purpose: purposeId, holderKind: kind, holder: username,
    noun: PURPOSES[purposeId].noun });
}

function releaseHolderLock(lock) {
  log.debug("Entering releaseHolderLock().");
  log.debug("Leaving releaseHolderLock().");
  return holderLockModule.release(lock);
}

// Revocation is `pki_revocation.js`'s, required lazily for the reason `pki.js`
// requires it lazily: that module requires `pki.js`, and this one is loaded by
// modules `pki.js`'s callers load.
function revocation() {
  log.debug("Entering revocation().");
  log.debug("Leaving revocation().");
  return require('./pki_revocation');
}

// ---------------------------------------------------------------------------
// THE REVOCATIONS OWED, AND THE JOB THAT MAKES THEM (#2373's follow-up; the
// header above says what is owed). A row per serial (`revoke|…`) or per
// holder in flight (`settle|…`), in the realm; the job takes a slice of rows
// at a time, each slice under a claim of its own, asks `stillOwner()`
// between slices, and is off while the realm owes nothing. Making a
// revocation twice is harmless: an authority's list keeps the first entry
// for a serial.
// ---------------------------------------------------------------------------
const owedIndex = realms.map({ persist: 'tls_client_certificates.owed' });
const OWED_JOB = 'pki.tls-owed-revocations';
const OWED_INTERVAL_MS = CommonProperties.OWED_INTERVAL_MS;
const OWED_SLICE = CommonProperties.OWED_SLICE;
const OWED_SLICES_PER_RUN = CommonProperties.OWED_SLICES_PER_RUN;
let owedJobRegistered = false;

function settleKey(purposeId, kind, holder) {
  log.debug("Entering settleKey().");
  log.debug("Leaving settleKey().");
  return 'settle|' + String(purposeId) + '|' + String(kind) + '|' +
         holderLockModule.normalName(holder);
}

function revokeKey(purposeId, serialHex) {
  log.debug("Entering revokeKey().");
  let normal = String(serialHex || '').toLowerCase();
  try {
    normal = revocation().normalSerial(serialHex);
  } catch (e) {
    log.debug("Caught in revokeKey(): " + ((e && e.message) || e));
  }
  log.debug("Leaving revokeKey().");
  return 'revoke|' + String(purposeId) + '|' + normal;
}

// One revocation written down as owed; answers `{ key, row }`.
function oweRevocation(scope, spec) {
  log.debug("Entering oweRevocation().");
  const row = { what: 'revoke', purposeId: String(spec.purposeId),
                kind: String(spec.kind), holder: String(spec.holder || ''),
                serialHex: String(spec.serialHex),
                subject: spec.subject || null, note: String(spec.note || ''),
                replaced: !!spec.replaced, quiet: !!spec.quiet,
                slot: String(spec.slot || ''), since: Date.now() };
  const key = revokeKey(row.purposeId, row.serialHex);
  inScope(scope, function () {
    owedIndex.set(key, row);
  });
  log.debug("Leaving oweRevocation().");
  return { key: key, row: row };
}

// One owed revocation made: the holder's own door for a replaced
// certificate (its signals and its note), the authority's for one nobody
// saw. Answers whether it is made; one that is not stays owed, logged.
function makeOwedRevocation(scope, owed) {
  log.debug("Entering makeOwedRevocation().");
  const row = owed.row;
  const what = PURPOSES[row.purposeId] || PURPOSES['tls-client'];
  let done = null;
  try {
    // A replaced certificate is revoked through its register record, found
    // by its slot (no listing is read); one whose slot is not known is
    // revoked on the authority's list, below.
    const record = !row.quiet && row.slot
      ? registerRecordsOf(scope)[what.useCase + ':' + row.slot] : null;
    if (record && record.serialHex &&
        revocation().normalSerial(record.serialHex) ===
        revocation().normalSerial(row.serialHex)) {
      done = revokeRecord(scope, row.holder, row.kind, row.purposeId, {
        serialHex: record.serialHex, subject: record.subject,
        label: record.label, certificatePem: record.certificatePem },
        'cessationOfOperation', { note: row.note });
    }
    if (!done || (!done.ok &&
        errorCodes.codeOf(done) === what.notHeldCodes[row.kind])) {
      // Nobody's door, or the holder's no longer lists it (a deleted
      // holder's are detached): the authority's list takes it directly.
      done = revocation().revoke(scope, what.useCase, {
        serialHex: row.serialHex, reason: 'cessationOfOperation',
        subject: row.subject || undefined, note: row.note });
    }
  } catch (e) {
    log.debug("Caught in makeOwedRevocation(): " + ((e && e.message) || e));
    done = { ok: false, errors: [String((e && e.message) || e)] };
  }
  if (done && done.ok) {
    inScope(scope, function () {
      owedIndex.delete(owed.key);
    });
    if (row.replaced) {
      forgetHeldSerial(scope, row.purposeId, row.kind, row.holder,
                       row.serialHex);
    }
    log.debug("Leaving makeOwedRevocation(). Made.");
    return true;
  }
  log.error(errorCodes.tag('STS-PKI-0325') + 'tls: the revocation of the ' +
            what.noun + ' serial ' + row.serialHex + ' of ' + row.kind + ' ' +
            row.holder + ' (' + row.note + ') could not be made: ' +
            String(((done && done.errors) || ['no answer'])[0]) + '. It ' +
            'stays owed, and ' + OWED_JOB + ' makes it.');
  log.debug("Leaving makeOwedRevocation(). Still owed.");
  return false;
}

/**
 * Makes, in the ambient realm, the revocations this module owes and settles
 * the issuances that stopped: a slice of rows at a time, each under a
 * claim. The body of `pki.tls-owed-revocations`, and a test's direct call.
 *
 * @param stillOwner - asked between slices; a run that no longer owns its
 *   slot stops
 * @returns a promise of `{ made, settled, owed }`
 */
async function drainOwed(stillOwner) {
  log.debug("Entering drainOwed().");
  let scope = '';
  try {
    scope = realms.currentId();
  } catch (e) {
    log.debug("Caught in drainOwed(): " + ((e && e.message) || e));
    scope = '';
  }
  const claims = require('../cluster/cluster_claims');
  const keys = Array.from(owedIndex.keys()).map(String).sort();
  let made = 0;
  let settled = 0;
  for (let i = 0, slices = 0;
       i < keys.length && slices < OWED_SLICES_PER_RUN;
       i += OWED_SLICE, slices += 1) {
    if (stillOwner && !stillOwner()) {
      break;
    }
    const slice = keys.slice(i, i + OWED_SLICE);
    const taken = await claims.claim({ scope: OWED_JOB, realm: scope,
      value: slice[0], ttlMs: 60 * 1000 });
    if (!taken || !taken.ok) {
      // Another node holds this slice, or the store is away: the next run.
      continue;
    }
    try {
      slice.forEach(function (key) {
        const row = owedIndex.get(key);
        if (!row) {
          return;
        }
        if (row.what === 'settle') {
          if (Date.now() - Number(row.since || 0) >=
              holderLockModule.TTL_MS) {
            settleCrashedIssuance(scope, String(row.purposeId),
                                  String(row.kind), String(row.holder));
            settled += 1;
          }
          return;
        }
        if (makeOwedRevocation(scope, { key: key, row: row })) {
          made += 1;
        }
      });
    } finally {
      await claims.release(taken.handle);
    }
  }
  const owed = Array.from(owedIndex.keys()).length;
  if (made || settled) {
    log.info('tls: ' + made + ' owed revocation(s) made and ' + settled +
             ' stopped issuance(s) settled by ' + OWED_JOB + '; ' + owed +
             ' still owed.');
  }
  log.debug("Leaving drainOwed().");
  return { made: made, settled: settled, owed: owed };
}

/**
 * The definition of `pki.tls-owed-revocations`, which `ensureOwedJob()`
 * registers: its own `off()` and `run()`, which a test drives directly.
 *
 * @returns the job's definition
 */
function owedJobSpec() {
  log.debug("Entering owedJobSpec().");
  log.debug("Leaving owedJobSpec().");
  return {
    id: OWED_JOB,
    title: 'Owed TLS certificate revocations',
    describe: 'Revokes the TLS client and message-signing certificates a ' +
              'rotation replaced, or an issuance made and could not keep, ' +
              'whose revocation did not happen at the time, and settles an ' +
              'issuance whose process stopped, so none stays valid without ' +
              'the holder acting again.',
    owner: 'common/tls_client_certificates.js',
    scope: 'realm',
    everyMs: function () {
      return OWED_INTERVAL_MS;
    },
    off: function (realmId) {
      const realm = realms.get(realmId);
      const empty = function () {
        return owedIndex.keys().next().done
          ? 'no TLS certificate revocation is owed' : '';
      };
      return realm ? realms.run(realm, empty) : empty();
    },
    run: function (ctx) {
      return drainOwed(ctx && ctx.stillOwner).then(function (out) {
        return { summary: out.made + ' made, ' + out.settled + ' settled, ' +
                          out.owed + ' owed' };
      });
    }
  };
}

/**
 * Registers `pki.tls-owed-revocations` on the scheduler. `cluster/
 * scheduler.ts` calls it with itself as it loads, so every process lists
 * the job.
 *
 * @param schedulerInstance - the scheduler
 */
function ensureOwedJob(schedulerInstance) {
  log.debug("Entering ensureOwedJob().");
  if (owedJobRegistered) {
    log.debug("Leaving ensureOwedJob(). Registered.");
    return;
  }
  const scheduler = schedulerInstance;
  if (!scheduler || typeof scheduler.register !== 'function') {
    log.debug("Leaving ensureOwedJob(). No scheduler yet.");
    return;
  }
  owedJobRegistered = true;
  if (scheduler.job(OWED_JOB)) {
    log.debug("Leaving ensureOwedJob(). Registered elsewhere.");
    return;
  }
  scheduler.register(owedJobSpec());
  log.debug("Leaving ensureOwedJob().");
}

// ---------------------------------------------------------------------------
// WHAT ONE PERSON HOLDS, newest first, each with the state a person needs to
// read: valid, expired, or revoked with its reason. `superseded` is a
// revocation like any other — it is what a rebuilt branch writes — and it is reported as
// what it is rather than folded into "revoked".
// ---------------------------------------------------------------------------
/**
 * Lists the TLS client certificates one holder has been issued in a realm,
 * each with its state: valid, expired, revoked or superseded.
 *
 * @param realmId - the realm; the ambient realm when absent
 * @param username - the holder's username or application identifier
 * @param kind - 'person' or 'application'; a person when absent
 * @param purpose - 'tls-client' (the default) or 'message-signing' (#521)
 * @returns one row per certificate
 */
function listFor(realmId, username, kind, purpose) {
  log.debug("Entering listFor().");
  const scope = scopeOf(realmId);
  const wanted = String(username || '');
  const wantedKind = kindOf(kind) || 'person';
  const useCase = PURPOSES[purposeOf(purpose) || 'tls-client'].useCase;
  const now = Date.now();
  // A PERSON'S CERTIFICATES ARE THE ENTRY'S, NOT THE NAME'S (2026-11-16). A
  // record carrying the holder's `urn:uuid:` subject is listed for whoever
  // that subject is now — a renamed person included — and never for a
  // namesake: a person deleted and made again under the name was listed every
  // certificate the deleted one had (rcbj's rule on #1612, a deleted object
  // inherits nothing). The delete detaches them (`forgetDeletedHolder()`);
  // this holds for a record a delete before that left behind. A record
  // written before the subject was recorded is matched by its slot's name.
  const current = wantedKind === 'person' ? currentSubjectOf(scope, wanted)
                                          : '';
  const rows = pki.certificatesFor(scope, useCase).filter(function (one) {
    const holder = slotHolder(one.slot);
    if (!holder || holder.kind !== wantedKind) {
      return false;
    }
    return current && one.holderSubject ? one.holderSubject === current
                                        : holder.id === wanted;
  }).map(function (one) {
    let revoked = null;
    try {
      revoked = revocation().isRevoked(scope, useCase, one.serialHex);
    } catch (e) {
      // No revocation register in this process. The certificate is reported
      // on its validity alone, which is all such a process could check.
      log.debug("Caught in listFor(): " + ((e && e.message) || e));
      revoked = null;
    }
    const expired = new Date(one.notAfter).getTime() < now;
    return {
      slot: one.slot,
      label: one.label,
      serialHex: one.serialHex,
      subject: one.subject,
      keyAlg: one.keyAlg,
      notBefore: one.notBefore,
      notAfter: one.notAfter,
      thumbprint: one.thumbprint,
      createdAt: one.createdAt,
      state: revoked ? (revoked.reason === 'superseded' ? 'superseded'
                                                       : 'revoked')
                     : (expired ? 'expired' : 'valid'),
      revokedAt: revoked ? revoked.revokedAt : null,
      reason: revoked ? revoked.reason : null,
      certificatePem: one.certificatePem
    };
  });
  log.debug("Leaving listFor(). " + rows.length + " held.");
  return rows;
}

// ---------------------------------------------------------------------------
// A PERSON'S TLS CLIENT CERTIFICATE TOLD TO THE EXPIRY REMINDER (#2247),
// `common/credential_expiry.ts`, which keeps the index its reminders read.
// Required at the moment of use: it is built after this module, and it never
// requires this one at load. A failure is the reminder's, never the issue's
// or the revocation's, which have already happened.
// ---------------------------------------------------------------------------
function noteCredentialExpiry(what, scope, username, pem) {
  log.debug("Entering noteCredentialExpiry(). " + what);
  try {
    const expiry = require('./credential_expiry');
    realms.run(scope, function () {
      return what === 'held'
        ? expiry.noteHeld(username, pem, 'tls-client')
        : expiry.noteGone(username, pem);
    });
  } catch (e) {
    log.error(errorCodes.tag('STS-MAIL-0247') + 'tls: the TLS client ' +
              'certificate of ' + username + ' was not told to the expiry ' +
              'reminder: ' + ((e && e.message) || e));
  }
  log.debug("Leaving noteCredentialExpiry().");
}

/**
 * The people's valid TLS client certificates of a realm, for the expiry
 * reminder's one-time backfill (#2247): one walk of the realm's register.
 *
 * @param realmId - the realm; the ambient realm when absent
 * @returns `[{ username, certificatePem }]`
 */
function personCertificatesOf(realmId) {
  log.debug("Entering personCertificatesOf().");
  const scope = scopeOf(realmId);
  const useCase = PURPOSES['tls-client'].useCase;
  const now = Date.now();
  const out = [];
  pki.certificatesFor(scope, useCase).forEach(function (one) {
    const holder = slotHolder(one.slot);
    if (!holder || holder.kind !== 'person' || !one.certificatePem ||
        !(new Date(one.notAfter).getTime() > now)) {
      return;
    }
    let revoked = null;
    try {
      revoked = revocation().isRevoked(scope, useCase, one.serialHex);
    } catch (e) {
      // No revocation register here: listed on its validity, as listFor().
      log.debug("Caught in personCertificatesOf(): " +
                ((e && e.message) || e));
      revoked = null;
    }
    if (!revoked) {
      out.push({ username: holder.id, certificatePem: one.certificatePem });
    }
  });
  log.debug("Leaving personCertificatesOf(). " + out.length);
  return out;
}

/**
 * Lists the holder's certificates that are still valid.
 *
 * @param realmId - the realm; the ambient realm when absent
 * @param username - the holder's username or application identifier
 * @param kind - 'person' or 'application'; a person when absent
 * @param purpose - 'tls-client' (the default) or 'message-signing' (#521)
 * @returns the valid rows of `listFor()`
 */
function activeFor(realmId, username, kind, purpose) {
  log.debug("Entering activeFor().");
  log.debug("Leaving activeFor().");
  return listFor(realmId, username, kind, purpose).filter(function (one) {
    return one.state === 'valid';
  });
}

// A label is what a person calls the device — "work laptop" — and it lands in
// the certificate register and on this person's own page. Letters, digits,
// spaces and a little punctuation, because it is also the friendly name inside
// the PKCS#12, which several certificate stores draw verbatim.
/**
 * Checks a certificate's label: at most 40 letters, digits, spaces, dots,
 * dashes, underscores and brackets.
 *
 * @param label - the label
 * @returns the sentence describing the problem, or an empty string
 */
function labelProblem(label) {
  log.debug("Entering labelProblem().");
  const text = String(label || '');
  log.debug("Leaving labelProblem().");
  return text.length <= 40 && /^[A-Za-z0-9 ._()-]*$/.test(text)
    ? ''
    : 'A name for the certificate is at most 40 letters, digits, spaces, ' +
      'dots, dashes, underscores and brackets.';
}

// ---------------------------------------------------------------------------
// A PERSON'S SUBJECT, MODELED ON THEIR DIRECTORY ENTRY.
//
// The portal's certificate is CN, then the organisation, then the country.
// An administrator issuing one for a person — the remote PEP's mutual-TLS
// client, above all — asks for the entry's own name instead. The array is
// the certificate's RDN sequence, bookended so neither direction of
// `helpers.dnRfc4514()` ends on this realm's directory base:
// `certificatePlan()` would create a second object for a person already
// here if the subject sat under that base. CN and UID come first, the
// organisation and country last. The entry's leaf RDN is the username and
// is skipped, and so are CN and UID wherever else they occur. An attribute
// type this service cannot encode is skipped: the SAN still names the person.
// ---------------------------------------------------------------------------
/**
 * The directory attribute types this service can put in a certificate
 * subject, keyed by the lower-case LDAP name.
 *
 * @returns the map
 */
function directoryDnNames() {
  log.debug('Entering directoryDnNames().');
  const out = {};
  Object.keys(crypto.X509_DN_ATTRS).forEach(function (name) {
    out[name.toLowerCase()] = name;
  });
  // LDAP's long names, where they are not the short name above. A TABLE OF
  // ATTRIBUTE TYPE NAMES, never a read of an entry: it is a literal rather
  // than `out.givenname = …`, which tests/model_entry_reads.js would take
  // for a store's lower-cased key being read by name (#1579).
  const longNames = {
    givenname: 'GN',
    surname: 'SN',
    domaincomponent: 'DC',
    commonname: 'CN',
    organization: 'O',
    organisationalunit: 'OU',
    organizationalunit: 'OU',
    countryname: 'C',
    localityname: 'L',
    userid: 'UID'
  };
  Object.keys(longNames).forEach(function (name) {
    out[name] = longNames[name];
  });
  log.debug('Leaving directoryDnNames().');
  return out;
}

const DIRECTORY_DN_NAMES = directoryDnNames();

/**
 * Reverses an RFC 4514 escape: a special character, or a run of `\XX` bytes
 * read as UTF-8.
 *
 * @param value - the escaped attribute value
 * @returns the value
 */
function unescapeRdnValue(value) {
  log.debug('Entering unescapeRdnValue().');
  const text = String(value == null ? '' : value);
  let out = '';
  for (let i = 0; i < text.length; i++) {
    if (text.charAt(i) !== '\\' || i + 1 >= text.length) {
      out += text.charAt(i);
      continue;
    }
    const hex = text.slice(i + 1, i + 3);
    if (/^[0-9A-Fa-f]{2}$/.test(hex)) {
      const bytes = [];
      while (i < text.length && text.charAt(i) === '\\' &&
             /^[0-9A-Fa-f]{2}$/.test(text.slice(i + 1, i + 3))) {
        bytes.push(parseInt(text.slice(i + 1, i + 3), 16));
        i += 3;
      }
      i -= 1;
      out += Buffer.from(bytes).toString('utf8');
      continue;
    }
    out += text.charAt(i + 1);
    i += 1;
  }
  log.debug('Leaving unescapeRdnValue().');
  return out;
}

/**
 * Splits an RFC 4514 DN into RDNs on unescaped commas.
 *
 * @param dn - the DN
 * @returns the RDNs, leaf first
 */
function splitDnRdns(dn) {
  log.debug('Entering splitDnRdns().');
  const parts = [];
  let current = '';
  let escaped = false;
  const text = String(dn || '').trim();
  for (let i = 0; i < text.length; i++) {
    const ch = text.charAt(i);
    if (escaped) {
      current += '\\' + ch;
      escaped = false;
      continue;
    }
    if (ch === '\\') {
      escaped = true;
      continue;
    }
    if (ch === ',') {
      if (current.trim() !== '') {
        parts.push(current.trim());
      }
      current = '';
      continue;
    }
    current += ch;
  }
  if (escaped) {
    current += '\\';
  }
  if (current.trim() !== '') {
    parts.push(current.trim());
  }
  log.debug('Leaving splitDnRdns(). ' + parts.length + ' RDN(s).');
  return parts;
}

/**
 * The one attribute of an RDN, or null when the RDN is multi-valued or has
 * no equals sign.
 *
 * @param rdn - one RDN
 * @returns `{ type, value }`, still escaped, or null
 */
function rdnAva(rdn) {
  log.debug('Entering rdnAva().');
  let escaped = false;
  for (let i = 0; i < rdn.length; i++) {
    const ch = rdn.charAt(i);
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === '\\') {
      escaped = true;
      continue;
    }
    if (ch === '+') {
      log.debug('Leaving rdnAva(). Multi-valued.');
      return null;
    }
    if (ch === '=') {
      log.debug('Leaving rdnAva().');
      return { type: rdn.slice(0, i).trim(),
               value: rdn.slice(i + 1).trim() };
    }
  }
  log.debug('Leaving rdnAva(). No equals.');
  return null;
}

/**
 * The RDN sequence of a person's TLS client certificate, modeled on the
 * directory entry: CN and UID, then the entry's RDNs after its leaf, then
 * the organisation and country.
 *
 * @param username - the person's username, which is the CN and the UID
 * @param entryDn - the entry's DN, leaf first
 * @param organisation - the leaf's organisation; empty adds none
 * @param country - the leaf's country; empty adds none
 * @returns the `{ name, value }` sequence `certify()` takes as `subject`
 */
function personDirectorySubject(username, entryDn, organisation, country) {
  log.debug('Entering personDirectorySubject().');
  const subject = [
    { name: 'CN', value: String(username) },
    { name: 'UID', value: String(username) }
  ];
  const rdns = splitDnRdns(entryDn);
  for (let i = 1; i < rdns.length; i++) {
    const ava = rdnAva(rdns[i]);
    if (!ava) {
      continue;
    }
    const name = DIRECTORY_DN_NAMES[String(ava.type).toLowerCase()];
    if (!name || name === 'CN' || name === 'UID') {
      continue;
    }
    const value = unescapeRdnValue(ava.value);
    if (value === '' || value.indexOf('\n') >= 0 ||
        value.indexOf('\r') >= 0) {
      continue;
    }
    subject.push({ name: name, value: value });
  }
  const org = String(organisation || '');
  const land = String(country || '');
  if (org !== '' && org.indexOf('\n') < 0 && org.indexOf('\r') < 0) {
    subject.push({ name: 'O', value: org });
  }
  if (land !== '' && land.indexOf('\n') < 0 && land.indexOf('\r') < 0) {
    subject.push({ name: 'C', value: land });
  }
  log.debug('Leaving personDirectorySubject(). ' + subject.length +
            ' RDN(s).');
  return subject;
}

/**
 * The subject a person's TLS client certificate would be issued with, once
 * this realm has a hierarchy to take the organisation and country from.
 * Null when it has none: there is nothing to name the certificate after.
 *
 * @param realmId - the realm; the ambient realm when absent
 * @param username - the person's username
 * @param entryDn - the entry's DN
 * @returns the RDN sequence, or null
 */
function plannedPersonSubject(realmId, username, entryDn) {
  log.debug('Entering plannedPersonSubject().');
  const scope = scopeOf(realmId);
  if (!pki.hasChain(scope)) {
    log.debug('Leaving plannedPersonSubject(). No chain.');
    return null;
  }
  const facts = pki.leafNameFacts(scope);
  const subject = personDirectorySubject(username, entryDn,
    facts.organisation, facts.country);
  log.debug('Leaving plannedPersonSubject().');
  return subject;
}

/**
 * Says why a subject cannot go on this holder's certificate, or ''.
 *
 * The first RDN is the holder's own CN — `identityOf()` requires it to
 * equal the `urn:sts:person:` name — and every attribute is one
 * `buildDn()` can encode, with a value and no newline.
 * @param username - the holder
 * @param subject - the RDN sequence
 * @returns the sentence, or ''
 */
function subjectProblemOf(username, subject) {
  log.debug('Entering subjectProblemOf().');
  if (!Array.isArray(subject) || subject.length === 0) {
    log.debug('Leaving subjectProblemOf(). Empty.');
    return 'A TLS client certificate\'s subject names the person.';
  }
  const first = subject[0] || {};
  if (String(first.name) !== 'CN' ||
      String(first.value) !== String(username)) {
    log.debug('Leaving subjectProblemOf(). CN.');
    return 'A TLS client certificate\'s subject starts with the person\'s ' +
           'common name.';
  }
  for (let i = 0; i < subject.length; i++) {
    const one = subject[i] || {};
    const name = String(one.name || '');
    const value = one.value == null ? '' : String(one.value);
    if (!crypto.X509_DN_ATTRS[name] || value === '' ||
        value.indexOf('\n') >= 0 || value.indexOf('\r') >= 0) {
      log.debug('Leaving subjectProblemOf(). Attribute.');
      return 'A TLS client certificate\'s subject uses only the attribute ' +
             'types this service encodes, each with a value.';
    }
  }
  log.debug('Leaving subjectProblemOf().');
  return '';
}

// ---------------------------------------------------------------------------
// ISSUE ONE.
//
// **THE CALLER HAS ALREADY DECIDED WHO.** `username` is the signed-in person's
// — `/portal/signing-key` reads it from the session and has no parameter for
// it — and this function has no opinion about sessions. What it does decide:
// the key algorithm is one a browser presents, the cap is not reached, and the
// realm's `tls-client` Issuing CA exists (built, or topped up under the
// existing Intermediate by `ensureScope()`, which never rebuilds a branch that
// only lacks this use case).
//
// **`certify()` AND NOT `issueUnder()`**, for `issueTlsServerKeyPair()`'s
// reason: a certificate a person keeps for a year names its issuer's CRL and
// OCSP responder, and a responder with no record of the serial answers
// `unknown` about a certificate that sends a relying party there to ask.
// ---------------------------------------------------------------------------
/**
 * Issues a TLS client certificate carrying clientAuth to a person or an
 * application, from the realm's `tls-client` Issuing CA — or, with
 * `purpose: 'message-signing'` (#521), a digitalSignature-only certificate
 * from the realm's `message-signing` Issuing CA.
 *
 * The caller has already decided who. The private key is handed back once
 * and not kept; expired records of the holder are forgotten first, and a
 * person's issue raises a CAEP credential-change event.
 * @param realmId - the realm; the ambient realm when absent
 * @param spec - `kind` ('person' or 'application'), `username` or
 *   `application`, `keyAlg`, `label`, `email` (a person's, for an
 *   rfc822Name), `days`, `purpose` ('tls-client' by default),
 *   `directorySubject` with `entryDn` (a person's TLS client certificate,
 *   rebuilt here from the entry), or `subject` (an RDN sequence whose first
 *   RDN is the holder's CN), and `initiatingEntity` and `via` for the
 *   credential-change signal
 * @returns `{ ok: true, issued }` with the certificate, chain and key pair,
 *   or `{ ok: false, errors }` marked with its code
 */
async function issue(realmId, spec) {
  log.debug("Entering issue().");
  const s = spec || {};
  const scope = scopeOf(realmId);
  const purposeId = purposeOf(s.purpose);
  const kind = kindOf(s.kind);
  const username = String((kind === 'application' ? s.application
                                                   : s.username) || '');
  if (!purposeId || !kind || !username) {
    log.debug("Leaving issue(). Refused before the lock.");
    return issueHeld(realmId, spec);
  }
  const lock = await holderLock(scope, purposeId, kind, username);
  if (!lock.ok) {
    log.debug("Leaving issue(). The holder's lock was not taken.");
    return lock.refusal;
  }
  try {
    const out = await issueHeld(realmId, spec, lock);
    log.debug("Leaving issue().");
    return out;
  } finally {
    await releaseHolderLock(lock);
  }
}

// THE ISSUANCE ITSELF, under the holder's lock (`issue()`, above).
async function issueHeld(realmId, spec, lock) {
  log.debug("Entering issueHeld().");
  const scope = scopeOf(realmId);
  const s = spec || {};
  // WHAT FOR (#521): a TLS client certificate, as always, or a
  // message-signing certificate; see PURPOSES.
  const purposeId = purposeOf(s.purpose);
  if (!purposeId) {
    log.debug("Leaving issueHeld(). Unknown purpose.");
    return errorCodes.mark({ ok: false,
             errors: ['A certificate is issued here for TLS client ' +
                      'authentication (tls-client) or for signing ' +
                      'requests (message-signing).'] }, 'STS-PKI-0168');
  }
  const purpose = PURPOSES[purposeId];
  const useCase = purpose.useCase;
  // WHO. A person by `username` (what every caller before 2026-09-13 passes),
  // or an application by `application` with `kind: 'application'` — the
  // application's identifier in the registry, which is what the
  // urn:sts:application: name carries and what RFC 8705's implicit mapping at
  // the token endpoint resolves back to the entry.
  const kind = kindOf(s.kind);
  if (!kind) {
    log.debug("Leaving issueHeld(). Unknown kind of holder.");
    return errorCodes.mark({ ok: false,
             errors: ['A TLS client certificate is issued to a person or to ' +
                      'an application.'] }, 'STS-PKI-0168');
  }
  const username = String((kind === 'application' ? s.application
                                                   : s.username) || '');
  if (!username) {
    log.debug("Leaving issueHeld(). No holder.");
    return errorCodes.mark({ ok: false,
             errors: ['A TLS client certificate is issued TO somebody.'] },
                           'STS-PKI-0168');
  }
  if (username.length > 256 || /[ -]/.test(username)) {
    log.debug("Leaving issueHeld(). Holder name refused.");
    return errorCodes.mark({ ok: false,
             errors: ['The holder is named by a printable identifier of at ' +
                      'most 256 characters.'] }, 'STS-PKI-0168');
  }
  // AN UNNAMED SIZE IS THE SMALLEST THE REALM ADMITS, A NAMED ONE UNDER ITS
  // FLOOR IS REFUSED (#2595, `keyAlgFloorProblem()` above): the console's
  // and the portal's default asked for RSA-2048 whatever the realm required.
  const keyAlgId = String(s.keyAlg || defaultKeyAlgFor(scope, purposeId));
  const keyDesc = crypto.certificateKeyAlgorithm(keyAlgId);
  if (!keyDesc || purpose.keyAlgs.indexOf(keyAlgId) < 0) {
    log.debug("Leaving issueHeld(). Key algorithm refused.");
    return errorCodes.mark({ ok: false,
             errors: ['"' + keyAlgId + '" is not a key algorithm a ' +
                      purpose.noun + ' is issued with here. It may be ' +
                      purpose.keyAlgs.join(', ') + '.'] }, 'STS-PKI-0169');
  }
  const floorProblem = keyAlgFloorProblem(scope, purposeId, keyAlgId);
  if (floorProblem) {
    log.debug("Leaving issueHeld(). Under the realm's RSA floor.");
    return errorCodes.mark({ ok: false, errors: [floorProblem] },
                           'STS-PKI-0329');
  }
  const labelSaid = labelProblem(s.label);
  if (labelSaid) {
    log.debug("Leaving issueHeld(). Label refused.");
    return errorCodes.mark({ ok: false, errors: [labelSaid] }, 'STS-PKI-0169');
  }
  // THE CAP COUNTS EVERY UNEXPIRED CERTIFICATE, REVOKED ONES INCLUDED
  // (ASVS 5.0.0 5.2.4, rcbj's decision on #2373). Until then it counted what
  // still worked, so revoking one made room — and the revoked record stayed
  // in the register until it expired, so revoke-and-issue-again grew what a
  // holder held past the cap. Read from the holder index (above), not a walk.
  settleCrashedIssuance(scope, purposeId, kind, username);
  // EXPIRED CERTIFICATES OF THIS HOLDER'S ARE FORGOTTEN BEFORE ONE IS ADDED
  // — from the holder's own rows, never a walk of the register (#2373's
  // follow-up; `prunedRow()` says why and what).
  pruneHolder(scope, purposeId, kind, username);
  const heldNow = heldSerials(scope, purposeId, kind, username);
  if (!heldNow) {
    log.debug("Leaving issueHeld(). The holder index is being filled.");
    return errorCodes.mark({ ok: false, status: HttpStatus.SERVICE_UNAVAILABLE,
             errorCode: 'STS-PKI-0324',
             errors: ['What this ' + kind + ' holds is being counted for ' +
                      'the first time in this realm, so no ' + purpose.noun +
                      ' was issued. Try again in a minute.'] },
                           'STS-PKI-0324');
  }
  // WHAT THIS ONE REPLACES (the header): named serials, each a valid
  // certificate of this holder's and purpose's, or nothing is made. Read
  // from the holder's own rows and the authority's list for each named
  // serial, never from a listing (#2373's follow-up).
  const replaceSerials = [];
  const replaceSlots = {};
  const asked = Array.isArray(s.replaces) ? s.replaces : [];
  if (asked.length) {
    const mine = heldSlotsOf(scope, purposeId, kind, username);
    for (let i = 0; i < asked.length; i++) {
      let normal = '';
      try {
        normal = revocation().normalSerial(String(asked[i] || ''));
      } catch (e) {
        log.debug("Caught in issueHeld(): " + ((e && e.message) || e));
        normal = '';
      }
      let revoked = null;
      if (normal && mine[normal]) {
        try {
          revoked = revocation().isRevoked(scope, useCase,
                                           mine[normal].serialHex);
        } catch (e) {
          log.debug("Caught in issueHeld(): " + ((e && e.message) || e));
          revoked = null;
        }
      }
      if (!normal || !mine[normal] || revoked) {
        log.debug("Leaving issueHeld(). A replaced serial is not theirs.");
        return errorCodes.mark({ ok: false,
                 errors: ['"' + String(asked[i]).slice(0, 80) + '" is not ' +
                          'a valid ' + purpose.noun + ' of this ' + kind +
                          '\'s, so it cannot be replaced. Nothing was ' +
                          'issued.'] }, 'STS-PKI-0320');
      }
      if (replaceSerials.indexOf(mine[normal].serialHex) < 0) {
        replaceSerials.push(mine[normal].serialHex);
        replaceSlots[mine[normal].serialHex] = mine[normal].slot;
      }
    }
  }
  const held = Object.keys(heldNow).filter(function (serial) {
    return replaceSerials.indexOf(serial) < 0;
  }).length;
  if (held >= maxPerHolder(kind, purposeId)) {
    log.debug("Leaving issueHeld(). The cap is reached.");
    const until = ' A revoked certificate counts until it expires.';
    return errorCodes.mark({ ok: false,
             errors: [kind === 'application'
               ? 'The application "' + username + '" already holds ' +
                 held + ' ' + purpose.noun + '(s) that have not expired, ' +
                 'which is ' + purpose.settings.application + '.' + until
               : purposeId === 'tls-client'
               ? 'You already hold ' + held + ' TLS client ' +
                 'certificate(s) that have not expired, which is the ' +
                 'most this service issues to one person.' + until
               : 'The person "' + username + '" already holds ' +
                 held + ' ' + purpose.noun + '(s) that have not expired, ' +
                 'which is ' + purpose.settings.person + '.' + until] },
                           purpose.capCodes[kind]);
  }
  const branch = await pki.ensureScope(scope);
  if (!branch || !branch.ok) {
    log.debug("Leaving issueHeld(). No branch.");
    return branch || errorCodes.mark({ ok: false,
             errors: ['This realm has no certificate authority.'] },
                                     'STS-PKI-0009');
  }

  // A DIRECTORY SUBJECT is rebuilt here, after the branch exists, from the
  // entry's DN and the same organisation and country `certify()` would have
  // written. A subject posted beside that flag is ignored: the entry is the
  // source. A subject posted WITHOUT the flag is checked — the first RDN is
  // the holder's CN, and every attribute is one this service encodes — and
  // then used. The portal sets neither, and keeps CN, O and C.
  let subject = null;
  if (s.directorySubject) {
    if (kind !== 'person' || purposeId !== 'tls-client') {
      log.debug("Leaving issueHeld(). A directory subject is a person's TLS " +
                "client certificate.");
      return errorCodes.mark({ ok: false,
               errors: ['A directory subject is issued only on a person\'s ' +
                        'TLS client certificate.'] }, 'STS-PKI-0168');
    }
    const facts = pki.leafNameFacts(scope);
    subject = personDirectorySubject(username, s.entryDn,
      facts.organisation, facts.country);
  } else if (Array.isArray(s.subject) && s.subject.length) {
    subject = s.subject;
  }
  if (subject) {
    const said = subjectProblemOf(username, subject);
    if (said) {
      log.debug("Leaving issueHeld(). Subject refused.");
      return errorCodes.mark({ ok: false, errors: [said] }, 'STS-PKI-0168');
    }
  }

  // EXPIRED RECORDS OF THIS HOLDER'S were forgotten above, from the rows —
  // RFC 5280 section 3.3 lets a list forget an expired certificate, and a
  // register that kept every certificate a person ever held would grow for
  // as long as they kept replacing laptops. A REVOKED one that has not
  // expired stays: its record is what lets this person's page say it was
  // revoked.

  const pair = await crypto.generateCertificateKeyPair(keyAlgId);
  // A SERVICE ACCOUNT'S LEAF SAYS SO (#1827): `urn:sts:sa:<name>`, decided
  // now from the entry; anybody else's is the kind's own prefix.
  const holderUri = holderUrn(scope, kind, username);
  const names = [{ kind: 'uri', value: holderUri }];
  const email = kind === 'person' ? String(s.email || '').trim() : '';
  if (email && /^[^\s@]+@[^\s@]+$/.test(email)) {
    // RFC 5280 section 4.2.1.6's rfc822Name. It is what several browsers and
    // most operating system certificate pickers show beside the common name,
    // and it is taken from the person's own directory entry rather than typed.
    names.push({ kind: 'email', value: email });
  }
  const slot = slotFor(username, kind);
  // A MESSAGE-SIGNING LEAF (#521) says one thing: `digitalSignature`, and no
  // extended key usage — WS-Security names none, and the authority that
  // issued it is what says what it is for (PURPOSES, above).
  const extensions = purposeId === 'tls-client'
    ? { extKeyUsage: { present: true, critical: false, usages: ['clientAuth'] },
        subjectAltName: { present: true, critical: false, names: names } }
    : { subjectAltName: { present: true, critical: false, names: names } };
  const certifySpec = {
    slot: slot,
    holderSubject: kind === 'person' && realms.get(scope)
      ? realms.run(realms.get(scope), function () {
        return require('./helpers').subjectForName(username);
      }) : '',
    label: String(s.label || '') ||
           (purposeId === 'tls-client' ? 'TLS client certificate'
                                       : 'Message-signing certificate'),
    commonName: username,
    keyAlg: keyAlgId,
    publicKeyPem: pair.publicPem,
    profile: purpose.profile,
    days: s.days,
    // keyEncipherment only where the key can do it — `issueTlsServerKeyPair()`
    // says why a KeyUsage naming a use the key cannot perform is refused by a
    // strict peer. A message-signing key signs and does nothing else.
    keyUsage: keyDesc.kind === 'rsa' && purposeId === 'tls-client'
      ? ['digitalSignature', 'keyEncipherment'] : ['digitalSignature'],
    extensions: extensions
  };
  if (subject) {
    certifySpec.subject = subject;
  }
  markPending(scope, purposeId, kind, username, Date.now(),
              certifySpec.slot);
  const made = await pki.certify(scope, useCase, certifySpec);
  if (!made.ok) {
    markPending(scope, purposeId, kind, username, 0);
    log.debug("Leaving issueHeld(). certify() refused.");
    return made;
  }
  if (lock && !holderLockModule.stillHeld(lock)) {
    // NO VALID CERTIFICATE NOBODY HOLDS: what this issuance made is revoked,
    // and owed until it is (#2373's follow-up): the job makes a revocation
    // that fails here.
    makeOwedRevocation(scope, oweRevocation(scope, {
      purposeId: purposeId, kind: kind, holder: username,
      serialHex: made.record.serialHex, subject: made.record.subject,
      quiet: true,
      note: 'issued to ' + username + ' after the holder\'s lock ran out' }));
    markPending(scope, purposeId, kind, username, 0);
    log.debug("Leaving issueHeld(). The holder's lock ran out.");
    return holderLockModule.lapsedRefusal(purpose.noun);
  }
  noteHeldCertificate(scope, purposeId, kind,
                      kind === 'person' && made.record.holderSubject
                        ? String(made.record.holderSubject)
                        : (kind === 'person' && certifySpec.holderSubject
                          ? String(certifySpec.holderSubject) : username),
                      made.record.serialHex, made.record.notAfter,
                      made.record.slot || certifySpec.slot);
  // THE REPLACED ONES ARE OWED FROM THE TURN THE NEW ONE IS NOTED (#2373's
  // follow-up): written down before the in-flight mark is cleared, so a
  // process that stops after the note leaves them for the job rather than
  // valid beside their successor.
  const owedReplaced = replaceSerials.map(function (serial) {
    return oweRevocation(scope, { purposeId: purposeId, kind: kind,
      holder: username, serialHex: serial, replaced: true,
      slot: replaceSlots[serial] || '',
      note: REPLACED_NOTE + made.record.serialHex });
  });
  markPending(scope, purposeId, kind, username, 0);
  // THE REPLACED ONES ARE REVOKED NOW, under the same lock, and leave the
  // index as each one lands; one whose revocation fails keeps counting and
  // stays owed.
  const replaced = [];
  const notReplaced = [];
  owedReplaced.forEach(function (owed) {
    if (makeOwedRevocation(scope, owed)) {
      replaced.push(owed.row.serialHex);
    } else {
      notReplaced.push(owed.row.serialHex);
    }
  });
  const root = pki.serviceRoot();
  log.info(useCase + ': a ' + keyDesc.label + ' ' + purpose.noun + ' was ' +
           'issued to the ' + kind + ' ' + username + ' in "' + scope +
           '", serial ' +
           made.record.serialHex + ', expires ' + made.record.notAfter +
           '. The private key was handed to the caller and is not kept.');
  // A person's certificate is one of their credentials (#145), and so —
  // since #221 P5 — is an application's (its RFC 8705 tls_client_auth
  // certificate), told under the application subject. A person issues their
  // own; an application's is issued by an administrator.
  // The portal's own issue stays a user acting through the portal. An
  // administrator's issue says so (`admin`, `/admin/users`); a caller that
  // names neither keeps the default for the kind of holder.
  const initiating = String(s.initiatingEntity ||
    (kind === 'application' ? 'admin' : 'user'));
  const via = String(s.via || (kind === 'application'
    ? '/admin/applications' : 'portal'));
  accountSignals().certificateChanged(Object.assign(
    kind === 'application' ? { application: username }
                           : { username: username },
    { initiatingEntity: initiating, via: via,
      pem: made.record.certificatePem, changeType: 'create',
      friendlyName: String(made.record.label || purpose.noun),
      reasonAdmin: 'A ' + purpose.noun + ' was issued to ' +
                   (kind === 'application' ? 'the application ' : '') +
                   username + '.',
      reasonUser: kind === 'application'
        ? 'A ' + purpose.noun + ' was issued to this application.'
        : 'You were issued a ' + purpose.noun + '.' }));
  // THE EXPIRY REMINDER'S INDEX (#2247): a person's TLS client certificate
  // is what certificate sign-in presents, and it is kept here, not on the
  // entry, so its row is filed here. Lazily: the module is built later.
  if (kind === 'person' && purposeId === 'tls-client') {
    noteCredentialExpiry('held', scope, username,
                         made.record.certificatePem);
  }
  log.debug("Leaving issueHeld().");
  return {
    ok: true,
    replaced: replaced,
    notReplaced: notReplaced,
    issued: {
      scope: scope,
      slot: slot,
      label: made.record.label,
      purpose: purposeId,
      kind: kind,
      username: username,
      // The name in the leaf, which is what RFC 8705's implicit mapping and
      // every other door reads (#1827).
      implicitName: holderUri,
      keyAlg: keyAlgId,
      keyDesc: keyDesc,
      serialHex: made.record.serialHex,
      subject: made.record.subject,
      notBefore: made.record.notBefore,
      notAfter: made.record.notAfter,
      thumbprint: made.record.thumbprint,
      certificatePem: made.record.certificatePem,
      chainPem: (made.record.chainPem || []).slice(),
      publicKeyPem: pair.publicPem,
      privateKeyPem: pair.privatePem,
      rootPem: root ? root.certificatePem : ''
    }
  };
}

// ---------------------------------------------------------------------------
// PACKAGE WHAT `issue()` HANDED BACK.
//
// Three files, all protected by the one password the person chose:
//
//   * `<name>.p12` — the key, the leaf and the chain above it (Issuing CA and
//     Intermediate; the Root is an anchor and is not shipped, which is what a
//     browser's certificate store expects). PBES2 with AES-256-CBC, PBKDF2 and
//     an HMAC-SHA-256 MAC, which is what the vendored exporter writes;
//   * `<name>-key.pem` — the same key as an ENCRYPTED PKCS#8 block, for curl
//     and openssl (`--key … --pass …`);
//   * `<name>-chain.pem` — the leaf then its issuers, public.
//
// **THE PASSWORD IS NEVER STORED, LOGGED OR AUDITED**, and it is not this
// service's credential for anything: it protects a file on somebody's disk.
// ---------------------------------------------------------------------------
/**
 * Checks the password chosen for the PKCS#12 and encrypted key files.
 *
 * @param password - the password
 * @param confirm - its confirmation; not compared when absent
 * @returns the sentence describing the problem, or an empty string
 */
function pkcs12PasswordProblem(password, confirm) {
  log.debug("Entering pkcs12PasswordProblem().");
  const text = String(password || '');
  if (text.length < PKCS12_PASSWORD_MIN || text.length > 256) {
    log.debug("Leaving pkcs12PasswordProblem(). Length.");
    return 'The file password is between ' + PKCS12_PASSWORD_MIN + ' and 256 ' +
      'characters. It protects the private key while the file is on your ' +
      'disk, and a browser asks for it once, when you import the file.';
  }
  if (confirm !== undefined && String(confirm) !== text) {
    log.debug("Leaving pkcs12PasswordProblem(). Mismatch.");
    return 'The two file passwords you typed are not the same.';
  }
  log.debug("Leaving pkcs12PasswordProblem().");
  return '';
}

function fileStem(issued) {
  log.debug("Entering fileStem().");
  const purpose = PURPOSES[purposeOf(issued.purpose) || 'tls-client'];
  const base = (String(issued.username) + (issued.label &&
    issued.label !== 'TLS client certificate' &&
    issued.label !== 'Message-signing certificate' ? '-' + issued.label : ''))
    .replace(/[^A-Za-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '');
  log.debug("Leaving fileStem().");
  return (base || 'client') + '-' + purpose.stem;
}

/**
 * Packages what `issue()` handed back as three files: a PKCS#12, an
 * encrypted PKCS#8 PEM key, and the PEM chain.
 *
 * The password is never stored, logged or audited.
 * @param issued - the `issued` object from `issue()`
 * @param password - the password protecting the key in both key files
 * @returns `{ pkcs12, key, chain }`, each with a file name and MIME type,
 *   the PKCS#12 as base64 and the two PEM files as text
 */
async function bundle(issued, password) {
  log.debug("Entering bundle().");
  const stem = fileStem(issued);
  const certs = [issued.certificatePem].concat(issued.chainPem || []);
  const friendly = String(issued.username) + ' (' + issued.label + ')';
  const p12 = await crypto.exportCertificateKeyPair({
    format: 'pkcs12', password: String(password),
    privatePem: issued.privateKeyPem, publicPem: issued.publicKeyPem,
    desc: issued.keyDesc, certs: certs, baseName: stem,
    friendlyName: friendly
  });
  const pem = await crypto.exportCertificateKeyPair({
    format: 'pem', password: String(password),
    privatePem: issued.privateKeyPem, publicPem: issued.publicKeyPem,
    desc: issued.keyDesc, certs: [], baseName: stem + '-key'
  });
  const p12File = p12.files[0];
  const pemFile = pem.files[0];
  log.debug("Leaving bundle().");
  return {
    pkcs12: { name: stem + '.p12', mime: 'application/x-pkcs12',
              base64: Buffer.from(p12File.data).toString('base64') },
    key: { name: stem + '-key.pem', mime: 'application/x-pem-file',
           text: typeof pemFile.data === 'string'
             ? pemFile.data : Buffer.from(pemFile.data).toString('utf8') },
    chain: { name: stem + '-chain.pem', mime: 'application/x-pem-file',
             text: certs.map(function (one) {
               return String(one).trim() + '\n';
             }).join('') }
  };
}

/**
 * The two files the PORTAL answers (#671): the private key as the issue
 * handed it over (unencrypted PKCS#8 PEM) and the certificate chain, leaf
 * first. No password, no PKCS#12 — rcbj's decision on #671, so the three
 * cards of `/portal/signing-key` answer the same pair. `bundle()` above is
 * still what the console's issue answers.
 *
 * @param issued - the `issued` object from `issue()`
 * @returns `{ key, chain }`, each with a file name, MIME type and PEM text
 */
function pemFiles(issued) {
  log.debug("Entering pemFiles().");
  const stem = fileStem(issued);
  const certs = [issued.certificatePem].concat(issued.chainPem || []);
  log.debug("Leaving pemFiles().");
  return {
    key: { name: stem + '-key.pem', mime: 'application/x-pem-file',
           text: String(issued.privateKeyPem).trim() + '\n' },
    chain: { name: stem + '-chain.pem', mime: 'application/x-pem-file',
             text: certs.map(function (one) {
               return String(one).trim() + '\n';
             }).join('') }
  };
}

// ---------------------------------------------------------------------------
// REVOKE ONE OF YOUR OWN.
//
// **THE SERIAL IS LOOKED UP AMONG THIS PERSON'S CERTIFICATES** and nowhere
// else, which is `credentials.removeKey()`'s rule: a serial belonging to
// somebody else matches nothing, so the route taking one from a form body
// cannot be used to revoke another person's certificate.
// ---------------------------------------------------------------------------
/**
 * Revokes one of the holder's own certificates, found by serial among that
 * holder's certificates only.
 *
 * A person's revocation raises CAEP (and, for `keyCompromise`, RISC)
 * events.
 * @param realmId - the realm; the ambient realm when absent
 * @param username - the holder's username or application identifier
 * @param serialHex - the certificate's serial number in hex
 * @param reasonId - one of `REVOCATION_REASONS`; `cessationOfOperation`
 *   otherwise
 * @param kind - 'person' or 'application'; a person when absent
 * @param purpose - 'tls-client' (the default) or 'message-signing' (#521)
 * @returns the revocation's outcome with the certificate and reason, or
 *   `{ ok: false, errors }` when the holder holds no such serial
 */
function revoke(realmId, username, serialHex, reasonId, kind, purpose,
                options) {
  log.debug("Entering revoke().");
  const scope = scopeOf(realmId);
  const holderKind = kindOf(kind) || 'person';
  const purposeId = purposeOf(purpose) || 'tls-client';
  const what = PURPOSES[purposeId];
  const reason = REVOCATION_REASONS.indexOf(String(reasonId)) >= 0
    ? String(reasonId) : 'cessationOfOperation';
  let normal;
  try {
    normal = revocation().normalSerial(serialHex);
  } catch (e) {
    log.debug("Caught in revoke(): " + ((e && e.message) || e));
    normal = String(serialHex || '').toLowerCase();
  }
  const mine = listFor(scope, username, holderKind, purposeId)
    .filter(function (one) {
      return revocation().normalSerial(one.serialHex) === normal;
    })[0];
  if (!mine) {
    log.debug("Leaving revoke(). Not one of theirs.");
    return errorCodes.mark({ ok: false,
             errors: [holderKind === 'application'
               ? 'The application "' + username + '" holds no ' + what.noun +
                 ' with that serial number.'
               : purposeId === 'tls-client'
               ? 'You hold no TLS client certificate with that serial ' +
                 'number.'
               : 'The person "' + username + '" holds no ' + what.noun +
                 ' with that serial number.'] },
                           what.notHeldCodes[holderKind]);
  }
  const out = revokeRecord(scope, username, holderKind, purposeId, mine,
                           reason, options);
  log.debug("Leaving revoke(). ok=" + !!out.ok);
  return out;
}

// One holder's certificate, already found, revoked and told: the half of
// `revoke()` a rotation's replaced certificate reaches by its slot, so no
// listing is read (#2373's follow-up).
function revokeRecord(scope, username, holderKind, purposeId, mine, reason,
                      options) {
  log.debug("Entering revokeRecord().");
  const what = PURPOSES[purposeId];
  const done = revocation().revoke(scope, what.useCase, {
    serialHex: mine.serialHex,
    reason: reason,
    subject: mine.subject,
    note: options && options.note ? String(options.note)
      : holderKind === 'application'
      ? 'revoked for the application ' + username + ' by an administrator'
      : purposeId === 'tls-client'
      ? 'revoked by ' + username + ' on the user portal'
      : 'revoked for ' + username + ' by an administrator'
  });
  // A person's revoke is theirs, on the portal; an application's (#221 P5)
  // is an administrator's, on /admin/applications.
  const whose = holderKind === 'application'
    ? { application: username, initiatingEntity: 'admin',
        via: '/admin/applications' }
    : purposeId === 'tls-client'
    ? { username: username, initiatingEntity: 'user', via: 'portal' }
    : { username: username, initiatingEntity: 'admin', via: '/admin/users' };
  const label = holderKind === 'application'
    ? 'the application ' + username : username;
  if (done.ok) {
    accountSignals().certificateChanged(Object.assign({}, whose, {
      pem: mine.certificatePem, x509Serial: mine.serialHex,
      changeType: 'revoke',
      friendlyName: String(mine.label || what.noun),
      reasonAdmin: 'A ' + what.noun + ' of ' + label + ' was ' +
                   'revoked (' + reason + ').',
      reasonUser: holderKind === 'application'
        ? 'A ' + what.noun + ' of this application was revoked.'
        : purposeId === 'tls-client'
        ? 'You revoked a TLS client certificate.'
        : 'A ' + what.noun + ' of yours was revoked.' }));
    // "SOMEBODY ELSE MAY HAVE THE KEY" (#231): RFC 5280's `keyCompromise` is
    // a compromise of the credential, which RISC 1.0 section 2.7 says as
    // `credential-compromise`, beside the CAEP revoke above.
    if (reason === 'keyCompromise') {
      accountSignals().credentialCompromised(Object.assign({}, whose, {
        credentialType: 'x509',
        reasonAdmin: 'A ' + what.noun + ' of ' + label + ' (serial ' +
                     mine.serialHex + ') was revoked because its key was ' +
                     'compromised.',
        reasonUser: holderKind === 'application'
          ? 'A ' + what.noun + ' of this application was revoked ' +
            'because somebody else may have its key.'
          : purposeId === 'tls-client'
          ? 'You revoked a TLS client certificate because somebody else ' +
            'may have its key.'
          : 'A ' + what.noun + ' of yours was revoked because somebody ' +
            'else may have its key.' }));
    }
  }
  if (done.ok && holderKind === 'person' && purposeId === 'tls-client') {
    noteCredentialExpiry('gone', scope, username, mine.certificatePem);
  }
  log.debug("Leaving revokeRecord(). ok=" + !!done.ok);
  return Object.assign({ certificate: mine, reason: reason }, done);
}

// ---------------------------------------------------------------------------
// A DELETED HOLDER'S CERTIFICATES ARE REVOKED AND DETACHED (2026-11-16).
//
// rcbj's rule of 2026-11-10 (#1612, #1613): a person or an application
// deleted and made again under the same name inherits NOTHING. The register
// this module keeps is the one record of a holder that lives OUTSIDE the
// entry and is found by NAME (the slot, `person:<name>:<random>`), so a
// namesake was listed every certificate the deleted holder had — seen on
// `/admin-api/users`' `mfa.tls.certificates` after a remote PEP's person was
// deleted and made again. The identity gate already refused such a
// certificate where its record carries the holder's subject
// (`currentHolderOf()`, `HOLDER_GONE`); the listing, the cap a namesake is
// counted against, and a record written before subjects were recorded did
// not.
//
// So the directory's ONE delete (`removePersonEntry()` for a person, SCIM's,
// LDAP's, `/admin-api/users/delete`'s; `noteApplicationRemoved()` for an
// application) calls this, and for every certificate the holder had:
//
//   * A STILL-VALID ONE IS REVOKED, `cessationOfOperation` — RFC 5280's
//     "no longer needed", which is what a holder that no longer exists is.
//     The serial goes on the authority's list and STAYS there: `revoked` is a
//     union no save loses, and the CRL and OCSP keep answering for it. An
//     expired or already revoked one is left as it is (the earlier entry wins,
//     `pki_revocation.js`).
//   * THE REGISTER'S RECORD IS DETACHED from the name (`pki.detachCertificate()`):
//     moved out of the slot into the issued register, keyed by the deleted
//     holder's `urn:uuid:` and never by a name, so nobody is listed it and a
//     rebuilt authority does not re-mint it. The serial and its history stay.
//   * THE CERTIFICATES ON THE ENTRY — a person's RFC 7523 and RFC 7522 key
//     pairs (`person_assertions.js`) and an enrolled ACME, EST or SCEP leaf
//     (`cert_enrollment.ts`) — went with the entry and are inherited by
//     nobody, but were still valid at their responders; they are revoked the
//     same way, read out of the attributes the entry had.
//
// A person's record is theirs by its subject where it carries one, so a
// renamed person's old-named slot is found and a namesake's own certificate
// under the same name is not touched; a record with no subject is matched by
// name. A RE-HOMING to another cell is not a delete and does not come here
// (`common/cell_rehome.ts`). Nothing here throws: a revocation or a detach
// that fails is logged under its code and the rest goes on.
// ---------------------------------------------------------------------------
/**
 * Revokes every still-valid certificate a deleted person or application had
 * and detaches this module's register records from its name.
 *
 * @param spec - `kind` ('person' or 'application'), `id` (the username or
 *   application identifier), `subject` (a person's `urn:uuid:` subject),
 *   `attributes` (the deleted entry's, names lower-cased), `realm` (the
 *   ambient realm when absent) and `door` (who deleted it, for the notes)
 * @returns `{ revoked, detached, failed }`, counts
 */
function forgetDeletedHolder(spec) {
  log.debug("Entering forgetDeletedHolder().");
  const s = spec || {};
  const kind = kindOf(s.kind) || 'person';
  const id = String(s.id || '');
  const subject = kind === 'person' ? String(s.subject || '') : '';
  const scope = scopeOf(s.realm);
  const door = String(s.door || 'a directory delete');
  const attributes = s.attributes || {};
  const out = { revoked: 0, detached: 0, failed: 0 };
  if (!id) {
    log.debug("Leaving forgetDeletedHolder(). Nobody named.");
    return out;
  }
  const now = Date.now();
  const label = (kind === 'application' ? 'the application ' : 'the person ') +
    '"' + id + '"';
  const revokeOne = function (caId, serialHex, certSubject, notAfter) {
    log.debug("Entering forgetDeletedHolder() revokeOne. " + caId);
    if (!caId || !serialHex ||
        (notAfter && new Date(notAfter).getTime() < now)) {
      log.debug("Leaving forgetDeletedHolder() revokeOne. Nothing to do.");
      return;
    }
    let done = null;
    try {
      done = revocation().revoke(scope, String(caId), {
        serialHex: String(serialHex),
        reason: 'cessationOfOperation',
        subject: String(certSubject || ''),
        note: 'revoked because ' + label + ' was deleted (' + door + ')'
      });
    } catch (e) {
      log.debug("Caught in forgetDeletedHolder(): " + ((e && e.message) || e));
      done = { ok: false, errors: [String((e && e.message) || e)] };
    }
    if (done && done.ok) {
      out.revoked += done.already ? 0 : 1;
      log.debug("Leaving forgetDeletedHolder() revokeOne. Revoked.");
      return;
    }
    out.failed += 1;
    log.error(errorCodes.tag('STS-PKI-0279') + 'pki: the certificate ' +
              serialHex + ' of ' + label + ', issued by the "' + caId +
              '" authority in "' + (scope || 'default') + '", was not ' +
              'revoked when its holder was deleted (' + door + '): ' +
              ((done && done.errors) || []).join(' ') + ' Revoke it on ' +
              '/admin/pki.');
    log.debug("Leaving forgetDeletedHolder() revokeOne. Failed.");
  };

  // THIS MODULE'S REGISTER: revoked, then detached from the name.
  SLOTTED_USE_CASES.forEach(function (useCase) {
    pki.certificatesFor(scope, useCase).filter(function (one) {
      const holder = slotHolder(one.slot);
      if (!holder || holder.kind !== kind) {
        return false;
      }
      return subject && one.holderSubject ? one.holderSubject === subject
                                          : holder.id === id;
    }).forEach(function (one) {
      revokeOne(useCase, one.serialHex, one.subject, one.notAfter);
      let moved = null;
      try {
        moved = pki.detachCertificate(scope, useCase, one.slot,
                                      { kind: kind, subject: subject });
      } catch (e) {
        log.debug("Caught in forgetDeletedHolder(): " +
                  ((e && e.message) || e));
        moved = { ok: false, errors: [String((e && e.message) || e)] };
      }
      if (moved && moved.ok) {
        out.detached += 1;
        return;
      }
      out.failed += 1;
      log.error(errorCodes.tag('STS-PKI-0280') + 'pki: the ' + useCase +
                ' certificate ' + one.serialHex + ' of ' + label + ' is ' +
                'still recorded under its name after the holder was ' +
                'deleted (' + door + '), so a holder made again under the ' +
                'name is listed it: ' +
                ((moved && moved.errors) || []).join(' '));
    });
  });

  forgetHolderRows(scope, kind, id, subject);

  // THE CERTIFICATES THE ENTRY HELD, out of the attributes it had.
  const valuesOf = function (name) {
    log.debug("Entering forgetDeletedHolder() valuesOf.");
    const held = attributes[String(name).toLowerCase()];
    log.debug("Leaving forgetDeletedHolder() valuesOf.");
    return Array.isArray(held) ? held : (held ? [held] : []);
  };
  const parsed = function (text) {
    log.debug("Entering forgetDeletedHolder() parsed.");
    let record = null;
    try {
      record = JSON.parse(String(text));
    } catch (e) {
      // A value that is not a record (a damaged one) names no certificate.
      log.debug("Caught in forgetDeletedHolder(): " + ((e && e.message) || e));
      record = null;
    }
    log.debug("Leaving forgetDeletedHolder() parsed.");
    return record && typeof record === 'object' ? record : null;
  };
  if (kind === 'person') {
    const pairs = require('./person_assertions').KEY_PAIR_ATTRIBUTES;
    Object.keys(pairs).forEach(function (purpose) {
      valuesOf(pairs[purpose].keys).forEach(function (text) {
        const record = parsed(text);
        if (record && !record.withdrawnAt) {
          revokeOne(record.caId, record.serialHex, record.subject,
                    record.notAfter);
        }
      });
    });
  }
  const enrolled = require('./cert_enrollment').ATTRIBUTES[kind];
  valuesOf(enrolled ? enrolled.certificate : '').forEach(function (text) {
    const record = parsed(text);
    if (record && !record.revoked &&
        ENROLLMENT_FAMILIES.indexOf(String(record.family)) >= 0) {
      revokeOne(record.family, record.serialHex, record.subject,
                record.notAfter);
    }
  });

  if (out.revoked || out.detached || out.failed) {
    log.info('pki: ' + label + ' was deleted (' + door + '): ' + out.revoked +
             ' certificate(s) revoked (cessationOfOperation), ' +
             out.detached + ' detached from the name' +
             (out.failed ? ', ' + out.failed + ' failed' : '') + '.');
  }
  log.debug("Leaving forgetDeletedHolder().");
  return out;
}

// ---------------------------------------------------------------------------
// THE ANCHOR THE CLIENT TRUSTSTORE ADDS, or '' when it adds none.
//
// Read per call, so a Root rebuilt on /admin/pki is what the next
// `applyAnchors()` hands OpenSSL — `tls_server.js` re-applies its context when
// the listener is re-certified under the new Root, which is exactly the moment
// this answer changes.
// ---------------------------------------------------------------------------
/**
 * Answers the anchor the client truststore adds: the service Root, read on
 * each call.
 *
 * @returns the Root's PEM, or an empty string when
 *   `tls.trustIssuedClientCertificates` is off or there is no Root
 */
function trustAnchorPem(trust) {
  log.debug("Entering trustAnchorPem().");
  // `trust` is a listener's own answer (#429, its
  // listener<Id>.trustIssuedClientCertificates); undefined is the service's.
  if (trust === false || (trust === undefined &&
      config.value('tls.trustIssuedClientCertificates') === false)) {
    log.debug("Leaving trustAnchorPem(). Off.");
    return '';
  }
  let root = null;
  try {
    root = pki.serviceRoot();
  } catch (e) {
    // A process with no hierarchy — `npm test`, a supplied certificate with
    // no PKI started. Nothing to trust.
    log.debug("Caught in trustAnchorPem(): " + ((e && e.message) || e));
    root = null;
  }
  log.debug("Leaving trustAnchorPem().");
  return (root && root.certificatePem) || '';
}

// ---------------------------------------------------------------------------
// THE ISSUERS BENEATH THAT ROOT, NAMED TO EVERY CLIENT (#2292).
//
// node builds a listener's CertificateRequest `certificate_authorities` from
// the subjects of its `ca` list, so with the Root alone a client is told
// "a certificate under iya-sts Root CA". A client holding only its leaf has
// to build the path to that name itself, and Firefox (NSS's
// `FilterPotentialClientCertificatesByCANames`) drops a smart card's
// certificate when it cannot, sending none: found with a YubiKey whose
// piv-auth leaf came from a realm's EST Issuing CA. A client matches a
// name against the leaf's ISSUER too, so naming every realm's Intermediate
// and the Issuing CAs that issue client certificates makes the leaf
// acceptable with no path built.
//
// IT TRUSTS NOTHING THE ROOT DID NOT ALREADY. Each is a CA this service's
// own Root signed, already trusted through it. OpenSSL, without
// X509_V_FLAG_PARTIAL_CHAIN (node never sets it), ends a path only at a
// SELF-SIGNED trusted certificate, so an Intermediate in `ca` is an issuer
// it may use, never an anchor: a leaf still verifies only through the Root,
// and a branch the Root no longer signs verifies nothing. Revocation of a
// leaf is `revocation_status.js`'s, as before; what an identity is stays
// `identityOf()`'s. The list follows the same switch as the Root.
// ---------------------------------------------------------------------------
const CLIENT_ISSUER_USE_CASES = ['tls-client', 'est', 'acme', 'scep',
                                 'spiffe'];

/**
 * Answers the CA certificates beneath the service Root that the client
 * truststore names: every built realm's Intermediate and its Issuing CAs
 * for client certificates, read on each call.
 *
 * @param trust - a listener's own trustIssuedClientCertificates, or
 *   undefined for the service's
 * @returns PEMs, without the Root; empty when the switch is off or there is
 *   no hierarchy
 */
function issuerPems(trust) {
  log.debug("Entering issuerPems().");
  if (!trustAnchorPem(trust)) {
    log.debug("Leaving issuerPems(). No Root.");
    return [];
  }
  const out = [];
  const seen = new Set();
  const add = function (tier) {
    const pem = tier && tier.certificatePem;
    if (pem && !seen.has(pem)) {
      seen.add(pem);
      out.push(pem);
    }
  };
  realms.list().forEach(function (realm) {
    let row = null;
    try {
      row = pki.rawRowFor(realm.id);
    } catch (e) {
      // A realm whose branch is not readable here names nothing.
      log.debug("Caught in issuerPems(): " + ((e && e.message) || e));
      row = null;
    }
    if (!row || !row.intermediate) {
      return;
    }
    add(row.intermediate);
    CLIENT_ISSUER_USE_CASES.forEach(function (useCase) {
      add((row.issuing || {})[useCase]);
    });
  });
  log.debug("Leaving issuerPems(). " + out.length);
  return out;
}

// ---------------------------------------------------------------------------
// RECOGNISE.
//
// `input` is `revocation_status.fromSocket()`'s shape — `{ leaf, chain,
// verified }` — which is what makes one function serve a real socket on the
// main port and a request worker's shim for a dispatched request.
//
// The walk is memoised by the leaf's digest AND by which authorities are held:
// a replaced Issuing CA is a different authority, and a memo that outlived it
// would recognise a certificate its successor never issued.
// ---------------------------------------------------------------------------
const memo = new Map();
const MEMO_ENTRIES = CommonProperties.MEMO_ENTRIES;

// Described to `/admin/caches` (#74, rule 3ap). A row is the leaf's digest
// and what it was mapped to — the identity's kind and name, never the
// certificate.
const memoCount = cacheRegistry.register({
  name: 'tls.client-certificate-identities',
  title: 'Client certificate identities',
  description: 'What a verified TLS client certificate was mapped to — a ' +
    'person or application in a realm, or a refusal — keyed by the leaf\'s ' +
    'digest and the authorities held when it was walked.',
  owner: 'common/tls_client_certificates.js',
  scope: 'process',
  maxEntries: function () {
    return MEMO_ENTRIES;
  },
  bound: 'Enforced: 256 answers; when full the whole memo is emptied and ' +
    'rebuilt as it is used.',
  lifetime: function () {
    return 'No expiry: a replaced Issuing CA changes the key. When full the ' +
      'whole memo is emptied at once.';
  },
  entries: function () {
    const out = [];
    memo.forEach(function (answer, key) {
      out.push({
        realm: answer && answer.realm ? answer.realm : null,
        key: key.slice(0, 16) + '… → ' + (answer && answer.accepted
          ? String(answer.kind) + ' ' + String(answer.username)
          : 'not accepted'),
        validUntil: null,
        basis: 'content-keyed'
      });
    });
    return out;
  }
});

function subjectCnOf(x509) {
  log.debug("Entering subjectCnOf().");
  const found = /(?:^|\n)CN=([^\n]*)/
    .exec(String((x509 && x509.subject) || ''));
  log.debug("Leaving subjectCnOf().");
  return found ? found[1] : '';
}

// ---------------------------------------------------------------------------
// WHO HOLDS AN ACCEPTED PERSON'S CERTIFICATE NOW (2026-09-14).
//
// A certificate names a person as they were CALLED when it was issued — the
// CN, the `urn:sts:person:` SAN and the register's slot all carry that name.
// A rename leaves the certificate naming nobody, and a name deleted and
// re-created would hand it to a different person: the account-recycling hole
// a stable subject exists to close. So where the issuing record carries the
// holder's `urn:uuid:` subject, the directory says who that is today, and a
// subject naming nobody refuses the certificate. A record written before the
// subject was recorded is answered by its name, as before.
//
// Asked per call and never memoised, because the answer is the directory's.
// ---------------------------------------------------------------------------
function currentHolderOf(answer) {
  log.debug("Entering currentHolderOf().");
  if (!answer || !answer.accepted || answer.kind !== 'person' ||
      !answer.authority) {
    log.debug("Leaving currentHolderOf(). Nothing to resolve.");
    return answer;
  }
  let normal = function (serial) {
    return String(serial || '').toLowerCase().replace(/^0+/, '');
  };
  try {
    normal = revocation().normalSerial;
  } catch (e) {
    log.debug("Caught in currentHolderOf(): " + ((e && e.message) || e));
  }
  const serial = normal(answer.serialHex);
  const ca = String(answer.authority.ca);
  // A slotted certificate whose holder was deleted is no longer in its slot:
  // `forgetDeletedHolder()` moved it to the issued register (2026-11-16), and
  // it is looked for there too, so the move does not turn it into a
  // certificate with no subject recorded, answered by the name it carries.
  const records = SLOTTED_USE_CASES.indexOf(ca) >= 0
    ? pki.certificatesFor(answer.realm, ca)
      .concat(pki.issuedKeyPairsFor(answer.realm, ca))
    : pki.issuedKeyPairsFor(answer.realm, ca);
  const record = records.filter(function (one) {
    return one && normal(one.serialHex) === serial;
  })[0];
  const detached = !!record &&
    /^deleted-/.test(String(record.subjectKind || ''));
  const subject = record && record.holderSubject;
  if (detached && !subject) {
    log.debug("Leaving currentHolderOf(). Detached from a deleted holder.");
    return { issuedHere: true, accepted: false, error: 'HOLDER_GONE',
             why: 'the certificate was issued to the person "' +
                  answer.username + '", who was deleted; a person created ' +
                  'since under that name is somebody else',
             authority: answer.authority, serialHex: answer.serialHex };
  }
  if (!subject) {
    log.debug("Leaving currentHolderOf(). No subject recorded.");
    return answer;
  }
  const realm = realms.get(answer.realm);
  const named = realm ? realms.run(realm, function () {
    return require('./helpers').nameForSubject(subject);
  }) : '';
  if (!named) {
    log.debug("Leaving currentHolderOf(). The holder is gone.");
    return { issuedHere: true, accepted: false, error: 'HOLDER_GONE',
             why: 'the certificate was issued to the person "' +
                  answer.username + '", whose directory entry is gone; a ' +
                  'person created since under that name is somebody else',
             authority: answer.authority, serialHex: answer.serialHex };
  }
  log.debug("Leaving currentHolderOf(). " + named);
  return named === answer.username ? answer
    : Object.assign({}, answer, { username: named,
                                  certifiedName: answer.username });
}

// ---------------------------------------------------------------------------
// `urn:sts:sa:` IS A CLAIM THE DIRECTORY HAS TO BEAR OUT (#1827).
//
// This realm's authorities write `urn:sts:sa:<name>` only for an entry that
// IS a service account when the leaf is issued (`holderUrn()`), and an entry
// never stops being one (rcbj, 2026-11-15: "once a service account, always
// one", `service_accounts.ts`). So a leaf saying `urn:sts:sa:` of somebody
// who is not one — an entry deleted and a person made at the same name, or a
// leaf this service did not build — is refused here, for every door that
// asks this gate: `NOT_A_SERVICE_ACCOUNT`, marked STS-TLS-0063 on the answer
// and logged under it. Each door refuses it as it refuses any certificate
// that is not an identity, under its own code.
//
// **WS-TRUST ASKS WITHOUT IT** (rcbj, 2026-11-16: "any user with valid
// credentials should be able to authenticate through WS-Trust"): it passes
// `anyHolderForm`, and a valid leaf naming an existing entry authenticates
// that entry whichever spelling names it. Every other door keeps the check
// (rcbj approved the one gate code).
//
// The other way round is NOT refused: `urn:sts:person:` naming a service
// account is a leaf issued before the entry became one (or before #1827),
// and rcbj's 1.0.0 rule is that it keeps working wherever it worked.
//
// Asked per call and never memoised, in the realm the leaf was issued in,
// for `currentHolderOf()`'s reason, and AFTER it: the name asked about is the
// holder's current one.
// ---------------------------------------------------------------------------
/**
 * Refuses an accepted identity whose leaf names a service account the
 * directory does not hold as one.
 *
 * @param answer - `currentHolderOf()`'s answer
 * @returns the answer, or a refusal with `error` 'NOT_A_SERVICE_ACCOUNT'
 */
function serviceAccountChecked(answer) {
  log.debug("Entering serviceAccountChecked().");
  if (!answer || !answer.accepted || answer.kind !== 'person' ||
      answer.holderForm !== 'sa') {
    log.debug("Leaving serviceAccountChecked(). Nothing to check.");
    return answer;
  }
  if (isServiceAccountIn(answer.realm, answer.username)) {
    log.debug("Leaving serviceAccountChecked(). A service account.");
    return answer;
  }
  const why = 'the certificate names "' + answer.username + '" as a ' +
              'service account (' + SubjectUrn.forPerson(answer.username,
                                                          true) +
              '), and in the "' + answer.realm + '" realm that entry is ' +
              'not one';
  log.warn(errorCodes.tag('STS-TLS-0063') + 'tls_client_certificates: ' +
           'refused serial ' + String(answer.serialHex || '') + ': ' + why +
           '.');
  log.debug("Leaving serviceAccountChecked(). Not a service account.");
  return errorCodes.mark({ issuedHere: true, accepted: false,
                           error: 'NOT_A_SERVICE_ACCOUNT', why: why,
                           authority: answer.authority,
                           serialHex: answer.serialHex }, 'STS-TLS-0063');
}

// ---------------------------------------------------------------------------
// STORED: A CERTIFICATE FROM AN OUTSIDE AUTHORITY IS THE ENTRY IT IS STORED ON
// (#1061, rcbj 2026-10-27).
//
// rcbj's rule, whole: an outside certificate authenticates only if it
// verifies against the Client Truststores, passes the revocation check, and is
// byte for byte (the SHA-256 of its DER) a leaf stored in `userCertificate`
// (RFC 4523) on EXACTLY ONE existing entry in the request's realm. Never by
// its common name or subject; never by creating or seeding an entry; a
// certificate stored on two entries is refused; a renewed certificate is a
// different DER and has to be stored again.
//
// The first two are the door's (the handshake and `req.certificateRevocation`
// — every door already asks both before it reaches this module). The third is
// this function, the ONE mapping every door asks, through certificate
// enrollment's directory slot (`certificateHolders()`, filled by
// `ldap/ldap_server.js`), which looks the digest up in an index and never walks
// the people.
//
// ASKED PER CALL AND NEVER MEMOISED, for `currentHolderOf()`'s reason: the
// answer is the directory's, and an entry the certificate was taken off a
// second ago is not its holder now. And ONLY WHEN A DOOR ASKS
// (`{ stored: true }`): RFC 8705's token endpoint, GNAP's key proof and the
// other doors that read a certificate as a KEY rather than as a person keep
// their own registered metadata (rcbj on #1061), so they neither pay for the
// lookup nor see its answer.
//
// The answer, `issuedHere: false` and `outside: true` throughout:
//   * accepted — `kind` ('person' or 'application'), `username` (the
//     person's name or the application's identifier), `dn`, `realm`,
//     `stored: true`, `fingerprint` (the SHA-256, hex);
//   * refused  — `error` 'NOT_STORED' (on no entry, or only on an entry that
//     is neither a person nor an application) or 'STORED_TWICE' (on more than
//     one), with `why`.
// ---------------------------------------------------------------------------
//
// **A CERTIFICATE SIGN-IN PROFILE COVERS IT FIRST (#2012).** Where one of the
// realm's `certSignIn.profiles` names a CA in the certificate's validated
// path, `certificate_binding.identityOf()` answers — the profile's checks,
// then every binding method it enables — and the two mappings below are not
// asked: a profile is what the realm said about that authority. No profile
// covering it, the answer is the one this function always gave, with one
// change: a certificate stored on one person whose card UUID another person
// holds names two accounts and is refused as STORED_TWICE (#2012), where it
// signed in the first.
function storedIdentityOf(leafBytes, realmId, chain) {
  log.debug("Entering storedIdentityOf().");
  const fingerprint = crypto.digest('sha256', leafBytes, 'hex');
  const realmIdNow = realmId ? String(realmId) : realms.currentId();
  const realm = realms.get(realmIdNow);
  const above = chainDersOf(chain);
  let profiled = null;
  try {
    const askProfile = function () {
      return require('./certificate_binding').identityOf(leafBytes, above,
                                                         realmIdNow);
    };
    profiled = realm ? realms.run(realm, askProfile) : askProfile();
  } catch (e) {
    log.debug("Caught in storedIdentityOf(): " + ((e && e.message) || e));
    profiled = null;
  }
  if (profiled) {
    log.debug("Leaving storedIdentityOf(). A certificate sign-in profile, " +
              (profiled.accepted ? 'bound.' : 'not bound.'));
    return Object.assign({ issuedHere: false, outside: true, accepted: false,
                           realm: realmIdNow, fingerprint: fingerprint },
                         profiled);
  }
  let holders = null;
  try {
    const ask = function () {
      return require('./cert_enrollment').certificateHolders(fingerprint);
    };
    holders = realm ? realms.run(realm, ask) : ask();
  } catch (e) {
    log.debug("Caught in storedIdentityOf(): " + ((e && e.message) || e));
    holders = null;
  }
  const base = { issuedHere: false, outside: true, accepted: false,
                 realm: realmIdNow, fingerprint: fingerprint };
  const list = Array.isArray(holders) ? holders : [];
  if (list.length > 1) {
    log.debug("Leaving storedIdentityOf(). Stored on " + list.length + ".");
    return Object.assign(base, { error: 'STORED_TWICE',
      holders: list.map(function (one) { return String(one.dn); }),
      why: 'the certificate is from an outside certificate authority and ' +
           'is stored in userCertificate on more than one entry of the "' +
           realmIdNow + '" realm (' + list.map(function (one) {
             return String(one.dn);
           }).join(', ') + '), so it names nobody; store it on exactly one' });
  }
  const one = list[0];
  // AN OUTSIDE PIV OR CAC CARD (#1955 P2, D8): a certificate stored on no
  // entry may still be a card one of the realm's `piv.externalIssuers`
  // issued, which names its person by the FIPS 201 card UUID in its
  // subjectAltName and nothing else. `piv_attestation.cardIdentityOf()`
  // answers null when that mapping does not apply, and the refusal below
  // stands; otherwise its answer, accepted or refused, is this one's.
  //
  // AND WHERE IT IS STORED ON ONE PERSON, the card is asked too (#2012):
  // both mappings are bindings of this certificate, and two that name
  // different people name nobody.
  if (one && one.kind === 'person') {
    let other = null;
    try {
      const askCard = function () {
        return require('./piv_attestation').cardIdentityOf(leafBytes,
                                                            realmIdNow);
      };
      other = realm ? realms.run(realm, askCard) : askCard();
    } catch (e) {
      log.debug("Caught in storedIdentityOf(): " + ((e && e.message) || e));
      other = null;
    }
    if (other && other.accepted &&
        String(other.dn || '').toLowerCase() !==
        String(one.dn || '').toLowerCase()) {
      log.info(errorCodes.tag('STS-TLS-0067') + 'tls_client_certificates: ' +
               'a certificate stored on ' + String(one.dn) + ' carries a ' +
               'card UUID held by ' + String(other.dn) + '.');
      log.debug("Leaving storedIdentityOf(). The mappings disagree.");
      return Object.assign(base, { error: 'STORED_TWICE',
        holders: [String(one.dn), String(other.dn)],
        why: 'the certificate is from an outside certificate authority, is ' +
             'stored in userCertificate on ' + String(one.dn) + ' and ' +
             'names a PIV card UUID held by ' + String(other.dn) + ' in the ' +
             '"' + realmIdNow + '" realm, so it names nobody' });
    }
  }
  if (!one) {
    let card = null;
    try {
      const ask = function () {
        return require('./piv_attestation').cardIdentityOf(leafBytes,
                                                            realmIdNow);
      };
      card = realm ? realms.run(realm, ask) : ask();
    } catch (e) {
      log.debug("Caught in storedIdentityOf(): " + ((e && e.message) || e));
      card = null;
    }
    if (card) {
      log.debug("Leaving storedIdentityOf(). A PIV card, " +
                (card.accepted ? 'mapped.' : 'not mapped.'));
      return Object.assign(base, card);
    }
  }
  if (!one || (one.kind !== 'person' && one.kind !== 'application')) {
    log.debug("Leaving storedIdentityOf(). Not stored on an identity.");
    return Object.assign(base, { error: 'NOT_STORED',
      why: one
        ? 'the certificate is from an outside certificate authority and is ' +
          'stored on ' + String(one.dn) + ', which is neither a person nor ' +
          'an application'
        : 'the certificate is from an outside certificate authority and is ' +
          'not stored in userCertificate on any entry of the "' +
          realmIdNow + '" realm (SHA-256 ' + fingerprint + '); an outside ' +
          'certificate names the one entry it is stored on, and nothing ' +
          'else — store it on the person\'s or the application\'s entry ' +
          'first (a renewed certificate is stored again)' });
  }
  log.debug("Leaving storedIdentityOf(). The " + one.kind + " " + one.id +
            ".");
  return Object.assign(base, { accepted: true, stored: true,
    kind: one.kind, username: String(one.id), dn: String(one.dn),
    why: 'an outside certificate authority\'s certificate, stored in ' +
         'userCertificate on ' + String(one.dn) + ' in the "' + realmIdNow +
         '" realm' });
}

// The DER of each certificate of a verdict input's chain (#2012), which may
// arrive as DER, PEM or a parsed certificate; one that cannot be read is
// left out, which a profile's policy check then finds missing.
function chainDersOf(chain) {
  log.debug("Entering chainDersOf().");
  const out = [];
  (Array.isArray(chain) ? chain : []).forEach(function (one) {
    try {
      if (Buffer.isBuffer(one)) {
        out.push(one);
      } else if (one) {
        out.push(Buffer.from(crypto.parseCertificate(one).raw));
      }
    } catch (e) {
      log.debug("Caught in chainDersOf(): " + ((e && e.message) || e));
    }
  });
  log.debug("Leaving chainDersOf(). " + out.length + ".");
  return out;
}

/**
 * Recognises a verified client certificate as an identity, or refuses it.
 *
 * A chain through no authority this process holds is `issuedHere: false`.
 * One through a held authority is accepted only from a realm Issuing CA in
 * `IDENTITY_USE_CASES`, with clientAuth, naming exactly one person or
 * application; a person is then resolved to whoever holds their subject
 * now. Memoised by leaf digest and held authorities.
 * A chain through no held authority is an outside authority's: with
 * `options.stored` it is resolved to the one entry storing it in
 * `userCertificate` (#1061, `storedIdentityOf()`), in `options.realm` or the
 * ambient realm; without, it is answered `issuedHere: false` and nothing
 * else, as it always was.
 * @param input - `{ leaf, chain, verified }`, from
 *   `revocation_status.fromSocket()`
 * @param options - `{ stored, realm }`, both optional
 * @returns `{ issuedHere, accepted }`, with `realm`, `kind`, `username`,
 *   `serialHex` and `authority` when accepted, or `error` and `why` when not
 */
function identityOf(input, options) {
  log.debug("Entering identityOf().");
  if (!input || !input.leaf || input.verified !== true) {
    log.debug("Leaving identityOf(). Nothing verified.");
    return { issuedHere: false, accepted: false };
  }
  let status;
  try {
    status = require('./revocation_status');
  } catch (e) {
    log.debug("Caught in identityOf(): " + ((e && e.message) || e));
    log.debug("Leaving identityOf(). No revocation walk in this process.");
    return { issuedHere: false, accepted: false };
  }
  const leafBytes = Buffer.isBuffer(input.leaf) ? input.leaf
                                                : Buffer.from(input.leaf);
  const heldKey = (typeof status.heldAuthorityKey === 'function')
    ? status.heldAuthorityKey() : '';
  const opts = options || {};
  // THE PURPOSE IS IN THE KEY (#521): one leaf is a TLS client identity
  // and not a message-signing one, or the reverse, never both.
  const purposeId = purposeOf(opts.purpose) || 'tls-client';
  const key = crypto.digest('sha256', leafBytes, 'hex') + '|' + heldKey +
    '|' + purposeId;
  // The outside half is the directory's answer, asked each time and never
  // memoised (STORED, above); the memo still says whether it IS outside.
  const settle = function (answer) {
    if (!answer.issuedHere && opts.stored === true) {
      return storedIdentityOf(leafBytes, opts.realm, input.chain);
    }
    // `anyHolderForm` (#1827, rcbj): a door that authenticates whoever a
    // valid credential names, whichever spelling it names them in, skips the
    // form check and nothing else — WS-Trust, "any user with valid
    // credentials should be able to authenticate through WS-Trust".
    return opts.anyHolderForm === true ? currentHolderOf(answer)
      : serviceAccountChecked(currentHolderOf(answer));
  };
  if (memo.has(key)) {
    memoCount.hit();
    log.debug("Leaving identityOf(). Memoised.");
    return settle(memo.get(key));
  }
  memoCount.miss();
  const walked = status.walk(input);
  const links = (walked && walked.links) || [];
  const held = links.filter(function (one) {
    return one.source === 'register';
  });
  let answer;
  if (!held.length) {
    answer = { issuedHere: false, accepted: false };
  } else {
    const first = links[0];
    const leaf = crypto.parseCertificate(leafBytes);
    const commonName = subjectCnOf(leaf);
    const eku = Array.isArray(leaf.keyUsage) ? leaf.keyUsage : [];
    // A PERSON IN EITHER SPELLING (#1827): `urn:sts:person:` or, for a
    // service account, `urn:sts:sa:` — one person entry either way, and a
    // leaf naming the same person twice is still two names, refused below as
    // it always was. Which spelling it was is kept on the answer, because
    // `urn:sts:sa:` is a claim the directory has to bear out at every call
    // (`serviceAccountChecked()`), never in the memo.
    const personNames = SubjectUrn.namesIn(String(leaf.subjectAltName || ''),
                                           SubjectUrn.PERSON_FORMS);
    const people = personNames.map(function (one) { return one.name; });
    const applications = SubjectUrn.namesIn(
      String(leaf.subjectAltName || ''), ['application'])
      .map(function (one) { return one.name; });
    const personPrefix = personNames.length
      ? SubjectUrn.prefixOf(personNames[0].form) : PERSON_URN;
    const spelling = people.length ? personPrefix : APPLICATION_URN;
    const authority = first && first.authority ? first.authority : null;
    const scope = authority ? String(authority.scope) : '';
    const isRealmScope = !!authority && scope !== pki.SERVICE_SCOPE &&
                         scope !== pki.PROCESS_SCOPE;
    let why = '';
    let error = '';
    let kind = 'person';
    let name = '';
    const signing = purposeId === MESSAGE_SIGNING_USE_CASE;
    if (signing) {
      // A MESSAGE-SIGNING LEAF (#521): this purpose's own authority, the
      // digitalSignature bit, one urn: name that is also the CN.
      let usages = null;
      try {
        usages = pki.pathFactsOf(pki.certificateFromDer(leafBytes) ||
                                 { der: leafBytes }).keyUsage;
      } catch (e) {
        log.debug("Caught in identityOf(): " + ((e && e.message) || e));
        usages = null;
      }
      if (!(first && first.source === 'register' && authority &&
            authority.ca === MESSAGE_SIGNING_USE_CASE && isRealmScope)) {
        error = 'NOT_A_SIGNING_CERTIFICATE';
        why = 'the certificate chains to this service\'s own Root, but it ' +
              'was not issued by a realm\'s message-signing Issuing CA' +
              (authority ? ' (it was signed by the "' + authority.ca + '" ' +
                           'authority)' : '') + '; only a certificate from ' +
              'that authority signs a request as its holder';
      } else if (!Array.isArray(usages) ||
                 usages.indexOf('digitalSignature') < 0) {
        error = 'NOT_A_SIGNING_CERTIFICATE';
        why = 'the certificate\'s keyUsage does not include ' +
              'digitalSignature';
      } else if (people.length + applications.length !== 1) {
        error = 'NOT_A_SIGNING_CERTIFICATE';
        why = 'the certificate does not name exactly one person or ' +
              'application in a urn:sts:person:, urn:sts:sa: or ' +
              'urn:sts:application: subjectAltName, so there is no one ' +
              'entry it could be the identity of';
      } else if ((people.length ? people[0] : applications[0]) !==
                 commonName) {
        error = 'NOT_A_SIGNING_CERTIFICATE';
        why = 'the certificate\'s common name and its ' + spelling +
              ' subjectAltName do not name the same ' +
              (people.length ? 'person' : 'application');
      } else if (!realms.get(scope)) {
        error = 'REALM_GONE';
        why = 'the certificate was issued in the "' + scope + '" realm, ' +
              'which no longer exists';
      } else {
        kind = people.length ? 'person' : 'application';
        name = people.length ? people[0] : applications[0];
      }
    } else if (!(first && first.source === 'register' && authority &&
          IDENTITY_USE_CASES.indexOf(authority.ca) >= 0 && isRealmScope)) {
      error = 'NOT_A_TLS_CLIENT_CERTIFICATE';
      why = 'the certificate chains to this service\'s own Root, but it was ' +
            'not issued by a realm\'s TLS client or enrollment Issuing CA' +
            (authority ? ' (it was signed by the "' + authority.ca + '" ' +
                         'authority)' : '') + '. Every key pair this service ' +
            'issues chains to that Root, so the Root alone vouches for ' +
            'nothing: only a TLS client certificate issued on the user ' +
            'portal, or one enrolled over ACME, EST or SCEP, is an identity ' +
            'here';
    } else if (eku.indexOf(CLIENT_AUTH_OID) < 0) {
      error = 'NOT_A_TLS_CLIENT_CERTIFICATE';
      why = 'the certificate was issued by the "' + authority.ca + '" ' +
            'authority and does not carry clientAuth in its extended key usage';
    } else if (people.length + applications.length !== 1) {
      error = 'NOT_A_TLS_CLIENT_CERTIFICATE';
      why = 'the certificate does not name exactly one person or application ' +
            'in a urn:sts:person:, urn:sts:sa: or urn:sts:application: ' +
            'subjectAltName, so there is no one entry it could be the ' +
            'identity of';
    } else if (authority.ca === USE_CASE &&
               (people.length ? people[0] : applications[0]) !== commonName) {
      // `issue()` writes the CN and the SAN from one name — a username, or
      // since 2026-09-13 an application's identifier. A TLS client leaf where
      // they differ was not built by it, and it is refused rather than
      // believed on whichever of the two a door would read.
      error = 'NOT_A_TLS_CLIENT_CERTIFICATE';
      why = 'the certificate\'s common name and its ' + spelling +
            ' subjectAltName do not name the same ' +
            (people.length ? 'person' : 'application');
    } else if (!realms.get(scope)) {
      error = 'REALM_GONE';
      why = 'the certificate was issued in the "' + scope + '" realm, which ' +
            'no longer exists';
    } else {
      kind = people.length ? 'person' : 'application';
      name = people.length ? people[0] : applications[0];
    }
    answer = error
      ? { issuedHere: true, accepted: false, error: error, why: why,
          authority: authority, serialHex: first ? first.serialHex : '' }
      : { issuedHere: true, accepted: true, realm: scope, kind: kind,
          username: name, subject: leaf.subject,
          // `sa` where the leaf names a service account (#1827); the
          // directory is asked whether it is one at every call.
          holderForm: kind === 'person' && personNames.length
            ? personNames[0].form : kind,
          serialHex: first.serialHex, authority: authority,
          why: 'issued to the ' + kind + ' ' + name + ' by the "' + scope +
               '" realm\'s "' + authority.ca + '" Issuing CA' };
  }
  if (memo.size >= MEMO_ENTRIES) {
    memo.clear();
  }
  memo.set(key, answer);
  log.debug("Leaving identityOf(). issuedHere=" + answer.issuedHere +
            " accepted=" + answer.accepted);
  return settle(answer);
}

// ---------------------------------------------------------------------------
// DOES THE ENTRY A CERTIFICATE NAMES STILL LIST IT (2026-09-13).
//
// `identityOf()` answers who a certificate was ISSUED to, from the certificate
// alone. RFC 8705's implicit mapping at the token endpoint needs one more
// fact, which is `cert_enrollment.js`'s rule for EST re-enrollment read again:
// a certificate the holder's record no longer lists is not that holder's
// credential, however well it verifies. For this module's own authority that
// record is the `pki.certify()` register under the holder's slot; for the
// three enrollment authorities it is the certificate on the entry, found
// through `cert_enrollment.findEnrolled()` in the certificate's realm.
//
// Revocation is NOT asked here: the door's revocation verdict
// (`req.certificateRevocation`, `revocation_status.js`'s annotation) already
// refused a revoked certificate before this is reached, and a second answer to
// "is it revoked" is the one that disagrees with the first.
// ---------------------------------------------------------------------------
/**
 * Answers whether the entry an accepted certificate names still lists it:
 * the register slot for this module's authority, the entry's enrolled
 * certificate for the enrollment authorities.
 *
 * Revocation is not asked here.
 * @param identity - an accepted answer from `identityOf()`
 * @returns true when the holder's record still lists the certificate
 */
function stillHeld(identity) {
  log.debug("Entering stillHeld().");
  // A STORED certificate (#1061) was found ON its entry a moment ago, by the
  // lookup that made it an identity: that lookup is this question.
  if (identity && identity.accepted && identity.stored === true) {
    log.debug("Leaving stillHeld(). Stored on its entry.");
    return true;
  }
  if (!identity || !identity.accepted || !identity.authority) {
    log.debug("Leaving stillHeld(). Not an accepted identity.");
    return false;
  }
  const scope = String(identity.realm);
  const ca = String(identity.authority.ca);
  let normal = null;
  try {
    normal = revocation().normalSerial;
  } catch (e) {
    log.debug("Caught in stillHeld(): " + ((e && e.message) || e));
    normal = function (serial) {
      return String(serial || '').toLowerCase().replace(/^0+/, '');
    };
  }
  const serial = normal(identity.serialHex);
  if (SLOTTED_USE_CASES.indexOf(ca) >= 0) {
    const held = pki.certificatesFor(scope, ca).some(function (one) {
      const holder = slotHolder(one.slot);
      return !!holder && holder.kind === identity.kind &&
             holder.id === (identity.certifiedName || identity.username) &&
             normal(one.serialHex) === serial;
    });
    log.debug("Leaving stillHeld(). " + ca + " register: " + held);
    return held;
  }
  const realm = realms.get(scope);
  if (!realm) {
    log.debug("Leaving stillHeld(). The realm is gone.");
    return false;
  }
  let found = null;
  try {
    found = realms.run(realm, function () {
      return require('./cert_enrollment').findEnrolled(identity.serialHex, ca);
    });
  } catch (e) {
    log.debug("Caught in stillHeld(): " + ((e && e.message) || e));
    found = null;
  }
  const held = !!(found && found.entry && found.entry.kind === identity.kind &&
                  String(found.entry.id) === identity.username);
  log.debug("Leaving stillHeld(). Enrolled record: " + held);
  return held;
}


// ---------------------------------------------------------------------------
// A CERTIFICATE A REQUEST WAS SIGNED WITH (#521, rcbj 2026-10-28).
//
// The WS-Security signature over a WS-Trust RST names a certificate in its
// header; the signature is verified with it by `crypto.js`, and this answers
// WHO it is, by `identityOf()` with the `message-signing` purpose — the one
// mapping #520 made the rule — and nothing else. There is no handshake, so
// the two things a handshake does are done here instead:
//
//   * ITS VALIDITY PERIOD is checked, with `oauth2.clockSkewS` of tolerance;
//   * IT IS "VERIFIED" ONLY IN THE TWO SENSES THAT NEED NO ANCHOR. A leaf
//     from this realm's message-signing authority is verified by the walk
//     itself (the issuer is found by name AND signature among the held
//     authorities). Any other leaf is an identity only as the one entry
//     storing it byte for byte in `userCertificate` (#1061's rule, rcbj's
//     decision 1 on #521): the administrator registered THAT certificate,
//     which pins it, so no chain is asked of it — and its keyUsage must
//     carry `digitalSignature`.
//
// The realm boundary is `checkSocket()`'s: an issued leaf from another
// realm's authority is refused. Revocation is the caller's
// (`revocation_status.js`), as it is at every door.
// ---------------------------------------------------------------------------
/**
 * Answers who a certificate a request was signed with is: a person or an
 * application of this realm, issued by its message-signing Issuing CA or
 * stored in `userCertificate` on exactly one entry (#521).
 *
 * @param certificate - the certificate: DER bytes, base64 DER or PEM
 * @param options - optional `realm`, the ambient realm when absent
 * @returns `identityOf()`'s answer, with `ok` and, when refused, `error`
 *   (`UNREADABLE`, `NOT_YET_VALID`, `EXPIRED`, `NOT_A_SIGNING_CERTIFICATE`,
 *   `OTHER_REALM`, or the gate's own) and `why`; `leaf` is the DER
 */
function signingIdentityOf(certificate, options) {
  log.debug("Entering signingIdentityOf().");
  const opts = options || {};
  const ambient = opts.realm ? String(opts.realm) : realms.currentId();
  let x509 = null;
  try {
    const text = Buffer.isBuffer(certificate) ? '' : String(certificate || '');
    x509 = crypto.parseCertificate(Buffer.isBuffer(certificate)
      ? certificate
      : (text.indexOf('-----BEGIN') >= 0 ? text
         : Buffer.from(text.replace(/\s+/g, ''), 'base64')));
  } catch (e) {
    log.debug("Caught in signingIdentityOf(): " + ((e && e.message) || e));
    x509 = null;
  }
  if (!x509) {
    log.debug("Leaving signingIdentityOf(). Unreadable.");
    return { ok: false, accepted: false, error: 'UNREADABLE',
             why: 'the certificate could not be read' };
  }
  const leaf = Buffer.from(x509.raw);
  const skewMs = Math.max(0, Number(config.value('oauth2.clockSkewS')) || 0) *
                 1000;
  const now = Date.now();
  if (Date.parse(x509.validFrom) - skewMs > now) {
    log.debug("Leaving signingIdentityOf(). Not yet valid.");
    return { ok: false, accepted: false, error: 'NOT_YET_VALID', leaf: leaf,
             why: 'the certificate is not valid until ' + x509.validFrom };
  }
  if (Date.parse(x509.validTo) + skewMs <= now) {
    log.debug("Leaving signingIdentityOf(). Expired.");
    return { ok: false, accepted: false, error: 'EXPIRED', leaf: leaf,
             why: 'the certificate expired at ' + x509.validTo };
  }
  const identity = identityOf({ leaf: leaf, chain: [], verified: true },
    { purpose: MESSAGE_SIGNING_USE_CASE, stored: true, realm: ambient,
      anyHolderForm: opts.anyHolderForm === true });
  if (!identity.accepted) {
    log.debug("Leaving signingIdentityOf(). " + identity.error);
    return Object.assign({}, identity, { ok: false, leaf: leaf,
                                         error: identity.error ||
                                           'NOT_A_SIGNING_CERTIFICATE' });
  }
  if (identity.stored === true) {
    let usages = null;
    try {
      usages = pki.pathFactsOf(pki.certificateFromDer(leaf) || { der: leaf })
        .keyUsage;
    } catch (e) {
      log.debug("Caught in signingIdentityOf(): " + ((e && e.message) || e));
      usages = null;
    }
    if (!Array.isArray(usages) || usages.indexOf('digitalSignature') < 0) {
      log.debug("Leaving signingIdentityOf(). Stored, and not for signing.");
      return Object.assign({}, identity, { ok: false, accepted: false,
        leaf: leaf, error: 'NOT_A_SIGNING_CERTIFICATE',
        why: 'the certificate is stored on ' + String(identity.dn) + ', and ' +
             'its keyUsage ' + (Array.isArray(usages)
               ? '(' + usages.join(', ') + ') does not include '
               : 'is absent, so it does not say ') + 'digitalSignature' });
    }
  } else if (identity.realm !== ambient) {
    log.debug("Leaving signingIdentityOf(). Another realm's.");
    return Object.assign({}, identity, { ok: false, accepted: false,
      leaf: leaf, error: 'OTHER_REALM',
      why: 'the certificate was issued by the "' + identity.realm + '" ' +
           'realm\'s message-signing authority and this request is in "' +
           ambient + '"' });
  }
  log.debug("Leaving signingIdentityOf(). The " + identity.kind + " " +
            identity.username + ".");
  return Object.assign({}, identity, { ok: true, leaf: leaf });
}

// An issuer's name as a comparable set of RDNs: `CN=a, O=b` (RFC 4514, as
// an X509IssuerName is written) and node's `CN=a\nO=b` alike.
function issuerKeyOf(text) {
  log.debug("Entering issuerKeyOf().");
  const parts = String(text || '').split(/\s*[,\n]\s*/)
    .map(function (one) { return one.trim().toLowerCase(); })
    .filter(function (one) { return !!one; }).sort();
  log.debug("Leaving issuerKeyOf().");
  return parts.join('\n');
}

/**
 * Finds a certificate this realm's message-signing Issuing CA issued, by a
 * WS-Security SecurityTokenReference that does not carry the certificate:
 * its SHA-1 thumbprint, its issuer and serial, or its Subject Key
 * Identifier (#521). A certificate stored in `userCertificate` is found by
 * value only, so it is carried in a BinarySecurityToken.
 *
 * @param realmId - the realm; the ambient realm when absent
 * @param reference - `crypto.readWsSecuritySignature()`'s `keyReference`
 * @returns the certificate's PEM, or '' when no issued certificate matches
 */
function signingCertificateFor(realmId, reference) {
  log.debug("Entering signingCertificateFor().");
  const ref = reference || {};
  const scope = scopeOf(realmId);
  const normal = function (serial) {
    return String(serial || '').toLowerCase().replace(/^0+/, '');
  };
  const found = pki.certificatesFor(scope, MESSAGE_SIGNING_USE_CASE)
    .filter(function (one) {
      const parsed = pki.certificateFromDer(
        crypto.parseCertificate(String(one.certificatePem)).raw);
      if (!parsed) {
        return false;
      }
      if (ref.kind === 'thumbprint') {
        return parsed.sha1 === String(ref.sha1 || '').toLowerCase();
      }
      if (ref.kind === 'ski') {
        return pki.pathFactsOf(parsed).keyIdentifier ===
               String(ref.ski || '').toLowerCase();
      }
      if (ref.kind === 'issuer-serial') {
        return normal(parsed.x509.serialNumber) === normal(ref.serialHex) &&
               issuerKeyOf(parsed.x509.issuer) === issuerKeyOf(ref.issuer);
      }
      return false;
    })[0];
  log.debug("Leaving signingCertificateFor(). " + (found ? 'Found.'
                                                         : 'None.'));
  return found ? String(found.certificatePem) : '';
}

// ---------------------------------------------------------------------------
// THE DOORS ON THE MAIN PORT, which have an ambient realm.
//
// `{ ok: true }` for a certificate this module has no opinion about (none,
// unverified, or from an anchor somebody installed) and for a TLS client
// certificate from THIS realm's authority; `{ ok: false, error, why }` for a
// certificate this service issued for something else, or one from another
// realm's authority.
// ---------------------------------------------------------------------------
//
// WITH `{ stored: true }` (#1061) A CERTIFICATE FROM AN OUTSIDE AUTHORITY IS
// NO LONGER "NO OPINION": it is `{ ok: true }` with the entry it is stored on
// as its identity, or `{ ok: false }` with 'NOT_STORED' or 'STORED_TWICE'.
// Every door that turns a certificate into a person or an application asks
// that way; the doors that read one as a key (RFC 8705, GNAP) do not.
/**
 * Checks a main-port socket's client certificate against the ambient realm.
 *
 * @param socket - the TLS socket
 * @param options - `{ stored: true }` to resolve an outside authority's
 *   certificate to the entry storing it (#1061); `realm` to ask in a realm
 *   other than the ambient one
 * @returns `{ ok: true, identity }` for no opinion or a certificate from
 *   this realm's authority (or, with `stored`, an outside certificate stored
 *   on one entry), or `{ ok: false, identity, error, why }` for a
 *   certificate issued here for something else or by another realm, or an
 *   outside one not stored on exactly one entry
 */
function checkSocket(socket, options) {
  log.debug("Entering checkSocket().");
  let input = null;
  try {
    input = require('./revocation_status').fromSocket(socket);
  } catch (e) {
    log.debug("Caught in checkSocket(): " + ((e && e.message) || e));
    input = null;
  }
  log.debug("Leaving checkSocket().");
  return checkCertificate(input, options);
}

// ---------------------------------------------------------------------------
// THE SAME GATE WITHOUT A SOCKET (#1189).
//
// `checkSocket()` above reads what a handshake carried and asks this. The
// AuthZEN callers a remote PEP pulls (`GET /xacml/pep/authzen-callers`) are
// the certificates this gate WOULD accept, worked out ahead of any handshake
// from the certificates a caller holds, so the question is asked of the
// leaf's DER, `{ leaf, chain: [], verified: true }`, through exactly the
// rules a socket's certificate meets: one gate, two ways in, and the edge's
// list cannot be a second reading of who a certificate is.
// ---------------------------------------------------------------------------
/**
 * Applies `checkSocket()`'s gate to a certificate already in hand.
 *
 * @param input - `{ leaf, chain, verified }`, as
 *   `revocation_status.fromSocket()` answers, or null
 * @param options - `{ stored, realm }`, both optional
 * @returns `{ ok, identity }`, with `error` and `why` when refused
 */
function checkCertificate(input, options) {
  log.debug("Entering checkCertificate().");
  const opts = options || {};
  const identity = identityOf(input, opts);
  if (!identity.issuedHere && identity.outside === true) {
    log.debug("Leaving checkCertificate(). An outside certificate, " +
              (identity.accepted ? 'stored on one entry.' : 'refused.'));
    return identity.accepted
      ? { ok: true, identity: identity }
      : { ok: false, identity: identity, error: identity.error,
          why: identity.why };
  }
  if (!identity.issuedHere) {
    log.debug("Leaving checkCertificate(). Not ours.");
    return { ok: true, identity: identity };
  }
  if (!identity.accepted) {
    log.debug("Leaving checkCertificate(). Refused.");
    return { ok: false, identity: identity, error: identity.error,
             why: identity.why };
  }
  const ambient = opts.realm ? String(opts.realm) : realms.currentId();
  if (identity.realm !== ambient) {
    log.debug("Leaving checkCertificate(). Another realm's.");
    return { ok: false, identity: identity, error: 'OTHER_REALM',
             why: 'the certificate is a TLS client certificate issued in the ' +
                  '"' + identity.realm + '" realm and this request is in "' +
                  ambient + '"; a realm\'s authority vouches for that ' +
                  'realm\'s ' +
                  'people and nobody else\'s' };
  }
  log.debug("Leaving checkCertificate(). Accepted.");
  return { ok: true, identity: identity };
}

// What `/tls` and the portal page say about this arrangement.
/**
 * Reports the arrangement for `/tls` and the portal: whether the Root is
 * trusted for client certificates, the key algorithms and the cap.
 *
 * @returns the report
 */
function report() {
  log.debug("Entering report().");
  const on = config.value('tls.trustIssuedClientCertificates') !== false;
  const anchor = trustAnchorPem();
  let rootSubject = '';
  try {
    const root = pki.serviceRoot();
    rootSubject = root ? root.subject : '';
  } catch (e) {
    log.debug("Caught in report(): " + ((e && e.message) || e));
    rootSubject = '';
  }
  log.debug("Leaving report().");
  return {
    enabled: on,
    trusted: !!anchor,
    rootSubject: rootSubject,
    useCase: USE_CASE,
    // What this realm admits (#2595), not the whole list.
    keyAlgorithms: keyAlgorithmsFor(undefined, 'tls-client'),
    defaultKeyAlg: defaultKeyAlgFor(undefined, 'tls-client'),
    maxPerPerson: maxPerPerson(),
    note: !on
      ? 'tls.trustIssuedClientCertificates is off, so the TLS listeners do ' +
        'not trust this service\'s Root and a certificate issued on the user ' +
        'portal verifies only where somebody added that Root at ' +
        '/admin/tls/trust.'
      : (anchor
        ? 'The TLS listeners trust this service\'s Root for client ' +
          'certificates, and a chain through it is an identity only when the ' +
          'leaf came from a realm\'s TLS client Issuing CA with clientAuth; ' +
          'every other key pair this service issued is refused as one.'
        : 'This process has no Root CA yet, so there is nothing to trust.')
  };
}

/**
 * A person's or application's TLS client certificate: issued from the realm's
 * `tls-client` Issuing CA, packaged as PKCS#12 and PEM, and recognised as an
 * identity only when that is what it was issued as.
 * @namespace
 */
module.exports = {
  USE_CASE: USE_CASE,
  IDENTITY_USE_CASES: IDENTITY_USE_CASES,
  APPLICATION_URN: APPLICATION_URN,
  holderUrn: holderUrn,
  KEY_ALGS: KEY_ALGS,
  MESSAGE_SIGNING_KEY_ALGS: MESSAGE_SIGNING_KEY_ALGS,
  DEFAULT_KEY_ALG: DEFAULT_KEY_ALG,
  rsaFloorFor: rsaFloorFor,
  keyAlgorithmsFor: keyAlgorithmsFor,
  defaultKeyAlgFor: defaultKeyAlgFor,
  keyAlgFloorProblem: keyAlgFloorProblem,
  REVOCATION_REASONS: REVOCATION_REASONS,
  PKCS12_PASSWORD_MIN: PKCS12_PASSWORD_MIN,
  holderOfSlot: holderOfSlot,
  slotHolder: slotHolder,
  maxPerHolder: maxPerHolder,
  stillHeld: stillHeld,
  storedIdentityOf: storedIdentityOf,
  listFor: listFor,
  activeFor: activeFor,
  heldCount: heldCount,
  backfill: backfill,
  refill: refill,
  drainOwed: drainOwed,
  owedJobSpec: owedJobSpec,
  ensureOwedJob: ensureOwedJob,
  OWED_JOB: OWED_JOB,
  REPLACED_NOTE: REPLACED_NOTE,
  personCertificatesOf: personCertificatesOf,
  labelProblem: labelProblem,
  personDirectorySubject: personDirectorySubject,
  plannedPersonSubject: plannedPersonSubject,
  issue: issue,
  pkcs12PasswordProblem: pkcs12PasswordProblem,
  bundle: bundle,
  pemFiles: pemFiles,
  revoke: revoke,
  forgetDeletedHolder: forgetDeletedHolder,
  trustAnchorPem: trustAnchorPem,
  issuerPems: issuerPems,
  CLIENT_ISSUER_USE_CASES: CLIENT_ISSUER_USE_CASES,
  identityOf: identityOf,
  checkSocket: checkSocket,
  checkCertificate: checkCertificate,
  MESSAGE_SIGNING_USE_CASE: MESSAGE_SIGNING_USE_CASE,
  PURPOSES: PURPOSES,
  signingIdentityOf: signingIdentityOf,
  signingCertificateFor: signingCertificateFor,
  report: report
};

// THE OTHER LOAD ORDER: the scheduler registers the owed-revocation job as it
// loads if this module is loaded already; if the scheduler came first, the
// job is registered from here.
(function registerOwedJobIfSchedulerLoaded() {
  log.debug("Entering registerOwedJobIfSchedulerLoaded().");
  let loaded = null;
  try {
    const cached = require.cache[require.resolve('../cluster/scheduler')];
    loaded = cached && cached.loaded ? cached.exports : null;
  } catch (e) {
    log.debug("Caught in registerOwedJobIfSchedulerLoaded(): " +
              ((e && e.message) || e));
    loaded = null;
  }
  if (loaded) {
    ensureOwedJob(loaded);
  }
  log.debug("Leaving registerOwedJobIfSchedulerLoaded().");
})();
