// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: admin-ui/crypto_metadata.ts
//
// ---------------------------------------------------------------------------
// GET /admin/crypto-metadata — WHAT THIS SERVICE DOES WITH CRYPTOGRAPHY, for
// every identity service it advertises, and with which algorithms.
//
// `/admin/sts-metadata` answers "what can I call, and what specification is it
// pretending to implement". This page answers the question that sits underneath
// it and that nothing here could answer before: **when this service signs,
// verifies, encrypts or decrypts something, what does it actually use** — which
// digest, which signature algorithm, which cipher, which key, and which of the
// several higher-level envelopes (JWS, JWE, XMLDSIG, XML Encryption,
// WS-Security, COSE, X.509) that primitive is wrapped in.
//
// It was worth a page of its own for a reason this repository has met before:
// the answer was spread over eleven modules and four vendored ones, and every
// prose statement of it was a copy that could drift. `common/crypto.js`
// centralised the CODE in 2026-08-27 and did not centralise the DESCRIPTION —
// so "which algorithms does this thing speak" was still answered by reading
// six tables in four files, and the console, which exists precisely so that
// nobody has to, said nothing about any of them.
//
// ---------------------------------------------------------------------------
// EVERY TABLE ON THIS PAGE IS READ FROM THE MODULE THAT PERFORMS THE
// ALGORITHM. THAT IS THE WHOLE DESIGN, AND IT IS `sts_metadata.js`'S
// ARGUMENT ONE LEVEL DOWN.
//
// That page walks the live express router rather than keeping a list of routes,
// because a hand-kept list next to the routes goes stale the first time
// somebody adds one and the failure is silent in the worst direction — the page
// still looks complete. An algorithm table is the same shape of thing. So:
//
//   JWS signature algorithms   `stsCrypto.JWS_ALGS`, which is THE table for
//                              this service — dpop.js had a second one once and
//                              that is how DPoP came to accept a different set
//                              from everything else for no reason anybody chose.
//   post-quantum and composite `stsCrypto.PQ_JOSE_ALGS` /
//                              `PQ_JOSE_COMPOSITES` (#2647: `pq_jose.js`'s)
//   JWE                        `stsCrypto.JWE_ALGS`, `JWE_DECRYPT_ALGS`,
//                              `JWE_ENCS`
//   XML signature / digest /   `xmldsig.SIG_METHODS`, `DIGEST_METHODS`,
//   canonicalization           `C14N_METHODS` — `xmldsig.js`, own since #363,
//                              the other end of most of these exchanges
//   XML encryption             `stsCrypto.BLOCK_CIPHERS`, `KEY_TRANSPORTS`
//   Kerberos encryption types  `stsCrypto.kerberosEtypeName()` and
//                              `kerberosEtypeSupported()` (#2647:
//                              `krb5_crypto.js`'s), each name read back
//                              rather than copied — see `kerberosEtypes()`
//   SPIFFE authority keys      `spiffeCa.KEY_TYPES`
//   WebAuthn                   `webauthn.COSE_ALGS` / `COSE_CURVES`
//   DPoP                       `dpop.SIGNING_ALGS`, which is a FILTER over the
//                              shared table and must stay visible as one
//   client authentication      `clientAuth.SYMMETRIC_METHODS` / `ASYMMETRIC_METHODS`
//   ID Token / UserInfo        `oauth2.ID_TOKEN_SIGNING_ALGS` /
//                              `USERINFO_SIGNING_ALGS`
//   the TLS certificate        `tlsServer.serverCertificate()`
//   the signing keys           `helpers.stsKeysFor()`, for the AMBIENT REALM
//
// Only two things here are written by hand, and both are things no table can
// hold: the per-family prose in `FAMILIES` (what each identity service signs
// and why) and `STANDARDS` (which document an envelope comes from and how much
// of it is really implemented). Both follow `sts_metadata.js`'s rule for the
// same reason — written CONSERVATIVELY, saying where this service does LESS
// than the specification, because a list that overstates is worse than no list
// at all in a tool people use to learn these specifications.
//
// ---------------------------------------------------------------------------
// THE FAMILY LIST IS CHECKED AGAINST `sts_metadata.js` RATHER THAN AGREED WITH
// IT, AND THAT IS WHY THERE IS A SLOT.
//
// The page reports on the identity services this mock ADVERTISES, so the list
// of them must be the same list `/admin/sts-metadata` draws its cards from. Two
// tables naming the same protocol families (fourteen when this was written,
// more than twenty now) are two tables that will disagree the first time
// another arrives — and the disagreement would be invisible,
// because each page would look complete on its own.
//
// So `sts_metadata.js` hands its `PROTOCOLS` over at its own require time
// (`setProtocolFamilies()`), and this page reports BOTH directions of drift the
// way that page reports both directions of endpoint drift: a family this mock
// advertises with no crypto profile here, and a profile here naming a family
// that is not advertised. A slot rather than a require because rule 3e's test
// answers yes — a `require('../sts_metadata')` from this file would load that
// module HERE, and its one constraint is that it is required LAST, so the
// require would take the last module in `common/protocol_stack.ts` and make
// it not last. (`sts_metadata.js` is still JavaScript, so requiring it still
// registers its routes; #50's R1 did not change this.)
//
// The slot is optional in the only direction that matters: with nothing in it
// the page draws its own table and says the check did not run, rather than
// failing. A process that loaded this module and not that one is not a process
// whose crypto report should be a 500.
//
// ---------------------------------------------------------------------------
// WHERE IT SITS IN THE REQUIRE ORDER, AND WHY EVERY REQUIRE BELOW IS A CACHE
// HIT.
//
// `common/protocol_stack.ts` requires this module at 20a — after
// `tls/tls_server` (20) and before `ldap/ldap_server` (21) — and registers
// its routes on the next line. That position is a DEPENDENCY and not a
// preference: this file reads tables out of many other modules (eleven when
// this was written; the list below names the originals), and requiring one
// of them that the stack has not yet loaded would REGISTER ITS ROUTES HERE
// (rule 1). **Since #50's R1 (2026-09-16) that is true only of the modules
// still written in JavaScript** — `tls/tls_server.js` below, and
// `kerberos/krb5_kdc.js`, which loads `krb5_crypto`; a converted module
// registers nothing when required,
// and the composition root registers its routes at its own place — but an
// early require of a converted one would still run its load-time work (its
// slot fills, its stores) out of the order the stack argues. At 20a every one
// of them is already loaded, so every require below is a cache hit that
// registers nothing and moves nothing:
//
//   common/crypto, xmldsig and bbs2023  own files; since #2647 this page
//                                       also reads pq_jose's, key_material's
//                                       and krb5_crypto's tables through
//                                       crypto.js, and no longer requires
//                                       them itself
//   authn/webauthn                      loaded at 8 by authn.js
//   oauth-oidc/{oauth2,dpop,client_auth,mtls}   loaded at 9
//   spiffe/spiffe_ca                    loaded at 18, by admin-core/ under
//                                       admin.js
//   admin-ui/admin                      loaded at 18 — the SHELL, and the gate
//   tls/tls_server                      loaded at 20, for its certificate
//
// The gate is admin.js's one `app.use('/admin', ...)`, registered at 18 (by
// `common/protocol_stack.ts`'s `register()` call for `admin-ui/admin`) and
// therefore above this route: express applies middleware only to routes added
// after it, so this page is behind the console's sign-on and its roles by
// construction, exactly like `/admin/sts-metadata`. Nothing here repeats that
// check — a second opinion about who may read this page is a second thing to
// get wrong.
//
// **THIS PAGE PUBLISHES NO PRIVATE KEY AND NO SECRET.** It names key TYPES,
// key identifiers, curve names, certificate fingerprints and validity dates —
// everything a caller can already read off `/oauth2/jwks`,
// `/tls/server-certificate` and the SPIFFE bundle endpoint — and nothing that
// is not already published somewhere. That is a rule for anything added here
// later, not an observation about what is here now: this is a console page
// about cryptography, which makes it exactly the page somebody would think to
// put a private key on.

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape, for a module that has routes (rule 1):
//
//   * **`CryptoMetadata` TAKES EVERY MODULE IT READS THROUGH ITS
//     CONSTRUCTOR** — the shell, the logger, `common/crypto.js` and the other
//     modules whose tables this page reports — as `CryptoMetadataDeps`. The
//     five modules this file required INSIDE functions (the revocation
//     policy, GNAP's three libraries, ACME's, EST's two and SCEP's) arrive as
//     LOADER FUNCTIONS, called where the requires were, so they stay lazy:
//     each is required after this file in the require order, and GNAP's
//     biscuit format loads a native engine at first use.
//   * **`FAMILIES` IS BUILT BY THE CONSTRUCTOR**, because every row's
//     `algorithms()` reads a module the constructor was given. `STANDARDS` is
//     plain data and stays a module-level constant.
//   * **`registerRoutes(app)` HOLDS THE THREE ROUTES** in their old order.
//     The module exports it, and `common/protocol_stack.ts` calls it at 20a,
//     where requiring this module used to register them (#50, R1) —
//     requiring the module registers nothing. It also exports every old name
//     — `setProtocolFamilies` (the slot `sts_metadata.js` fills) and the rest,
//     `FAMILIES` and `STANDARDS` as the same arrays.
//   * **R2 (#50): THE COMPOSITION ROOT BUILDS THE INSTANCE** and installs it;
//     this module builds none of its own. The exports are FACADES that
//     forward to that instance, for the JavaScript callers, and `FAMILIES` is
//     a getter onto the instance's table. Filling `admin.js`'s
//     `setCryptoReporter()` slot is `CryptoMetadata.wire()`, run when the
//     instance is installed. A process without the root builds a default
//     instance at load, as loading this module always did.
//   * **THE FOUR REQUIRES THAT CAME AFTER `module.exports`** — node's
//     `crypto`, `key_material.js` (this service's own since #1280, reached
//     through `common/crypto.js` since #2647), `common/pki` (twice, under
//     two names) and `common/keystore` — are in the import block now. They
//     are leaves that register nothing and are already loaded by 18a, so
//     reading them before the routes rather than after changes nothing.
//   * **THE SLOT STATE** — the list `setProtocolFamilies()` was given — stays
//     a module-level `let` with one writer, the setter, now a method.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import HttpStatus = require('../common/http_status');
// THE BBS SUITE (this service's own since #663), REQUIRED AT FIRST USE
// (#348): it requires `jsonld` at its top, and together they are resident
// memory in every request worker that never issues or verifies a BBS
// credential. `common/lazy_module.ts` argues it; `common/helpers.js` defers
// the same file by hand.
type Bbs2023 = typeof import('../common/crypto_impl/bbs2023.js');
import config = require('../common/config');
// The signer groups' table (#68), a leaf: the model and the group ids.
import signerGroups = require('../common/signer_groups');
// A LEAF, for the key transport AS IN FORCE: `rsa-1_5` is development's
// (#181), so a product realm's page must not report it in use.
import mode = require('../common/mode');
// THE ERROR CODES (common/error_codes.js, a leaf). The key export marks its
// refusals on the RESULT under the non-enumerable Symbol `mark()` uses, so
// `/admin-api/keys/export` sends the same JSON and this page reads the code
// back with `errorCodes.codeOf()` to mark its own response.
import errorCodes = require('../common/error_codes');
import realms = require('../common/realms');
// The console's SHELL and its prose helpers, exactly as `../sts_metadata.js`
// takes them: `respond()` answers ?format=json itself and wraps the body in the
// two columns, and `note()`/`warn()`/`bullet()`/`tip()` are what make prose on
// a console page fold instead of being a wall of text. Nothing about what this
// page SAYS comes from that module.
import admin = require('./admin');
// The console's shared view helpers, for the history sub-page's pager. This
// module is loaded at 20a, after `admin-ui/admin` (18), so requiring the
// admin-core layer here is the plain require `admin-core/CLAUDE.md` allows
// from 18 onwards — it registers no route and moves none.
import adminViews = require('../admin-core/admin_views');
// THE ONE PLACE THIS SERVICE SIGNS, VERIFIES, ENCRYPTS AND DECRYPTS, and
// therefore the source of most of this page. `stsCrypto.xmldsig` is
// `xmldsig.js` re-exported — this service's own since #363 — taken from
// here rather than required again so that there stays exactly one spelling
// of it in the process.
import stsCrypto = require('../common/crypto');
// The BBS suite, through crypto.js's lazy door (#1368).
const bbs2023: Bbs2023 = stsCrypto.bbs;
import spiffeCa = require('../spiffe/spiffe_ca');
import webauthn = require('../authn/webauthn');
// The ceremony's OPTIONS, for the row below. A LIBRARY (rule 3): it registers
// no route, and it requires only `config`, `helpers` and the verifier above —
// so this line can neither move a route nor close a cycle, which is the test
// every require in this file's list has to pass.
import webauthnPolicy = require('../authn/webauthn_policy');
// RFC 6238's own algorithm table, read from the module that performs the
// algorithm — this page's whole design. A LIBRARY (rule 3) that registers no
// route, so requiring it here cannot move one, and it is already loaded by
// `common/credentials.ts` long before this line.
import totp = require('../common/totp');
import yubiotp = require('../common/yubiotp');
// Device Bound Session Credentials (#725): the algorithms it offers.
import deviceBound = require('../authn/device_bound_sessions');
import backupCodes = require('../common/backup_codes');
import dpop = require('../oauth-oidc/dpop');
import clientAuth = require('../oauth-oidc/client_auth');
import mtls = require('../oauth-oidc/mtls');
import oauth2 = require('../oauth-oidc/oauth2');
// RFC 9701's lists, read off the library that signs and encrypts the JWT
// introspection response rather than written out here.
import introspectionJwt = require('../oauth-oidc/introspection_jwt');
// RFC 9101's request object lists, read off the application registry, which
// reads them off `common/crypto.js` — the tables `request_object.js` verifies
// and decrypts against.
import applicationRegistry = require('../common/applications');
import tlsServer = require('../tls/tls_server');
// A certificate's details in a dialog over this page (2026-09-13): the model's
// fingerprint, and the one renderer `/admin/pki` draws the same dialog with.
// Both are libraries and register nothing, so this require moves no route.
import certificateDetails = require('../common/certificate_details');
import certificateDialog = require('./certificate_dialog');
import certificateViews = require('../admin-core/certificate_views');
// Which key pairs use a post-quantum algorithm, and the one icon that says so
// (2026-09-13) — `/admin/pki` draws with the same pair. See pqc_badge.ts.
import pqcSupport = require('../common/pqc_support');
import pqcBadge = require('./pqc_badge');

import scimAuth = require('../scim/scim_auth');
// The Shared Signals event catalogue and its gate. BOTH ARE LIBRARIES that
// register no route — `ssf/ssf.ts`, which has routes, is deliberately NOT
// required here: `common/protocol_stack.ts` loads it after this module, so
// requiring it would have registered every /ssf endpoint and the well-known
// document AT THIS POINT in the router (rule 1), ahead of ldap, scim and
// spiffe. Since #50's R1 (2026-09-16) such a require would register no route
// — the stack registers SSF's at 23b wherever the module was loaded — but it
// would still load the whole family, and fill its slots on the console, from
// inside this one's require. What this page needs is the algorithm and the
// scheme list, and those are exactly what the two leaves hold. `ssf_auth`
// requires `oauth-oidc/dpop`, which this file already requires two lines up,
// so it is a cache hit like every other require here.
import ssfEvents = require('../ssf/ssf_events');
import ssfAuth = require('../ssf/ssf_auth');

// THE KEY PAIRS' OWN REQUIRES, which sat below `module.exports` in the
// JavaScript — see the TypeScript header above for why they are here now.
// The keystore export is `stsCrypto.exportCertificateKeyPair()` and
// `keystoreFormats()` since #2647. `key_material.js` is this service's own
// since #1280. The post-quantum JOSE tables (`PQ_JOSE_ALGS`,
// `PQ_JOSE_COMPOSITES`) and Kerberos's encryption type tables are read the
// same way: every engine's table is read through `common/crypto.js`.
// THE CERTIFICATE AUTHORITY'S OWN REPORT. A LIBRARY (rule 3) requiring
// `config`, `crypto`, `keystore` and `realms`. The X.509 engines are this
// service's own since #1280 and are reached through `crypto.js`, not
// required here (#2647). It registers no route, so this require can move
// nothing and close nothing.
import pki = require('../common/pki');
// THE WALLET COMPATIBILITY MODE'S ONE PREDICATE (#657), for the post-quantum
// section's credential rows (#2755): while it is on, no post-quantum or
// composite credential algorithm is offered. TypeScript, so it registers no
// route, and it requires only `helpers`, `crypto`, `config` and
// `error_codes`, all loaded long before 20a.
import VcAlgorithms = require('../oid4vc/vc_algorithms');
// **AND `stsKeystore` FOR THIS SERVICE'S OWN, WHICH IS A THIRD NAME IN THE
// SAME NEIGHBOURHOOD ON PURPOSE.** `keyMaterial()` reports on the keys,
// `keystore` above EXPORTS them, and this one decides whether they persist and
// how long a decrypted private key may sit in memory. The header on
// `renderKeyPairs()` records what a name collision in this file already cost;
// a fourth thing called `keystore` would have been the same 500 a third time.
// A LEAF (rule 3): it registers nothing and requires nothing this file does
// not already have loaded.
import stsKeystore = require('../common/keystore');
// The certificate authority, for WHICH AUTHORITY certified each key. A LEAF
// (rule 3w): it registers no route, so requiring it here moves nothing. The
// same module as `pki` above, under the name the key-pair code reads it by.
import stsPki = require('../common/pki');
import InstanceSlot = require('../common/instance_slot');
// THE REPORT'S PROSE IN THE READER'S LANGUAGE (#543 phase 2c): `fill()` for
// the sentences below that carry a runtime value, `harvest()` for
// `prose()`. A library that requires nothing this file does not already
// have loaded, and this module is built at 20a, long after it — so a
// top-level require, as `encryption_admin.ts` (18b) has.
import serverProse = require('../common/server_prose');

// ---------------------------------------------------------------------------
// THE HIGHER-LEVEL STANDARDS — the envelopes the primitives above travel in.
//
// A reader who knows that this service signs with RSA-SHA256 still does not
// know whether that signature is a JWS, an enveloped XMLDSIG, a detached
// signature over a query string or a `<wsse:Security>` header, and those are
// four different documents with four different failure modes. This table is
// that layer, and every row is keyed by the short name `FAMILIES` above cites
// in its `envelopes` — so a family naming an envelope that is not here is
// reported by `driftReport()` rather than rendering as a dead link.
//
// `coverage` MUST START `full`, `partial` OR `minimal`, which is the rule
// `sts_metadata.js` states for its own specification list and which is worth
// more here than there: this is a page about cryptography, and a page about
// cryptography that overstates what it implements is actively dangerous to
// somebody using it to learn.
//
// **WS-SECURITY IS THE ROW TO READ BEFORE ARGUING WITH THIS TABLE**, and it is
// the one people ask about by two names that are not specifications. There is
// no OASIS document called "WS-Integrity" and none called "WS-Encryption": WSS
// (Web Services Security: SOAP Message Security) is one specification, and the
// integrity half is XML Signature applied to the SOAP Body and Timestamp
// through a `<wsse:Security>` header, while the confidentiality half is XML
// Encryption applied the same way. This service does NEITHER of those, and
// saying so plainly is the point of the row: what it does is put a SIGNED SAML
// ASSERTION inside a SOAP body, which is the SAML Token Profile and not
// message-level security. `xmldsig.js`, this service's own since #363, can
// produce a real `<wsse:Security>` signature — `signWsSecurity()` is in it,
// and the debugger uses it — and nothing here calls it.
// ---------------------------------------------------------------------------
/**
 * The cryptographic standards the page describes (JWS, JWE, XMLDSIG, XML
 * Encryption, WS-Security, COSE, X.509 and the rest), each with what this
 * service does and does not do with it.
 */
const STANDARDS = [
  { key: 'jws', name: 'JWS — JSON Web Signature',
    specs: ['RFC 7515', 'RFC 7518 (JWA)', 'RFC 8037 (EdDSA)',
            'RFC 8812 (ES256K)', 'RFC 9964 (AKP / ML-DSA)'],
    coverage: 'full for the algorithms listed below. Compact ' +
              'serialization is produced and read everywhere; the FLATTENED ' +
              'JSON serialization is read by exactly one family, ACME, ' +
              'because RFC 8555 section 6.2 requires it (each request is ' +
              'recomposed into compact form and verified by the same ' +
              'function). The general JSON serialization is neither produced ' +
              'nor read; nothing here asks for one.',
    what: 'The envelope for every token this service mints and every ' +
          'assertion it is handed. ONE TABLE FOR THE WHOLE SERVICE — ' +
          '`common/crypto.js`\'s `JWS_ALGS` — because there were two once, ' +
          'and that is how DPoP came to accept a different set of algorithms ' +
          'from everything else for no reason anybody chose.' },
  { key: 'jwe', name: 'JWE — JSON Web Encryption',
    specs: ['RFC 7516', 'RFC 7518'],
    coverage: 'partial: compact serialization, and it ENCRYPTS with a longer ' +
              'list than it DECRYPTS with. That asymmetry is deliberate — ' +
              'what it receives is encrypted to the RSA key it publishes, ' +
              'and it holds no EC private key to agree with.',
    what: 'An encrypted UserInfo response, and anything a client sends ' +
          'encrypted to this service\'s key. The CBC-HMAC family is here ' +
          'because `A128CBC-HS256` is what an OpenID Connect client gets by ' +
          'DEFAULT: register `userinfo_encrypted_response_alg` and say ' +
          'nothing about `enc`, and section 2 of the registration ' +
          'specification has chosen it for you.' },
  { key: 'jwk', name: 'JWK — JSON Web Key and JWK Set',
    specs: ['RFC 7517', 'RFC 7638 (thumbprint)'],
    coverage: 'full for publication. The published JWKS carries NO `alg` ' +
              'member, and its absence is deliberate: RFC 7517 section 4.4 ' +
              'makes it optional and says it names the INTENDED algorithm, ' +
              'and one RSA key here signs six of them. It said `RS256` until ' +
              '2026-08-28 and that was a promise the service had stopped ' +
              'keeping — Web Crypto refuses to import a JWK whose `alg` ' +
              'disagrees with the operation asked of it.',
    what: 'How every public key here is published, and how a client\'s own ' +
          'key is read. The RFC 7638 thumbprint is what DPoP binds to.' },
  { key: 'jwt', name: 'JWT — JSON Web Token',
    specs: ['RFC 7519', 'RFC 9068 (JWT access tokens)'],
    coverage: 'full for what it mints; `partial` for what it reads, because ' +
              'it verifies no access token it did not issue except at ' +
              'UserInfo.',
    what: 'The claim set inside the JWS. `oauth2.clockSkewS` is applied ' +
          'wherever this service reads back a token it signed, in ONE place ' +
          'since 2026-08-27 — four of the ten call sites that used to do it ' +
          'had quietly stopped.' },
  { key: 'thumbprint', name: 'JWK Thumbprint',
    specs: ['RFC 7638'],
    coverage: 'full for RSA, EC, OKP and oct, which is every key type the ' +
              'RFC defines members for, and for `AKP`, the post-quantum key ' +
              'type, whose members RFC 9964 defines (`alg`, `kty`, `pub`). ' +
              'DPoP binds every post-quantum algorithm through it.',
    what: 'One canonicalization, one SHA-256, one place — there were two ' +
          'implementations of it here before 2026-08-27.' },
  { key: 'dpop', name: 'DPoP — Demonstrating Proof of Possession',
    specs: ['RFC 9449'],
    coverage: 'full: all twelve of section 4.3\'s checks, the `cnf.jkt` ' +
              'binding on access AND refresh tokens, `dpop_jkt`, `jti` ' +
              'replay detection and the nonce handshake in both shapes. Not ' +
              'required by default — nonce mode makes proofs fresher, not ' +
              'mandatory — but a realm can require it: ' +
              '`oauth2.accessTokenRequireDpop` at every resource and ' +
              '`oauth2.refreshTokenRequireDpop` at the token endpoint, both ' +
              'off by default. A FAPI profile requires a sender constraint, ' +
              'DPoP or mutual TLS, and the admin console\'s and the user ' +
              'portal\'s public clients are always DPoP-bound.',
    what: 'The sender constraint that makes a stolen access token worthless ' +
          'without the key. Its algorithm list is a FILTER over the shared ' +
          'JWS table — asymmetric, and not post-quantum — rather than a ' +
          'table of its own.' },
  { key: 'mtls', name: 'Mutual TLS client authentication and certificate ' +
                       'binding',
    specs: ['RFC 8705'],
    coverage: 'partial: both client authentication methods and the ' +
              'certificate-bound access token. It turns a verified ' +
              'certificate into a THUMBPRINT and never into a login.',
    what: '`x5t#S256` is the base64url SHA-256 of the certificate\'s DER — ' +
          'the DER, not the PEM, which is the mistake that looks right in a ' +
          'log and matches nothing.' },
  { key: 'pkce', name: 'PKCE — Proof Key for Code Exchange',
    specs: ['RFC 7636'],
    coverage: 'full for `S256` and `plain`. In RFC 9700 mode `plain` is ' +
              'withdrawn and the advertised list becomes `S256` alone.',
    what: 'SHA-256 over the code verifier. The one place in this service ' +
          'where a hash is the whole of a security property.' },
  { key: 'xmldsig', name: 'XML Signature',
    specs: ['XMLDSIG-CORE (W3C)', 'RFC 4051 / RFC 6931 (xmldsig-more)',
            'RFC 9231 (RSASSA-PSS)'],
    coverage: 'partial: this service SIGNS with RSA-SHA256 alone, and ' +
              'VERIFIES anything in the table below — RSA, RSASSA-PSS, ECDSA ' +
              'and HMAC across four digests. Enveloped signatures only; it ' +
              'produces no detached or enveloping signature except the ' +
              'Redirect binding\'s, which is a different mechanism.',
    what: 'The envelope for every XML document this service mints. Since ' +
          '2026-08-27 it is the parent project\'s own `xmldsig.js`, vendored ' +
          'byte-identical, which is THE OTHER END of most of these exchanges ' +
          '— so both sides canonicalize with the same code, and a ' +
          'disagreement about c14n cannot be invisible until it is a ' +
          'signature that verifies on one side and not the other.' },
  { key: 'xmlenc', name: 'XML Encryption',
    specs: ['XMLENC-CORE1 (W3C)', 'xmlenc11 (AES-GCM)'],
    coverage: 'partial: four block ciphers and two key transports, wrapping ' +
              'one element at a time. It is not the vendored ' +
              'implementation and that is a deliberate exception — the ' +
              'output of the two is already byte-compatible, and what this ' +
              'one has that the other does not is the DIAGNOSIS.',
    what: 'Every message this deliberately says out loud: the two CBC ' +
          'ciphers are NOT authenticated and `rsa-1_5` is broken by ' +
          'Bleichenbacher. Both are offered because real service providers ' +
          'require them and a service that offered only the safe choice ' +
          'could ' +
          'not be used to show what the unsafe one does.' },
  { key: 'c14n', name: 'Canonical XML',
    specs: ['Canonical XML 1.0', 'Exclusive XML Canonicalization 1.0'],
    coverage: 'partial: both algorithms and both `#WithComments` twins. C14N ' +
              '1.1 is NOT offered — its whole difference is how `xml:base`, ' +
              '`xml:lang` and `xml:space` inherit into a detached subtree, ' +
              'the engine does not implement that inheritance, and an option ' +
              'naming a method it does not perform is worse than an absent ' +
              'one.',
    what: 'EXCLUSIVE IS LOAD-BEARING AND IS THE DEFAULT EVERYWHERE HERE. An ' +
          'assertion is signed standalone and then embedded inside an RSTR, ' +
          'a Response or a `wresult` that declares prefixes of its own, so ' +
          'INCLUSIVE c14n would pull those ancestor declarations into the ' +
          'digest at verification time — the signature then fails for every ' +
          'relying party while verifying perfectly here, which is the worst ' +
          'shape of bug to chase.' },
  { key: 'wss', name: 'WS-Security (SOAP Message Security)',
    specs: ['WS-Security 1.1 (OASIS)', 'WSS SAML Token Profile 1.1'],
    coverage: 'minimal, and this row is the one to read before asking for ' +
              '"WS-Integrity" or "WS-Encryption" — neither is a document ' +
              'that exists. WSS is one specification whose integrity half is ' +
              'XML Signature over the SOAP Body and Timestamp inside a ' +
              '`<wsse:Security>` header and whose confidentiality half is ' +
              'XML Encryption applied the same way. THIS SERVICE DOES ' +
              'NEITHER. It signs no SOAP envelope, encrypts no SOAP body, ' +
              'produces no Timestamp and verifies no message-level signature ' +
              'on a request.',
    what: 'What it DOES is the SAML Token Profile: a signed SAML assertion ' +
          'carried inside a SOAP body, with a ' +
          '`<wsse:SecurityTokenReference>` naming it by `KeyIdentifier`, and ' +
          'a `<wsse:BinarySecurityToken>` where an X.509 token was asked ' +
          'for. It READS a requester\'s `<wsse:Security>` header for a ' +
          'credential and for the certificate to encrypt to. The vendored ' +
          '`xmldsig.js` CAN produce a real `<wsse:Security>` signature — ' +
          '`signSoapMessage()` is in it and the debugger uses it — and ' +
          'nothing here calls it.' },
  { key: 'krb5', name: 'Kerberos v5 cryptography',
    specs: ['RFC 3961 (framework)', 'RFC 3962 (AES-SHA1)',
            'RFC 8009 (AES-SHA2)', 'RFC 4757 (RC4-HMAC)'],
    coverage: 'partial: four AES profiles and RC4-HMAC performed, DES and ' +
              '3DES decode-only. Simplified profile, key derivation by key ' +
              'usage, confounder and CTS all real — the vector tests reach ' +
              'each layer individually, because a passing end-to-end ' +
              'encryption can hide two compensating errors.',
    what: 'THE ONLY FAMILY HERE WITH NO PUBLIC-KEY CRYPTOGRAPHY IN IT. ' +
          'Confidentiality and integrity both come from one long-term ' +
          'symmetric key, which is exactly why this is the one door in this ' +
          'service that really verifies a credential.' },
  { key: 'gssapi', name: 'GSS-API / SPNEGO',
    specs: ['RFC 4121 (Kerberos GSS mechanism)', 'RFC 4178 (SPNEGO)',
            'RFC 4559 (HTTP Negotiate)'],
    coverage: 'partial: the Kerberos mechanism only, with the MIC exchange. ' +
              'No NTLM, no mechanism negotiation worth the name — there is ' +
              'one mechanism to negotiate.',
    what: 'The wrapper that carries an AP-REQ over HTTP. It adds no ' +
          'cryptography of its own: the MIC is a Kerberos checksum computed ' +
          'with the mechanism\'s key.' },
  { key: 'x509', name: 'X.509 / PKIX',
    specs: ['RFC 5280'],
    // **THIS ROW SAID EVERY CERTIFICATE WAS SELF-SIGNED, WITH NO CRL, NO OCSP
    // AND NO PATH LONGER THAN ONE, until 2026-09-17 (#70)** — six days after
    // `common/pki.js` made every key pair a leaf of one service Root
    // (`common/CLAUDE.md` 3w) and `pki/pki_service.ts` began publishing a CRL
    // and an OCSP responder per CA (`docs/v1.3.x/pki.md`).
    coverage: 'partial: one Root for the service, an Intermediate per trust ' +
              'realm (and one for the process) and an Issuing CA per use ' +
              'case, so a leaf path is four certificates long and an SVID ' +
              'under a SPIFFE downstream CA five. RFC 5280 CRLs and RFC 6960 ' +
              'OCSP are published per CA, and a presented certificate is ' +
              'checked against them under pki.revocationCheck. Kept only ' +
              'in PRODUCT mode, where the keystore persists; in DEVELOPMENT ' +
              'mode the hierarchy is rebuilt at every start. With no ' +
              'hierarchy (pki.autoBuild off) a key keeps the self-signed ' +
              'certificate it was born with, and a realm\'s SPIFFE ' +
              'authority falls back to a self-signed one.',
    what: 'The CA key is the hierarchy\'s, chosen on /admin/pki ' +
          '(`pki.keyAlgorithm`, EC P-384 by default; the SPIFFE Issuing CA ' +
          'prefers EC P-256); the RSA signing keys are 2048 bits in ' +
          'development mode and 3072 in product, and the TLS ' +
          'certificate is whatever `tls.certificateAlgorithms` asks for. ' +
          '`spiffe.x509KeyType` decides the key in each SVID. THE ' +
          'SUBJECTALTNAME IS THE ONLY PLACE THE NAMES ARE on the TLS ' +
          'certificate — RFC 6125 has said the CN is ignored since 2011.' },
  { key: 'tls', name: 'TLS',
    specs: ['RFC 8446 (1.3)', 'RFC 5246 (1.2)'],
    // "UNNARROWED … NO CIPHER SUITE, NO PROTOCOL FLOOR" stopped being true on
    // 2026-09-12, when `tls.minVersion` and `tls.ciphers` arrived
    // (`ldap/CLAUDE.md`, *THE SOCKETS*); corrected 2026-09-17 (#70), with the
    // debugger listener added to the sockets that share the certificate.
    coverage: 'minimal: node\'s OpenSSL defaults, except where two settings ' +
              'narrow them on LDAPS 636 and the main port — ' +
              '`tls.minVersion` (TLS 1.2 by default) and `tls.ciphers` ' +
              '(node\'s list when empty). This service chooses no curve; ' +
              'what else it configures is which sockets are TLS and which ' +
              'certificate they serve.',
    what: 'LDAPS 636, the main port and the debugger listener share one ' +
          'certificate. ' +
          '`STS_HTTPS=false` is the supported way back to plain HTTP, not an ' +
          'escape hatch.' },
  { key: 'cose', name: 'COSE — CBOR Object Signing and Encryption',
    specs: ['RFC 9052', 'RFC 9053'],
    coverage: 'partial: COSE_Key parsing and signature verification for the ' +
              'algorithms below. It writes no COSE structure and reads no ' +
              'COSE_Encrypt.',
    what: 'How a WebAuthn credential\'s public key arrives. The CBOR reader ' +
          'and the COSE mapping are this repository\'s own and share no code ' +
          'with the debugger\'s, which is what makes the two an independent ' +
          'check on each other.' },
  { key: 'webauthn', name: 'WebAuthn Level 3',
    specs: ['W3C WebAuthn Level 3', 'FIDO CTAP2'],
    coverage: 'partial: the relying party\'s half. Registration and ' +
              'assertion signatures are really verified, and so are ' +
              'attestation STATEMENTS (#105) — all eight formats, their ' +
              'chains and the FIDO Metadata Service — under ' +
              'webauthn.attestationPolicy.',
    what: 'The signature covers `authenticatorData || ' +
          'SHA-256(clientDataJSON)` and the RP ID hash inside that ' +
          'authenticator data is compared byte for byte against SHA-256 of ' +
          'the origin\'s domain.' },
  { key: 'digest', name: 'HTTP Digest Access Authentication',
    specs: ['RFC 7616'],
    coverage: 'partial: `qop=auth` with SHA-256, SHA-512-256 and MD5 and ' +
              'their `-sess` variants, with nonce counts, stale nonces and ' +
              '`Authentication-Info`. No `qop=auth-int`.',
    what: 'ONE OF THE TWO PLACES IN THIS SERVICE WHERE A PASSWORD IS REALLY ' +
          'CHECKED, and it has to be: the password is an input to the hash, ' +
          'so a server that accepted anything could not compute the response ' +
          'the client is expecting.' },
  { key: 'hoba', name: 'HOBA — HTTP Origin-Bound Authentication',
    specs: ['RFC 7486'],
    coverage: 'partial: algorithm 0 (RSA-SHA256) only, with the signature ' +
              'really verified against the registered key.',
    what: 'A password replacement: the client holds a key pair scoped to one ' +
          'origin, registers the public half, and signs a blob of nonce, ' +
          'algorithm, origin, realm, key id and the server\'s challenge. ' +
          'ANYBODY MAY REGISTER A KEY — that is the turnstile — but a ' +
          'signature that does not verify against the key registered under ' +
          'that `kid` is refused.' },
  { key: 'sdjwt', name: 'SD-JWT and SD-JWT VC',
    specs: ['draft-ietf-oauth-selective-disclosure-jwt',
            'draft-ietf-oauth-sd-jwt-vc'],
    coverage: 'partial: `_sd` digests with `_sd_alg: sha-256`, disclosures, ' +
              'and the `dc+sd-jwt` type. Key binding is by the wallet\'s ' +
              'proof of possession at issuance.',
    what: 'Selective disclosure by hashing: the credential carries the ' +
          'DIGEST of each claim and the holder hands over the ones it ' +
          'chooses to reveal.' },
  { key: 'dataintegrity', name: 'Data Integrity / BBS',
    specs: ['W3C VC Data Integrity', 'bbs-2023 cryptosuite',
            'draft-irtf-cfrg-bbs-signatures'],
    coverage: 'partial: issue, verify a base proof, and verify a DERIVED ' +
              'proof. BLS12381-SHA-256 ciphersuite.',
    what: 'THE ONLY PAIRING-BASED SIGNATURE IN THIS SERVICE, and the only ' +
          'selective disclosure here that is not hashing. What must be ' +
          'shared with the far end is the CANONICAL FORM — bbs-2023 signs ' +
          'canonicalized RDF statements — which is why the JSON-LD contexts ' +
          'are vendored rather than fetched.' },
  { key: 'did', name: 'DID Core and DIF domain linkage',
    specs: ['W3C DID Core', 'did:web', 'DIF Well Known DID Configuration'],
    coverage: 'partial: `did:web` resolution, a document publishing this ' +
              'service\'s keys, and the domain linkage credential.',
    what: 'How a wallet finds the key that verifies a credential whose ' +
          '`iss` is a DID. The BBS key is published as ' +
          '`publicKeyMultibase` because it has no JWK representation to be ' +
          'forced into.' },
  { key: 'httpsig', name: 'HTTP Message Signatures and Digest Fields',
    specs: ['RFC 9421', 'RFC 9530', 'RFC 8941 (Structured Field Values)'],
    coverage: 'partial: request and response signing and verification with ' +
              'every derived component and component parameter, `;req` ' +
              'binding a response to its request, multiple signatures, ' +
              'every JWS algorithm this service speaks (post-quantum ' +
              'included) beside the six registered ones, and ' +
              'Content-Digest with sha-256 and sha-512. Repr-Digest, the ' +
              'Want- fields and trailers are not implemented.',
    what: 'GNAP\'s preferred key proof, and the FAPI 2.0 HTTP Signatures ' +
          'profile at the OAuth resource servers (signed requests in, ' +
          'signed responses out). THE SIGNATURE BASE IS THE THING BOTH ' +
          'ENDS MUST BUILD IDENTICALLY, byte for byte, from a message each ' +
          'of them parsed separately — so the structured-field serializer is ' +
          'written out in `common/structured_fields.ts` rather than ' +
          'borrowed, and held to the RFC\'s own test vectors. Signing and ' +
          'verifying are `common/crypto.js` section 14.' },
  { key: 'macaroon', name: 'Macaroons',
    specs: ['Macaroons (NDSS 2014)', 'libmacaroons V2 binary format'],
    coverage: 'partial: first-party caveats and attenuation. No third-party ' +
              'caveats, so no discharge macaroons.',
    what: 'A bearer credential whose holder can NARROW it without asking ' +
          'anybody, by appending a caveat and re-keying the HMAC chain. The ' +
          'verifier must hold the root key, which is why a macaroon is the ' +
          'one GNAP format with no public verification material.' },
  { key: 'biscuit', name: 'Biscuit',
    specs: ['Biscuit specification (biscuitsec.org)'],
    coverage: 'partial: Ed25519 root and block signatures, Datalog facts, ' +
              'checks and attenuation blocks, verified by an authorizer run ' +
              'under limits. No third-party blocks.',
    what: 'A public-key token a holder can attenuate OFFLINE, like a ' +
          'macaroon, but verifiable by anybody holding the root public key. ' +
          'Its authorization logic is Datalog carried inside the token, so ' +
          'the verifier ALWAYS runs with time and iteration limits.' },
  // CMS (2026-09-13), for SCEP — the one family here whose messages are CMS
  // signed and enveloped data rather than certs-only containers.
  { key: 'cms', name: 'CMS — Cryptographic Message Syntax',
    specs: ['RFC 5652', 'RFC 8894 section 3'],
    coverage: 'partial: SignedData with one signer and signed attributes, ' +
              'verified over the attribute bytes as received and written ' +
              'DER-sorted; EnvelopedData with KeyTransRecipientInfo (RSA ' +
              'PKCS#1 v1.5 and OAEP) and AES-CBC content; degenerate ' +
              'certs-only SignedData with certificates and CRLs; for ' +
              'S/MIME mail (#1955) an EnvelopedData written with an OAEP ' +
              'SHA-256 KeyTransRecipientInfo, an ECDH ' +
              'KeyAgreeRecipientInfo, or, for an ML-KEM certificate, a ' +
              'KEMRecipientInfo. No authenticated or compressed data, ' +
              'no countersignatures.',
    what: 'The envelope SCEP (scep/scep_cms.ts) reads and writes: a request ' +
          'signed by the requester and encrypted to the RA, and a CertRep ' +
          'signed by the RA whose certificate is encrypted to the requester. ' +
          'Since #1955 also the S/MIME EnvelopedData mail is encrypted in, ' +
          'which adds a KeyAgreeRecipientInfo for an EC recipient ' +
          '(dhSinglePass-stdDH-sha256kdf, AES-256 key wrap), an OAEP ' +
          'SHA-256 KeyTransRecipientInfo for an RSA one, and a ' +
          'KEMRecipientInfo for an ML-KEM certificate. A runtime that ' +
          'cannot encapsulate does not fall back to RSA or ECDH.' },
  // OpenPGP (#1955 P6): a person's key and the mail encrypted to it.
  { key: 'openpgp', name: 'OpenPGP',
    specs: ['RFC 9580', 'RFC 9980', 'RFC 4880', 'RFC 3156',
            'draft-koch-openpgp-webkey-service'],
    coverage: 'partial: reading v4 and v6 transferable public keys, ' +
              'verifying a cleartext signature, and encrypting a PGP/MIME ' +
              'message through openpgp.js; an RFC 9980 composite key is ' +
              'read here and both halves are checked. The Web Key ' +
              'Directory\'s advanced and direct lookups and policy file. ' +
              'No signing, no decryption, no Web Key Service submission, ' +
              'no keyserver, and no SLH-DSA.',
    what: 'A person\'s own public key, registered on a proof of possession ' +
          'and published in the Web Key Directory if they choose; the key ' +
          'their mail is encrypted to.' }
];

// ---------------------------------------------------------------------------
// THE SENTENCES THE REPORT MAKES, AS TEMPLATES (#543 phase 2c). One copy:
// the code below fills these with `serverProse.fill()`, and `prose()` hands
// them to the translator, so the English a reader sees and the English a
// translation was made from cannot drift apart. A `{{name}}` is a runtime
// value — a key type, an algorithm, a count, a DN — carried over as it is;
// the server refills the translated template with it.
//
// Each was a concatenation where it is used until 2026-10-12, and each fills
// to the same bytes it made. A variant (a plural, a branch) is a template of
// its own rather than a fragment, so a translator sees a whole sentence.
// The static members here are the ones that sat INSIDE a computed answer
// (`keyMaterial()`, `cryptoJson()`), where `prose()` cannot read them back
// without building that answer.
// ---------------------------------------------------------------------------
const SENTENCES: Readonly<Record<string, string>> = Object.freeze({
  oneModule: 'common/crypto.js is the one place this service signs, ' +
             'verifies, encrypts and decrypts. Before 2026-08-27 it did ' +
             'all four in about twenty places, including six XML signers ' +
             'and four XML signature verifiers.',
  // keyMaterial()
  signingCertificateIssued:
    'issued by this realm\'s JOSE Issuing CA under the service Root',
  signingWhat: 'The realm\'s one RSA key. It signs every access token, every ' +
               'refresh token, the default ID Token, and every XML document ' +
               'this service mints.',
  postQuantumWhat: 'Made on FIRST USE rather than at start — one SLH-DSA ' +
                   'keygen ' +
                   'is most of two seconds, which would be paid by every ' +
                   'realm ' +
                   'whether or not anybody asked for a post-quantum ' +
                   'signature. ' +
                   'The first JWKS fetch on a realm is what brings them into ' +
                   'being.',
  bbsWhat: 'Made on first use, like the post-quantum keys. It is ' +
           'published as `publicKeyMultibase` on the DID document rather ' +
           'than as a JWK, because a BLS key has no JWK representation to ' +
           'be forced into.',
  tlsWhat: '{{summary}}. The key is ' +
           'generated at every start and certified by the TLS Issuing CA ' +
           'under the process Intermediate wherever a hierarchy exists — ' +
           'unless `tls.certificateFile` supplies the pair instead. ' +
           'Shared by LDAPS 636 and — when `global.https` is on — the ' +
           'main port and the debugger listener.',
  // listenerCertificateSummary(): the key, the issuer, the expiry.
  listenerSummary: '{{key}}, {{issuer}}, valid to {{notAfter}}',
  listenerUnreadable: 'not readable by node, valid to {{notAfter}}',
  listenerIssuedBy: 'issued by {{issuer}}',
  listenerIssuedByChainOne:
    'issued by {{issuer}} (presented with {{n}} certificate above it)',
  listenerIssuedByChainMany:
    'issued by {{issuer}} (presented with {{n}} certificates above it)',
  // The families' algorithm rows that are sentences rather than names.
  pkiCertificateBinding: '{{member}} — SHA-256 over the DER, base64url',
  ldapsTransport: 'TLS, on the shared server certificate',
  spiffeAuthorityPki:
    '{{keyType}} — this realm\'s SPIFFE Issuing CA, under the service Root',
  spiffeAuthoritySelfSigned:
    '{{keyType}} — self-signed: this realm has no certificate authority',
  spiffeAuthorityNone: 'none yet',
  webauthnUvChecked:
    '{{mode}} — requested AND checked against the signed UV flag',
  webauthnUvRequested: '{{mode}} — requested only; nothing is refused on it',
  totpInUse: '{{name}} — what a NEW enrolment gets',
  totpSecret: '{{bits}}-bit, {{encoding}}',
  totpLive: '{{digits}} digits, every {{period}} seconds, {{window}} ' +
            'step(s) of skew forgiven either side',
  codesEntropy: '{{bits}} bits per code, {{count}} codes of {{length}} ' +
                'characters out of an alphabet of {{size}}',
  codesAlphabet: '{{alphabet}} — the base32 characters, ' +
                 'chosen here because no pair of them is ' +
                 'confusable and NOT shared with the TOTP row ' +
                 'above',
  codesLegacyComparison: 'A set written before 2026-09-11: {{comparison}}',
  emailCode: 'six decimal digits from crypto.randomInt(), leading ' +
             'zeros kept',
  emailLinkToken: '256 bits from crypto.randomBytes(), base64url',
  emailAtRest: 'scrypt, via crypto.hashSecret(), on the sign-in ' +
               'step',
  // deviceBoundSessions (#725)
  dbscMac: 'HMAC-SHA-256 under the cluster secret dbsc, over the realm, ' +
           'the session and an expiry',
  dbscKey: 'the public JWK and its RFC 7638 thumbprint, on the session',
  // encryption()
  jweGcmNote: 'AEAD: one key, one tag.',
  jweCbcNote: 'The CEK is a MAC key followed by the AES key, and ' +
              'the ' +
              'tag is HMAC-{{hash}} truncated to half its length.',
  tlsDefaults: 'Node\'s OpenSSL defaults, except the protocol floor ' +
               '(`tls.minVersion`, TLS 1.2 by default) and the cipher list ' +
               '(`tls.ciphers`, node\'s when empty) on LDAPS 636 and the ' +
               'main port. This service chooses no curve — what else it ' +
               'configures is which sockets are TLS and which certificate ' +
               'they serve.',
  socketMain: 'main port (when global.https is on)',
  socketDebugger: 'debugger listener (when global.https is on)'
});

// A phrase used only INSIDE a filled template (a `.param.` key, #543): it is
// translated there and never as a whole string, because `self-signed` on its
// own is also a VALUE this answer carries — `keys.spiffe.authoritySource` and
// `keys.signing.certificate` — and a value is never translated.
const PARAMS: Readonly<Record<string, string>> = Object.freeze({
  selfSigned: 'self-signed'
});

// ---------------------------------------------------------------------------
// KEY ESTABLISHMENT'S SENTENCES (#82), as `keyEstablishment()` makes them
// (#543 phase 2c). Every surface has two answers — the one in force and the
// other — and only one is in any answer, so they are a table that `prose()`
// can read whole rather than a branch it would have to take both ways.
// ---------------------------------------------------------------------------
const KEY_ESTABLISHMENT: Readonly<Record<string, string>> = Object.freeze({
  jweOutSurface: 'JWE this service encrypts TO a client — ID Token, Logout ' +
                 'Token, UserInfo, JARM, JWT introspection, OID4VCI ' +
                 'Credential Response',
  jweOutOn: 'A client registers an ML-KEM or HPKE-8 to HPKE-16 `alg` ' +
            '(`id_token_encrypted_response_alg` and its siblings) and ' +
            'publishes a matching AKP key — HPKE-10-KE is X-Wing — and ' +
            'every one of these is encrypted with it ' +
            '(`keys.offerKemEncryption` is on).',
  jweOutOff: 'OFF by default: `keys.offerKemEncryption` is off, so no ML-KEM ' +
             'or HPKE alg is advertised or accepted at registration. The ' +
             'OpenID conformance suite and some client libraries reject a ' +
             'discovery list naming algorithms they do not know.',
  jweInSurface: 'JWE sent TO this realm — encrypted request objects, RFC ' +
                '7523 / 7522 assertions, OID4VCI Credential Requests',
  jweInHeld: 'This realm holds decryption keys for {{algs}}' +
             ' (`keys.encryptionKemAlgs`), published in its JWKS and ' +
             'advertised in the decryption lists.',
  jweInOff: 'OFF, and by design: `keys.encryptionKemAlgs` is empty, so no ' +
            'AKP key is in this realm\'s JWKS and no ML-KEM or HPKE alg is ' +
            'advertised for decryption. An AKP key is a key type many ' +
            'clients\' JOSE libraries do not parse yet, so publishing one ' +
            'is an administrator\'s choice (rcbj, #82).',
  federationSurface: 'Federation — an OpenID Connect partner\'s ID Token ' +
                     'encrypted to a relationship\'s key',
  federationHeld: '{{relationships}} hold an x-wing or ml-kem-768 key ' +
                  '(fedEncryptionKeyType), published in the relationship\'s ' +
                  'JWKS.',
  federationNone: 'Per relationship: fedEncryptionKeyType x-wing ' +
                  '(HPKE-10-KE) ' +
                  'or ml-kem-768 on an OpenID Connect relationship. None ' +
                  'has ' +
                  'one; SAML 2.0 and WS-Federation cannot (XML Encryption).',
  vpSurface: 'OID4VP encrypted responses (direct_post.jwt, dc_api.jwt)',
  vpOffered: 'Each request offers {{algs}} (a key made for the ' +
             'one transaction) ahead of or beside the P-256 ECDH-ES key HAIP ' +
             'requires, so a wallet that can use it does ' +
             '(`oid4vp.responseEncryptionKeyAlgs`).',
  vpOnly: 'Only ECDH-ES is offered (`oid4vp.responseEncryptionKeyAlgs`).',
  refreshSurface: 'Refresh tokens (sealed to this realm itself)',
  refreshPq: 'Sealed with {{alg}} to a key pair derived from the ' +
             'realm\'s refresh-token secret.',
  refreshClassical: 'Sealed with {{alg}}; any ML-KEM or HPKE-8 to 16 ' +
                    'alg may be chosen in ' +
                    '`oauth2.refreshTokenEncryptionAlg`, ' +
                    'which needs no key and changes nothing a client sees.',
  tlsSurface: 'TLS — the main port, LDAPS and the debugger\'s listener',
  // The groups are READ from `tls.groups` (#2755): this sentence said the
  // default's three "come first" whatever the setting held.
  tlsPq: 'The hybrid groups {{groups}} are in `tls.groups` (#212), and ' +
         'the node in the service image — OpenSSL 3.5 — negotiates ' +
         'them with any client that offers one.',
  tlsNone: '`tls.groups` names no ML-KEM hybrid group.',
  xmlSurface: 'XML Encryption — SAML assertions, WS-Federation, WS-Trust',
  xmlHow: 'RSA-OAEP key transport or ECDH-ES key agreement, and ML-KEM ' +
          'key encapsulation with an HKDF-derived content key for a ' +
          'recipient whose certificate holds an ML-KEM key (#2601) — a ' +
          'SAML service provider\'s encryption certificate, a WS-Trust ' +
          'response recipient, an application\'s WS-Trust decryption ' +
          'key. XML Encryption 1.1 defines no KEM: the ML-KEM methods are ' +
          'draft-eastlake-rfc9231bis-xmlsec-uris\', an INDIVIDUAL draft.',
  // THE COMPOSITE ML-KEMs, PER XML SURFACE (#2696; reported since #2755),
  // read from each surface's `<surface>.xmlComposites`.
  xmlCompositeSurface: 'XML Encryption with a composite ML-KEM — WS-Trust, ' +
                       'SAML 2.0, SAML 1.1, WS-Federation',
  xmlCompositeOn: 'Enabled on {{surfaces}}: {{kems}} ' +
                  '(`<surface>.xmlComposites`), for a recipient whose ' +
                  'certificate holds that composite key, under this ' +
                  'service\'s own provisional identifiers.',
  xmlCompositeOff: 'Off: no XML surface lists a composite ML-KEM in ' +
                   '`<surface>.xmlComposites`. The identifiers are this ' +
                   'service\'s own and provisional, so each surface opts ' +
                   'in on its own.',
  draftMlKem: 'draft-ietf-jose-pqc-kem-05 — the last revision with JOSE ' +
              'text; -06 (2026-07-06) is COSE-only. The AKP `priv` is the ' +
              '64-octet d||z seed -06 corrected -05\'s 32 octets to.',
  draftHpke: 'draft-ietf-jose-hpke-encrypt-22 (HPKE-0 to HPKE-7), over ' +
             'draft-ietf-hpke-hpke; the KEMs of draft-ietf-hpke-pq-05',
  draftHybrid: 'draft-reddy-cose-jose-pqc-hybrid-hpke-11 (HPKE-8 to ' +
               'HPKE-16), an INDIVIDUAL draft that expired on 2026-08-20 ' +
               'and the only document that names a hybrid JWE alg',
  what: 'THIS IS THE HALF THAT MATTERS SOONEST: a signature is checked ' +
        'when it is presented, so a signature algorithm that falls in ' +
        '2035 is a problem in 2035, while ciphertext captured today can ' +
        'be kept and opened when the machine arrives. JWE here has ' +
        'post-quantum and PQ/T hybrid key establishment — ML-KEM, and ' +
        'HPKE over ML-KEM or a hybrid (X-Wing is HPKE-10) — XML ' +
        'Encryption has ML-KEM for a recipient that holds such a key, ' +
        'and TLS has the ML-KEM hybrid groups. Each row below says ' +
        'whether it is in force in this realm, and every one of these ' +
        'JWE and XML algorithms is from an Internet-Draft.',
  whatWouldClose: 'The XML Encryption and JWE algorithms become ' +
                  'standard when their drafts do; until then a party ' +
                  'opts in by holding an ML-KEM certificate (XML), and ' +
                  'an administrator opts a realm in to publishing a JWE ' +
                  'key and a client opts in by registering one.'
});

// ---------------------------------------------------------------------------
// THE SIGNATURE SURFACES' SENTENCES (#2755). Until #2755 the post-quantum
// section carried a HAND-WRITTEN state for each signature surface, and it
// fell behind the code: it called access tokens "RS256, always", DPoP,
// every XML signature, X.509, verifiable credentials and WebAuthn classical,
// long after #1368's signature policy let each of them sign or accept
// ML-DSA, SLH-DSA and the composites. So the STATE is no longer written
// anywhere: `signatureSurfaces()` reads it, surface by surface, from the
// policy `signaturePolicy.describe()` answers (the same answer *Algorithms,
// by surface* draws) and from the module that makes each choice. What is
// left here is only what no table can hold — what a surface is, and WHY it
// behaves as it does — and none of it may say whether a surface is
// post-quantum, because that is the part that went stale.
//
// One element per surface, keyed for the catalogs by its `key`; `xml` is a
// template, one row per XML surface (`signaturePolicy.xmlSurfaces()`).
// ---------------------------------------------------------------------------
const PQ_SIGNATURES: ReadonlyArray<Readonly<{ key: string; surface: string;
                                               how: string }>> =
  Object.freeze([
    { key: 'idToken', surface: 'ID Tokens',
      how: 'The client chooses, by registering ' +
           '`id_token_signed_response_alg`; one that names nothing is ' +
           'signed with `oauth2.idTokenSigningAlg` (ES384 by default; RS256, ' +
           'which OpenID Connect Discovery requires, is always offered). ' +
           'Every ' +
           'post-quantum and composite algorithm this realm may sign with ' +
           'is advertised and may be registered.' },
    { key: 'userInfo', surface: 'Signed UserInfo responses',
      how: 'The client chooses, by registering ' +
           '`userinfo_signed_response_alg`, from the list this realm ' +
           'advertises.' },
    { key: 'jwks', surface: 'JWKS publication',
      how: 'Each post-quantum and composite key is published as an `AKP` ' +
           'JWK (RFC 9964) with a `kid` of its own, so a client can verify ' +
           'what it is offered. They are made on FIRST USE, which is what ' +
           'makes the first JWKS fetch on a new realm slow. ' +
           '`keys.postQuantumSigning` off withdraws them all, and a ' +
           '`keys.signingAlgorithms` list withdraws those it leaves out.' },
    { key: 'accessTokens', surface: 'Access tokens and refresh tokens',
      how: 'This realm chooses: `oauth2.accessTokenSigningAlg`, and ' +
           '`oauth2.refreshTokenSigningAlg` for the JWS inside a refresh ' +
           'token. A choice the signature policy refuses, or one FAPI 1.0 ' +
           'Advanced does not allow, signs with the default instead.' },
    { key: 'dpop', surface: 'DPoP proofs',
      how: 'The client signs and this realm verifies. An `AKP` key binds ' +
           'through `cnf.jkt` as an EC key does: RFC 9964 defines its ' +
           'thumbprint members, and the key\'s own `alg` must be the ' +
           'proof\'s. SLH-DSA and the composites are signed under draft ' +
           'names a later revision may change.' },
    { key: 'httpSignatures', surface: 'HTTP message signatures (RFC 9421)',
      how: 'This realm signs a response with ' +
           '`oauth2.httpSignatureResponseAlg`, and accepts a request ' +
           'signature in `oauth2.httpSignatureAcceptedAlgorithms`.' },
    { key: 'otherJws', surface: 'Other JWS this realm signs — Shared ' +
        'Signals SETs, OpenID Federation entity statements, WS-Trust JWTs, ' +
        'OpenID4VP request objects, signed metadata',
      how: 'Each is chosen by a setting of its own, among the algorithms ' +
           'that setting offers. A choice the signature policy refuses ' +
           'signs with the realm\'s default instead, except for an ' +
           'OpenID4VP request object: `oid4vc.walletCompatibility` and the ' +
           'policy refuse its algorithm, and nothing is signed in its ' +
           'place.' },
    { key: 'xml', surface: 'XML signatures — {{surface}}',
      how: 'Chosen per surface: `<surface>.signatureAlgorithm`, or ' +
           '`saml.signatureAlgorithm` where that is empty. ML-DSA and ' +
           'SLH-DSA sign only under `keys.signerModel` = hybrid-groups, ' +
           'with its certified XML key and the draft xmldsig-more ' +
           'identifiers; a composite only where `<surface>.xmlComposites` ' +
           'lists it, under this service\'s provisional identifiers. ' +
           'Without the key the realm signs rsa-sha256 and says so once. ' +
           'What the surface accepts needs no key of its own: ' +
           '`saml.acceptedSignatureAlgorithms` decides it.' },
    { key: 'x509', surface: 'X.509 certificates — this realm\'s ' +
        'certificate authority',
      how: 'What is in force is read from the hierarchy, not the settings: ' +
           '`pki.keyAlgorithm` and `pki.alternativeKeyAlgorithm` are ' +
           'defaults for the NEXT build on /admin/pki. ML-DSA or SLH-DSA ' +
           'may be the key itself, or an ITU-T X.509 clause 9.8 ' +
           'alternative key beside a classical one — a hybrid ' +
           'certificate. A composite id is not used for a CA: OpenSSL ' +
           'cannot read one on a TLS listener\'s chain.' },
    { key: 'spiffe', surface: 'SPIFFE SVIDs',
      how: 'An X509-SVID is signed by this realm\'s SPIFFE Issuing CA, ' +
           'with the key it was built with and, in a hybrid hierarchy, its ' +
           'alternative key too. `spiffe.x509KeyType` chooses the SVID\'s ' +
           'own key, and the authority\'s only in a realm with no ' +
           'certificate hierarchy. A JWT-SVID is signed with the JWT ' +
           'authority\'s key, which `spiffe.jwtKeyType` chooses when it ' +
           'is made.' },
    { key: 'credentials', surface: 'Verifiable credentials — SD-JWT VC ' +
        'and JWT VC',
      how: 'Chosen by `oid4vci.credentialSigningAlgorithm`. While ' +
           '`oid4vc.walletCompatibility` is on, or ' +
           '`keys.postQuantumSigning` is off, no post-quantum or composite ' +
           'algorithm is offered, and a configured one signs nothing.' },
    { key: 'mdoc', surface: 'mdoc credentials (COSE)',
      how: 'Chosen by `oid4vci.mdocSigningAlgorithm`. A post-quantum one ' +
           'is listed first, with -7 and -9 after it so that a stock ' +
           'ISO/IEC 18013-5 wallet can still be given an mdoc it verifies; ' +
           'the same two switches turn it off.' },
    { key: 'dataIntegrity', surface: 'Data Integrity proofs — `ldp_vc` ' +
        'credentials and GNAP ZCAPs',
      how: 'A ZCAP is signed with `gnap.zcapCryptosuite`, within ' +
           '`vc.cryptosuites`. An `ldp_vc` credential is signed ' +
           '`bbs-2023`, a pairing-based signature which Shor\'s algorithm ' +
           'breaks.' },
    { key: 'webauthn', surface: 'WebAuthn passkeys',
      how: 'The AUTHENTICATOR signs, and takes the first algorithm in ' +
           '`webauthn.algorithms` it supports — so a list with ML-DSA ' +
           'first makes an ML-DSA credential wherever the authenticator ' +
           'can. The composites carry provisional COSE identifiers and are ' +
           'requested only where an administrator ticks them.' }
  ]);

// The rest of the section's sentences that are this file's (#2755). The
// composite count is a PARAMETER: "the six COMPOSITES" was written when
// there were six, and stayed when there were seven.
const PQ_PROSE: Readonly<Record<string, string>> = Object.freeze({
  algorithmsWhat: 'ML-DSA is FIPS 204 and SLH-DSA is FIPS 205 — a lattice ' +
    'signature and a hash-based one, which are different bets and are ' +
    'both here for that reason. The {{count}} COMPOSITES are ' +
    'draft-ietf-jose-pq-composite-sigs\': one ML-DSA signature and one ' +
    'traditional signature over the same message, both of which must ' +
    'verify, so the pair is no weaker than its stronger half. Each ' +
    'carries a DOMAIN SEPARATOR into both the composite message and the ' +
    'ML-DSA context string, which is what stops a signature made for one ' +
    'composite being replayed as another.',
  // An XML row's `how` while the surface's algorithm waits for its key
  // (#2767), in place of the one in `PQ_SIGNATURES`.
  xmlUncertified: 'This surface is set to sign with {{wanted}}, and this ' +
    'realm holds no certified key for it, so it signs with {{signed}} until ' +
    'it does. The certificate is asked for when the surface signs, not when ' +
    'this page is read. `<surface>.signatureAlgorithm` chooses, or ' +
    '`saml.signatureAlgorithm` where that is empty; a composite must also ' +
    'be listed in `<surface>.xmlComposites`.'
});

// The routes whose answers carry the crypto namespace's prose (#543): the
// report `adminViews.cryptoView()` hands `GET /admin-api/crypto`, which is
// `cryptoJson()`. `/admin-api/keys` and its history are this module's too
// and are NOT listed: their prose is not harvested yet.
const PROSE_ROUTES = ['/admin-api/crypto'];

// One identity service's row: the four verbs, the prose, the keys it holds
// of its own, the envelopes it cites from STANDARDS, and its algorithm table,
// read when it is called.
interface Family {
  name: string;
  signs: string;
  verifies: string;
  encrypts: string;
  decrypts: string;
  hashes: string;
  keys?: string;
  whatItDoesNot?: string;
  envelopes: string[];
  algorithms: () => any[];
}

// One row of a family's algorithm table as the report carries it: a label
// and either a list of identifiers (`values`, chips the translation never
// touches) or a sentence (`how`, prose).
interface AlgorithmRow {
  what: string;
  values: string[];
  how?: string;
}

// A family's `algorithms()` answers its rows in TWO SHAPES, and this is the
// one place that reads both. Most families answer a PAIR, `[label, [ids]]`;
// PKI and the User portal answer `{ what, how }` (a sentence) or
// `{ what, values }` (identifiers), because their rows are mostly sentences.
// `cryptoJson()` once read every row as a pair, so each object row reached
// the answer as `{}` — a label-less, value-less row the page drew as an
// empty header beside a dash — and `prose()` skipped them, so nothing had
// failed. Both now go through this. `computed` (a sentence made from another
// module's table or a setting, not written in this file) is `prose()`'s
// business and is not carried.
/**
 * Reads one algorithm-table row in either shape a family answers.
 *
 * @param row - a `[label, values]` pair or a `{ what, values | how }` object
 * @returns the row as the report carries it, and whether its sentence is
 *   this file's prose
 */
function algorithmRow(row: any): { row: AlgorithmRow, computed: boolean } {
  helpers.log.debug("Entering algorithmRow().");
  if (Array.isArray(row)) {
    helpers.log.debug("Leaving algorithmRow(). A pair.");
    return { row: { what: String(row[0]), values: (row[1] || []).slice(0) },
             computed: false };
  }
  const out: AlgorithmRow = {
    what: String((row && row.what) || ''),
    values: Array.isArray(row && row.values) ? row.values.slice(0) : []
  };
  if (row && typeof row.how === 'string') {
    out.how = row.how;
  }
  helpers.log.debug("Leaving algorithmRow(). An object.");
  return { row: out, computed: !!(row && row.computed) };
}

// Everything a `CryptoMetadata` reads. Named for the modules, because what
// this page reports IS those modules' tables.
interface CryptoMetadataDeps {
  log: typeof helpers.log;
  // The console's HTML escaper, `helpers.xmlEscape`.
  esc: typeof helpers.xmlEscape;
  baseUrlOf: typeof helpers.baseUrlOf;
  stsKeysFor: typeof helpers.stsKeysFor;
  parseBody: typeof helpers.parseBody;
  config: typeof config;
  errorCodes: typeof errorCodes;
  realms: typeof realms;
  admin: typeof admin;
  adminViews: typeof adminViews;
  stsCrypto: typeof stsCrypto;
  // `stsCrypto.xmldsig`, `xmldsig.js` re-exported (own since #363).
  xmldsig: typeof stsCrypto.xmldsig;
  bbs2023: typeof bbs2023;
  spiffeCa: typeof spiffeCa;
  webauthn: typeof webauthn;
  webauthnPolicy: typeof webauthnPolicy;
  totp: typeof totp;
  backupCodes: typeof backupCodes;
  dpop: typeof dpop;
  clientAuth: typeof clientAuth;
  mtls: typeof mtls;
  oauth2: typeof oauth2;
  introspectionJwt: typeof introspectionJwt;
  applicationRegistry: typeof applicationRegistry;
  tlsServer: typeof tlsServer;
  certificateDetails: typeof certificateDetails;
  certificateDialog: typeof certificateDialog;
  certificateViews: typeof certificateViews;
  pqcSupport: typeof pqcSupport;
  pqcBadge: typeof pqcBadge;
  scimAuth: typeof scimAuth;
  ssfEvents: typeof ssfEvents;
  ssfAuth: typeof ssfAuth;
  pki: typeof pki;
  stsKeystore: typeof stsKeystore;
  stsPki: typeof stsPki;
  // THE LAZY REQUIRES (see the header), called where the requires were.
  loadRevocationStatus: () => any;
  loadGnapKeys: () => any;
  loadGnapTokens: () => any;
  loadAcmeJws: () => any;
  loadEstCodec: () => any;
  loadScepCms: () => any;
  loadFederation: () => any;
  loadFederationKeys: () => any;
}

// ---------------------------------------------------------------------------
// THE SLOT `sts_metadata.js` FILLS. See the header for why it is a slot: a
// require in the obvious direction would load the module whose one constraint
// is that it is required LAST.
//
// It is validated when it is installed rather than when it is read, which is
// the rule `admin.js`'s `setLogoutReader()` follows and for the same reason —
// a half-usable list installed quietly would produce a drift report that is
// wrong rather than absent, and a wrong drift report is worse than none.
// ---------------------------------------------------------------------------
let advertisedFamilies = null;

/**
 * `/admin/crypto-metadata` and `/admin/keys`: what this service does with
 * cryptography for every identity service it advertises, with every algorithm
 * table read from the module that performs the algorithm.
 */
class CryptoMetadata {
  /**
   * See the module's `STANDARDS`.
   */
  static readonly STANDARDS = STANDARDS;

  /**
   * The routes whose answers carry this module's prose (#543).
   */
  static readonly PROSE_ROUTES = PROSE_ROUTES;

  // -------------------------------------------------------------------------
  // THE CRYPTO NAMESPACE (#543 phase 2c), the prose of `cryptoJson()`.
  //
  // Most of it is read back off the INSTANCE rather than out of a table —
  // the families, and the hashing, signature and post-quantum sections — so
  // the English extracted is the English the report carries, from the one
  // copy in each. The extractor loads the whole protocol stack first, so
  // every family's lazily-required module is there to be asked.
  //
  // What is deliberately NOT harvested, because it is a NAME or a VALUE:
  //
  //   * a family's `name` and a standard's `name` and `specs` — the names
  //     are `/admin/sts-metadata`'s card names character for character
  //     (`driftReport()` joins on them) and the titles of specifications;
  //   * every `values` chip of a family's algorithm table — algorithm
  //     identifiers, URIs, setting values — except the sentences this file
  //     writes into one (`SENTENCES`) and `backup_codes.ts`'s and
  //     `totp.ts`'s static sentences, read off their reports;
  //   * a label that is ALSO a chip somewhere in the report (none today),
  //     which would translate the chip;
  //   * a `where` that is only a name (`PKCE \`S256\``, `RFC 7638 JWK
  //     Thumbprint`) — kept when it has a word of prose in it;
  //   * the XML tables' labels, the hashes, the states and every other
  //     identifier.
  // -------------------------------------------------------------------------
  /**
   * Extracts the crypto namespace (#543 phase 2c): the families' verbs and
   * algorithm labels, the hashing, signature and post-quantum sentences, the
   * standards' coverage and descriptions, and the templates the report fills.
   *
   * @returns key → English
   */
  static prose(): Record<string, string> {
    helpers.log.debug("Entering CryptoMetadata.prose().");
    const harvest = serverProse.harvest;
    const instance = slot.get();
    // A family's key: its name as the renderer's anchor spells it.
    const slug = function (name: string): string {
      helpers.log.debug("Entering slug().");
      helpers.log.debug("Leaving slug().");
      return String(name).toLowerCase().replace(/[^a-z0-9]+/g, '-')
        .replace(/^-|-$/g, '');
    };
    // A word of prose outside the code spans: a name like `SD-JWT \`_sd_alg\``
    // has none.
    const isProse = function (text: string): boolean {
      helpers.log.debug("Entering isProse().");
      helpers.log.debug("Leaving isProse().");
      return /\b[a-z]{4,}\b/.test(String(text || '').replace(/`[^`]*`/g, ''));
    };
    // Every row, in either shape, read the way `cryptoJson()` reads it. A
    // row's `how` is harvested unless it is `computed` — made from another
    // module's table or a setting, so a value of this process rather than a
    // sentence of this file.
    const tables = instance.families.map(function (row) {
      return row.algorithms().map(algorithmRow);
    });
    const chips = new Set<string>();
    tables.forEach(function (table) {
      table.forEach(function (one) {
        one.row.values.forEach(function (value) {
          chips.add(String(value));
        });
      });
    });
    const families = instance.families.map(function (row, i) {
      return {
        key: slug(row.name),
        signs: row.signs, verifies: row.verifies, encrypts: row.encrypts,
        decrypts: row.decrypts, hashes: row.hashes, keys: row.keys || '',
        whatItDoesNot: row.whatItDoesNot || '',
        algorithms: tables[i].map(function (one) {
          return {
            what: chips.has(one.row.what) ? '' : one.row.what,
            how: one.computed ? '' : (one.row.how || '')
          };
        })
      };
    });
    const hashing = instance.hashing();
    const signatures = instance.signatures();
    const pq = instance.postQuantum();
    const codes = backupCodes.report();
    const out: Record<string, string> = Object.assign({},
      harvest('crypto.sentences', SENTENCES, Object.keys(SENTENCES)),
      harvest('crypto.param', PARAMS, Object.keys(PARAMS)),
      harvest('crypto.keyEstablishment', KEY_ESTABLISHMENT,
              Object.keys(KEY_ESTABLISHMENT)),
      harvest('crypto.standards', STANDARDS, ['coverage', 'what']),
      harvest('crypto.families', families,
              ['signs', 'verifies', 'encrypts', 'decrypts', 'hashes',
               'keys', 'whatItDoesNot', 'what', 'how']),
      harvest('crypto.hashing.fixed', hashing.fixed.map(function (row) {
        return { what: row.what, where: isProse(row.where) ? row.where : '' };
      }), ['what', 'where']),
      harvest('crypto.hashing.weak', hashing.weak.map(function (row) {
        return { why: row.why, where: isProse(row.where) ? row.where : '' };
      }), ['why', 'where']),
      harvest('crypto.signatures.other', signatures.other.map(function (row) {
        return { what: row.what, label: isProse(row.name) ? row.name : '' };
      }), ['what', 'label']),
      // The composites' sentence is a TEMPLATE (its count is read), so it
      // is harvested from `PQ_PROSE` rather than off the report.
      harvest('crypto.pq.algorithms', {
        what: PQ_PROSE.algorithmsWhat,
        independence: pq.algorithms.independence
      }, ['what', 'independence']),
      // The signature surfaces' sentences are `PQ_SIGNATURES`' (#2755); the
      // XML row's `surface` is a template filled per XML surface.
      harvest('crypto.pq.signatures', PQ_SIGNATURES, ['surface', 'how']),
      harvest('crypto.pq', { xmlUncertified: PQ_PROSE.xmlUncertified },
              ['xmlUncertified']),
      harvest('crypto.pq.symmetric', pq.symmetric, ['what', 'strongest']),
      // The recovery-code and TOTP sentences their own modules write, static
      // where they are written; `comparison` and `encoding` reach the
      // report only inside a template here, so they are parameters.
      harvest('crypto.codes', codes,
              ['source', 'atRest', 'comparisonOfAHash']),
      harvest('crypto.param.codes', { comparison: codes.comparison },
              ['comparison']),
      harvest('crypto.param.totp', { encoding: totp.report().encoding },
              ['encoding']));
    helpers.log.debug("Leaving CryptoMetadata.prose(). " +
                      Object.keys(out).length);
    return out;
  }

  // THE IDENTITY SERVICES, built once when the instance is — at load, for the
  // transitional instance, which is when the table was built before.
  /**
   * The identity services and each one's cryptographic profile, built once with
   * the instance.
   */
  readonly families: Family[];

  /**
   * Builds an instance and its table of identity services.
   *
   * @param deps - the modules whose algorithm tables and keys the page reads
   */
  constructor(private readonly deps: CryptoMetadataDeps) {
    deps.log.debug("Entering CryptoMetadata.constructor().");
    this.families = this.buildFamilies();
    deps.log.debug("Leaving CryptoMetadata.constructor().");
  }

  // What the composition root passes: the real modules, as the load-time
  // instance was built from before R2 (#50).
  /**
   * Answers the real modules the composition root passes to the constructor.
   *
   * @returns the dependencies of a default instance
   */
  static defaultDeps(): CryptoMetadataDeps {
    helpers.log.debug("Entering CryptoMetadata.defaultDeps().");
    helpers.log.debug("Leaving CryptoMetadata.defaultDeps().");
    return {
      log: helpers.log,
      esc: helpers.xmlEscape,
      baseUrlOf: helpers.baseUrlOf,
      stsKeysFor: helpers.stsKeysFor,
      parseBody: helpers.parseBody,
      config: config,
      errorCodes: errorCodes,
      realms: realms,
      admin: admin,
      adminViews: adminViews,
      stsCrypto: stsCrypto,
      xmldsig: stsCrypto.xmldsig,
      bbs2023: bbs2023,
      spiffeCa: spiffeCa,
      webauthn: webauthn,
      webauthnPolicy: webauthnPolicy,
      totp: totp,
      backupCodes: backupCodes,
      dpop: dpop,
      clientAuth: clientAuth,
      mtls: mtls,
      oauth2: oauth2,
      introspectionJwt: introspectionJwt,
      applicationRegistry: applicationRegistry,
      tlsServer: tlsServer,
      certificateDetails: certificateDetails,
      certificateDialog: certificateDialog,
      certificateViews: certificateViews,
      pqcSupport: pqcSupport,
      pqcBadge: pqcBadge,
      scimAuth: scimAuth,
      ssfEvents: ssfEvents,
      ssfAuth: ssfAuth,
      pki: pki,
      stsKeystore: stsKeystore,
      stsPki: stsPki,
      loadRevocationStatus: function () {
        return require('../common/revocation_status');
      },
      loadGnapKeys: function () {
        return require('../gnap/gnap_keys');
      },
      loadGnapTokens: function () {
        return require('../gnap/gnap_tokens');
      },
      loadAcmeJws: function () {
        return require('../acme/acme_jws');
      },
      loadEstCodec: function () {
        return require('../est/est_codec');
      },
      loadScepCms: function () {
        return require('../scep/scep_cms');
      },
      loadFederation: function () {
        return require('../federation/federation');
      },
      loadFederationKeys: function () {
        return require('../oidfed/federation_keys');
      }
    };
  }

  // -------------------------------------------------------------------------
  // THE SLOT THIS MODULE FILLS, so that `/admin-api/crypto` can mirror this
  // page without `mgmt-api/admin_api.ts` requiring this file. Rule 3e's test
  // answers yes in both directions and that is why it is a slot rather than a
  // require:
  //
  //   * a require from `admin_api.js` (19) to this module (20a) would MOVE
  //     ROUTES — `tls/tls_server.js`'s six, which this file requires for the
  //     server certificate, ahead of the management API's own routes and of
  //     ldap, scim and spiffe. (It moved this page's own as well until #50's
  //     R1; `common/protocol_stack.ts` registers those at 20a now, wherever
  //     the module is loaded.)
  //   * a require from `admin.js` (18) to this module would CLOSE A CYCLE:
  //     this file requires that one for the shell.
  //
  // It carries one function and is validated when it is installed, for the
  // same reason `setLogoutReader()` is: a page that could be drawn and an API
  // that could not would be the parity rule failing silently, which is the
  // one thing that rule exists to make impossible.
  //
  // It was load-time work with this module's own instance until #50's R2; the
  // slot runs it now, once, for whichever instance is installed.
  // -------------------------------------------------------------------------
  /**
   * Fills the console's crypto reporter slot with the installed instance's
   * report, key list and export, so `/admin-api` can mirror the page.
   *
   * @param instance - the instance being installed
   */
  static wire(instance: CryptoMetadata): void {
    helpers.log.debug("Entering CryptoMetadata.wire().");
    if (typeof admin.setCryptoReporter === 'function') {
      // ONE OBJECT, VALIDATED WHOLE by the setter, which is the shape
      // `setLogoutReader()` uses and for the same reason: a filler that
      // installed the report and not the export would leave
      // `/admin-api/keys` answering and `/admin-api/keys/export` not, which
      // is the parity rule failing silently.
      admin.setCryptoReporter({
        report: instance.cryptoJson.bind(instance),
        keys: instance.keysJson.bind(instance),
        exportKey: instance.exportKey.bind(instance)
      });
    } else {
      // An admin.js without the slot. The PAGE still works — its route is
      // registered by the composition root through `registerRoutes()` and
      // does not go through the slot — and only the API mirror is missing,
      // which is what this line says rather than leaving a 404 to be
      // explained. The branch was for this repository vendored into another
      // one, which ended at #1280.
      log.error(errorCodes.tag('STS-ADMIN-0596') +
                'crypto metadata: this build of admin-ui/admin.ts offers no ' +
                'setCryptoReporter(), so /admin/crypto-metadata is drawn and ' +
                'GET /admin-api/crypto will not answer.');
    }
    helpers.log.debug("Leaving CryptoMetadata.wire().");
  }

  private refused(code, result) {
    const { log, errorCodes } = this.deps;
    log.debug("Entering CryptoMetadata.refused().");
    log.debug("Leaving CryptoMetadata.refused().");
    return errorCodes.mark(result, code);
  }

  // ---------------------------------------------------------------------------
  // THE IDENTITY SERVICES THIS MOCK ADVERTISES, AND WHAT EACH ONE DOES WITH
  // CRYPTOGRAPHY.
  //
  // One row per protocol family on `/admin/sts-metadata`'s cards, and the
  // `name` of each is that page's name for it CHARACTER FOR CHARACTER — that is
  // what `driftReport()` below joins on, so a row renamed here and not there is
  // reported rather than silently unmatched.
  //
  // The four verbs are separated on purpose and are not four ways of saying
  // "uses crypto". A family that SIGNS is minting something a relying party
  // will believe; one that VERIFIES is making a decision it could get wrong;
  // one that ENCRYPTS is protecting somebody else's data with somebody else's
  // key; one that DECRYPTS is holding a private key that a caller can aim
  // ciphertext at. They are different exposures and this service does a
  // different amount of each — federation VERIFIES and barely signs, SAML 2.0
  // does all four — so a table that collapsed them would hide the one
  // distinction a reader came for.
  //
  // `algorithms` is a FUNCTION and never a list, because everything it names is
  // read from the module that performs it at the moment the page is drawn. A
  // family whose algorithms are settable at runtime (SAML 2.0's two encryption
  // settings) therefore shows what this realm is configured with right now
  // rather than what the defaults are.
  //
  // An empty string for a verb means this service does not do it in that
  // family, and every one of those is a documented non-goal rather than an
  // oversight (federation's decrypting a partner's assertion was one until
  // #168 reversed it on 2026-09-23, and SAML 2.0's verifying an AuthnRequest
  // signature until #37 on 2026-09-17). The page prints
  // them as "—" and the `whatItDoesNot` line beside them says which.
  // ---------------------------------------------------------------------------
  private buildFamilies(): Family[] {
    const { log, config, stsCrypto, bbs2023, spiffeCa, webauthn, webauthnPolicy,
            totp, backupCodes, dpop, clientAuth, mtls, oauth2, introspectionJwt,
            applicationRegistry, tlsServer, scimAuth, ssfEvents,
            ssfAuth, pki, loadRevocationStatus, loadGnapKeys,
            loadGnapTokens, loadAcmeJws, loadEstCodec, loadScepCms,
            loadFederation } = this.deps;
    const self = this;
    log.debug("Entering CryptoMetadata.buildFamilies().");
    log.debug("Leaving CryptoMetadata.buildFamilies().");
    return [
      // ----------------------------------------------------------------------
      // PKI MINTS AN X.509 CERTIFICATE FOR SOMETHING THAT IS NOT THIS SERVICE —
      // the first family here that did; ACME, EST and SCEP (below) have done so
      // too since 2026-09-13. TLS issues its own listener certificate and
      // SPIFFE issues SVIDs for workloads it also authenticates; this issues a
      // signing key pair to an APPLICATION (or a person) and hands both halves
      // over.
      //
      // The algorithm tables are read from `common/crypto_impl/x509.js` — the
      // module that performs the encoding — through `common/pki.js`'s
      // `report()`, which is this page's rule applied to its newest family: a
      // list written out here would describe something this service does not do
      // the first time an algorithm was added to that table.
      // ----------------------------------------------------------------------
      {
        // `signs`, `verifies` and `keys` described one three-tier hierarchy
        // PER REALM, ending at the realm's own Root, until 2026-09-17 (#70);
        // it has been one Root for the service since 2026-09-11, and the
        // realm boundary is the Intermediate (`common/CLAUDE.md` 3w).
        name: 'PKI',
        signs: 'CERTIFICATES. The Root signs itself once for the service; ' +
               'it signs an Intermediate per trust realm and one for the ' +
               'process; each Intermediate signs an Issuing CA per use case; ' +
               'and each Issuing CA signs the leaves of its use case — the ' +
               'service\'s own signing and listener keys, and the key pairs ' +
               'issued to applications and people. The signature ' +
               'algorithm is the one chosen for the hierarchy and is ' +
               'constrained by the ISSUER\'s key family rather than the ' +
               'subject\'s, which is the mistake ' +
               '`common/crypto_impl/x509.js`\'s own header spends a paragraph ' +
               'on: importing a key under one digest and signing with ' +
               'another produces a certificate whose declared algorithm and ' +
               'actual signature disagree, and `openssl verify` reports it ' +
               'as a bad signature naming neither.',
        verifies: 'A CERTIFICATE PATH. When an RFC 7523 assertion arrives ' +
                  'carrying an `x5c` header, every link is checked — the ' +
                  'signature, the issuer name and the validity window — and ' +
                  'the path must END AT THE SERVICE ROOT AND PASS THROUGH ' +
                  'THIS REALM\'S OWN INTERMEDIATE. The second half is the ' +
                  'realm boundary: every realm shares the Root, so a chain ' +
                  'that merely reaches it proves nothing about which realm ' +
                  'issued it — and one anchored somewhere else verifies ' +
                  'every link and proves nothing here at all.',
        encrypts: 'Nothing itself. In PRODUCT mode the hierarchy it built is ' +
                  'sealed AES-256-GCM under the key-encryption key, by ' +
                  'common/keystore.js, in the same `sts_keys` row family as ' +
                  'the signing keys — this module hands it over and does not ' +
                  'do the encryption.',
        decrypts: 'Nothing.',
        keys: 'ONE ROOT KEY PAIR FOR THE SERVICE, an Intermediate for each ' +
              'trust realm and one for the process, an Issuing CA under ' +
              'each per use case, plus one per key pair issued. The CA ' +
              'private keys never leave this process. An application\'s ' +
              'DOES: it is handed over once, at issuance, and written onto ' +
              'that application\'s directory ' +
              'entry under `oauthAssertionPrivateKey` — **sealed AES-256-GCM ' +
              'under the same key-encryption key as the hierarchy above it ' +
              'wherever that key outlives the process**, so a directory ' +
              'dump, an ldif file, a database row or a backup holds ' +
              'ciphertext. The console and the management API open it for a ' +
              'caller that holds a credential, because an issued key pair an ' +
              'operator cannot collect is an issued key pair nobody can use. ' +
              'In DEVELOPMENT mode it is written in the clear, where the ' +
              'key-encryption key is ephemeral and would not survive the ' +
              'restart the entry does. This service keeps NO second copy ' +
              'either way. AND SINCE 2026-09-11 A PERSON MAY HOLD ONE TOO, ' +
              'and theirs is handed over once by the issue and NOT KEPT ' +
              '(#3036): their `ou=users` entry holds the certificate and ' +
              'the public key only, so the person is its one holder. A ' +
              'private half an earlier version sealed under ' +
              '`stsAssertionPrivateKey` stays until its key pair is ' +
              'revoked, replaced or expires.',
        hashes: 'SHA-256 by default for the certificate signature, and ' +
                'SHA-384 or SHA-512 where the hierarchy was built with them. ' +
                'SHA-256 again for the certificate thumbprints and for the ' +
                'RFC 7638 JWK thumbprint the issued `kid` is derived from — ' +
                'a kid is derived from the key material everywhere in this ' +
                'service, so two instances cannot publish one name over two ' +
                'keys. **SHA-1 IS OFFERED AND IS MARKED WEAK**: "does my ' +
                'stack refuse a SHA-1 certificate?" is a question a debugger ' +
                'should be able to ask, and nothing defaults to it.',
        // The KEY from STANDARDS, not the display name — the drift check
        // compares these against `STANDARDS`'s `key` in both directions, and
        // 'X.509' was reported as an envelope with no row within a minute of
        // being written. `jwk` is here beside it because what an issued key
        // pair is HANDED OVER as is a JWK Set carrying `x5c` and `x5t#S256`.
        envelopes: ['x509', 'jwk'],
        algorithms: function () {
          log.debug("Entering algorithms().");
          const report = pki.report();
          log.debug("Leaving algorithms().");
          return [
            { what: 'Certificate encoding',
              how: 'X.509 v3, DER, through pkijs and asn1js — ' +
                   'common/crypto_impl/x509.js, the parent project\'s own PKI ' +
                   'code, byte-identical. One encoder for this service and ' +
                   'for that project\'s PKI / X.509 page.' },
            // THE TWO LISTS ARE IDENTIFIERS, so they are `values` — chips the
            // translation never touches — and the weak ones are a list of
            // their own rather than an English suffix on a chip.
            { what: 'CA key algorithms offered',
              values: report.keyAlgorithms.map(function (one) {
                return one.id;
              }) },
            { what: 'Certificate signature algorithms offered',
              values: report.signatureAlgorithms.map(function (one) {
                return one.id;
              }) },
            { what: 'Of those, offered on purpose and marked weak',
              values: report.signatureAlgorithms.filter(function (one) {
                return one.weak;
              }).map(function (one) {
                return one.id;
              }) },
            // `computed`: the sentence is made from `pki.js`'s tier table, not
            // written here, so `prose()` does not harvest it.
            { what: 'The three tiers', computed: true,
              how: report.tiers.map(function (one) {
                return one.label + ' (pathLen ' +
                  (one.pathLen === null || one.pathLen === undefined
                    ? 'unconstrained' : one.pathLen) + ', ' + one.years +
                  ' years)';
              }).join('; ') },
            { what: 'Certificate thumbprint', how: 'SHA-256 over the DER' },
            { what: 'The issued key\'s `kid`',
              how: 'RFC 7638 JWK thumbprint, SHA-256, truncated to 16 ' +
                   'characters' },
            // Two rows rather than one since 2026-09-11, because the one row
            // said `NONE` and the answer is now different in the two
            // directions. Collapsing them would lose exactly the distinction
            // that matters.
            { what: 'Revocation published',
              how: 'RFC 5280 CRLs and RFC 6960 OCSP, ONE OF EACH PER ' +
                   'CERTIFICATE AUTHORITY — a list is signed by an issuer, ' +
                   'so a list per realm would have no valid issuer. Signed ' +
                   'with the CA itself rather than a delegated responder ' +
                   'certificate (RFC 6960 section 4.2.2.2), so a client ' +
                   'verifies with the anchor it already has. Every ' +
                   'certificate this service issues names its own CRL over ' +
                   'plain http and ldap and its responder in an Authority ' +
                   'Information Access — never https or ldaps, which RFC ' +
                   '5280 section 8 says a CA SHOULD NOT write into an ' +
                   'extension.' },
            // **THIS ROW SAID `NONE` UNTIL 2026-09-12** — nothing fetched a CRL
            // and nothing asked a responder, so a certificate revoked on
            // /admin/pki still authenticated here. It is read from the module
            // that performs the check now, which is this page's rule, so it
            // names the policy in force rather than a policy somebody once
            // wrote down.
            { what: 'Revocation checked', computed: true,
              how:
                loadRevocationStatus().describePolicy().sentence },
            { what: 'Revocation check — how a foreign CRL is trusted',
              how: 'Its signature is verified against the ISSUER\'s ' +
                   'certificate (the next certificate up the presented ' +
                   'chain), its issuer name must match, a critical extension ' +
                   'this service does not implement makes it unusable (RFC ' +
                   '5280 section 6.3.3), and it is used until its nextUpdate ' +
                   'or pki.revocationCrlMaxAgeS, whichever is sooner. The ' +
                   'transport is not certificate-checked: the signature is ' +
                   'the authentication, and a CRL server\'s own certificate ' +
                   'commonly chains to the CA being checked. An INDIRECT CRL ' +
                   'is verified against the certificate of the cRLIssuer the ' +
                   'presented certificate names, which must carry cRLSign ' +
                   'and chain to the presented path — taken from the chain, ' +
                   'this service\'s authorities, ' +
                   'pki.revocationCrlIssuersFile, or the caIssuers address ' +
                   'in the CRL\'s own Authority Information Access; a DELTA ' +
                   'against the same signer as its base. Lists are fetched ' +
                   'over http, https or ldaps (plain ldap only when ' +
                   'pki.revocationLdap allows it); an ldaps directory\'s ' +
                   'certificate must chain to node\'s store or ' +
                   'pki.revocationLdapCaFile. A list at an address that is ' +
                   'not dialled is a status that could not be established, ' +
                   'refused under hard-fail (STS-PKI-0188); a certificate ' +
                   'naming no list and no responder is refused in product ' +
                   '(pki.revocationRequireDistributionPoint=auto, ' +
                   'STS-PKI-0190), and one carrying RFC 9608 noRevAvail is ' +
                   'not checked.' },
            { what: 'Revocation check — how a foreign OCSP response is trusted',
              how: 'The request carries a SHA-1 CertID (the RFC 5019 ' +
                   'profile\'s identifier, not a signature) and a 32-octet ' +
                   'nonce. The response must be signed by the certificate\'s ' +
                   'issuer, or by a delegated responder whose certificate ' +
                   'the issuer signed with id-kp-OCSPSigning (RFC 6960 ' +
                   'section 4.2.2.2); a different nonce echoed back is ' +
                   'refused as a replay; thisUpdate and nextUpdate must be ' +
                   'fresh within pki.revocationClockSkewS. A delegated ' +
                   'responder\'s OWN status is looked up on the CRL its ' +
                   'certificate names (never over OCSP) unless it carries ' +
                   'id-pkix-ocsp-nocheck; a revoked one\'s answers are not ' +
                   'used, and an unknown one\'s are not used under ' +
                   'hard-fail.' },
            { what: 'Revocation check — a REGISTERED certificate',
              how: 'A certificate registered rather than presented — an RFC ' +
                   '7523 key\'s x5c, an RFC 7522 certificate, ' +
                   'fedSigningCertificate or a federation partner key\'s ' +
                   'x5c, a certificate in oid4vp.trustedIssuerCertificates — ' +
                   'is checked the same way when it verifies a signature, ' +
                   'its issuers fetched from its own caIssuers address. A ' +
                   'bare key with no certificate has nothing to check and is ' +
                   'reported as such.' },
            { what: 'Where the CA private keys live', computed: true,
              how: report.residency }
          ];
        }
      },
      // THE USER PORTAL: SECRETS AT REST ON THE SERVER, AND ONE PUBLIC
      // CLIENT'S PROOF OF POSSESSION IN THE BROWSER. It signs nothing it
      // issues and issues nothing. On the server it decides whether a
      // presented password or link is the stored one, and its door,
      // `/account-api`, verifies the person's own token on every call.
      //
      // **REWRITTEN FOR #568 (2026-10-12; #543 round 2).** Until then this row
      // described the server-drawn portal: a CSRF token, an HMAC-SHA256 under
      // a per-process key, on every form. That key, the token and the
      // relying-party session cookie it guarded went when the portal became a
      // static application over `/account-api` — a public OAuth client,
      // `sts-user-portal`, with PKCE S256 and a DPoP-bound token held in
      // memory (`portal/CLAUDE.md`, `account-api/CLAUDE.md`). What a page on
      // another site cannot forge now is a DPoP proof by a key no other page
      // holds. The scrypt sentences also named N=2^15 as fixed; it is the
      // default of `security.passwordHashLogN` since 2026-09-12.
      {
        name: 'User portal',
        signs: 'Nothing it issues. The portal mints no token, no assertion ' +
               'and no certificate — it changes credentials rather than ' +
               'minting them. Its runtime, in the browser, signs one thing: ' +
               'an RFC 9449 DPoP proof (ES256) on every `/account-api` call ' +
               'and at the token endpoint, with a P-256 key WebCrypto ' +
               'generated non-extractable for that page load.',
        verifies: 'EVERY `/account-api` CALL, at its gate ' +
                  '(account-api/account_api.ts): the access token is an RFC ' +
                  '9068 `at+jwt` verified under THIS realm\'s signing key ' +
                  '(any generation), its issuer and audience checked, and ' +
                  'its DPoP binding matched by a proof the gate verifies — ' +
                  'never accepted as Bearer. The person it names is the only ' +
                  'account it acts on. Beside that, a PRESENTED PASSWORD (a ' +
                  'change re-proves the current one) against the scrypt hash ' +
                  'on the person\'s own entry, and an ACTIVATION or PASSWORD ' +
                  'RESET link\'s token against the scrypt hash of the one ' +
                  'issued, each compared in constant time through ' +
                  'common/crypto.js. The runtime verifies a JARM ' +
                  'authorization response against the realm\'s JWKS where ' +
                  'the realm sends one. A WebAuthn assertion is verified by ' +
                  'authn/webauthn.js; the runtime only runs the ceremony.',
        encrypts: 'Nothing.',
        decrypts: 'Nothing.',
        keys: 'None on the server. The DPoP key pair lives in the browser: ' +
              'P-256, generated by WebCrypto with its private half ' +
              'non-extractable, held in memory and gone with the page, and ' +
              'every token the portal is issued is bound to its thumbprint. ' +
              'The tokens themselves are signed by the realm\'s ' +
              'authorization server (the OAuth2 / OIDC row). There is no ' +
              'CSRF key any more: the per-process HMAC key went with the ' +
              'CSRF token and the session cookie it guarded (#568).',
        hashes: 'SCRYPT (RFC 7914) for the password and for an activation or ' +
                'reset link\'s token, each with 16 random bytes of salt, at ' +
                'the cost security.passwordHashLogN, passwordHashR and ' +
                'passwordHashP name (N=2^15, r=8, p=1 by default), stored as ' +
                '`$scrypt$N$r$p$salt$hash` so the cost can be raised later ' +
                'without invalidating what is already stored. **NOT a ' +
                'digest**: a password is low-entropy and a fast hash over ' +
                'one is a wordlist away from being the password. SHA-256 in ' +
                'the browser for the PKCE S256 challenge and the DPoP ' +
                'proof\'s `ath`, which are a different job — binding a ' +
                'request to a sign-in and a proof to a token, not ' +
                'protecting a secret at rest.',
        // AN ARRAY, like every other row. Nothing this family protects travels
        // anywhere — every value is at rest in the embedded directory — so the
        // list is empty, and saying that as an empty list rather than as a
        // sentence is what keeps the page able to render it.
        envelopes: [],
        algorithms: function () {
          log.debug("Entering algorithms().");
          log.debug("Leaving algorithms().");
          return [
            { what: 'Password and link token at rest',
              how: 'scrypt, N=32768, r=8, p=1 by default ' +
                   '(security.passwordHash*), 32-byte key, 16-byte random ' +
                   'salt' },
            { what: 'Comparing either', how: 'constant-time equality' },
            { what: 'Access token at /account-api',
              how: 'RFC 9068 at+jwt, verified under this realm\'s signing ' +
                   'key, DPoP-bound' },
            { what: 'DPoP proof (browser)',
              how: 'ES256 with a non-extractable WebCrypto P-256 key per ' +
                   'page load' },
            { what: 'PKCE', how: 'S256' }
          ];
        }
      },
      // REPORTING (#956) mints nothing. The browser signs the DPoP proof,
      // the gate verifies the access token, and a stored result is named
      // by the SHA-256 of its bytes.
      {
        name: 'Reporting',
        signs: 'Nothing a report issues. The runtime, in the browser, ' +
               'signs one thing: an RFC 9449 DPoP proof (ES256) on every ' +
               '`/report-api` call and at the token endpoint, with a P-256 ' +
               'key WebCrypto generated non-extractable for that page load.',
        verifies: 'EVERY `/report-api` CALL, at its gate ' +
                  '(report/report_api.ts): the access token is an RFC 9068 ' +
                  '`at+jwt` verified under THIS realm\'s signing key (any ' +
                  'generation), its issuer and audience checked, and its ' +
                  'DPoP binding matched by a proof the gate verifies — ' +
                  'never accepted as Bearer. The runtime verifies a JARM ' +
                  'authorization response against the realm\'s JWKS where ' +
                  'the realm sends one.',
        encrypts: 'Nothing.',
        decrypts: 'Nothing.',
        keys: 'None on the server. The DPoP key pair lives in the ' +
              'browser: P-256, generated by WebCrypto with its private ' +
              'half non-extractable, held in memory and gone with the ' +
              'page. The tokens themselves are signed by the realm\'s ' +
              'authorization server (the OAuth2 / OIDC row).',
        hashes: 'SHA-256 of a finished report\'s bytes, stored beside ' +
                'them (`sts_report_artifacts.sha256`) and checked when the ' +
                'result is read back. SHA-256 in the browser for the PKCE ' +
                'S256 challenge and the DPoP proof\'s `ath`.',
        envelopes: [],
        algorithms: function () {
          log.debug("Entering algorithms().");
          log.debug("Leaving algorithms().");
          return [
            { what: 'Access token at /report-api',
              how: 'RFC 9068 at+jwt, verified under this realm\'s signing ' +
                   'key, DPoP-bound' },
            { what: 'DPoP proof (browser)',
              how: 'ES256 with a non-extractable WebCrypto P-256 key per ' +
                   'page load' },
            { what: 'PKCE', how: 'S256' },
            { what: 'Stored report bytes',
              how: 'SHA-256, kept with the artifact and checked on read' }
          ];
        }
      },
      // OpenPGP (#1955 P6): a person's key, verified once with a proof of
      // possession and published; mail encrypted to it, or to an S/MIME
      // certificate. Nothing is signed: DKIM signs the outer message.
      // `common/crypto.js` section 19 is all of it.
      {
        name: 'OpenPGP',
        signs: 'Nothing. A registration is the PERSON\'S signature, and ' +
               'an encrypted message is not signed (DKIM signs the outer ' +
               'message, as it signs every message).',
        verifies: 'A PROOF OF POSSESSION at registration: a cleartext ' +
                  'signature (gpg --clearsign) over exactly the challenge ' +
                  'this service issued the person, by a signing-capable ' +
                  'key of the key they register, made after the challenge ' +
                  'was issued (openpgp.signatureSkewS) and valid then; the ' +
                  'key itself neither revoked nor expired, with a valid ' +
                  'user id carrying the entry\'s address. RFC 9580 v6 and ' +
                  'RFC 4880 v4 keys, read by openpgp.js. RFC 9980 composite ' +
                  'keys are read by this service\'s own reader, which ' +
                  'verifies both halves; openpgp.js does not parse them. ' +
                  'An S/MIME certificate is checked for validity, key and ' +
                  'usage, not chained: it only chooses whom a message is ' +
                  'encrypted to.',
        encrypts: 'MAIL, where the person chose it or the realm requires ' +
                  'it (mail.encryptionRequired): PGP/MIME (RFC 3156) to the ' +
                  'key\'s encryption key, as openpgp.js chooses (SEIPD with ' +
                  'AES for a v4 key, AEAD for a v6 one); S/MIME (RFC 8551) ' +
                  'as a CMS EnvelopedData, AES-256-CBC content encryption, ' +
                  'the content key under RSAES-OAEP with SHA-256 or ' +
                  'ECDH (dhSinglePass-stdDH-sha256kdf, AES-256 key wrap). ' +
                  'An ML-KEM certificate (RFC 9935) is a KEMRecipientInfo ' +
                  '(RFC 9629): the content cipher stays AES-256-CBC, and a ' +
                  'runtime that cannot encapsulate does not fall back to ' +
                  'RSA or ECDH.',
        decrypts: 'Nothing.',
        keys: 'None of its own. The person\'s public key is on their ' +
              'entry (stsOpenPgpKey), never a secret key, which ' +
              'registration refuses; a key on a YubiKey OpenPGP card is ' +
              'not told apart from one in a file, so nothing is recorded ' +
              'as hardware-bound.',
        hashes: 'SHA-1 of the lower-cased local part, in z-base-32, as the ' +
                'Web Key Directory names an address (a name the draft ' +
                'fixes, never trusted for integrity). The key\'s ' +
                'fingerprint is the RFC 9580 one (SHA-256 for v6, SHA-1 ' +
                'for v4).',
        envelopes: ['openpgp', 'cms'],
        algorithms: function () {
          log.debug("Entering algorithms().");
          log.debug("Leaving algorithms().");
          return [
            { what: 'Registered key, signing',
              how: 'ML-DSA-65+Ed25519, ML-DSA-87+Ed448 (RFC 9980), then ' +
                   'Ed25519, Ed448, ECDSA P-256/P-384/P-521, RSA of ' +
                   'openpgp.minRsaBits (3072 at least)' },
            { what: 'Registered key, encryption',
              how: 'ML-KEM-768+X25519, ML-KEM-1024+X448 (RFC 9980), then ' +
                   'X25519, X448, ECDH Curve25519 and P-256/P-384/P-521, ' +
                   'RSA of openpgp.minRsaBits' },
            { what: 'Refused',
              how: 'DSA, ElGamal, Brainpool curves, SLH-DSA' },
            { what: 'S/MIME content', how: 'AES-256-CBC (CMS EnvelopedData)' },
            { what: 'S/MIME key transport',
              how: 'RSAES-OAEP SHA-256; ECDH stdDH SHA-256 KDF, AES-256 ' +
                   'wrap; ML-KEM (RFC 9935) as KEMRecipientInfo, ' +
                   'HKDF-SHA-256 and AES-Wrap' },
            { what: 'Web Key Directory name', how: 'SHA-1, z-base-32' }
          ];
        }
      },
      // XACML IS THE ONE FAMILY HERE THAT PERFORMS NO CRYPTOGRAPHY AT ALL, and
      // saying so is the point of the row rather than an admission. A PDP reads
      // a policy and a request and returns a decision; nothing is signed,
      // nothing is verified, nothing is encrypted, and no key is involved
      // anywhere in the decision path. A reader who does not find XACML on this
      // page would reasonably wonder whether the page is incomplete — which is
      // exactly what the drift check between this table and sts_metadata.js's
      // PROTOCOLS exists to prevent, in both directions.
      //
      // What that costs, and it is worth knowing: a decision travels over
      // whatever the transport gives it and carries no integrity of its own.
      // The REMOTE PEP (phase five) is where that matters, and the answer there
      // is the same one: it REGISTERS over mutual TLS and PULLS the repository
      // over the same connection, which is the tls/ family's cryptography and
      // not this one's. The policies it pulls are not signed, so a PEP trusts
      // the transport for them exactly as it trusts it for everything else.
      { name: 'GNAP',
        signs: 'THE FIVE ACCESS TOKEN FORMATS, three of which are not JWTs. ' +
               'jwt-signed goes through the same signer as every other JWT ' +
               'here, its header `typ` gnap-at+jwt (#157); a biscuit is signed with the realm\'s ' +
               'Ed25519 key (Biscuit\'s own block signature); a ZCAP-LD ' +
               'capability carries a Data Integrity proof in the suite ' +
               'gnap.zcapCryptosuite names — mldsa44-jcs-2024 by default, ' +
               'slhdsa128-jcs-2024 with the realm\'s post-quantum key, ' +
               'eddsa-jcs-2022 where the setting names it, or ' +
               'Ed25519Signature2020 for compatibility; a macaroon ' +
               'is an HMAC-SHA256 chain under a key derived per resource ' +
               'server. It also signs an HTTP response with RFC 9421 when a ' +
               'client instance asks for one.',
        verifies: 'EVERY REQUEST A CLIENT INSTANCE MAKES, ' +
                  'by the key it presented: an RFC 9421 HTTP message ' +
                  'signature (with the body covered by an RFC 9530 ' +
                  'Content-Digest), a mutual TLS certificate (revocation ' +
                  'consulted; a chain to the client truststore and a ' +
                  'binding to the application entry under ' +
                  'gnap.mtlsTrust=pki, product\'s default), a detached JWS ' +
                  'over the body or an attached JWS carrying it. A key ' +
                  'rotation is verified under BOTH keys. A resource server ' +
                  'calling introspection or registration is proofed the ' +
                  'same way, and every token format is verified at ' +
                  'introspection.',
        encrypts: 'jwt-encrypted: a signed GNAP JWT inside a JWE — to the ' +
                  'resource server\'s own key (RSA-OAEP-256 or ' +
                  'ECDH-ES+A256KW, with `gnap.jweEnc`) when its application ' +
                  'entry carries one, otherwise `dir` with A256GCM under a ' +
                  'realm-derived key so only this authorization server can ' +
                  'open it.',
        decrypts: 'A jwt-encrypted token encrypted under `dir`, at ' +
                  'introspection. A token encrypted to a resource server\'s ' +
                  'key is opaque here, which is the point of encrypting to ' +
                  'it.',
        keys: 'The client instance\'s key is the client\'s identity — a JWK, ' +
              'a certificate, a certificate thumbprint or a reference to a ' +
              'key on the application entry. A shared symmetric key ' +
              '(gnapSymmetricKey) and a macaroon root key (gnapMacaroonKey) ' +
              'are sealed at rest under the process key-encryption key. The ' +
              'macaroon and dir keys are HKDF-SHA256 derivations of the ' +
              'realm secret with a domain separator each.',
        hashes: 'SHA-256 and SHA-512 for Content-Digest; the section 4.2.3 ' +
                'interaction hash in any Named Information hash method node ' +
                'computes (SHA-2 and SHA-3, truncated forms included); ' +
                'SHA-256 for a JWK thumbprint, a certificate thumbprint and ' +
                'a remembered approval\'s digest; SHA-256 of the access ' +
                'token for `ath` in a JWS proof.',
        whatItDoesNot: 'IT DOES NOT ACCEPT AN UNPROOFED REQUEST FOR A BOUND ' +
                       'TOKEN, and there is no setting that makes it: a GNAP ' +
                       'key proof is the protocol rather than a hardening ' +
                       'option. What is optional is a BEARER token, which ' +
                       'gnap.bearerTokens turns off. Macaroon third-party ' +
                       'caveats, Biscuit third-party blocks and ZCAP ' +
                       'invocation proofs are not implemented.',
        envelopes: ['httpsig', 'jws', 'jwe', 'jwt', 'jwk', 'thumbprint', 'mtls',
                    'tls',
                    'macaroon', 'biscuit', 'dataintegrity'],
        algorithms: function () {
          log.debug("Entering algorithms().");
          // Required HERE rather than at the top: this module is 20a in the
          // require order and GNAP is 23d. The libraries register no route, so
          // loading them early would move nothing — but the biscuit format
          // loads its native engine, and a report nobody opened should not
          // pay it.
          const gnapKeys = loadGnapKeys();
          const gnapTokens = loadGnapTokens();
          log.debug("Leaving algorithms().");
          return [
            ['Access token formats', gnapTokens.FORMATS],
            ['Key proofing methods', gnapKeys.PROOF_METHODS],
            ['Key formats', gnapKeys.KEY_FORMATS.concat(['reference'])],
            ['HTTP message signature algorithms',
             Object.keys(stsCrypto.HTTP_SIGNATURE_ALGORITHMS)],
            ['Content-Digest algorithms',
             stsCrypto.CONTENT_DIGEST_ALGORITHMS],
            ['jwt-encrypted content encryption, through gnap.jweEnc',
             [String(config.value('gnap.jweEnc') || 'A256GCM')]]
          ];
        } },

      { name: 'OpenID Federation',
        signs: 'Every federation statement a realm makes — its Entity ' +
               'Configuration, its Subordinate Statements, the Trust Marks ' +
               'it issues, and its resolve, Trust Mark Status and ' +
               'Historical Keys responses — as typed JWTs (RFC 8725 3.11) ' +
               'with the realm\'s Federation Entity Key, a key kept apart ' +
               'from every protocol key (OpenID Federation 1.1 3.1.1).',
        verifies: 'Every statement of a Trust Chain against the keys the ' +
                  'statement above it names, and the last against the keys ' +
                  'CONFIGURED for the Trust Anchor (10.2); an Entity ' +
                  'Configuration against its own keys; a Trust Mark ' +
                  'against its issuer\'s keys as established through the ' +
                  'issuer\'s own chain (7.3), and its delegation against ' +
                  'the owner the anchor names (7.2.2). The kid must name ' +
                  'exactly one key; HMAC and none are refused.',
        encrypts: 'Nothing.',
        decrypts: 'Nothing.',
        keys: 'One Federation Entity Key table per realm (oidfed.signingAlg, ' +
              'ES256 by default, ML-DSA offered), on the realm\'s ou=oidfed ' +
              'entry with the private halves sealed under the ' +
              'key-encryption key wherever keys persist; a next key ' +
              'published ahead, retired keys published through ' +
              'oidfed.keyOverlapDays and kept for the Historical Keys ' +
              'endpoint for good, their private halves dropped at ' +
              'retirement. The pinned keys of each Trust Anchor and ' +
              'subordinate are public keys in the register.',
        hashes: 'SHA-256 for the RFC 7638 thumbprint each key\'s kid is, and ' +
                'to name a register entry after the entity or mark it is ' +
                'about.',
        whatItDoesNot: 'It does not authenticate a client at a federation ' +
                       'endpoint (8.8 — "none" is the default and the only ' +
                       'method here), and it signs no federation statement ' +
                       'with a protocol key or the other way round.',
        envelopes: ['jws', 'jwt', 'jwk', 'thumbprint'],
        algorithms: function () {
          log.debug("Entering algorithms().");
          const statement = require('../oidfed/entity_statement');
          const held = require('../common/helpers');
          log.debug("Leaving algorithms().");
          return [
            ['Federation Entity Key algorithms offered',
             held.FEDERATION_KEY_ALGS.slice(0)],
            ['This realm\'s new keys, through oidfed.signingAlg',
             [String(config.value('oidfed.signingAlg') || 'ES256')]],
            ['Signatures verified in federation statements',
             statement.acceptedAlgorithms()]
          ];
        } },

      { name: 'XACML',
        signs: 'Nothing. A decision is not a token and carries no signature.',
        verifies: 'Nothing in the decision path. The remote PEP\'s client ' +
                  'certificate is verified by the TLS layer (see TLS / ' +
                  'mutual TLS), not here.',
        encrypts: 'Nothing.',
        decrypts: 'Nothing.',
        keys: 'None. No key of any kind takes part in reaching a decision.',
        hashes: 'ONE, AND IT IS NOT SECURITY. The remote PEP\'s sync token ' +
                'is a SHA-256 over the documents of every enabled policy ' +
                'plus which one is the root — a cheap way for a PEP to ask ' +
                '"has anything changed" and get a 304, and nothing more. It ' +
                'authenticates nothing and is not compared against anything ' +
                'a caller supplies as a credential, so it would still be ' +
                'correct as a CRC.',
        whatItDoesNot: 'It signs no decision, so a decision that travelled ' +
                       'between two processes carries no integrity of its ' +
                       'own and rests entirely on the transport. That is the ' +
                       'position rather than a gap: signing a decision would ' +
                       'need a PEP to hold a key and verify it, and this ' +
                       'service\'s whole premise is that the interesting ' +
                       'part is the policy rather than the plumbing.',
        // THREE ROWS OF THIS TABLE SAY "NOTHING", AND THIS ONE MUST STILL CARRY
        // THE FIELDS. `cryptoJson()` calls `envelopes.slice(0)` and
        // `algorithms()` on every row without checking, deliberately — a row is
        // the whole shape or it is not a row — and this one was missing both
        // from phase one until phase five, which made GET /admin-api/crypto
        // answer 500 rather than reporting a family that does no cryptography.
        // The empty list and the empty table are the right answer here and are
        // what the page draws as an em dash.
        envelopes: [],
        algorithms: function () {
          log.debug("Entering algorithms().");
          log.debug("Leaving algorithms().");
          return [
            ['Nothing is signed, verified, encrypted or decrypted here', []],
            ['The remote PEP sync token, which is a change detector rather ' +
             'than a security mechanism', ['SHA-256']]
          ];
        } },
      // AUTHZEN (#563): the XACML row's position, and the caller's two
      // credentials are verified by the layers that own them.
      { name: 'AuthZEN',
        signs: 'Nothing. A decision is a JSON boolean and carries no ' +
               'signature; the metadata document is not signed ' +
               '(signed_metadata is not produced).',
        verifies: 'The caller\'s credential, by the layer that owns it: a ' +
                  'client certificate by the TLS layer and the client ' +
                  'truststore (see TLS / mutual TLS), an access token by ' +
                  'this realm\'s own JWS verification (see OAuth2 / OIDC), ' +
                  'and under mtls+bearer the token\'s RFC 8705 x5t#S256 ' +
                  'against the certificate presented.',
        encrypts: 'Nothing.',
        decrypts: 'Nothing.',
        keys: 'None of its own. The realm\'s signing keys verify the ' +
              'tokens it accepts, as everywhere else.',
        hashes: 'The SHA-256 thumbprint of the presented certificate, ' +
                'compared with the token\'s cnf under mtls+bearer.',
        whatItDoesNot: 'It signs no decision: a decision rests on the ' +
                       'transport, as an XACML one does.',
        envelopes: [],
        algorithms: function () {
          log.debug("Entering algorithms().");
          log.debug("Leaving algorithms().");
          return [
            ['Nothing is signed, encrypted or decrypted here', []],
            ['The certificate thumbprint a bound token is compared with ' +
             '(RFC 8705)', ['SHA-256']]
          ];
        } },
      // USER-MANAGED ACCESS 2.0 (#1168): AuthZEN's position and AuthZEN's
      // case — every token it accepts or issues is OAuth's, verified and
      // signed by the layers that own them.
      { name: 'UMA 2.0',
        signs: 'Nothing of its own. A requesting party token is an RFC ' +
               '9068 access token the realm signs through the one funnel ' +
               '(see OAuth2 / OIDC); a permission ticket and a persisted ' +
               'claims token are random handles, not signatures.',
        verifies: 'The protection API token (PAT), an access token, by ' +
                  'this realm\'s own JWS verification (see OAuth2 / OIDC), ' +
                  'with its DPoP proof or RFC 8705 certificate binding ' +
                  'where it carries one; a pushed claim_token, an ID ' +
                  'Token from this realm or a declared assertion issuer, ' +
                  'the same way.',
        encrypts: 'Nothing.',
        decrypts: 'Nothing.',
        keys: 'None of its own. The realm\'s signing keys sign the RPT and ' +
              'verify the PAT, as everywhere else.',
        hashes: 'The SHA-256 under which a permission ticket and a ' +
                'persisted claims token are stored, so the store holds no ' +
                'working handle.',
        whatItDoesNot: 'It signs no decision and no permission: a ' +
                       'permission is a claim of the RPT, and the RPT\'s ' +
                       'signature is OAuth\'s.',
        envelopes: [],
        algorithms: function () {
          log.debug("Entering algorithms().");
          log.debug("Leaving algorithms().");
          return [
            ['Nothing is signed, encrypted or decrypted here', []],
            ['The digest a ticket or PCT is stored under', ['SHA-256']]
          ];
        } },
      { name: 'OAuth2 / OIDC',
        signs: 'Every access token and refresh token with ' +
               '`oauth2.accessTokenSigningAlg`, and the ID Token with ' +
               '`oauth2.idTokenSigningAlg` (both ES384 by default; RS256 ' +
               'restores OpenID Connect\'s own ID Token default). A client ' +
               'that registers ' +
               '`id_token_signed_response_alg` gets that algorithm instead, ' +
               'for its ID Token and its back-channel Logout Token alike ' +
               '(section 2.4: the same keys as ID Tokens), ' +
               'out of the shared JWS table — every curve, both Edwards ' +
               'curves, and the post-quantum and composite ones. A signed ' +
               'UserInfo response the same way, plus the HMAC family (signed ' +
               'with that client\'s own `client_secret`, which is why it ' +
               'needs no published key) and `none`. **AND AN RFC 9701 JWT ' +
               'INTROSPECTION RESPONSE** (2026-09-13), typed ' +
               '`token-introspection+jwt`, in RS256 or the ' +
               '`introspection_signed_response_alg` the resource server ' +
               'registered — the same table and the HMAC family, never ' +
               '`none`. **AND A RESOURCE RESPONSE** (#178): an RFC 9421 ' +
               'HTTP message signature tagged `fapi-2-response`, with the ' +
               'realm key `oauth2.httpSignatureResponseAlg` names (ES384 by ' +
               'default; ML-DSA offered), over the response and, by `;req`, ' +
               'the request it answers.',
        verifies: 'A REQUEST OBJECT (RFC 9101, 2026-09-13), signed by the ' +
                  'client with a key it registered or with its secret, and ' +
                  'DECRYPTS one encrypted to this realm\'s published `use: ' +
                  '"enc"` RSA or EC key or to that secret. DPoP proofs (RFC ' +
                  '9449), `private_key_jwt` and `client_secret_jwt` client ' +
                  'assertions, and every access token it is handed at a ' +
                  'protected endpoint — against its own JWKS, with ' +
                  '`oauth2.clockSkewS` applied. **AND AN XML SIGNATURE**, ' +
                  'which is the one thing in this family that is not a JWS: ' +
                  'RFC 7522 puts a SAML 2.0 assertion in the same two ' +
                  'request parameters RFC 7523 puts a JWT in, so the token ' +
                  'endpoint verifies an enveloped XML Signature over a ' +
                  '<saml:Assertion> through the same vendored engine ' +
                  '`/saml2` signs with. It is checked against a certificate ' +
                  'REGISTERED against the asserting party and never against ' +
                  'one that merely chains to this realm\'s CA — which is ' +
                  'stricter than the `x5c` path RFC 7523 allows, because a ' +
                  'chain proves the realm issued a key and says nothing ' +
                  'about which application holds it. **AND A SIGNED ' +
                  'RESOURCE REQUEST** (#178): an RFC 9421 signature tagged ' +
                  '`fapi-2-request` at every resource server, with the key ' +
                  'its keyid names in the client\'s registered jwks or ' +
                  'jwks_uri, and the request\'s RFC 9530 Content-Digest.',
        encrypts: 'A UserInfo response for a client that registered ' +
                  '`userinfo_encrypted_response_alg`, and a JWT ' +
                  'introspection response for one that registered ' +
                  '`introspection_encrypted_response_alg`: JWE compact, ' +
                  'RSA-OAEP or ECDH-ES to the client\'s own key, a Nested ' +
                  'JWT when signed. **AND EVERY REFRESH TOKEN** ' +
                  '(2026-09-12): the signed JWT is sealed as a nested JWT ' +
                  '(`cty: JWT`, RFC 7519 section 11.2) to THIS REALM\'s own ' +
                  'keys, under `oauth2.refreshTokenEncryptionAlg` and `…Enc` ' +
                  '— any key management algorithm the shared JWE table ' +
                  'implements, to the realm\'s RSA key, EC key or a secret ' +
                  'of its own. No client ever sees or needs those keys.',
        decrypts: 'A JWE encrypted to this service\'s RSA key, RSA-OAEP-256 ' +
                  'only — a shorter list than it encrypts with on purpose, ' +
                  'because it holds no EC private key to agree with. **AND A ' +
                  'REFRESH TOKEN**, under whichever algorithm its own header ' +
                  'names, before the refresh grant, introspection, ' +
                  'revocation or token exchange reads anything in it; an ' +
                  'unencrypted refresh token is refused.',
        hashes: '`at_hash` and `c_hash` are the left half of the SHA-256 of ' +
                'the token; PKCE `S256` is SHA-256 over the verifier; ' +
                '`cnf.jkt` is an RFC 7638 JWK Thumbprint (SHA-256) and ' +
                '`cnf["x5t#S256"]` is the SHA-256 of the client ' +
                'certificate\'s DER.',
        whatItDoesNot: 'It verifies no access token it did not issue, except ' +
                       'at UserInfo. A client\'s `jwks_uri` is fetched ' +
                       '(#120) only under the outbound policy, and only for ' +
                       'a client that registered no inline `jwks`.',
        envelopes: ['jws', 'jwe', 'jwk', 'jwt', 'thumbprint', 'dpop', 'mtls',
                    'pkce', 'httpsig'],
        algorithms: function () {
          log.debug("Entering algorithms().");
          log.debug("Leaving algorithms().");
          return [
            ['Tokens this service mints by default', ['RS256']],
            ['Resource response signatures (RFC 9421, ' +
             'oauth2.httpSignatureResponseAlg)',
             [String(config.value('oauth2.httpSignatureResponseAlg') ||
                     'ES256')]],
            // Narrowed BY THE FUNCTION DISCOVERY NARROWS WITH
            // (`helpers.publishedSigningAlgs()`, which is
            // `narrowSigningAlgs()` over the one member): the page and the
            // discovery document are the same table read twice. A copy of
            // the narrowing here drifted once already — ES256K left the
            // accept lists in product and stayed on this page (ASVS 5.0.0
            // 11.6.1).
            ['ID Token, when a client registers one',
             helpers.publishedSigningAlgs(
               'id_token_signing_alg_values_supported',
               oauth2.ID_TOKEN_SIGNING_ALGS)],
            ['UserInfo response',
             helpers.publishedSigningAlgs(
               'userinfo_signing_alg_values_supported',
               oauth2.USERINFO_SIGNING_ALGS)],
            ['JWT introspection response (RFC 9701)',
             helpers.publishedSigningAlgs(
               'introspection_signing_alg_values_supported',
               introspectionJwt.SIGNING_ALGS)],
            // Narrowed to what the realm OFFERS (`keys.offerKemEncryption`,
            // 2026-09-28), as discovery is.
            ['JWT introspection response encryption (RFC 9701)',
             helpers.offeredJweAlgs(introspectionJwt.ENCRYPTION_ALGS)],
            ['Request object signature (RFC 9101)',
             helpers.publishedSigningAlgs(
               'request_object_signing_alg_values_supported',
               applicationRegistry.REQUEST_OBJECT_SIGNING_ALGS)],
            // Narrowed to the ML-KEM and HPKE algs the realm holds a key
            // for (#82), as discovery is.
            ['Request object decryption (RFC 9101)',
             helpers.decryptableJweAlgs(
               applicationRegistry.REQUEST_OBJECT_ENCRYPTION_ALGS)],
            ['DPoP proof',
             helpers.publishedSigningAlgs(
               'dpop_signing_alg_values_supported', dpop.SIGNING_ALGS)],
            ['Client assertion', clientAuth.SYMMETRIC_METHODS
              .concat(clientAuth.ASYMMETRIC_METHODS)],
            // **OUT IS THE ASYMMETRIC HALF AND IN IS THE WHOLE TABLE, AND THEY
            // WERE THE SAME LIST UNTIL crypto.js GREW ONE.** This row read
            // `JWE_ALGS` and was right while that constant held only the RSA
            // and ECDH families; the day the AESKW, AESGCMKW, PBES2 and `dir`
            // families arrived it started advertising, on the page that is
            // meant to describe what this service DOES, key management no
            // outward surface here will ever use — both callers of
            // `encryptJweCompact()` encrypt to a recipient's published key and
            // hold no shared secret with it, which is the argument
            // `JWE_ASYMMETRIC_ALGS` exists to carry. `userinfo_encryption_alg_
            // values_supported` never moved, and `tests/protocol/admin_api.js`
            // is what compared the two.
            ['JWE key management (out)', helpers.offeredJweAlgs()],
            ['JWE key management (in)',
             helpers.decryptableJweAlgs(stsCrypto.JWE_DECRYPT_ALGS)],
            ['JWE content encryption', Object.keys(stsCrypto.JWE_ENCS)],
            // THE REFRESH-TOKEN ENVELOPE (2026-09-12). The WHOLE table rather
            // than the asymmetric half, because this is the one JWE here
            // encrypted to a key THIS SERVICE holds — its own RSA and EC keys
            // and a secret of the realm's — so every family is genuinely in
            // use. Read off the table that performs it, like every row here.
            ['Refresh token encryption (to this realm\'s own keys)',
             stsCrypto.JWE_ALGS]
          ];
        } },

      { name: 'Model Context Protocol (MCP) authorization',
        signs: 'The access token a client presents to an MCP server, and ' +
               'the ID Token, refresh token and identity assertion (ID-JAG) ' +
               'beside it: OAuth 2.0 / OIDC\'s own, above, with the same ' +
               'keys and the same settings.',
        verifies: 'A client assertion by the key in the client\'s metadata ' +
                  'document or registration, a DPoP proof, and an identity ' +
                  'assertion redeemed at a Resource Authorization Server.',
        encrypts: 'The refresh token, as OAuth 2.0 / OIDC does.',
        decrypts: 'The refresh token.',
        hashes: 'PKCE `S256`, SHA-256 over the verifier.',
        whatItDoesNot: 'It signs, reads and carries no MCP message. An MCP ' +
                       'server verifies the access token itself, with this ' +
                       'realm\'s JWK Set.',
        envelopes: ['jws', 'jwe', 'jwk', 'jwt', 'dpop', 'pkce'],
        algorithms: function () {
          log.debug("Entering algorithms().");
          log.debug("Leaving algorithms().");
          return [
            ['Client assertion', clientAuth.ASYMMETRIC_METHODS],
            ['DPoP proof',
             helpers.publishedSigningAlgs(
               'dpop_signing_alg_values_supported', dpop.SIGNING_ALGS)]
          ];
        } },

      { name: 'Federation',
        signs: 'The SAML 2.0 `<AuthnRequest>` it sends a foreign identity ' +
               'provider, enveloped, RSA-SHA256 over exclusive c14n — the ' +
               'same signer every other document here goes through — and ' +
               'the `<LogoutRequest>` that tells a partner of a sign-out ' +
               'here, enveloped or as the Redirect binding\'s detached ' +
               'query signature.',
        verifies: 'THE WHOLE POINT OF THE FEATURE. A partner\'s SAML ' +
                  'Response and the Assertion inside it, each checked ' +
                  'SEPARATELY and each against the certificate configured on ' +
                  'the relationship — never against a certificate the ' +
                  'document carries in its own `ds:KeyInfo`, which is the ' +
                  'check a naive implementation skips. A partner\'s ID Token ' +
                  'as an ordinary JWS against the partner\'s published keys. ' +
                  'A partner\'s SIGN-OUT — a SAML `<LogoutRequest>` or a ' +
                  'Back-Channel Logout Token — against the same configured ' +
                  'keys, and refused unsigned unless the relationship turns ' +
                  '`fedRequireSignedLogout` off, which only development ' +
                  'allows.',
        encrypts: '',
        // Reversed by #168 (2026-09-23): this was empty, and the row said
        // the feature decrypted nothing a partner sent.
        decrypts: 'What a partner encrypts to the relationship\'s own ' +
                  'key: an `<EncryptedAssertion>`, an `<EncryptedID>` or ' +
                  '`<EncryptedAttribute>` inside a verified assertion or a ' +
                  '`<LogoutRequest>`, a WS-Federation token, and a JWE ID ' +
                  'Token or Logout Token — under exactly the one ' +
                  'key-management and one content-encryption algorithm the ' +
                  'relationship accepts. The assertion\'s signature is ' +
                  'verified on its plaintext and the Response\'s on the ' +
                  'ciphertext as it arrived; a JWE must hold a signed JWT. ' +
                  'Every decryption failure is one answer, so the ACS is no ' +
                  'oracle.',
        hashes: 'Whatever the partner\'s `DigestMethod` names, out of the ' +
                'vendored table below.',
        keys: 'One encryption key pair per SAML 2.0, WS-Federation or ' +
              'OpenID Connect relationship, made when the relationship is ' +
              'created: RSA 3072, EC P-256 or EC P-384 under the ' +
              'realm\'s Intermediate, or for OpenID Connect X-Wing or ' +
              'ML-KEM-768, which carry no certificate. Its private half is ' +
              'sealed under ' +
              'the key-encryption key wherever keys persist; a rotation ' +
              'keeps the one it replaced for ' +
              '`federation.encryptionKeyGraceS`, and only the current key ' +
              'is published. What it signs, it signs with the realm\'s ' +
              'signing key.',
        // #167 and #168 (2026-09-23) reversed both halves of what this line
        // said — that the feature decrypted no assertion and consumed no
        // sign-out.
        whatItDoesNot: 'It encrypts nothing it sends, and it polls no ' +
                       'partner about a session: what reaches a session ' +
                       'after sign-in is the partner\'s sign-out, which ' +
                       'ends it, and the SAML `SessionNotOnOrAfter` it ' +
                       'sent at sign-in, which bounds it. In product mode ' +
                       'it refuses a plaintext assertion that crosses the ' +
                       'browser unless the relationship sets ' +
                       '`fedAllowUnencrypted`; AES-CBC and RSA PKCS #1 ' +
                       'v1.5 are refused in every mode. ' +
                       'THE GATE IS ON THE SIGNER AND ON THE ' +
                       'SUBJECT (#109): past a verified signature only the ' +
                       'person the partner\'s subject is linked to is ' +
                       'signed in. This is the one surface here where a ' +
                       'missing check is an authentication bypass for every ' +
                       'protocol in the process — see federation/CLAUDE.md.',
        envelopes: ['xmldsig', 'xmlenc', 'c14n', 'jws', 'jwe'],
        algorithms: function () {
          log.debug("Entering algorithms().");
          // Read from the register that enforces them, like every row here.
          const federation = loadFederation();
          log.debug("Leaving algorithms().");
          return [
            ['Outbound request signature',
             ['http://www.w3.org/2001/04/xmldsig-more#rsa-sha256']],
            ['Inbound signature, any of',
             stsCrypto.xmlSignatureAlgorithms().verified.map(
               function (row) {
                 return row.uri;
               })],
            ['Inbound ID Token', stsCrypto.JWS_ASYMMETRIC_ALGS],
            ['Encryption key types', federation.ENCRYPTION_KEY_TYPES],
            ['XML Encryption key management, one of',
             federation.XML_KEY_MANAGEMENT],
            ['XML Encryption content encryption, one of',
             federation.XML_CONTENT_ENCRYPTION],
            ['JWE key management, one of', federation.JOSE_KEY_MANAGEMENT],
            ['JWE content encryption, one of',
             federation.JOSE_CONTENT_ENCRYPTION],
            ['Refused in every mode', federation.REFUSED_ALGORITHMS]
          ];
        } },

      { name: 'SAML 2.0',
        signs: 'Assertions, Responses, LogoutRequests and the ' +
               'per-service-provider metadata — enveloped, RSA-SHA256, ' +
               'EXCLUSIVE canonicalization, with the `<ds:Signature>` ' +
               'immediately after `<Issuer>` where the schema puts it. The ' +
               'HTTP Redirect binding is signed differently and that is the ' +
               'specification\'s doing rather than this service\'s: it is a ' +
               'DETACHED signature over the octets of the query string, with ' +
               '`SigAlg` naming the algorithm as a parameter.',
        verifies: 'A service provider\'s AuthnRequest, LogoutRequest and ' +
                  'LogoutResponse and ArtifactResolve signatures (since ' +
                  '2026-09-17) — the Redirect binding\'s detached query ' +
                  'signature, the SimpleSign binding\'s over the form ' +
                  'values, or an enveloped one — against the service ' +
                  'provider\'s REGISTERED certificates (RSA, EC, EdDSA, ' +
                  'DSA, ML-DSA, SLH-DSA), never the one in the request; a ' +
                  'consumed metadata document\'s own signature against the ' +
                  'entry\'s certificate or the realm\'s trust anchors; and ' +
                  'its own artifacts. A service ' +
                  'provider\'s `<EncryptedID>` is decrypted rather than ' +
                  'verified.',
        encrypts: 'The assertion in a Response, as `<EncryptedAssertion>`, ' +
                  'and the NameID in a LogoutRequest as `<EncryptedID>` — ' +
                  'per application, to the certificate held on its entry. ' +
                  'SIGNED FIRST AND THEN ENCRYPTED, which is the order every ' +
                  'service provider expects: the signature is inside the ' +
                  'ciphertext and is what survives decryption.',
        decrypts: 'An `<EncryptedID>` a service provider sends in a ' +
                  'LogoutRequest, to the realm\'s RSA key.',
        hashes: 'SHA-256 for the Reference digest; SHA-1 inside ' +
                'RSA-OAEP-MGF1P, because that is what the URI MEANS rather ' +
                'than a choice this service made.',
        whatItDoesNot: 'It does not accept a SHA-1 signature unless ' +
                       'saml.allowSha1Signatures is on — never in product ' +
                       'mode, which also never signs with rsa-sha1, wraps ' +
                       'a key with rsa-1_5 or unwraps one — nor MD5, a MAC ' +
                       'or ' +
                       'a stateful hash-based signature at all. A service ' +
                       'provider it holds no certificate for, with ' +
                       'encryption turned on, gets the assertion IN CLEAR, ' +
                       'loudly, in development, and is refused in product; ' +
                       'one whose metadata publishes an encryption key is ' +
                       'encrypted to in both.',
        envelopes: ['xmldsig', 'xmlenc', 'c14n'],
        algorithms: function () {
          log.debug("Entering algorithms().");
          log.debug("Leaving algorithms().");
          return [
            ['Signature',
             ['http://www.w3.org/2001/04/xmldsig-more#rsa-sha256']],
            ['Inbound signature, any of',
             stsCrypto.xmlSignatureAlgorithms().verified.map(
               function (row) {
                 return row.uri;
               })],
            ['Block cipher (saml2.encryptionAlgorithm)',
             [String(config.value('saml2.encryptionAlgorithm'))]],
            ['Key transport (saml2.keyTransportAlgorithm)',
             [String(mode.valueInForce('saml2.keyTransportAlgorithm'))]],
            ['Block ciphers offered', Object.keys(stsCrypto.BLOCK_CIPHERS)],
            ['Key transports offered', Object.keys(stsCrypto.KEY_TRANSPORTS)]
          ];
        } },

      { name: 'SAML 1.1',
        signs: 'Assertions and Browser/POST Responses, RSA-SHA256 over ' +
               'exclusive c14n, through the same signer. The PLACEMENT ' +
               'differs and the reason is the grammar rather than the ' +
               'crypto: a 1.1 assertion has no `<Issuer>` ELEMENT — in 1.1 ' +
               'the issuer is an ATTRIBUTE — so "after the issuer" is not a ' +
               'position that exists and the signature goes LAST. A Response ' +
               'signs FIRST, ahead of the assertion it carries.',
        verifies: 'Nothing: SAML 1.1 has no request message to verify a ' +
                  'signature on.',
        encrypts: '',
        decrypts: '',
        hashes: 'SHA-256 for the Reference digest.',
        whatItDoesNot: 'SAML 1.1 has no encryption at all — ' +
                       '`<EncryptedAssertion>` arrived with 2.0 — and no ' +
                       'request message to verify a signature on. The ' +
                       'reference URI names `AssertionID` or `ResponseID`, ' +
                       'which is the whole reason the shared signer resolves ' +
                       'an id by SEARCHING for one rather than being told ' +
                       'its name.',
        envelopes: ['xmldsig', 'c14n'],
        algorithms: function () {
          log.debug("Entering algorithms().");
          log.debug("Leaving algorithms().");
          return [
            ['Signature',
             ['http://www.w3.org/2001/04/xmldsig-more#rsa-sha256']]
          ];
        } },

      { name: 'WS-Federation',
        signs: 'The SAML assertion inside the `wresult`, in whichever ' +
               'version the relying party asked for, through the shared ' +
               'signer.',
        verifies: 'Nothing: a sign-in request carries no signature.',
        encrypts: '',
        decrypts: '',
        hashes: 'SHA-256 for the Reference digest.',
        whatItDoesNot: 'It fakes no `wauth` — a demand the session cannot ' +
                       'meet is a step-up, and an AuthenticationMethod is ' +
                       'what the session did — and dereferences no ' +
                       '`wreqptr` — ' +
                       'fetching a URL somebody registered is a server-side ' +
                       'request forgery with a citation attached.',
        envelopes: ['xmldsig', 'c14n', 'wss'],
        algorithms: function () {
          log.debug("Entering algorithms().");
          log.debug("Leaving algorithms().");
          return [
            ['Signature',
             ['http://www.w3.org/2001/04/xmldsig-more#rsa-sha256']]
          ];
        } },

      { name: 'WS-Trust',
        signs: 'The SAML assertion in the RequestSecurityTokenResponse, 1.1 ' +
               'or 2.0, through the shared signer.',
        verifies: 'It READS a requester\'s `<wsse:Security>` credential. ' +
                  'Response encryption uses the application\'s certificate, ' +
                  'a certificate element its recipient expression selects, ' +
                  'or the signer certificate element — not a ' +
                  '`<ds:X509Certificate>` inside an assertion. In product ' +
                  'mode a UsernameToken\'s password is verified against the ' +
                  'person\'s `userPassword`, or an application\'s client ' +
                  'secrets; development believes it, except the reserved ' +
                  '`invalid`.',
        encrypts: 'Named elements of a response, as xenc:EncryptedData, to ' +
                  'the application\'s certificate or the signer certificate ' +
                  'element. The cipher is this family\'s, through ' +
                  'crypto.js; SAML\'s ' +
                  'EncryptedAssertion stays in `saml/saml2.ts`.',
        decrypts: 'Any encrypted element of a request, to this realm\'s ' +
                  'XML Encryption key: an EncryptedData of type Element or ' +
                  'Content, or an EncryptedHeader, through crypto.js.',
        hashes: 'SHA-256 for the Reference digest.',
        // "It polices no delegation" until #543's review: #108 and #186 put
        // `OnBehalfOf` and `ActAs` under the delegation policy.
        whatItDoesNot: 'It does not answer every request for a token for ' +
                       'somebody else: `OnBehalfOf` (impersonation) and ' +
                       '`ActAs` (delegation) are decided by the issuance ' +
                       'policy over the delegation controls on the ' +
                       'requester\'s and the subject\'s entries — refused ' +
                       'in product, recorded as what would have been ' +
                       'refused in development. And it produces no ' +
                       'signed SOAP envelope of its own — see WS-Security ' +
                       'below, which is the row that says what this service ' +
                       'does and does not do with that specification.',
        envelopes: ['xmldsig', 'xmlenc', 'c14n', 'wss'],
        algorithms: function () {
          log.debug("Entering algorithms().");
          log.debug("Leaving algorithms().");
          return [
            ['Signature',
             ['http://www.w3.org/2001/04/xmldsig-more#rsa-sha256']],
            ['Block ciphers offered', Object.keys(stsCrypto.BLOCK_CIPHERS)],
            ['Key transports offered', Object.keys(stsCrypto.KEY_TRANSPORTS)]
          ];
        } },

      { name: 'Kerberos',
        signs: 'A PKINIT reply (#179): the KDCDHKeyInfo, in a CMS ' +
               'SignedData with SHA-256, by the realm\'s KDC certificate ' +
               '(ECDSA by default). Otherwise nothing in the public-key ' +
               'sense. Integrity ' +
               'comes from a keyed checksum (HMAC-SHA1-96, HMAC-SHA-256-128, ' +
               'HMAC-SHA-384-192 or HMAC-MD5) under a key derived from the ' +
               'long-term key for that message\'s key usage number.',
        verifies: 'Pre-authentication — PKINIT\'s signed AuthPack and ' +
                  'its certificate path among it — every AP-REQ ' +
                  'authenticator, and the checksums above. THIS IS THE ' +
                  'ONE DOOR IN THIS SERVICE ' +
                  'THAT REALLY VERIFIES A CREDENTIAL, and it is not a policy ' +
                  'choice: in Kerberos the password IS the key, so a KDC ' +
                  'that accepted anything would still have to pick a key the ' +
                  'client could not guess. The permissiveness moved into the ' +
                  'ACCOUNT POLICY instead — one shared password, an account ' +
                  'created for any name.',
        encrypts: 'Every encrypted part of every message: the AS-REP ' +
                  'enc-part, the ticket, the authenticator, the TGS-REP. AES ' +
                  'in CTS mode with a confounder, or RC4-HMAC.',
        decrypts: 'The same, in the other direction, including a real ' +
                  'service ticket presented at `/authn/spnego`.',
        hashes: 'PBKDF2-HMAC-SHA1 (RFC 3962) or PBKDF2-HMAC-SHA-256/384 (RFC ' +
                '8009) for string-to-key; MD4 (the NT hash) for RC4-HMAC, ' +
                'which is unsalted and is why salt discovery matters only ' +
                'for AES.',
        whatItDoesNot: 'No RSA key transport in PKINIT (the reply key is ' +
                       'always agreed by Diffie-Hellman), and no ' +
                       'post-quantum PKINIT, which nothing standardises. ' +
                       'DES and 3DES are DECODE-ONLY — named so a capture ' +
                       'renders honestly, never performed.',
        envelopes: ['krb5', 'gssapi'],
        algorithms: function () {
          log.debug("Entering algorithms().");
          log.debug("Leaving algorithms().");
          return [['Encryption types performed', self.kerberosEtypes().performed
            .map(function (row) { return row.id + ' ' + row.name; })]];
        } },

      { name: 'SPNEGO',
        signs: 'Nothing of its own. The MIC in a `negTokenResp` is a ' +
               'Kerberos checksum over the negotiation, computed with the ' +
               'mechanism\'s key.',
        verifies: 'The AP-REQ inside the GSS token, through the Kerberos ' +
                  'acceptor — including the replay cache, which is the one ' +
                  'check at this door whose absence would be a security bug ' +
                  'rather than a fidelity one.',
        encrypts: '',
        decrypts: 'The AP-REQ authenticator, under the service\'s long-term ' +
                  'key.',
        hashes: 'Whatever the negotiated encryption type\'s checksum uses.',
        whatItDoesNot: 'It adds no check of its own on top of the ' +
                       'acceptor\'s, and it negotiates no mechanism but ' +
                       'Kerberos v5.',
        envelopes: ['krb5', 'gssapi'],
        algorithms: function () {
          log.debug("Entering algorithms().");
          log.debug("Leaving algorithms().");
          return [['Negotiated mechanism',
                   ['Kerberos v5 (1.2.840.113554.1.2.2)']]];
        } },

      // **`signs` SAID "FROM A SELF-SIGNED AUTHORITY GENERATED AT START" UNTIL
      // 2026-09-17 (#70)**, six days after the X.509 authority became the
      // realm's SPIFFE Issuing CA under the service Root
      // (`spiffe/spiffe_ca.ts`, `spiffe/CLAUDE.md`). The self-signed authority
      // is the FALLBACK of a realm with no hierarchy, and `keyMaterial()`'s
      // `authoritySource` says which one a realm is using.
      { name: 'SPIFFE',
        signs: 'X509-SVIDs, under this realm\'s SPIFFE Issuing CA — a CA ' +
               'under the realm\'s Intermediate and the service Root, so the ' +
               'bundle publishes the Root and an SVID carries the Issuing CA ' +
               'and the Intermediate in its chain. A realm with no hierarchy ' +
               'falls back to a self-signed authority, which is then its own ' +
               'anchor. JWT-SVIDs are ordinary JWS, from a JWT authority ' +
               'generated per start in either mode. Each key type fixes both ' +
               'the certificate signature algorithm and the JWS `alg` — a ' +
               'certificate whose declared algorithm and actual signature ' +
               'disagree parses perfectly and is refused with a message ' +
               'about a signature, naming neither hash.',
        verifies: 'An X509-SVID over mutual TLS on the SPIRE Server API\'s ' +
                  'TCP port, and a JWT-SVID at `ValidateJWTSVID`.',
        encrypts: '',
        decrypts: '',
        hashes: 'SHA-256 over the SVID DER wherever one is recorded, and the ' +
                'certificate signature\'s own digest, which follows the key ' +
                'type.',
        whatItDoesNot: 'It attests no Workload API caller over TCP — ' +
                       'the Unix socket\'s callers and every agent are ' +
                       'attested, and the Workload API\'s specification ' +
                       'says it MUST NOT authenticate. It records no SVID it mints, so ' +
                       'one is revoked only by naming its serial by hand; ' +
                       'revoking the realm\'s SPIFFE Issuing CA on ' +
                       '/admin/pki is what refuses every SVID under it at ' +
                       'the SPIRE Server API. The directory records who ' +
                       'may still be ISSUED one, which is a different ' +
                       'claim. Ed25519 is available for an X509-SVID key ' +
                       '(and a self-signed fallback authority) and NOT for ' +
                       'the JWT authority, ' +
                       'which is a limit of `jsonwebtoken` and not of the ' +
                       'specification.',
        envelopes: ['x509', 'jws', 'jwk', 'mtls'],
        // **TWO ROWS HERE NAMED ONE KEY FOR ANOTHER UNTIL 2026-09-17 (#70).**
        // `X.509 authority in this process` printed `spiffe.x509KeyType`,
        // which decides the key in each SVID and — since the authority became
        // the realm's Issuing CA — the authority's only on the self-signed
        // fallback. The authority's own key type is read off the authority
        // now, as `keyMaterial()` already did. Both settings are read in the
        // AMBIENT realm, so the rows say "this realm".
        algorithms: function () {
          log.debug("Entering algorithms().");
          const authority = (spiffeCa.state().x509Authorities || [])[0];
          log.debug("Leaving algorithms().");
          return [
            ['Key types offered (SVID, fallback authority, JWT authority)',
             spiffeCa.KEY_TYPES.map(function (t) {
               // `', no JWT'` printed `ed25519 (ed25519, no JWT) )` until
               // 2026-09-17 — a closing parenthesis inside the string too.
               return t.id + ' (' + t.sigAlg + (t.jwtAlg ? ', ' + t.jwtAlg
                                                         : ', no JWT') + ')';
             })],
            ['X.509 authority in this realm',
             [authority
               ? serverProse.fill(authority.source === 'pki'
                   ? SENTENCES.spiffeAuthorityPki
                   : SENTENCES.spiffeAuthoritySelfSigned,
                 { keyType: String(authority.keyType) })
               : SENTENCES.spiffeAuthorityNone]],
            ['X509-SVID key in this realm',
             [String(config.value('spiffe.x509KeyType'))]],
            ['JWT authority in this realm',
             [String(config.value('spiffe.jwtKeyType'))]]
          ];
        } },

      { name: 'SCIM',
        signs: 'Nothing. It MINTS no credential — it is the one family here ' +
               'that only ever checks them.',
        // Both modes' truth (#543 round 2): "any password but one passes
        // Basic" was unqualified, and product verifies it.
        verifies: 'A credential in any of the six schemes RFC 7644 section 2 ' +
                  'names. The OAuth ones need a token this service issued ' +
                  'carrying `scim:read` or `scim:write`, and a HOBA ' +
                  'signature is checked against the public key the client ' +
                  'registered. In DEVELOPMENT mode HTTP Digest computes the ' +
                  'response over the one configured password and any ' +
                  'password but one passes Basic; in PRODUCT mode Basic ' +
                  'verifies the password against the person\'s hashed ' +
                  '`userPassword` and Digest is not offered.',
        encrypts: '',
        decrypts: '',
        hashes: 'RFC 7616 Digest: SHA-256, SHA-512-256 and MD5, each with ' +
                'its `-sess` variant, offered strongest first because ' +
                'section 3.7 says so and because a client takes the first it ' +
                'understands. Each is checked against the openssl this ' +
                'process actually has, so a challenge never names an ' +
                'algorithm the server cannot compute.',
        whatItDoesNot: 'It stores no password of its own — the Digest ' +
                       'password is a setting. (`active: false` DOES ' +
                       'disable the account, since 2026-09-17.)',
        envelopes: ['digest', 'hoba', 'jws', 'dpop', 'mtls'],
        algorithms: function () {
          log.debug("Entering algorithms().");
          log.debug("Leaving algorithms().");
          return [
            ['Authentication schemes', scimAuth.SCHEMES.map(function (s) {
              return s.name;
            })],
            ['Digest', (scimAuth.DIGEST_ALGORITHMS || []).map(function (row) {
              return row.token;
            })],
            ['HOBA', ['RSA-SHA256 (algorithm ' +
                      String(scimAuth.HOBA_ALG_RSA_SHA256) + ')']]
          ];
        } },

      { name: 'Shared Signals',
        signs: 'EVERY SECURITY EVENT TOKEN, and it is the document in this ' +
               'service most worth thinking about the algorithm for. A SET ' +
               'records that something HAPPENED and RFC 8417 section 4.1.4 ' +
               'forbids it to expire, so it is read long after it was ' +
               'written — which is the case a harvest-now-decrypt-later ' +
               'argument is actually about. The signature goes through the ' +
               'SAME signer every other JWT here goes through, so ' +
               '`ssf.signingAlgorithm` reaches the whole table: RS256 by ' +
               'default, the PS and ES families, EdDSA, and the post-quantum ' +
               'ones — ML-DSA at three sizes, SLH-DSA at two, and the seven ' +
               'composite ML-DSA + traditional algorithms. An SLH-DSA ' +
               'signature takes up to a second and runs on libuv\'s thread ' +
               'pool, so this service answers throughout and the receiver ' +
               'waits.',
        verifies: 'The access token on every stream management call, ' +
                  'through the same check every other protected endpoint ' +
                  'here uses, and a SET pushed to the console\'s or the ' +
                  'portal\'s own receiver against this service\'s JWKS.',
        encrypts: 'Nothing. SSF has no encrypted-SET profile — RFC 8417 ' +
                  'permits a JWE-wrapped SET and neither this service nor ' +
                  'any deployed transmitter emits one, so what protects an ' +
                  'event in transit is TLS on the delivery endpoint, which ' +
                  'is why the receiver\'s certificate is verified — and, ' +
                  'since #171, verified in product mode whatever ' +
                  '`ssf.pushSkipTlsVerification` says.',
        decrypts: 'Nothing, for the same reason.',
        hashes: 'Whatever the chosen signature algorithm implies, and ' +
                'nothing of its own: a SET carries no digest of anything the ' +
                'way an ID Token carries `at_hash`.',
        whatItDoesNot: 'IT SIGNS BADLY ON PURPOSE WHEN ASKED TO. ' +
                       '`ssf.breakSetSignature` changes ONE CHARACTER of the ' +
                       'signature after signing, so a receiver that does not ' +
                       'verify accepts an event nothing signed. It is a ' +
                       'character rather than a truncation deliberately: a ' +
                       'truncated signature fails the base64url decode and ' +
                       'is reported as a MALFORMED token, which is a ' +
                       'different bug from a bad one for whoever is being ' +
                       'tested. Development mode only: a product realm ' +
                       'ignores it and refuses setting it (#104).',
        envelopes: ['jws', 'jwt', 'jwk', 'dpop', 'tls'],
        algorithms: function () {
          log.debug("Entering algorithms().");
          log.debug("Leaving algorithms().");
          return [
            ['Security Event Tokens, right now',
             [ssfEvents.signingAlgorithm()]],
            ['Any of, through ssf.signingAlgorithm',
             stsCrypto.JWS_ASYMMETRIC_ALGS],
            ['Authentication schemes', ssfAuth.SCHEMES.map(function (one) {
              return one.name;
            })]
          ];
        } },

      // **`verifies` AND `hashes` DESCRIBED DEVELOPMENT MODE AS THE WHOLE
      // SERVICE UNTIL 2026-09-17 (#70)** — "every bind succeeds" and "no
      // `userPassword` is stored" — five days after product mode began
      // verifying binds and authorizing writes, and the LDAP add and modify
      // began storing a scrypt hash like every other door (both 2026-09-12;
      // `ldap/CLAUDE.md`, `common/credentials.ts`). Both modes are stated,
      // as the TOTP and PKI rows state theirs.
      { name: 'LDAP',
        signs: 'Nothing.',
        verifies: 'A simple bind\'s password, in PRODUCT mode, against the ' +
                  'entry\'s scrypt `userPassword` — after refusing an ' +
                  'anonymous bind, any bind on the plain port 389, an empty ' +
                  'password and a DN or address past its failed-bind limit. ' +
                  'Writes are then authorized there (an administrator ' +
                  'anything, anybody else a few attributes of their own ' +
                  'entry) and a read needs a bind. In DEVELOPMENT mode every ' +
                  'bind succeeds — any DN, any password, anonymous, on 389 ' +
                  'and on 636 alike — and nothing is authorized. In both ' +
                  'modes the one password spelled `invalid` is refused, so a ' +
                  'client\'s failure path can be exercised.',
        encrypts: 'The LDAPS listener on 636 is TLS, on the certificate ' +
                  '`tls/tls_server.js` holds — certified under the service ' +
                  'Root — which the main port and the debugger listener ' +
                  'present too. One set of handlers and one store sit behind ' +
                  'both directory ports.',
        decrypts: 'The same connection, in the other direction.',
        hashes: '`userPassword` is stored as a scrypt hash in BOTH modes, ' +
                'through crypto.hashSecret(), whichever door wrote it — an ' +
                'LDAP add or modify included. Product mode refuses a value ' +
                'sent already hashed, which cannot be held to the password ' +
                'policy; development keeps one as given, which is how a ' +
                'directory moves between two instances.',
        whatItDoesNot: 'It answers ONE SASL MECHANISM, EXTERNAL, and only ' +
                       'while 636 asks for a client certificate — the root ' +
                       'DSE publishes `supportedSASLMechanisms` then and ' +
                       'omits it otherwise rather than publishing it ' +
                       'empty, because an LDAP attribute always has at least ' +
                       'one value and an empty one is not a weaker claim, it ' +
                       'is a malformed one. So no GSSAPI bind, and no ' +
                       'StartTLS: 636 is TLS from the first byte.',
        envelopes: ['tls'],
        algorithms: function () {
          log.debug("Entering algorithms().");
          log.debug("Leaving algorithms().");
          return [['LDAPS transport', [SENTENCES.ldapsTransport]]];
        } },

      // **THIS ROW DESCRIBED THE ARRANGEMENT BEFORE 2026-09-11 UNTIL
      // 2026-09-17 (#70)**: three self-signed certificates, none persisted,
      // and a verified client certificate turned into a login nowhere. Since
      // 2026-09-11 every one is a leaf of the service Root (`common/pki.js`,
      // `tls/CLAUDE.md`), and a verified client certificate has been a sign-in
      // since 2026-09-05 — at `GET /tls/sign-in` since 2026-09-16. LDAPS 636
      // asks for no client certificate (`docs/v1.3.x/pki.md`), so it left
      // `verifies`.
      { name: 'PKI / X.509',
        signs: 'Nothing itself — the certificates this service PRESENTS are ' +
               'issued by `common/pki.js` (the PKI row above) over keys made ' +
               'here. The SIGNING certificate is the realm\'s RSA 2048 key, ' +
               'certified twice, by the JOSE and the XML Issuing CAs. The ' +
               'TLS SERVER certificate is issued by the TLS Issuing CA ' +
               'under the process Intermediate, over a key generated at ' +
               'every start, with the subjectAltName that is the only ' +
               'place the names are, because RFC 6125 has said the CN is ' +
               'ignored since 2011. SPIFFE\'s authority is the realm\'s ' +
               'SPIFFE Issuing CA. All of them chain to one Root, which ' +
               'PRODUCT mode keeps in the ' +
               'keystore and DEVELOPMENT mode rebuilds at every start. With ' +
               'no hierarchy, or with `tls.certificateFile` set, the ' +
               'certificate is self-signed or the one supplied.',
        verifies: 'A client certificate presented on the main port (or on ' +
                  'the debugger listener, which asks the same way), against ' +
                  'the truststore\'s anchors (the service Root among them ' +
                  'under `tls.trustIssuedClientCertificates`), with its ' +
                  'revocation checked under `pki.revocationCheck` — and ' +
                  'then `GET /tls/sign-in` turns a verified one into a ' +
                  'SESSION in the realm of the authority that signed it, ' +
                  'while RFC 8705 client authentication binds it to a ' +
                  'token. LDAPS 636 asks for no client certificate.',
        encrypts: 'Every byte on LDAPS 636 and, when `global.https` is on ' +
                  '(every appconfig file in env/ sets it, since 2026-08-30), ' +
                  'on the main port and the debugger listener. The key ' +
                  'exchange is node\'s OpenSSL default; on 636 and the main ' +
                  'port the protocol floor is ' +
                  '`tls.minVersion` (TLS 1.2 by default) and the suites ' +
                  '`tls.ciphers` (node\'s list when empty).',
        decrypts: 'The same.',
        hashes: 'SHA-256, everywhere a certificate is named: over the DER ' +
                'for RFC 8705\'s `x5t#S256` confirmation and `/tls`\'s ' +
                'fingerprint, and over the public key for the SPKI pin the ' +
                'test suite carries.',
        whatItDoesNot: 'The first fetch of the anchor cannot be verified — ' +
                       'there is no plain listener left to fetch it from, so ' +
                       'it is made with verification off. In DEVELOPMENT ' +
                       'mode that fetch is owed again after every restart, ' +
                       'because the Root is rebuilt; in PRODUCT mode, and ' +
                       'with a supplied certificate, it is owed once. An ' +
                       'application\'s certificate is refused as a sign-in: ' +
                       'it is an RFC 8705 client credential.',
        envelopes: ['x509', 'tls', 'mtls'],
        // **THE `Server certificate` ROW SAID "self-signed" UNCONDITIONALLY
        // UNTIL 2026-09-17 (#70)**, a literal beside a certificate that had
        // stopped being one. It is read off the certificate now, as
        // `keyMaterial()`'s signing row is.
        algorithms: function () {
          log.debug("Entering algorithms().");
          const cert = tlsServer.serverCertificate();
          log.debug("Leaving algorithms().");
          return [
            ['Server certificate', [self.listenerCertificateSummary(cert)]],
            ['Certificate binding', [serverProse.fill(
              SENTENCES.pkiCertificateBinding,
              { member: mtls.CONFIRMATION_MEMBER })]]
          ];
        } },

      { name: 'WebAuthn / CTAP',
        signs: 'Nothing. The AUTHENTICATOR signs; this service is the ' +
               'relying party, which is the half that only ever checks.',
        verifies: 'The registration, its attestation statement (packed, ' +
                  'tpm, android-key, android-safetynet, fido-u2f, apple and ' +
                  'compound signatures, COSE ES256/384/512, RS256/384/512, ' +
                  'PS256/384/512, EdDSA and ML-DSA-44/65/87), and every ' +
                  'assertion: the ' +
                  'signature over `authenticatorData || ' +
                  'SHA-256(clientDataJSON)`, against the COSE public key the ' +
                  'credential registered.',
        encrypts: '',
        decrypts: '',
        hashes: 'SHA-256 twice over — the client data hash the signature ' +
                'covers, and the RP ID hash inside the authenticator data ' +
                'that is compared byte for byte against SHA-256 of the ' +
                'origin\'s domain.',
        whatItDoesNot: 'Since #105 it VERIFIES the attestation statement ' +
                       '— all eight WebAuthn Level 3 section 8 formats, the ' +
                       'chain against configured anchors and the FIDO ' +
                       'Metadata Service\'s roots, revocation, and MDS ' +
                       'status reports — under `webauthn.attestationPolicy`, ' +
                       'which is off by default in development only. ' +
                       'The registration offers fewer algorithms than the ' +
                       'verifier ACCEPTS, which is deliberate: what a ' +
                       'platform authenticator actually produces is what a ' +
                       'person came here to see. The one ceremony option ' +
                       'this service also CHECKS is ' +
                       '`webauthn.userVerification`, because the UV flag is ' +
                       'inside the bytes the authenticator signed.',
        envelopes: ['cose', 'webauthn'],
        // ---------------------------------------------------------------------
        // THE OFFERED LIST WAS TYPED HERE UNTIL 2026-09-10 AND IT IS A SETTING
        // NOW.
        //
        // It read `['ES256 (-7)', 'RS256 (-257)']` — correct while the
        // ceremony's `pubKeyCredParams` was a literal in a string in
        // `authn/authn.ts`, and wrong the moment `webauthn.algorithms` could
        // move it. That is precisely the drift this page exists to prevent, so
        // it is read from the module that BUILDS the offer, exactly as the TOTP
        // row below reads `inUse` off the live setting. The ACCEPTED list stays
        // the verifier's own table, because those are two different facts and
        // the gap between them is what the row's last sentence is about.
        // ---------------------------------------------------------------------
        algorithms: function () {
          log.debug("Entering algorithms().");
          log.debug("Leaving algorithms().");
          return [
            ['Offered at registration',
             webauthnPolicy.algorithmsOffered().map(function (name) {
               return name + ' (' + webauthnPolicy.ALG_IDS[name] + ')';
             })],
            ['Accepted at verification',
             Object.keys(webauthn.COSE_ALGS).filter(function (k) {
               // An insecure one only where this realm allows it.
               return webauthn.INSECURE_COSE_ALGS.indexOf(Number(k)) < 0 ||
                 webauthnPolicy.insecureAlgorithmsAllowed();
             }).map(function (k) {
               return webauthn.COSE_ALGS[k] + ' (' + k + ')';
             })],
            ['Curves', Object.keys(webauthn.COSE_CURVES).map(function (k) {
              return webauthn.COSE_CURVES[k];
            })],
            ['User verification',
             [serverProse.fill(webauthnPolicy.requireUserVerification()
               ? SENTENCES.webauthnUvChecked
               : SENTENCES.webauthnUvRequested,
               { mode: webauthnPolicy.settings().userVerification })]]
          ];
        } },

      // ---------------------------------------------------------------------
      // ONE-TIME PASSWORDS (2026-09-10). The row that most needs saying out
      // loud, because it is the one place on this page where SHA-1 is the
      // RECOMMENDED value rather than a legacy one — and the reason is not
      // compatibility with something old, it is that HMAC-SHA-1 over a counter
      // is a keyed MAC and not a collision-resistant digest, so SHA-1's
      // weaknesses do not reach it.
      //
      // The algorithm table is READ FROM `common/totp.ts`, which is this page's
      // whole design: the table lives with the code that performs the
      // algorithm, and `inUse` comes off the live setting so the report says
      // what this deployment actually does rather than what the module can do.
      { name: 'One-time passwords (TOTP)',
        signs: 'Nothing that leaves this service. An HOTP value IS a ' +
               'truncated HMAC — RFC 4226 section 5.3 — so this family ' +
               'computes a keyed MAC and then compares it, which is why the ' +
               'primitive lives in common/crypto.js beside every other ' +
               'signature here rather than in the module that decides the ' +
               'policy.',
        verifies: 'A presented code, by computing the HMAC for every time ' +
                  'step in the skew window and comparing in constant time. ' +
                  'EVERY step is computed even after a match, deliberately: ' +
                  'returning early would make the time taken depend on WHICH ' +
                  'step matched, which is a better oracle than the digit ' +
                  'comparison this bothers to make constant-time. An HOTP ' +
                  'code (RFC 4226, #1955) the same way over the look-ahead ' +
                  'window from its counter, which is then advanced by ' +
                  'compare-and-set in the store. A PSKC seed file\'s ' +
                  'ValueMAC (RFC 6030 section 6.1.1: HMAC-SHA1 or a SHA-2 ' +
                  'MAC over the ciphertext) before its secret is decrypted.',
        encrypts: 'The shared secret at rest, in PRODUCT mode — AES-256-GCM ' +
                  'under the same key-encryption key that protects the ' +
                  'signing keys, through common/keystore.js. In DEVELOPMENT ' +
                  'mode it is stored as base32, because the key-encryption ' +
                  'key there is generated per run and sealing would mean an ' +
                  'authenticator that silently stopped working at the next ' +
                  'restart.',
        decrypts: 'A vendor\'s PSKC seed file (RFC 6030): AES-CBC or AES Key ' +
                  'Wrap under the pre-shared key given with the upload, or ' +
                  'under a key PBKDF2 derives from its password, neither ' +
                  'kept. ' +
                  'The same secret, to verify a code. **THIS IS THE ONE ' +
                  'CREDENTIAL IN THIS SERVICE THAT CAN BE READ BACK** — a ' +
                  'password is a scrypt hash and can only be compared ' +
                  'against, and verifying a one-time code means COMPUTING ' +
                  'it. That is not a weakness in RFC 6238; it is what ' +
                  '"shared secret" means, and it is exactly why this ' +
                  'mechanism is a SECOND factor here and can never be made a ' +
                  'first one.',
        hashes: 'SHA-1, SHA-256 or SHA-512, inside the HMAC and nowhere else.',
        whatItDoesNot: 'It never tells anybody what the current code is, and ' +
                       'it never enrols anybody at a sign-in screen — ' +
                       'enrolment means being shown a secret, so it happens ' +
                       'where the person is already authenticated or holds ' +
                       'an activation link. A drifting TOTP clock is ' +
                       'offered the skew window and nothing else. A ' +
                       'counter-based (HOTP) token is resynchronised from ' +
                       'two consecutive codes, never from one. It never ' +
                       'keeps a seed file\'s key or password, and never ' +
                       'opens a file encrypted to a certificate. HOTP ' +
                       '(RFC 4226) and a PSKC seed (RFC 6030) have no ' +
                       'post-quantum MAC: the MAC is HMAC-SHA-1, SHA-256 ' +
                       'or SHA-512.',
        envelopes: [],
        algorithms: function () {
          log.debug("Entering algorithms().");
          const report = totp.report();
          log.debug("Leaving algorithms().");
          return [
            ['HMAC (the enrolled parameter, not a live one)',
             report.algorithms.map(function (one) {
               return one.inUse
                 ? serverProse.fill(SENTENCES.totpInUse, { name: one.name })
                 : one.name;
             })],
            // `truncation` is `common/totp.ts`'s sentence, computed there
            // from the live digit count, and is left English (#543).
            ['Truncation', [report.truncation]],
            ['Shared secret', [serverProse.fill(SENTENCES.totpSecret, {
              bits: String(report.secretBits), encoding: report.encoding
            })]],
            ['Live settings', [serverProse.fill(SENTENCES.totpLive, {
              digits: String(report.digits), period: String(report.period),
              window: String(report.window)
            })]]
          ];
        } },

      // ---------------------------------------------------------------------
      // YUBICO OTP (#1955 P5). A second one-time password, AES-128-ECB of
      // one block rather than a truncated HMAC. The card name matches
      // sts_metadata.ts. The facts are read from common/yubiotp.ts.
      // ---------------------------------------------------------------------
      { name: 'Yubico OTP',
        signs: 'Nothing that leaves this service, except the HMAC-SHA1 a ' +
               'YK-VAL client checks on /wsapi/2.0/verify. The OTP itself ' +
               'is AES-128-ECB of one 16-byte block, compared after it is ' +
               'decrypted, which is why the primitive lives in ' +
               'common/crypto.js.',
        verifies: 'A presented OTP: the public identity selects the ' +
                  'credential, the block decrypts under its AES-128 key, ' +
                  'the CRC-16 residual is 0xf0b8, and the private identity ' +
                  'matches. The use counter and the session-use counter, ' +
                  'as one value, must be strictly above the last accepted ' +
                  'one. The timestamp is not checked. A YK-VAL request\'s ' +
                  'HMAC-SHA1, in every mode, when yubiotp.ykval is on.',
        encrypts: 'The AES key and the private identity at rest, as one ' +
                  'sealed JSON value, under the key-encryption key, in ' +
                  'product mode. In development mode the key-encryption ' +
                  'key is generated per run, so the value is stored in ' +
                  'the clear and says so.',
        decrypts: 'That sealed value, to check an OTP. The server holds ' +
                  'the AES key, so the sign-in is amr otp and never hwk.',
        hashes: 'Nothing. The CRC is CRC-16, polynomial 0x8408. A YK-VAL ' +
                'signature is HMAC-SHA1.',
        whatItDoesNot: 'It never calls YubiCloud. It never checks the ' +
                       'timestamp. It never enrols a slot while ' +
                       'yubiotp.offered is off, and it never answers ' +
                       'YK-VAL while yubiotp.ykval is off. It never logs ' +
                       'the programming line or a client\'s HMAC key. It ' +
                       'has no post-quantum parameter: the OTP is ' +
                       'AES-128-ECB of one 16-byte block.',
        envelopes: [],
        algorithms: function () {
          log.debug("Entering algorithms().");
          const report = yubiotp.report();
          log.debug("Leaving algorithms().");
          return [
            ['OTP', [String(report.algorithm || '')]],
            ['Alphabet', [String(report.alphabet || '')]],
            ['CRC', [String(report.crc || '')]],
            ['Replay', [String(report.replay || '')]],
            ['YubiCloud', [String(report.cloud || '')]]
          ];
        } },

      // ---------------------------------------------------------------------
      // RECOVERY CODES (2026-09-10). A family that SIGNS NOTHING and verifies
      // no signature, with a row anyway because what it keeps at rest is a set
      // of live credentials.
      //
      // **IT WAS WRITTEN WHEN THE SET WAS ENCRYPTED, AND ITS PROSE SAID SO
      // UNTIL 2026-09-17 (#70).** Since 2026-09-11 a person GENERATES a set on
      // `/portal/mfa`, is shown it once, and each code is stored as a scrypt
      // HASH that nothing can show again (`common/backup_codes.ts`'s header,
      // `common/CLAUDE.md` 3y). The `At rest` row, read from `report()`, had
      // been right since 2026-09-12; `verifies`, `encrypts`, `decrypts`,
      // `hashes` and `whatItDoesNot` were rewritten to match it, and the
      // `Comparison` row now names the hash comparison a running service
      // makes as well as the string one a legacy set still gets.
      //
      // The table is read from `common/backup_codes.ts`, which is this page's
      // design everywhere: the facts live with the code that performs them.
      // ---------------------------------------------------------------------
      { name: 'Recovery codes',
        signs: 'Nothing. There is no MAC and no signature anywhere in this ' +
               'mechanism — a recovery code is a random string checked ' +
               'against a stored hash of one, which is the whole difference ' +
               'from the TOTP row above where the "code" is a truncated HMAC.',
        verifies: 'A presented code, against EVERY entry in the person\'s ' +
                  'set — each a scrypt hash checked with ' +
                  'crypto.verifySecret(), in parallel on libuv\'s thread ' +
                  'pool at the sign-in screen — and all of them are checked even ' +
                  'after a match, so the time taken does not depend on WHICH ' +
                  'code matched. The shape is checked first, so a password ' +
                  'typed into the box is refused on its characters and costs ' +
                  'no hashing at all. An entry written before 2026-09-11 is ' +
                  'the code itself and is compared with ' +
                  'crypto.constantTimeEquals().',
        encrypts: '',
        decrypts: 'Only a set written before 2026-09-11 in PRODUCT mode, ' +
                  'which was sealed AES-256-GCM under the key-encryption key ' +
                  'and is opened through common/keystore.js to check a code. ' +
                  'Nothing written since is encrypted.',
        hashes: 'EVERY CODE, ONE SCRYPT HASH EACH, through ' +
                'crypto.hashSecret() — the same function and stored form as ' +
                'userPassword and stsActivationToken — at the one moment the ' +
                'codes exist in the clear: when the person confirms they ' +
                'have saved them. The hashes are not secret and are stored ' +
                'in the clear as one JSON array on the person\'s entry, with ' +
                'the counts beside it, so a console can say "7 of 10 unused" ' +
                'without walking the array.',
        whatItDoesNot: 'It never shows a stored code again — not to the ' +
                       'console, /admin-api or the person who owns it: a set ' +
                       'is shown ONCE, on the response that generated it, ' +
                       'and is not stored at all until its owner confirms ' +
                       'it. It never generates a set by itself: a person ' +
                       'generates one on /portal/mfa, and enrolling a second ' +
                       'factor only raises a prompt to do so. Confirming a ' +
                       'new set replaces the old one, and an operator\'s ' +
                       'Clear removes a set without issuing another. A set ' +
                       'written by an older build is not migrated. And there ' +
                       'is no counter-based or derived scheme here: these ' +
                       'are random strings and nothing about one code says ' +
                       'anything about the next.',
        envelopes: [],
        algorithms: function () {
          log.debug("Entering algorithms().");
          const report = backupCodes.report();
          log.debug("Leaving algorithms().");
          return [
            ['Generation', [report.source]],
            ['Entropy', [serverProse.fill(SENTENCES.codesEntropy, {
              bits: String(report.bitsPerCode), count: String(report.count),
              length: String(report.length),
              size: String(report.alphabetSize)
            })]],
            ['Alphabet', [serverProse.fill(SENTENCES.codesAlphabet,
                                           { alphabet: report.alphabet })]],
            ['Comparison', [report.comparisonOfAHash,
                            serverProse.fill(SENTENCES.codesLegacyComparison,
                                             { comparison: report.comparison })
                           ]],
            ['At rest', [report.atRest]]
          ];
        } },

      // THE EMAILED CODE AND LINK (#64): random secrets, hashed, and a
      // cookie's digest for the browser binding.
      { name: 'Email codes and links',
        signs: 'Nothing. A code or a link is a random secret checked against ' +
               'a stored hash of one; the message it rides in is signed by ' +
               'DKIM only where the SMTP transport is configured for it (see ' +
               'Mail).',
        verifies: 'A presented code or link token, against the scrypt hash ' +
                  'on the sign-in step, with crypto.verifySecret() on the ' +
                  'worker pool; and a link\'s browser binding, as the ' +
                  'SHA-256 of the cookie set when it was sent.',
        encrypts: '',
        decrypts: '',
        hashes: 'Each secret ONCE, with crypto.hashSecret() (scrypt), when ' +
                'it ' +
                'is minted — the code or token itself is never stored, and ' +
                'the mail channel drops a sent message\'s body. The binding ' +
                'cookie as SHA-256.',
        whatItDoesNot: 'It never counts as a phishing-resistant factor or as ' +
                       'a risk step-up, never mails an address that is not ' +
                       'verified, and never keeps a secret past ten minutes ' +
                       'or a second use.',
        envelopes: [],
        algorithms: function () {
          log.debug("Entering algorithms().");
          log.debug("Leaving algorithms().");
          return [
            ['Code', [SENTENCES.emailCode]],
            ['Link token', [SENTENCES.emailLinkToken]],
            ['At rest', [SENTENCES.emailAtRest]]
          ];
        } },

      // DEVICE BOUND SESSION CREDENTIALS (#725): a browser's proof
      // verified, and two MACs that need no store.
      { name: 'Device Bound Session Credentials',
        signs: 'Nothing. A challenge and a bound cookie are MACs, not ' +
               'signatures: only this service ever checks them.',
        verifies: 'The browser\'s dbsc+jwt proof, through ' +
                  'crypto.verifyCompactJws() with the algorithm pinned: at ' +
                  'registration with the key in its own header, and at ' +
                  'every refresh with the key the session was bound to.',
        encrypts: '',
        decrypts: '',
        hashes: 'The bound key as its RFC 7638 thumbprint, and each ' +
                'challenge as the digest cluster_claims spends it under.',
        whatItDoesNot: 'It never accepts alg none, never a second key for ' +
                       'one session, and never a challenge twice.',
        envelopes: [],
        algorithms: function () {
          log.debug("Entering algorithms().");
          log.debug("Leaving algorithms().");
          return [
            ['Proof', deviceBound.ALGORITHMS.slice()],
            ['Challenge and bound cookie', [SENTENCES.dbscMac]],
            ['Bound key', [SENTENCES.dbscKey]]
          ];
        } },

      { name: 'Verifiable Credentials (OID4VCI / OID4VP)',
        signs: 'An SD-JWT VC as an RS256 JWS with `_sd_alg: sha-256`, and a ' +
               'W3C `ldp_vc` with a `bbs-2023` Data Integrity proof — ' +
               'BLS12-381-SHA-256, which is a pairing-based signature and ' +
               'the only one in this service. Its key is not a JWK and is ' +
               'published as `publicKeyMultibase` rather than being forced ' +
               'into one it does not fit.',
        verifies: 'A wallet\'s proof of possession at the credential ' +
                  'endpoint, which must be an ASYMMETRIC JWS — never a MAC ' +
                  'and never `none` — and a presentation at the verifier, ' +
                  'including a DERIVED bbs-2023 proof, which is what ' +
                  'selective disclosure looks like when it is not an SD-JWT.',
        encrypts: '',
        decrypts: '',
        hashes: 'SHA-256 for every SD-JWT disclosure digest, and inside the ' +
                'BBS ciphersuite for the message mapping.',
        whatItDoesNot: 'It verifies nothing in a credential\'s VALUES, which ' +
                       'are invented, and a verified presentation signs ' +
                       'somebody in only at /authn/wallet, only for a ' +
                       'holder-bound SD-JWT VC this realm issued — never ' +
                       'at the bar door, and never on a foreign issuer\'s ' +
                       'signature.',
        envelopes: ['jws', 'sdjwt', 'dataintegrity', 'did'],
        algorithms: function () {
          log.debug("Entering algorithms().");
          log.debug("Leaving algorithms().");
          return [
            // What the realm signs credentials with now, not a literal (#1368).
            ['Credential signing', [String(
              config.value('oid4vci.credentialSigningAlgorithm') || 'RS256'),
              bbs2023.CRYPTOSUITE]],
            ['Wallet proof of possession', stsCrypto.JWS_ASYMMETRIC_ALGS],
            ['Disclosure digest', ['sha-256']]
          ];
        } },
      // ===== ACME family (acme/) =====
      // ACME (RFC 8555, 2026-09-13). The tables are read LAZILY from
      // acme/acme_jws.ts, which is the module that verifies with them, because
      // acme/ is required at 23e and this file at 20a.
      { name: 'ACME',
        signs: 'Every certificate it hands out, with this realm\'s ACME ' +
               'Issuing CA key, through common/pki.js\'s issueEnrolled(). ' +
               'Nothing else: an ACME response is plain JSON over TLS, and a ' +
               'Replay-Nonce carries an HMAC rather than a signature.',
        verifies: 'Every request\'s flattened JWS, with the account key ' +
                  'named by jwk or kid and only the algorithm the header ' +
                  'named (through common/crypto.js\'s verifyCompactJws); a ' +
                  'key-change\'s inner JWS with the new key; an External ' +
                  'Account Binding\'s HMAC with the key issued under its ' +
                  'kid, in constant time and in every mode; and the CSR\'s ' +
                  'proof of possession in common/cert_enrollment.ts.',
        encrypts: 'The External Account Binding HMAC key, sealed with ' +
                  'AES-256-GCM under the key-encryption key onto the entry ' +
                  'it was issued for, wherever that key outlives the process.',
        decrypts: 'That HMAC key, to verify a binding. Nothing on the wire.',
        keys: 'One ACME Issuing CA key per trust realm under the realm ' +
              'Intermediate; each account\'s public key (RSA of at least ' +
              '2048 bits, P-256/P-384/P-521 or Ed25519), kept as a public ' +
              'JWK and found by its RFC 7638 thumbprint; the client\'s own ' +
              'key for every certificate; and a per-run secret the ' +
              'Replay-Nonce MAC is derived under, shared with forked request ' +
              'workers and never written down.',
        hashes: 'SHA-256 for the account key thumbprint (RFC 7638), for the ' +
                'Replay-Nonce MAC and for each certificate\'s thumbprint on ' +
                'the entry record.',
        whatItDoesNot: 'No private key is ever seen: ACME is CSR-only. A ' +
                       'post-quantum account key is refused, because its key ' +
                       'type has no RFC 7638 thumbprint and an account is ' +
                       'found by its key. A KEM key cannot be certified, ' +
                       'because it cannot sign the proof of possession. The ' +
                       'JWS is the FLATTENED JSON serialization RFC 8555 ' +
                       'requires, which this service reads only here.',
        envelopes: ['jws', 'jwk', 'thumbprint', 'x509', 'tls'],
        algorithms: function () {
          log.debug("Entering algorithms().");
          const acmeJws = loadAcmeJws();
          log.debug("Leaving algorithms().");
          return [
            ['Account key signatures', acmeJws.ACCOUNT_ALGS.slice()],
            ['External Account Binding MACs', acmeJws.EAB_ALGS.slice()],
            ['Revocation reasons accepted from a subscriber',
             Object.keys(acmeJws.REVOCATION_REASONS).map(function (code) {
               return code + ' ' + acmeJws.REVOCATION_REASONS[code];
             })],
            ['Certificate container', ['application/pem-certificate-chain']]
          ];
        } },
      // ===== EST family (est/) ===== EST (RFC 7030, 2026-09-13). The tables
      // are read LAZILY from the modules that use them — est/est_codec.ts for
      // what csrattrs advertises, and `key_material.js` (own since #1280)
      // for what /serverkeygen generates — because est/ is required at 23f
      // and this file at 20a.
      { name: 'EST',
        signs: 'Every certificate it hands out, with this realm\'s EST ' +
               'Issuing CA key, through common/pki.js\'s issueEnrolled() — ' +
               'the same encoder every other certificate here comes from. ' +
               'The certs-only CMS messages it returns are DEGENERATE: a ' +
               'SignedData with certificates and no signer, so they carry no ' +
               'signature of their own and are trusted for the certificates ' +
               'inside them.',
        verifies: 'The PKCS#10 proof of possession — the request\'s ' +
                  'signature with its own public key, classical and ' +
                  'post-quantum, in common/cert_enrollment.ts — and, for ' +
                  'certificate authentication, the client certificate\'s ' +
                  'path to this realm\'s Intermediate and the service Root ' +
                  'with revocation consulted. A /serverkeygen template is ' +
                  'not verified: its key is replaced. A YubiKey PIV key ' +
                  'attestation in the request (#1955, here and over ACME ' +
                  'and SCEP): the slot certificate\'s ECDSA or RSA ' +
                  'signature by the f9 certificate, and the f9 ' +
                  'certificate\'s path to the realm\'s PIV attestation ' +
                  'anchors, through the validation door.',
        encrypts: 'The private key of a server-generated key pair, sealed ' +
                  'with AES-256-GCM under the key-encryption key onto the ' +
                  'entry, wherever that key outlives the process; an ' +
                  'escrowed piv-key-management key (#1955) in every mode, ' +
                  'or not generated at all. It is NOT ' +
                  'encrypted to the client (RFC 7030 section 4.4.1.2): a ' +
                  'request asking for that is refused, and the key travels ' +
                  'inside TLS only.',
        decrypts: 'Nothing on the wire.',
        keys: 'One EST Issuing CA key per trust realm, under the realm ' +
              'Intermediate; the client\'s own key for everything it ' +
              'enrolls; and for /serverkeygen a key pair generated here in ' +
              'the template\'s algorithm (ML-KEM included, for ' +
              'key-encipherment), returned once.',
        hashes: 'SHA-256 for each certificate\'s thumbprint on the entry ' +
                'record.',
        whatItDoesNot: 'Full CMC, tls-unique channel binding (TLS 1.3 has ' +
                       'none) and an encrypted server-generated key. A KEM ' +
                       'key cannot be enrolled with /simpleenroll, because ' +
                       'it cannot sign the proof of possession.',
        envelopes: ['x509', 'tls'],
        algorithms: function () {
          log.debug("Entering algorithms().");
          const codec = loadEstCodec();
          log.debug("Leaving algorithms().");
          return [
            ['CSR signature algorithms advertised by /csrattrs',
             codec.SIGNATURE_ALGORITHMS.map(function (one) {
               return one.name;
             })],
            ['Server-generated key algorithms',
             stsCrypto.certificateKeyAlgorithmIds()],
            ['Private key container', ['PKCS#8 (RFC 5958), base64']],
            ['Certificate container', ['CMS SignedData, certs-only (RFC 5652)']],
            // #1955 P2: what a YubiKey signs its PIV attestations with, per
            // Yubico's PIV attestation page (the f9 key's own algorithm).
            ['PIV attestation signatures verified',
             ['ECDSA with SHA-256', 'RSASSA-PKCS1-v1_5 with SHA-256']]
          ];
        } },
      // ===== SCEP family (scep/) ===== SCEP (RFC 8894, 2026-09-13). Every
      // table is read LAZILY from scep/scep_cms.ts, which performs the
      // algorithms, because scep/ is required at 23g and this file at 20a.
      { name: 'SCEP',
        signs: 'Every certificate it issues, with this realm\'s SCEP Issuing ' +
               'CA key through common/pki.js\'s issueEnrolled(); and every ' +
               'CertRep, with the RA key — CMS SignedData over DER-sorted ' +
               'signed attributes, sha256WithRSAEncryption (SHA-384/512 when ' +
               'the request used them).',
        verifies: 'The requester\'s SignedData signature over its signed ' +
                  'attributes and the messageDigest of the content (SHA-256, ' +
                  'SHA-384, SHA-512; RSA or ECDSA signers are verified, and ' +
                  'an ECDSA one is then refused because no reply can be ' +
                  'encrypted to it); the PKCS#10 proof of possession; for ' +
                  'RenewalReq, GetCert and GetCRL the signer certificate\'s ' +
                  'path to this realm\'s Intermediate with revocation ' +
                  'consulted; and the challenge password, as a constant-time ' +
                  'SHA-256 comparison.',
        encrypts: 'A SUCCESS CertRep\'s certs-only content, to the ' +
                  'requester\'s signer certificate: RSAES-PKCS1-v1_5 key ' +
                  'transport and the AES-CBC key size the request used.',
        decrypts: 'The pkcsPKIEnvelope with the RA private key: ' +
                  'RSAES-PKCS1-v1_5 (through node-forge, because node ' +
                  'refuses PKCS#1 v1.5 private decryption) or RSAES-OAEP, ' +
                  'then AES-128/192/256-CBC. A failed unwrap is replaced by ' +
                  'random key bytes so a padding error and a wrong key are ' +
                  'one answer.',
        keys: 'One SCEP Issuing CA key per trust realm, and one RA key pair ' +
              'per realm — RSA of scep.raKeyAlgorithm, a leaf of that CA, ' +
              'kept in the realm\'s PKI row (sealed with the hierarchy in ' +
              'product mode) and re-issued within thirty days of expiry. The ' +
              'requester\'s key is never seen.',
        hashes: 'SHA-256 of a challenge secret, of a CSR and of a signer key ' +
                'for transaction idempotence; the message digest algorithms ' +
                'above.',
        whatItDoesNot: 'SHA-1 or MD5 signatures, DES or 3DES content ' +
                       'encryption (refused badAlg), a non-RSA requester ' +
                       'key, KeyAgreeRecipientInfo, GetNextCACert and ' +
                       'PENDING.',
        envelopes: ['cms', 'x509'],
        algorithms: function () {
          log.debug("Entering algorithms().");
          const table = loadScepCms().algorithms();
          log.debug("Leaving algorithms().");
          return [
            ['Request digests accepted', table.digests],
            ['Request signatures verified', table.signatures],
            ['Content ciphers accepted', table.ciphers],
            ['Key transports accepted', table.keyTransports],
            ['Refused digests', table.refusedDigests],
            ['Refused ciphers', table.refusedCiphers],
            ['CertRep signature', [table.replySignature]],
            ['CertRep key transport', [table.replyKeyTransport]]
          ];
        } },
    ];
  }

  /**
   * Receives the protocol families `sts_metadata.ts` advertises, for the drift
   * check between the two metadata pages.
   *
   * Anything but an array is ignored and logged under `STS-ADMIN-0595`.
   * @param protocols - the `PROTOCOLS` cards of `sts_metadata.ts`
   */
  setProtocolFamilies(protocols) {
    const { log, errorCodes } = this.deps;
    log.debug("Entering CryptoMetadata.setProtocolFamilies().");
    if (!Array.isArray(protocols)) {
      log.error(errorCodes.tag('STS-ADMIN-0595') +
                'crypto metadata: setProtocolFamilies() was given ' +
                typeof protocols + ' rather than an array, and was ignored. ' +
                'The crypto page will say the drift check did not run.');
      log.debug("Leaving CryptoMetadata.setProtocolFamilies(). Refused.");
      return;
    }
    const named = protocols.filter(function (row) {
      return row && typeof row.name === 'string' && row.name;
    });
    if (named.length !== protocols.length) {
      log.error(errorCodes.tag('STS-ADMIN-0595') +
                'crypto metadata: setProtocolFamilies() was given ' +
                (protocols.length - named.length) + ' row(s) with no name, ' +
                'and was ignored whole. A partial list would produce a drift ' +
                'report that is wrong rather than absent.');
      log.debug("Leaving CryptoMetadata.setProtocolFamilies(). Refused.");
      return;
    }
    advertisedFamilies = named.map(function (row) { return row.name; });
    log.debug("Leaving CryptoMetadata.setProtocolFamilies(). " +
              advertisedFamilies.length + " advertised family/families.");
  }

  // Both directions of drift, the way `/admin/sts-metadata` reports both
  // directions of endpoint drift. `checked: false` means the slot was never
  // filled — which the page says out loud rather than rendering two empty lists
  // that look like a clean bill of health.
  /**
   * Reports drift in both directions: an advertised family with no crypto
   * profile here, and a profile naming a family nobody advertises.
   *
   * @returns `checked` (false when the slot was never filled), the undescribed
   * and stale families, and the envelopes no standard row names
   */
  driftReport() {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering CryptoMetadata.driftReport().");
    if (!advertisedFamilies) {
      log.debug("Leaving CryptoMetadata.driftReport(). The slot was never " +
                "filled.");
      return { checked: false, undescribed: [], stale: [], envelopes: [] };
    }
    const described = self.families.map(function (row) { return row.name; });
    const known = STANDARDS.map(function (row) { return row.key; });
    const report = {
      checked: true,
      // A family this mock advertises with no crypto profile here.
      undescribed: advertisedFamilies.filter(function (name) {
        return described.indexOf(name) < 0;
      }),
      // A profile here naming a family that is not advertised — what a rename
      // produces, and the direction that is otherwise invisible.
      stale: described.filter(function (name) {
        return advertisedFamilies.indexOf(name) < 0;
      }),
      // A family citing an envelope with no row in STANDARDS, which would
      // otherwise render as a dead cross-reference.
      envelopes: []
    };
    // The dedupe compares the ENTRY it pushes. It compared the bare key
    // against entries of the form 'family → key', which never matched, so
    // a family listing one unknown envelope twice was reported twice. Two
    // families citing the same unknown key are still two entries: each is
    // a row to fix.
    self.families.forEach(function (row) {
      (row.envelopes || []).forEach(function (key) {
        const entry = row.name + ' → ' + key;
        if (known.indexOf(key) < 0 && report.envelopes.indexOf(entry) < 0) {
          report.envelopes.push(entry);
        }
      });
    });
    log.debug("Leaving CryptoMetadata.driftReport(). " +
              report.undescribed.length + " undescribed, " +
              report.stale.length + " stale, " +
              report.envelopes.length + " unknown envelope(s).");
    return report;
  }

  // ---------------------------------------------------------------------------
  // THE KEY MATERIAL THIS PROCESS HOLDS, FOR THE AMBIENT REALM.
  //
  // A realm has its own signing key (`realms.keyed()` in helpers.js), so this
  // reads whichever realm the console is being viewed in — the same rule every
  // settings form on this console follows. The TLS certificate is NOT per realm
  // and the table says so, because a TLS handshake has no path to put a realm
  // segment in; the SPIFFE authority IS per realm since 2026-09-11, while its
  // trust domain and sockets are the service's (see the `spiffe` row below).
  //
  // **IT DOES NOT CALL `allSigningKeys()`, AND THAT IS THE ONE THING TO KNOW
  // BEFORE CHANGING THIS FUNCTION.** The post-quantum keys are made on FIRST
  // USE — one SLH-DSA keygen is most of two seconds — so a metadata page that
  // reached for them would spend that on every view, in a realm where nobody
  // had asked for a post-quantum signature. It reads `keys.pqKeys` instead,
  // which is present only once something has brought them into being, and
  // reports honestly which of the two states this realm is in.
  // ---------------------------------------------------------------------------
  // THE SHA-256 OF A CERTIFICATE THIS PAGE LINKS TO, or '' where the key has
  // none (2026-09-13). It is the handle a details dialog is opened by, and it
  // is public for the reason every fingerprint on this page is.
  private certificateFingerprint(pem) {
    const { log, certificateDetails } = this.deps;
    log.debug("Entering CryptoMetadata.certificateFingerprint().");
    if (!pem) {
      log.debug("Leaving CryptoMetadata.certificateFingerprint(). None.");
      return '';
    }
    try {
      log.debug("Leaving CryptoMetadata.certificateFingerprint().");
      return certificateDetails.fingerprintOf(pem);
    } catch (e) {
      log.debug("Caught in CryptoMetadata.certificateFingerprint(): " +
                ((e && e.message) || e));
      log.debug("Leaving CryptoMetadata.certificateFingerprint(). Unreadable.");
      return '';
    }
  }

  // The certificate this realm's JOSE Issuing CA issued over one slot, as a
  // fingerprint. The DEFAULT realm's scope is the empty string, which is what
  // `pki.js` addresses it by.
  private slotCertificateFingerprint(slot, useCase?) {
    const { log, realms, pki } = this.deps;
    const self = this;
    log.debug("Entering CryptoMetadata.slotCertificateFingerprint().");
    let held = null;
    try {
      // `useCase` is `xml` for the XML signer group's slots (#68); every
      // other slot this page asks about is the JOSE Issuing CA's.
      held = pki.publishedCertificateFor(
        realms.currentId() === realms.DEFAULT_ID ? '' : realms.currentId(),
        useCase || 'jose', slot);
    } catch (e) {
      log.debug("Caught in CryptoMetadata.slotCertificateFingerprint(): " +
                ((e && e.message) || e));
      held = null;
    }
    log.debug("Leaving CryptoMetadata.slotCertificateFingerprint().");
    return held ? self.certificateFingerprint(held.certificatePem) : '';
  }

  // ---------------------------------------------------------------------------
  // WHAT THE LISTENER CERTIFICATE IS, IN ONE LINE, READ OFF THE CERTIFICATE
  // (2026-09-17, #70).
  //
  // The PKI / X.509 row printed `RSA 2048, SHA-256, self-signed` as a literal
  // for five days after `common/pki.js` began certifying this key under the
  // service Root — the same drift the signing row in `keyMaterial()` records.
  // So the key, the issuer and the chain are read from the PEM
  // `tls/tls_server.js` presents, by node's own parser: the key's type and
  // size from its public key, and "self-signed" only where the certificate
  // names itself as issuer AND its own key verifies it. The issuer is printed
  // as the certificate spells it rather than as "the service Root", because a
  // `tls.certificateFile` leaf has a chain too and it is not this service's.
  // The signature algorithm is left out: node's X509Certificate does not
  // report one on every version this runs on, and a guess would be the
  // literal again.
  // ---------------------------------------------------------------------------
  /**
   * Describes the TLS listener certificate in one line, read off the
   * certificate: the key's type and size, the issuer or "self-signed", and when
   * it expires.
   *
   * @param cert - the certificate PEM, its chain and its expiry
   * @returns the one-line summary
   */
  listenerCertificateSummary(cert: { certPem?: string; chainPem?: string[];
                                     notAfter?: string }): string {
    const { log, stsCrypto } = this.deps;
    log.debug("Entering CryptoMetadata.listenerCertificateSummary().");
    const held = cert || {};
    const fill = serverProse.fill;
    const notAfter = String(held.notAfter || '');
    let read: import('crypto').X509Certificate | null = null;
    try {
      read = stsCrypto.parseCertificate(String(held.certPem || ''));
    } catch (e) {
      log.debug("Caught in CryptoMetadata.listenerCertificateSummary(): " +
                ((e && e.message) || e));
      read = null;
    }
    if (!read) {
      log.debug("Leaving CryptoMetadata.listenerCertificateSummary(). " +
                "Unreadable.");
      return fill(SENTENCES.listenerUnreadable, { notAfter: notAfter });
    }
    const details: { modulusLength?: number; namedCurve?: string } =
      read.publicKey.asymmetricKeyDetails || {};
    const type = String(read.publicKey.asymmetricKeyType || 'unknown key')
      .toUpperCase();
    const key = details.modulusLength
      ? type + ' ' + details.modulusLength
      : (details.namedCurve ? type + ' ' + details.namedCurve : type);
    let selfSigned = false;
    try {
      selfSigned = read.checkIssued(read) && read.verify(read.publicKey);
    } catch (e) {
      // A key type node's verify() does not take. Not self-signed as far as
      // this line can say, which prints the issuer — the more useful answer.
      log.debug("Caught in CryptoMetadata.listenerCertificateSummary(): " +
                ((e && e.message) || e));
      selfSigned = false;
    }
    const above = (held.chainPem || []).length;
    const issuedBy = read.issuer.split('\n').join(', ');
    // A template per variant (#543): none above it, one, or several.
    const issuer = selfSigned
      ? PARAMS.selfSigned
      : fill(!above ? SENTENCES.listenerIssuedBy
                    : (above === 1 ? SENTENCES.listenerIssuedByChainOne
                                   : SENTENCES.listenerIssuedByChainMany),
             { issuer: issuedBy, n: above });
    log.debug("Leaving CryptoMetadata.listenerCertificateSummary(). " +
              "selfSigned=" + selfSigned);
    return fill(SENTENCES.listenerSummary,
                { key: key, issuer: issuer, notAfter: notAfter });
  }

  /**
   * Describes the key material the ambient realm holds: the signing key, the
   * post-quantum keys, the TLS listener certificate, the SPIFFE authority and
   * the rest.
   *
   * @returns the key material section of the report
   */
  keyMaterial() {
    const { log, stsKeysFor, config, realms, stsCrypto, bbs2023, spiffeCa,
            tlsServer } = this.deps;
    const self = this;
    log.debug("Entering CryptoMetadata.keyMaterial().");
    const keys = stsKeysFor();
    const cert = tlsServer.serverCertificate();
    const spiffe = spiffeCa.state();
    const out = {
      realm: realms.currentId(),
      regeneratedEveryStart: true,
      signing: {
        kty: 'RSA', bits: 2048, alg: 'RS256', kid: String(keys.kid || ''),
        // What the key PUBLISHES, which stopped being a self-signed certificate
        // on 2026-09-11; this string said *self-signed, SHA-256, serial 02,
        // five years* until the certificate became openable from this page and
        // the dialog beside it said otherwise.
        certificate: (keys.certChainPem || []).length
          ? SENTENCES.signingCertificateIssued
          : 'self-signed',
        certificateFingerprint: self.certificateFingerprint(keys.certPem),
        what: SENTENCES.signingWhat
      },
      curveKeys: (keys.extraKeys || []).map(function (one) {
        return { alg: one.alg, kty: one.publicJwk.kty,
                 crv: one.publicJwk.crv || '', kid: one.publicJwk.kid,
                 certificateFingerprint: self.slotCertificateFingerprint(
                   one.publicJwk.crv ? one.alg + ':' + one.publicJwk.crv
                                     : one.alg) };
      }),
      postQuantum: {
        algorithms: stsCrypto.PQ_JOSE_ALGS.slice(0),
        generated: Array.isArray(keys.pqKeys),
        keys: (keys.pqKeys || []).map(function (one) {
          return { alg: one.alg, kty: 'AKP', kid: one.publicJwk.kid,
                   certificateFingerprint:
                     self.slotCertificateFingerprint(one.alg) };
        }),
        what: SENTENCES.postQuantumWhat
      },
      // THE SIGNER GROUPS (#68): the realm's model and, where it has made
      // them, every group key — the classical ones with the ML-DSA key they
      // share a hybrid certificate with. On this page and in its JSON, one
      // report for both (rule 7).
      signerGroups: {
        model: signerGroups.model(),
        keys: (keys.signerGroups || []).map(function (one) {
          return { group: one.group, slot: one.slot, alg: one.alg,
                   kind: one.kind, kid: one.publicJwk.kid,
                   pairedSlot: one.pairedSlot || null,
                   certificateFingerprint: self.slotCertificateFingerprint(
                     one.slot, one.group === 'xml' ? 'xml' : 'jose') };
        })
      },
      bbs: {
        cryptosuite: bbs2023.CRYPTOSUITE,
        curve: 'BLS12-381 G2, SHA-256 ciphersuite',
        what: SENTENCES.bbsWhat
      },
      tls: {
        subject: cert.subject,
        names: cert.names,
        fingerprint256: cert.fingerprint256,
        // Every certificate the listeners present, the ML-DSA ones included,
        // as the handle a details dialog opens by.
        certificates: (typeof tlsServer.serverCertificateChains === 'function'
          ? tlsServer.serverCertificateChains() : []).map(function (one) {
            return { algorithm: one.algorithm,
                     certificateFingerprint: self.certificateFingerprint(
                       one.certPem) };
          }),
        notAfter: cert.notAfter,
        perRealm: false,
        // This said *RSA 2048, SHA-256, self-signed, serial 03, two years*
        // until 2026-09-17 (#70), six days after the key was certified under
        // the service Root; the key and issuer are read off the certificate
        // now, as the PKI / X.509 family row reads them.
        what: serverProse.fill(SENTENCES.tlsWhat, {
          summary: self.listenerCertificateSummary(cert)
        })
      },
      spiffe: {
        enabled: spiffe.enabled,
        ready: spiffe.ready,
        // **PER REALM SINCE 2026-09-11, AND THE TRUST DOMAIN IS NOT.** The
        // authority that SIGNS an SVID is this realm's SPIFFE Issuing CA; the
        // trust domain name, the four sockets and the anchor are the service's.
        // Reporting `perRealm: false` as this row did would say the whole
        // family was shared, which is the half of it that stopped being true.
        perRealm: true,
        trustDomain: spiffe.trustDomain,
        // WHERE THE AUTHORITY CAME FROM — `pki` (this realm's SPIFFE Issuing CA
        // under the service Root) or `self-signed` (a realm with no branch).
        // The whole subject of this page is *what does this service actually
        // do when it signs*, and "signed by an authority nobody vouched for"
        // versus "by one that chains to the Root on /admin/pki" is exactly that
        // question for SVIDs.
        authoritySource: spiffe.authoritySource || '',
        // The SVID's OWN key algorithm, which is still `spiffe.x509KeyType`.
        svidKeyType: String(config.value('spiffe.x509KeyType')),
        // What the AUTHORITY holds, which is the Issuing CA's key and is chosen
        // on /admin/pki. These were one field while this module built its own
        // authority out of `spiffe.x509KeyType`; they are two keys now and a
        // single field would report one of them under the other's name.
        authorityKeyType: (spiffe.x509Authorities || [])[0]
          ? String((spiffe.x509Authorities || [])[0].keyType) : '',
        x509KeyType: String(config.value('spiffe.x509KeyType')),
        jwtKeyType: String(config.value('spiffe.jwtKeyType')),
        x509Authorities: (spiffe.x509Authorities || []).length,
        // The ACTIVE authority's certificate, as the handle a details dialog
        // opens by (2026-09-13).
        authorityFingerprint: self.certificateFingerprint(
          ((spiffe.x509Authorities || [])[0] || {}).certificatePem),
        trustAnchors: (spiffe.trustAnchors || []).length,
        jwtAuthorities: (spiffe.jwtAuthorities || []).length
      }
    };
    log.debug("Leaving CryptoMetadata.keyMaterial(). realm=" + out.realm +
              ", " + out.curveKeys.length +
              " curve key(s), post-quantum keys " +
              (out.postQuantum.generated ? "generated" : "not yet made") + ".");
    return out;
  }

  // ---------------------------------------------------------------------------
  // THE KERBEROS ENCRYPTION TYPES, READ BACK OUT OF THE CODEC RATHER THAN
  // COPIED.
  //
  // The eight codec modules are this service's own since #1280, so they
  // could export the decode-only names. They are still read back rather than
  // transcribed: `etypeName()` answers for anything either table knows and
  // returns `etype-N` for anything neither does, and `isSupportedEtype()`
  // says which of the two tables answered. Walking the assigned range and
  // keeping what is named is the codec's own list, with no second copy to
  // drift.
  //
  // The range is 1..26 because that is where every etype this codec has heard
  // of lives; a number outside it simply produces no row, which is the honest
  // answer for an etype nothing here can name.
  // ---------------------------------------------------------------------------
  /**
   * Lists the Kerberos encryption types, 1 to 26, the codec can name, split
   * into those it performs and those it only decodes.
   *
   * @returns `performed`, `decodeOnly` and the default etype preference
   */
  kerberosEtypes() {
    const { log, stsCrypto } = this.deps;
    log.debug("Entering CryptoMetadata.kerberosEtypes().");
    const performed = [];
    const decodeOnly = [];
    for (let id = 1; id <= 26; id++) {
      const name = stsCrypto.kerberosEtypeName(id);
      if (name === 'etype-' + id) {
        continue;
      }
      (stsCrypto.kerberosEtypeSupported(id) ? performed : decodeOnly)
        .push({ id: id, name: name });
    }
    log.debug("Leaving CryptoMetadata.kerberosEtypes(). " + performed.length +
              " performed, " + decodeOnly.length + " decode-only.");
    return {
      performed: performed,
      decodeOnly: decodeOnly,
      preference: (stsCrypto.KERBEROS_DEFAULT_ETYPE_PREFERENCE || []).slice(0)
    };
  }

  // ---------------------------------------------------------------------------
  // HASHING. Every digest this service computes, and what for.
  //
  // Three of the four lists below are DERIVED, and the fourth — `fixed` — is
  // the one that cannot be: "SHA-256, because RFC 7638 says the thumbprint is
  // SHA-256" is a fact about a specification rather than a row in a table, and
  // there is nowhere to read it from. Each of those rows therefore names the
  // mechanism it belongs to, so a reader can check it against the standard
  // rather than against this page.
  //
  // `weak` is separate and is not a scolding. SHA-1, MD5 and MD4 are all here
  // on purpose: SHA-1 because XMLDSIG's original 2000 recommendation is what a
  // great many deployed relying parties still send, MD5 and MD4 because
  // RC4-HMAC is what most of the installed base of Kerberos clients falls back
  // to. A mock that offered only the safe choice could not be used to show what
  // the unsafe one does — which is this service's whole argument, made once
  // here rather than four times below.
  // ---------------------------------------------------------------------------
  /**
   * Lists the digests this service uses and accepts on each surface, weak ones
   * included where deployed clients still send them.
   *
   * @returns the hashing section of the report
   */
  hashing() {
    const { log, stsCrypto, xmldsig, scimAuth } = this.deps;
    log.debug("Entering CryptoMetadata.hashing().");
    const jws = [];
    stsCrypto.JWS_SIGNING_ALGS.forEach(function (alg) {
      const spec = stsCrypto.JWS_ALGS[alg];
      if (spec.hash && jws.indexOf(spec.hash) < 0) {
        jws.push(spec.hash);
      }
    });
    const out = {
      // The digests a JWS in this service is built on. `null` for EdDSA
      // (Ed25519 hashes internally, which is what `crypto.sign(null, ...)`
      // means) and for the post-quantum ones, which is why the list is shorter
      // than the algorithm list.
      jws: jws,
      xmlDigestMethods: Object.keys(xmldsig.DIGEST_METHODS).map(function (uri) {
        return { uri: uri, label: xmldsig.DIGEST_METHODS[uri].label };
      }),
      scimDigest: (scimAuth.DIGEST_ALGORITHMS || []).map(function (row) {
        return { token: row.token, hash: row.hash };
      }),
      fixed: [
        { where: 'RFC 7638 JWK Thumbprint', hash: 'SHA-256',
          what: 'The canonical JWK, hashed. It is what `cnf.jkt` binds a ' +
                'DPoP-bound token to, and it is why the post-quantum ' +
                'algorithms cannot be used for DPoP — RFC 7638 defines the ' +
                'required members for RSA, EC, OKP and oct, and `AKP` is on ' +
                'none of those lists.' },
        { where: 'RFC 8705 `x5t#S256`', hash: 'SHA-256',
          what: 'Over the certificate\'s DER, base64url. The DER and not the ' +
                'PEM, which is the mistake that looks right in a log and ' +
                'matches nothing.' },
        { where: 'PKCE `S256`', hash: 'SHA-256',
          what: 'Over the code verifier. In RFC 9700 mode `plain` is ' +
                'withdrawn and this becomes the only method advertised.' },
        { where: 'OIDC `at_hash` / `c_hash`', hash: 'SHA-256, left half',
          what: 'Section 3.1.3.6: the left-most half of the digest of the ' +
                'ASCII token, base64url. The half is the part people leave ' +
                'out.' },
        { where: 'SD-JWT `_sd_alg`', hash: 'sha-256',
          what: 'Every disclosure digest in an SD-JWT VC.' },
        { where: 'WebAuthn client data hash', hash: 'SHA-256',
          what: 'The signature covers `authenticatorData || ' +
                'SHA-256(clientDataJSON)`, and the RP ID hash inside that ' +
                'authenticator data is SHA-256 of the origin\'s domain, ' +
                'compared byte for byte.' },
        { where: 'SPIFFE SVID identity', hash: 'SHA-256',
          what: 'Over the SVID\'s DER, wherever an issuance is recorded ' +
                'against a directory entry.' },
        { where: 'Key identifiers (`kid`)', hash: 'SHA-256, truncated',
          what: 'A `kid` names a KEY and is therefore DERIVED from the ' +
                'key\'s own public material. It was a constant once, so two ' +
                'instances of this service published one name over two ' +
                'different keys — a verifier matches the kid exactly, tries ' +
                'that key, and reports a bad signature.' },
        { where: 'Kerberos string-to-key',
          hash: 'PBKDF2-HMAC-SHA1 / SHA-256 / SHA-384',
          what: 'RFC 3962 for the AES-SHA1 profiles and RFC 8009 for the ' +
                'AES-SHA2 ones. The iteration count and the salt come off ' +
                'the KDC\'s ETYPE-INFO2.' }
      ],
      weak: [
        { hash: 'SHA-1', where: 'XMLDSIG `#sha1` and `rsa-sha1`; ' +
                'RSA-OAEP-MGF1P; Kerberos etypes 17 and 18\'s HMAC-SHA1-96',
          why: 'The XMLDSIG spellings are the original 2000 recommendation ' +
               'and are what a great many deployed relying parties still ' +
               'send. `rsa-oaep-mgf1p` IS SHA-1 by definition — the URI ' +
               'means it — and the newer `rsa-oaep` carries its digest in a ' +
               'child element and is offered since #168 with SHA-256 and ' +
               'MGF1-SHA-256, which is what a federation relationship ' +
               'publishes and requires. ' +
               'HMAC-SHA1-96 in RFC 3962 is a MAC rather than a ' +
               'collision-resistance claim and is what Active Directory uses ' +
               'to this day.' },
        { hash: 'MD5', where: 'Kerberos RC4-HMAC (etype 23); HTTP Digest',
          why: 'RC4-HMAC is what most of the installed base of Kerberos ' +
               'clients falls back to, and MD5 Digest is what most of the ' +
               'installed base of Digest clients speaks. Both are offered ' +
               'LAST and neither is a recommendation.' },
        { hash: 'MD4', where: 'The NT hash, inside RC4-HMAC\'s string-to-key',
          why: 'It is what the etype is. It is unsalted, which is why salt ' +
               'discovery matters only for AES.' }
      ]
    };
    log.debug("Leaving CryptoMetadata.hashing(). " + out.jws.length +
              " JWS digest(s), " + out.fixed.length + " fixed use(s).");
    return out;
  }

  // ---------------------------------------------------------------------------
  // SIGNATURES AND MACS. Four tables, all read from the module that performs
  // the algorithm.
  //
  // The JWS rows carry `asymmetric` and `postQuantum` because several
  // specifications say "an asymmetric algorithm, never a MAC and never none" —
  // DPoP proofs (RFC 9449 section 4.2), OID4VCI proofs of possession and
  // request objects are all in that class — and because the post-quantum split
  // is what the section further down is built on. Both are computed from the
  // shared table rather than listed, so neither can fall behind it.
  // ---------------------------------------------------------------------------
  /**
   * Lists the signature algorithms each surface offers and accepts, computed
   * from the shared tables, with the asymmetric-only and post-quantum splits.
   *
   * @returns the signatures section of the report
   */
  signatures() {
    const { log, stsCrypto, bbs2023, dpop, xmldsig,
            scimAuth } = this.deps;
    log.debug("Entering CryptoMetadata.signatures().");
    const composites = Object.keys(stsCrypto.PQ_JOSE_COMPOSITES || {});
    const verifiedXml = stsCrypto.xmlSignatureAlgorithms().verified.map(
      function (row) {
        return row.uri;
      });
    // What DPoP accepts in THIS realm, as discovery publishes it: product
    // leaves ES256K out of the list it is narrowed from.
    const dpopAlgs = helpers.publishedSigningAlgs(
      'dpop_signing_alg_values_supported', dpop.SIGNING_ALGS);
    const out = {
      jws: stsCrypto.JWS_SIGNING_ALGS.map(function (alg) {
        const spec = stsCrypto.JWS_ALGS[alg];
        return {
          alg: alg,
          family: spec.family,
          kty: spec.kty || 'oct',
          crv: spec.crv || '',
          hash: spec.hash || '',
          asymmetric: stsCrypto.JWS_ASYMMETRIC_ALGS.indexOf(alg) >= 0,
          postQuantum: spec.family === 'pq',
          composite: composites.indexOf(alg) >= 0,
          dpop: dpopAlgs.indexOf(alg) >= 0
        };
      }),
      xml: Object.keys(xmldsig.SIG_METHODS).map(function (uri) {
        const spec = xmldsig.SIG_METHODS[uri];
        return { uri: uri, label: spec.label, family: spec.family,
                 hash: spec.hash, keyKind: spec.keyKind,
                 // WHETHER AN INBOUND SIGNATURE MADE WITH IT IS VERIFIED
                 // (common/crypto.js section 1a, #37 follow-up) — the table
                 // names families only a browser page can sign with.
                 verifiedHere: verifiedXml.indexOf(uri) >= 0,
                 // What this service will SIGN with, as opposed to verify. One
                 // row, and it is worth saying which: six signers used to type
                 // this URI out separately.
                 signsWith: uri ===
                   'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256' };
      }),
      canonicalization: Object.keys(xmldsig.C14N_METHODS).map(function (uri) {
        const spec = xmldsig.C14N_METHODS[uri];
        return { uri: uri, label: spec.label, exclusive: spec.exclusive,
                 comments: spec.comments,
                 // Exclusive without comments is the default at every call site
                 // here and no caller overrides it — see the c14n row in
                 // STANDARDS for why that is load-bearing rather than a taste.
                 usedHere: spec.exclusive && !spec.comments };
      }),
      // The table the COSE door and passkeys verify with (#1368). It was
      // WebAuthn's, drawn as though passkeys were all COSE was.
      cose: Object.keys(stsCrypto.COSE_SIGNATURE_ALGS).map(function (id) {
        return { coseAlg: Number(id),
                 jose: stsCrypto.COSE_SIGNATURE_ALGS[id].name };
      }),
      other: [
        { name: bbs2023.CRYPTOSUITE,
          what: 'BLS12-381 G2 with the SHA-256 ciphersuite, as a W3C Data ' +
                'Integrity proof. The only pairing-based signature here, and ' +
                'the only selective disclosure that is not hashing.' },
        { name: 'HOBA algorithm ' + String(scimAuth.HOBA_ALG_RSA_SHA256) +
                ' (RSA-SHA256)',
          what: 'RFC 7486. Over a blob of nonce, algorithm, origin, realm, ' +
                'key id and the server\'s challenge, against a public key ' +
                'the client registered.' },
        { name: 'Kerberos keyed checksums',
          what: 'HMAC-SHA1-96 (etypes 17, 18), HMAC-SHA-256-128 (19), ' +
                'HMAC-SHA-384-192 (20) and HMAC-MD5 (23), each under a key ' +
                'derived from the long-term key for that message\'s KEY ' +
                'USAGE NUMBER. The usage numbers are the thing that goes ' +
                'wrong: the wrong one produces a checksum mismatch and no ' +
                'other symptom.' },
        { name: 'X.509 certificate signatures',
          what: 'SHA-256 with RSA for the signing and TLS certificates; ' +
                'whatever `spiffe.x509KeyType` implies for an SVID.' }
      ]
    };
    log.debug("Leaving CryptoMetadata.signatures(). " + out.jws.length +
              " JWS, " + out.xml.length + " XML, " + out.cose.length +
              " COSE.");
    return out;
  }

  // ---------------------------------------------------------------------------
  // ENCRYPTION AND KEY TRANSPORT.
  //
  // The XML half shows the CONFIGURED choice beside the offered list, because
  // both are runtime settings on `/admin/saml2` and a page that showed only
  // what is possible would not answer "what will the next assertion actually
  // use".
  // ---------------------------------------------------------------------------
  /**
   * Lists the ciphers and key transports each surface offers, the configured
   * XML choice beside the offered list.
   *
   * @returns the encryption section of the report
   */
  encryption() {
    const { log, config, stsCrypto } = this.deps;
    const self = this;
    log.debug("Entering CryptoMetadata.encryption().");
    const out = {
      jwe: {
        // The asymmetric half, on the row above's argument: what this service
        // may use when IT encrypts is decided by holding the recipient's public
        // key, and what it will open is the whole table.
        // And the ML-KEM and HPKE ones only where the realm offers them
        // (`keys.offerKemEncryption`, 2026-09-28).
        keyManagementOut: helpers.offeredJweAlgs(),
        // What THIS realm will open (#82): the ML-KEM and HPKE algs only
        // where it holds a key (`keys.encryptionKemAlgs`).
        keyManagementIn: helpers.decryptableJweAlgs(
          stsCrypto.JWE_DECRYPT_ALGS),
        contentEncryption: Object.keys(stsCrypto.JWE_ENCS).map(function (enc) {
          const spec = stsCrypto.JWE_ENCS[enc];
          return { enc: enc, bits: spec.bits, mode: spec.mode,
                   cekBytes: spec.cekBytes,
                   authenticated: true,
                   // Both modes authenticate; they differ in HOW, and the
                   // difference is where the bug was. A CBC-HMAC CEK carries a
                   // MAC key in FRONT of the AES key, which is why `cekBytes`
                   // is twice `bits/8` — splitting it the wrong way round is a
                   // ciphertext that decrypts to garbage with a valid tag.
                   note: spec.mode === 'gcm'
                     ? SENTENCES.jweGcmNote
                     : serverProse.fill(SENTENCES.jweCbcNote, {
                       hash: String(spec.hash).toUpperCase()
                     }) };
        })
      },
      xml: {
        blockCiphers: Object.keys(stsCrypto.BLOCK_CIPHERS).map(function (name) {
          const spec = stsCrypto.BLOCK_CIPHERS[name];
          return { name: name, uri: spec.uri, keyBits: spec.keyBytes * 8,
                   mode: spec.mode, ivBytes: spec.ivBytes,
                   authenticated: spec.tagBytes > 0 };
        }),
        keyTransports: Object.keys(stsCrypto.KEY_TRANSPORTS).map(function (
          name) {
          const spec = stsCrypto.KEY_TRANSPORTS[name];
          return { name: name, uri: spec.uri, scheme: spec.scheme,
                   safe: spec.scheme === 'RSA-OAEP' };
        }),
        configured: {
          blockCipher: String(config.value('saml2.encryptionAlgorithm')),
          keyTransport:
            String(mode.valueInForce('saml2.keyTransportAlgorithm')),
          encryptAssertion: !!config.value('saml2.encryptAssertion'),
          encryptLogoutNameId: !!config.value('saml2.encryptLogoutNameId')
        }
      },
      kerberos: self.kerberosEtypes(),
      tls: {
        // "UNNARROWED" and "TWO SOCKETS" were both corrected on 2026-09-17
        // (#70): `tls.minVersion` and `tls.ciphers` have narrowed 636 and the
        // main port since 2026-09-12, and `debugger/debugger_server.ts`
        // presents the same certificate when `global.https` is on.
        what: SENTENCES.tlsDefaults,
        // THREE SOCKETS SINCE 2026-09-16, and it was five: the 8443 and 9443
        // listeners were deleted, so the certificate this service mints is
        // presented by the main port, LDAPS 636 and the debugger listener.
        sockets: [SENTENCES.socketMain, 'LDAPS 636',
                  SENTENCES.socketDebugger]
      }
    };
    log.debug("Leaving CryptoMetadata.encryption(). " +
              out.xml.blockCiphers.length + " XML cipher(s), " +
              out.kerberos.performed.length +
              " Kerberos etype(s).");
    return out;
  }

  // ---------------------------------------------------------------------------
  // POST-QUANTUM READINESS, SURFACE BY SURFACE.
  //
  // THE HEADLINE IS TWO HALVES THAT MUST NOT BE MERGED: this service's
  // SIGNATURES are post-quantum where the realm's signature policy and its
  // settings put a post-quantum algorithm in force — read surface by surface
  // since #2755, because the hand-kept list it replaced said "classical"
  // about surfaces that had long since gained ML-DSA — and its KEY
  // ESTABLISHMENT is post-quantum only where it is in force — TLS's hybrid
  // groups by default, JWE and XML Encryption only for a party opted in
  // (#82, #2601, below) — and classical elsewhere. (Until #82 it read
  // "entirely classical".) Those
  // two halves are in very different positions, and a page that reported "we
  // support ML-DSA" without separating them would be the kind of claim this
  // repository exists not to make.
  //
  // The reason they differ is the threat and not the effort. A signature is
  // verified at the moment it is presented, so a signature algorithm that falls
  // to a quantum computer in 2035 is a problem in 2035. A KEY AGREEMENT is not:
  // ciphertext captured today can be kept and opened when the machine arrives,
  // which is what "harvest now, decrypt later" names. So the surface that most
  // needs a post-quantum answer here is key establishment — and since #82
  // (2026-09-27) it has one in JWE: ML-KEM (draft-ietf-jose-pqc-kem-05) and
  // HPKE over ML-KEM and the PQ/T hybrids, X-Wing among them
  // (draft-reddy-cose-jose-pqc-hybrid-hpke-11), as well as on TLS, whose
  // hybrid groups `tls.groups` has put first since #212. XML Encryption
  // has one since #2601 too: ML-KEM key encapsulation with an HKDF-derived
  // content key, for a recipient whose certificate holds an ML-KEM key
  // (an individual draft's URIs; XML Encryption 1.1 defines no KEM).
  // `keyEstablishment.surfaces` says which, surface by surface, from the
  // settings in force in the ambient realm.
  //
  // THE THIRD CATEGORY IS THE ONE PEOPLE GET WRONG. Symmetric ciphers and
  // hashes are not broken by Shor's algorithm; Grover's costs a square root,
  // which is answered by doubling the key. AES-256 and SHA-384 are therefore in
  // a perfectly good position, AES-128 and SHA-256 are at a reduced margin that
  // NIST still considers adequate, and RC4, MD5 and MD4 are broken for reasons
  // that have nothing to do with quantum computers at all. So Kerberos here —
  // the one family with no public-key cryptography in it — is the family least
  // affected, which is exactly the opposite of what its reputation suggests.
  //
  // A signature surface's `state` is `in-force`, `available` or `classical`
  // (`signatureSurfaces()` says which is which); the symmetric category's is
  // `symmetric` — no public-key cryptography is involved; Grover applies and
  // the margin is what the key length says.
  // ---------------------------------------------------------------------------
  // -------------------------------------------------------------------------
  // KEY ESTABLISHMENT, SURFACE BY SURFACE (#82) — read from what is in force
  // in the ambient realm rather than written down, so the row cannot say
  // "post-quantum" about a surface an administrator has left classical, or
  // the reverse. `state` is 'pq' where a post-quantum or PQ/T hybrid key
  // establishment is IN USE or selectable by a client today, 'optional'
  // where it is an administrator's opt-in not taken, 'classical' where
  // there is none to have.
  // -------------------------------------------------------------------------
  /**
   * Classifies each key establishment surface (#82) as `pq`, `optional` or
   * `classical`, read from the settings in force in the ambient realm.
   *
   * @returns the key establishment part of the post-quantum section
   */
  keyEstablishment() {
    const { log, stsCrypto, config } = this.deps;
    log.debug("Entering CryptoMetadata.keyEstablishment().");
    const pqAlgs = stsCrypto.JWE_POST_QUANTUM_ALGS;
    const isPq = function (alg: string): boolean {
      return pqAlgs.indexOf(alg) >= 0;
    };
    const held = helpers.kemAlgsConfigured();
    const heldPq = held.filter(isPq);
    const vp = [].concat(config.value('oid4vp.responseEncryptionKeyAlgs') ||
                         []).map(String).filter(isPq);
    const refreshAlg = String(
      config.value('oauth2.refreshTokenEncryptionAlg') || '');
    const groups = String(config.value('tls.groups') || '');
    // The ML-KEM hybrids the setting names, in its order: OpenSSL's tuple
    // syntax separates with "/" as well as ":" (`tls.groups`).
    const tlsHybrids = groups.split(/[:/]/).map(function (one: string) {
      return one.trim();
    }).filter(function (one: string) {
      return /MLKEM/i.test(one);
    });
    const tlsPq = tlsHybrids.length > 0;
    // The composite ML-KEMs each XML surface lists (#2696): a KEM is the
    // composite whose name the XML signature table does not know.
    const xmlSurfaces = stsCrypto.signaturePolicy.xmlSurfaces();
    const xmlSigNames = this.xmlSignatureNames();
    const xmlKems: Record<string, string[]> = {};
    Object.keys(xmlSurfaces).forEach(function (id: string) {
      const kems = stsCrypto.signaturePolicy.xmlComposites(id)
        .filter(function (name: string) {
          return xmlSigNames.indexOf(name.toLowerCase()) < 0;
        });
      if (kems.length) {
        xmlKems[id] = kems;
      }
    });
    const kemSurfaces = Object.keys(xmlKems);
    const kemNames = kemSurfaces.reduce(function (all: string[], id: string) {
      return all.concat(xmlKems[id].filter(function (name: string) {
        return all.indexOf(name) < 0;
      }));
    }, []);
    const K = KEY_ESTABLISHMENT;
    const fill = serverProse.fill;
    const offersKem = config.value('keys.offerKemEncryption') === true;
    const surfaces = [
      { surface: K.jweOutSurface,
        state: offersKem ? 'pq' : 'optional',
        how: offersKem ? K.jweOutOn : K.jweOutOff },
      { surface: K.jweInSurface,
        state: heldPq.length ? 'pq' : 'optional',
        how: heldPq.length
          ? fill(K.jweInHeld, { algs: heldPq.join(', ') })
          : K.jweInOff },
      (function () {
        // A federation relationship's own key (#82): read lazily — the
        // register is loaded long before this page, and a require here at
        // the top would say nothing the require order does not.
        const fed = require('../federation/federation');
        const pqRels = fed.inRole('service-provider').filter(function (r) {
          return fed.JOSE_ONLY_KEY_TYPES.indexOf(
            fed.encryptionPolicyOf(r).keyType) >= 0;
        }).map(function (r) {
          return r.fedId;
        });
        return {
          surface: K.federationSurface,
          state: pqRels.length ? 'pq' : 'optional',
          how: pqRels.length
            ? fill(K.federationHeld, { relationships: pqRels.join(', ') })
            : K.federationNone
        };
      })(),
      { surface: K.vpSurface,
        state: vp.length ? 'pq' : 'classical',
        how: vp.length ? fill(K.vpOffered, { algs: vp.join(', ') })
                       : K.vpOnly },
      { surface: K.refreshSurface,
        state: isPq(refreshAlg) ? 'pq' : 'optional',
        how: fill(isPq(refreshAlg) ? K.refreshPq : K.refreshClassical,
                  { alg: refreshAlg }) },
      { surface: K.tlsSurface,
        state: tlsPq ? 'pq' : 'classical',
        how: tlsPq ? fill(K.tlsPq, { groups: tlsHybrids.join(', ') })
                   : K.tlsNone },
      // Optional (#2601): ML-KEM where the recipient's certificate is.
      { surface: K.xmlSurface,
        state: 'optional',
        how: K.xmlHow },
      { surface: K.xmlCompositeSurface,
        state: kemSurfaces.length ? 'pq' : 'optional',
        how: kemSurfaces.length
          ? fill(K.xmlCompositeOn, {
            surfaces: kemSurfaces.map(function (id: string) {
              return xmlSurfaces[id];
            }).join(', '),
            kems: kemNames.join(', ') })
          : K.xmlCompositeOff }
    ];
    const out = {
      state: 'pq',
      surfaces: surfaces,
      mechanisms: stsCrypto.JWE_ALGS
        .concat(Object.keys(stsCrypto.KEY_TRANSPORTS).map(function (name) {
          return stsCrypto.KEY_TRANSPORTS[name].scheme + ' (XML ' + name +
            ')';
        }))
        .concat(['TLS key exchange — tls.groups']),
      postQuantum: pqAlgs.slice(0),
      hybrid: stsCrypto.JWE_HYBRID_ALGS.slice(0),
      drafts: {
        mlKem: K.draftMlKem,
        hpke: K.draftHpke,
        hybrid: K.draftHybrid
      },
      what: K.what,
      whatWouldClose: K.whatWouldClose
    };
    log.debug("Leaving CryptoMetadata.keyEstablishment(). " +
              surfaces.filter(function (row) {
                return row.state === 'pq';
              }).length + " surface(s) post-quantum.");
    return out;
  }

  // -------------------------------------------------------------------------
  // THE SIGNATURE SURFACES, READ (#2755). Each row's `state` is DERIVED, and
  // from two sources only: the signature policy's own answer
  // (`signaturePolicy.describe()`, which *Algorithms, by surface* draws, so
  // the two tabs cannot disagree about what a surface may sign with or
  // accept) and, for what is IN FORCE, the module that makes the choice —
  // `oauth2.accessTokenAlg()`, the realm's certificate hierarchy, the
  // WebAuthn request, each setting read the way its signer reads it. A row
  // is:
  //
  //   `in-force`   the realm signs with a post-quantum or composite
  //                algorithm on this surface NOW
  //   `available`  one is available — the realm may sign with it, or
  //                accepts it — but nothing in force uses it, or the peer
  //                chooses (a client's registration, a DPoP proof, an
  //                authenticator)
  //   `classical`  the surface has none to offer
  //
  // `inForce` lists what the realm uses now (empty where the peer chooses),
  // `postQuantum` the post-quantum and composite algorithms the surface
  // takes now, and `settings` the settings that decide it. The prose is
  // `PQ_SIGNATURES`', which says nothing about the state.
  //
  // A READ-ONLY REPORT: nothing here is cached, so two requests in two
  // realms each read their own realm's answer.
  // -------------------------------------------------------------------------
  /**
   * Lowercased names of the XML signature methods the registry knows: each
   * SignatureMethod URI's fragment. What tells a composite signature from a
   * composite ML-KEM in `<surface>.xmlComposites`.
   *
   * @returns the names
   */
  private xmlSignatureNames(): string[] {
    const { log, stsCrypto } = this.deps;
    log.debug("Entering CryptoMetadata.xmlSignatureNames().");
    const rows = stsCrypto.signaturePolicy.describe().surfaces.xml.rows;
    const out = rows.map(function (row: any) {
      return String(String(row.spelling).split('#')[1] || '').toLowerCase();
    });
    log.debug("Leaving CryptoMetadata.xmlSignatureNames(). " + out.length);
    return out;
  }

  /**
   * Each signature surface's post-quantum state, read from the realm's
   * signature policy and the choices in force (#2755).
   *
   * A row says what its signer would do now (#2767), so it asks what the
   * signer asks: an algorithm the signer would refuse is not in force, and
   * one it would replace is reported as the replacement. What a surface only
   * accepts counts for `postQuantum`, never for `inForce`.
   *
   * @returns one row per surface, in `PQ_SIGNATURES`' order
   */
  signatureSurfaces() {
    const { log, stsCrypto, config, oauth2, dpop, pki, realms, spiffeCa,
            webauthnPolicy } = this.deps;
    log.debug("Entering CryptoMetadata.signatureSurfaces().");
    const self = this;
    const policy = stsCrypto.signaturePolicy;
    const described = policy.describe().surfaces;
    // The policy's row for a name on a surface: by its spelling, its id, or
    // (XML) the fragment of its URI, which is how a setting names it.
    const rowOf = function (surface: string, name: string): any {
      log.debug("Entering rowOf().");
      const wanted = String(name || '').toLowerCase();
      const found = ((described[surface] || {}).rows || [])
        .filter(function (row: any) {
          const spelled = String(row.spelling);
          return spelled.toLowerCase() === wanted ||
            String(row.id).toLowerCase() === wanted ||
            String(spelled.split('#')[1] || '').toLowerCase() === wanted;
        })[0] || null;
      log.debug("Leaving rowOf().");
      return found;
    };
    const isPq = function (surface: string, name: string): boolean {
      log.debug("Entering isPq().");
      const row = rowOf(surface, name);
      log.debug("Leaving isPq().");
      return !!(row && row.pqc);
    };
    // The post-quantum and composite names a surface signs with now, or
    // accepts now, in the policy's preference order.
    const pqWhere = function (surface: string, member: string): string[] {
      log.debug("Entering pqWhere().");
      const out = ((described[surface] || {}).rows || [])
        .filter(function (row: any) {
          return row.pqc && row[member];
        }).map(function (row: any) {
          return String(row.spelling);
        });
      log.debug("Leaving pqWhere(). " + out.length);
      return out;
    };
    const within = function (list: string[], allowed: string[]): string[] {
      log.debug("Entering within().");
      log.debug("Leaving within().");
      return list.filter(function (one: string) {
        return allowed.indexOf(one) >= 0;
      });
    };
    const unique = function (list: string[]): string[] {
      log.debug("Entering unique().");
      log.debug("Leaving unique().");
      return list.filter(function (one: string, i: number) {
        return one && list.indexOf(one) === i;
      });
    };
    // A setting's offered values, as its row declares them.
    const offered = function (key: string): string[] {
      log.debug("Entering offered(). " + key);
      const row = (config.SETTINGS as any[]).filter(function (one: any) {
        return one && one.key === key;
      })[0];
      log.debug("Leaving offered().");
      return [].concat((row && (row.enumValues || row.csvValues)) || [])
        .map(String);
    };
    // A JOSE algorithm a setting names, as its signer resolves it: refused by
    // the policy, the realm's default signs instead (`usableSigningAlg()`,
    // asked here without its once-only warning).
    const joseChoice = function (key: string): string {
      log.debug("Entering joseChoice(). " + key);
      const named = String(config.value(key) || '');
      const out = !named || policy.signCause('jose', named) === null
        ? named : policy.defaultJoseAlg();
      log.debug("Leaving joseChoice(). " + out);
      return out;
    };
    // AN OpenID4VP REQUEST OBJECT'S CHOICE IS REFUSED, NEVER REPLACED
    // (`vc_verifier.ts`): by the wallet compatibility mode, then by
    // `signJwt()`'s policy question. An x509 request carries its key in
    // `x5c`, so `keys.eddsaSigning` off (STS-KEYS-0165) is not asked of it
    // (`signatureRefusal()`'s `keyNamedElsewhere`).
    const requestObjectChoice = function (key: string): string {
      log.debug("Entering requestObjectChoice(). " + key);
      const named = String(config.value(key) || '');
      const cause = policy.signCause('jose', named);
      const signs = !VcAlgorithms.turnedOff(named) &&
        (cause === null || (key === 'oid4vp.x509SigningAlgorithm' &&
                            cause.code === 'STS-KEYS-0165'));
      log.debug("Leaving requestObjectChoice(). " + signs);
      return signs ? named : '';
    };
    // A FEDERATION STATEMENT IS SIGNED WITH THE CURRENT ENTITY KEY, whose
    // algorithm is the setting's only from the next key minted.
    const federationChoice = function (): string {
      log.debug("Entering federationChoice().");
      const keys = self.deps.loadFederationKeys();
      const current = keys.view().filter(function (row: any) {
        return row.state === 'current';
      })[0];
      log.debug("Leaving federationChoice().");
      return String(current ? current.alg : keys.algorithm());
    };
    const joseSigns = pqWhere('jose', 'signs');
    const joseAccepts = pqWhere('jose', 'accepts');
    const vcOff = VcAlgorithms.walletCompatibility() ||
      !stsCrypto.postQuantumSigningOn();
    const rows: any[] = [];
    const add = function (key: string, surface: string, settings: string[],
                          inForce: string[], pqSurface: string,
                          postQuantum: string[], how?: string): void {
      log.debug("Entering add(). " + key);
      const prose = PQ_SIGNATURES.filter(function (one) {
        return one.key === key;
      })[0];
      const used = unique(inForce);
      const pqUsed = used.filter(function (alg: string) {
        return isPq(pqSurface, alg);
      });
      // What signs now is one of the surface's, whatever else narrows the
      // list: a setting some signers use as it is (`keys.signingAlgorithms`
      // does not narrow an HTTP message signature). An XML setting spells a
      // composite in lowercase and the list does not.
      const listed = postQuantum.map(function (alg: string) {
        return alg.toLowerCase();
      });
      const pq = unique(postQuantum.concat(pqUsed.filter(
        function (alg: string) {
          return listed.indexOf(alg.toLowerCase()) < 0;
        })));
      rows.push({
        key: key, surface: surface,
        state: pqUsed.length ? 'in-force'
          : pq.length ? 'available' : 'classical',
        settings: settings.slice(0), inForce: used, postQuantum: pq,
        how: how || prose.how
      });
      log.debug("Leaving add().");
    };
    const label = function (key: string): string {
      log.debug("Entering label().");
      log.debug("Leaving label().");
      return PQ_SIGNATURES.filter(function (one) {
        return one.key === key;
      })[0].surface;
    };
    const joseSwitches = ['keys.postQuantumSigning', 'keys.signingAlgorithms',
                          'keys.pqcOnly'];

    add('idToken', label('idToken'), joseSwitches, [], 'jose',
        within(joseSigns, oauth2.ID_TOKEN_SIGNING_ALGS));
    add('userInfo', label('userInfo'), joseSwitches, [], 'jose',
        within(joseSigns, oauth2.USERINFO_SIGNING_ALGS));
    // `helpers.js`'s `pqKeysFor()` makes a key for every post-quantum JOSE
    // algorithm, and the JWKS route publishes what its two filters leave:
    // ASKED HERE OF A STAND-IN for each key, because the real ones are made
    // on first use and this page must not make them.
    const published = helpers.withoutUnlistedSigningKeys(
      helpers.withoutPqSigningKeys(
        stsCrypto.PQ_JOSE_ALGS.map(function (alg: string) {
          return { kty: 'AKP', use: 'sig', alg: alg };
        }))).map(function (jwk: any) {
      return String(jwk.alg);
    });
    add('jwks', label('jwks'), joseSwitches, published, 'jose', published);
    add('accessTokens', label('accessTokens'),
        ['oauth2.accessTokenSigningAlg', 'oauth2.refreshTokenSigningAlg'],
        [oauth2.accessTokenAlg(), oauth2.refreshTokenAlg()], 'jose',
        within(joseSigns, offered('oauth2.accessTokenSigningAlg')));
    add('dpop', label('dpop'),
        ['keys.postQuantumSigning', 'keys.acceptedSigningAlgorithms'], [],
        'jose', within(joseAccepts, dpop.SIGNING_ALGS));
    // `http_signatures.ts` uses the setting AS IT IS: no JOSE list and no
    // `keys.pqcOnly` narrows an HTTP message signature, and one the
    // `httpsig` surface refuses leaves the response unsigned.
    const signsHttp = function (alg: string): boolean {
      log.debug("Entering signsHttp().");
      log.debug("Leaving signsHttp().");
      return policy.signCause('httpsig', alg) === null;
    };
    add('httpSignatures', label('httpSignatures'),
        ['oauth2.httpSignatureResponseAlg',
         'oauth2.httpSignatureAcceptedAlgorithms',
         'keys.postQuantumSigning'],
        [String(config.value('oauth2.httpSignatureResponseAlg') || 'ES384')]
          .filter(signsHttp), 'jose',
        offered('oauth2.httpSignatureResponseAlg')
          .filter(function (alg: string) {
            return isPq('jose', alg) && signsHttp(alg);
          }).concat(pqWhere('httpsig', 'accepts')));
    const requestObjects = ['oid4vp.requestObjectSigningAlgorithm',
                            'oid4vp.x509SigningAlgorithm'];
    const otherJws = ['ssf.signingAlgorithm', 'oidfed.signingAlg',
                      'wstrust.jwtAlgorithm',
                      'oauth2.signedMetadataAlgorithm']
      .concat(requestObjects);
    add('otherJws', label('otherJws'),
        otherJws.concat(['oid4vc.walletCompatibility']),
        otherJws.map(function (key: string) {
          return key === 'oidfed.signingAlg' ? federationChoice()
            : requestObjects.indexOf(key) >= 0 ? requestObjectChoice(key)
            : joseChoice(key);
        }), 'jose', otherJws.reduce(function (all: string[], key: string) {
          const usable = within(joseSigns, offered(key));
          return all.concat(requestObjects.indexOf(key) < 0 ? usable
            : usable.filter(function (alg: string) {
              return !VcAlgorithms.turnedOff(alg);
            }));
        }, []));
    // ONE ROW PER XML SURFACE (#2696). What signs is `helpers.js`'s own
    // answer, `xmlSignatureChoice()` on that surface, asked as a REPORT: it
    // makes no key and asks for no certificate, so reading this page cannot
    // change what the next signature is made with.
    const xmlSurfaces = policy.xmlSurfaces();
    // A non-composite post-quantum method needs the hybrid-groups model to
    // sign and nothing to be accepted; the metadata names the accepted ones
    // (`xmlAlgorithmSupport()`). A composite is only ever its surface's.
    const xmlPq = ((described.xml || {}).rows || [])
      .filter(function (row: any) {
        return row.pqc === 'pq' && (row.accepts ||
          (row.signs && signerGroups.hybridGroupsOn()));
      }).map(function (row: any) {
        return String(String(row.spelling).split('#')[1] || row.spelling);
      });
    Object.keys(xmlSurfaces).forEach(function (id: string) {
      const listed = policy.xmlComposites(id).filter(function (name: string) {
        return !!rowOf('xml', name);
      });
      const choice: any = policy.withXmlSurface(id, function () {
        return helpers.xmlSignatureChoice({ read: true });
      });
      add('xml', serverProse.fill(label('xml'),
                                  { surface: xmlSurfaces[id] }),
          [id + '.signatureAlgorithm', 'saml.signatureAlgorithm',
           id + '.xmlComposites', 'keys.signerModel',
           'saml.acceptedSignatureAlgorithms'],
          [String(choice.name)], 'xml', xmlPq.concat(listed),
          choice.wanted ? serverProse.fill(PQ_PROSE.xmlUncertified,
            { wanted: choice.wanted, signed: choice.name }) : '');
    });
    // THE HIERARCHY IN FORCE, not the next build's defaults: the key and
    // the alternative key its tiers were built with.
    const chain: any = pki.describe(realms.currentId());
    const caAlgs: string[] = chain ? [String(chain.keyAlg || '')]
      .concat(chain.altKeyAlg ? [String(chain.altKeyAlg)] : []) : [];
    // What a realm's hierarchy can be built with. Not a composite: the build
    // refuses one for a branch (STS-PKI-0274).
    const caOffered = offered('pki.keyAlgorithm')
      .concat(offered('pki.alternativeKeyAlgorithm'))
      .filter(function (name: string) {
        return isPq('x509', name) && !pki.listenerUnreadableKeyAlg(name);
      });
    add('x509', label('x509'),
        ['pki.keyAlgorithm', 'pki.alternativeKeyAlgorithm'], caAlgs, 'x509',
        caOffered);
    // WHAT SIGNS AN SVID, which is not the SVID's own key: the realm's
    // SPIFFE Issuing CA (`pki.issueUnder()`), with its alternative key where
    // it holds one. Only a realm with no hierarchy signs with an authority
    // of its own, of `spiffe.x509KeyType`.
    const realmId = realms.currentId();
    const svidCa: any = pki.describeIssuer(realmId, 'spiffe');
    const selfSigned: any = svidCa ? null
      : spiffeCa.activeX509Authority(realmId);
    add('spiffe', label('spiffe'),
        ['pki.keyAlgorithm', 'pki.alternativeKeyAlgorithm',
         'spiffe.x509KeyType', 'spiffe.jwtKeyType'],
        (svidCa ? [String(svidCa.keyAlg || ''),
                   String(svidCa.altKeyAlg || '')]
          : [String((selfSigned && selfSigned.keyType) ||
                    config.value('spiffe.x509KeyType') || '')])
          .concat([String(spiffeCa.activeJwtKeyType(realmId) ||
                          config.value('spiffe.jwtKeyType') || '')]),
        'x509', caOffered);
    // As `oid4vc/vc_status.ts`'s `signerAsync()` resolves it; a post-quantum
    // choice the wallet compatibility mode or the family switch turns off
    // signs nothing, and neither does one `keys.signingAlgorithms` leaves
    // out (#2771).
    const credentialAlg = VcAlgorithms.credentialAlg();
    add('credentials', label('credentials'),
        ['oid4vci.credentialSigningAlgorithm', 'oid4vc.walletCompatibility',
         'keys.postQuantumSigning', 'keys.signingAlgorithms'],
        (vcOff && isPq('jose', credentialAlg)) ||
        VcAlgorithms.unlistedCause(credentialAlg) ? [] : [credentialAlg],
        'jose',
        vcOff ? [] : within(joseSigns,
                            offered('oid4vci.credentialSigningAlgorithm')));
    const mdocAlg = String(config.value('oid4vci.mdocSigningAlgorithm') ||
                           'ES256');
    // What `vc_mdoc_issue.ts`'s `signingRefusal()` asks, without its log
    // line: a classical algorithm is never refused; a post-quantum one is by
    // the two switches and by the policy, told that this setting chose it —
    // which is what admits a composite `cose.algorithms` does not list.
    const signsMdoc = function (name: string): boolean {
      log.debug("Entering signsMdoc(). " + name);
      const signs = !isPq('cose', name) || (!vcOff &&
        policy.signCause('cose', name,
          { chosenBy: 'oid4vci.mdocSigningAlgorithm' }) === null);
      log.debug("Leaving signsMdoc(). " + signs);
      return signs;
    };
    add('mdoc', label('mdoc'),
        ['oid4vci.mdocSigningAlgorithm', 'oid4vc.walletCompatibility',
         'keys.postQuantumSigning', 'cose.algorithms'],
        [mdocAlg].filter(signsMdoc), 'cose',
        offered('oid4vci.mdocSigningAlgorithm')
          .filter(function (name: string) {
            return isPq('cose', name) && signsMdoc(name);
          }));
    add('dataIntegrity', label('dataIntegrity'),
        ['gnap.zcapCryptosuite', 'vc.cryptosuites'],
        [String(config.value('gnap.zcapCryptosuite') || '')], 'di',
        pqWhere('di', 'signs'));
    // The request, in order: the authenticator takes the first it supports.
    const requested = webauthnPolicy.algorithmsOffered().map(String);
    add('webauthn', label('webauthn'),
        ['webauthn.algorithms', 'webauthn.pqcOnly'], [], 'jose',
        requested.filter(function (name: string) {
          return webauthnPolicy.PQC_ALGS.indexOf(name) >= 0;
        }));
    log.debug("Leaving CryptoMetadata.signatureSurfaces(). " + rows.length +
              " surface(s), " + rows.filter(function (row: any) {
                return row.state === 'in-force';
              }).length + " in force.");
    return rows;
  }

  /**
   * The post-quantum section: the algorithms held, each signature surface's
   * state as `signatureSurfaces()` reads it, key establishment, and the
   * symmetric category.
   *
   * @returns the post-quantum section of the report
   */
  postQuantum() {
    const { log, stsCrypto } = this.deps;
    log.debug("Entering CryptoMetadata.postQuantum().");
    const composites = Object.keys(stsCrypto.PQ_JOSE_COMPOSITES || {});
    const pure = stsCrypto.PQ_JOSE_ALGS.filter(function (alg) {
      return composites.indexOf(alg) < 0;
    });
    const out = {
      algorithms: {
        mlDsa: pure.filter(function (a) { return a.indexOf('ML-DSA') === 0; }),
        slhDsa: pure.filter(function (a) {
          return a.indexOf('SLH-DSA') === 0;
        }),
        composite: composites.map(function (alg) {
          const spec = stsCrypto.PQ_JOSE_COMPOSITES[alg];
          return { alg: alg, mlDsa: spec.ml, traditional: spec.trad,
                   prehash: spec.ph, domainSeparator: spec.label };
        }),
        keyType: 'AKP (RFC 9964)',
        // The count is READ (#2755): it said "six" when there were seven.
        what: serverProse.fill(PQ_PROSE.algorithmsWhat,
                               { count: String(composites.length) }),
        independence: 'The lattice PRIMITIVE is node\'s OpenSSL 3.5 ' +
                      '(#363), where the debugger uses @noble/post-quantum, ' +
                      'so ML-DSA itself is cross-checked between two ' +
                      'implementations. EVERYTHING AROUND IT is written here ' +
                      'from the specifications, and the traditional half of ' +
                      'every composite runs on node\'s OpenSSL rather than ' +
                      'on the curve library the far end uses. That is where ' +
                      'the ' +
                      'cross-check has any value: a shared misunderstanding ' +
                      'about the framing would agree with itself perfectly ' +
                      'and interoperate with nothing.'
      },
      signatures: this.signatureSurfaces(),
      keyEstablishment: this.keyEstablishment(),
      symmetric: {
        state: 'symmetric',
        what: 'Grover\'s algorithm costs a square root rather than breaking ' +
              'these outright, so the answer is key length. AES-256 and ' +
              'SHA-384 are unaffected in any practical sense; AES-128 and ' +
              'SHA-256 keep a reduced margin that is still considered ' +
              'adequate. KERBEROS IS THEREFORE THE FAMILY HERE LEAST ' +
              'AFFECTED BY ANY OF THIS — it is the only one with no ' +
              'public-key cryptography in it at all — which is the opposite ' +
              'of what its reputation suggests. What is wrong with RC4-HMAC, ' +
              'MD5 and MD4 has nothing to do with quantum computers.',
        strongest: 'aes256-cts-hmac-sha384-192 (etype 20), AES-256-GCM for ' +
                   'XML Encryption, A256GCM for JWE.'
      }
    };
    log.debug("Leaving CryptoMetadata.postQuantum(). " +
              out.algorithms.mlDsa.length + " ML-DSA, " +
              out.algorithms.slhDsa.length + " SLH-DSA, " +
              out.algorithms.composite.length + " composite.");
    return out;
  }

  // ---------------------------------------------------------------------------
  // THE WHOLE REPORT, ONCE. Both the page and `GET /admin-api/crypto` are built
  // from this — the API mirrors the console rather than computing its own
  // answer, which is rule 7 and is why the parity check is a property of the
  // code rather than a promise in a comment.
  // ---------------------------------------------------------------------------
  /**
   * Builds the whole report once, for the page and `GET /admin-api/crypto`
   * (rule 7).
   *
   * @param base - the realm's issuer base URL
   * @returns the report
   */
  cryptoJson(base) {
    const { log, realms } = this.deps;
    const self = this;
    log.debug("Entering CryptoMetadata.cryptoJson().");
    const report = {
      issuer: base,
      realm: realms.currentId(),
      generatedAt: new Date().toISOString(),
      oneModule: SENTENCES.oneModule,
      // Which algorithm, on which surface, and why not: the same answer the
      // signers and verifiers act on (#1368).
      signaturePolicy: self.deps.stsCrypto.signaturePolicy.describe(),
      drift: self.driftReport(),
      keys: self.keyMaterial(),
      families: self.families.map(function (row) {
        return {
          name: row.name,
          signs: row.signs, verifies: row.verifies,
          encrypts: row.encrypts, decrypts: row.decrypts,
          hashes: row.hashes,
          // The keys the family holds OF ITS OWN, beside the realm's signing
          // keys — written by eight families and carried by none until #543's
          // review found it. Empty where the family has nothing to say.
          keys: row.keys || '',
          whatItDoesNot: row.whatItDoesNot,
          envelopes: row.envelopes.slice(0),
          algorithms: row.algorithms().map(function (one) {
            return algorithmRow(one).row;
          })
        };
      }),
      hashing: self.hashing(),
      signatures: self.signatures(),
      encryption: self.encryption(),
      postQuantum: self.postQuantum(),
      standards: STANDARDS.map(function (row) {
        return { key: row.key, name: row.name, specs: row.specs.slice(0),
                 coverage: row.coverage, what: row.what };
      })
    };
    log.debug("Leaving CryptoMetadata.cryptoJson(). " + report.families.length +
              " family/families, " + report.standards.length + " standard(s).");
    return report;
  }

  // --- rendering
  // --------------------------------------------------------------

  /**
   * Registers `/admin/crypto-metadata`, `/admin/keys`, the signing-key history
   * and its certificate download, and the rotate and export actions.
   *
   * @param _app - the shared express app
   */
  registerRoutes(_app: { get: Function; post: Function }): void {
    const { log } = this.deps;
    log.debug("Entering CryptoMetadata.registerRoutes().");





    log.debug("Leaving CryptoMetadata.registerRoutes().");
  }

  // ===========================================================================
  // THE KEY PAIRS, AND TAKING THEM AWAY (2026-08-30)
  // ===========================================================================
  //
  // `/admin/keys` is the page, and it is the deliberate opposite of the one
  // above it. `/admin/crypto-metadata` publishes NO private key and says so
  // twice; this one exists to hand them over. Both statements are true and the
  // distinction is the whole design: a report about what this service can do is
  // something to leave lying around, and a private key is not.
  //
  // **WHY IT IS DEFENSIBLE HERE AND WOULD NOT BE ANYWHERE ELSE.** In
  // development mode every key in this process is generated at start, lives
  // only in memory, and dies with the process (where the keystore persists them
  // — product mode — the page says the opposite out loud; see `keysJson()`).
  // None of them protects anything: the service checks no password in
  // development mode, validates no token it did not mint, and says so on every
  // page. What a person actually needs, constantly, is the far end of an
  // exchange — a keystore to put in a Java truststore, a PEM for `openssl
  // s_client`, a JWK to paste into a client. Making them re-derive that from
  // `/oauth2/jwks` and a screenshot is the friction this page removes.
  //
  // It is behind the console gate and needs **Admin Write**, which is a
  // stronger requirement than any other read on this console — because this is
  // the one page where reading IS taking.
  //
  // **THE EXPORT IS `common/crypto_impl/key_material.js`'s, NOT A SECOND ONE**,
  // asked through `stsCrypto.exportCertificateKeyPair()` since #2647.
  // That module is this service's own since #1280, and it already does the
  // four formats with a password: PEM, DER, JWK and PKCS#12. Writing a
  // second exporter beside it would be the thing this repository argues
  // against everywhere.
  //
  // **PKCS#12 IS OFFERED ONLY WHERE THERE IS A CERTIFICATE**, and the refusal
  // is the exporter's own rather than a rule invented here: a .p12 wraps
  // a private key in a certificate, and this service holds one for the RSA
  // signing key, the TLS key and (since 2026-09-11) the curve keys, and for
  // nothing else — the post-quantum keys' certificates travel with their JWK,
  // below. The alternative — minting a throwaway self-signed certificate so the
  // format "works" — would hand somebody a keystore containing a certificate
  // this service has never used and will never present, which is worse than a
  // clear no.
  //
  // **THE POST-QUANTUM KEYS ARE JWK-ONLY, and that is RFC 9964 rather than a
  // gap.** An ML-DSA key is `kty: "AKP"`; there is no PKCS#8 encoding for it
  // here, so PEM, DER and PKCS#12 have nothing to write. The BBS key is not
  // offered at all: it is a raw scalar published as `publicKeyMultibase`, with
  // no standard private encoding to export it in, and offering a format that
  // silently produced something no library would read would be worse than
  // leaving it off.
  // ---------------------------------------------------------------------------

  // One row per key pair this process holds. `formats` is computed rather than
  // listed, because the answer differs per key for two different reasons — no
  // certificate, or no PKCS#8 encoding — and a hand-kept list would have to
  // repeat both.
  // The authority that certified one slot in the current realm, or null where
  // the key is still carrying the self-signed certificate it was born with. A
  // LEAF read (rule 3w): `pki.js` registers no route and this is a map lookup.
  private certifierOf(useCaseId, slot) {
    const { log, realms, stsPki } = this.deps;
    log.debug("Entering CryptoMetadata.certifierOf().");
    try {
      const held = stsPki.certificateFor(realms.currentId() === 'default' ? ''
                                           : realms.currentId(),
                                         useCaseId, slot);
      log.debug("Leaving CryptoMetadata.certifierOf().");
      return held ? { subject: held.subject, issuedBy: held.useCase,
                      notAfter: held.notAfter, pinned: !!held.pinned } : null;
    } catch (e) {
      log.debug("Caught in CryptoMetadata.certifierOf(): " +
                ((e && e.message) || e));
      log.debug("Leaving CryptoMetadata.certifierOf().");
      // No hierarchy in this process. The key reports none, which is what this
      // service did before one existed.
      return null;
    }
  }

  /**
   * Lists every key the ambient realm holds, each with its algorithm, kid,
   * scope, certifying authority, export formats and what it is used for.
   *
   * @returns one row per key
   */
  keyInventory() {
    const { log, stsKeysFor, realms, stsCrypto, tlsServer,
            pqcSupport } = this.deps;
    const self = this;
    log.debug("Entering CryptoMetadata.keyInventory().");
    const keys = stsKeysFor();
    const cert = tlsServer.serverCertificate();
    const rows = [];

    rows.push({
      id: 'sts-rsa',
      label: 'Signing key',
      alg: 'RS256', kty: 'RSA', crv: '', bits: 2048,
      kid: String(keys.kid || ''),
      scope: 'realm', realm: realms.currentId(),
      hasCertificate: true,
      // WHICH AUTHORITY CERTIFIED IT (2026-09-11). A key that reports no issuer
      // is one still carrying the self-signed certificate it was born with, and
      // the difference is the whole of what the hierarchy bought — so it is a
      // field rather than something a reader infers from a subject line.
      certifiedBy: self.certifierOf('jose', 'RS256'),
      formats: ['pem', 'der', 'jwk', 'pkcs12'],
      usedFor: [
        'Every access token and refresh token, and the default ID Token ' +
        '(RS256).',
        'Every XML document this service mints — SAML 2.0 and 1.1 assertions ' +
        'and responses, WS-Federation, WS-Trust, per-service-provider ' +
        'metadata, and the outbound federation AuthnRequest.',
        'Decrypting a JWE or an EncryptedID sent to this service.',
        'Published at /oauth2/jwks and in every metadata document.'
      ]
    });

    (keys.extraKeys || []).forEach(function (one) {
      const jwk = one.publicJwk;
      rows.push({
        id: 'sts-' + String(jwk.kid || one.alg),
        label: (jwk.crv || one.alg) + ' key',
        alg: one.alg, kty: jwk.kty, crv: jwk.crv || '', bits: 0,
        kid: String(jwk.kid || ''),
        scope: 'realm', realm: realms.currentId(),
        certifiedBy: self.certifierOf('jose', jwk.crv
          ? (one.alg + ':' + jwk.crv) : one.alg),
        // **A CURVE KEY HAS A CERTIFICATE SINCE 2026-09-11**, issued by this
        // realm's JOSE Issuing CA — so PKCS#12, which needs one, is offered
        // where there is one. It was `false` and three formats for as long as
        // these keys existed, because nothing had ever certified them.
        hasCertificate: !!self.certifierOf('jose', jwk.crv
          ? (one.alg + ':' + jwk.crv) : one.alg),
        formats: self.certifierOf('jose', jwk.crv ? (one.alg + ':' + jwk.crv)
                                             : one.alg)
          ? ['pem', 'der', 'jwk', 'pkcs12'] : ['pem', 'der', 'jwk'],
        usedFor: [
          'An ID Token for a client that registered ' +
          'id_token_signed_response_alg: ' + one.alg + '.',
          'A signed UserInfo response for a client that registered it.',
          'Published at /oauth2/jwks so a client can verify one.'
        ]
      });
    });

    // THE POST-QUANTUM KEYS ARE REPORTED WHETHER OR NOT THEY EXIST YET, and the
    // row says which. They are made on first use — one SLH-DSA keygen is most
    // of two seconds — so this page must not be the thing that makes them: a
    // metadata screen that costs two seconds a view, in a realm where nobody
    // asked for a post-quantum signature, is a screen somebody learns not to
    // open. `/oauth2/jwks` is what brings them into being.
    const pq = Array.isArray(keys.pqKeys) ? keys.pqKeys : [];
    stsCrypto.PQ_JOSE_ALGS.forEach(function (alg) {
      const made = pq.filter(function (k) { return k.alg === alg; })[0];
      rows.push({
        id: 'sts-pq-' + alg.toLowerCase(),
        label: alg,
        alg: alg, kty: 'AKP', crv: '', bits: 0,
        kid: made ? String(made.publicJwk.kid || '') : '',
        scope: 'realm', realm: realms.currentId(),
        // **ISSUED FROM THIS REALM'S JOSE ISSUING CA SINCE 2026-09-13**, and
        // `false` for as long as these keys existed before that. The slot is
        // the algorithm, as `common/pki.js`'s `certifyPqKeys()` files it.
        certifiedBy: made ? self.certifierOf('jose', alg) : null,
        hasCertificate: !!(made && self.certifierOf('jose', alg)),
        generated: !!made,
        // RFC 9964's key type, for which there is no PKCS#8 encoding here — so
        // still no PKCS#12 either, certificate or not: that format wraps a
        // private key. The certificate travels with the JWK export instead.
        formats: made ? ['jwk'] : [],
        usedFor: [
          'An ID Token or a signed UserInfo response for a client that ' +
          'registered ' + alg + '.',
          'Published at /oauth2/jwks as an AKP JWK.',
          'NOT usable for DPoP: RFC 7638 registers no thumbprint for AKP, so ' +
          'a proof signed with one would verify and bind to nothing.'
        ]
      });
    });

    // THE REALM'S ML-KEM AND HPKE DECRYPTION KEYS (#82), one row per alg
    // `keys.encryptionKemAlgs` names — none by default. Read off the set, not
    // made: `/oauth2/jwks` makes them, as it makes the post-quantum signing
    // keys. No download format: the private half is a seed that has no
    // PKCS#8 encoding here, and the public half is in the JWKS.
    const kemHeld = Array.isArray(keys.kemEncKeys) ? keys.kemEncKeys : [];
    helpers.kemAlgsConfigured().forEach(function (alg) {
      const made = kemHeld.filter(function (k) {
        return k.alg === alg;
      })[0];
      const described: any = stsCrypto.describeJweKemAlg(alg) || {};
      rows.push({
        id: 'sts-kem-' + alg.toLowerCase().replace(/[^a-z0-9]+/g, '-'),
        label: alg + ' decryption key',
        alg: alg, kty: made ? made.publicJwk.kty : described.keyType, crv: '',
        bits: 0,
        kid: made ? String(made.publicJwk.kid || '') : '',
        scope: 'realm', realm: realms.currentId(),
        certifiedBy: null, hasCertificate: false, generated: !!made,
        formats: [],
        usedFor: [
          'Decrypting a request object, an RFC 7523 / 7522 assertion or an ' +
          'OID4VCI Credential Request a client encrypted with ' + alg + ' (' +
          described.kem + ', ' + described.spec + ').',
          'Published at /oauth2/jwks with use "enc" and alg "' + alg + '" ' +
          '(keys.encryptionKemAlgs).'
        ]
      });
    });

    rows.push({
      id: 'tls-server',
      label: 'TLS server certificate',
      alg: 'RS256', kty: 'RSA', crv: '', bits: 2048,
      kid: '', fingerprint: cert.fingerprint256,
      scope: 'process',
      subject: cert.subject, names: cert.names, notAfter: cert.notAfter,
      hasCertificate: true,
      formats: ['pem', 'der', 'jwk', 'pkcs12'],
      usedFor: [
        'LDAPS on 636.',
        'The main port, when global.https is on.',
        'Published as a certificate at /tls/server-certificate — this page ' +
        'is the only place the PRIVATE half is available.'
      ]
    });

    // WHETHER EACH ONE USES A POST-QUANTUM ALGORITHM (2026-09-13), from the one
    // classifier `/admin/pki` asks too: `null` for a classical key, otherwise
    // the kind (`pq` or `composite` here), the algorithm, a label and the
    // standard. On the row rather than decided by the page, so
    // `GET /admin-api/keys` answers what the icon on `/admin/keys` says.
    rows.forEach(function (row) {
      row.pqc = pqcSupport.of({ algorithms: [row.alg] });
    });
    log.debug("Leaving CryptoMetadata.keyInventory(). " + rows.length +
              " key(s).");
    return rows;
  }

  // The PEM pair for one row, or null where there is none to give. Kept apart
  // from keyInventory() because that function is a REPORT and is safe to call
  // anywhere, and this one reaches for private key material.
  // PKCS#1 IN, PKCS#8 OUT, ALWAYS, AND A REAL BUG IS WHY.
  //
  // `selfSignedRsaCertificate()` builds its key with forge, and forge writes
  // `-----BEGIN RSA PRIVATE KEY-----` — PKCS#1. The exporter documents
  // its input as PKCS#8 and means it: PEM passed through untouched and looked
  // fine, while JWK came back "Invalid keyData" and PKCS#12 came back "Cannot
  // create 'PrivateKeyInfo' from ASN.1 object". Two of four formats failing
  // with messages naming neither the encoding nor the key is exactly the shape
  // of bug this normalisation exists to make impossible.
  //
  // node re-encodes it for nothing — `createPrivateKey()` reads either and
  // `export({type: 'pkcs8'})` writes the one every other tool expects — so this
  // is one call rather than a conversion worth arguing about, and it runs for
  // every key rather than for the two that needed it: a curve key that already
  // arrives as PKCS#8 comes out byte for byte the same.
  private toPkcs8(pem) {
    const { log, stsCrypto } = this.deps;
    log.debug("Entering CryptoMetadata.toPkcs8().");
    log.debug("Leaving CryptoMetadata.toPkcs8().");
    return stsCrypto.privateKeyFrom(pem).export({ type: 'pkcs8',
                                                  format: 'pem' });
  }

  private pemsFor(id) {
    const { log, stsKeysFor, realms, tlsServer, stsCrypto,
            stsPki } = this.deps;
    const self = this;
    log.debug("Entering CryptoMetadata.pemsFor(). id=" + id);
    const keys = stsKeysFor();
    if (id === 'sts-rsa') {
      const pub = stsCrypto.publicKeyOf(keys.privateKeyPem)
        .export({ type: 'spki', format: 'pem' });
      log.debug("Leaving CryptoMetadata.pemsFor(). The signing key.");
      return { privatePem: self.toPkcs8(keys.privateKeyPem), publicPem: pub,
               desc: { kind: 'rsa', hash: 'SHA-256' },
               // The chain with it where the key is certified — see the curve
               // branch below for why a `.p12` wants the path and not the leaf.
               certs: [keys.certPem].concat(keys.certChainPem || []) };
    }
    if (id === 'tls-server') {
      const cert = tlsServer.serverCertificate();
      const pub = stsCrypto.publicKeyOf(cert.privateKeyPem)
        .export({ type: 'spki', format: 'pem' });
      log.debug("Leaving CryptoMetadata.pemsFor(). The TLS key.");
      return { privatePem: self.toPkcs8(cert.privateKeyPem), publicPem: pub,
               desc: { kind: 'rsa', hash: 'SHA-256' },
               certs: [cert.certPem] };
    }
    const extra = (keys.extraKeys || []).filter(function (one) {
      return 'sts-' + String(one.publicJwk.kid || one.alg) === id;
    })[0];
    if (extra) {
      const priv = extra.privateKey.export({ type: 'pkcs8', format: 'pem' });
      const pub = stsCrypto.publicKeyOf(extra.privateKey)
        .export({ type: 'spki', format: 'pem' });
      // **AND ITS CERTIFICATE, SINCE 2026-09-11.** A curve key had none for as
      // long as it existed, so `certs` was empty and PKCS#12 — which has
      // nowhere to put a bare key — was not offered. It is issued by this
      // realm's JOSE Issuing CA now, so the format is offered and the file has
      // to contain what the format needs. **THE CHAIN GOES IN TOO**: a `.p12`
      // holding a leaf and no path is importable as a key rather than as an
      // identity, which is the difference keytool and Windows both care about.
      const certified = self.certifierOf('jose', extra.publicJwk.crv
        ? (extra.alg + ':' + extra.publicJwk.crv) : extra.alg);
      const held = certified
        ? stsPki.publishedCertificateFor(
            realms.currentId() === 'default' ? '' : realms.currentId(),
            'jose', extra.publicJwk.crv
              ? (extra.alg + ':' + extra.publicJwk.crv) : extra.alg)
        : null;
      log.debug("Leaving CryptoMetadata.pemsFor(). A curve key.");
      return { privatePem: priv, publicPem: pub,
               desc: { kind: extra.publicJwk.kty === 'OKP' ? 'okp' : 'ec',
                       curve: extra.publicJwk.crv },
               certs: held ? [held.certificatePem].concat(held.chainPem) : [] };
    }
    log.debug("Leaving CryptoMetadata.pemsFor(). No PEM pair for this key.");
    return null;
  }

  // ---------------------------------------------------------------------------
  // THE EXPORT ITSELF. Answers rather than throws, for the reason
  // `decryptElement()` answers: every refusal here is something a person can
  // act on — a format this key has no encoding for, a PKCS#12 with no password,
  // a key that has not been generated yet — and an exception would reach the
  // browser as a 500 with none of that in it.
  // ---------------------------------------------------------------------------
  /**
   * Exports one key from the inventory in a format it offers.
   *
   * Answers rather than throws: a refusal carries its error code and a sentence
   * a person can act on. A post-quantum key is exported as its public half
   * only.
   * @param id - the key's inventory id
   * @param format - `pem`, `der`, `jwk` or `pkcs12`, as the key offers
   * @param password - the PKCS#12 password
   * @returns `ok` with the files and a status line, or `ok: false` with
   * `errors`
   */
  async exportKey(id, format, password) {
    const { log, stsKeysFor, realms, stsCrypto, stsPki } = this.deps;
    const self = this;
    log.debug("Entering CryptoMetadata.exportKey(). id=" + id + ", format=" +
              format);
    const row =
        self.keyInventory().filter(function (one) { return one.id === id; })[0];
    if (!row) {
      log.debug("Leaving CryptoMetadata.exportKey(). No such key.");
      return self.refused('STS-ADMIN-0589', { ok: false, errors: ['There is ' +
          'no key called "' + id + '" ' +
        'in this realm. The list on the page is what this process holds; a ' +
        'key named here and not there is usually a realm switch away.'] });
    }
    if (!row.formats.length) {
      log.debug("Leaving CryptoMetadata.exportKey(). Nothing to export.");
      return self.refused('STS-ADMIN-0590', { ok: false, errors: [row.label +
          ' cannot be exported' +
        (row.generated === false
          ? ' because it has not been generated yet. The post-quantum keys ' +
            'are made on first use — fetch /oauth2/jwks in this realm and ' +
            'come back.'
          : '.')] });
    }
    if (row.formats.indexOf(format) < 0) {
      log.debug("Leaving CryptoMetadata.exportKey(). Unsupported format.");
      return self.refused('STS-ADMIN-0591', { ok: false, errors: [row.label +
          ' cannot be exported as ' +
        format + '. It offers ' + row.formats.join(', ') + '.' +
        (format === 'pkcs12' && !row.hasCertificate
          ? ' PKCS#12 wraps a private key in a CERTIFICATE, and this service ' +
            'holds none for this key — only the signing key and the TLS key ' +
            'have one. Minting a throwaway certificate so the format worked ' +
            'would hand you a keystore this service has never presented.'
          : '')] });
    }

    // The post-quantum keys are a JWK and nothing else, and they are not a PEM
    // pair, so they do not go through the exporter at all.
    if (row.kty === 'AKP') {
      const made = (stsKeysFor().pqKeys || []).filter(function (k) {
        return k.alg === row.alg;
      })[0];
      if (!made) {
        log.debug("Leaving CryptoMetadata.exportKey(). The key vanished " +
                  "between the list and here.");
        return self.refused('STS-ADMIN-0590', { ok: false,
            errors: [row.label + ' has not been generated yet.'] });
      }
      // The PUBLIC half only. There is no interoperable private encoding for an
      // AKP key to hand over — RFC 9964 defines the public members and the seed
      // handling is still moving — so exporting a private half here would be
      // inventing a format, and a file no library reads is worse than a refusal
      // that says why.
      const text = JSON.stringify(made.publicJwk, null, 2);
      const files = [{ name: row.alg.toLowerCase() + '-public.jwk.json',
                       data: text, mime: 'application/jwk+json' }];
      // AND THE CERTIFICATE THIS REALM'S JOSE ISSUING CA ISSUED OVER IT
      // (2026-09-13), leaf first with the chain under it and — since #1064 —
      // the service Root last, from pki.chainThroughRoot(), the one place a
      // reported chain is completed. Public, and the one thing about this
      // key a relying party could not get from the JWKS.
      let held = null;
      try {
        held = stsPki.publishedCertificateFor(
          realms.currentId() === 'default' ? '' : realms.currentId(),
          'jose', row.alg);
      } catch (e) {
        log.debug("Caught in CryptoMetadata.exportKey(): " +
                  ((e && e.message) || e));
        held = null;
      }
      if (held) {
        files.push({ name: row.alg.toLowerCase() + '-chain.pem',
                     data: stsPki.chainThroughRoot(held.certificatePem,
                       held.chainPem || []).join(''),
                     mime: 'application/x-pem-file' });
      }
      log.debug("Leaving CryptoMetadata.exportKey(). An AKP public JWK.");
      return { ok: true, publicOnly: true,
               files: files,
               status: 'The PUBLIC half of ' + row.alg + ' as an AKP JWK' +
                       (held ? '; the certificate this realm\'s JOSE Issuing ' +
                               'CA issued over it, with its chain, is the ' +
                               'second file — which the management API ' +
                               'returns and a browser download, being one ' +
                               'file, does not' : '') +
                       '. There is no interoperable private encoding for ' +
                       'this key type to hand over, so the private half ' +
                       'stays in the process.' };
    }

    const pems = self.pemsFor(id);
    if (!pems) {
      log.debug("Leaving CryptoMetadata.exportKey(). No PEM pair.");
      return self.refused('STS-ADMIN-0592', { ok: false, errors: ['No key ' +
          'pair is available for ' + row.label +
        ' in this realm.'] });
    }
    try {
      const result = await stsCrypto.exportCertificateKeyPair({
        format: format,
        privatePem: pems.privatePem,
        publicPem: pems.publicPem,
        desc: pems.desc,
        password: String(password || ''),
        baseName: id,
        friendlyName: row.label,
        certs: pems.certs,
        alg: row.alg,
        use: 'sig'
      });
      log.debug("Leaving CryptoMetadata.exportKey(). " + result.files.length +
                " file(s).");
      return { ok: true, files: result.files, status: result.status };
    } catch (e) {
      // The exporter's own refusals — a PKCS#12 with no password, an
      // unreadable key — reach the page as themselves. They are better
      // sentences than anything this file would write over the top of them.
      log.debug("Leaving CryptoMetadata.exportKey(). The exporter refused: " +
                e.message);
      return self.refused('STS-ADMIN-0593', { ok: false, errors: [e.message] });
    }
  }

  // `common/signing_rotation.ts`, LAZILY: it is built at 23b-ii, after this
  // page (20a), and is read only when a page is drawn or a form posted.
  private rotation(): any {
    const { log } = this.deps;
    log.debug("Entering CryptoMetadata.rotation().");
    log.debug("Leaving CryptoMetadata.rotation().");
    return require('../common/signing_rotation');
  }

  /**
   * Reads the signing-key rotation state of a realm.
   *
   * @param realmId - the realm id
   * @returns the rotation view, or null when no rotation module is loaded
   */
  rotationViewOf(realmId) {
    const { log } = this.deps;
    log.debug("Entering CryptoMetadata.rotationViewOf().");
    let view = null;
    try {
      view = this.rotation().rotationView(realmId);
    } catch (e) {
      // No rotation module in this process (a test that loads this page
      // alone): the page is drawn without the section.
      log.debug("Caught in CryptoMetadata.rotationViewOf(): " +
                ((e && e.message) || e));
      view = null;
    }
    log.debug("Leaving CryptoMetadata.rotationViewOf().");
    return view;
  }

  // ---------------------------------------------------------------------------
  // ROTATE AND EMERGENCY (#48, rcbj's D5) — the ONE action both the console's
  // two forms and `POST /admin-api/keys/rotate|emergency` call (rule 7). It
  // queues a run of `signing.rotate-now` on the scheduler and answers its id:
  // the rotation happens on the leader, once, wherever it was asked.
  // ---------------------------------------------------------------------------
  /**
   * Queues a rotation, or an emergency rotation, of the realm's signing keys on
   * the scheduler; the one action both the console and `POST
   * /admin-api/keys/rotate|emergency` call.
   *
   * @param req - the request, for the actor
   * @param body - `action` (`rotate` or `emergency`), the units and `confirm`
   * @param via - how the action was asked for, for the audit record
   * @returns `ok` with the run's id and a link to it, or a refusal
   */
  keysAction(req, body, via) {
    const { log, realms } = this.deps;
    log.debug("Entering CryptoMetadata.keysAction().");
    const b = body || {};
    const action = String(b.action || '').trim();
    if (action !== 'rotate' && action !== 'emergency') {
      log.debug("Leaving CryptoMetadata.keysAction(). Unknown action.");
      return { ok: false, errorCode: 'STS-ADMIN-0012', status:
        HttpStatus.BAD_REQUEST,
               errors: ['The action "' + action + '" is not one of export, ' +
                        'rotate and emergency.'] };
    }
    let actor = '';
    try {
      const state = require('../admin-core/admin_views').gateStateFor(req);
      actor = String((state && state.username) || '');
    } catch (e) {
      log.debug("Caught in CryptoMetadata.keysAction(): " +
                ((e && e.message) || e));
      actor = '';
    }
    // `all` (the Rotate all button, or the API's own spelling) means every
    // unit, whatever boxes were ticked beside it.
    const asked = []
      .concat(b.units === undefined || b.units === null ? [] : b.units)
      .map(String).filter(Boolean);
    const units = asked.indexOf('all') >= 0 || b.all === true ? [] : asked;
    const answer = this.rotation().requestRotation(realms.currentId(), {
      units: units, emergency: action === 'emergency',
      confirm: b.confirm, requestedBy: actor, via: via,
      channel: /management API/.test(via) ? 'http' : 'console' });
    if (!answer.ok) {
      log.debug("Leaving CryptoMetadata.keysAction(). Refused.");
      return { ok: false, errorCode: answer.errorCode,
               status: answer.status || HttpStatus.BAD_REQUEST, errors: [answer
                 .why] };
    }
    log.debug("Leaving CryptoMetadata.keysAction(). " + answer.runId);
    return {
      ok: true, accepted: true, runId: answer.runId,
      emergency: answer.emergency, units: answer.units,
      href: '/admin/scheduler?run=' + encodeURIComponent(answer.runId),
      message: (answer.emergency ? 'An EMERGENCY rotation' : 'A rotation') +
               ' of ' + (units.length ? units.join(', ') : 'every signing ' +
               'unit and the refresh-token keys') + ' was queued as run ' +
               answer.runId + '. It runs on the scheduler\'s leader at its ' +
               'next tick.'
    };
  }

  /**
   * Builds `/admin/keys`' view: the key inventory and what the keystore holds.
   *
   * @param base - the realm's issuer base URL
   * @returns the keys view
   */
  keysJson(base) {
    const { log, realms, stsCrypto, stsKeystore, admin } = this.deps;
    const self = this;
    log.debug("Entering CryptoMetadata.keysJson().");
    const rows = self.keyInventory();
    // **`regeneratedEveryStart` WAS THE CONSTANT `true` AND THAT STOPPED BEING
    // TRUE ON 2026-09-06.** Where the keystore is in use the signing keys are
    // generated once and read back, so a resource asserting the opposite was
    // telling a caller that a key it had just exported would be gone after a
    // restart — which is the reassurance somebody would act on. It is read from
    // the keystore now. (The TLS key and the SPIFFE JWT authority really are
    // per start; the SPIFFE X.509 authority stopped being on 2026-09-11, when
    // it became a realm's Issuing CA. `keyInventory()`'s rows carry `scope`.)
    const store = stsKeystore.report();
    const out = {
      issuer: base,
      realm: realms.currentId(),
      // The page's settings block (#446: the page is drawn from this view).
      settings: admin.configSettingsJson('/admin/keys'),
      regeneratedEveryStart: !store.persisting,
      // WHAT IS DECRYPTED RIGHT NOW, and the policy that decides. It is the
      // only way to see from outside that the residency window is what it
      // claims to be — a page saying "nothing is decrypted" has to be believed,
      // so it says which realms ARE and lets a reader watch the number change.
      residency: {
        persisting: store.persisting,
        retention: store.retention,
        plaintextTtlS: store.plaintextTtlS,
        note: store.retentionNote,
        realmsHeld: store.realmsHeld,
        plaintextHeld: store.plaintextHeld
      },
      formats: stsCrypto.keystoreFormats(),
      // Which sentence the page's warning carries where the keys are not
      // persisted (#543 round 2): "protecting nothing" is development's.
      verifiesCredentials: mode.verifiesCredentials(),
      keys: rows,
      // THE ROTATION STATE (#42/#48): every signing unit's current, next and
      // retired keys and the schedule — what the Rotate controls act on.
      rotation: self.rotationViewOf(realms.currentId()),
      warning: 'THIS RESOURCE LISTS KEYS; the export operation beside it ' +
               'HANDS OVER PRIVATE KEY MATERIAL. ' +
               (store.persisting
                 ? 'The signing keys of this realm are GENERATED ONCE AND ' +
                   'WRITTEN DOWN, encrypted, so one exported here goes on ' +
                   'signing after a restart — and a copy taken out of this ' +
                   'console goes on verifying against a live JWKS.'
                 : 'Every key here is generated at start, lives only in ' +
                   'memory and dies with the process' +
                   // Per mode (#543 round 2): "checks no password" was said
                   // of a product realm whose keys were not persisted too.
                   (mode.verifiesCredentials()
                     ? '.'
                     : ', and none of them protects anything — this realm is ' +
                       'in development mode, which checks no password and ' +
                       'validates no token it did not mint.'))
    };
    log.debug("Leaving CryptoMetadata.keysJson(). " + rows.length + " key(s).");
    return out;
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2). This module builds no
// instance of its own: `common/protocol_stack.ts` builds one and calls
// `installInstance()`. The exports below are FACADES that forward to that
// instance, for the JavaScript that still calls this module through
// `require()`; a process that never runs the root gets a default instance,
// built from `defaultDeps()` (see `common/instance_slot.ts`).
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<CryptoMetadata>(
  'admin-ui/crypto_metadata',
  () => new CryptoMetadata(CryptoMetadata.defaultDeps()),
  CryptoMetadata.wire,
  helpers.log);

// ROUTES ARE REGISTERED BY THE COMPOSITION ROOT (#50, R1): requiring this
// module no longer registers anything. `common/protocol_stack.ts` calls the
// exported `registerRoutes(app)` at the point in the route order where
// requiring this module used to register them.

const log = helpers.log;

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * `/admin/crypto-metadata`: what this service does with cryptography, for every
 * identity service it advertises, and with which algorithms; and the signing
 * keys at `/admin/keys`.
 *
 * Every table is read from the module that performs the algorithm.
 * @namespace
 */
export = {
  registerRoutes: slot.forward('registerRoutes'),
  CryptoMetadata: CryptoMetadata,
  /**
   * Installs the instance the composition root built and runs its
   * wire step; a second install is refused.
   */
  installInstance: (instance: CryptoMetadata): void =>
    slot.install(instance),
  /**
   * Says where the instance in use came from: `root`, `default` or
   * `none`.
   */
  instanceOrigin: (): string => slot.origin(),
  // The instance's table, read when asked (#50, R2): the same array the
  // installed instance holds.
  get FAMILIES() {
    return slot.get().families;
  },
  STANDARDS: STANDARDS,
  // The crypto namespace (#543 phase 2c): the routes whose answers carry
  // this module's prose, and the prose itself, read off the installed
  // instance.
  PROSE_ROUTES: CryptoMetadata.PROSE_ROUTES,
  prose: CryptoMetadata.prose,
  // Filled by ../sts_metadata.js at ITS require time — see the header for why
  // this direction and not the other.
  setProtocolFamilies: slot.forward('setProtocolFamilies'),
  // For the tests, which assert these against what the modules that perform
  // the algorithms actually offer rather than against a list in a test.
  driftReport: slot.forward('driftReport'),
  keyMaterial: slot.forward('keyMaterial'),
  kerberosEtypes: slot.forward('kerberosEtypes'),
  hashing: slot.forward('hashing'),
  signatures: slot.forward('signatures'),
  encryption: slot.forward('encryption'),
  postQuantum: slot.forward('postQuantum'),
  cryptoJson: slot.forward('cryptoJson'),
  keyInventory: slot.forward('keyInventory'),
  keysJson: slot.forward('keysJson'),
  exportKey: slot.forward('exportKey'),
  // For `mgmt-api/admin_api.ts` (rule 7): the Rotate / Emergency action.
  keysAction: slot.forward('keysAction')
};
