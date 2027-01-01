// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_metadata.ts
//
// ---------------------------------------------------------------------------
// GET /admin/sts-metadata — what this mock is, protocol by protocol, endpoint
// by endpoint and spec by spec.
//
// ---------------------------------------------------------------------------
// IT WAS /sts-metadata AND IT IS A CONSOLE PAGE NOW. THREE THINGS FOLLOW
// FROM THAT AND ALL THREE ARE THE POINT OF THE MOVE.
//
//   * **IT WEARS THE CONSOLE'S CHROME.** This file no longer emits a document:
//     `renderInner()` below builds the BODY of a page and `admin.respond()`
//     wraps it in the console's shell — the same two columns, the same
//     stylesheet, the same breadcrumb, the same gate banner. The sidebar is the
//     reason a reader wanted this: the page used to be a cul-de-sac with no way
//     back to anything, reachable only from a link somebody remembered.
//   * **IT IS BEHIND THE CONSOLE'S GATE.** `admin.js` registers one
//     `app.use('/admin', ...)` above its own routes, express applies middleware
//     only to routes added after it, and this module is required LAST by
//     server.js — so this route is guarded by construction. A browser with no
//     session is sent to the sign-in screen and a caller asking for
//     `?format=json` is refused 401 rather than redirected. That is a change of
//     behaviour for anything that fetched the old path unauthenticated, and the
//     parent project's `tests/protocol/sts_metadata.js` now signs in the way
//     `tests/protocol/admin_api.js` does.
//   * **REQUIRING `admin.js` FROM HERE MOVES NOTHING.** That is the question to
//     ask of any require in this service, because require order was route
//     order until #50's R1 (and still is for a JavaScript module, which this
//     one was until it became TypeScript) — and this one is safe in both
//     directions:
//     `common/protocol_stack.ts` requires the console long before it requires
//     this file, so the require below is a cache hit that registers nothing;
//     and in a process that somehow loaded this file first, the console's
//     routes and its gate would have registered AHEAD of this page's route,
//     which is the order this page needs anyway. Since R1 the console
//     (`admin.ts`) registers nothing when required, so such a process would
//     have this page's route with no gate in front of it until something
//     called the console's `registerRoutes(app)` — one more reason this file
//     is required last, by `common/protocol_stack.ts`, after that call. There
//     is no cycle: `admin.ts` does not require this module and must not — it
//     would build this module's instance and fill the crypto page's slot at
//     the console's position, before that page has an instance to fill (and
//     when this file still registered at require, it would have registered
//     this page's route there, ahead of everything it is meant to list), and
//     before R1 it would also have dragged the console's own routes behind
//     the last module in server.js.
//
// A DOWNLOAD BUTTON is on the page because the JSON form is now behind the
// gate too: `?format=json` in a browser is a session-carrying GET, and an
// `<a download>` is the whole mechanism — this service serves no script
// anywhere (`script-src 'none'`), so a "download" that needed one would be a
// button that did nothing.
//
// It exists because this service now speaks eight protocol families across ten
// modules, and there was no way to find out what it offers short of reading
// server.js. It answers three questions: what can I call, what may I call it
// with, and what specification is it pretending to implement.
//
// **The endpoint list is read from Express's own router, not written down
// here.** That is the whole design. A hand-kept list of endpoints in a file
// next to the endpoints is a list that goes stale the first time somebody adds
// a route, and the failure is silent in the worst direction — the page still
// looks complete. So `app._router.stack` is walked on every request and the
// table below only supplies the NAME and the description for a path it finds.
// Two consequences, both shown on the page rather than hidden:
//
//   * a route that is registered and undescribed is listed as UNDOCUMENTED. It
//     still appears, with its methods, because the page's first duty is to be a
//     true list of what is callable.
//   * a description for a path that is NOT registered is listed as a stale
//     entry. That is the direction that catches a route being renamed or
//     removed.
//
// `tests/protocol/sts_metadata.js` fails on either, which is what makes the
// page's claim to completeness worth something. It is also why the route walk
// happens per request instead of at require time: at require time the answer
// would depend on module load order, and a module loaded after this one would
// be missing.
//
// The specs are necessarily hand-written — no server can introspect which
// document it is implementing — so they are written CONSERVATIVELY. Each says
// what this mock actually does against it, including where it does less than
// the specification requires, because a list of specs that overstates is worse
// than no list at all in a tool people use to learn those specs.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, R1 and R2). `StsMetadata` takes the shared
// app, the logger, the escaper, the base-URL reader, the port, `config`, the
// console, the authorization-server registry, the crypto page and the version
// module through its constructor; the build it reports is read once, when
// the instance is built. The three tables — SPECS, ENDPOINTS and PROTOCOLS —
// are DATA and stay at module level, exported as they always were: nothing
// about them depends on an instance, and a test reads them as arrays.
//
//   * **R1: requiring this file registers nothing.** `registerRoutes(app)`
//     adds `/admin/sts-metadata`, and `common/protocol_stack.ts` calls it
//     LAST, where requiring this file used to register it — so the page is
//     still the last route on the router and still behind the console's gate.
//   * **R2: the composition root builds the instance.** Handing PROTOCOLS to
//     the crypto page was the one piece of load-time work, and it is
//     `StsMetadata.wire()` now, run once for whichever instance is installed
//     — the root's, at the same point in the sequence, or a default one in a
//     process that loads this module without the root. `registeredRoutes()`
//     and `describeEndpoints()` are FACADES over that instance, for
//     `admin-core/protocol_endpoints.ts` and the tests.
// ---------------------------------------------------------------------------

import app = require('./common/app');
import helpers = require('./common/helpers');
// The admin console, for its SHELL and nothing else: `page()` through
// `respond()`, which is what puts this page in the same two columns, under the
// same sidebar and behind the same banner as every other console page. See the
// header for why requiring it here moves no route and makes no cycle. Nothing
// about what this page SAYS comes from that module — it renders, and this file
// still decides everything it renders.
import admin = require('./admin-ui/admin');
import config = require('./common/config');
// #480: the names this service signs under (a library).
import IssuerNames = require('./common/issuer_names');
// The named authorization servers this process has served. They cannot be read
// off the router — one route serves all of them — so they are listed by hand,
// the same way the Kerberos and LDAP listeners are.
import authorizationServers = require('./oauth-oidc/authorization_servers');
// ---------------------------------------------------------------------------
// THE CRYPTO PAGE, FOR ONE THING AND IN ONE DIRECTION: it reports on the same
// identity services this page draws cards for, and two hand-kept lists of
// fourteen protocol families are two lists that will disagree the first time a
// fifteenth arrives — invisibly, because each page would look complete on its
// own.
//
// So PROTOCOLS is handed over here rather than read there, and the direction is
// forced: a `require('./sts_metadata')` from that module would load THIS one at
// its position (20a), and this module's one constraint is that it is required
// LAST — so the require would take the last module in server.js and make it not
// last. The require below is the safe direction and is a cache hit: server.js
// loads that module long before this one, so it registers nothing here.
//
// It is a `setX()` rather than an export that module reads for the reason
// `logout/logout.ts` fills `admin.setLogoutReader()`: the reader has to run
// after the writer, and this is the only point in the process where that is
// guaranteed.
// ---------------------------------------------------------------------------
import cryptoMetadata = require('./admin-ui/crypto_metadata');
// THE VERSION, M.N.O. A LEAF (rule 3): registers nothing and requires nothing
// from this repository, so requiring it from the module that must be required
// LAST cannot move a route. This page is the one whose subject is what this
// service IS, so which build of it you are reading belongs in the document as
// well as in the console's footer — and a test that asserts an endpoint list is
// a test that wants to say which build produced it. See common/version.js.
import version = require('./common/version');
import InstanceSlot = require('./common/instance_slot');
// Whether the document calls this service a test double is a question of the
// mode (`describesItselfAsTestDouble()`). A LEAF library `helpers.js` loads
// first, so requiring it here moves no route and closes no cycle.
import mode = require('./common/mode');
// #543: the prose this page's answer carries is translated where it is sent,
// and the sentences made here are filled from templates `prose()` lists. A
// top-level require is safe: `server_prose` requires only libraries the
// early modules are, and this module is required last.
import serverProse = require('./common/server_prose');

// One specification: what it is, who publishes it, where to read it, and how
// far this service implements it. A few carry a `what` as well.
interface Spec {
  id: string;
  name: string;
  where: string;
  url: string;
  coverage: string;
  what?: string;
}

// One described endpoint, keyed by its Express path. `effect` is set on the
// few that DO something when followed, and `coverage` on the few whose row
// says how far it goes.
interface EndpointEntry {
  path: string;
  group: string;
  name: string;
  specs: string[];
  what: string;
  effect?: string;
  coverage?: string;
}

// One protocol family's card. See the header above PROTOCOLS.
interface Protocol {
  name: string;
  groups: string[];
  specs: string[];
  what: string;
  sockets?: string;
  notAProtocol?: boolean;
}

// ---------------------------------------------------------------------------
// The specifications this service implements, and how far.
//
// `coverage` is the honest part: "full" means a client conforming to that
// document works against this service; "partial" says what is missing;
// "minimal" means the shape is right and the enforcement is deliberately
// absent, which is what a test double is for.
// ---------------------------------------------------------------------------
/**
 * The specifications this service implements, each with its coverage (`full`,
 * `partial` or `minimal`) and what is missing.
 */
const SPECS: Spec[] = [
  // The one specification on this page that is not a protocol this service
  // speaks: it is the shape of the DOCUMENT that describes the management API.
  // It is listed because the drift check requires every referenced id to exist,
  // and because a reader who follows the /admin-api rows deserves to know which
  // version of OpenAPI they will be handed — 3.0 and 3.1 differ enough that a
  // generator pointed at the wrong one fails in the schemas rather than at the
  // top.
  { id: 'openapi', name: 'OpenAPI Specification 3.1.0',
    where: 'OpenAPI Initiative',
    url: 'https://spec.openapis.org/oas/v3.1.0.html',
    coverage: 'full for what the management API needs, which is most of a ' +
              'document and none of the hard parts: paths, operations, query ' +
              'parameters, JSON request bodies with examples, component ' +
              'schemas, tags and an empty security requirement — that last ' +
              'being how OpenAPI states "this needs no credential", which is ' +
              'true of every operation here. NO securitySchemes, no ' +
              'callbacks, no webhooks, no links, no discriminated unions. ' +
              'The document is GENERATED from the route table that registers ' +
              'the routes, so this row describes a serializer rather than a ' +
              'hand-written file.' },
  // The five SPIFFE documents. They are not RFCs — SPIFFE is a CNCF project
  // with its own numbered standards in one repository — so `where` says so
  // rather than leaving a reader to look for an RFC number that does not exist.
  { id: 'spiffe-id', name: 'SPIFFE-ID',
    where: 'SPIFFE (CNCF)',
    url: 'https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE-ID.md',
    coverage: 'full: the whole grammar, checked on the RAW TEXT rather than ' +
              'through a URL parser — the trust domain lower-case and ' +
              'restricted to letters, digits, dots, dashes and underscores; ' +
              'no port, userinfo, query or fragment; no empty, relative or ' +
              'percent-encoded path segment; the 2048- and 255-byte limits; ' +
              'and the reserved /spire path. An upper-case trust domain is ' +
              'REFUSED rather than normalised, because `new URL()` would ' +
              'lower-case it silently and a client that sent the wrong form ' +
              'would never learn it.' },
  { id: 'spiffe-x509-svid', name: 'X509-SVID',
    where: 'SPIFFE (CNCF)',
    url: 'https://github.com/spiffe/spiffe/blob/main/standards/X509-SVID.md',
    coverage: 'full for issuing: exactly one URI subjectAltName holding the ' +
              'SPIFFE ID, CA:FALSE, keyUsage digitalSignature with no ' +
              'keyCertSign, extKeyUsage serverAuth AND clientAuth (an SVID ' +
              'is used at both ends of an mTLS connection), and EC P-256 by ' +
              'default with RSA and Ed25519 available. NOT verified on the ' +
              'way IN: nothing here validates a presented SVID, because ' +
              'nothing here authenticates anybody.' },
  { id: 'spiffe-jwt-svid', name: 'JWT-SVID',
    where: 'SPIFFE (CNCF)',
    url: 'https://github.com/spiffe/spiffe/blob/main/standards/JWT-SVID.md',
    coverage: 'full in both directions, and this is the one SPIFFE surface ' +
              'here that REFUSES: minting requires an audience, and ' +
              'ValidateJWTSVID really checks — signature against the trust ' +
              'domain\'s JWT authorities, exp with no leeway, the audience, ' +
              'and that the sub belongs to the trust domain whose key ' +
              'verified it. There is deliberately no `iss` claim: a JWT-SVID ' +
              'is verified against the bundle of the trust domain in its ' +
              '`sub`, and an issuer claim would teach a client to check the ' +
              'wrong thing.' },
  { id: 'spiffe-bundle', name: 'SPIFFE Trust Domain and Bundle',
    where: 'SPIFFE (CNCF)',
    url: 'https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Trust_Domain_and_Bundle.md',
    coverage: 'full for the document: a JWK Set with `spiffe_sequence` and ' +
              '`spiffe_refresh_hint`, every key carrying `use` of x509-svid ' +
              'or jwt-svid, and x5c holding base64 DER. A submitted ' +
              'federated bundle is CHECKED against those rules — one of the ' +
              'few refusals here — because a consumer MUST IGNORE a JWK with ' +
              'no `use`, so a bundle missing it verifies nothing and reports ' +
              'no error. PARTIAL for federation: the bundle endpoint URL of ' +
              'a relationship is recorded and NEVER FETCHED, so bundles are ' +
              'pushed in rather than polled.' },
  { id: 'spiffe-workload-api',
    name: 'SPIFFE Workload API and Workload Endpoint',
    where: 'SPIFFE (CNCF)',
    url: 'https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Workload_API.md',
    coverage: 'partial, and the gap is attestation of a TCP caller. ' +
              'Five of the seven methods are implemented — FetchX509SVID, ' +
              'FetchX509Bundles, FetchJWTSVID, FetchJWTBundles, ' +
              'ValidateJWTSVID — over a Unix socket and over TCP, with the ' +
              'streams held open and re-sent at half the SVID lifetime so a ' +
              'client\'s rotation path runs. The mandatory ' +
              '`workload.spiffe.io: true` header IS enforced — always in ' +
              'product mode, and in development unless ' +
              'spiffe.requireSecurityHeader is off (#181). FetchWITSVID ' +
              'and FetchWITBundles answer Unimplemented, because the ' +
              'Workload Identity Token\'s format is not settled in a ' +
              'document this service could implement against and inventing ' +
              'one would be inventing a credential format. NO CREDENTIAL IS ' +
              'ASKED FOR AND THERE MUST NOT BE ONE — the Workload Endpoint ' +
              'specification says the endpoint MUST NOT require direct ' +
              'authentication of its clients and that TLS MUST NOT be ' +
              'required — so what is needed is ATTESTATION. A caller on the ' +
              'Unix socket is attested from the kernel\'s account of the ' +
              'connecting process by the unix, docker, k8s and systemd ' +
              'workload attestors (#40, #170) — the docker one asking ' +
              'Podman as well as the Docker Engine, and, with ' +
              'spiffe.dockerSigstoreEnabled, requiring a cosign image ' +
              'signature that verifies with its Rekor bundle and adding ' +
              'SPIRE\'s image-signature selectors (the online Rekor lookup ' +
              'and the new sigstore bundle format are not done). A caller ' +
              'over TCP has no process to ask and ' +
              'is identified by its transport, endpoint and source address ' +
              '(`transport:`, `endpoint:`, `peer:`), so section 3 allows TCP ' +
              'only where the network authenticates the source address: ' +
              'PRODUCT mode does not bind the TCP port unless ' +
              'spiffe.workloadTcpSourceAuthenticated declares that, and not ' +
              'on a wildcard address, and refuses a registration entry that ' +
              'selects nothing but the transport and endpoint (#166). ' +
              'Development serves TCP to anybody who reaches it.' },
  { id: 'spiffe-broker-api',
    name: 'SPIFFE Broker API and Broker Endpoint',
    where: 'SPIFFE (CNCF), Incubating',
    url: 'https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Broker_API.md',
    coverage: 'partial: all four methods of spiffe.broker.API — ' +
              'SubscribeToX509SVID, SubscribeToX509Bundles, FetchJWTSVID, ' +
              'SubscribeToJWTBundles — on a mutual-TLS listener of its own ' +
              'per realm (spiffe.brokerPort, off by default), with the ' +
              '`broker.spiffe.io: true` header required, a caller refused ' +
              'unless its X509-SVID names a broker in spiffe.brokers and the ' +
              'reference type is one that broker is allowed, and section ' +
              '4.8\'s refusals carrying a google.rpc.ErrorInfo. A ' +
              'WorkloadPIDReference is attested by the workload attestors ' +
              'through a pidfd; a KubernetesObjectReference to a POD by the ' +
              'k8s attestor over this node\'s kubelet. Missing: references ' +
              'to Kubernetes objects other than pods (they need the API ' +
              'server), SPIRE\'s cluster pod-reference scope, a Unix socket ' +
              'endpoint, and gRPC server reflection; a stopped workload is ' +
              'noticed at the stream\'s next re-send.' },
  { id: 'spire-server-api', name: 'SPIRE Server API',
    where: 'SPIRE (CNCF) — spire-api-sdk',
    url: 'https://github.com/spiffe/spire-api-sdk',
    coverage: 'partial: six services and 42 methods are served from the ' +
              'vendored protos, of which 36 are implemented. The six that ' +
              'are not each answer with a reason — AppendBundle and ' +
              'PublishJWTAuthority (they would publish an authority this ' +
              'server holds no key for), RefreshBundle (it would fetch a URL ' +
              'somebody registered), and the three WIT methods. THE CALLER ' +
              'IS AUTHENTICATED AND AUTHORIZED: the TCP port is mutual TLS, ' +
              'the caller\'s SPIFFE ID is taken from its X509-SVID\'s URI ' +
              'SAN and verified against the trust bundle, and every method ' +
              'is checked against SPIRE\'s own policy_data.json — local, ' +
              'agent, admin, downstream — with the Unix socket trusted as ' +
              '`local` the way a real spire-server trusts its private one. ' +
              'RenewAgent stopped being unimplemented because of it: it ' +
              'renews the agent on the connection. There is no setting that ' +
              'restores the old posture, where the port was plain and ' +
              'anybody who reached it could create a registration entry ' +
              'granting any identity: spiffe.authRequired was removed on ' +
              '2026-09-06.' },
  { id: 'rfc4120', name: 'Kerberos v5 (RFC 4120)',
    where: 'IETF',
    url: 'https://www.rfc-editor.org/rfc/rfc4120',
    coverage:
      'partial: the AS and TGS exchanges over TCP, UDP and MS-KKDCP, with ' +
              'pre-authentication (PA-ENC-TIMESTAMP), PA-ETYPE-INFO2 ' +
              'carrying the salt, ticket flags, clock-skew enforcement and ' +
              'the error catalogue. Trusts with other realms are records, ' +
              'one per partner (Protocols → Kerberos → Trusts, ' +
              '/admin-api/kerberos/trusts): referrals through transitive ' +
              'trusts with transited checked, inter-realm keys from a ' +
              'shared password or generated, rotated with a grace for the ' +
              'one replaced. FAST and OTP pre-authentication are ' +
              'their own rows (RFC 6113, RFC 6560), and so is PKINIT (RFC ' +
              '4556); no request signatures, no kpasswd (S4U is [MS-SFU], ' +
              'its own row). The AP ' +
              'exchange belongs to the acceptor (SPNEGO), not here. ' +
              // The rule for these notes is that they say what would mislead
              // somebody who believed the row. "Pre-authentication is
              // implemented" is true and, on its own, implies an account
              // database with per-account secrets in it.
              'ANY username authenticates and every user account shares ONE ' +
              'password, which the setting krb5.userPassword publishes: ' +
              'pre-authentication is verified for real (the password is the ' +
              'key, so it has to be), but it is the same password for ' +
              'everybody and an unknown username is created on the spot ' +
              'rather than refused. THAT IS DEVELOPMENT MODE. In product ' +
              'mode the fixture accounts, the second realm and every ' +
              'delegation rule are absent, nothing is created on demand, no ' +
              'password is published, the configured service account exists ' +
              'only where krb5.servicePassword is set to something other ' +
              'than its published default, and each realm\'s krbtgt key is ' +
              'RANDOM, sealed on the directory and rotated by the ' +
              'krb5.krbtgt-rotate job (krb5.krbtgtRotationIntervalDays), ' +
              'the version it replaces kept for the longest a TGT under it ' +
              'can live; "rotate and invalidate" keeps nothing. No ' +
              'post-quantum Kerberos enctype is standardised, so the ' +
              'rotation uses the AES enctypes. A product KDC authenticates ' +
              'the ' +
              'directory\'s PEOPLE with keys derived from their own ' +
              'passwords (after they sign in once), and service principals ' +
              'with random keys an operator created; and a person who holds ' +
              'or must hold a second factor gets NO ticket on the password ' +
              'alone (KDC_ERR_POLICY, after the password verified) — only ' +
              'through FAST with OTP pre-authentication, or with a ' +
              'certificate through PKINIT.' },
  { id: 'rfc6113', name: 'A Generalized Framework for Kerberos ' +
                         'Pre-Authentication — FAST (RFC 6113)',
    where: 'IETF',
    url: 'https://www.rfc-editor.org/rfc/rfc6113',
    coverage: 'partial: FAST in the AS exchange with the one armor type, ' +
              'FX_FAST_ARMOR_AP_REQUEST — a TGT for this realm\'s ' +
              'ticket-granting service with a subkey, the armor key ' +
              'KRB-FX-CF2 of the two — the req-checksum, the armored ' +
              'KrbFastReq replacing the outer request, every error carried ' +
              'as PA-FX-ERROR inside the armor, a KrbFastFinished over the ' +
              'ticket, the reply key always strengthened, PA-FX-COOKIE, and ' +
              'the encrypted challenge (section 5.4.6) with its replay check. ' +
              'PA-FX-FAST is advertised in every KDC_ERR_PREAUTH_REQUIRED ' +
              'wherever the directory is loaded. NOT implemented: FAST in ' +
              'the TGS exchange (implicit armor — a TGS-REQ that carries it ' +
              'is answered unarmored, which MIT\'s client accepts), ' +
              'the hide-client-names option ' +
              '(refused as an unknown critical option), authentication sets ' +
              '(section 5.3) and AD-authentication-strength. An anonymous ' +
              'PKINIT TGT (RFC 8062, its own row) armors as a host\'s ' +
              'does.' },
  { id: 'rfc6560', name: 'One-Time Password (OTP) Pre-Authentication ' +
                         '(RFC 6560)',
    where: 'IETF',
    url: 'https://www.rfc-editor.org/rfc/rfc6560',
    coverage: 'partial: PA-OTP-CHALLENGE and PA-OTP-REQUEST inside FAST, ' +
              'four-pass (the nonce bound by a cookie) and two-pass, for ONE ' +
              'kind of token: the person\'s authenticator app (RFC 6238), ' +
              'verified by the sign-in screen\'s own verifier and once-only ' +
              'step. The token information asks for the PIN separately, and ' +
              'the PIN IS THE PASSWORD, checked as the Kerberos key it ' +
              'derives — so one exchange proves both factors, and an app ' +
              'password is refused. The OTP value travels in otp-value (the ' +
              'host-key armor authenticates the KDC); must-encrypt-nonce, ' +
              'hashed OTP values, PIN change and resynchronisation are not ' +
              'implemented.' },
  { id: 'rfc8129', name: 'Authentication Indicator in Kerberos Tickets ' +
                         '(RFC 8129, over RFC 7751\'s AD-CAMMAC)',
    where: 'IETF',
    url: 'https://www.rfc-editor.org/rfc/rfc8129',
    coverage: 'partial: a ticket from an OTP pre-authentication carries the ' +
              'indicator `otp` in an AD-CAMMAC (inside AD-IF-RELEVANT) with ' +
              'a kdc-verifier and a svc-verifier; the TGS copies it from this ' +
              'realm\'s own TGT into the tickets it buys (never under S4U or ' +
              'across a trust); the acceptor reads it only from a CAMMAC ' +
              'that verifies under its key, and /authn/spnego counts it as ' +
              'a second factor. A PKINIT ticket carries `pkinit`, and ' +
              '`pkinit-hardware` beside it for a smart-card logon ' +
              'certificate over a key this service never held, which ' +
              '/authn/spnego reads as `swk` and `hwk`. No other indicator is ' +
              'issued, and other-verifiers are neither written nor read.' },
  { id: 'rfc4556', name: 'Public Key Cryptography for Initial ' +
                         'Authentication in Kerberos — PKINIT (RFC 4556)',
    where: 'IETF',
    url: 'https://www.rfc-editor.org/rfc/rfc4556',
    coverage: 'partial: PA-PK-AS-REQ in the AS exchange, in FAST and out, ' +
              'per trust realm (krb5.pkinit, on by default). The signed ' +
              'AuthPack is verified (SHA-256, SHA-384 or SHA-512 — SHA-1 ' +
              'and MD5 are refused with the RFC 8636 error data); the ' +
              'client certificate is validated to the service Root through ' +
              'this realm\'s own identity Issuing CAs, its revocation ' +
              'consulted under pki.revocationCheck, its EKU required ' +
              '(id-pkinit-KPClientAuth or smart-card logon) and its binding ' +
              'to the client checked — recorded on the person\'s entry, or ' +
              'an id-pkinit-san naming them; the paChecksum, the timestamp ' +
              'and a replay check across the cluster. The reply is ' +
              'Diffie-Hellman (MODP groups 14 to 18, RFC 3526), signed with ' +
              'the realm\'s KDC certificate (id-pkinit-KPKdc and an ' +
              'id-pkinit-san of krbtgt/REALM) from a Kerberos KDC Issuing ' +
              'CA of its own; the ticket ends no later than the client ' +
              'certificate and carries AD-INITIAL-VERIFIED-CAS, which the ' +
              'TGS copies. NOT implemented: public-key encryption of the ' +
              'reply key (section 3.2.3.2), refused ' +
              'KDC_ERR_PUBLIC_KEY_ENCRYPTION_NOT_SUPPORTED because it has no ' +
              'forward secrecy; MODP group 2, refused as too weak; DH key ' +
              'reuse (no serverDHNonce); and certificates from any authority ' +
              'but this realm\'s. No post-quantum PKINIT is standardised.' },
  { id: 'rfc8070', name: 'PKINIT Freshness Extension (RFC 8070)',
    where: 'IETF',
    url: 'https://www.rfc-editor.org/rfc/rfc8070',
    coverage: 'full: a PA-AS-FRESHNESS token, sealed under the realm\'s ' +
              'krbtgt key and valid for the clock skew, in every ' +
              'KDC_ERR_PREAUTH_REQUIRED that asks for one or where the realm ' +
              'requires one; required by default ' +
              '(krb5.pkinitRequireFreshness), with KDC_ERR_PREAUTH_FAILED ' +
              'and KDC_ERR_PREAUTH_EXPIRED each carrying a fresh token.' },
  { id: 'rfc8636', name: 'PKINIT Algorithm Agility (RFC 8636)',
    where: 'IETF',
    url: 'https://www.rfc-editor.org/rfc/rfc8636',
    coverage: 'full: the four KDFs (SHA-1, SHA-256, SHA-384, SHA-512), the ' +
              'strongest the client offers chosen, with the OtherInfo ' +
              'binding ' +
              'the AS-REQ and the PA-PK-AS-REP into the reply key (held to ' +
              'section 8\'s vectors); TD-CMS-DIGEST-ALGORITHMS and ' +
              'TD-CERT-DIGEST-ALGORITHMS on the two digest refusals; ' +
              'KDC_ERR_NO_ACCEPTABLE_KDF. RFC 4556\'s own derivation is ' +
              'refused unless krb5.pkinitLegacyKdf allows it.' },
  { id: 'rfc5349', name: 'Elliptic Curve Cryptography Support for PKINIT ' +
                         '(RFC 5349)',
    where: 'IETF',
    url: 'https://www.rfc-editor.org/rfc/rfc5349',
    coverage: 'full: ECDH on P-256, P-384 and P-521 as the key agreement, ' +
              'ECDSA client and KDC certificates and signatures, and ' +
              'TD-DH-PARAMETERS listing the curves first.' },
  { id: 'rfc8062', name: 'Anonymity Support for Kerberos (RFC 8062)',
    where: 'IETF',
    url: 'https://www.rfc-editor.org/rfc/rfc8062',
    coverage: 'partial: anonymous PKINIT in the AS exchange — an unsigned ' +
              'AuthPack for WELLKNOWN/ANONYMOUS, a TGT in ' +
              'WELLKNOWN:ANONYMOUS ' +
              'with the anonymous flag and nothing naming anybody, and ' +
              'PA-PKINIT-KX, the KDC\'s contribution to the session key — ' +
              'as FAST ARMOR for a client with no host keytab ' +
              '(krb5.anonymousPkinit). By policy it is only that: only a ' +
              'TGT for this realm is issued, and the TGS refuses an ' +
              'anonymous ticket. NOT implemented: anonymous tickets in the ' +
              'TGS exchange (section 4.2) and an authenticated client ' +
              'asking for an anonymous ticket.' },
  { id: 'rfc3961', name: 'Kerberos encryption framework (RFC 3961/3962/8009, ' +
                         'RFC 4757)',
    where: 'IETF',
    url: 'https://www.rfc-editor.org/rfc/rfc3961',
    coverage: 'full for the etypes offered: aes128/256-cts-hmac-sha1-96 (17, ' +
              '18), aes128/256-cts-hmac-sha256/384 (19, 20) and ' +
              'arcfour-hmac-md5 (23). DES is decode-only and not offered. ' +
              'Which of the five are offered at all is krb5.enctypes, all ' +
              'five by default in development; in product mode 23 is never ' +
              'offered, derived or accepted (RFC 8429, #182), which leaves ' +
              'the four AES types. A number the codec does not implement ' +
              'stops the service at startup. The same codec runs in the ' +
              'browser.' },
  { id: 'ms-sfu', name: '[MS-SFU] Kerberos Protocol Extensions: ' +
                       'Service for User and Constrained Delegation',
    where: 'Microsoft Open Specifications',
    url:
      'https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sfu/',
    coverage: 'partial: S4U2Self (PA-FOR-USER with the section 2.2.1 ' +
              'S4UByteArray checksum, HMAC-MD5 at key usage 17) and ' +
              'S4U2Proxy (cname-in-addl-tkt with the evidence ticket), ' +
              'authorized BOTH ways — msDS-AllowedToDelegateTo on the front ' +
              'end and msDS-AllowedToActOnBehalfOfOtherIdentity on the back ' +
              'end, with the asymmetries between them enforced: classic ' +
              'needs forwardable evidence and resource-based needs ' +
              'PA-PAC-OPTIONS with the resource-based bit, refused with ' +
              'KDC_ERR_BADOPTION without it. S4U_DELEGATION_INFO is written ' +
              'into the PAC. ACROSS TRUSTS: S4U2Self for a user of another ' +
              'realm through as many transitive trusts as the path needs ' +
              '(PA-S4U-X509-USER too), and resource-based S4U2Proxy to a ' +
              'target in another realm, its evidence PAC-verified with the ' +
              'inter-realm key; classic delegation crosses only where both ' +
              'realms set krb5.crossRealmClassicDelegation. NOT ' +
              'implemented: the U2U variants, and no ' +
              'attempt is made to model a real domain\'s ACL on either ' +
              'attribute — the two lists are configuration in ' +
              'krb5_principals.js and are published at /admin/delegation.' },
  { id: 'ms-pac', name: '[MS-PAC] Privilege Attribute Certificate',
    where: 'Microsoft Open Specifications',
    url:
      'https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pac/',
    coverage: 'partial: every ticket carries a signed PAC — logon ' +
              'information (KERB_VALIDATION_INFO, NDR), client info, UPN/DNS ' +
              'info, attributes and the requestor SID. A TGT gets two ' +
              'signatures and a service ticket four, per sections ' +
              '2.8.2/2.8.3. CLIENT CLAIMS (PAC_CLIENT_CLAIMS_INFO, 2.11) are ' +
              'produced while krb5.pacClaims is on (#493), never ' +
              'compressed; claims buffers arriving in another realm\'s PAC ' +
              'are decoded (XPRESS Huffman included) and carried. Device ' +
              'info and DEVICE claims are not produced. A PAC arriving ' +
              'across a trust is SID-FILTERED as section 4.1.2.2 says for ' +
              'the trust\'s boundary before it is re-signed — device info ' +
              'dropped, a claims set dropped unless the trust allows it — ' +
              'and a referral\'s PAC is signed with the inter-realm key.' },
  // #2272: the GSS-API mechanism the acceptor and SPNEGO speak.
  { id: 'rfc4121', name: 'The Kerberos Version 5 GSS-API Mechanism: ' +
                         'Version 2 (RFC 4121)',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc4121',
    coverage: 'partial: context establishment. The InitialContextToken ' +
              'framing (the Kerberos mechanism OID and the two-byte token ' +
              'ids) is read and written, the AP-REQ\'s 0x8003 ' +
              'authenticator checksum is read by the acceptor (its flags, ' +
              'mutual authentication and delegation) and written by the ' +
              'client side, and an AP-REP is returned when mutual ' +
              'authentication is asked for. MIC tokens (section 4.2.6.1) ' +
              'sign and verify SPNEGO\'s mechListMIC, under the acceptor ' +
              'subkey when there is one. Missing: channel bindings are ' +
              'reported, not compared with the TLS channel, and no surface ' +
              'exchanges Wrap tokens once the context is established.' },
  { id: 'rfc4178', name: 'SPNEGO (RFC 4178)',
    where: 'IETF',
    url: 'https://www.rfc-editor.org/rfc/rfc4178',
    coverage: 'full for one mechanism: NegTokenInit (with the optimistic ' +
              'mechToken) and NegTokenResp in all four negStates, the ' +
              'mechListMIC in both directions with section 5\'s rule for ' +
              'when it is mandatory, and [MS-SPNG]\'s NegTokenInit2 decoded. ' +
              'Only Kerberos is actually offered — NTLM is recognised in a ' +
              'client\'s mechTypes list and never selected, because offering ' +
              'a mechanism this service cannot perform would be a lie a ' +
              'client would act on. A mechListMIC that does not verify is a ' +
              'REJECT, not a warning: it is the whole of the downgrade ' +
              'defence.' },
  { id: 'rfc4559', name: 'SPNEGO-based HTTP authentication (RFC 4559)',
    where: 'IETF',
    url: 'https://www.rfc-editor.org/rfc/rfc4559',
    coverage: 'full: the bare "WWW-Authenticate: Negotiate" challenge, the ' +
              'token in Authorization, and the mutual-authentication token ' +
              'returned in WWW-Authenticate on the 200. One difference from ' +
              'a real server is stated rather than hidden: a half-finished ' +
              'negotiation is held against the client address rather than ' +
              'the CONNECTION, because Express offers no stable connection ' +
              'identity — which is also why real SPNEGO breaks behind ' +
              'connection-pooling proxies.' },
  { id: 'ms-kkdcp', name: '[MS-KKDCP] Kerberos KDC Proxy Protocol',
    where: 'Microsoft Open Specifications',
    url:
      'https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kkdcp/',
    coverage: 'minimal: POST /KdcProxy accepts a KDC-PROXY-MESSAGE and ' +
              'relays it to the KDC in this process. Exists because a ' +
              'browser ' +
              'cannot open a raw socket to port 88.' },
  // --- SCIM 2.0 ------------------------------------------------------------
  //
  // Three documents rather than one, and the split is worth knowing: 7642 is
  // the requirements and use cases (no wire format at all), 7643 is the schema,
  // and 7644 is the protocol. A client author who has read only one of them has
  // usually read 7644 and is looking for the attribute characteristics, which
  // are in 7643.
  // --- The Shared Signals Framework and the four IETF documents it is
  //     assembled from, plus CAEP. SSF is the PIPE; CAEP and RISC are the
  //     vocabularies spoken over it. CAEP has been here since 2026-09-03 and
  //     RISC since 2026-09-04, so both are in this list now — and neither was
  //     until it was real, because a specification named here and not
  //     implemented is an IDLE CLAIM and tests/protocol/sts_metadata.js fails
  //     the page for one.
  { id: 'xacml30', name: 'OASIS XACML 3.0 (core)',
    where: 'OASIS',
    url: 'https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html',
    coverage: 'full for the mandatory feature set: the policy language, the ' +
              'seven decision values including the three extended ' +
              'Indeterminates, target matching, conditions, variables, the ' +
              'twelve combining algorithms, obligations and advice, policy ' +
              'references, and the standard function library over all ' +
              'seventeen datatypes. Held to the OASIS conformance suite — ' +
              '454 of the 455 mandatory cases pass, and the one exception is ' +
              'recorded with its argument in xacml/conformance/MANIFEST.js. ' +
              'NOT covered: AttributeSelector and the XPath functions (a ' +
              'policy using one is Indeterminate rather than silently ' +
              'empty), the Multiple Decision and Hierarchical Resource ' +
              'profiles, and administrative delegation.' },
  { id: 'authzen10', name: 'AuthZEN Authorization API 1.0',
    where: 'OpenID Foundation',
    url: 'https://openid.net/specs/authorization-api-1_0.html',
    coverage: 'partial: the Access Evaluation API (section 6), decided by ' +
              'the XACML engine against the realm\'s root policy through a ' +
              'per-realm attribute catalogue, with X-Request-ID and the ' +
              'section 11.3 challenge, the Access Evaluations API (section ' +
              '7) with its three semantics, and the PDP metadata (section ' +
              '9) at both its forms, signed_metadata included, and the ' +
              'Obligations Profile draft for a PEP that declares the types, ' +
              'and the three Search APIs (section 8) over this service\'s ' +
              'own people, applications, APIs, delegation relationships and ' +
              'policy actions, paged and not transitive. Missing: ' +
              'per-result obligations in a search, and the OAuth profile, ' +
              'still a draft.' },
  { id: 'ext-authz', name: 'External authorization, envoy.service.auth.v3',
    where: 'The Envoy project',
    url: 'https://www.envoyproxy.io/docs/envoy/latest/api-v3/service/auth/' +
         'v3/external_auth.proto',
    coverage: 'partial: the gRPC method Authorization/Check about an HTTP ' +
              'request, one uncompressed message, each asked as an AuthZEN ' +
              'evaluation. A yes changes nothing in the request, and a no ' +
              'has a status, a JSON body and, on 401, a challenge. Missing: ' +
              'the plain HTTP form, headers added or removed on a yes, ' +
              'dynamic metadata, and connections that are not HTTP.' },
  { id: 'authzen-arap',
    name: 'AuthZEN Access Request and Approval Profile 1.0 (draft)',
    where: 'OpenID Foundation AuthZEN WG',
    url: 'https://openid.github.io/authzen/' +
         'authzen-access-request-approval-profile-1_0.html',
    coverage: 'partial: the requestable denial (context.access_request, ' +
              'evaluation_id, evaluated_at, reason) where the realm\'s ' +
              'policy marks a Deny with the access-request advice, bound by ' +
              'value with a binding_token this realm signs (inline claims ' +
              'and binding_hash) and by reference from the denial record; ' +
              'the submission with Idempotency-Key, 201 or 202 and a Task ' +
              'Handle; the task status endpoint with Retry-After; ' +
              'cancellation by POST or DELETE; the six statuses; the ' +
              'reevaluate completion mode, approval.id resolved in trusted ' +
              'state, approval.state issued and verified with the lookup ' +
              'still required, and the approval reaching the policy as ' +
              'trusted facts; next_action and the five reasons; every ' +
              'problem type; the metadata member, jwks_uri and capability; ' +
              'request_schema_url on a requestable denial, the same ' +
              'origin\'s JSON Schema of the submission\'s optional ' +
              'augmentations; display on a requestable denial and on a ' +
              'Task Handle, the advice\'s own words or the service\'s in ' +
              'the language asked for, while ' +
              'authzen.accessRequestDisplay is on; form_url, the portal\'s ' +
              'hosted form where the denial\'s subject submits it, and ' +
              'links.ticket, while authzen.accessRequestForm is on. ' +
              'Missing: nothing of the base profile; each companion\'s ' +
              'own note says what it lacks.' },
  { id: 'authzen-arap-callback',
    name: 'AuthZEN Callback Notifications Profile 1.0 (draft)',
    where: 'OpenID Foundation AuthZEN WG',
    url: 'https://openid.github.io/authzen/' +
         'authzen-access-request-callback-profile-1_0.html',
    coverage: 'partial: a submission\'s callback (endpoint, state, ' +
              'events), the endpoint held to the URLs an administrator ' +
              'registered for the requesting PEP, a notification-only ' +
              'callback for each requested terminal event, authenticated ' +
              'by a short JWT this realm signs, under the outbound policy. ' +
              'A network error, a timeout or an HTTP 5xx is retried up to ' +
              'the attempt bound; an HTTP 4xx or a URL the outbound policy ' +
              'refuses is not. A bulk request\'s callback, sent once for ' +
              'the bundle\'s aggregate status with the partial event and ' +
              'its items, while authzen.accessRequestBulkCallbacks is on. ' +
              'Deployment-level event subscriptions in this service\'s ' +
              'own two forms, pending the drafts: an application\'s ' +
              'callback URL marked subscribe ' +
              '(authzen.accessRequestStandingCallbacks), and an ' +
              'access-request-finished event over Shared Signals ' +
              '(authzen.accessRequestSignals). Missing: a subscription ' +
              'format of the drafts\' own, which none defines yet.' },
  { id: 'authzen-arap-catalog',
    name: 'AuthZEN Access Request Catalog Profile 1.0 (draft)',
    where: 'OpenID Foundation AuthZEN WG',
    url: 'https://openid.github.io/authzen/' +
         'authzen-access-request-catalog-profile-1_0.html',
    coverage: 'partial: request_catalogs_url on a recorded requestable ' +
              'denial whose policy advice lists entitlements, while ' +
              'authzen.accessRequestCatalogs is on; the Catalogs Document ' +
              'with its one field, requested_access.entitlement; the ' +
              'Catalog Endpoint with q, cursor and limit, answered only to ' +
              'the caller the denial was answered to; the value validated ' +
              'at submission and reaching the policy as a trusted fact of ' +
              'the approval; risk_level and owner from the advice and ' +
              'granted from a live approval of the subject\'s, while ' +
              'authzen.accessRequestCatalogItemFields is on; scope_params ' +
              'on a dependent field, requested_access.entitlement_scope, ' +
              'scoped by the entitlement, validated at submission, while ' +
              'authzen.accessRequestCatalogScopes is on. Missing: the ' +
              'agent protocol catalogs.' },
  { id: 'authzen-arap-actor',
    name: 'AuthZEN Actor Delegation Profile 1.0 (draft)',
    where: 'OpenID Foundation AuthZEN WG',
    url: 'https://openid.github.io/authzen/' +
         'authzen-access-request-actor-profile-1_0.html',
    coverage: 'partial: client.actor, its id, issuer and type and the ' +
              'nested act chain, verified against the caller\'s own ' +
              'credential (one link that is the caller itself, or the act ' +
              'chain of its own access token, link for link) and refused ' +
              'otherwise, while authzen.accessRequestActor is on; ' +
              'client.source recorded as audit metadata; both shown to ' +
              'the approvers and never a policy fact; approval routed to ' +
              'the owners of the applications and service accounts the ' +
              'chain names, where the advice asks, while ' +
              'authzen.accessRequestActorRouting is on; a signed assertion ' +
              'as proof of a chain, client.actor.assertion, this ' +
              'service\'s own form pending the draft, verified against a ' +
              'key set bound to its issuer and spent once, while ' +
              'authzen.accessRequestActorAssertions is on. Missing: ' +
              'deployment policies as proof of a chain.' },
  { id: 'authzen-arap-bulk',
    name: 'AuthZEN Bulk Access Requests Profile 1.0 (draft)',
    where: 'OpenID Foundation AuthZEN WG',
    url: 'https://openid.github.io/authzen/' +
         'authzen-access-request-bulk-profile-1_0.html',
    coverage: 'partial: items, each with its own denial checked as a ' +
              'single submission is, from one caller about one ' +
              'application, while authzen.accessRequestBulk is on; the ' +
              'Task Handle\'s items with each item\'s own status and ' +
              'result, the aggregate status with partial, no top-level ' +
              'result; cancellation of the pending items and 409 once ' +
              'every item finished; each item approved and re-evaluated ' +
              'on its own; Idempotency-Key over the whole body. Missing: ' +
              'a bundle denial and the bulk binding_hash (this service ' +
              'issues per-item denials only). A callback on a bulk ' +
              'request with the partial event, while ' +
              'authzen.accessRequestBulkCallbacks is on.' },
  { id: 'xacmljson', name: 'JSON Profile of XACML 3.0 v1.1',
    where: 'OASIS',
    url: 'https://docs.oasis-open.org/xacml/xacml-json-http/v1.1/os/' +
         'xacml-json-http-v1.1-os.html',
    coverage: 'full for the request and response: the shorthand category ' +
              'names, the short datatype names, datatype inference from the ' +
              'JSON type (including the integer/double distinction, which is ' +
              'read from the source text because JSON.parse has already ' +
              'thrown it away), arrays as bags, obligations, advice and the ' +
              'PolicyIdentifierList. The profile defines no policy syntax, ' +
              'so policies stay XML.' },
  // #2272: the policy language the console and /admin-api read and write.
  { id: 'alfa', name: 'ALFA for XACML Version 1.0 (draft)',
    where: 'OASIS (Committee Specification Draft)',
    url: 'https://docs.oasis-open.org/xacml/alfa-for-xacml/v1.0/' +
         'alfa-for-xacml-v1.0.html',
    coverage: 'partial: policy sets, policies and rules with their ' +
              'targets, conditions, obligations and advice, read and ' +
              'written over the same model as the XACML XML, so a policy ' +
              'decides the same whichever form it came in. Literals of the ' +
              'other datatypes are written as casts, an attribute is ' +
              'declared before it is used, mustbepresent and issuer are ' +
              'given per use, and a higher-order function takes a function ' +
              'by its short name. Imported at /admin/xacml and by ' +
              'import-alfa on /admin-api/xacml, and every policy can be ' +
              'shown as ALFA. What the emitter writes the parser reads and ' +
              'decides identically. Missing: macros, advice at namespace ' +
              'scope and imports across files are refused by name. ALFA ' +
              'has no conformance suite.' },
  { id: 'ssf', name: 'OpenID Shared Signals Framework 1.0',
    where: 'OpenID Foundation',
    url:
      'https://openid.net/specs/openid-sharedsignals-framework-1_0-final.html',
    coverage: 'partial: the transmitter half in full — the configuration ' +
              'metadata at /.well-known/ssf-configuration and at the ' +
              'section 7.2 inserted-path form for a realm issuer, the stream ' +
              'management API (create, read, replace, merge, delete), the ' +
              'status endpoint with all three statuses, add and remove ' +
              'subject, the verification endpoint (answering 204 and ' +
              'delivering asynchronously, section 8.1.4.2), both delivery ' +
              'methods, and both of SSF\'s own event types — verification, ' +
              'also sent on the transmitter\'s own initiative ' +
              '(ssf.verificationEveryS, or Verify on /admin/ssf), and stream ' +
              'updated, sent before a stream stops and after it starts again ' +
              'on every change of status. Every stream belongs to the ' +
              'receiver that created it (section 8): another receiver\'s ' +
              'stream answers 404, a list is the caller\'s own streams, aud ' +
              'is Transmitter-Supplied from the receiver\'s identity, and ' +
              'ssf.maxStreams is per receiver. A paused push stream holds ' +
              'its ' +
              'SETs and pushes them in order when enabled; a dead one is ' +
              'paused and announced. inactivity_timeout (off by default), ' +
              'txn on every SET, complex subjects with "format": "complex" ' +
              'and the seven section 3.3 members plus additional ones, ' +
              'critical_subject_members, and section 3.5\'s jwt_id, ' +
              'saml_assertion_id and ip-addresses formats are implemented. ' +
              'Section 8 authorization is four schemes — an OAuth 2.0 ' +
              'access token with the read scope (ssf.read) or the write ' +
              'scope (ssf.manage), which includes read, issued to a ' +
              'client that declares that permission and ' +
              'honoured only while it still does, HTTP Basic, GNAP, and ' +
              'the receiver\'s TLS client certificate (urn:ietf:rfc:8705), ' +
              'issued by this realm to its application and holding what a ' +
              'token for that application would be issued — ' +
              'published in authorization_schemes. Failed pushes are retried ' +
              'ssf.pushRetries times (0 by default, deliberately) and then ' +
              'dead-lettered, and streams are persisted in product mode. ' +
              'AND THE RECEIVER HALF (#153): a realm registers a foreign ' +
              'transmitter by its issuer (the section 7 document, which must ' +
              'name it, and its jwks_uri), creates, reads, updates and ' +
              'deletes its stream there, sets its status, adds and removes ' +
              'subjects and asks for verification, receives by poll (RFC ' +
              '8936, a scheduler job acknowledging what it received) or ' +
              'push (RFC 8935, the authorization header it gave), verifies ' +
              'each SET (signature against the transmitter\'s keys, typ, ' +
              'iss, aud, a jti once), and acts on it through the ' +
              'signal-response policy for a person a federation ' +
              'relationship links. NOT covered: nothing is verified about ' +
              'a subject this transmitter\'s own streams name, so a stream ' +
              'may name somebody who has never been here.' },
  { id: 'rfc8417', name: 'RFC 8417 — Security Event Token (SET)',
    where: 'IETF',
    url: 'https://www.rfc-editor.org/rfc/rfc8417',
    coverage: 'full for what this service emits: every event travels as a ' +
              'signed JWT with typ=secevent+jwt, an events map keyed by ' +
              'event-type URI, iss/jti/iat/aud, the RFC 9493 subject in ' +
              'sub_id, and optional txn and toe. THERE IS NO exp AND THAT IS ' +
              'SECTION 4.1.4 RATHER THAN AN OMISSION — a SET records that ' +
              'something HAPPENED and a fact does not stop being true. The ' +
              '`sub` claim section 2.2 discourages is absent unless ' +
              'ssf.legacySubClaim is turned on, which is a deliberate defect ' +
              'for testing a client written against a transmitter that gets ' +
              'it wrong — in development mode only; a product realm ignores ' +
              'it.' },
  { id: 'rfc9493', name: 'RFC 9493 — Subject Identifiers for Security Event ' +
                         'Tokens',
    where: 'IETF',
    url: 'https://www.rfc-editor.org/rfc/rfc9493',
    coverage: 'full: all eight formats under their registered names — ' +
              'account, email, iss_sub, opaque, phone_number, did, uri and ' +
              'aliases — with each format\'s CLOSED member set enforced, ' +
              'which is the half implementations get wrong: a subject ' +
              'carrying an extra member is one a conforming receiver MUST ' +
              'reject, so this service refuses it and names the member. The ' +
              'section 3.2.8 ban on nesting an aliases identifier inside ' +
              'another is enforced rather than flattened.' },
  { id: 'rfc8935', name: 'RFC 8935 — Push-Based Delivery of Security Event ' +
                         'Tokens',
    where: 'IETF',
    url: 'https://www.rfc-editor.org/rfc/rfc8935',
    coverage: 'partial: this service POSTs each SET as ' +
              'application/secevent+jwt with the receiver\'s configured ' +
              'Authorization header, treats 202 as delivery, and reads a 400 ' +
              '{err, description} as the receiver REFUSING — which is a ' +
              'different outcome from a network failure and is recorded as ' +
              'one. The console\'s and portal\'s own receivers RECEIVE on ' +
              'that profile, checking the typ, iss and aud of what ' +
              'arrives. A failed push ' +
              'is retried ssf.pushRetries times — 0 by default, ' +
              'deliberately, see ssf/ssf_http.ts — and then goes to the ' +
              'stream\'s dead-letter queue.' },
  { id: 'caep', name: 'OpenID Continuous Access Evaluation Profile 1.0',
    where: 'OpenID Foundation',
    url: 'https://openid.net/specs/openid-caep-1_0-final.html',
    coverage: 'full for the transmitter half: all eight event types — ' +
              'session revoked, session established, session presented, ' +
              'token claims change, credential change, assurance level ' +
              'change, device compliance change and risk level change — each ' +
              'with the members section 3 gives it, its required ones ' +
              'enforced, its closed enumerations refused and its OPEN ones ' +
              '(credential type, assurance namespace, risk principal) ' +
              'carried with a warning because the specification lets two ' +
              'parties agree their own. The four section 2 claims are on ' +
              'every event: event_timestamp, initiating_entity, and ' +
              'reason_admin / reason_user AS LANGUAGE MAPS rather than ' +
              'strings, which is the commonest mistake in the profile and ' +
              'the one with no symptom. Every event carries SSF\'s COMPLEX ' +
              'subject naming the person AND the session — and the ' +
              'registered DEVICE the session was authenticated from, where ' +
              'one was recognised (#164) — because the person is not ' +
              'revoked and one session of theirs is, and an event that ' +
              'arrives without a subject is refused rather than sent. ALL ' +
              'EIGHT FIRE ON THEIR OWN, and caep.autoEmit turns ' +
              'them off: a sign-in, a single sign-on and a sign-out, the ' +
              'first two carrying fp_ua as a fingerprint of the User-Agent; ' +
              'assurance-level-change when a re-authentication moves acr; ' +
              'credential-change at every door that changes a person\'s ' +
              'credential (passwords, security keys as fido2-platform or ' +
              'fido2-roaming with their AAGUID, authenticator apps, x509 ' +
              'certificates with issuer and serial, wallet credentials); ' +
              'and token-claims-change when a directory write moves a claim ' +
              'of somebody holding live tokens or assertions (#145); ' +
              'risk-level-change when risk scoring moves a person\'s level ' +
              '(#62) or a registered device\'s (principal DEVICE, #164 — a ' +
              'compromise raises it to HIGH); device-compliance-change when ' +
              'an administrator, the MDM feed or the development test ' +
              'control moves a device\'s compliance (#164), unknown sent as ' +
              'not-compliant because the event knows only two values; and ' +
              'credential-change for a device\'s keys and its Native SSO ' +
              'secret, the device beside its owner in the subject. NOT ' +
              'covered: a received event is not acted on (#153, #117); and ' +
              'the CAEP ' +
              'Interoperability Profile is a draft and nothing here claims ' +
              'it.' },

  { id: 'risc', name: 'OpenID RISC Profile Specification 1.0',
    where: 'OpenID Foundation',
    url: 'https://openid.net/specs/openid-risc-1_0-final.html',
    coverage: 'full for the transmitter half: all fourteen event types — ' +
              'account credential change required, account purged, disabled ' +
              'and enabled, identifier changed and recycled, credential ' +
              'compromise, the four opt-out events, recovery activated, ' +
              'recovery information changed, and the deprecated ' +
              'sessions-revoked — each with the members section 2 gives it. ' +
              'ELEVEN OF THEM HAVE NO MEMBERS AT ALL and only ' +
              'credential-compromise has a required one, so for most of this ' +
              'vocabulary the SUBJECT IS THE ENTIRE MESSAGE, which is what ' +
              'makes risc.subjectFormat the consequential setting. The three ' +
              'claims section 2.7 gives credential-compromise are on that ' +
              'event and on NO OTHER — RISC gives three where CAEP gives ' +
              'four to all eight of its own, and there is no ' +
              'initiating_entity — and credential_type is defined by ' +
              'reference to CAEP\'s credential-change, so the two lists are ' +
              'one list here rather than two alike ones. The two identifier ' +
              'events carry an email or phone_number subject holding the OLD ' +
              'value, which is the reverse of every other event in all three ' +
              'vocabularies; a subject in another format is SENT with a ' +
              'warning rather than refused, because it is perfectly ' +
              'deliverable and merely wrong. ALL FOURTEEN FIRE ON THEIR OWN ' +
              '(#146, #164), and risc.autoEmit turns them off: from ' +
              'the DIRECTORY, a person deleted, disabled (with the reason an ' +
              'administrator gave, and none when none was given) or enabled, ' +
              'an identifier moving, and an identifier RECYCLED — given to ' +
              'an account after another released it within ' +
              'risc.recycleWindowDays; from an ADMINISTRATOR, a required ' +
              'credential change, recovery-activated for a reset link, ' +
              'credential-compromise for a reset marked as caused by one, ' +
              'and recovery information changed (as from a person confirming ' +
              'new recovery codes); from the DEVICE REGISTER (#164), ' +
              'credential-compromise for each credential a person\'s ' +
              'device held when it is marked compromised, and the ' +
              'deprecated sessions-revoked when it is compromised or ' +
              'removed (only where risc.autoEmitTypes names it, which the ' +
              'default does not) — both with a complex subject naming the account AND ' +
              'the device, which is what makes "every session of the ' +
              'account" true of what was ended; and from the ACCOUNT HOLDER ' +
              'on ' +
              '/portal/signals, the section 2.8 opt-out moves, ' +
              'opt-out-effective following after risc.optOutDelayHours ' +
              'from a scheduler job. Section ' +
              '2.8\'s opt-out state machine is enforced: an account in the ' +
              'final state has its events SUPPRESSED (risc.honourOptOut) ' +
              'except for the four opt-out events themselves, without which ' +
              'exception opt-out-effective could never be delivered and ' +
              'opt-in could never bring an account back. Section 3.1\'s ' +
              'Google compatibility note is reproducible at ' +
              'risc.googleSubjectType, in development mode only (#181). ' +
              'NOT covered: no detector finds a ' +
              'compromised credential by itself (#62); and a received event ' +
              'is not acted ' +
              'on (#153, #117). recovery-activated is sent both when an ' +
              'administrator issues a reset link and when a person asks for ' +
              'one at /portal/forgot-password (#63).' },

  { id: 'rfc8936', name: 'RFC 8936 — Poll-Based Delivery of Security Event ' +
                         'Tokens',
    where: 'IETF',
    url: 'https://www.rfc-editor.org/rfc/rfc8936',
    coverage: 'partial: the poll endpoint answers {sets, moreAvailable}, ' +
              'honours maxEvents against a configured ceiling, and takes ' +
              'both ack (what the receiver stored) and setErrs (what it ' +
              'REFUSED) — the second of which also clears the queue, because ' +
              'a receiver that could not process an event will not process ' +
              'it next time and redelivering would poll-loop. NOT covered: ' +
              'long polling. returnImmediately is honoured as "yes" always, ' +
              'which the specification permits and which keeps this service ' +
              'from holding a socket open to demonstrate nothing.' },

  // --- GNAP (2026-09-12): the grant negotiation protocol, its resource
  //     server connections, and the two HTTP documents its preferred proof
  //     method rests on. The three token formats beyond JWT are named here
  //     because RFC 9767's token format registry names them, and each is
  //     minted and verified by /gnap and /gnap/introspect.
  { id: 'rfc9635', name: 'RFC 9635 — Grant Negotiation and Authorization ' +
                         'Protocol (GNAP)',
    where: 'IETF',
    url: 'https://www.rfc-editor.org/rfc/rfc9635',
    coverage: 'full, authorization server side: the grant request with every ' +
              'access, subject, client and user member; all four interaction ' +
              'start modes (redirect, app, user_code, user_code_uri) and ' +
              'both finish methods (redirect and push) with the section ' +
              '4.2.3 interaction hash in every Named Information hash method ' +
              'node computes; continuation by polling, by interaction ' +
              'reference, modification and revocation, with too_fast and ' +
              'wait; token rotation and revocation at the management URI; ' +
              'client key rotation in section 6.1; all four key proofing ' +
              'methods (httpsig, mtls, jwsd, jws) and all four key formats ' +
              '(jwk, cert, cert#S256, key reference); instance identifiers; ' +
              'subject identifiers and id_token / SAML 2 assertions; bearer ' +
              'and durable flags; multiple access tokens in one grant; ' +
              'OPTIONS discovery and the RS-first WWW-Authenticate ' +
              'challenge. Every error section 3.6 defines is used. What is ' +
              'permissive is the resource owner: the approval page takes the ' +
              'one authentication service this process has, which checks ' +
              'passwords only in product mode.' },
  { id: 'rfc9767', name: 'RFC 9767 — GNAP Resource Server Connections',
    where: 'IETF',
    url: 'https://www.rfc-editor.org/rfc/rfc9767',
    coverage: 'full: the RS-facing discovery document at ' +
              '/.well-known/gnap-as-rs, token introspection with the section ' +
              '2.1 token model, resource set registration, token derivation ' +
              'through existing_access_token, and every format in the ' +
              'section 5.2 token format registry — jwt-signed, ' +
              'jwt-encrypted, macaroon, biscuit and zcap — minted and ' +
              'verified. Section 6.3\'s resource server that checks a token ' +
              'on its own sees a revocation (#432): the JWT formats carry a ' +
              'Token Status List status claim, revoked biscuits\' ' +
              'revocation identifiers are published (non-standard), and a ' +
              'registered resource server may own a Shared Signals stream ' +
              'that hears session-revoked for the tokens audienced to it. ' +
              'Macaroon and zcap tokens have no such mechanism; introspection ' +
              'is their path.' },
  // --- User-Managed Access 2.0 (#1168): two Kantara Recommendations.
  //     "UMA 2.0 Core" is the 1.0 document's name, and resource
  //     registration is a section of Federated Authorization, not a
  //     specification of its own (the ticket's third link is a 404).
  { id: 'uma2-grant',
    name: 'User-Managed Access (UMA) 2.0 Grant for OAuth 2.0 Authorization',
    where: 'Kantara Initiative',
    url: 'https://docs.kantarainitiative.org/uma/wg/' +
         'rec-oauth-uma-grant-2.0.html',
    coverage: 'partial: discovery (section 2); the ' +
              'urn:ietf:params:oauth:grant-type:uma-ticket grant (section ' +
              '3.3) with the ticket spent once across the cluster and bound ' +
              'to the first client that presents it, section 3.3.4\'s ' +
              'requested scopes, a PCT presented, need_info with a rotated ' +
              'ticket and required_claims, request_denied, a partial RPT ' +
              '(uma.partialRpt), RPT upgrade, and every permission decided ' +
              'by the realm\'s policy, the resource owner\'s own XACML ' +
              'document, the resource server\'s fine-grained policy and the ' +
              'issuance gate; the PCT issued when claims were gathered and ' +
              'revocable at /oauth2/revoke; the claims interaction endpoint ' +
              '(section 3.3.2) through this service\'s one sign-in; a pushed ' +
              'claim_token in the ID Token format, from this realm or a ' +
              'declared assertion issuer; and request_submitted, the owner ' +
              'answering on the portal, an approval written as a rule of ' +
              'their own policy. Missing: SAML as a claim_token_format, and ' +
              'a step-up to an acr a share requires at the interaction ' +
              '(the share then refuses). uma_profiles_supported is empty.' },
  { id: 'uma2-fedauthz',
    name: 'Federated Authorization for User-Managed Access (UMA) 2.0',
    where: 'Kantara Initiative',
    url: 'https://docs.kantarainitiative.org/uma/wg/' +
         'rec-federated-authz-2.0.html',
    coverage: 'partial: the protection API access token (section 2) as an ' +
              'ordinary access token audienced to /uma carrying ' +
              'uma_protection, by the code flow (the owner a person) or ' +
              'client_credentials (the owner the application, where it ' +
              'carries umaOwnsResources); resource registration (section ' +
              '3) — create, read, update, delete and list, with ' +
              'user_access_policy_uri; and the permission endpoint ' +
              '(section 4) issuing one ticket for one or several ' +
              'permissions, with invalid_resource_id and invalid_scope. ' +
              'RPT introspection (section 5) with the PAT as Bearer at ' +
              '/oauth2/introspect: permissions and no scope, for that ' +
              'resource server\'s RPTs alone. A scope description document ' +
              'a scope URI names is never fetched: a scope is a string.' },
  { id: 'rfc9421', name: 'RFC 9421 — HTTP Message Signatures',
    where: 'IETF',
    url: 'https://www.rfc-editor.org/rfc/rfc9421',
    coverage: 'partial: signing and verification of requests and responses ' +
              'with every derived component, header and structured-field ' +
              'component parameters (sf, key, bs, req), multiple ' +
              'signatures, the six algorithms of section 3.3 and every JWS ' +
              'algorithm this service speaks under section 3.3.7, ' +
              'post-quantum included. It is held to the specification\'s ' +
              'Appendix B test vectors by tests/http_signatures.js. It is ' +
              'GNAP\'s httpsig proof and the FAPI 2.0 HTTP Signatures ' +
              'profile at the OAuth resource servers. Trailers (tr) are ' +
              'refused, because the message model has no trailer section.' },
  { id: 'rfc9530', name: 'RFC 9530 — Digest Fields',
    where: 'IETF',
    url: 'https://www.rfc-editor.org/rfc/rfc9530',
    coverage: 'partial: Content-Digest with sha-256 and sha-512, generated ' +
              'and verified, which is what GNAP\'s httpsig proof and a FAPI ' +
              'signed request or response cover a body with. Repr-Digest and the Want- fields are not ' +
              'implemented, because nothing here negotiates a ' +
              'representation.' },
  { id: 'macaroons', name: 'Macaroons: Cookies with Contextual Caveats (NDSS ' +
                           '2014) and the libmacaroons V2 format',
    where: 'Google Research / libmacaroons',
    url: 'https://research.google/pubs/macaroons-cookies-with-contextual-caveats-for-decentralized-authorization-in-the-cloud/',
    coverage: 'partial: first-party caveats in the V2 binary format, ' +
              'HMAC-SHA256 chaining, attenuation by a holder, and a caveat ' +
              'grammar of this service\'s own that carries RFC 9767\'s token ' +
              'model. Third-party caveats and discharge macaroons are not ' +
              'implemented.' },
  { id: 'biscuit', name: 'Biscuit authorization token specification',
    where: 'Biscuit (Eclipse Foundation)',
    url: 'https://doc.biscuitsec.org/reference/specifications',
    coverage: 'partial: Ed25519-signed tokens with facts carrying RFC ' +
              '9767\'s token model, Datalog attenuation blocks, and ' +
              'verification with an authorizer run under limits. Third-party ' +
              'blocks are not implemented.' },
  { id: 'zcap-ld', name: 'W3C CCG Authorization Capabilities for Linked Data ' +
                         '(ZCAP-LD) v0.3',
    where: 'W3C Credentials Community Group',
    url: 'https://w3c-ccg.github.io/zcap-spec/',
    coverage: 'partial: root and delegated capabilities with a Data ' +
              'Integrity delegation proof — mldsa44-jcs-2024 by default, ' +
              'slhdsa128-jcs-2024 (post-quantum), eddsa-jcs-2022 where the ' +
              'setting names it, or Ed25519Signature2020 for compatibility, ' +
              'per realm ' +
              '(gnap.zcapCryptosuite) — verified against a controller ' +
              'document this service publishes, with an offline document ' +
              'loader. Capability invocation over HTTP is not implemented; ' +
              'the capability is presented as a GNAP access token instead.' },
  { id: 'rfc7642', name: 'SCIM: Definitions, Overview, Concepts, and ' +
                         'Requirements (RFC 7642)',
    where: 'IETF',
    url: 'https://www.rfc-editor.org/rfc/rfc7642',
    coverage: 'minimal: this is the requirements-and-use-cases document and ' +
              'defines no wire format, so there is nothing in it to ' +
              'implement. It is listed because it is what says what SCIM is ' +
              'FOR, and because the use case this service serves — an ' +
              'identity provider pushing accounts into a service provider\'s ' +
              'directory — is section 3.1 of it.' },
  { id: 'rfc7643', name: 'SCIM: Core Schema (RFC 7643)',
    where: 'IETF',
    url: 'https://www.rfc-editor.org/rfc/rfc7643',
    coverage: 'partial: the User and Group resources with their common ' +
              'attributes (id, externalId, meta), and the enterprise User ' +
              'extension in part — employeeNumber, department, organization, ' +
              'division and manager. The schema definitions themselves are ' +
              'published at /scim/v2/Schemas with every attribute\'s ' +
              'characteristics, and they come from the scimmy library rather ' +
              'than being retyped here. NOT covered: the entire attribute ' +
              'set of the enterprise extension (costCenter and manager.$ref ' +
              'are absent), and any schema extension of this service\'s own. ' +
              'Every value that comes back is read off an LDAP entry and ' +
              'none of it is verified by anything — where the entry is ' +
              'silent, the value was INVENTED from the username by the same ' +
              'deterministic persona a Verifiable Credential is filled from.' },
  { id: 'rfc7644', name: 'SCIM: Protocol (RFC 7644)',
    where: 'IETF',
    url: 'https://www.rfc-editor.org/rfc/rfc7644',
    coverage: 'partial: create, read, list, replace, PATCH (section 3.5.2 in ' +
              'full, value-filter paths included), delete, both shapes of ' +
              '.search, bulk, and the three discovery endpoints — with ' +
              'filtering (3.4.2.2), sorting, pagination, attribute ' +
              'projection and the section 3.12 error shape. Section 2 is ' +
              'covered in full and is the only place in this service where a ' +
              'credential is REQUIRED: all six schemes it names are offered ' +
              '(OAuth 2.0 bearer and DPoP tokens, HTTP Basic, HTTP Digest, ' +
              'HOBA, the session cookie and a TLS client certificate), its ' +
              'SHALL about WWW-Authenticate is on every 401, and its MUST ' +
              'about an access control policy is two OAuth scopes — ' +
              'scim:read and scim:write, issued only to a client that ' +
              'declares them and honoured only while it still does — with ' +
              'every other scheme granting both. Section 3.11 (/Me) is ' +
              'covered too, as an alias onto the ' +
              'same User handlers, and still answers 501 where there is ' +
              'genuinely no subject. NOT covered, each on purpose and each ' +
              'said on /scim: NOTHING IS REALLY CHECKED ABOUT A CREDENTIAL ' +
              'IN DEVELOPMENT MODE — any password but "invalid" passes ' +
              'Basic, anybody can ' +
              'register a HOBA key (in product mode Basic is verified, ' +
              'Digest is not offered, and a HOBA key needs its owner signed ' +
              'in) — so it is a turnstile rather than a lock there, and what ' +
              'it buys is that a client\'s 401, 403 and challenge-response ' +
              'paths can be run at all; no ETag or If-Match (section 3.14), ' +
              'advertised as unsupported because a version built over a ' +
              'one-second timestamp would be a concurrency control a client ' +
              'trusts and that is wrong; and no changePassword, there being ' +
              'no password here that is checked. active:false DISABLES the ' +
              'account (pwdAccountLockedTime; every door then refuses the ' +
              'person and what they held is ended) and active:true enables ' +
              'it.' },

  // The four authentication schemes SCIM delegates to that are not already
  // described elsewhere in this list. RFC 6750 and RFC 9449 are further down
  // with the rest of OAuth, because the token a SCIM caller presents is the
  // same token this service's own authorization server issues — which is the
  // whole reason the scope requirement is worth anything.
  { id: 'rfc7235', name: 'HTTP/1.1 Authentication (RFC 7235)',
    where: 'IETF',
    url: 'https://www.rfc-editor.org/rfc/rfc7235',
    coverage: 'partial: the framework RFC 7644 section 2 delegates to — the ' +
              '401 status, the WWW-Authenticate challenge with one header ' +
              'per offered scheme, and the Authorization credential. Used by ' +
              'the SCIM endpoints only; no other surface in this service ' +
              'refuses a caller who presents nothing.' },
  { id: 'rfc7617', name: 'The Basic HTTP Authentication Scheme (RFC 7617)',
    where: 'IETF',
    url: 'https://www.rfc-editor.org/rfc/rfc7617',
    // Both modes' truth (#543 round 2): "it verifies nothing" was
    // unqualified, and product verifies the password.
    coverage: 'full as a scheme. In development mode it verifies nothing: ' +
              'any username with any password is accepted except the ' +
              'reserved "invalid", which keeps a 401 reachable. In product ' +
              'mode the password is verified against the person\'s hashed ' +
              'userPassword. charset="UTF-8" is in the challenge. ' +
              'RFC 7644 section 2 DISCOURAGES this scheme in those words; it ' +
              'is offered because it is what a provisioning client most ' +
              'often meets.' },
  { id: 'rfc7616', name: 'HTTP Digest Access Authentication (RFC 7616)',
    where: 'IETF',
    url: 'https://www.rfc-editor.org/rfc/rfc7616',
    coverage: 'partial, and it is the ONE scheme here that really checks a ' +
              'password — it cannot not, since the response is a hash over ' +
              'it, so every username shares one password exactly as they do ' +
              'in Kerberos. SHA-256 and SHA-512-256 with their -sess ' +
              'variants, and MD5 only where scim.digestMd5 turns it on ' +
              '(off by default, development only, #182), qop=auth, ' +
              'stale=true on an expired nonce, nonce ' +
              'count replay refused, and the section 3.5 Authentication-Info ' +
              'response so a client can authenticate this server back. NOT ' +
              'covered: qop=auth-int (the body has been through this ' +
              'service\'s own parser, so an integrity check computed over it ' +
              'could disagree with what was sent) and userhash (there is no ' +
              'user list to search by hash — every name here is created on ' +
              'sight).' },
  { id: 'rfc7486', name: 'HOBA: HTTP Origin-Bound Authentication (RFC 7486)',
    where: 'IETF',
    url: 'https://www.rfc-editor.org/rfc/rfc7486',
    coverage: 'partial: client public key registration at ' +
              '/.well-known/hoba/register, the challenge with max-age and ' +
              'realm, and signature verification over the section 5 ' +
              'length-prefixed to-be-signed blob — RSA with SHA-256, ' +
              'algorithm 0. THE SIGNATURE IS REALLY VERIFIED; what is ' +
              'permissive is that anybody may register any key for any name. ' +
              'NOT covered: algorithm 1 (RSA-SHA1), the javascript client ' +
              'conventions of section 8, and any binding to a device ' +
              'identifier — the did/didtype registration parameters are ' +
              'accepted and ignored.' },

  { id: 'rfc2849', name: 'The LDAP Data Interchange Format (RFC 2849)',
    where: 'IETF',
    url: 'https://www.rfc-editor.org/rfc/rfc2849',
    coverage: 'partial, and in ONE PLACE ONLY: it is the on-disk format the ' +
              'ldif persistence mode writes each trust realm\'s directory ' +
              'in, so that the file is something ldapadd, slapadd and a ' +
              'person can all read rather than a private JSON dump. NOT a ' +
              'protocol surface — nothing here accepts LDIF over a socket or ' +
              'over HTTP, and there is no import endpoint. What is ' +
              'implemented is the content-record half of section 2: the ' +
              'version header, one record per entry with dn first, plain and ' +
              'base64 (::) attribute values with the SAFE-STRING rules ' +
              'deciding which, line folding at 76 columns, comments, and ' +
              'reading all of that back. What is NOT: change records ' +
              '(section 3) in any form — no changetype, no add/delete/modrdn ' +
              'record, so this is a snapshot format here and not a ' +
              'modification one — no URL-valued attributes (a `:<` value is ' +
              'REFUSED rather than dereferenced, because following a URL out ' +
              'of a data file is reading something somebody else chose), and ' +
              'no control or version other than 1. One thing is carried that ' +
              'the specification has no home for — this service\'s own ' +
              '`origin` marker, written as a `# sts-origin:` COMMENT above ' +
              'the record, which every other reader ignores and this one ' +
              'reads back. See persistence/persistence_ldif.js.',
    what: 'The file format the ldif persistence mode writes and reads.' },
  { id: 'rfc4511', name: 'LDAP v3: the protocol (RFC 4511)',
    where: 'IETF',
    url: 'https://www.rfc-editor.org/rfc/rfc4511',
    coverage: 'partial: bind (simple), unbind, add, delete, modify, ' +
              'modifyDN, compare and search, on TWO listeners carrying the ' +
              'same handlers and the same store — plain TCP 389 and LDAPS ' +
              '(TLS from the first byte) on 636 — with the root DSE and ' +
              'result codes 0 (success), 2 (protocolError), 4 ' +
              '(sizeLimitExceeded), 11 (adminLimitExceeded), 16 ' +
              '(noSuchAttribute), 32 (noSuchObject), 49 ' +
              '(invalidCredentials), 66 (notAllowedOnNonLeaf) and 68 ' +
              '(entryAlreadyExists) all reachable on both. No SASL ' +
              'mechanism but EXTERNAL (RFC 4513, below), no ' +
              'StartTLS, no controls (so no paged results and no sorting), ' +
              'no extended operations and no referrals. StartTLS is named ' +
              'twice there on purpose: it IS an extended operation (section ' +
              '4.14), so "no extended operations" and "no StartTLS" are one ' +
              'fact rather than two, and the way to TLS here is the other ' +
              'port. ' +
              // The rule these notes follow: say what would mislead somebody
              // who believed the row. "Bind is implemented" is true and, alone,
              // implies credentials.
              'EVERY BIND SUCCEEDS — any DN, any password, anonymous ' +
              'included — with the single exception of the literal password ' +
              '"invalid", which is refused with LDAP_INVALID_CREDENTIALS so ' +
              'a negative test has something to fail on. That is development ' +
              'mode: in product mode a named simple bind is verified against ' +
              'the entry\'s userPassword, the directory holds no seeded ' +
              'people, and ldap.plainListener can leave 389 unbound. ' +
              'Sections 4.5.1 and 4.10 leave access control to the server, ' +
              'and in product mode a read IS authorized per identity ' +
              '(#106): an administrator reads their scope, a person their ' +
              'own entry, other people\'s ldap.directoryReadableAttributes ' +
              '(none by default), the groups they are in and the ' +
              'containers; an entry they may not see answers noSuchObject ' +
              'as a missing one does, a filter cannot match what they may ' +
              'not read, a compare of it is insufficientAccessRights (50), ' +
              'and only a person binds. It is ' +
              'the ldapjs 3.0.7 library, pinned as a submodule and used ' +
              'unmodified; what is written here is the handlers.' },
  { id: 'rfc4512', name: 'LDAP v3: directory information models (RFC 4512)',
    where: 'IETF',
    url: 'https://www.rfc-editor.org/rfc/rfc4512',
    coverage: 'minimal: the tree, the root DSE and namingContexts are ' +
              'real; THE SCHEMA IS NOT THERE AT ALL. No objectClass is ' +
              'enforced, no ' +
              'attribute is checked against a syntax or a matching rule, and ' +
              'there is no subschema subentry — so an entry may carry any ' +
              'attribute a client cares to send, which a real directory ' +
              'would refuse. Three structural rules are still enforced, ' +
              'because their absence would teach a client something false: ' +
              'an add needs its parent, a delete needs a leaf, and an ' +
              'attribute with no values does not exist.' },
  { id: 'rfc4513', name: 'LDAP v3: authentication methods and security ' +
                         'mechanisms (RFC 4513)',
    where: 'IETF',
    url: 'https://www.rfc-editor.org/rfc/rfc4513',
    coverage: 'partial, and the part that is here is the TRANSPORT rather ' +
              'than the authentication: simple bind (section 5.1) and, ' +
              'while 636 asks for a client certificate, SASL EXTERNAL ' +
              '(section 5.2.1.2) with a certificate this service issued ' +
              'to a person, or an outside one stored in userCertificate ' +
              'on exactly one person entry; no other SASL mechanism, so ' +
              'no DIGEST-MD5. ' +
              'In development mode it authenticates nobody, ' +
              'since every bind succeeds except the literal password ' +
              '"invalid", and what TLS on 636 adds is confidentiality for a ' +
              'password that was never going to be checked, which is worth ' +
              'having for a client that has to prove it can do LDAPS and ' +
              'worth saying out loud so nobody reads the TLS as ' +
              'authentication; in product mode a person\'s password is ' +
              'verified, and only over 636. StartTLS (section 3) ' +
              'is NOT implemented: it is an extended operation and the ' +
              'ldapjs submodule this service is built on implements none, ' +
              'and this repository does not patch that submodule. Worth ' +
              'knowing which of the two this document actually standardised ' +
              '— StartTLS is in here; ldaps:// is the de-facto scheme it ' +
              'left alone, which is why no RFC defines the thing every ' +
              'client speaks. The certificate is issued under this service\'s ' +
              'own Root, regenerated on every start (unless ' +
              'tls.certificateFile supplies one) and shared with the main ' +
              'port, so a client verifies it per run: fetch the chain from ' +
              'GET /tls/server-certificate rather than reaching for ' +
              'LDAPTLS_REQCERT=never, which would also hide the one thing ' +
              'worth checking here. In PRODUCT mode a simple bind IS ' +
              'verified, which makes 389 a password in the clear: ' +
              'ldap.plainListener turns that listener off and the service ' +
              'warns at startup while it is on. Section 6.1: "Access ' +
              'control should always be applied when reading sensitive ' +
              'information" — product mode does, per bound identity ' +
              '(ldap/directory_read_policy.ts).' },
  { id: 'rfc4514', name: 'LDAP v3: string representation of distinguished ' +
                         'names (RFC 4514)',
    where: 'IETF',
    url: 'https://www.rfc-editor.org/rfc/rfc4514',
    coverage: 'partial: DNs are parsed and rendered by @ldapjs/dn, which ' +
              'implements this document. What this service adds — comparing ' +
              'two DNs for equality — is a simplification and says so: it ' +
              'case-folds and strips the whitespace around each comma, and ' +
              'does NOT do RFC 4518 string preparation, so a DN carrying an ' +
              'escaped comma inside a value is compared byte-wise.' },
  { id: 'rfc4515', name: 'LDAP v3: string representation of search filters ' +
                         '(RFC 4515)',
    where: 'IETF',
    url: 'https://www.rfc-editor.org/rfc/rfc4515',
    coverage: 'full for what @ldapjs/filter implements: presence, equality, ' +
              'substrings, greater-or-equal, less-or-equal, approximate, and ' +
              'the and/or/not composites. Matching is case-insensitive on ' +
              'both the attribute description and the value, because there ' +
              'is no schema to choose a matching rule from. An extensible ' +
              'match is not evaluated; the attempt is logged rather than ' +
              'silently treated as no match, since an unsupported filter and ' +
              'an empty directory look identical from the client.' },
  { id: 'rfc4519', name: 'LDAP v3: schema for user applications (RFC 4519)',
    where: 'IETF',
    url: 'https://www.rfc-editor.org/rfc/rfc4519',
    coverage: 'minimal: this document is where the NAMES this directory uses ' +
              'come from — cn, sn, uid, mail, givenName, member, ' +
              'uniqueMember, and the groupOfNames and organizationalUnit ' +
              'classes the seeded tree is built out of. NOTHING IN IT IS ' +
              'ENFORCED, which is the same absence RFC 4512 records: member ' +
              'is MUST on a groupOfNames here and an empty group is ' +
              'accepted, an entry may carry any of these attributes without ' +
              'the objectClass that defines them, and none of the syntaxes ' +
              'or matching rules is checked. memberOf is NOT from this ' +
              'document or any other — it is Microsoft\'s and OpenLDAP\'s, ' +
              'maintained by the server in the directories that have it, ' +
              'and here too since #1622: the back-link of the groups that ' +
              'list an entry, which no client may write and which grants ' +
              'nothing of its own. Its applicationProcess ' +
              'class is the one REGISTERED class an application entry under ' +
              'ou=applications carries: it brings cn and description, and ' +
              'there is nothing standard anywhere for a client_id, a set of ' +
              'redirect URIs or a service principal name, so the rest of ' +
              'that schema is invented here and published at ' +
              '/admin/ldap/applications rather than implied.' },
  { id: 'rfc8446', name: 'TLS 1.3 (RFC 8446), and TLS 1.2 (RFC 5246)',
    where: 'IETF',
    url: 'https://www.rfc-editor.org/rfc/rfc8446',
    coverage: 'full, and none of it is this service\'s code — the main ' +
              'port (when global.https is on) and the directory\'s LDAPS ' +
              'listener on 636 are node\'s own TLS stack over OpenSSL. The ' +
              'protocol floor and cipher list are tls.minVersion (TLSv1.2, ' +
              'node\'s default) and tls.ciphers (node\'s default list). What ' +
              'is written here is the POLICY and the REPORT: the main port ' +
              'asks every connection for a client certificate and requires ' +
              'none, and GET /tls/sign-in hands back what the server saw (the ' +
              'two listeners of this family\'s own, one asking and one ' +
              'requiring, were deleted on 2026-09-16). Two things about client ' +
              'authentication are worth knowing before reading that report. ' +
              'Under TLS 1.3 the client sends its Certificate and Finished ' +
              'LAST, so the handshake is complete from its point of view ' +
              'before the server has said anything about the certificate — a ' +
              'client that reports success on secureConnect will report a ' +
              'happy mutual-TLS connection to a server that rejected it a ' +
              'millisecond later. And node refuses an unverified client ' +
              'certificate by CLOSING THE SOCKET WITH NO ALERT, which is why ' +
              'a port that asks and does not require is the only kind that ' +
              'can tell you why.' },
  { id: 'rfc5280', name: 'X.509 certificates and CRLs (RFC 5280)',
    where: 'IETF',
    url: 'https://www.rfc-editor.org/rfc/rfc5280',
    coverage: 'partial, and the path validation is OpenSSL\'s rather than ' +
              'this service\'s: client certificates are verified against ' +
              'anchors added at runtime through /admin-api/tls/trust (in ' +
              'either mode) and read from tls.trustAnchorsFile at ' +
              'startup, beside the service Root while ' +
              'tls.trustIssuedClientCertificates is on, and the server ' +
              'certificate is issued under that Root with a subjectAltName ' +
              'carrying every name this stack is reached by. THIS SERVICE ' +
              'PUBLISHES REVOCATION AND, SINCE 2026-09-12, CONSULTS IT. ' +
              'Section 5 is implemented: every authority in ' +
              '/admin/pki signs a CRL, served at /pki/crl/{scope}/{ca} and ' +
              'published into the directory under ou=crl, and every ' +
              'certificate this service issues names its own over http and ' +
              'ldap. On the VERIFYING side a presented certificate this ' +
              'service issued is checked against its own register, and ' +
              'anybody else\'s against the OCSP responder and CRL it names ' +
              '(common/revocation_status.js, policy pki.revocationCheck). ' +
              'Section 6.3\'s undetermined status includes a list at an ' +
              'address this service is configured not to dial (plain ' +
              'ldap: under pki.revocationLdap=ldaps, a relative name ' +
              'without a directory), refused under hard-fail; a foreign ' +
              'CA-issued certificate naming no list and no responder is ' +
              'refused in product (pki.revocationRequireDistributionPoint' +
              '=auto); and RFC 9608 noRevAvail is honoured — section 4 ' +
              'skips the check, section 3\'s contradictions are invalid. ' +
              'Name constraints, policies and path ' +
              'length are enforced only to the extent OpenSSL enforces them, ' +
              'which is to say properly, and by nothing written here.' },
  { id: 'rfc6960', name: 'Online Certificate Status Protocol (RFC 6960)',
    where: 'IETF',
    url: 'https://www.rfc-editor.org/rfc/rfc6960',
    coverage: 'partial. The RESPONDER half: one responder per ' +
              'certificate authority at /pki/ocsp/{scope}/{ca}, both ' +
              'transports of appendix A.1 (the DER POST and the base64 GET), ' +
              'good/revoked/unknown, the revocation reason and time from ' +
              'section 4.2.1, and the nonce of section 4.4.1 echoed when one ' +
              'is sent. It signs with the CA ITSELF rather than with a ' +
              'delegated responder certificate — legal under section 4.2.2.2 ' +
              'and the simplest thing for a client to verify — so there is ' +
              'no id-kp-OCSPSigning EKU and no id-pkix-ocsp-nocheck ' +
              'anywhere. The responder ID is BY KEY HASH (section 4.2.2.3), ' +
              'every time field is whole seconds, a request about no ' +
              'certificate this authority issued is answered `unauthorized` ' +
              'unsigned (section 2.3) rather than a signed `unknown` nobody ' +
              'could verify, and a nonce of 0 or more than 32 octets is ' +
              '`malformedRequest` (RFC 8954 section 2.1). Every certificate ' +
              'names the responder over PLAIN HTTP, on `pki.httpPort`. SINCE ' +
              '2026-09-12 ALSO A CLIENT: a presented certificate from another ' +
              'authority is checked against the responder its Authority ' +
              'Information Access names (common/revocation_status.js). NOT ' +
              'DONE: request signatures are neither required nor verified, ' +
              'no CRL reference extension, no archive cutoff, no service ' +
              'locator.' },
  { id: 'rfc5019', name: 'The Lightweight OCSP Profile for High-Volume ' +
                         'Environments (RFC 5019)',
    where: 'IETF',
    url: 'https://www.rfc-editor.org/rfc/rfc5019',
    coverage: 'partial: the parts a responder owes. Plain HTTP (section 5) — ' +
              'the responder answers on `pki.httpPort` as well as the TLS ' +
              'main port, and certificates name the plain one; GET with the ' +
              'base64 request appended; no fractional seconds in any ' +
              'GeneralizedTime (section 2.2.4); the responder ID by key hash ' +
              '(section 2.2.2); `unauthorized` for a request it is not ' +
              'authoritative for (section 2.2.3); and the caching headers of ' +
              'section 6.2 — max-age no later than nextUpdate, Last-Modified, ' +
              'Expires and a strong ETag, never no-cache or no-store on an ' +
              'authoritative answer. NOT DONE: responses are signed on ' +
              'request rather than PRE-PRODUCED (section 2.2.1 recommends ' +
              'pre-production for high volume), and an answer to a request ' +
              'carrying a nonce is marked private rather than served from a ' +
              'cache.' },
  { id: 'ws-trust', name: 'WS-Trust 1.4 (and 1.0-1.3)',
    where: 'OASIS ws-sx',
    url: 'https://docs.oasis-open.org/ws-sx/ws-trust/v1.4/ws-trust.html',
    coverage: 'partial: Issue, Renew, Validate and Cancel over SOAP 1.1 and ' +
              '1.2. GET /sts/metadata is WSDL 1.1, a port type per trust ' +
              'version, with the credentials as WS-SecurityPolicy; the ' +
              'credential/token-type pairs are an Iya-STS extension at ' +
              '/sts/metadata/capabilities; WS-MetadataExchange answers at ' +
              '/sts/mex. ' +
              'A WS-Security signature over the Body and the Timestamp is ' +
              'a credential (#521), verified in product. OnBehalfOf and ' +
              'ActAs ' +
              'are decided by the issuance policy (#186, the rules the token ' +
              'exchange and Kerberos S4U share) — OnBehalfOf asks for ' +
              'impersonation and ActAs for delegation, the entries\' ' +
              'delegation semantics must allow it, the AppliesTo must be a ' +
              'registered application the delegation relationships allow, ' +
              'and a person requester needs delegation.actorRole — and ' +
              'refused with a wst:RequestFailed fault (section 11) in ' +
              'product mode; both elements at once are wst:InvalidRequest; ' +
              'development records what would have been refused. In PRODUCT ' +
              'mode (2026-09-12) every ' +
              'operation needs a credential — a UsernameToken verified ' +
              'against the directory, a SAML 2.0 or SAML 1.1 assertion or ' +
              'a JWT this STS issued, a WS-Security signature, or a ' +
              'Kerberos token for this service\'s own SPN — and an ' +
              'OnBehalfOf/ActAs needs the requester\'s own credential and ' +
              'a token this STS issued inside it; ' +
              'development accepts none, as it always did. In both modes a ' +
              'requested wst:Lifetime is clamped ' +
              '(wstrust.maxTokenLifetimeMin) and the issued assertion\'s ' +
              'AuthnContext names the credential rather than a password. A ' +
              'requester whose wsse:Security carries no credential is ' +
              'authenticated, in both modes, by the TLS client certificate ' +
              'on the connection where this realm issued it to a person or ' +
              'an application (#1046), or where it is from an outside ' +
              'certificate authority and stored in userCertificate on ' +
              'exactly one of their entries (#1061).' },
  { id: 'ws-mex', name: 'WS-MetadataExchange (2004/09)',
    where: 'W3C member submission',
    url: 'https://www.w3.org/Submission/2008/SUBM-WS-MetadataExchange-20080813/',
    coverage: 'partial: POST /sts/mex answers a WS-Transfer Get and a ' +
              'GetMetadata (narrowed by Dialect and Identifier) in the ' +
              'request\'s SOAP version and WS-Addressing namespace, with ' +
              'the WSDL, the token capability document and its schema ' +
              'embedded as sections. Not done: a MetadataReference or ' +
              'Location section, the W3C WS-MetadataExchange 1.1 ' +
              'Recommendation\'s namespace, and metadata in an EPR.' },
  { id: 'wss-kerberos', name: 'WS-Security Kerberos Token Profile 1.1',
    where: 'OASIS wss',
    url: 'https://docs.oasis-open.org/wss-m/wss/v1.1.1/os/wss-KerberosTokenProfile-v1.1.1-os.html',
    coverage: 'partial: all six AP-REQ ValueTypes are accepted at /sts (as ' +
              'the requester\'s credential, and inside OnBehalfOf or ActAs ' +
              'when the ticket was obtained by S4U2Proxy or with a ' +
              'forwarded TGT) and as RFC 8693 token types, for this ' +
              'service\'s own SPN only, checked by the acceptor in both ' +
              'modes; a signature with the token\'s session key is a ' +
              'credential; and with wstrust.issueKerberos (off by default) ' +
              'a wst:TokenType asking for one is answered with a ticket this ' +
              'realm\'s KDC issued, the subkey as the proof token. Not ' +
              'done: a key derived from the session key (a DerivedKeyToken) ' +
              'and an encryption with it; a target realm whose KDC is not a ' +
              'trust realm of this service.' },
  { id: 'wss-username', name: 'WS-Security UsernameToken Profile 1.1',
    where: 'OASIS wss',
    url: 'https://docs.oasis-open.org/wss/v1.1/wss-v1.1-spec-os-UsernameTokenProfile.pdf',
    // Both modes' truth (#543 round 2): "No password is ever checked" was
    // unqualified, and product verifies it.
    coverage: 'minimal in development mode: a UsernameToken is accepted when ' +
              'both members are present and no password is checked, except ' +
              'that the literal "invalid" is refused so a negative test can ' +
              'force a failure. In product mode the password is verified — ' +
              'a person\'s against their hashed userPassword, an ' +
              'application\'s against its client secrets.' },
  { id: 'saml2', name: 'SAML 2.0 Core',
    where: 'OASIS saml-core-2.0-os',
    url: 'https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf',
    coverage: 'partial: issues signed Assertions (AuthnStatement, ' +
              'AttributeStatement, SubjectConfirmation with the bearer ' +
              'SubjectConfirmationData the Web SSO profile requires, ' +
              'Conditions), carried by WS-Trust, by WS-Federation, and since ' +
              '2026-08-24 in a <samlp:Response> of its own — THERE IS A WEB ' +
              'BROWSER SSO PROFILE NOW, at /saml2, and the three rows below ' +
              'cover its bindings, profiles and metadata. What is still ' +
              'absent: nothing — a <samlp:AttributeQuery> IS answered since ' +
              '#189, at /saml2/aa, under a release policy (assertions ' +
              'ARE encrypted since 2026-08-27, and a service provider\'s ' +
              'AuthnRequest signature IS verified since 2026-09-17 — ' +
              'against its registered certificate, in every mode). A ' +
              'NameIDPolicy naming a Format the service provider\'s ' +
              'consumed metadata does not declare is InvalidNameIDPolicy. ' +
              'The AuthnContextClassRef names how the ' +
              'session really authenticated — a certificate is TLSClient, a ' +
              'SPNEGO ticket Kerberos, the unauthenticated session ' +
              'unspecified — where until 2026-09-12 all of those were ' +
              'PasswordProtectedTransport. The WS-FEDERATION metadata still ' +
              'publishes no IDPSSODescriptor, which is now a fact about that ' +
              'document rather than about this service — the SAML 2.0 ' +
              'metadata at /saml2/metadata is where the IDPSSODescriptor is.' },
  { id: 'saml2-bindings', name: 'SAML 2.0 Bindings',
    where: 'OASIS saml-bindings-2.0-os',
    url:
      'https://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf',
    coverage: 'partial: HTTP Redirect (section 3.4) with the DEFLATE ' +
              'encoding and the detached query-string signature of 3.4.4.1, ' +
              'HTTP POST (3.5), HTTP Artifact (3.6) with the type 0x0004 ' +
              'artifact and the one-shot rule of 3.6.4.1, and SOAP over HTTP ' +
              '(3.2.3) for the artifact resolution back channel, whose ' +
              'caller is AUTHENTICATED (a signed ArtifactResolve or its ' +
              'registered certificate as the TLS client certificate) and ' +
              'must be the service provider the artifact was issued to; ' +
              'and HTTP-POST-SimpleSign (the OASIS SimpleSign binding) in ' +
              'both directions, published in the metadata. NOT here: PAOS ' +
              '(3.3), which is refused by name rather than quietly answered ' +
              'over POST, and the URI binding (3.7). A service provider\'s ' +
              'request signature — the 3.4.4.1 query signature over the ' +
              'parameters as received, the SimpleSign signature over the ' +
              'form values, or an enveloped one on POST — IS VERIFIED ' +
              'against its REGISTERED certificate (never its KeyInfo), in ' +
              'every mode, in every family common/crypto.js verifies (RSA, ' +
              'RSASSA-PSS, ECDSA, EdDSA, DSA, ML-DSA, SLH-DSA), with either ' +
              'canonicalization; SHA-1 only with saml.allowSha1Signatures, ' +
              'never in product mode; an unsigned one is refused where ' +
              'saml2.requireSignedAuthnRequests (on in product) or its ' +
              'metadata requires a signature.' },
  { id: 'saml2-profiles', name: 'SAML 2.0 Profiles',
    where: 'OASIS saml-profiles-2.0-os',
    url:
      'https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf',
    coverage: 'partial: the Web Browser SSO profile (section 4.1), ' +
              'service-provider-initiated and identity-provider-initiated ' +
              '(#189), over all four bindings, with the ' +
              'bearer SubjectConfirmationData 4.1.4.2 requires, every ' +
              'assertion SIGNED in product mode whatever the binding ' +
              '(4.1.3.5 and 4.1.4.5 require it over POST; ' +
              'saml2.signAssertion off is development\'s, #181); and Single ' +
              'Logout (4.4), both directions, WITHOUT front-channel fan-out ' +
              '— an identity-provider-initiated logout NAMES the other ' +
              'service providers and builds a LogoutRequest for each rather ' +
              'than firing them into frames it cannot observe, and ending ' +
              'the session a cookie-less (back-channel) LogoutRequest names ' +
              'by its SessionIndex (#192); identity-provider-initiated SSO ' +
              'with an unsolicited Response (4.1.5, /saml2/unsolicited, ' +
              '#189); and the Assertion Query and Request profile\'s ' +
              'attribute query (6, /saml2/aa, #189) about a subject the ' +
              'asking service provider holds a live session for. NOT here: ' +
              'the ECP profile (4.2), Name Identifier Management (4.5), and ' +
              'the profile\'s AuthnQuery and AuthzDecisionQuery. As a ' +
              'SERVICE ' +
              'PROVIDER of a federation partner (#167), Single Logout in ' +
              'both ' +
              'directions at /federation/slo/{id}: the partner\'s signed ' +
              'LogoutRequest ends the sessions its NameID and SessionIndex ' +
              'name and is answered with a signed LogoutResponse, and a ' +
              'sign-out here sends it a signed LogoutRequest whose ' +
              'LogoutResponse is matched by InResponseTo; the partner\'s ' +
              'SessionNotOnOrAfter bounds the session. The ' +
              'AssertionConsumerServiceURL is accepted as sent in ' +
              'development mode and must be registered on the service ' +
              'provider\'s entry in PRODUCT mode (2026-09-12) — and, ' +
              'once its metadata has been consumed, must be one of the endpoints it ' +
              'registered in EVERY mode, with AssertionConsumerServiceIndex ' +
              'and the default endpoint honoured. A LogoutRequest from a ' +
              'service provider is authenticated by its signature (4.4.3.1) ' +
              'under the same policy as an AuthnRequest.' },
  { id: 'saml2-metadata', name: 'SAML 2.0 Metadata',
    where: 'OASIS saml-metadata-2.0-os',
    url:
      'https://docs.oasis-open.org/security/saml/v2.0/saml-metadata-2.0-os.pdf',
    coverage: 'partial: a signed EntityDescriptor holding one ' +
              'IDPSSODescriptor and, since #189, an ' +
              'AttributeAuthorityDescriptor, and ONE PER SERVICE PROVIDER — ' +
              'a distinct ' +
              'entityID and its own endpoints, which is what Okta and Ping ' +
              'publish, with WantAuthnRequestsSigned following what is ' +
              'enforced. In development it is minted for any entityID ' +
              'asked for; in product (#112) a per-service-provider document ' +
              'is a 404 for an entityID nobody registered. A service ' +
              'provider\'s metadata IS CONSUMED since 2026-09-17, by an ' +
              'explicit refresh of its samlSpMetadataUrl or an uploaded ' +
              'document, by the Metadata Query Protocol ' +
              '(draft-young-md-query, saml2.mdqBaseUrl — in product a ' +
              'lookup registers an unknown entity only when the answer ' +
              'verifies against a realm trust anchor, and a request with ' +
              'none makes no lookup at all) and by a ' +
              'background refresher — never while issuing: the ' +
              'SPSSODescriptor\'s ' +
              'AssertionConsumerService and SingleLogoutService endpoints ' +
              'become its registered return addresses, its signing and ' +
              'encryption KeyDescriptors, NameIDFormats, AuthnRequestsSigned ' +
              'and WantAssertionsSigned are applied, the document\'s own ' +
              'signature is verified against ' +
              'samlSpMetadataSigningCertificate or the realm\'s ' +
              'saml2.metadataTrustAnchors, an EntitiesDescriptor aggregate ' +
              'is read for the one entity asked for, the EFFECTIVE ' +
              'validUntil (the earliest in the chain) is ENFORCED after ' +
              'consumption — the service provider\'s requests are refused ' +
              'once it passes — and a document past its cacheDuration is ' +
              'fetched again in the background. NOT here: any role but ' +
              'SPSSODescriptor. <md:Organization> is saml.organizationName ' +
              'and its siblings, and is omitted when the name is emptied.' },
  { id: 'saml11', name: 'SAML 1.1 Core',
    where: 'OASIS oasis-sstc-saml-core-1.1',
    url: 'https://www.oasis-open.org/committees/download.php/3406/oasis-sstc-saml-core-1.1.pdf',
    coverage: 'partial: issues signed Assertions with an ' +
              'AuthenticationStatement and an AttributeStatement, which is ' +
              'the DEFAULT token of the WS-Federation profile here because ' +
              'it is what AD FS issues. THIS NOTE USED TO SAY there was no ' +
              'SAML 1.1 request/response protocol and no browser artifact ' +
              'profile, and that the assertion only ever travelled in a ' +
              'wresult; since 2026-08-24 /saml11 is a browser-facing ' +
              'identity provider and /saml11/responder answers a ' +
              '<samlp:Request> in all four of its shapes. What is still ' +
              'absent: the fifth request type, AuthorizationDecisionQuery, ' +
              'which is refused by name because this service makes no ' +
              'authorization decisions; and there is no SAML 1.1 Single ' +
              'Logout to implement, because the protocol has none. The ' +
              'AttributeQuery and AuthenticationQuery are answered to ' +
              'anybody in development mode and REFUSED in product mode ' +
              '(2026-09-12); in both, an AuthenticationQuery is answered ' +
              'only from a live session and an AttributeQuery carries no ' +
              'AuthenticationStatement.' },
  { id: 'saml11-bindings', name: 'SAML 1.1 Bindings and Profiles',
    where: 'OASIS oasis-sstc-saml-bindings-1.1',
    url: 'https://www.oasis-open.org/committees/download.php/3405/oasis-sstc-saml-bindings-1.1.pdf',
    coverage: 'partial: the SOAP binding (section 3.1) for the SAML ' +
              'responder, and the type 0x0001 artifact of 3.2.2 — FORTY-TWO ' +
              'bytes, where a SAML 2.0 artifact is 44: 2.0 added a two-byte ' +
              'EndpointIndex that 1.1 has no field for, so a relying party ' +
              'assuming the newer layout reads the SourceID two bytes late. ' +
              'An artifact resolves EXACTLY ONCE (3.2.3): resolving destroys ' +
              'it, and the second attempt is refused with a status naming ' +
              'the reason.' },
  // The SAML 1.1 profiles are chapter 4 of the bindings-and-profiles
  // document; download 3404, which this row named until #181, is the
  // security and privacy considerations.
  { id: 'saml11-profiles', name: 'SAML 1.1 Profiles',
    where: 'OASIS oasis-sstc-saml-bindings-1.1, chapter 4',
    url: 'https://www.oasis-open.org/committees/download.php/3405/oasis-sstc-saml-bindings-1.1.pdf',
    coverage: 'partial: BOTH browser profiles — Browser/Artifact (section ' +
              '4.1) and Browser/POST (4.2) — each with the confirmation ' +
              'method its section requires, which are different values and ' +
              'are not interchangeable. THERE IS NO REQUEST MESSAGE IN SAML ' +
              '1.1, so both are identity-provider-initiated: a flow starts ' +
              'when a browser arrives carrying a TARGET, the relying party ' +
              'never identifies itself in the protocol, and a failure is a ' +
              'PAGE rather than a Response because there is nothing to ' +
              'answer. Shibboleth\'s non-standard AuthnRequest profile ' +
              '(urn:mace:shibboleth:1.0:profiles:AuthnRequest) is accepted ' +
              'and advertised, because it is what every real SAML 1.1 ' +
              'service provider sends. `shire` is used as sent in ' +
              'development mode and must be registered on the relying ' +
              'party\'s entry in PRODUCT mode (2026-09-12). The Browser/POST ' +
              'Response is signed as section 4.1.2.4 requires, with its ' +
              'assertion; turning either signature off is a development ' +
              'test case that product mode ignores (#181).' },
  { id: 'ws-federation', name: 'WS-Federation 1.2',
    where: 'OASIS wsfed',
    url: 'https://docs.oasis-open.org/wsfed/federation/v1.2/os/ws-federation-1.2-spec-os.html',
    coverage: 'partial: the Web (Passive) Requestor Profile of section 13 — ' +
              'wsignin1.0 with wtrealm, wreply, wctx, wct, wfresh, wauth, ' +
              'whr and wreq, the sign-in response as a form POST, and ' +
              'wsignout1.0/wsignoutcleanup1.0 with front-channel cleanup ' +
              'requests; as a federation relying party (#167) a partner\'s ' +
              'cleanup, unsigned by the specification, ends the session only ' +
              'after the person confirms it on a page with a real button, ' +
              'and a sign-out here sends the partner wsignout1.0. Signed ' +
              'federation metadata (section 3.1) at the AD ' +
              'FS path. NOT implemented, and each is named rather than left ' +
              'silent: the active (SOAP) requestor profile beyond what /sts ' +
              'already answers, wresultptr, the attribute service (wattr1.0) ' +
              'and the pseudonym service (wpseudo1.0) which both answer 501, ' +
              'wreqptr (refused — dereferencing a URL from a query parameter ' +
              'is a server-side request forgery), and any authorization or ' +
              'policy enforcement. The token is encrypted to a relying ' +
              'party that registered samlEncryptionCertificate (#2981), ' +
              'signed first: a SAML 2.0 token as EncryptedAssertion, a ' +
              'SAML 1.1 token as an xenc:EncryptedData, under AES-256-GCM ' +
              'with RSA-OAEP or ECDH-ES. wreply is used ' +
              'as sent in development mode and must be a registered ' +
              'wsfedReplyUrl in PRODUCT mode (2026-09-12). Beyond the ' +
              'specification, which has no such request: an ' +
              'identity-provider-initiated sign-in at ' +
              '/wsfed/initiate/{rp} (#712), off until a relying party opts ' +
              'in, posting only to its registered wsfedReplyUrl.' },
  { id: 'xmldsig', name: 'XML Signature and XML Encryption',
    where: 'W3C',
    url: 'https://www.w3.org/TR/xmldsig-core1/',
    coverage: 'full for what it emits: enveloped signature, exclusive ' +
              'canonicalization, RSA-SHA256 by default and RSA-SHA384/512 or ' +
              'the broken RSA-SHA1 by saml.signatureAlgorithm (2026-09-12; ' +
              'development mode only since #181); AES-GCM or AES-CBC ' +
              'content encryption with an RSA-OAEP (rsa-oaep-mgf1p, or ' +
              'XML Encryption 1.1\'s rsa-oaep with SHA-256 and MGF1-SHA-256, ' +
              '#168) or, in development mode ' +
              'only, an RSA-1_5 wrapped key — product neither wraps nor ' +
              'unwraps RSA-1_5 (XML Encryption 1.1 section 6.1.2) — and, to ' +
              'an EC recipient, ECDH-ES key agreement with ConcatKDF and an ' +
              'AES key wrap (section 5.6.4; #168). A federation ' +
              'relationship DECRYPTS a partner\'s EncryptedAssertion, ' +
              'EncryptedID and EncryptedAttribute under exactly the ' +
              'algorithms it publishes, and refuses AES-CBC and rsa-1_5 in ' +
              'every mode. No ML-KEM method is registered for XML ' +
              'Encryption. ' +
              'VERIFIES (since 2026-09-17) every ' +
              'SignatureMethod of RFC 9231 and XMLDSig 1.1 node\'s OpenSSL ' +
              'implements — RSA PKCS#1 v1.5 and RSASSA-PSS (with and without ' +
              'RSAPSSParams), ECDSA, EdDSA Ed25519/Ed448, DSA — and the ' +
              'ML-DSA and SLH-DSA identifiers of the draft ' +
              'draft-eastlake-rfc9231bis-xmlsec-uris; SHA-224, SHA-2, SHA-3 ' +
              'and RIPEMD-160 digests (RIPEMD-160, SHA-224 and SHA3-224, as ' +
              'a digest or a method, in product mode only where an accept ' +
              'list names it); SHA-1 only with ' +
              'saml.allowSha1Signatures, in development mode. NOT ' +
              'verified, and refused by name: ' +
              'MD5, the MACs, Whirlpool, ESIGN, pre-hashed EdDSA and the ' +
              'stateful HSS/LMS and XMSS.' },
  { id: 'rfc6749', name: 'RFC 6749 — OAuth 2.0',
    where: 'IETF',
    url: 'https://www.rfc-editor.org/rfc/rfc6749',
    coverage: 'partial: authorization_code, implicit, password, ' +
              'client_credentials and refresh_token. Client authentication ' +
              'is accepted, not verified — EXCEPT in RFC 9700 mode, where a ' +
              'client registered here as confidential must present the ' +
              'client_secret this service issued it (section 2.5, the one ' +
              'credential checked anywhere in this service). That mode also ' +
              'refuses the password grant outright, refuses the implicit ' +
              'grant\'s access token — every response type issuing one from ' +
              'the authorization endpoint — unless an administrator waives ' +
              'RFC 9700 section 2.1.2 for the realm, and then honours it ' +
              'only for an application that has the type enabled (#1295, ' +
              '#1296), and rotates refresh tokens. Section 3.3: a scope is ' +
              'tied to the client (#110) — this service\'s own protected scopes (admin:*, the ' +
              'SCIM and Shared Signals scopes) are ' +
              'issued only to a client whose oauthAllowedScope declares ' +
              'them, in every mode, and in product mode every scope is held ' +
              'to that list or to a documented default set; a request ' +
              'outside it is invalid_scope.' },
  { id: 'rfc6750', name: 'RFC 6750 — Bearer Token Usage',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc6750',
    coverage: 'partial: bearer tokens are read from the Authorization ' +
              'header (section 2.1) everywhere, and from a form-encoded body ' +
              '(section 2.2) at the UserInfo endpoint, never both in one ' +
              'request; the query form (section 2.3) is refused in RFC 9700 ' +
              'mode. Credential endpoints check that a token is PRESENT but ' +
              'cannot validate one issued by a separate authorization ' +
              'server.' },
  { id: 'rfc7009', name: 'RFC 7009 — Token Revocation',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc7009',
    coverage: 'full: section 2.1 in product mode — a confidential client ' +
              'authenticates, a public one names its registered client_id, ' +
              'and a client revokes only its own tokens (invalid_grant ' +
              'otherwise); development authenticates only a caller that ' +
              'presents a credential. Access and refresh tokens are ' +
              'revocable, anything else is unsupported_token_type; an ' +
              'unknown token_type_hint is ignored; a refresh token takes ' +
              'its whole grant, access tokens included; a revoked token is ' +
              'reported inactive by introspection (#102).' },
  { id: 'rfc7515', name: 'RFC 7515/7516/7517/7518 — JWS, JWE, JWK, JWA',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc7515',
    coverage: 'partial: RS256 signatures throughout; RSA-OAEP-256 with ' +
              'A128GCM/A256GCM for the encrypted Credential Request and ' +
              'Response.' },
  { id: 'rfc7519', name: 'RFC 7519 — JSON Web Token',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc7519',
    coverage: 'full: every token this service issues is an RS256 JWT that ' +
              'verifies against the published JWKS.' },
  { id: 'rfc7516', name: 'RFC 7516 — JSON Web Encryption',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc7516',
    coverage: 'partial: compact serialization, RSA-OAEP, ECDH-ES and the ' +
              'key-wrapping and direct algorithms common/crypto.js ' +
              'implements; no JSON serialization, no compression.' },
  // #64: the guideline the email mechanisms and the authentication policy
  // are held to — and which says email is not an authenticator at all.
  { id: 'nist-800-63b', name: 'NIST SP 800-63B-4 — Digital Identity ' +
      'Guidelines: Authentication and Authenticator Management',
    where: 'NIST',
    url: 'https://pages.nist.gov/800-63-4/sp800-63b.html',
    coverage: 'partial — cited for two mechanisms and nothing else ' +
              'claimed. Recovery codes are section 3.1.2\'s look-up ' +
              'secrets (#283), and meet its verifier requirements. For ' +
              'the emailed code and sign-in link (#64), section 3.1.3.1 ("Email SHALL NOT ' +
              'be used for out-of-band authentication") is why both are OFF ' +
              'in the built-in authentication policy and never meet a risk ' +
              'step-up, and the warning is on /admin/policies; section ' +
              '3.1.3.2\'s ten minutes and single use bound every emailed ' +
              'secret; section 3.2.2\'s at-most-100 consecutive failures ' +
              'turns a person\'s emailed factor off. Email for address ' +
              'confirmation and account recovery, which the same section ' +
              'allows, is what /portal/verify-email and the three-field ' +
              'reset are. No claim is made about assurance levels.' },
  { id: 'rfc8176', name: 'RFC 8176 — Authentication Method Reference ' +
                          'Values',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc8176',
    coverage: 'partial: pwd, otp, hwk, pop and mfa are asserted, each where ' +
              'the evidence says so, and no value is invented.' },
  { id: 'rfc8392', name: 'RFC 8392 — CBOR Web Token',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc8392',
    coverage: 'partial: the Status List Token in CWT form is the one CWT ' +
              'this service issues.' },
  { id: 'rfc9052', name: 'RFC 9052 — CBOR Object Signing and Encryption',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc9052',
    coverage: 'partial: COSE_Sign1 with the JOSE algorithms this service ' +
              'signs with and ML-DSA; no COSE encryption or MAC.' },
  { id: 'rfc7591', name: 'RFC 7591 — Dynamic Client Registration',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc7591',
    coverage: 'full: registers a client, returns its credentials and a ' +
              'registration access token; a software statement (section ' +
              '2.3) is verified against this realm\'s key or a declared ' +
              'publisher\'s, its claims take precedence and it is returned ' +
              'unmodified, both section 3.2.2 statement errors are ' +
              'returned, and the console and /admin-api issue statements ' +
              'as this realm. The registered scope (section 2) is the list ' +
              'the client may be issued (oauthAllowedScope) and is returned; ' +
              'a registration may not declare this service\'s own protected ' +
              'scopes. Section 2\'s defaults are applied, stored and ' +
              'returned (client_secret_basic, authorization_code, code), grant_types ' +
              'and response_types are checked against each other and ' +
              'ENFORCED at the token and authorization endpoints, jwks and ' +
              'jwks_uri together are refused, and a jwks_uri is fetched ' +
              'under the outbound policy and cached (#120). An initial ' +
              'access token (section 3) is not issued; a trusted software ' +
              'statement is this service\'s answer to a closed endpoint.' },
  { id: 'rfc9728', name: 'RFC 9728 — OAuth 2.0 Protected Resource Metadata',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc9728',
    coverage: 'partial: CONSUMED, and published for this service\'s own ' +
              'APIs and for a resource an administrator configured on a ' +
              'Resource Authorization Server. ' +
              '/admin/applications/new reads a protected resource\'s ' +
              'metadata document — pasted, uploaded or fetched from a URL — ' +
              'checks every section 2 member and section 3.3\'s resource ' +
              'match, and creates an application from it. This service does ' +
              'not publish a document for every audience. Its own are the ' +
              'management, account, reporting, AuthZEN, remote PEP and UMA ' +
              'protection APIs, whose Bearer and DPoP challenges carry ' +
              'resource_metadata (section 5.1). A Resource ' +
              'Authorization Server publishes one at ' +
              '/.well-known/oauth-protected-resource, for a resource it was ' +
              'configured with, and names those resources in ' +
              'protected_resources. As a client it does not read a ' +
              'WWW-Authenticate resource_metadata parameter, and does not ' +
              'verify signed_metadata.' },
  { id: 'client-id-metadata',
    name: 'OAuth Client ID Metadata Document ' +
          '(draft-ietf-oauth-client-id-metadata-document-03)',
    where: 'IETF',
    url: 'https://www.ietf.org/archive/id/' +
         'draft-ietf-oauth-client-id-metadata-document-03.html',
    coverage: 'full for the authorization server, and off by default per ' +
              'realm (oauth2.clientIdMetadataDocuments). A client whose ' +
              'client_id is an https URL on the administrator\'s list is ' +
              'read from the document there: at the authorization, pushed ' +
              'authorization, token, device and backchannel authentication ' +
              'endpoints. With oauth2.clientIdMetadataAnyPublisher on, a ' +
              'client nobody listed is read too, for the authorization ' +
              'code flow only, and a person is asked every time. ' +
              'The optional parts have settings of their own. ' +
              'Stricter than the draft: a URL must be written in its normal ' +
              'form, and the address must be a public one unless ' +
              'oauth2.clientIdMetadataInternalAddresses is on. As a client, ' +
              'a federation relationship with a FAPI profile publishes its ' +
              'own document.' },
  { id: 'rfc7592', name: 'RFC 7592 — Dynamic Client Registration Management',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc7592',
    coverage: 'full for the three operations: read, update and delete a ' +
              'registered client, each guarded by the registration access ' +
              'token issued with it, at /oauth2/register/{client_id} and ' +
              'under every named authorization server. An update must name ' +
              'the client_id and any client_secret it was issued (section ' +
              '2.2) and is returned with the defaults applied; a token for a ' +
              'client that no longer exists is revoked and answered 401 ' +
              'invalid_token (section 3).' },
  { id: 'rfc7636', name: 'RFC 7636 — PKCE',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc7636',
    coverage: 'partial: S256 and plain are advertised and the challenge is ' +
              'carried through the authorization code.' },
  { id: 'rfc7662', name: 'RFC 7662 — Token Introspection',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc7662',
    coverage: 'full: honest active/inactive, with the claims of the token ' +
              'presented. The caller authenticates as a client in product ' +
              'mode (section 2.1) and need not in development.' },
  { id: 'rfc9701', name: 'RFC 9701 — JWT Response for OAuth Token ' +
      'Introspection',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc9701',
    coverage: 'full: Accept: application/token-introspection+jwt answers a ' +
              'JWT typed token-introspection+jwt carrying iss, aud (the ' +
              'authenticated resource server), iat and token_introspection, ' +
              'with no sub or exp; active:false alone for an inactive token; ' +
              'signed with the registered introspection_signed_response_alg ' +
              '(RS256 by default, any JWS algorithm this service holds, HMAC ' +
              'keyed by the client secret) and, where registered, encrypted ' +
              'as a Nested JWT to the client\'s inline jwks; the three client ' +
              'metadata members at registration, on the console and at ' +
              '/admin-api; the three metadata members; and an ' +
              'unauthenticated caller refused 400 in every mode. A token not ' +
              'intended for the authenticated caller (not its own, not the ' +
              'default resource, and no aud naming its entry) is ' +
              'active:false; a named authorization server\'s profile ' +
              'narrows the auth methods and the three algorithm lists. Not ' +
              'done: section 9\'s legal basis for releasing data is the ' +
              'deployment\'s.' },
  { id: 'rfc9126', name: 'RFC 9126 — OAuth 2.0 Pushed Authorization ' +
      'Requests',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc9126',
    coverage: 'full: POST /oauth2/par at every authorization server, ' +
              'authenticating the client exactly as the token endpoint ' +
              'does (so enforced in RFC 9700, OAuth 2.1 and product mode ' +
              'and observed in development), accepting the issuer, token ' +
              'endpoint and PAR endpoint as a client assertion audience; ' +
              'request_uri refused in a push; the pushed request validated ' +
              'by the authorization endpoint\'s own checks; a `request` ' +
              'object verified as RFC 9101 requires, bound to the ' +
              'authenticated client, and a plain push refused where a ' +
              'signed object is required; 201 with a 256-bit ' +
              'urn:ietf:params:oauth:request_uri: reference bound to the ' +
              'client and the authorization server, expires_in from ' +
              'oauth2.parRequestUriLifetimeS; 405, 413 and 429; section ' +
              '2.4\'s unregistered redirect_uri for an AUTHENTICATED client ' +
              'behind a setting (off); a request_uri usable across the ' +
              'sign-in and consent passes and spent when an authorization ' +
              'response is issued, expired and replayed ones refused ' +
              'invalid_request_uri; the require policy globally, per client ' +
              '(require_pushed_authorization_requests at registration, on ' +
              'the console and at /admin-api) and per authorization server; ' +
              'both metadata members; client policy asked again when the ' +
              'request_uri is used; and a DPoP proof at the push binding the ' +
              'code (RFC 9449 section 10.1). Counted and listed on ' +
              '/admin/oauth2/monitor.' },
  { id: 'rfc9470', name: 'RFC 9470 — OAuth 2.0 Step Up Authentication ' +
      'Challenge Protocol',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc9470',
    coverage: 'full: the authorization endpoint honours acr_values and ' +
              'max_age in every mode and with or without openid — a session ' +
              'that does not meet them sends the person to sign in again ' +
              'once (a demand for two factors forcing the second-factor ' +
              'step), prompt=none answers login_required, and a requirement ' +
              'still unmet after that sign-in is refused ' +
              'unmet_authentication_requirements (section 5); acr values are ' +
              'ordered 0 < 1 < mfa and the code, ID Token and access token ' +
              'carry the most preferred REQUESTED value met; ' +
              'acr_values_supported in both discovery documents; acr and ' +
              'auth_time in the JWT access token (section 6.1) and in ' +
              'introspection (section 6.2); and section 3\'s 401 ' +
              'insufficient_user_authentication challenge with acr_values ' +
              'and max_age, sent by this service\'s own resource server ' +
              '(UserInfo, the OpenID4VCI endpoints, SCIM, SSF) against ' +
              'oauth2.stepUpAcrValues / oauth2.stepUpMaxAgeS; a resource ' +
              'application\'s oauthStepUpAcrValues / oauthStepUpMaxAge are ' +
              'recorded for the resource server that is the application to ' +
              'enforce. Limitation: this service\'s sign-in produces three ' +
              'ordered context classes and the two of OpenID Connect EAP ACR ' +
              'Values 1.0, which are not on the ladder; any other acr value ' +
              'is met only by a federated sign-in reporting exactly that ' +
              'acr. Counted on /admin/oauth2/monitor.' },
  { id: 'oidc-eap-acr', name: 'OpenID Connect EAP ACR Values 1.0',
    where: 'OpenID Foundation',
    url: 'https://openid.net/specs/openid-connect-eap-acr-values-1_0.html',
    coverage: 'partial: phr and phrh (section 2) are published in ' +
              'acr_values_supported, honoured through acr_values, an ' +
              'essential acr claims request and a client\'s ' +
              'default_acr_values — the sign-in screen then asks for a ' +
              'security key — and carried as the ID Token\'s and access ' +
              'token\'s acr when the sign-in earned them, else refused ' +
              'unmet_authentication_requirements. phr is earned by a ' +
              'WebAuthn assertion (alone or after a password) or a TLS ' +
              'client certificate; phrh by an assertion whose key has a ' +
              'trusted attestation and a clear backup-eligible flag; a key ' +
              'enrolled in the same sign-in earns neither (section 4). A ' +
              'request for neither leaves acr as it was. The issuance ' +
              'policy sees urn:sts:xacml:phishing-resistance, and two ' +
              'role-issuance options require either for an application. ' +
              'The pop amr value (section 3) is written by the wallet ' +
              'sign-in only. Missing: SAML AuthnContextClassRef and ' +
              'WS-Federation wauth do not map the two values.' },
  { id: 'rfc9101', name: 'RFC 9101 — JWT-Secured Authorization Request ' +
      '(JAR)',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc9101',
    coverage: 'full: `request` by value and `request_uri` by reference at ' +
              'both authorization endpoints, the object\'s parameters ' +
              'replacing the query\'s (section 6.3, client_id identical); ' +
              'every JWS algorithm this service verifies, keyed by the ' +
              'client\'s registered keys or its secret, the kid rule, and ' +
              'the certificate chain and revocation of the key that ' +
              'verified; signed-then-encrypted objects to a per-realm RSA ' +
              'or EC key published with use "enc", or to the client secret ' +
              '(OpenID Connect Core 10.2); iss, aud, exp and nbf; the typ ' +
              'rule of section 10.8 and an optional required type; ' +
              'require_signed_request_object for the service, the client ' +
              'and a named authorization server (section 10.5); a ' +
              'request_uri fetched ONLY when the client registered it ' +
              '(require_request_uri_registration true), with no redirects, ' +
              'a timeout, a size cap, the media type checked in product, ' +
              'the OIDC 6.2 SHA-256 fragment and an optional cache; the five ' +
              'client metadata members; and the four error codes. Unsigned ' +
              'objects are accepted in development and refused in product. ' +
              'A request object\'s jti is accepted once: looked at on ' +
              'every pass, spent where an authorization response is issued ' +
              'or a push is kept, and kept in the used-assertion history.' },
  { id: 'rfc7800', name: 'RFC 7800 — Proof-of-Possession Key Semantics',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc7800',
    coverage: 'full for the use made of it: cnf.jwk binds an issued ' +
              'credential to the holder key whose possession was proved.' },
  { id: 'rfc9449', name: 'RFC 9449 — DPoP (Demonstrating Proof of Possession)',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc9449',
    coverage: 'full: all twelve section 4.3 proof checks, cnf.jkt ' +
              'on access AND refresh tokens, token_type DPoP, the dpop_jkt ' +
              'authorization request parameter (section 10), jti replay ' +
              'detection, and the server-supplied nonce handshake in both ' +
              'shapes — 400 use_dpop_nonce at the token endpoint, 401 with ' +
              'WWW-Authenticate at a protected one. Nonces are off until ' +
              'oauth2.dpopNonceRequired (per realm, through ' +
              '/admin-api/config/set) turns them on. Not implemented: the ' +
              'mTLS-bound tokens (RFC 8705), which are the other way to ' +
              'sender-constrain; a proof sent to /oauth2/par binds the ' +
              'authorization code to its key (section 10.1). Note ' +
              'a foreign access token\'s cnf cannot be trusted here, since ' +
              'this issuer does not verify a token the separate ' +
              'authorization server signed — the check is real only for ' +
              'tokens this service issued.' },
  { id: 'rfc7033', name: 'RFC 7033 — WebFinger',
    where: 'IETF',
    url: 'https://www.rfc-editor.org/rfc/rfc7033',
    coverage: 'partial, as OpenID Connect Discovery uses it (#119): ' +
              '/.well-known/webfinger at the host root with the resource ' +
              'parameter (400 without exactly one, 404 for a resource this ' +
              'service knows nothing of), rel filtering, a JRD as ' +
              'application/jrd+json, and Access-Control-Allow-Origin: * ' +
              '(section 5). The one link relation served is the OpenID ' +
              'issuer; no other rel is known, and no properties or aliases ' +
              'are returned.' },
  { id: 'rfc8414', name: 'RFC 8414 — Authorization Server Metadata',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc8414',
    coverage: 'full: every member section 2 defines, plus a genuinely signed ' +
              'signed_metadata. Served at the well-known path and with an ' +
              'issuer path component appended.' },
  { id: 'txn-tokens', name: 'OAuth 2.0 Transaction Tokens (draft 11)',
    where: 'IETF', url: 'https://datatracker.ietf.org/doc/' +
      'draft-ietf-oauth-transaction-tokens/',
    coverage: 'partial: issued and replaced at the token endpoint for an ' +
              'authenticated client that the realm\'s policy permits, from an ' +
              'access token of this realm or a Transaction Token. A refresh ' +
              'token, an ID Token, a SAML assertion and unsigned_json are ' +
              'refused as the subject. The trust domain is the realm\'s ' +
              'issuer.' },
  // THE AGENTS' SPECIFICATIONS (#3028). Each is a draft, and the three of
  // individual authors say so, because none has a working group behind it.
  { id: 'id-jag', name: 'Identity Assertion JWT Authorization Grant ' +
      '(draft 06)',
    where: 'IETF', url: 'https://datatracker.ietf.org/doc/' +
      'draft-ietf-oauth-identity-assertion-authz-grant/',
    coverage: 'partial: the identity provider issues an identity ' +
              'assertion (typ oauth-id-jag+jwt) by token exchange, from ' +
              'an ID Token, a refresh token or a SAML 2.0 assertion of ' +
              'the authenticated client, for one authorization server, ' +
              'for at most five minutes, bound to the client\'s key. A ' +
              'named Resource Authorization Server redeems one for an ' +
              'agent\'s client or an ordinary one, and issues no refresh ' +
              'token.' },
  { id: 'jwt-dpop', name: 'OAuth 2.0 JWT Authorization Grant with DPoP ' +
      'Binding (draft 02)',
    where: 'IETF (individual draft)', url: 'https://datatracker.ietf.org/doc/' +
      'draft-parecki-oauth-jwt-dpop-grant/',
    coverage: 'full: a JWT authorization grant that names a DPoP key in ' +
              'cnf.jkt is redeemed under the jwt-dpop grant with a proof ' +
              'of that key, and is refused under jwt-bearer.' },
  { id: 'oauth-actor-profile',
    name: 'OAuth Actor Profile for Delegation (draft 00)',
    where: 'IETF', url: 'https://datatracker.ietf.org/doc/' +
      'draft-ietf-oauth-actor-profile/',
    coverage: 'partial: off by default (oauth2.actorProfile). An ' +
              'actor_token names who acts in an identity assertion, and ' +
              'the chain is kept whole in the access token, in ' +
              'introspection and in a Transaction Token. No actor is ever ' +
              'left out of a chain, because no trust agreement here ' +
              'permits it.' },
  { id: 'oauth-entity-profiles', name: 'OAuth 2.0 Entity Profiles (draft 02)',
    where: 'IETF (individual draft)', url: 'https://datatracker.ietf.org/doc/' +
      'draft-mora-oauth-entity-profiles/',
    coverage: 'partial: with the Actor Profile on, sub_profile and ' +
              'client_profile say what a subject, an actor and a client ' +
              'are, and the metadata lists the values. A value this ' +
              'service does not know is kept.' },
  { id: 'identity-continuation',
    name: 'Identity Continuation Assertion for OAuth 2.0 Token Exchange ' +
      '(draft 02)',
    where: 'IETF (individual draft)', url: 'https://datatracker.ietf.org/doc/' +
      'draft-mcguinness-oauth-id-continuation-assertion/',
    coverage: 'partial: off by default (oauth2.identityContinuation). ' +
              'Both ends: a Resource Authorization Server attests that it ' +
              'accepted an identity assertion, and the identity provider ' +
              'issues the next one under the first authorization. An ' +
              'administrator lists, ends and revokes the steps.' },
  { id: 'id-assertion-framework',
    name: 'OAuth Trust Framework for JWT Authorization Grants (draft 01)',
    where: 'IETF (individual draft)', url: 'https://datatracker.ietf.org/doc/' +
      'draft-mcguinness-oauth-id-assertion-framework/',
    coverage: 'partial: off by default ' +
              '(oauth2.identityAssertionTrustPolicy). A Resource ' +
              'Authorization Server believes the issuers it lists, or ' +
              'those that the domain of an address, or OpenID Federation, ' +
              'vouches for. A policy that cannot be read refuses.' },
  { id: 'rfc10092',
    name: 'RFC 10092 — OAuth Identity and Authorization Chaining Across ' +
      'Domains',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc10092',
    coverage: 'full: a client exchanges an access token, an ID Token or a ' +
              'refresh token for a JWT authorization grant that one other ' +
              'domain\'s authorization server redeems by RFC 7523. Only ' +
              'for the servers its application lists, and never for a ' +
              'scope the access token lacks.' },
  { id: 'wag', name: 'Workload Authorization Grant (draft 02)',
    where: 'IETF (individual draft)', url: 'https://datatracker.ietf.org/' +
      'doc/draft-carleton-workload-authz-grant/',
    coverage: 'partial: issued, for an agent about itself, by token ' +
              'exchange with requested_token_type wag, for an ' +
              'authorization server its client\'s application lists and ' +
              'for at most five minutes. A registered agent platform\'s ' +
              'grant (typ oauth-wag+jwt) is redeemed as an RFC 7523 ' +
              'assertion at the token endpoint, good once, for one ' +
              'resource, and bound to a DPoP or certificate key unless its ' +
              'registration needs none. No refresh token, and the token ' +
              'does not outlive the grant. aud_tenant and the token ' +
              'endpoint as aud are not supported. No platform registered, ' +
              'no grant accepted.' },
  { id: 'mcp-authorization', name: 'Model Context Protocol (2026-07-28), ' +
      'Authorization',
    where: 'Model Context Protocol (Agentic AI Foundation)',
    url: 'https://modelcontextprotocol.io/specification/2026-07-28/basic/' +
      'authorization',
    coverage: 'full for the authorization server, the one role this service ' +
              'has: it speaks no MCP itself; a client, a server or a ' +
              'gateway does. OAuth 2.1 with PKCE, metadata discovery (RFC ' +
              '8414 and OpenID Connect), the iss parameter (RFC 9207), ' +
              'resource indicators (RFC 8707), protected resource metadata ' +
              '(RFC 9728) for the resources it hosts or is configured with, ' +
              'and all three ways for a client to be known: registered by ' +
              'an administrator, by its Client ID Metadata Document, and by ' +
              'Dynamic Client Registration. The second is off by default, ' +
              'and so is accepting one from a publisher nobody listed ' +
              '(oauth2.clientIdMetadataAnyPublisher). The third is closed ' +
              'in product mode unless oauth2.openRegistration is on. ' +
              'Development mode requires PKCE and exact redirect URIs only ' +
              'where oauth2.oauth21 or oauth2.rfc9700 is on; product ' +
              'always does.' },
  { id: 'mcp-enterprise-managed-authorization',
    name: 'Model Context Protocol, Enterprise-Managed Authorization ' +
      'extension (io.modelcontextprotocol/enterprise-managed-authorization)',
    where: 'Model Context Protocol (Agentic AI Foundation)',
    url: 'https://modelcontextprotocol.io/extensions/auth/' +
      'enterprise-managed-authorization',
    coverage: 'full for both of its server roles: the enterprise identity ' +
              'provider that issues an Identity Assertion JWT ' +
              'Authorization Grant (ID-JAG) by token exchange, and the ' +
              'authorization server that redeems one, which here is a ' +
              'Resource Authorization Server an administrator configured.' },
  { id: 'mcp-oauth-client-credentials',
    name: 'Model Context Protocol, OAuth Client Credentials extension ' +
      '(io.modelcontextprotocol/oauth-client-credentials)',
    where: 'Model Context Protocol (Agentic AI Foundation)',
    url: 'https://modelcontextprotocol.io/extensions/auth/' +
      'oauth-client-credentials',
    coverage: 'full for the authorization server: the client_credentials ' +
              'grant with a private_key_jwt assertion or a client secret, ' +
              'for a client an administrator registered or listed. A ' +
              'client accepted from any publisher may not use it.' },
  { id: 'agent-audit-trail', name: 'Agent Audit Trail (draft 12)',
    where: 'IETF (individual draft)', url: 'https://datatracker.ietf.org/' +
      'doc/draft-sharif-agent-audit-trail/',
    coverage: 'partial: GET /admin-api/agent-audit-trail exports the ' +
              'decisions about one agent or session in the draft\'s record ' +
              'format, as JSON Lines, each record naming the digest of the ' +
              'one before it and signed with a key of the realm. Off by ' +
              'default (agents.auditTrailExport), and the setting names the ' +
              'revision.' },
  { id: 'scim-agent-governance', name: 'SCIM Agent Governance Extension ' +
      '(draft 00)',
    where: 'IETF (individual draft)', url: 'https://datatracker.ietf.org/' +
      'doc/draft-kushwaha-scim-agent-governance/',
    coverage: 'minimal: the extension\'s quarantine state, validFrom and ' +
              'autonomyLevel on /scim/v2/Agents, off by default ' +
              '(scim.agentGovernance), and the setting names the revision. ' +
              'On the agent\'s entry and in the management API they are ' +
              'this service\'s own.' },
  { id: 'rfc8693', name: 'RFC 8693 — Token Exchange',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc8693',
    coverage: 'partial: the grant is accepted at the token endpoint and the ' +
              'subject token becomes the identity in the issued token. A ' +
              'the issuance policy decides who may act for whom and as what ' +
              '(#186): the semantics by precedence (this service\'s ' +
              'exchange_semantics parameter, the actor\'s and subject\'s ' +
              'defaults, delegation.defaultSemantics), the semantics each ' +
              'party allows, the subject\'s authority for the application, ' +
              'appAllowedToDelegateTo / appAllowedToActOnBehalfOf between S ' +
              'and R, protected subjects, may_act, and exactly one ' +
              'registered audience — ' +
              'invalid_request or invalid_target (section 2.2.2) in product ' +
              'mode, recorded in development. `act` nests (section 4.1); ' +
              '`may_act` (section 4.4) is issued from the person\'s own ' +
              'stsMayAct and honoured in every mode; product refuses an ' +
              'exchange that widens the subject_token\'s scope. SINCE #130 ' +
              'THE TOKEN TYPES ARE READ (section 2.1): subject_token_type ' +
              'is required, actor_token_type exactly when an actor_token is ' +
              'sent, each must be access_token, refresh_token, id_token or ' +
              'jwt, and a token this realm verified must BE its declared ' +
              'type — each refused invalid_request; and OpenID Connect ' +
              'Native SSO\'s device-secret actor is its own profile. ' +
              'Missing: requested_token_type other than access and refresh ' +
              'tokens is answered with an access token, and SAML ' +
              'assertions are not exchanged.' },
  // THE TWO TOKEN-CHAINING PROFILES THE `act` CHAIN IS BUILT TO (#3097).
  // #443 made the chain begin with the original client, Ena's section 2.4.1;
  // #471 put an `iss` in every entry, MITRE's PR 21-1421 and PR 21-1422.
  // They are two documents, cited separately in oauth2.ts as here.
  { id: 'ena-oauth2-chaining',
    name: 'Ena OAuth 2.0 Token Exchange Profile for Chaining Identity and ' +
          'Authorization (draft)',
    where: 'Ena Infrastructure working group (Sweden)',
    url: 'https://ena-infrastructure.github.io/specifications/' +
         'ena-oauth2-chaining.html',
    coverage: 'partial: section 2, chaining within one domain — the ' +
              'exchange takes the inbound access token as subject_token, ' +
              'issues for one registered target (invalid_target ' +
              'otherwise), keeps the subject, and writes section 2.4.1\'s ' +
              'act chain: the exchanging party outermost, each earlier ' +
              'actor nested, and the chain beginning with the original ' +
              'client application, taken from the subject_token\'s ' +
              'client_id (#443). The act chain decides nothing, as the ' +
              'profile requires. Every entry also carries iss (#471), ' +
              'which the profile allows. Departures: a refresh token is ' +
              'issued when requested_token_type asks for one, under ' +
              'oauth2.tokenExchangeRefreshToken (set it to never for the ' +
              'profile\'s default), and may_act is the person\'s own ' +
              'stsMayAct rather than the requesting client. Missing: ' +
              'section 3, chaining across domains — an exchange asking for ' +
              'requested_token_type jwt is answered with an access token, ' +
              'not a JWT authorization grant for another authorization ' +
              'server, and the target side, an RFC 7523 grant from a ' +
              'declared issuer, has not been checked against section 3.4.' },
  { id: 'mitre-token-chaining',
    name: 'MITRE Token and Identity Chaining Between Protected Resources ' +
          'Using OAuth Token Exchange (PR 21-1421, PR 21-1422)',
    where: 'MITRE',
    url: 'https://mitre.org/sites/default/files/2021-11/pr-21-1421-token-' +
         'and-identity-chaining-between-protected-resources-in-a-single-' +
         'icam-ecosystem-using-oauth-token-exchange.pdf',
    coverage: 'partial: the act claim of PR 21-1421 section 2.4.1 and PR ' +
              '21-1422 section 3.1.1.1 — act names the party that ' +
              'presented the token with a sub and an iss identifying this ' +
              'authorization server, a prior act is copied in nested, and ' +
              'where there is none the original client (the ' +
              'subject_token\'s client_id) is added nested with its own ' +
              'iss (#443, #471). GNAP derivation writes the same chain ' +
              '(#526). Missing: the rest of both profiles, including the ' +
              'Enterprise Mission Tailored OAuth 2.0 Profile they extend, ' +
              'has not been checked against this service, and PR ' +
              '21-1422\'s exchange between authorization servers of ' +
              'different ICAM ecosystems is not implemented.' },
  { id: 'oidc-ciba', name: 'OpenID Connect Client-Initiated Backchannel ' +
                           'Authentication Flow — Core 1.0',
    where: 'OpenID Foundation',
    url: 'https://openid.net/specs/openid-client-initiated-backchannel-' +
         'authentication-core-1_0.html',
    coverage: 'full (#131, 2026-09-23), where oauth2.ciba is on (off by ' +
              'default): the Backchannel Authentication Endpoint with ' +
              'client authentication in every mode, signed requests ' +
              '(section 7.1.1, jti spent once), exactly one of login_hint, ' +
              'id_token_hint or login_hint_token resolved to a person — ' +
              'unknown_user_id in both modes — binding_message, user_code ' +
              '(set by the person on /portal/ciba), requested_expiry and ' +
              'the section 13 errors; the authentication device is the ' +
              'person\'s /portal/ciba page, an approval as strong as ' +
              'acr_values asks; poll, ping and push, with the section 11 ' +
              'errors, slow_down growing the interval, one token response ' +
              'per approval, and ping and push delivered through the ' +
              'outbound policy with retries and dead letters (the ' +
              'oauth2.ciba-sweep job); the push ID Token carries ' +
              'urn:openid:params:jwt:claim:auth_req_id and rt_hash; the ' +
              'section 4 metadata in discovery and registration. A push to ' +
              'a device is #164\'s.' },
  { id: 'rfc8628', name: 'RFC 8628 — OAuth 2.0 Device Authorization Grant',
    where: 'IETF',
    url: 'https://www.rfc-editor.org/rfc/rfc8628',
    coverage: 'full (#150, 2026-09-26), where oauth2.deviceAuthorization ' +
              'is on (off by default): the device authorization endpoint ' +
              'with client authentication as at the token endpoint, a ' +
              'registered grant and the scope policy, an eight-letter user ' +
              'code from a twenty-letter alphabet and ' +
              'verification_uri_complete; the verification URI is the ' +
              'person\'s /portal/device, where a code only brings up the ' +
              'request — client and scopes — and approving is a second act ' +
              '(section 5.4), with five wrong codes a session refused for ' +
              'ten minutes (section 5.1); the device_code grant with every ' +
              'section 3.5 error, slow_down growing the interval by five ' +
              'seconds, one token response per approval claimed once for ' +
              'the cluster, and the codes swept by the ' +
              'oauth2.device-code-sweep job; the section 4 metadata. A DPoP ' +
              'proof on the device request binds the device code to its ' +
              'key.' },
  { id: 'oidc-key-binding', name: 'OpenID Connect Key Binding 1.0',
    where: 'OpenID Foundation',
    url: 'https://openid.net/specs/openid-connect-key-binding-1_0.html',
    coverage: 'full (#150, 2026-09-26), in every mode while ' +
              'oauth2.keyBinding is on (the default; off, #315, the scope ' +
              'is neither advertised nor granted and a request for it is ' +
              'not refused): the bound_key ' +
              'scope, honoured with response_type=code and dpop_jkt only; ' +
              'a DPoP proof at the token endpoint whose c_s256 is the ' +
              'hash of the authorization or device code; an ID Token with ' +
              'cnf.jwk and the JOSE header typ dpop+id_token; a refresh ' +
              'held to the same key whether or not RFC 9449 bound the ' +
              'refresh token; and section 7 — a bound ID Token presented ' +
              'at token exchange (Native SSO included) only with a proof ' +
              'from its key. ML-DSA-44, -65 and -87 keys are accepted, as ' +
              'for any DPoP proof. An id_token_hint is a hint, not a ' +
              'credential, and is not held to the key.' },
  { id: 'oidc-native-sso', name: 'OpenID Connect Native SSO for Mobile ' +
                                  'Apps 1.0',
    where: 'OpenID Foundation',
    url: 'https://openid.net/specs/openid-connect-native-sso-1_0.html',
    coverage: 'full (#130, 2026-09-23): the device_sso scope, granted in ' +
              'every mode only to a client an administrator enabled ' +
              '(oauthNativeSso and an oauthNativeSsoGroup; by DCR only ' +
              'through a trusted software statement); a device_secret on ' +
              'the first app\'s authorization-code grant, with ds_hash and ' +
              'sid in its ID Token; section 4\'s token exchange (an ID ' +
              'Token and the device secret, audience the issuer) issuing ' +
              'the second app tokens in the SAME sign-on session when both ' +
              'apps share a group, the ds_hash matches and the session ' +
              'lives; native_sso_supported in discovery; and revocation of ' +
              'a device secret at /oauth2/revoke. Each device is an entry ' +
              'in ou=devices, owned by the person and linked to the ' +
              'applications that used it (the foundation of #164). The ' +
              'secret lives as long as its sign-on session — a sign-out, an ' +
              'expiry, a disabled account or SSF session-revoked ends it — ' +
              'and is never rotated: a later sign-in presenting it re-binds ' +
              'the same device.' },
  { id: 'rfc9396', name: 'RFC 9396 — Rich Authorization Requests',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc9396',
    coverage: 'full: authorization_details at the authorization, token and ' +
              'pushed authorization request endpoints and inside a request ' +
              'object; OID4VCI\'s openid_credential built in, and every ' +
              'other type DECLARED by the resource application that ' +
              'understands it (oauthAuthorizationDetailsType), with an ' +
              'optional JSON Schema and the locations a detail may name; an ' +
              'unknown or non-conforming detail refused ' +
              'invalid_authorization_details in every mode (section 5); the ' +
              'common data fields checked for shape; the access token ' +
              'addressed to the type\'s resource and one resource per token ' +
              '(RFC 9068); the consent screen drawing every detail and ' +
              'asking every time; section 6\'s subset at the token endpoint ' +
              'for codes and refresh tokens, the refresh token keeping the ' +
              'whole grant; the claim in the access token (9.1), the token ' +
              'response and introspection (9.2); ' +
              'authorization_details_types_supported per realm and per named ' +
              'authorization server; and a client\'s registered ' +
              'authorization_details_types (section 10). Enrichment (section ' +
              '7) is done for openid_credential only.' },
  { id: 'rfc9207',
    name: 'RFC 9207 — Authorization Server Issuer Identification',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc9207',
    coverage: 'full: every authorization response carries iss, errors ' +
              'included, and both discovery documents advertise ' +
              'authorization_response_iss_parameter_supported so a client ' +
              'knows it may require it.' },
  { id: 'rfc8705', name: 'RFC 8705 — Mutual-TLS Client Authentication and ' +
                         'Certificate-Bound Access Tokens',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc8705',
    coverage: 'full — sections 2 to 5. SECTION 5 (#139): where the main ' +
              'port asks for a client certificate every endpoint that ' +
              'reads one is its own alias, so mtls_endpoint_aliases names ' +
              'the token, revocation, introspection, PAR and UserInfo ' +
              'endpoints at their own addresses. SECTION 2: ' +
              'tls_client_auth authenticates a certificate whose chain ' +
              'verified, issued by this realm to the application ' +
              '(urn:sts:application:) or carrying the one of the five ' +
              'registered subject parameters (subject_dn compared as a ' +
              'name, san_dns, san_uri, san_ip, san_email); ' +
              'self_signed_tls_client_auth matches a jwks x5c or a ' +
              'thumbprint; a declared method is held to in every mode, at ' +
              'the token and PAR endpoints. SECTION 3: cnf["x5t#S256"] on ' +
              'the access and refresh tokens for any request carrying a ' +
              'certificate, checked at every protected endpoint and ' +
              '/admin-api, reported at introspection; a client registering ' +
              'tls_client_certificate_bound_access_tokens is refused without ' +
              'a certificate. SECTIONS 4 and 7.1: a public client\'s refresh ' +
              'token is certificate-bound, a certificate-authenticated ' +
              'client refreshes with a new certificate. An UNVERIFIED ' +
              'certificate still binds, as section 3 permits. Only where the ' +
              'main port is TLS (global.https), and advertised as ' +
              'tls_client_certificate_bound_access_tokens only there. A ' +
              'certificate is read from a header only as RFC 9440\'s, from ' +
              'a TLS-terminating proxy named by its certificate and its ' +
              'address (#2012).' },
  { id: 'rfc9440', name: 'RFC 9440 — Client-Cert HTTP Header Field',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc9440',
    coverage: 'partial: the origin server\'s half, off by default (#2012). ' +
              'Client-Cert and Client-Cert-Chain are read only from a ' +
              'TLS-terminating proxy an administrator names by BOTH the ' +
              'client certificate it connects with and its address ' +
              '(tls.trustedProxyCertificates, tls.trustedProxyAddresses); ' +
              'the forwarded chain is verified here to the client ' +
              'truststore, and then stands for the handshake\'s certificate ' +
              'at every door. From any other sender the two headers are ' +
              'removed and recorded. This service is never the proxy.' },
  { id: 'rfc8707', name: 'RFC 8707 — Resource Indicators for OAuth 2.0',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc8707',
    coverage: 'full for the authorization code flow: `resource` is read at ' +
              'the authorization endpoint and again at the token endpoint ' +
              'and becomes the access token\'s aud. It must be an absolute ' +
              'URI with no fragment, it may be repeated for the small set of ' +
              'resource servers RFC 9700 section 2.3 allows, and the token ' +
              'endpoint may NARROW what the authorization request asked for ' +
              'and never widen it. The resource server here then refuses a ' +
              'token issued for another audience. Not implemented: the ' +
              'parameter on the other grants, and there is no metadata ' +
              'member for it to advertise — the RFC defines none.' },
  { id: 'rfc9068', name: 'RFC 9068 — JSON Web Token (JWT) Profile for OAuth ' +
                         '2.0 Access Tokens',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc9068',
    coverage: 'full, in every mode: every access token carries typ at+jwt, ' +
              'the seven required claims, scope only when granted, ' +
              'preferred_username for a person and auth_time/amr/acr where ' +
              'an authentication event is behind it, and a ' +
              'draft-ietf-oauth-status-list status claim naming its index in ' +
              'the realm\'s access-token status list (#432). A scope naming two ' +
              'resources, or a resource the request did not address, is ' +
              'invalid_scope, and several resources with a scope tied to none ' +
              'of them is invalid_target (section 3); a token for an API ' +
              'carries no OpenID Connect scope. Every resource server here — ' +
              'UserInfo, the credential endpoints, SCIM, SSF, /admin-api — ' +
              'checks section 4\'s type, issuer and audience for a token this ' +
              'service issued. Not implemented: encrypted access tokens, and ' +
              'the roles and entitlements claims; a foreign token at the ' +
              'credential endpoints is still accepted unverified.' },
  { id: 'oauth-multiple-response-types',
    name: 'OAuth 2.0 Multiple Response Type Encoding Practices',
    where: 'OpenID Foundation',
    url: 'https://openid.net/specs/oauth-v2-multiple-response-types-1_0.html',
    coverage: 'full (#118, #125): the combined response types code ' +
              'id_token, code token, code id_token token and id_token ' +
              'token; section 4\'s response_type=none — state and iss ' +
              'alone, in the query, advertised, and refused in combination ' +
              '(STS-OAUTH-0606) — and section 2.1\'s default response modes ' +
              '(the query for code and none, the fragment for every type ' +
              'that returns a token) for a successful response AND an error. ' +
              'An explicit response_mode=fragment is honoured for any type, ' +
              'and an explicit query for a type that returns a token or an ' +
              'ID Token is REFUSED, in the fragment (STS-OAUTH-0607), since ' +
              'the section says it MUST NOT be used.' },
  { id: 'oauth-form-post', name: 'OAuth 2.0 Form Post Response Mode',
    where: 'OpenID Foundation',
    url: 'https://openid.net/specs/oauth-v2-form-post-response-mode-1_0.html',
    coverage: 'full: response_mode=form_post is answered with a ' +
              'self-submitting form POSTing every response parameter — code ' +
              'or token, state, and the RFC 9207 iss — to the redirect_uri, ' +
              'so the response is in no URL, no browser history entry and no ' +
              'Referer header (RFC 9700 section 4.3). ERROR responses honour ' +
              'it too, which is the half that is easy to miss: a failure ' +
              'delivered in a query string is a failure in browser history. ' +
              'The page carries a real submit button as well as the script, ' +
              'because script-src is \'none\' here and with the script ' +
              'blocked the button is the whole mechanism. It was ADVERTISED ' +
              'AND MISSING for a long time — every request got a 302 ' +
              'whatever it asked for — which is why the member was removed ' +
              'from the metadata until this existed. Where RFC 9700 section ' +
              '4.11.2 shows an error instead of redirecting it (nobody ' +
              'signed in), the way on for a form_post request is a FORM ' +
              'POSTing the same fields — and form_post.jwt\'s one response ' +
              'field — with a button and no script, never a GET link ' +
              'carrying them in the URL (#126).' },
  { id: 'rfc7521', name: 'RFC 7521 — Assertion Framework for OAuth 2.0 ' +
                        'Client Authentication and Authorization Grants',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc7521',
    coverage: 'full. It is a FRAMEWORK with no wire format of its own — it ' +
              'defines the two request parameters (`assertion` and ' +
              '`client_assertion` with its type), the error vocabulary, and ' +
              'the list of checks — so everything it asks for is implemented ' +
              'THROUGH RFC 7523, which is the only profile of it anybody ' +
              'uses, and nothing here is testable without that one. Section ' +
              '4.1: both parameters, and `scope`, which is NARROWED against ' +
              'what the assertion carries and never widened. Section 4.2: an ' +
              'error_description on every refusal, which is most of ' +
              'oauth-oidc/assertion_grant.js. Section 5.2: the issuer must ' +
              'be one this authorization server trusts, the assertion must ' +
              'name it as the audience (an array is allowed and any member ' +
              'may match), the signature must verify, the expiry is enforced ' +
              'with a configurable skew, and a replay is refused — ONCE, ' +
              'EVER: one used-assertion history for both uses and both ' +
              'profiles, persisted in every store with one and claimed ' +
              'atomically on postgres, spent only when tokens are issued, ' +
              'and listed at /admin/used-assertions. Section ' +
              '5.2 (6)\'s invitation to refuse an unreasonable lifetime is ' +
              'taken, at oauth2.jwtBearerMaxLifetimeS. Section 6.2: ' +
              '`client_id` may be omitted where the assertion identifies the ' +
              'party. Section 6.3: a `cnf` is CARRIED AND REPORTED and never ' +
              'enforced — this grant has no parameter in which a presenter ' +
              'could prove possession of the named key, so demanding one ' +
              'would refuse every conforming client.' },
  { id: 'rfc7523', name: 'RFC 7523 — JWT Profile for OAuth 2.0 Client ' +
                         'Authentication and Authorization Grants',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc7523',
    coverage: 'full — BOTH sections, since 2026-09-10. Section 2.2 and ' +
              'section 3 are CLIENT AUTHENTICATION by assertion: ' +
              'private_key_jwt is verified against the JWKS the client ' +
              'registered, against a JWKS this service ISSUED it from its ' +
              'own certificate authority, or against an x5c chain that ' +
              'builds a path to this realm\'s own Root CA — and ' +
              'client_secret_jwt against its secret, with iss and sub both ' +
              'required to be the client, the audience allowed to be the ' +
              'token endpoint or the issuer (RFC 7523 and OpenID Connect ' +
              'Core section 9 name different ones and deployments differ), ' +
              'expiry with a configurable skew, and a jti remembered until ' +
              'the assertion expires so a replay is refused — in the one ' +
              'used-assertion history the grant spends against too, so a ' +
              'JWT that authenticated a client cannot also be a grant. An ' +
              'assertion ' +
              'nominating an HMAC alg for private_key_jwt is REFUSED rather ' +
              'than verified with the public key as a secret — the classic ' +
              'forgery, and one anybody can perform because the key is ' +
              'public. Section 2.1 is the JWT AUTHORIZATION GRANT — a way of ' +
              'getting a token rather than of authenticating a client — and ' +
              'every claim in section 3 is checked, the five OPTIONAL ones ' +
              'included: `nbf` and `iat` against the same skew, `iat` also ' +
              'bounding the LIFETIME, `jti` against that same history and ' +
              'REQUIRED here (section 3\'s own last paragraph read ' +
              'literally: an assertion with no jti cannot be remembered, so ' +
              'accepting one means accepting a bearer credential this ' +
              'service has no way to spend), other claims carried onto the ' +
              'issued token, and claim 10 — the assertion may be ENCRYPTED, ' +
              'as a nested JWT in any of sixteen key management algorithms ' +
              'and six content encryption ones. Both sections take every JWS ' +
              'algorithm this service verifies, the post-quantum ones ' +
              'included. WHAT IS NOT PERMISSIVE: the assertion ISSUER must ' +
              'be declared on an application entry (oauthAssertionIssuer), ' +
              'because an assertion IS the whole authorization for that ' +
              'grant — no browser, no password, no consent step — so ' +
              'accepting one from anybody would mean anybody who can reach ' +
              'this port getting a token as anybody. That refusal and ' +
              'federation\'s are the only two here that default to ON.' },
  { id: 'rfc7522', name: 'RFC 7522 — SAML 2.0 Profile for OAuth 2.0 Client ' +
                         'Authentication and Authorization Grants',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc7522',
    coverage: 'full — BOTH sections, since 2026-09-11, and it is a SEPARATE ' +
              'implementation from RFC 7523 rather than that one with a ' +
              'format flag. The two are profiles of one framework and share ' +
              'no code: a JWT is three base64url parts and a claim set, and ' +
              'this is an XML document with an enveloped XML Signature, a ' +
              '<Conditions> element and a Recipient attribute that has no ' +
              'JWT equivalent at all. Section 2.1 is the SAML 2.0 ' +
              'AUTHORIZATION GRANT ' +
              '(grant_type=urn:ietf:params:oauth:grant-type:saml2-bearer) ' +
              'and section 2.2 is CLIENT AUTHENTICATION by the same document ' +
              '(client_assertion_type=urn:ietf:params:oauth:client-assertion-type:saml2-bearer),' +
              ' whose token_endpoint_auth_method here is `saml2_bearer` — ' +
              'THIS SERVICE\'S OWN NAME, because that RFC registers none and ' +
              'the IANA registry has no value for it; it is published in ' +
              'token_endpoint_auth_methods_supported so a client discovers ' +
              'it rather than reading it here, and nothing on the wire is ' +
              'invented. All ELEVEN items of section 3 are checked: the ' +
              '<Issuer> by Simple String Comparison (item 1, no case folding ' +
              'and no trailing-slash tolerance); the <AudienceRestriction>, ' +
              'which is REFUSED when it does not name this server and has no ' +
              'off switch (item 2); the <Subject>, which for client ' +
              'authentication MUST be the client_id (item 3); an expiry from ' +
              'either NotOnOrAfter, EITHER of which satisfies it (item 4); ' +
              'at least one bearer <SubjectConfirmation> with its Recipient ' +
              'checked against the token endpoint and its Address READ AND ' +
              'NOT ENFORCED (item 5); both NotOnOrAfter instants with a ' +
              'configurable skew, an expired <SubjectConfirmation> DISCARDED ' +
              'rather than made fatal, and the used-assertion history on the ' +
              'Issuer and ID, shared by both sections and persisted (item ' +
              '6); the <AuthnStatement>, carried and reported and ' +
              'never required (item 7); every <AttributeStatement> attribute ' +
              'carried onto the issued token (item 8); the signature, ' +
              'REQUIRED, an unsigned assertion refused by name (item 9); an ' +
              '<EncryptedAssertion> and an <EncryptedID> decrypted with this ' +
              'realm\'s own key (item 10); and the <Conditions> in full, an ' +
              'unrecognised <Condition> type making the assertion Invalid ' +
              'per SAML core section 2.5.1 rather than being ignored (item ' +
              '11). WHAT IS NOT PERMISSIVE, and there are TWO things rather ' +
              'than one: the Issuer must be declared on an application entry ' +
              '(oauthSamlAssertionIssuer), for the reason RFC 7523\'s must ' +
              'be — and the assertion is verified ONLY against a certificate ' +
              'registered against that party under the RFC 7522 attributes. ' +
              '**A certificate in <ds:KeyInfo> that merely chains to this ' +
              'realm\'s Root is NOT accepted**, which is the one place this ' +
              'service is stricter here than for RFC 7523: a chain proves ' +
              'the REALM issued a key and says nothing about which ' +
              'application holds it, so accepting one would let an ' +
              'application\'s own RFC 7523 leaf sign a SAML assertion. The ' +
              'two profiles hold SEPARATE key pairs per application, in two ' +
              'attribute sets no verifier crosses.' },
  { id: 'rfc9700', name: 'RFC 9700 — OAuth 2.0 Security Best Current Practice',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc9700',
    coverage: 'partial, AND OFF BY DEFAULT — it is a MODE (oauth2.rfc9700) ' +
              'rather than how this service behaves, because a client is ' +
              'exercised by both answers and every existing caller of this ' +
              'service uses an unregistered redirect_uri, no PKCE, the ' +
              'implicit ' +
              'grant or the password grant. Turned on it covers the whole of ' +
              'section 2. 2.1: exact-string redirect URI matching with RFC ' +
              '8252\'s loopback port exception, no open redirector at the ' +
              'authorization endpoint OR at end_session_endpoint, no http ' +
              'redirect URI off the loopback, and the main port bound as ' +
              'HTTPS so an authorization response is not sent over an ' +
              'unencrypted connection. 2.1.1: PKCE required of every client ' +
              'not registered as confidential, S256 only, the section 4.8.2 ' +
              'downgrade refusal, a nonce with any id_token, and the RFC ' +
              '6749 section 4.1.3 client and redirect_uri checks at the ' +
              'token endpoint. 2.1.2: no response type that issues an access ' +
              'token from the authorization endpoint. 2.2.2: refresh token ' +
              'ROTATION, replay detection that revokes the whole chain, and ' +
              'the client binding this grant never checked. 2.3: a refresh ' +
              'may narrow a scope and never widen it; access tokens were ' +
              'already audience-restricted to one resource server. 2.4: the ' +
              'password grant refused. 2.5: a client registered here as ' +
              'confidential must authenticate, by any of the six ' +
              'token-endpoint methods — client_secret_basic and _post, ' +
              'client_secret_jwt, private_key_jwt against a registered JWKS, ' +
              'and RFC 8705 section 2\'s tls_client_auth and ' +
              'self_signed_tls_client_auth — all verified, which is the one ' +
              'credential this service checks anywhere. 2.6: CORS withheld ' +
              'from the authorization endpoint. Both discovery documents ' +
              'stop advertising whatever the mode would refuse. Three things ' +
              'are DETECTED rather than enforced, because they are the ' +
              'client\'s to keep: reuse of a code_challenge or nonce across ' +
              'transactions (which a real server generally cannot see and a ' +
              'service that remembers can), an unbound access token (section ' +
              '2.2 is a SHOULD, so no mode requires a bound one; a realm ' +
              'can, with oauth2.accessTokenRequireDpop or ' +
              'oauth2.accessTokenRequireMtls), and symmetric client ' +
              'authentication where 2.5 ' +
              'recommends asymmetric — the preference is detected, but all ' +
              'SIX methods are now genuinely verified, the three asymmetric ' +
              'ones included. Sections 2.2 and 2.3 are covered ' +
              'as far as an authorization server can cover them: BOTH ' +
              'sender-constraining mechanisms are implemented (DPoP, and RFC ' +
              '8705 certificate binding wherever the main port is TLS), the ' +
              'resource server validates the proof and prevents its replay, ' +
              'RFC 8707 resource indicators make the audience restrictable ' +
              'to one resource server or a small set, and a token issued for ' +
              'another audience is refused at the protected endpoints. ' +
              'Section 4.5 is covered too: the code is single use with the ' +
              'replay relaxation turned off, a second presentation REVOKES ' +
              'the access, refresh and ID Tokens it bought, and the code is ' +
              'bound to the client that redeems it. TWO REQUIREMENTS ARE ' +
              'STATED AS UNENFORCEABLE rather than omitted — the client must ' +
              'validate the ID Token nonce and must not use a token before ' +
              'that succeeds, neither of which this server can observe; ' +
              'oauth2.breakIdTokenNonce spoils the nonce on purpose so a ' +
              'client author can find out whether their own code checks it ' +
              '(development mode only; a product realm ignores it). ' +
              'Pushed Authorization Requests (RFC 9126) and Resource ' +
              'Indicators (RFC 8707) are features of their own, in every ' +
              'mode, rather than constraints this mode enforces. GET /oauth2/rfc9700 lists every requirement with ' +
              'which of those it is.' },
  { id: 'oauth-attestation',
    name: 'OAuth 2.0 Attestation-Based Client Authentication ' +
          '(draft-ietf-oauth-attestation-based-client-auth-11)',
    where: 'IETF',
    url: 'https://datatracker.ietf.org/doc/draft-ietf-oauth-attestation-' +
         'based-client-auth/11/',
    coverage: 'full, per trust realm and the same in both modes, OFF until ' +
              'an attester is trusted (#229): attest_jwt_client_auth and ' +
              'attest_jwt_client_auth_dpop at the token and PAR endpoints ' +
              '(the first at introspection, revocation and CIBA too), the ' +
              'OAuth-Client-Attestation and -PoP header fields, an ' +
              'attester trusted by an x5c path to a configured anchor ' +
              '(the leaf never self-signed) or by a configured JWKS, the ' +
              'cnf key proved by a PoP JWT (audience the issuer, jti spent ' +
              'once in the used-assertion history) or by the DPoP proof ' +
              '(combined mode), single-use server challenges from POST ' +
              '/oauth2/challenge and a fresh one on every response (required ' +
              'by default), use_attestation_challenge and ' +
              'use_fresh_attestation, refresh tokens bound to the client ' +
              'instance key and codes bound through PAR (sections 10.3 and ' +
              '10.4), section 7.6\'s attestation as an additional signal ' +
              'verified when sent, and the section 8 metadata. Not done: a ' +
              'MAC-protected attestation (section 12.2), a jku, an ' +
              'attester certificate\'s revocation, and the resource server ' +
              'half (this service\'s resources do not ask for one).' },
  { id: 'oauth21', name: 'The OAuth 2.1 Authorization Framework ' +
                         '(draft-ietf-oauth-v2-1-16)',
    where: 'IETF', url: 'https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/16/',
    coverage: 'partial, AND OFF BY DEFAULT — a DRAFT, and a MODE ' +
              '(oauth2.oauth21) that turns RFC 9700 mode on and adds what ' +
              'OAuth 2.1 requires beyond it: PKCE for confidential clients ' +
              'too (bar the OpenID Connect nonce exemption), ' +
              'code_challenge_method required, a client that must have ' +
              'registered its own redirect URI, a token request naming an ' +
              'undeclared client refused, a presented credential that must ' +
              'verify, one authentication method per request, client ' +
              'credentials for authenticated clients only, a JWT client ' +
              'assertion addressed to the issuer alone ' +
              '(draft-ietf-oauth-rfc7523bis-11), no SAML client ' +
              'authentication, no repeated parameters, a ten-minute code and ' +
              'error_description\'s character set — and it lets a token ' +
              'request omit redirect_uri (section 10.2) and an authorization ' +
              'request omit it when one is registered, which RFC 9700 mode ' +
              'refuses. Private-use redirect schemes and a rotated refresh ' +
              'token keeping its scope are true in every mode. NOT covered: ' +
              'the OpenID4VCI pre-authorized code grant and the assertion ' +
              'grants are exempt from the registered-client rule, and ' +
              'introspection (JSON) and revocation authenticate their ' +
              'caller by global.mode, not by this mode (#102). ' +
              'GET /oauth2/oauth21 lists every requirement.' },
  { id: 'fapi1-baseline', name: 'FAPI 1.0 Part 1: Baseline Security ' +
                               'Profile (final)',
    where: 'OpenID Foundation',
    url: 'https://openid.net/specs/openid-financial-api-part-1-1_0.html',
    coverage: 'full for the authorization server, AND OFF BY DEFAULT — a ' +
              'PROFILE (oauth2.fapi=1-baseline, per realm, or the fapi ' +
              'member of a named authorization server) that turns RFC 9700 ' +
              'mode on and adds what section 5.2.2 asks beyond it (#138): ' +
              'confidential clients authenticating with tls_client_auth, ' +
              'self_signed_tls_client_auth, private_key_jwt or ' +
              'client_secret_jwt only, at registration and at the token and ' +
              'PAR endpoints; registered keys of RSA 2048 / EC 160 bits or ' +
              'more; PKCE S256 of every client; redirect_uri sent and https; ' +
              'nonce with openid and state without it (5.2.2.2, 5.2.2.3); ' +
              'one client named per request (item 19); the user\'s own ' +
              'consent, an administrator\'s global consent not counting ' +
              '(item 12); and access tokens capped at ten minutes unless ' +
              'sender-constrained (item 21). Inherited from RFC 9700 mode: ' +
              'exact redirect matching and a replayed code refused. Already ' +
              'true in every mode: the granted scope in every token ' +
              'response, discovery, token entropy, acr honoured. GET ' +
              '/oauth2/fapi lists every requirement. NOT covered: the OpenID ' +
              'Foundation conformance suite has not been run (#176); FAPI ' +
              '2.0 is the fapi2-* cards.' },
  { id: 'fapi1-advanced', name: 'FAPI 1.0 Part 2: Advanced Security ' +
                               'Profile (final)',
    where: 'OpenID Foundation',
    url: 'https://openid.net/specs/openid-financial-api-part-2-1_0.html',
    coverage: 'full for the authorization server, AND OFF BY DEFAULT — the ' +
              'PROFILE oauth2.fapi=1-advanced (per realm, or a named ' +
              'authorization server\'s fapi member), which is Baseline and ' +
              'more (#139): a JWS-signed request object by value or by ' +
              'reference (item 1) with exp and nbf within 60 minutes and aud ' +
              'the issuer (items 13, 15, 17); response_type code id_token, ' +
              'or code with JARM (item 2); the ID Token as a detached ' +
              'signature with s_hash (5.2.2.1); sender-constrained access ' +
              'tokens only — mTLS, or DPoP unless oauth2.fapiRequireMtls — ' +
              'with mtls_endpoint_aliases published (items 5, 6); ' +
              'tls_client_auth, self_signed_tls_client_auth or ' +
              'private_key_jwt and no public client (items 14, 16); PKCE ' +
              'S256 for pushed requests (item 18, and Baseline item 7 ' +
              'relaxed as the section says); PS256 or ES256 for every ' +
              'signature both ways and never RSA1_5 (8.6), this server ' +
              'signing PS256 by default. The console, portal and debugger ' +
              'conform: a signed request object pushed to PAR, JARM, and a ' +
              'bound token. NOT covered: the conformance suite (#176).' },
  { id: 'fapi2-security', name: 'FAPI 2.0 Security Profile (final), with ' +
                               'its Attacker Model',
    where: 'OpenID Foundation',
    url: 'https://openid.net/specs/fapi-security-profile-2_0-final.html',
    coverage: 'full for the authorization server, AND OFF BY DEFAULT — the ' +
              'PROFILE oauth2.fapi=2-security (per realm, or a named ' +
              'authorization server\'s fapi member), a profile of its own ' +
              '(#140): RFC 9700 mode on; confidential clients only, by ' +
              'mTLS or private_key_jwt, the assertion\'s aud the issuer as ' +
              'a string (5.3.2.1 items 3, 6, 8); sender-constrained tokens ' +
              'only, by mTLS or DPoP (items 4-5); no refresh rotation unless ' +
              'oauth2.refreshTokenRotation forces it (item 9); codes of 60 ' +
              's (item 11); an iat or nbf over 60 s ahead refused (item 13); ' +
              'code only, PAR required and client-authenticated, PKCE S256, ' +
              'redirect_uri pushed, request_uris under 600 s (5.3.2.2); ' +
              'PS256, ES256 or EdDSA, RSA 2048 and EC 224 bits (5.4.1). TLS ' +
              '(5.2): BCP 195\'s suites are every listener\'s default, TLS ' +
              '1.3 preferred. DPoP nonces stay optional, and consent follows ' +
              'the ordinary rules. The Attacker Model has no normative ' +
              'requirements; docs/v1.3.x/oauth-security.md maps each ' +
              'attacker class to what stops it. The console, portal and ' +
              'debugger conform. NOT covered: the conformance suite (#176).' },
  { id: 'fapi2-message-signing', name: 'FAPI 2.0 Message Signing (final)',
    where: 'OpenID Foundation',
    url: 'https://openid.net/specs/fapi-message-signing-2_0.html',
    coverage: 'full for the authorization server, AND OFF BY DEFAULT — the ' +
              'PROFILE oauth2.fapi=2-message-signing, the Security Profile ' +
              'plus all three components (#141, rcbj\'s decision): a ' +
              'JAR-signed request object required at PAR, with aud the ' +
              'issuer and exp and nbf within 60 minutes (5.3); JARM ' +
              'required, iss inside the JWT (5.4); RFC 9701 introspection ' +
              'responses signed (5.5). Section 5.2\'s non-repudiation is ' +
              'guidance, answered in docs/v1.3.x/oauth-security.md. The ' +
              'console, portal and debugger conform. RFC 9421 HTTP ' +
              'signatures are NOT ' +
              'part of the final specification: they are FAPI 2.0 Http ' +
              'Signatures, the next entry (#178).' },
  { id: 'fapi2-http-signatures', name: 'FAPI 2.0 Http Signatures (draft of ' +
                                       '26 June 2026)',
    where: 'OpenID Foundation',
    url: 'https://openid.bitbucket.io/fapi/fapi-2_0-http-signatures.html',
    coverage: 'full for the resource servers, OFF BY DEFAULT for unsigned ' +
              'requests (#178): at UserInfo, the step-up resource, the ' +
              'OpenID4VCI endpoints, /scim/v2, the Shared Signals endpoints, ' +
              'Grant Management and VC-API, a fapi-2-request signature is ' +
              'verified in every setting with the key its keyid names in ' +
              'the token\'s client\'s jwks or jwks_uri, covering @method, ' +
              '@target-uri, authorization, dpop when present and ' +
              'content-digest with a body, created within ' +
              'oauth2.httpSignatureMaxAgeS, every failure 401 (5.3.1.2); ' +
              'oauth2.httpSignatures=require-requests (or a client\'s ' +
              'oauthHttpSignedRequests) refuses an unsigned request; a ' +
              'fapi-2-response signature by the realm key ' +
              'oauth2.httpSignatureResponseAlg names, covering @status, ' +
              'content-type, content-digest and, by ;req, the request\'s ' +
              '@method, @target-uri, content-digest, every component its ' +
              'signature covered and its Signature and Signature-Input ' +
              'members (5.3.2.1). The draft has no examples; RFC 9421\'s ' +
              'own vectors hold the mechanism. NOT covered: the client ' +
              'roles (5.3.1.1, 5.3.2.2), which are the relying party\'s.' },
  { id: 'fapi-ciba', name: 'FAPI: Client Initiated Backchannel ' +
                          'Authentication Profile',
    where: 'OpenID Foundation',
    url: 'https://github.com/openid/fapi/blob/main/fapi-ciba.md',
    coverage: 'full for the authorization server (#142), wherever a FAPI ' +
              'profile (oauth2.fapi) and CIBA (oauth2.ciba) are both on — ' +
              'no setting of its own: confidential clients authenticated ' +
              'as the profile allows, a client assertion in its algorithms ' +
              'and FAPI 2.0\'s timestamps; a binding_message required; ' +
              'poll and ping only — push dropped from the metadata and ' +
              'refused at registration and at the endpoint; signed and ' +
              'unsigned requests, a signed one lasting at most 60 minutes ' +
              'and signed with the profile\'s algorithms; request_context ' +
              'accepted and shown to the person approving; tokens ' +
              'sender-constrained at the token endpoint as for every grant ' +
              'under the profile. MISSING: ' +
              'backchannel_endpoint_login_hint_token_types (both OPTIONAL).' },
  { id: 'oauth-grant-management', name: 'Grant Management for OAuth 2.0 ' +
                                        '(draft 03)',
    where: 'OpenID Foundation (FAPI)',
    url: 'https://github.com/openid/fapi/blob/main/' +
         'oauth-v2-grant-management.md',
    coverage: 'full (#142), in every mode: grant_management_action create, ' +
              'merge and replace, and grant_id, at the authorization ' +
              'endpoint (PAR and JAR included) and the CIBA endpoint; ' +
              'grant_id in the token response; confidential clients only; ' +
              'invalid_grant_id and invalid_request as the draft names ' +
              'them; a grant written when its tokens are claimed and never ' +
              'before; merge and replace invalidating the earlier refresh ' +
              'tokens by generation, on every node; GET and DELETE ' +
              '/oauth2/grants/{grant_id} under grant_management_query and ' +
              'grant_management_revoke, protected scopes a client must ' +
              'declare; DELETE revoking the grant and every token recorded ' +
              'under it; grant_management_actions_supported and ' +
              'grant_management_endpoint. A grant expires with its last ' +
              'token. MISSING: grant_management_action_required (OPTIONAL, ' +
              'false here); sharing a grant between client ids.' },
  { id: 'oidc-claims-aggregation', name: 'OpenID Connect Claims ' +
                                         'Aggregation (with Core 5.6.2)',
    where: 'OpenID Foundation',
    url: 'https://openid.net/specs/openid-connect-claims-aggregation-1_0.html',
    coverage: 'full (#147), in every mode, both directions. As an OP: a ' +
              'per-realm register of Claims Providers (console and ' +
              '/admin-api), a person linking one on /portal/claim-sources ' +
              'by an authorization code flow with PKCE, their tokens sealed ' +
              'on their own entry and refreshed by a scheduler job; a claim ' +
              'a claims request names that the entry does not answer is ' +
              'sent as an aggregated claim (the provider\'s signed ' +
              'UserInfo JWT, verified against its keys and held to the ' +
              'linked subject first) or a distributed one (endpoint and ' +
              'access token), per provider; claim_types_supported lists all ' +
              'three. As a federation RP: _claim_sources from an upstream ' +
              'OP are resolved, and honoured only from a provider this realm ' +
              'registered, verified against its keys. MISSING: aggregated ' +
              'verified_claims (Identity Assurance section 6), and the ' +
              'Claims Provider role (this service\'s signed UserInfo serves ' +
              'another aggregator, which is the draft\'s CP side).' },
  { id: 'oidc-provider-commands', name: 'OpenID Provider Commands 1.0 ' +
                                        '(draft 02)',
    where: 'OpenID Foundation',
    url: 'https://openid.net/specs/openid-provider-commands-1_0.html',
    coverage: 'full (#151), as the OpenID Provider, where ' +
              'oauth2.providerCommands is on (off by default): ' +
              'command_endpoint registered (DCR, console, API; https, no ' +
              'fragment); Command Tokens typed command+jwt and signed like ' +
              'the client\'s ID Token, at most two minutes, with the ' +
              'section 5 claims per command (sub only in account commands, ' +
              'metadata only in metadata, authentication_provider only in ' +
              'migrate, never nonce; tenant is the realm id; aud_sub sent ' +
              'and learned); all ten account commands and their _async ' +
              'variants on the shared durable outbound queue with the ' +
              'section 3 answers and errors read; metadata recording what ' +
              'each relying party supports; the five streaming tenant ' +
              'commands read as Server-Sent Events and resumed with ' +
              'Last-Event-ID; the callback endpoint for async results and ' +
              'metadata and audit_tenant requests; an account-state register ' +
              'per relying party; automatic suspend, reactivate, delete, ' +
              'maintain and invalidate on directory changes and global ' +
              'sign-outs, only to a relying party that listed the command. ' +
              'The test peer (tests/peer/) plays a relying party that ' +
              'answers every command. ' +
              'MISSING: acting as the relying party for another OP.' },
  { id: 'oidc-enterprise', name: 'OpenID Connect Enterprise Extensions 1.0 ' +
                                 '(draft 01)',
    where: 'OpenID Foundation',
    url: 'https://openid.net/specs/openid-connect-enterprise-extensions-1_0.html',
    coverage: 'full (#148), in every mode. Section 2: session_expiry (the ' +
              'session\'s absolute end, when a token is issued on a ' +
              'session) and tenant (the trust realm\'s id) in an ID Token ' +
              'whose claims request names them, or in every one with ' +
              'oauth2.enterpriseClaimsAlways (#1292), and aud_sub (an ' +
              'account id an administrator records per person per client, ' +
              'console and /admin-api) in the ID Token; all three in ' +
              'claims_supported. Section 3: tenant refused as ' +
              'invalid_request when it names another realm; domain_hint ' +
              'sends the person to the federation relationship whose ' +
              'fedHomeRealmDomain holds it. Section 4: the portal\'s ' +
              'third-party-initiated login adds tenant, domain_hint and ' +
              'target_link_uri. MISSING: an aud_sub learned from the client, ' +
              'which arrives with OpenID Provider Commands (#151).' },
  { id: 'oidc-ephemeral', name: 'OpenID Connect Ephemeral Subject ' +
                                'Identifier (draft 03)',
    where: 'OpenID Foundation',
    url: 'https://openid.net/specs/openid-connect-ephemeral-subject-identifier-1_0.html',
    coverage: 'full (#149), in every mode: subject_type ephemeral at ' +
              'registration (DCR, the console, the management API) and in ' +
              'subject_types_supported; 160 random bits per authentication ' +
              'and client, the same for its ID Tokens, UserInfo, refresh ' +
              'and Logout Token and never reused; a persisted per-realm ' +
              'mapping that takes an id_token_hint back to the person and is ' +
              'purged by a scheduler job once no token or session of that ' +
              'authentication can remain; Shared Signals events to the ' +
              'client\'s own stream name its ephemeral sub.' },
  { id: 'jarm', name: 'JWT Secured Authorization Response Mode for OAuth ' +
                     '2.0 (JARM)',
    where: 'OpenID Foundation',
    url: 'https://openid.net/specs/oauth-v2-jarm.html',
    coverage: 'full, in every mode (#143, built in #139): response_mode ' +
              'query.jwt, fragment.jwt, form_post.jwt and jwt (query for ' +
              'code, fragment otherwise); the response parameters with iss, ' +
              'aud and exp (oauth2.jarmResponseLifetimeS) signed with the ' +
              'client\'s authorization_signed_response_alg (RS256, or PS256 ' +
              'under FAPI 1.0 Advanced) and encrypted where it registered ' +
              'authorization_encrypted_response_alg; errors answered the ' +
              'same way; query.jwt refused with a token in clear (2.3.1); ' +
              'the metadata and registration members of sections 3 and 4.' },
  { id: 'webauthn', name: 'Web Authentication (WebAuthn) Level 3',
    where: 'W3C',
    url: 'https://www.w3.org/TR/webauthn-3/',
    coverage: 'partial, relying-party side: registration (section 7.1) and ' +
              'assertion (section 7.2) are verified — challenge, origin, RP ' +
              'ID hash, user presence and verification flags, BE/BS, the ' +
              'credential\'s alg against pubKeyCredParams, the 1023-byte ' +
              'credential id, the signature counter, and the signature over ' +
              'authenticatorData || SHA-256(clientDataJSON), for ES256/384/' +
              '512, RS256/384/512, PS256/384/512, EdDSA and ML-DSA-44/65/87 ' +
              '(RFC 9964) keys, and since #2630 the hybrid ML-DSA-87-ES384 ' +
              'and ML-DSA-65-ES384, since #2686 ML-DSA-65-ES256, ' +
              'ML-DSA-44-ES256 and ML-DSA-44-Ed25519 ' +
              '(draft-ietf-jose-pq-composite-sigs-07, its COSE identifiers ' +
              'not yet assigned; off by default). ' +
              'Since #105 the ATTESTATION STATEMENT is ' +
              'verified in all eight section 8 formats (packed, tpm, ' +
              'android-key, android-safetynet, fido-u2f, none, apple, ' +
              'compound) under webauthn.attestationPolicy — by-mode is ' +
              'verify-if-present in product and off in development — its ' +
              'chain against configured anchors and the FIDO Metadata ' +
              'Service\'s roots, its revocation consulted, and a model MDS ' +
              'reports compromised refused. Since #643 a classical and a ' +
              'post-quantum (ML-DSA) passkey may be held side by side ' +
              '(webauthn.pqcAlongsideClassical): each lane has its own user ' +
              'handle (section 5.4.3), algorithm list and ' +
              'excludeCredentials, and the Signal API (section 5.1.10) is ' +
              'sent once per lane. Enterprise attestation (section 5.4.7) ' +
              'is asked only for the RP IDs ' +
              'webauthn.attestationEnterpriseRpIds lists. The hints member ' +
              '(section 5.4.8) is sent as the passkey policy says. ' +
              'Extensions (section 10): credProps (10.1.3) is asked and its ' +
              'rk recorded; CTAP 2.1\'s credProtect and minPinLength are ' +
              'asked as the passkey policy says and their outputs read from ' +
              'the authenticator data (see CTAP 2.1); appid (10.1.1) and ' +
              'appidExclude (10.1.2) serve legacy FIDO U2F credentials an ' +
              'administrator imported onto a person\'s entry, off until ' +
              'webauthn.u2fAppIds names their AppID: an assertion\'s ' +
              'rpIdHash is held to SHA-256 of the AppID only when the client ' +
              'returned appid true, such a key answers a second-factor step ' +
              'only, and a registration asks appidExclude so the same key ' +
              'is not registered twice. Missing: the other registered ' +
              'extensions (largeBlob, prf and the rest) are neither asked ' +
              'for nor processed, and an AppID is used only at an RP ID ' +
              'whose host it shares or is a suffix of — the FIDO AppID and ' +
              'Facet Specification\'s TrustedFacets list is not fetched or ' +
              'served here. Written ' +
              'independently of the debugger\'s own decoder so the two can ' +
              'be checked against each other (tests/webauthn_cross_impl.js).' },
  // #1955 P7: the two CTAP 2.1 extensions a registration asks for.
  { id: 'ctap21', name: 'Client to Authenticator Protocol (CTAP) 2.1',
    where: 'FIDO Alliance',
    url: 'https://fidoalliance.org/specs/fido-v2.1-ps-20210615/' +
         'fido-client-to-authenticator-protocol-v2.1-ps-20210615.html',
    coverage: 'minimal, the relying party\'s half of two extensions, since ' +
              'this service is neither a client nor an authenticator: ' +
              'credProtect (section 12.1) — the passkey policy\'s ' +
              'credProtect asks for a level as credentialProtectionPolicy, ' +
              'enforceCredProtect sends ' +
              'enforceCredentialProtectionPolicy and ' +
              'refuses a registration whose authenticator data reports a ' +
              'lower level (none reported is level 1), and the level is ' +
              'recorded on the passkey; and minPinLength (section 12.4), ' +
              'asked while the passkey policy enforces a PIN length and held ' +
              'to its minimum at registration and at sign-in. Nothing else ' +
              'of CTAP: the authenticator API, the PIN protocols, large ' +
              'blobs and credential management are the platform\'s.' },
  // #2272: a legacy U2F key, used through WebAuthn.
  { id: 'fido-u2f', name: 'FIDO Universal 2nd Factor (U2F) 1.2',
    where: 'FIDO Alliance',
    url: 'https://fidoalliance.org/specs/fido-u2f-v1.2-ps-20170411/' +
         'fido-u2f-overview-v1.2-ps-20170411.html',
    coverage: 'partial, through WebAuthn rather than as a protocol of its ' +
              'own: the fido-u2f attestation format is verified at ' +
              'registration (WebAuthn section 8.6), and a legacy U2F ' +
              'credential (its key handle, P-256 public key and counter) ' +
              'imported by an administrator onto a person\'s entry is used ' +
              'under its AppID through the appid extension, at a ' +
              'second-factor step only, once webauthn.u2fAppIds names that ' +
              'AppID. Missing: the U2F JavaScript API and raw U2F ' +
              'registration and authentication messages (a browser speaks ' +
              'them to the key, not this service), and the AppID and Facet ' +
              'trusted-facets list.' },
  // #725: the sign-on session bound to a key the browser holds.
  { id: 'dbsc', name: 'Device Bound Session Credentials',
    where: 'W3C WebAppSec (Editor\'s Draft)',
    url: 'https://w3c.github.io/webappsec-dbsc/',
    coverage: 'partial, the server side of one origin-scoped session per ' +
              'sign-on: Secure-Session-Registration offering ES256 and ' +
              'RS256, the dbsc+jwt proof at registration (its jwk, typ, ' +
              'alg and jti checked and the signature verified) and at ' +
              'refresh (verified with the bound key), the JSON session ' +
              'instructions with one bound cookie, the 403 and ' +
              'Secure-Session-Challenge exchange, and Sec-Secure-Session-Id. ' +
              'Every challenge is spent once for the cluster. Missing: ' +
              'federated sessions (provider_key, the well-known document), ' +
              'site-scoped sessions and scope rules, the authorization ' +
              'parameter, and reading Secure-Session-Skipped. Off by ' +
              'default (authn.deviceBoundSessions).' },
  { id: 'rfc4226', name: 'RFC 4226 — HOTP: An HMAC-Based One-Time Password ' +
                         'Algorithm',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc4226',
    coverage: 'full, verifier side, as a SECOND FACTOR ONLY (#1955 P4): ' +
              'section 5.3\'s dynamic truncation over HMAC-SHA-1, SHA-256 ' +
              'or SHA-512, six to eight digits, the counter an eight-byte ' +
              'big-endian value, asserted against Appendix D\'s own test ' +
              'vectors (tests/totp.js, tests/hotp.js); a counter per ' +
              'credential with section 7.4\'s look-ahead (hotp.window, 10 ' +
              'by default, 0 legal) and resynchronisation from two ' +
              'consecutive codes (hotp.resyncWindow); section 7.2\'s replay ' +
              'refusal, the counter advanced by compare-and-set in the store ' +
              'so two nodes or workers never accept one code; section 7.3\'s ' +
              'throttling through the sign-in\'s code budget. A YubiKey OTP ' +
              'slot is programmed from the portal\'s otpauth://hotp code or ' +
              'ykman command; a vendor\'s token is imported (RFC 6030). It ' +
              'earns amr otp, and hwk only for an imported token. NOT ' +
              'covered: section 7.3\'s delay scheme as such (the budget ' +
              'refuses instead), and OCRA (RFC 6287).' },
  { id: 'yubico-otp', name: 'Yubico OTP',
    where: 'Yubico',
    url: 'https://developers.yubico.com/OTP/OTPs_Explained.html',
    coverage: 'partial, verifier side (#1955 P5): the published OTP, a ' +
              'modhex public identity followed by one AES-128-ECB block ' +
              'with no padding, CRC-16 residual 0xf0b8, and the use and ' +
              'session counters advanced by compare-and-set so one OTP is ' +
              'accepted once. The timestamp is not checked. Enrolment is ' +
              'off by default (yubiotp.offered). amr otp, never hwk, ' +
              'because this service holds the AES key. NOT covered: ' +
              'YubiCloud, and any check of the timestamp.' },
  { id: 'yk-val', name: 'YubiKey Validation Protocol 2.0',
    where: 'Yubico',
    url: 'https://developers.yubico.com/yubikey-val/Validation_Protocol_V2.0.html',
    coverage: 'partial, as a validation server (#1955 P5): GET and POST ' +
              '/wsapi/2.0/verify with id, otp, nonce and h, HMAC-SHA1 over ' +
              'the sorted parameters, and the statuses OK, BAD_OTP, ' +
              'BAD_SIGNATURE, MISSING_PARAMETER, NO_SUCH_CLIENT, ' +
              'OPERATION_NOT_ALLOWED, BACKEND_ERROR, REPLAYED_OTP and ' +
              'REPLAYED_REQUEST. Off by default (yubiotp.ykval). On, the ' +
              'client id and the HMAC are checked in every mode. The ' +
              'answer\'s sl is 100. NOT covered: the YubiCloud client, and ' +
              'a sync percentage other than 100.' },
  { id: 'rfc6030', name: 'RFC 6030 — Portable Symmetric Key Container ' +
                         '(PSKC)',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc6030',
    coverage: 'partial, as a RECEIVER (#1955 P4): a KeyContainer of version ' +
              '1.0 with HOTP and TOTP keys, DeviceInfo\'s Manufacturer, ' +
              'SerialNo and Model, the ResponseFormat (6 to 8 decimal ' +
              'digits), a plain Counter, Time (0 only) and TimeInterval; ' +
              'plaintext (refused in product mode unless ' +
              'pskc.allowPlaintextImport), a pre-shared key (section 6.1: ' +
              'AES-128/192/256-CBC and KW-AES) and a passphrase (section ' +
              '6.2: PBKDF2), with section 6.1.1\'s ValueMAC checked first ' +
              '(HMAC-SHA1 and the SHA-2 MACs). Asserted against the RFC\'s ' +
              'own Figures 2 to 7 (tests/pskc.js). NOT covered: encryption ' +
              'to a certificate (6.3), a MAC key by reference, Triple DES ' +
              'and Camellia, an encrypted counter or time, PIN keys and ' +
              'policies (skipped), signatures on the container (section 7), ' +
              'and producing one.' },
  // #539 (2026-10-09): the language a page is drawn in. Two RFCs that make
  // up BCP 47, one row, because nothing here uses either without the other.
  { id: 'bcp47', name: 'BCP 47 — RFC 5646 Tags for Identifying Languages ' +
                       'and RFC 4647 Matching of Language Tags',
    where: 'IETF',
    url: 'https://www.rfc-editor.org/info/bcp47',
    coverage: 'partial: every tag is canonicalised and checked for being ' +
              'well-formed by Intl (RFC 5646), and a reader\'s list is ' +
              'matched against the catalogs by RFC 4647 section 3.4 lookup ' +
              'with the script made explicit (likely subtags), so zh-HK ' +
              'never falls to Simplified Chinese. NOT the extended filtering ' +
              'of section 3.3.2, and no extension or private-use subtag ' +
              'chooses a catalog. Refusals and error text are English in ' +
              'every locale, by design.' },
  { id: 'rfc6238', name: 'RFC 6238 — TOTP: Time-Based One-Time Password ' +
                         'Algorithm',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc6238',
    coverage: 'full, verifier side, as a SECOND FACTOR ONLY: section 4\'s ' +
              'time step over RFC 4226, all three digests, a settable step ' +
              'and digit count, a symmetric skew window (section 5.2 ' +
              'recommends at most one step, which is the default), and ' +
              'section 5.2\'s requirement that a code be accepted ONCE — the ' +
              'accepted step is stored on the enrolment and anything at or ' +
              'below it is refused by name. **CODES ARE CHECKED FOR REAL IN ' +
              'BOTH MODES**, which is the one place besides SPNEGO where ' +
              'this service verifies an end user\'s credential: a verifier ' +
              'that ' +
              'accepted any six digits would not be a permissive RFC 6238, ' +
              'it would be a broken one. Enrolment is the Key Uri Format ' +
              '(otpauth://, Google\'s convention rather than any RFC) drawn ' +
              'as a QR code and as a transcribable base32 secret. NOT ' +
              'covered: it can never be a PRIMARY credential — this service ' +
              'holds the same shared secret the app does, which is fine for ' +
              'proving possession of the app and is not something to hang an ' +
              'account on; and there is no resynchronisation protocol, ' +
              'because the window is the whole of what this offers for a ' +
              'drifting clock.' },
  { id: 'oidc-ida-claims',
    name: 'OpenID Connect for Identity Assurance Claims Registration 1.0',
    where: 'OpenID Foundation',
    url: 'https://openid.net/specs/openid-connect-4-ida-claims-1_0.html',
    coverage: 'full (#128, 2026-09-23): every section 4.1 claim is a row of ' +
              'the claim catalogue, answered from the directory through the ' +
              'claims request, the claim sets and credentials, and listed in ' +
              'claims_supported — place_of_birth {country (ISO 3166-1 ' +
              'Alpha-3), region, locality}, nationalities (ICAO Doc 9303 ' +
              'three-letter codes, every citizenship the entry holds), ' +
              'birth_family_name, birth_given_name, birth_middle_name, ' +
              'salutation, title (the HONORIFIC — the job title is ' +
              'job_title), msisdn (E.164 digits) and also_known_as; section ' +
              '4.2\'s address.country_code beside country. The attributes ' +
              'behind them are SCHAC\'s (schacPersonalTitle, ' +
              'schacCountryOfCitizenship) and this service\'s own, carried ' +
              'by SCIM (name.honorificPrefix and this service\'s extension), ' +
              'mapped from a federation partner\'s claims, and drawn on the ' +
              'portal account page. Development invents values; product ' +
              'releases what the entry holds.' },
  { id: 'oidc-ida', name: 'OpenID Connect for Identity Assurance 1.0',
    where: 'OpenID Foundation',
    url: 'https://openid.net/specs/openid-connect-4-identity-assurance-1_0.html',
    coverage: 'partial (#127, 2026-09-23): verified_claims in the ID Token ' +
              'and at UserInfo through the claims request, answered from ' +
              'the verifications recorded on the person\'s entry — by an ' +
              'administrator (console and /admin-api), and automatically by ' +
              'a wallet sign-in (electronic_record, vcrypt) and a client ' +
              'certificate sign-in (electronic_signature). All four evidence ' +
              'types, with the schema\'s document, check-method and ' +
              'electronic-record vocabularies. Section 6\'s request rules ' +
              'are enforced: verification and a non-empty claims required, ' +
              'purpose 3 to 300 characters, value/values and time.max_age ' +
              'on the verification and every requested evidence element ' +
              'filter, an unsatisfied element is omitted, and only the ' +
              'members asked for are returned. A claim is released as ' +
              'verified only while the entry still holds the value that was ' +
              'verified. Section 7\'s discovery members are published. ' +
              'MISSING: aggregated and distributed verified claims (#147), ' +
              'attachments (attachments_supported is empty), and ' +
              'value/values on the claims inside verified_claims, which are ' +
              'reported and not enforced as on every other claim. ' +
              'Development answers a person with no record with an invented ' +
              'verification under urn:sts:demo; product releases recorded ' +
              'verifications only.' },
  { id: 'oidc', name: 'OpenID Connect Core 1.0',
    where: 'OpenID Foundation',
    url: 'https://openid.net/specs/openid-connect-core-1_0.html',
    coverage: 'partial: the three flows (code, implicit, hybrid) at an ' +
              'authorization endpoint that takes GET and POST; an ID Token ' +
              'with nonce, auth_time only when it is known, amr, acr, sid, ' +
              'and at_hash and c_hash hashed with the hash of the ID ' +
              'Token\'s own alg (SHA-384 for RS384 and so on; where the ' +
              'specification names none — EdDSA, ML-DSA, SLH-DSA, the ' +
              'composites — the hash of the same security level, documented ' +
              'in common/crypto.js). openid is required for any response ' +
              'returning an ID Token; prompt none, login, consent and ' +
              'select_account (none alone); id_token_hint verified and ' +
              'honoured; max_age, acr_values and an essential acr claims ' +
              'request as requirements (RFC 9470); nonce REQUIRED for the ' +
              'implicit flow in every mode; errors returned in the fragment ' +
              'for implicit and hybrid requests. Section 5.4\'s four scopes ' +
              '(profile, email, address, phone) at the UserInfo endpoint, ' +
              'which also takes the access token in a form body, and in the ' +
              'ID Token only for response_type id_token. Section 5.5\'s ' +
              'claims request with section 5.2 language tags; claims_locales ' +
              'selects a stored language of name, given_name, family_name, ' +
              'middle_name, nickname, address, profile and website (one ' +
              'language replaces the untagged claim, several also return ' +
              'claim#tag); ui_locales is honoured on the sign-in and ' +
              'consent screens. Section 8\'s ' +
              'pairwise subject identifiers with a validated ' +
              'sector_identifier_uri. Section 9\'s client authentication ' +
              'with token_endpoint_auth_signing_alg enforced; a code bound ' +
              'to its client and redirect_uri and exact redirect_uri ' +
              'matching for a registered client in every mode. Section ' +
              '10.2\'s encrypted ID Token. An ID Token whose client ' +
              'registered no id_token_signed_response_alg is signed ES384 ' +
              '(oauth2.idTokenSigningAlg, #3598), a deliberate departure ' +
              'from section 3.1.3.7\'s and Registration\'s RS256; setting ' +
              'it to RS256 restores the specification\'s default. Section ' +
              '11\'s offline_access: ' +
              'ignored without a code and without prompt=consent or a ' +
              'recorded consent, and a refresh token without it ends with ' +
              'the sign-on session. Section 12\'s refresh keeps auth_time, ' +
              'amr and acr. Section 6\'s request object is RFC 9101\'s row. ' +
              'Section 5.6.2\'s aggregated and distributed claims are the ' +
              'oidc-claims-aggregation row (#147). ' +
              'NOT covered: a Self-Issued OP (section 7, #129), ' +
              '`value`/`values` on a claims request other than acr, and a ' +
              'client in development mode that registered no redirect URI is ' +
              'not held to one.' },
  { id: 'oidc-session', name: 'OpenID Connect Session Management 1.0',
    where: 'OpenID Foundation',
    url: 'https://openid.net/specs/openid-connect-session-1_0.html',
    coverage: 'full, behind oauth2.sessionManagement, which is OFF by ' +
              'default (#121, 2026-09-23). On: discovery names ' +
              'check_session_iframe (section 3.3); every OpenID Connect ' +
              'authentication response to an http(s) redirect URI carries ' +
              'session_state — errors, prompt=none and JARM included — ' +
              'computed as section 3 gives it over the OP browser state, a ' +
              'random value minted with every session handle and written ' +
              'beside the response as the cookie sts_op_browser_state ' +
              '(readable by script; SameSite=None on an HTTPS port); and ' +
              '/oauth2/check_session is the section 3.2 OP iframe, whose ' +
              'script answers changed, unchanged or error to the origin ' +
              'that asked. The iframe may be framed only by the origins of ' +
              'the realm\'s registered redirect URIs — frame-ancestors ' +
              'narrowed, never dropped. Limits, stated rather than hidden: ' +
              'a browser blocking third-party cookies never sends the cookie ' +
              'to the iframe; a plain-HTTP port cannot set SameSite=None; a ' +
              'session that expires or that an administrator ends is not ' +
              'seen until the relying party asks again (Back-Channel ' +
              'Logout is what tells it); an unregistered development client ' +
              'cannot frame the iframe; and a native client (a private-use ' +
              'redirect URI) gets no session_state. NOT as a relying party ' +
              '(#167): polling a partner\'s check_session_iframe needs a ' +
              'script in the relying party\'s page, and Back-Channel Logout ' +
              'already tells a federation service provider what it would.' },
  { id: 'oidc-fclogout', name: 'OpenID Connect Front-Channel Logout 1.0',
    where: 'OpenID Foundation',
    url: 'https://openid.net/specs/openid-connect-frontchannel-1_0.html',
    coverage: 'full for the provider\'s side of a specification that is ' +
              'mostly the relying party\'s (#122, 2026-09-22). Discovery ' +
              'publishes section 3\'s frontchannel_logout_supported and ' +
              'frontchannel_logout_session_supported, and sid is in ' +
              'claims_supported. The two per-client registration members ' +
              'are stored, and section 2\'s rule that the URI\'s scheme, ' +
              'host and port be a registered redirect URI\'s is held at ' +
              'registration, on the console and at /admin-api, and again ' +
              'when a sign-out reads the stored value. The sign-out page ' +
              'loads each frontchannel_logout_uri in a hidden iframe, with ' +
              'iss and sid where the client asked for them — iss being the ' +
              'issuer that client\'s ID Token named, which for a client of ' +
              'a named authorization server or a realm is not the ' +
              'sign-out\'s own — under a frame-src naming exactly those ' +
              'origins. Section 4\'s return to post_logout_redirect_uri is ' +
              'a <meta> refresh after oauth2.frontchannelLogoutWaitS ' +
              'seconds, beside a link, because these pages run no script. ' +
              'Three sign-outs render it — /oauth2/logout, /logout and the ' +
              'OIDC half of a global logout — through one function, so they ' +
              'cannot notify different sets. Section 5 says the provider ' +
              'cannot tell whether a notification succeeded, so every URL ' +
              'is printed as a link beside its iframe rather than reported ' +
              'as sent. oauth2.frontchannelLogout turns all of it off, the ' +
              'advertisement included; the sid claim stays while ' +
              'back-channel logout, which needs it too, is on. As a RELYING ' +
              'PARTY (#167): /federation/frontchannel-logout/{id} requires ' +
              'iss and sid (session_required), frameable by the partner\'s ' +
              'origin only, no script.' },
  { id: 'oidc-bclogout', name: 'OpenID Connect Back-Channel Logout 1.0',
    where: 'OpenID Foundation',
    url: 'https://openid.net/specs/openid-connect-backchannel-1_0.html',
    coverage: 'full for the provider (2026-09-17): the two discovery ' +
              'members, the two per-client registration members (https, no ' +
              'fragment; http only for a confidential client and only ' +
              'where the outbound policy sends over http — ' +
              'federation.outboundAllowHttp, development mode — section ' +
              '2.2, #123; at registration, the console, /admin-api and ' +
              'again when read; backchannel_logout_session_required is ' +
              'stored and always met, since every token carries sid), the ' +
              'sid claim, section 2.7\'s revocation at sign-out in every ' +
              'mode of the refresh tokens issued on the session without ' +
              'offline_access (oauth2.revokeRefreshOnLogout, #123), and a ' +
              'Logout Token — typ logout+jwt, iss, aud, iat, exp two ' +
              'minutes on, jti, the events member, sub and sid, no nonce, ' +
              'signed like the client\'s ID Token (any algorithm of the ' +
              'table, post-quantum included) and never with none, and ' +
              'ENCRYPTED like it when the client registered ' +
              'id_token_encrypted_response_alg — POSTed form-encoded to ' +
              'every relying party on a session that ends by ANY sign-out ' +
              '(/oauth2/logout, /logout, wsignout1.0, SAML Single Logout, ' +
              'the console, /admin-api, an account disabled) or by EXPIRY ' +
              '(oauth2.backchannelLogoutOnExpiry). Each delivery is a row ' +
              'of a persisted, replicated store: sent once for the cluster ' +
              '(the session-end claim, and a claimed lease per attempt ' +
              'whose time fences a late writer), retried with backoff by ' +
              'any node across restarts (a timeout, a connection failure, ' +
              '5xx, 408 and 429; 200 and 204 success; 400 final, section ' +
              '2.8), taken over when the node sending it dies, and ' +
              'dead-lettered on a final failure — listed, paged and ' +
              'retried from /admin/logout and /admin-api/logout. Through ' +
              'the outbound policy (https with the certificate verified; a ' +
              'private address dialled and pinned in product when ' +
              'security.outboundAllowedHosts admits it, and a literal ' +
              'public IP or cloud metadata address refused); one audit row ' +
              'per outcome and a periodic summary line. Front-channel ' +
              'logout cannot follow an expiry: it needs the browser. ' +
              'oauth2.backchannelLogout turns the members, the claim ' +
              'contribution and the fan-out off together. And for the ' +
              'RELYING PARTY, as a federation service provider (#167): ' +
              '/federation/backchannel-logout/{id} runs section 2.6 whole ' +
              '— signature, iss, aud, iat, the events member, no nonce, ' +
              'sub or sid, and the jti once ever — ends the matched ' +
              'session by sid or by sub (section 2.7) and answers section ' +
              '2.8. An ENCRYPTED Logout Token (#168) is decrypted with the ' +
              'relationship\'s own key under the alg and enc it publishes, ' +
              'and what is inside must be the signed token.' },
  { id: 'oidc-discovery', name: 'OpenID Connect Discovery 1.0',
    where: 'OpenID Foundation',
    url: 'https://openid.net/specs/openid-connect-discovery-1_0.html',
    coverage: 'partial: the provider configuration document with every ' +
              'REQUIRED member of section 3, built by extending the RFC 8414 ' +
              'document so the two cannot disagree about the twenty members ' +
              'they share. Served at the well-known path, at the section 4 ' +
              'issuer-with-path form, and at the RFC 8414 inserted-path ' +
              'form. Since #118 it publishes subject_types_supported public ' +
              'and pairwise, all four prompt values, ' +
              'display_values_supported, ' +
              'claims_locales_supported, the address and phone scopes and ' +
              'every claim they name. WebFinger (section 2, #119) resolves ' +
              'an acct:, e-mail or host resource by the realm whose DNS ' +
              'domain it is and an https URL by its /realm/<id> path, never ' +
              'looking the person up; the inserted and appended discovery ' +
              'forms both read [realm/<id>][/<server>] and 404 anything ' +
              'else, so every document names an issuer something issues ' +
              'from. ' +
              'check_session_iframe is absent (#121).' },
  { id: 'oidc-registration',
    name: 'OpenID Connect Dynamic Client Registration 1.0',
    where: 'OpenID Foundation',
    url: 'https://openid.net/specs/openid-connect-registration-1_0.html',
    coverage: 'partial: /oauth2/register and RFC 7592 management accept and ' +
              'honour the OpenID Connect client metadata this service ' +
              'implements — subject_type and sector_identifier_uri (fetched ' +
              'and required to list every redirect_uri; section 5), ' +
              'token_endpoint_auth_signing_alg, ' +
              'id_token_signed_response_alg, ' +
              'id_token_encrypted_response_alg/enc, ' +
              'userinfo_signed_response_alg and its encryption members, the ' +
              'request object members, and the front- and back-channel ' +
              'logout members; and (#120) application_type (web, native) ' +
              'with its redirect URI rules, grant_types and response_types ' +
              'enforced, default_max_age and default_acr_values applied to a ' +
              'request that names neither, require_auth_time (auth_time is ' +
              'carried whenever known), jwks_uri fetched, and ' +
              'initiate_login_uri launched from the user portal with iss ' +
              'and login_hint (Core section 4); and (#1300) logo_uri, ' +
              'policy_uri and tos_uri kept and shown on the sign-in and ' +
              'consent screens, the logo loaded by the person\'s browser and ' +
              'never fetched by this service. Not covered: a language-tagged ' +
              'logo_uri, policy_uri or tos_uri (section 2.1) is kept as sent ' +
              'and not drawn. DEPARTS from section 2 on purpose: a client ' +
              'that omits id_token_signed_response_alg is signed ES384, not ' +
              'RS256, unless oauth2.idTokenSigningAlg is set back to RS256 ' +
              '(#3598); RS256 stays supported and listed.' },
  { id: 'oidc-logout', name: 'OpenID Connect RP-Initiated Logout 1.0',
    where: 'OpenID Foundation',
    url: 'https://openid.net/specs/openid-connect-rpinitiated-1_0.html',
    coverage: 'full (#124, which folded #115 in, 2026-09-23): ' +
              'end_session_endpoint answers GET and POST; the request is ' +
              'validated before the session ends; id_token_hint is verified ' +
              'as an ID Token this authorization server issued (expired ' +
              'ones accepted, as section 2 allows) and its audience is the ' +
              'client, a client_id it was not issued to being refused; the ' +
              'End-User is asked to confirm — a page with a real button and ' +
              'no script — unless the hint names this session and any ' +
              'logout_hint names them; post_logout_redirect_uri is followed ' +
              'only on an exact match with the client\'s registered list, ' +
              'in every mode (development still follows one for a client ' +
              'that registered none; product and OAuth 2.1 mode do not), and ' +
              'state is returned. ui_locales is accepted and every page is ' +
              'English, the only language this service has. Front-channel ' +
              'and back-channel logout are rows of their own. As a RELYING ' +
              'PARTY (#167): a sign-out at /logout offers the federation ' +
              'partner\'s end_session_endpoint with id_token_hint, ' +
              'client_id, post_logout_redirect_uri and state, and the return ' +
              'is matched at /federation/slo/{id}.' },
  { id: 'oid4vci', name: 'OpenID for Verifiable Credential Issuance 1.0',
    where: 'OpenID Foundation',
    url: 'https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html',
    coverage: 'partial but broad: issuer metadata, nonce, proof of ' +
              'possession, batch issuance, deferred issuance, Credential ' +
              'Offers (Appendix H.1/H.2/H.3), the pre-authorized code grant ' +
              'with tx_code, credential_identifiers, request and response ' +
              'encryption (section 10), and the Notification Endpoint ' +
              '(section 11). Key attestations (Appendix D) in a jwt ' +
              'proof\'s header and as the attestation proof type, ' +
              'verified against configured certificates; status lists for ' +
              'every credential; credentials signed with post-quantum ' +
              'algorithms. An mso_mdoc is issued ' +
              '(IdentityCredentialMdoc, #1862): COSE ES256 (-7) or ' +
              'ESP256 (-9), or where oid4vci.mdocSigningAlgorithm names ' +
              'one ML-DSA or a COSE composite (#2687), which ISO/IEC ' +
              '18013-5 does not list; the proof stays a jwt, ES256 or a ' +
              'post-quantum key. No wallet attestation (Appendix E).' },
  { id: 'oid4vp', name: 'OpenID for Verifiable Presentations 1.0',
    where: 'OpenID Foundation',
    url: 'https://openid.net/specs/openid-4-verifiable-presentations-1_0.html',
    coverage: 'partial: Authorization Requests by value and as a signed ' +
              'Request Object by reference, response_mode=direct_post, a ' +
              'DCQL query (credential_sets included), and full verification ' +
              'of what comes back in all four formats — a Key Binding JWT, ' +
              'a VP JWT with nonce, aud and iat, a VerifiablePresentation ' +
              'with a Data Integrity proof (B.1.3.2.5), and since #935 an ' +
              'ISO mdoc (B.2: the document signer chained to ' +
              'oid4vp.mdocTrustAnchors, the MSO, each element\'s digest, ' +
              'the device signature over the B.2.6.1 session transcript; ' +
              'deviceMac refused) — and each ' +
              'credential\'s status, which every presented credential must ' +
              'name (oid4vp.requireStatusReference, all by default; an ' +
              'ldp_vc query asks for credentialStatus and one that ' +
              'withholds it is refused). Since 2026-09-17 a presentation can ' +
              'SIGN SOMEBODY IN at /authn/wallet — through the Digital ' +
              'Credentials API (Appendix A: openid4vp-v1-signed, ' +
              'expected_origins, dc_api.jwt or dc_api, the origin: ' +
              'audience), same-device with the section 8.2 response_code, ' +
              'and by a plain QR code only where oid4vp.signInCrossDevice is ' +
              'on — but only a holder-bound credential this realm issued, ' +
              'in any of the four formats, and only as the directory entry ' +
              'it was issued for; anything else verifies and signs nobody ' +
              'in. No presentation_definition (DIF PE) — DCQL only; no ' +
              'unsigned or multi-signed DC API request; no mdoc through ' +
              'the DC API (Appendix A); an mso_mdoc signs somebody in ' +
              'only when this realm issued it (#1862); no ' +
              'wallet attestation; no transaction_data. SINCE #129 a signed ' +
              'request names its Client Identifier by the prefix ' +
              'oid4vp.clientIdPrefix chooses (section 5.9): pre-registered, ' +
              'decentralized_identifier (the realm\'s did:web, a DID URL ' +
              'kid), verifier_attestation (a Verifier Attestation JWT in the ' +
              '`jwt` header, configured or self-attested), or ' +
              'openid_federation (the realm\'s Entity Configuration), and ' +
              'since #230 x509_san_dns and x509_hash (section 5.9.3: the ' +
              'Verifier\'s own certificate from the realm\'s JOSE Issuing ' +
              'CA in x5c, a dNSName that is the Response URI\'s host, or ' +
              'the leaf\'s SHA-256), chosen per realm or per request; an ' +
              'unsigned one uses redirect_uri. The origin prefix is not ' +
              'offered (it is the Digital Credentials API\'s own, set by ' +
              'the browser).' },
  { id: 'siopv2', name: 'Self-Issued OpenID Provider v2',
    where: 'OpenID Foundation',
    url: 'https://openid.net/specs/openid-connect-self-issued-v2-1_0.html',
    coverage: 'partial (#129, 2026-09-23): the RELYING PARTY only — this ' +
              'service holds no wallet and is never the Self-Issued OP. ' +
              'Requests with response_type id_token or vp_token id_token ' +
              'and scope openid, by value or signed by reference, with the ' +
              'section 8 client_metadata (subject_syntax_types_supported: ' +
              'the JWK Thumbprint syntax, did:jwk, did:key, did:web) and ' +
              'the static siopv2: scheme; responses by direct_post or ' +
              'form_post. Section 11.1 validation: iss equals sub, a ' +
              'thumbprint subject against sub_jwk, a DID subject\'s kid ' +
              'among its authentication methods (did:web fetched only when ' +
              'enrolled), the signature, aud, nonce, exp and iat; a combined ' +
              'response must be signed by the presentation\'s holder. A ' +
              'verified token signs in only the person who ENROLLED its ' +
              'subject (/portal/self-issued, by proving the key; ' +
              '/admin/users by value), in both modes. MISSING: the ' +
              'fragment response mode (it would need a script on a page ' +
              'here; a Verifier chooses its response mode), dynamic ' +
              'discovery of a Self-Issued OP\'s metadata (the static ' +
              'configuration is assumed), and the Self-Issued OP role.' },
  { id: 'openid-federation', name: 'OpenID Federation 1.1',
    where: 'OpenID Foundation',
    url: 'https://openid.net/specs/openid-federation-1_1.html',
    coverage: 'full for the protocol-independent core (#132, #133, ' +
              '2026-09-23), every role per realm: each realm\'s Entity ' +
              'Configuration signed with a Federation Entity Key of its own ' +
              '(rotated with overlap, retired keys kept for the Historical ' +
              'Keys endpoint with their revocation reasons); Subordinate ' +
              'Statements at the fetch endpoint with metadata, ' +
              'metadata_policy and constraints; the Subordinate Listing ' +
              'with all four filters; Trust Chain validation (10.2) and ' +
              'resolution by walking authority_hints to a configured Trust ' +
              'Anchor, bounded (18.1) and in process for this service\'s own ' +
              'realms; metadata policy with the seven operators, merging, ' +
              'critical operators and scope; the three constraints; Trust ' +
              'Marks issued, delegated, validated (7.3, 7.2.2), revoked, ' +
              'listed, handed out and their status answered; the resolve ' +
              'endpoint; the section 8.9 errors. By default the default ' +
              'realm is a Trust Anchor and every other realm its ' +
              'Subordinate. MISSING: client authentication at the federation ' +
              'endpoints (8.8 — "none", the default, is the only method); ' +
              'an unauthenticated resolve request answers only from what is ' +
              'already resolved (18.1\'s advice), so it never starts a walk; ' +
              'signed_jwks_uri is not published.' },
  { id: 'openid-federation-connect', name: 'OpenID Federation for OpenID ' +
                                           'Connect 1.1',
    where: 'OpenID Foundation',
    url: 'https://openid.net/specs/openid-federation-connect-1_1.html',
    coverage: 'partial (#132, #134, 2026-09-23): the openid_provider and ' +
              'oauth_authorization_server entity types in every realm\'s ' +
              'Entity Configuration, whose issuer is the realm\'s Entity ' +
              'Identifier, with client_registration_types_supported, ' +
              'federation_registration_endpoint and ' +
              'request_authentication_methods_supported; AUTOMATIC ' +
              'registration (12.1) at the authorization and PAR endpoints ' +
              '(request object or private_key_jwt, the trust_chain header ' +
              'honoured), EXPLICIT registration (12.2) with a signed ' +
              'explicit-registration-response+jwt, registrations ending ' +
              'with their chain (12.3); and this service as a federated RP — ' +
              'an oidc federation relationship with fedTrustAnchor ' +
              'discovers its OP through its chain and registers ' +
              'automatically, publishing openid_relying_party metadata. ' +
              'MISSING: the RP side registers only automatically (never ' +
              'explicitly) and sends no trust_chain header; OID4VP\'s ' +
              'trust of a credential issuer through the federation.' },
  { id: 'openid-federation-extended-listing',
    name: 'OpenID Federation Extended Subordinate Listing 1.0 (draft 03)',
    where: 'OpenID Foundation',
    url: 'https://openid.net/specs/openid-federation-extended-listing-1_0.html',
    coverage: 'full (#135, 2026-09-24), against the editors\' draft 03: ' +
              'federation_extended_list_endpoint on every superior; every ' +
              'list parameter, trust_mark_type repeatable (any of them); ' +
              'from and limit with an opaque pointer MACed per realm and ' +
              'endpoint, an unknown one page_not_found, the page capped at ' +
              'oidfed.listPageMax; updated_after, updated_before and ' +
              'audit_timestamps from each subordinate\'s history; claims — ' +
              'subordinate_statement, trust_marks and any top-level claim of ' +
              'the Subordinate Statement. With no claims an entry is its id ' +
              'alone: a statement is a signature, and the endpoint is ' +
              'anonymous. A suspended subordinate is not listed. MISSING: ' +
              'client authentication (as at the list endpoint, 8.8).' },
  { id: 'openid-federation-entity-collection',
    name: 'OpenID Federation Entity Collection Endpoint 1.0 (draft 01)',
    where: 'OpenID Foundation',
    url: 'https://openid.github.io/federation-entity-collection/main.html',
    coverage: 'partial (#136, 2026-09-24), against the editors\' draft 01: ' +
              'federation_collection_endpoint on every superior, GET and ' +
              'POST; every entity beneath the realm whose Trust Chain to it ' +
              'validates, with its resolved entity types, ui_infos (5.2.2\'s ' +
              'informational claims per type, language-tagged forms, ' +
              'client_name and resource_name as display names) and verified ' +
              'Trust Marks; entity_type (any), trust_mark_type (all), query ' +
              '(identifier, names, descriptions, keywords), entity_claims ' +
              'and ui_claims (unsupported_claim otherwise), from and limit, ' +
              'last_updated. A crawl — the oidfed.collection-crawl job ' +
              'where global.publicBaseUrl pins the identifier, or Crawl ' +
              'now — walks ' +
              'down through Intermediates outside this service, bounded; ' +
              'without one only what the service holds in process is ' +
              'collected. MISSING: a trust_anchor other than the realm ' +
              'itself (invalid_trust_anchor, by rcbj\'s decision: the ' +
              'collection is of the realm\'s own subtree); client ' +
              'authentication.' },
  { id: 'openid-federation-subordinate-events',
    name: 'OpenID Federation Subordinate Events Endpoint 1.0 (draft 01)',
    where: 'OpenID Foundation',
    url: 'https://openid.net/specs/openid-federation-subordinate-events-1_0.html',
    coverage: 'full (#137, 2026-09-24), against the editors\' draft 01: ' +
              'federation_subordinate_events_endpoint while the realm has or ' +
              'had a subordinate; a signed entity-events-statement+jwt of ' +
              'the subordinate\'s federation_registration_events — ' +
              'registration, metadata_update, metadata_policy_update, ' +
              'jwks_update, suspension and revocation (a registration ' +
              'recorded alone), with this service\'s own reinstatement, ' +
              'constraints_update, trust_mark_issuance and ' +
              'trust_mark_revocation, and event_description and ' +
              'information_uri where an administrator gave them. The ' +
              'history is kept for good and outlives the subordinate; a ' +
              'realm of this service is registered, rekeyed and revoked by ' +
              'its own creation, key rotation and deletion. Subordinates ' +
              'may be suspended and reinstated. MISSING: client ' +
              'authentication (the POST form).' },
  { id: 'sd-jwt', name: 'RFC 9901 — Selective Disclosure for JWTs (SD-JWT)',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc9901',
    coverage: 'full for issuance and verification: _sd digests with a decoy, ' +
              'salted Disclosures, the Combined Serialization, and a Key ' +
              'Binding JWT checked including sd_hash over the exact bytes ' +
              'presented.' },
  { id: 'sd-jwt-vc', name: 'SD-JWT-based Verifiable Credentials ' +
                           '(draft-ietf-oauth-sd-jwt-vc)',
    where: 'IETF',
    url: 'https://datatracker.ietf.org/doc/draft-ietf-oauth-sd-jwt-vc/',
    coverage: 'partial: vct, cnf holder binding, and the ' +
              '/.well-known/jwt-vc-issuer key resolution document. Naming ' +
              'the issuer by DID is an EXTENSION — this document defines no ' +
              'DID-based issuer signature mechanism.' },
  { id: 'vcdm', name: 'W3C Verifiable Credentials Data Model 1.1 and 2.0',
    where: 'W3C', url: 'https://www.w3.org/TR/vc-data-model-2.0/',
    coverage: 'partial: the VC-JWT encoding of VCDM 1.1 (jwt_vc_json) and ' +
              'VCDM 2.0 credentials with an embedded proof (ldp_vc); and, ' +
              'at the W3C VC API (#194), every MUST of the data ' +
              'model checked on a credential or presentation somebody else ' +
              'wrote, JSON-LD safe mode over the vendored contexts, and ' +
              'enveloped credentials and presentations — held to the W3C ' +
              'VC Data Model 2.0 test suite.' },
  { id: 'di-jcs', name: 'W3C Data Integrity — ecdsa-jcs-2019, ' +
                        'eddsa-jcs-2022, mldsa44-jcs-2024 and ' +
                        'slhdsa128-jcs-2024',
    where: 'W3C', url: 'https://www.w3.org/TR/vc-di-ecdsa/',
    coverage: 'partial: verification (and signing, for tests) of a ' +
              'holder\'s proof on a VerifiablePresentation — P-256 and ' +
              'P-384, Ed25519, and ML-DSA-44 and SLH-DSA-SHA2-128s from the ' +
              'Quantum-Resistant Cryptosuites draft — with did:jwk and ' +
              'did:key verification methods; and signing and verification ' +
              'of a GNAP zcap token\'s delegation proof in Ed25519, ML-DSA-44 ' +
              'or SLH-DSA-SHA2-128s against a Multikey controller document. ' +
              'At the W3C VC API the two EC and EdDSA JCS suites ' +
              'also secure and verify credentials, with proof sets and ' +
              'proof chains (#195, #196). The RDFC suites are di-rdfc.' },
  { id: 'di-rdfc', name: 'W3C Data Integrity — eddsa-rdfc-2022 and ' +
                         'ecdsa-rdfc-2019',
    where: 'W3C', url: 'https://www.w3.org/TR/vc-di-eddsa/',
    coverage: 'full for issuing and verifying at the W3C VC API ' +
              '(#195, #196): Ed25519, P-256 and P-384, RDFC-1.0 over the ' +
              'vendored contexts in safe mode with a null base, proof sets ' +
              'and chains, VC 1.1 and 2.0 — held to the W3C EdDSA and ECDSA ' +
              'test suites. A context this service does not ship is refused, ' +
              'never fetched.' },
  { id: 'di-ecdsa-sd', name: 'W3C Data Integrity — ecdsa-sd-2023',
    where: 'W3C', url: 'https://www.w3.org/TR/vc-di-ecdsa/',
    coverage: 'full for P-256, the curve section 3.5.8 fixes a derived ' +
              'proof to: base proofs with mandatory pointers, derived ' +
              'proofs from any selective pointers, and their verification ' +
              '(#196) — a derived proof from the specification\'s own base ' +
              'proof is byte-for-byte its test vector, and one derived by ' +
              'Digital Bazaar\'s library verifies here and vice versa.' },
  { id: 'vc-jose-cose', name: 'W3C Securing Verifiable Credentials using ' +
                              'JOSE and COSE',
    where: 'W3C', url: 'https://www.w3.org/TR/vc-jose-cose/',
    coverage: 'partial: vc+jwt, vc+sd-jwt and vc+cose and their vp forms, ' +
              'secured and verified at the W3C VC API (#198), ' +
              'SD-JWT disclosures processed as RFC 9901 section 7.1 says; ' +
              'keys by a did:key or did:jwk kid or a caller-named public ' +
              'key, nothing fetched. The OID4VCI issuer does not issue these ' +
              'forms (jwt_vc_json is VCDM 1.1), and a Key Binding JWT on an ' +
              'SD-JWT presentation is reported, not checked.' },
  { id: 'vc-api', name: 'W3C Verifiable Credentials API (VCALM, the CCG ' +
                        'VC API)',
    where: 'W3C CCG', url: 'https://w3c.github.io/vcalm/',
    coverage: 'partial: the issuer (issue), holder (prove, derive), ' +
              'verifier (credentials and presentations) and status ' +
              'services, over this service\'s own cryptosuites, status ' +
              'lists and keys of the VC API\'s own, OFF until a realm turns ' +
              'it on (vcApi.enabled), behind an OAuth 2.0 access token ' +
              'carrying vc-api:issue or vc-api:verify in every mode, rate ' +
              'limited per client, an option it does not understand ' +
              'refused. Not built: zcap authorization, workflows and ' +
              'exchanges, challenges, credential and presentation storage ' +
              '(GET and DELETE of /credentials/{id}), VCALM\'s ' +
              'operation:path scopes, and issuer instances configured ' +
              'per realm (the instances are fixed, one per securing ' +
              'mechanism and curve).' },
  { id: 'token-status-list',
    name: 'Token Status List (draft-ietf-oauth-status-list-21)',
    where: 'IETF',
    url: 'https://datatracker.ietf.org/doc/draft-ietf-oauth-status-list/',
    coverage: 'partial: a list per realm, two bits per credential (VALID, ' +
              'INVALID, SUSPENDED), served as a Status List Token in JWT and ' +
              'CWT form by Accept, with ttl and exp, an aggregation ' +
              'endpoint, and the status claim in every SD-JWT VC and ' +
              'jwt_vc_json credential; the Verifier resolves a trusted ' +
              'foreign issuer\'s list and refuses when no statement can be ' +
              'made. And a second list per realm for ACCESS TOKENS (#432): ' +
              'one bit per token, every OAuth RFC 9068 access token and ' +
              'every GNAP jwt-signed and jwt-encrypted token carrying its ' +
              'status claim, advertised as status_list_aggregation_endpoint ' +
              '(section 9.1) in the authorization server metadata. No ' +
              'historical resolution (501), no redirects followed. An ' +
              'issued mdoc names a CWT at /oid4vci/status-lists/mdoc, ' +
              'signed by the document signer with x5chain (#1862), and in ' +
              'the MSO\'s algorithm at ?alg= for a post-quantum MSO ' +
              '(#2687). The ' +
              'Verifier resolves a presented mdoc\'s CWT against ' +
              'oid4vp.mdocTrustAnchors and this realm\'s IACA once one ' +
              'has been minted (#935).' },
  { id: 'etsi-ts-119-602',
    name: 'ETSI TS 119 602 V1.1.1, Lists of trusted entities (LoTE)',
    where: 'ETSI',
    url: 'https://www.etsi.org/deliver/etsi_ts/119600_119699/119602/',
    coverage: 'partial: one scheme-explicit list per realm at ' +
              '/oid4vci/trusted-list, in the JSON binding, signed as a ' +
              'compact JWS with the signer\'s chain in x5c (ES256 where ' +
              'that key is certified, else RS256): this credential issuer ' +
              'as its one trusted entity, an issuance and a revocation ' +
              'service each naming the service Root, a self pointer, ' +
              'DistributionPoints, a sequence number that grows with each ' +
              'issue and NextUpdate. The scheme\'s URIs are under the ' +
              'list\'s own URL, since none of Annexes D to H is a ' +
              'credential issuer list. No postal address, no history, no ' +
              'lists of other parties.' },
  { id: 'bitstring-status-list', name: 'W3C Bitstring Status List v1.0',
    where: 'W3C', url: 'https://www.w3.org/TR/vc-bitstring-status-list/',
    coverage: 'partial: revocation and suspension lists per realm, served ' +
              'as a BitstringStatusListCredential secured as a JWT or, by ' +
              'Accept, as JSON-LD with an eddsa-rdfc-2022 proof (#197), and ' +
              'a BitstringStatusListEntry for each purpose in every ' +
              'jwt_vc_json and ldp_vc credential; the Verifier reads them. ' +
              'statusSize 1 only; no statusMessage.' },
  { id: 'dc-api', name: 'W3C Digital Credentials API',
    where: 'W3C', url: 'https://www.w3.org/TR/digital-credentials/',
    coverage: 'partial: the wallet sign-in\'s wait page calls ' +
              'navigator.credentials.get({ digital }) with one signed ' +
              'OpenID4VP request and sends the answer to ' +
              '/authn-api/wallet/{state}/dc-api; nothing else here uses it.' },
  { id: 'di-bbs', name: 'W3C Data Integrity — bbs-2023 cryptosuite',
    where: 'W3C', url: 'https://www.w3.org/TR/vc-di-bbs/',
    coverage: 'full for base proofs and derived proofs over BLS12-381, ' +
              'including the mandatory pointers and the unlinkable selective ' +
              'disclosure a derived proof provides.' },
  { id: 'rdf-c14n', name: 'RDF Dataset Canonicalization (URDNA2015) and ' +
                          'JSON-LD 1.1',
    where: 'W3C', url: 'https://www.w3.org/TR/rdf-canon/',
    coverage: 'full for what Data Integrity needs. JSON-LD contexts are ' +
              'VENDORED, never fetched: canonicalization that depended on a ' +
              'network fetch would be neither reproducible nor safe.' },
  { id: 'did-core', name: 'W3C DID Core 1.0 (did:web, did:key, did:jwk)',
    where: 'W3C', url: 'https://www.w3.org/TR/did-1.0/',
    coverage: 'partial: this service PUBLISHES a did:web document with two ' +
              'verification methods, a did:web per application, and a ' +
              'did:web per person at a random address with every version ' +
              'of its keys kept (#1291); it resolves and dereferences ' +
              '(section 7) did:key, did:jwk and its own did:web in both JSON ' +
              'representations at the W3C VC API (#199), held to the W3C DID ' +
              'test suite, and answers the versionId and versionTime DID ' +
              'parameters, with didDocumentMetadata (created, updated, ' +
              'versionId, nextVersionId, deactivated), for a person\'s ' +
              'published DID. No other did:web is fetched; no other DID ' +
              'parameter (service, relativeRef, hl) is supported.' },
  { id: 'did-config', name: 'DIF Well Known DID Configuration',
    where: 'DIF',
    url: 'https://identity.foundation/well-known-did-configuration/resources/did-configuration/',
    coverage: 'full in the JWT form: a Domain Linkage Credential proving ' +
              'this origin and this DID are the same entity. The Linked Data ' +
              'Proof form is not served.' },
  // ===== ACME specs (acme/) =====
  { id: 'rfc8555', name: 'Automatic Certificate Management Environment ' +
                         '(ACME, RFC 8555)',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc8555',
    coverage: 'partial: the directory, Replay-Nonce, the flattened JWS ' +
              'request with jwk or kid, accounts (create, find by key, ' +
              'update, deactivate, orders list), External Account Binding ' +
              '(REQUIRED here), key roll-over, orders, authorizations, ' +
              'finalize, certificate download as ' +
              'application/pem-certificate-chain, and revocation by the ' +
              'account or by the certificate key. Missing on purpose: the ' +
              'http-01, dns-01 and tls-alpn-01 challenges (section 8) — no ' +
              'challenge dials out; an identifier is authorized by the ' +
              'directory entry the account is bound to, with one ' +
              'sts-entry-binding-01 challenge already valid — and ' +
              'notBefore/notAfter in an order, terms of service, ' +
              'certificate alternate chains and pre-authorization ' +
              '(newAuthz).' },
  { id: 'rfc9773', name: 'ACME Renewal Information (ARI, RFC 9773)',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc9773',
    coverage: 'full: renewalInfo in the directory, the certificate ' +
              'identifier, a suggested window (the last third of the ' +
              'validity, or in the past for a revoked certificate) with ' +
              'Retry-After, and the replaces member of newOrder with ' +
              'alreadyReplaced.' },
  { id: 'rfc8738', name: 'ACME IP Identifier Validation Extension (RFC 8738)',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc8738',
    coverage: 'partial: the ip identifier type and the iPAddress ' +
              'subjectAltName. The tls-alpn-01 and http-01 validation of an ' +
              'address is not performed; an address is authorized when it is ' +
              'registered on the entry.' },
  { id: 'rfc8823', name: 'Extensions to ACME for End-User S/MIME ' +
                         'Certificates (RFC 8823)',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc8823',
    coverage: 'partial: the email identifier type and the email profile. The ' +
              'email-reply-00 challenge is not performed (nothing is sent to ' +
              'the address); the address is authorized when it is the ' +
              'person\'s own mail attribute.' },
  { id: 'acme-profiles', name: 'ACME Profiles (draft-ietf-acme-profiles)',
    where: 'IETF (draft)',
    url: 'https://datatracker.ietf.org/doc/draft-ietf-acme-profiles/',
    coverage: 'full: meta.profiles in the directory (the allowed ones of ' +
              'the nine /admin/pki leaf profiles, with a description), the ' +
              'profile member of newOrder and of the order, and ' +
              'invalidProfile for one this server does not issue.' },
  { id: 'acme-device-attest', name: 'ACME Device Attestation Extension ' +
                                    '(draft-ietf-acme-device-attest)',
    where: 'IETF (draft)',
    url: 'https://datatracker.ietf.org/doc/draft-ietf-acme-device-attest/',
    coverage: 'minimal: only the permanent-identifier identifier type, which ' +
              'here names the account\'s own directory entry and becomes its ' +
              'urn:sts: subjectAltName. The device-attest-01 challenge and ' +
              'the WebAuthn attestation statement are not implemented.' },
  // ===== EST specs (est/) =====
  { id: 'lamps-csr-attestation', name: 'Use of Remote Attestation with ' +
      'Certification Signing Requests (draft-ietf-lamps-csr-attestation-33)',
    where: 'IETF (draft)',
    url: 'https://datatracker.ietf.org/doc/draft-ietf-lamps-csr-attestation/',
    coverage: 'partial: the id-aa-attestation attribute of a PKCS#10 ' +
              'request (at most one, exactly one AttestationBundle, the ' +
              'certificate and other choices only), over EST, SCEP and ' +
              'ACME. Two statement types are verified: the TCG\'s ' +
              'tcg-attest-tpm-certify in revision 20\'s appendix A.2.3 ' +
              'syntax, for the device profile (#257), and a YubiKey PIV ' +
              'attestation for every profile (#1955), under ' +
              '1.3.6.1.4.1.41482.3.2 with the slot certificate as stmt ' +
              'and the f9 certificate in certs, a type this service ' +
              'chose because the draft defines none. The CRMF extension ' +
              'is not read (no CMP here), and other statement types are ' +
              'recorded, not verified. Freshness (section 6.2) through ' +
              'draft-ietf-lamps-attestation-freshness over EST, for TPM ' +
              'statements only: a PIV attestation carries no nonce.' },
  // ===== YubiKey PIV and FIPS 201 (#1955 P2, common/piv_attestation.ts) =====
  { id: 'yubico-piv-attestation', name: 'YubiKey PIV Attestation (Yubico)',
    where: 'Yubico',
    url: 'https://developers.yubico.com/PIV/Introduction/' +
         'PIV_attestation.html',
    coverage: 'partial: the slot attestation certificate is verified ' +
              'through the f9 attestation certificate to Yubico\'s PIV ' +
              'roots (Serial 263751, and Attestation Root 1 with its PIV ' +
              'intermediates for firmware 5.7.4 and later, shipped and ' +
              'pinned) or a realm\'s own; its key held to the request\'s; ' +
              'the firmware, serial, PIN and touch policy and form factor ' +
              'extensions read, the policies held to the realm\'s. The ' +
              'card itself is never managed: no PIN, PUK or slot write.' },
  { id: 'fips201', name: 'Personal Identity Verification (PIV) of Federal ' +
      'Employees and Contractors (FIPS 201-3) and SP 800-73-4',
    where: 'NIST',
    url: 'https://csrc.nist.gov/pubs/fips/201-3/final',
    coverage: 'partial: the four key slots as certificate profiles (PIV ' +
              'Authentication 9a, Digital Signature 9c, Key Management ' +
              '9d, Card Authentication 9e, which signs nobody in by ' +
              'default); an outside PIV or CAC card mapped by the card ' +
              'UUID in its urn:uuid subjectAltName when it asserts a PIV ' +
              'Authentication policy (off by default); section 6.2.3.1\'s ' +
              'PKI-AUTH as certificate sign-in profiles (#2012): the ' +
              'issuers, keyUsage, extendedKeyUsage and the policies RFC ' +
              '5280 policy processing carries through the path, mappings ' +
              'included, and a binding to one account by issuer and ' +
              'serial, issuer and SKI, the key, the certificate or the card ' +
              'UUID, with a verified revocation status where the realm ' +
              'requires one, on a listener of its own if wanted. No FASC-N, ' +
              'CHUID, card management or biometrics.' },
  { id: 'lamps-attestation-freshness', name: 'Requesting a Freshness Nonce ' +
      'for Attestation Evidence in Certificate Signing Requests ' +
      '(draft-ietf-lamps-attestation-freshness-08)',
    where: 'IETF (draft)',
    url: 'https://datatracker.ietf.org/doc/' +
         'draft-ietf-lamps-attestation-freshness/',
    coverage: 'partial: EST over HTTPS (section 5.1) — /nonce by GET and ' +
              'by POST with application/est-attestation-freshness+json, ' +
              'len honoured within 8..64 (raised to 16 octets), expiry, ' +
              'the empty nonce where no proof is needed, 400 and 503, ' +
              'authenticated, and bound to the CSR by a cookie and the ' +
              'principal. The nonce is TPM2_Certify\'s qualifyingData, ' +
              'checked as the TPMS_ATTEST extraData and spent once. ' +
              'Missing: no reqTypeInfo type is defined (503), and CMP ' +
              '(section 4), EST over CoAP (5.2) and CMC (6), which this ' +
              'service does not speak.' },
  { id: 'rfc7030', name: 'Enrollment over Secure Transport (RFC 7030)',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc7030',
    coverage: 'partial: /cacerts, /simpleenroll, /simplereenroll, ' +
              '/serverkeygen and /csrattrs, at the unlabelled path and under ' +
              'a label per certificate profile, authenticated by HTTP Basic ' +
              'or a TLS client certificate this realm issued. Missing: Full ' +
              'CMC (section 4.3, answers 501), tls-unique channel binding ' +
              '(section 3.5; TLS 1.3 has no tls-unique), an encrypted ' +
              'server-generated private key (section 4.4.1.2, refused 501) ' +
              'and the 202 Retry-After deferral (section 4.2.3).' },
  { id: 'rfc8951', name: 'Clarification of Enrollment over Secure ' +
                         'Transport (RFC 8951)',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc8951',
    coverage: 'full for what it clarifies: every body is base64 with ' +
              'Content-Transfer-Encoding: base64 on each response and each ' +
              'multipart part, whitespace in a request body is tolerated and ' +
              'any other non-alphabet byte is refused.' },
  { id: 'rfc5967', name: 'The application/pkcs10 Media Type (RFC 5967)',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc5967',
    coverage: 'full: an EST enrollment body must be sent as ' +
              'application/pkcs10 and anything else is refused 415. The ' +
              'PKCS#10 request inside it is verified, proof of possession ' +
              'included, by common/cert_enrollment.ts.' },
  // ===== SCEP specs (scep/) =====
  { id: 'rfc8894', name: 'Simple Certificate Enrolment Protocol (RFC 8894)',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc8894',
    coverage: 'partial: GetCACaps, GetCACert (the RA certificate and the ' +
              'SCEP Issuing CA chain) and PKIOperation over POST and GET, ' +
              'with PKCSReq authorized by a single-use challenge password, ' +
              'RenewalReq signed by a certificate this realm issued, ' +
              'CertPoll, GetCert and GetCRL; CMS SignedData and ' +
              'EnvelopedData (RFC 5652) with SHA-256/384/512, AES-CBC and ' +
              'RSA key transport (PKCS#1 v1.5 and OAEP). Missing: ' +
              'GetNextCACert (501), PENDING (nothing is approved by hand), ' +
              'a non-RSA requester key (the reply is RSA-encrypted to it), ' +
              'SHA-1/MD5 and DES/3DES (refused badAlg).' },
  // THE MAIL CHANNEL (#63, 2026-09-22). This service SENDS mail and receives
  // none, so each of these is the sending half.
  { id: 'rfc5321', name: 'Simple Mail Transfer Protocol (RFC 5321)',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc5321',
    coverage: 'partial: the client half, to one configured relay (through ' +
              'nodemailer) — EHLO, MAIL FROM, RCPT TO, DATA; a 4xx reply is ' +
              'retried with backoff and a 5xx is a dead letter. Missing: ' +
              'everything a server does, and MX delivery — this service ' +
              'hands every message to the relay it was given.' },
  { id: 'rfc3207', name: 'SMTP Service Extension for Secure SMTP over TLS ' +
                         '(RFC 3207)',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc3207',
    coverage: 'full for a client: STARTTLS is REQUIRED (a relay that does ' +
              'not offer it is refused), the relay\'s certificate is ' +
              'verified against its name and a configured trust anchor, TLS ' +
              '1.2 at the least. There is no cleartext mode.' },
  { id: 'rfc8314', name: 'Cleartext Considered Obsolete: Use of TLS for Email ' +
                         'Submission and Access (RFC 8314)',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc8314',
    coverage: 'full for submission: implicit TLS on 465 is offered beside ' +
              'STARTTLS on 587, and cleartext is not offered at all.' },
  { id: 'rfc4954', name: 'SMTP Service Extension for Authentication ' +
                         '(RFC 4954)',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc4954',
    coverage: 'partial: PLAIN and LOGIN after TLS, and XOAUTH2 (a Google ' +
              'and Microsoft mechanism, not an RFC one), with the secret ' +
              'read from a secret store. Missing: CRAM-MD5 and SCRAM.' },
  { id: 'rfc5322', name: 'Internet Message Format (RFC 5322)',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc5322',
    coverage: 'full for what this service writes: From, To, Subject, Date, ' +
              'Message-ID and a multipart/alternative text and HTML body ' +
              '(MIME, RFC 2045–2049), with Auto-Submitted: auto-generated ' +
              '(RFC 3834). A value in a header cannot carry a line break.' },
  { id: 'rfc6376', name: 'DomainKeys Identified Mail (DKIM) Signatures ' +
                         '(RFC 6376)',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc6376',
    coverage: 'partial: signing, relaxed/relaxed, rsa-sha256 with a key of ' +
              'at least 2048 bits (RFC 8301), in common/crypto.js, on what ' +
              'the SMTP transport sends when a domain is configured. ' +
              'Missing: simple canonicalization, l= and verification of ' +
              'mail anybody else sent — this service receives none. DKIM ' +
              'has no post-quantum algorithm registered.' },
  // #1955 P6: OpenPGP, PGP/MIME, S/MIME and the Web Key Directory.
  { id: 'rfc9580', name: 'OpenPGP (RFC 9580)',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc9580',
    coverage: 'partial: reading a transferable public key, v6 and (RFC ' +
              '4880) v4, verifying a cleartext signature by a signing key ' +
              'of it, and encrypting a message to its encryption key. ' +
              'Classical algorithms go through openpgp.js. RFC 9980 ' +
              'composites and standalone SLH-DSA (algorithm ids 32, 33 and ' +
              '34) are read here (see rfc9980). Ed25519, Ed448, ECDSA and ' +
              'ECDH on the NIST curves, X25519, X448 and RSA of ' +
              'openpgp.minRsaBits are accepted; DSA, ElGamal and Brainpool ' +
              'are refused. Missing: signing, decryption, a keyring, a ' +
              'keyserver.' },
  // #2272: the v4 keys the OpenPGP engine reads beside RFC 9580's v6.
  { id: 'rfc4880', name: 'OpenPGP Message Format (RFC 4880)',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc4880',
    coverage: 'partial, for v4 keys (RFC 9580 obsoletes it, and a v6 key ' +
              'follows rfc9580): a transferable public key read with its ' +
              'self-signatures, a cleartext signature by its signing key ' +
              'verified, and a message encrypted to its encryption key, ' +
              'through openpgp.js. Signing keys may be EdDSA on Ed25519, ' +
              'ECDSA on P-256, P-384 and P-521, or RSA of ' +
              'openpgp.minRsaBits; encryption keys ECDH on Curve25519 and ' +
              'the NIST curves, or RSA. DSA, ElGamal and Brainpool are ' +
              'refused. Missing: signing, decryption, a keyring, a ' +
              'keyserver.' },
  // #2275: standalone SLH-DSA (algorithms 32, 33 and 34) since #2220.
  { id: 'rfc9980', name: 'Post-Quantum Cryptography in OpenPGP (RFC 9980)',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc9980',
    coverage: 'partial: ML-DSA-65+Ed25519 and ML-DSA-87+Ed448 signatures, ' +
              'standalone SLH-DSA-SHAKE-128s, SLH-DSA-SHAKE-128f and ' +
              'SLH-DSA-SHAKE-256s (algorithm ids 32, 33 and 34, RFC 9980 ' +
              'section 7, v6 only), and ML-KEM-768+X25519 and ' +
              'ML-KEM-1024+X448 encryption, at registration and when a ' +
              'stored key is used. A composite and an SLH-DSA key count as ' +
              'post-quantum. openpgp.pqcOnly narrows registration only. ' +
              'Both halves of a composite signature are verified, and an ' +
              'SLH-DSA signature is verified over a digest of at least 256 ' +
              'bits (SHA-1 and SHA2-224 refused), by ' +
              'common/crypto_impl/openpgp_pqc.js through node\'s OpenSSL. A ' +
              'v4 SLH-DSA key is refused. A runtime without SLH-DSA leaves ' +
              'the key unchecked and not accepted. Missing: this service ' +
              'does not generate an RFC 9980 key and does not sign OpenPGP ' +
              'messages. openpgp.js does not parse these keys.' },
  { id: 'rfc3156', name: 'MIME Security with OpenPGP (RFC 3156)',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc3156',
    coverage: 'partial: multipart/encrypted with an application/' +
              'pgp-encrypted version part and the armored message, the ' +
              'real headers protected inside. Missing: multipart/signed — ' +
              'this service signs mail with DKIM, not OpenPGP.' },
  { id: 'rfc8551', name: 'S/MIME 4.0 Message Specification (RFC 8551)',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc8551',
    coverage: 'partial: sending only. application/pkcs7-mime with smime-type ' +
              'authEnveloped-data, a CMS AuthEnvelopedData (RFC 5083) under ' +
              'AES-256-GCM (RFC 5084, id-aes256-GCM), by default ' +
              '(mail.smimeContentEncryption aes256-gcm): a 12-octet nonce ' +
              'and a 16-octet ICV, and no authenticated attributes. The ' +
              'content is sealed with node\'s aes-256-gcm, because pkijs has ' +
              'no AuthEnvelopedData. A classical certificate uses RSAES-OAEP ' +
              '(SHA-256) or ECDH with AES-256 key wrap. An ML-KEM ' +
              'certificate (RFC 9935) uses KEMRecipientInfo (RFC 9629). ' +
              'mail.smimeContentEncryption aes256-cbc still sends a CMS ' +
              'EnvelopedData under AES-256-CBC (RFC 3565), with no integrity ' +
              'protection. A runtime that cannot encapsulate does not send ' +
              'an ML-KEM recipient under a classical algorithm. Missing: ' +
              'signed-data, and decryption (this service never receives ' +
              'encrypted mail).' },
  // #2274: AuthEnvelopedData, the S/MIME content type since #2124.
  { id: 'rfc5083', name: 'Cryptographic Message Syntax (CMS) ' +
                         'Authenticated-Enveloped-Data Content Type ' +
                         '(RFC 5083)',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc5083',
    coverage: 'partial, sending only: id-ct-authEnvelopedData as the S/MIME ' +
              'content (rfc8551), with AES-256-GCM content encryption ' +
              '(rfc5084), no authenticated attributes, and the content ' +
              'sealed with node\'s aes-256-gcm because pkijs has no ' +
              'AuthEnvelopedData. The recipient info is RSAES-OAEP ' +
              '(SHA-256), ECDH with AES-256 key wrap, or a KEMRecipientInfo ' +
              '(rfc9629). mail.smimeContentEncryption aes256-cbc sends ' +
              'EnvelopedData instead. Missing: receiving and decrypting ' +
              'AuthEnvelopedData, and authenticated attributes.' },
  // #2274: AES-GCM inside that AuthEnvelopedData.
  { id: 'rfc5084', name: 'Using AES-CCM and AES-GCM Authenticated ' +
                         'Encryption in the Cryptographic Message Syntax ' +
                         '(CMS) (RFC 5084)',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc5084',
    coverage: 'partial, sending only: id-aes256-GCM as the ' +
              'content-encryption algorithm of an AuthEnvelopedData ' +
              '(rfc5083), a 12-octet nonce and a 16-octet ICV, with empty ' +
              'additional authenticated data. Missing: AES-128-GCM, ' +
              'AES-192-GCM, AES-CCM, and decryption.' },
  // #2272: what an S/MIME message to an ML-KEM certificate is made of.
  { id: 'rfc9629', name: 'Using Key Encapsulation Mechanism (KEM) ' +
                         'Algorithms in the Cryptographic Message Syntax ' +
                         '(CMS) (RFC 9629)',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc9629',
    coverage: 'partial, sending only: an S/MIME message to an ML-KEM ' +
              'certificate (rfc9935) carries its content-encryption key in ' +
              'a KEMRecipientInfo (the id-ori-kem other recipient info): ' +
              'ML-KEM-512, ML-KEM-768 or ML-KEM-1024, HKDF with SHA-256 ' +
              'over CMSORIforKEMOtherInfo and no salt, and AES-128 or ' +
              'AES-256 key wrap, in AuthEnvelopedData (the default) or ' +
              'EnvelopedData. Missing: decrypting a KEMRecipientInfo (this ' +
              'service never receives encrypted mail), the ukm, and any ' +
              'other KEM or key-derivation function.' },
  // #2272: the ML-KEM keys an S/MIME certificate is issued for.
  { id: 'rfc9935', name: 'Algorithm Identifiers for the Module-Lattice-' +
                         'Based Key-Encapsulation Mechanism (ML-KEM) in ' +
                         'X.509 (RFC 9935)',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc9935',
    coverage: 'partial: an ML-KEM-512, ML-KEM-768 or ML-KEM-1024 public key ' +
              'is read from a SubjectPublicKeyInfo or a certificate by its ' +
              'id-alg-ml-kem identifier and held to absent parameters and ' +
              'the key length FIPS 203 gives. A person\'s key is certified ' +
              'by the realm\'s EST Issuing CA with keyEncipherment as its ' +
              'only key usage, after a proof of possession by ' +
              'encapsulation that only the private key can answer, and the ' +
              'certificate is an S/MIME recipient (rfc9629). Missing: the ' +
              'private key formats (this service never holds an ML-KEM ' +
              'private key) and ML-KEM certificates for this service\'s ' +
              'own keys.' },
  { id: 'wkd', name: 'OpenPGP Web Key Directory ' +
                     '(draft-koch-openpgp-webkey-service)',
    where: 'IETF (Internet-Draft)',
    url: 'https://datatracker.ietf.org/doc/draft-koch-openpgp-webkey-service/',
    coverage: 'partial: the advanced and the direct lookup methods (the ' +
              'z-base-32 SHA-1 of the lower-cased local part, the l ' +
              'parameter) and the policy file, answered for people who ' +
              'opted in, per realm and off by default. Missing: the Web Key ' +
              'Service (submission-address, the submission protocol); CORS ' +
              'is this service\'s allowlist rather than the draft\'s *.' },
  // #2272: keys in a hardware security module.
  { id: 'pkcs11', name: 'PKCS #11 Specification Version 3.2',
    where: 'OASIS',
    url: 'https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.2/' +
         'pkcs11-spec-v3.2.html',
    coverage: 'partial, as an application calling a module (any PKCS #11 ' +
              'v2.40 or later; YubiHSM 2 and SoftHSM2 are the ones tried): ' +
              'a non-extractable AES-256 key-encryption key that wraps and ' +
              'unwraps each data key inside the token (CKM_AES_GCM, ' +
              'CKM_AES_KEY_WRAP_PAD or CKM_YUBICO_AES_CCM_WRAP), and a ' +
              'realm\'s signing keys generated and used there: RSA PKCS #1 ' +
              'v1.5 and PSS, ECDSA on P-256, P-384, P-521 and secp256k1, ' +
              'and EdDSA, with RSA-OAEP decryption and ECDH derivation by ' +
              'the same keys. 3.2\'s CKM_ML_DSA and CKM_SLH_DSA are used ' +
              'only when the token lists them; otherwise those signatures ' +
              'stay in software. Sessions are per thread, and a module is ' +
              'initialized again once after an outage. Missing: this ' +
              'service is not a module itself, imports no key into a token ' +
              'and exports none from it.' },
  { id: 'rfc7512', name: 'The PKCS #11 URI Scheme (RFC 7512)',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc7512',
    coverage: 'partial: a URI names the token and the key-encryption key, ' +
              'or the token of the signing keys. The token, object, id ' +
              '(percent-encoded bytes), serial and slot-id path attributes ' +
              'are honoured, the other section 2.3 attributes are accepted ' +
              'and ignored, and the module-path query attribute chooses the ' +
              'module for that key alone. pin-value and pin-source are ' +
              'refused: a PIN is delivered by keys.pkcs11PinProvider, never ' +
              'in a URI. Missing: type, manufacturer, model and the library ' +
              'attributes do not narrow the match, and module-name is not ' +
              'read.' },
  // #2272: the realm's OpenSSH user certificate authority.
  { id: 'openssh-certkeys', name: 'OpenSSH certificate keys ' +
                                  '(PROTOCOL.certkeys)',
    where: 'OpenSSH (now the Internet-Draft draft-miller-ssh-cert)',
    url: 'https://datatracker.ietf.org/doc/draft-miller-ssh-cert/',
    coverage: 'partial: each realm\'s user CA issues ' +
              '-cert-v01@openssh.com user certificates for ssh-ed25519, ' +
              'ECDSA, RSA and the two sk- security-key types, signed with ' +
              'ssh-ed25519, ecdsa-sha2-nistp256/384/521 or ' +
              'rsa-sha2-256/512 in the order pki.sshUserCaAlgorithms ' +
              'gives, with principals from the person\'s own entry, the ' +
              'realm\'s extensions and no critical options, and a longer ' +
              'lifetime only for verified hardware evidence. The CA key is ' +
              'published at /pki/ssh-user-ca/{scope}. A host certificate ' +
              'is read and checked, not issued. ssh-mldsa-65 is a key type ' +
              'this service defines, because OpenSSH has none, and stock ' +
              'OpenSSH cannot verify it. Missing: host certificates, and ' +
              'certificates for DSA keys.' },
  { id: 'openssh-krl', name: 'OpenSSH key revocation lists (PROTOCOL.krl)',
    where: 'OpenSSH',
    url: 'https://github.com/openssh/openssh-portable/blob/master/' +
         'PROTOCOL.krl',
    coverage: 'partial: each realm\'s KRL at /pki/ssh-user-krl/{scope}, ' +
              'rebuilt by a scheduler job when a certificate is revoked or ' +
              'a hardware token is reported lost, holds a certificates ' +
              'section per CA key with a serial list, and the SHA-256 ' +
              'fingerprints of revoked keys. It is read back as well as ' +
              'written. Missing: a signature section (the KRL is unsigned, ' +
              'which is why it is served on the main port only), and key-id ' +
              'lists, serial ranges and bitmaps, explicit keys and SHA-1 ' +
              'fingerprints.' },
  { id: 'rfc8463', name: 'A New Cryptographic Signature Method for DKIM ' +
                         '(RFC 8463)',
    where: 'IETF', url: 'https://www.rfc-editor.org/rfc/rfc8463',
    coverage: 'full for signing: ed25519-sha256, Ed25519 over the SHA-256 ' +
              'of the canonicalized header data.' }
];

// ---------------------------------------------------------------------------
// What each endpoint IS. Keyed by the Express path so it can be joined to the
// router's own list; the HTTP methods are never written here, because the
// router knows them and this file would only get them wrong.
//
// `group` orders the page. `specs` are ids from SPECS above; a typo there is
// reported on the page rather than silently dropping the link.
// ---------------------------------------------------------------------------
// What every W3C VC API row says about being off (#598): the routes are
// registered in every realm and answer 501 until the realm turns them on.
const OFF_UNTIL_ENABLED = 'answers 501 until vcApi.enabled is on in the ' +
                          'realm';

/**
 * What each HTTP endpoint is, keyed by its Express path: its group, a
 * description and the specifications it implements.
 */
const ENDPOINTS: EndpointEntry[] = [
  // --- Kerberos ---
  //
  // Note what is NOT on this page and cannot be: the KDC's own listeners are
  // RAW SOCKETS on TCP and UDP port 88. This page is built by walking the
  // live Express router, which is exactly why it cannot go stale — and a
  // protocol that registers no route is the one blind spot that design has.
  // The HTTP endpoint below (and the SPNEGO sign-in, in the Authentication
  // group) are the only Kerberos surfaces the walk can see; the sockets are
  // described in their rows' text so a reader is not left thinking port 88
  // does not exist.
  { path: '/KdcProxy', group: 'Kerberos', name: 'KDC Proxy (MS-KKDCP)',
    // rfc3961 belongs here because every message this relays has enc-parts
    // encrypted under that framework by the KDC behind it — and because a
    // specification nothing links to is an IDLE CLAIM, which
    // tests/protocol/sts_metadata.js fails the page for. It was listed and
    // unlinked when the Kerberos rows were first added.
    // ms-pac since #595: every ticket the KDC behind it issues carries a
    // PAC, and the rows that linked it (`/krb5/principals`,
    // `/spnego/protected`) are gone.
    specs: ['ms-kkdcp', 'rfc4120', 'rfc3961', 'ms-pac', 'rfc6113',
            'rfc6560', 'rfc8129', 'rfc4556', 'rfc8070', 'rfc8636', 'rfc5349',
            'rfc8062'],
    what: 'Relays a KDC-PROXY-MESSAGE to the KDC listening on TCP and UDP ' +
          'port 88 in this process. A browser cannot open a raw socket, so ' +
          'this is how the in-browser client reaches a KDC without the api ' +
          'relay.' },
  // `/krb5/principals`, `/krb5/service`, `/spnego`, `/spnego/pages.js` and
  // `/spnego/protected` had rows here until #595: the first was deleted
  // (`GET /admin-api/kerberos/principals` lists the database), the rest —
  // and the protected service's TCP socket — are the development
  // companion's (`companion/demo_kerberos.js`).

  // --- LDAP ---
  //
  // The same blind spot the Kerberos rows above describe, and for the same
  // reason: the directory is a RAW TCP SOCKET on port 389 — and, since LDAPS, a
  // SECOND raw socket on 636 — while this page is built by walking the Express
  // router, and the walk cannot see either of them. Two sockets rather than one
  // is the part that is easy to miss when reading this page for what LDAP
  // surface exists: neither appears below, and a reader who counts rows would
  // conclude the directory is HTTP. The group's two rows are the only LDAP
  // surfaces that ARE HTTP, and NEITHER OF THEM IS LDAP — they are this service
  // describing its own directory, which is what lets a reader tell an empty
  // directory from a search filter that matched nothing. Both listeners are
  // described in their text. Since the cutover (#446) they are the
  // management API's `/admin-api/ldap/service` and `/admin-api/ldap/directory`
  // (rows among that API's, below), the console pages that drew them having
  // gone.

  // --- SCIM ---
  //
  // The fifteenth family, and the only one whose purpose is to WRITE. Every row
  // below provisions into the embedded LDAP directory above — the same entries,
  // the same cap, no store of its own — so what SCIM created is reported by
  // /admin/ldap/directory, /admin/users and /admin/groups rather than by
  // anything here.
  //
  // Unlike Kerberos, LDAP and TLS, this group has NO blind spot: SCIM is HTTP
  // all the way down, so every one of its endpoints is a route on the plain
  // listener and this walk can see all of them. That is why the routes are
  // registered against the shared app one by one rather than behind a mounted
  // express Router, which this walk skips.
  // --- Shared Signals (SSF) ---
  //
  // Note what these rows are NOT: they are not the paths a receiver is meant
  // to hard-code. SSF publishes every endpoint in its configuration metadata,
  // so a conforming receiver discovers them and none of these names is
  // normative. They are here because this page walks the live router, and a
  // route that answers and is undescribed fails the drift check.
  { path: '/xacml', group: 'XACML', name: 'What the XACML surface is',
    specs: ['xacml30', 'xacmljson'],
    what: 'The PDP, the repository and the embedded PEP, described, with a ' +
          'Requires column saying which role each endpoint in this family ' +
          'wants. ?format=json for the same thing as data. Answers while ' +
          'xacml.enabled is OFF, so a client can discover that this service ' +
          'speaks XACML and is not currently doing it — but it REQUIRES ' +
          'XACML_USER like the three below it, so the discovery is for a ' +
          'caller this service admits. An unadmitted one gets a 403 that ' +
          'names the group and the setting, which is the part of this page ' +
          'they need.' },
  { path: '/xacml/description.js', group: 'XACML',
    name: 'The description page\'s script', specs: [],
    what: 'NON-SPEC (#584). The runtime and renderers of the six ' +
          'protocol families\' description pages, one file built by ' +
          'build-typescript.sh (common/description-pages-spa.js) and ' +
          'served precompressed on each family\'s own path: here it ' +
          'draws GET /xacml from the view its shell carries. ' +
          'It REQUIRES XACML_USER, as the page does.' },
  { path: '/xacml/pdp', group: 'XACML', name: 'A decision',
    specs: ['xacml30', 'xacmljson'],
    what: 'POST a JSON Profile request, get a JSON Profile response. TWO ' +
          'IDENTITIES ARE INVOLVED AND THEY ARE NOT THE SAME ONE. The ' +
          'CALLER is authenticated by a client certificate this service ' +
          'verifies, resolved to a directory entry holding XACML_USER — ' +
          'that decides who may drive the engine. The SUBJECT the decision ' +
          'is ABOUT is in the request and nothing on the connection reaches ' +
          'it: a PDP is not an authorization boundary, it answers a question ' +
          'about somebody else\'s, and one that decided about whoever held ' +
          'the certificate would be a different component. A malformed ' +
          'request is a 400 rather than an Indeterminate — an Indeterminate ' +
          'is an answer ABOUT a request and a 400 says there was no request ' +
          'to answer about.' },
  { path: '/xacml/policies', group: 'XACML', name: 'The policy repository',
    specs: ['xacml30'],
    what: 'Every policy as the PDP sees it, DOCUMENTS INCLUDED, with the ' +
          'static type-check problems of each. The documents are shown ' +
          'deliberately, unlike the secrets /admin/ldap/* hides: a policy is ' +
          'a rule rather than a credential, and a rule nobody can read is a ' +
          'rule nobody can check. WHO MAY READ IT IS A DIFFERENT QUESTION ' +
          'FROM WHETHER IT IS REDACTED, and this requires XACML_USER: since ' +
          'the access and issuance PEPs were embedded, these documents are ' +
          'the ones this service decides its own admissions with, and ' +
          'handing an anonymous caller the exact conditions under which it ' +
          'lets people in is not the same act as publishing a demonstration ' +
          'policy. The store is ou=policies in the embedded directory — ' +
          'that container IS the repository.' },
  { path: '/xacml/pep/register', group: 'XACML',
    name: 'A remote PEP registers', specs: ['xacml30'],
    what: 'A Policy Enforcement Point in ANOTHER PROCESS says it exists, ' +
          'over mutual TLS on this same port — server.js already sets ' +
          'requestCert: true, so this needed no new listener. THE ONE ' +
          'ENDPOINT IN THIS FAMILY THAT ASKS FOR A CREDENTIAL, and it asks a ' +
          'different question from /xacml/pdp: not who the decision is ' +
          'about, but WHICH PEP this is — because a registration writes an ' +
          'entry and supplies an address this service will later dial. It ' +
          'is a turnstile like every other gate here (the certificate need ' +
          'not chain to anything, RFC 8705 section 3\'s argument) and it is ' +
          'NOT what lets a PEP enforce: an unregistered one pulls and ' +
          'decides just as well. xacml.pepRequireCertificate turns it off. ' +
          'A DPoP-bound access token from sts-remote-pep, audienced to ' +
          '/xacml/pep and carrying xacml:pep, may stand for the certificate ' +
          'here and at every /xacml/pep endpoint and /xacml/pip, as ' +
          'xacml.pepAuthentication allows; the PEP is then named by its ' +
          'entry\'s username.' },
  { path: '/xacml/pep/policies', group: 'XACML',
    name: 'The repository, for a remote PEP to LOAD', specs: ['xacml30'],
    what: 'Every ENABLED policy and which one is the root, plus a sync ' +
          'token over exactly those bytes; ?since=<token> answers 304. THE ' +
          'PULL IS THE CONTRACT — a remote PEP polls this on its own ' +
          'interval and evaluates locally with its own copy of the engine, ' +
          'because a PEP that asked per request would be /xacml/pdp with a ' +
          'network hop in front of every access decision. Requires ' +
          'REMOTE_PEPS — a DIFFERENT role from the XACML_USER the four ' +
          'endpoints above want, and a different group, because this is the ' +
          'endpoint that publishes the documents this service enforces its ' +
          'own access with. A DISABLED policy is left out rather than sent ' +
          'with a ' +
          'flag, because a PEP that loaded one would enforce a policy this ' +
          'service does not.' },
  { path: '/xacml/pep/authzen-catalogue', group: 'XACML',
    name: 'The AuthZEN catalogue, for a remote PEP to LOAD',
    specs: ['xacml30', 'authzen10'],
    what: 'The realm\'s AuthZEN attribute catalogue — the rows of ' +
          'authzenAttribute on sts-authzen-api, read as POST ' +
          '/access/v1/evaluation reads them — and the AuthZEN settings that ' +
          'change the mapping or the answer, plus a sync token of its own; ' +
          '?since=<token> answers 304. Pulled beside the policies by the ' +
          'xacml-pep container, whose edge PDP answers AuthZEN with exactly ' +
          'these rows, so one request is mapped one way in both places. ' +
          'Requires REMOTE_PEPS, as the policy pull does. Additive: ' +
          '/xacml/pep/policies is unchanged. fgaApplications names the ' +
          'applications that enforce fine-grained authorization, inside ' +
          'the sync token: the edge PDP forwards an evaluation about one ' +
          'of them to this realm\'s POST /access/v1/evaluation rather than ' +
          'decide it (#564). agentSubjects does the same for a subject that ' +
          'may be an AI agent (#3028).' },
  { path: '/xacml/pep/authzen-callers', group: 'XACML',
    name: 'The AuthZEN callers, for a remote PEP to ADMIT',
    specs: ['xacml30', 'authzen10'],
    what: 'Who this realm admits to its AuthZEN API now, for the xacml-pep ' +
          'container\'s edge PDP to admit by: each caller the ' +
          'access-control policy admits to /access/v1/* (AUTHZEN_PEPS, as ' +
          'the policy decides it), named as a policy sees it in ' +
          'urn:sts:xacml:authzen:caller, with the SHA-256 of the DER of ' +
          'every certificate this service would resolve to that name, its ' +
          'application scope and the endpoints it is admitted to, plus a ' +
          'sync token of its own; ?since=<token> answers 304. The token ' +
          'moves with a member, a certificate, a scope or the policy\'s ' +
          'answer, and the edge converges on its poll. Requires ' +
          'REMOTE_PEPS, as the policy pull does, so anybody holding that ' +
          'role can read who may ask the PDP (rcbj on #1189). Additive: ' +
          '/xacml/pep/policies and /xacml/pep/authzen-catalogue are ' +
          'unchanged.' },
  { path: '/xacml/pep/proxy', group: 'XACML',
    name: 'The reverse-proxy configuration, for a remote PEP to ENFORCE',
    specs: ['xacml30'],
    what: 'What the xacml-pep container enforces when it stands in front ' +
          'of an application (#1760): the upstream it forwards to, the ' +
          'ordered routes with the mechanisms each accepts and the XACML ' +
          'resource and action each maps to, each route\'s application ' +
          'resolved from the registry, the realm facts it validates ' +
          'locally with (issuer, JWKS, the sign-in endpoints, the SAML ' +
          'signing certificates, the listener\'s chain, the session ' +
          'routes\' clients) and the four validation URLs below, under a ' +
          'sync token of its own; ' +
          '?since=<token> answers 304. An unconfigured PEP is configured: ' +
          'false and its proxy denies everything. Requires REMOTE_PEPS, as ' +
          'the policy pull does; no nudge.' },
  { path: '/xacml/pep/settings', group: 'XACML',
    name: 'A remote PEP\'s managed settings, for it to APPLY',
    specs: ['xacml30'],
    what: 'The settings an administrator set for this PEP on its console ' +
          'page (#1760) — its description and resource, the notify URL, ' +
          'the bias, the PIP switch, the poll, heartbeat and back-off ' +
          'intervals, the timeout and body bound, the log level, the ' +
          'AuthZEN edge\'s switch, identifier and forward timeout, and the ' +
          'reverse proxy\'s bounds — under a sync token of its own; ' +
          '?since=<token> answers 304. Only what was set is sent: the PEP ' +
          'uses its environment for the rest, and the minimum it needs to ' +
          'connect is never here. Requires REMOTE_PEPS, as the policy pull ' +
          'does; no nudge.' },
  { path: '/xacml/pep/listener-certificate', group: 'XACML',
    name: 'A remote PEP listener\'s certificate, over its own key',
    specs: ['xacml30'],
    what: 'The certificate of an HTTPS listener an administrator defined ' +
          'for this PEP on its console page (#1760): the PEP generates the ' +
          'key and POSTs { listener, csr }, a PKCS #10 request whose ' +
          'signature proves possession of it, and is answered the ' +
          'certificate from the realm\'s pep-tls Issuing CA and its chain ' +
          'through the Root, no-store and with no key. The names are the ' +
          'PEP\'s and the definition\'s, never the request\'s; the same key ' +
          'asked again is answered the certificate held while it has a third ' +
          'of its life left. Requires REMOTE_PEPS, as the heartbeat does.' },
  { path: '/xacml/pep/introspect', group: 'XACML',
    name: 'Token introspection, for a remote PEP\'s proxy',
    specs: ['xacml30', 'rfc7662'],
    what: 'The authorization server\'s own RFC 7662 reading of an OAuth ' +
          '2.0 access token the proxy could not verify itself (an opaque ' +
          'token, or a key not in the JWKS), over the PEP\'s mutual TLS ' +
          'rather than a client registration of its own. Requires ' +
          'REMOTE_PEPS.' },
  { path: '/xacml/pep/basic', group: 'XACML',
    name: 'HTTP Basic, validated for a remote PEP\'s proxy',
    specs: ['xacml30', 'rfc7617'],
    what: 'A person\'s username and password, verified here and never in ' +
          'the PEP, behind the sign-in\'s own limits (429 with ' +
          'retryAfterS); a refusal is { valid: false } and says nothing ' +
          'more. Requires REMOTE_PEPS.' },
  { path: '/xacml/pep/saml', group: 'XACML',
    name: 'A SAML 2.0 assertion, validated for a remote PEP\'s proxy',
    specs: ['xacml30', 'saml2'],
    what: 'An assertion this realm issued, checked here when the proxy ' +
          'could not check it itself: the enveloped signature on the root ' +
          'assertion against the realm\'s XML signing certificates, the ' +
          'issuer, the conditions and the route\'s audience. An ' +
          'EncryptedAssertion is refused. Requires REMOTE_PEPS.' },
  { path: '/xacml/pep/session', group: 'XACML',
    name: 'Is a sign-on session live, for a remote PEP\'s proxy',
    specs: ['xacml30', 'oidc'],
    what: 'Whether the sign-on session an ID Token\'s sid names is still ' +
          'live, so a sign-out here ends the proxy\'s own session at its ' +
          'next check. Requires REMOTE_PEPS.' },
  { path: '/xacml/pep/identity', group: 'XACML',
    name: 'What a remote PEP\'s route forwards to its application',
    specs: ['xacml30', 'rfc9068', 'saml2'],
    what: 'For a route of the asking PEP, the identity its evidence (an ' +
          'access token, a SAML assertion or a Basic ticket, validated ' +
          'again) names, in the route\'s mode: claims for its headers, an ' +
          'access token for the application, or a signed SAML Response to ' +
          'its assertion consumer service. Requires REMOTE_PEPS.' },
  { path: '/xacml/pep/heartbeat', group: 'XACML',
    name: 'What a remote PEP has enforced', specs: ['xacml30'],
    what: 'Its cumulative counters and the sync token it holds — which is ' +
          'what makes "current" a comparison this service performs rather ' +
          'than a claim the PEP makes about itself. Those decisions happened ' +
          'in another process and this service saw none of them, which is ' +
          'the entire point of a remote PEP. It does NOT create a row: a ' +
          'heartbeat from something that never registered is refused naming ' +
          'the registration endpoint, because a row created here would carry ' +
          'no certificate, no notify URL and no registration date.' },
  { path: '/xacml/pip', group: 'XACML',
    name: 'The Policy Information Point, over HTTP', specs: ['xacml30'],
    what: 'XML in, XML out. POST a <PIPRequest> carrying the XACML <Request> ' +
          'you are deciding and one <AttributeDesignator> per attribute ' +
          'wanted; get <Attributes> back IN THE SHAPE A <Request> CARRIES ' +
          'THEM. IT EXISTS BECAUSE A REMOTE PEP HOLDS THE ENGINE AND NOT THE ' +
          'DIRECTORY: this service\'s PIP IS ou=users, so a policy ' +
          'designating an attribute the request did not carry resolves to an ' +
          'empty bag in another container and to a real value here — the ' +
          'same policy deciding two ways in two enforcement points, which is ' +
          'the drift a shared repository exists to prevent reappearing one ' +
          'layer down. XACML DEFINES NO PIP PROTOCOL, so this invents as ' +
          'little as possible: both directions are XACML\'s own XML, read ' +
          'and written by xacml_xml.js rather than by anything new, and the ' +
          'response is a REQUEST FRAGMENT a PEP splices into its own request ' +
          '— after which its engine finds the values where a designator ' +
          'looks for them, with no translation and no branch. It answers ' +
          'through the SAME resolverFor() the embedded PDP is handed, so the ' +
          'two cannot disagree, and it resolves the entry ONCE per call so a ' +
          'batch of designators cannot see two different people. THREE ' +
          'RULES: an unresolved designator is an ABSENT <Attribute> and ' +
          'never an empty one or an error, because that is what a request ' +
          'that never carried it looks like; MustBePresent is read and NOT ' +
          'applied, because what an empty bag means is settled by the ' +
          'designator and the function it is handed to, both in the ' +
          'CALLER\'s engine; and only the access-subject category resolves. ' +
          'The five reasons a bag can be empty come back in <Unresolved>, in ' +
          'this service\'s OWN namespace so that a PEP reading only the ' +
          'XACML core namespace never sees it. It requires REMOTE_PEPS ' +
          'rather than the XACML_USER the rest of /xacml wants — the one ' +
          'endpoint here whose role does not follow its path, because what ' +
          'comes back is a person\'s own data rather than a rule anybody may ' +
          'check.' },
  // --- AuthZEN (#563). authzen/CLAUDE.md argues the adapter.
  { path: '/access/v1/evaluation', group: 'AuthZEN',
    name: 'An access evaluation',
    specs: ['authzen10'],
    what: 'POST an AuthZEN subject, action, resource and context; get ' +
          'decision true or false. Decided by the XACML engine against the ' +
          'realm\'s ROOT policy, with protocol = authzen in the request. A ' +
          'property reaches the policy only through the realm\'s attribute ' +
          'catalogue, and an undeclared one is a 400 in every mode. The ' +
          'CALLER authenticates by authzen.callerAuthentication — a client ' +
          'certificate by default, an access token carrying ' +
          'authzen:evaluate, or both — and must hold AUTHZEN_PEPS and be ' +
          'scoped to the application it asks about. A denial is 200 false; ' +
          'a fault the PDP reached is a 500, never false.' },
  { path: '/envoy.service.auth.v3.Authorization/Check', group: 'AuthZEN',
    name: 'A gateway\'s external authorization check (gRPC)',
    specs: ['ext-authz', 'authzen10'],
    what: 'The gRPC method Envoy and other gateways call about each HTTP ' +
          'request they hold, on this listener, off by default ' +
          '(authzen.extAuthz). The realm is the one that issued the ' +
          'gateway\'s client certificate, or the one in the path. The ' +
          'gateway is admitted as at /access/v1; the request\'s access ' +
          'token says who asks; the application\'s gateway rules ' +
          '(appExtAuthzRule) say which action on which resource it is; and ' +
          'the AuthZEN evaluation answers. A request that no rule is for, ' +
          'or that two programs could read differently, is refused.' },
  { path: '/access/v1/evaluations', group: 'AuthZEN',
    name: 'A batch of access evaluations',
    specs: ['authzen10'],
    what: 'POST top-level subject, action, resource and context defaults ' +
          'and an evaluations array whose items override them; get ' +
          'evaluations, one decision per item in request order. ' +
          'options.evaluations_semantic is execute_all (the default), ' +
          'deny_on_first_deny or permit_on_first_permit. An item\'s ' +
          'failure is false with context.error and never hidden by the ' +
          '200; a batch over authzen.maxEvaluations or ' +
          'authzen.maxBodyBytes is a 400 before anything is decided. ' +
          'Every item is its own audit row, carrying the batch id.' },
  { path: '/access/v1/search/subject', group: 'AuthZEN',
    name: 'Subject Search', specs: ['authzen10'],
    what: 'POST the section 8 request; get results and a page. Answers ' +
          'the subjects of a type that may do an action on a resource: the ' +
          'realm\'s directory people, for a type in ' +
          'authzen.resolveSubjectTypes. Every candidate is decided by the ' +
          'realm\'s root policy ' +
          'exactly as an evaluation is, and only the permitted ones are ' +
          'results; paged by page.next_token, bounded by ' +
          'authzen.searchMaxCandidates, and said incomplete past it.' },
  { path: '/access/v1/search/resource', group: 'AuthZEN',
    name: 'Resource Search', specs: ['authzen10'],
    what: 'POST the section 8 request; get results and a page. Answers ' +
          'the resources of a type a subject may do an action on: ' +
          'application, api or delegation, from the application directory. ' +
          'Every candidate is decided by the realm\'s root policy ' +
          'exactly as an evaluation is, and only the permitted ones are ' +
          'results; paged by page.next_token, bounded by ' +
          'authzen.searchMaxCandidates, and said incomplete past it.' },
  { path: '/access/v1/search/action', group: 'AuthZEN',
    name: 'Action Search', specs: ['authzen10'],
    what: 'POST the section 8 request; get results and a page. Answers ' +
          'the actions a subject may do on a resource: the names the root ' +
          'policy compares action-id with, and an application\'s or API\'s ' +
          'own permissions. Every candidate is decided by the realm\'s root ' +
          'policy ' +
          'exactly as an evaluation is, and only the permitted ones are ' +
          'results; paged by page.next_token, bounded by ' +
          'authzen.searchMaxCandidates, and said incomplete past it.' },
  { path: '/access/v1/access-requests', group: 'AuthZEN',
    name: 'Submit an access request',
    specs: ['authzen-arap', 'authzen-arap-callback', 'authzen-arap-actor',
            'authzen-arap-bulk'],
    what: 'POST a denied evaluation\'s subject, resource, action and ' +
          'context with the denial it received (its binding_token and ' +
          'expires_at, echoed unchanged); get 202 and a Task Handle, or 201 ' +
          'with the result when it is decided at once (emergency access ' +
          'the policy allows). Only a Deny the realm\'s policy marked with ' +
          'the advice urn:sts:xacml:advice:access-request is requestable. ' +
          'The same caller door and AUTHZEN_PEPS as an evaluation; ' +
          'Idempotency-Key honoured per caller; a callback only to a URL ' +
          'registered for the caller. Every refusal is problem+json.' },
  { path: '/access/v1/access-requests/schema', group: 'AuthZEN',
    name: 'An access request\'s submission schema',
    specs: ['authzen-arap'],
    what: 'GET the JSON Schema (draft 2020-12) of the augmentations a ' +
          'submission may add: context.business_justification, and ' +
          'requested_access.requested_until and emergency, the last ' +
          'requiring the justification. Public, the same origin as ' +
          'access_request_endpoint; a requestable denial\'s ' +
          'request_schema_url names it. While authzen.accessRequestForm ' +
          'is on, a denial also names form_url, a portal page. Answers ' +
          '501 while the API or the profile ' +
          'is off. Registered before the task-status path, which would ' +
          'otherwise read "schema" as an id.' },
  { path: '/access/v1/access-requests/catalogs/:evaluation',
    group: 'AuthZEN',
    name: 'An access request\'s Catalogs Document',
    specs: ['authzen-arap-catalog'],
    what: 'GET the Catalogs Document a requestable denial names as ' +
          'request_catalogs_url: the one catalog-backed field, ' +
          'requested_access.entitlement, and its Catalog Endpoint. Only ' +
          'for a recorded denial whose policy advice lists entitlements, ' +
          'and only to the caller it was answered to, still scoped to the ' +
          'application. The same door and AUTHZEN_PEPS as a submission. ' +
          'Answers 501 while authzen.accessRequestCatalogs is off.' },
  { path: '/access/v1/access-requests/catalogs/:evaluation/entitlements',
    group: 'AuthZEN',
    name: 'An access request\'s entitlements catalog',
    specs: ['authzen-arap-catalog'],
    what: 'GET the entitlements the denial\'s policy advice lists, as ' +
          'Catalog Items (value and label): q matches either, cursor ' +
          'continues the same search and limit is clamped to 50. The same ' +
          'caller as the Catalogs Document. A submission\'s ' +
          'requested_access.entitlement must be one of them.' },
  { path: '/access/v1/access-requests/catalogs/:evaluation/' +
          'entitlement-scopes',
    group: 'AuthZEN',
    name: 'An access request\'s dependent catalog',
    specs: ['authzen-arap-catalog'],
    what: 'GET the items of the dependent field ' +
          'requested_access.entitlement_scope under one entitlement, the ' +
          'scope parameter entitlement (#2022, scope_params): q, cursor ' +
          'and limit as the entitlements catalog. 400 without an ' +
          'entitlement the denial lists; 403 while ' +
          'authzen.accessRequestCatalogScopes is off. The same caller as ' +
          'the Catalogs Document.' },
  { path: '/access/v1/access-requests/:id', group: 'AuthZEN',
    name: 'An access request\'s task status',
    specs: ['authzen-arap', 'authzen-arap-bulk'],
    what: 'GET the task: its status (pending, approved, denied, expired, ' +
          'cancelled, failed), Retry-After while pending, and once approved ' +
          'the reevaluate result with the approval the PEP carries on its ' +
          'next evaluation as context.approval. A task is visible to the ' +
          'caller that submitted it alone; to anybody else it is ' +
          'unknown_task.' },
  { path: '/access/v1/access-requests/:id/cancel', group: 'AuthZEN',
    name: 'Cancel an access request',
    specs: ['authzen-arap', 'authzen-arap-bulk'],
    what: 'POST, or DELETE, to cancel a pending task of the caller\'s; a ' +
          'finished one answers 409 invalid_task_state.' },
  { path: '/.well-known/authzen-configuration', group: 'AuthZEN',
    name: 'PDP metadata', specs: ['authzen10'],
    what: 'The section 9 document: policy_decision_point (this realm\'s ' +
          'base, matching the URL it is fetched under) and only the ' +
          'endpoints that answer here (the batch and the three searches ' +
          'while each is on, and access_request_endpoint with jwks_uri and ' +
          'the access-request capability while authzen.accessRequests is ' +
          'on), supported_obligations, and ' +
          'signed_metadata, a JWT of the same members with iss the PDP ' +
          'identifier, verifiable with the realm\'s JWKS ' +
          '(authzen.signedMetadata). Public; answers 501 while the API is ' +
          'off.' },
  { path: '/.well-known/authzen-configuration/*', group: 'AuthZEN',
    name: 'PDP metadata (identifier with a path)', specs: ['authzen10'],
    what: 'The same document at section 9.2\'s inserted form, where the ' +
          'PDP identifier is a realm\'s: /realm/<id> after the segment, ' +
          'answered inside that realm. Any other path names no PDP and is ' +
          'a 404.' },
  // --- GNAP (2026-09-12). gnap/CLAUDE.md argues the module split.
  { path: '/gnap', group: 'GNAP', name: 'The grant endpoint',
    specs: ['rfc9635', 'rfc9421', 'rfc9530', 'rfc9493'],
    what: 'POST is a grant request (RFC 9635 section 2): the access asked ' +
          'for, the subject information asked for, the client instance and ' +
          'its key, the user, and how an interaction may start and finish. ' +
          'Every request is proofed with the key it presents — an HTTP ' +
          'message signature, mutual TLS, a detached or an attached JWS — ' +
          'and the body is held to a JSON Schema before it is read. A ' +
          'mutual TLS certificate is checked for revocation, and under ' +
          'gnap.mtlsTrust=pki (product\'s default) must chain to the ' +
          'client truststore and be bound to the client\'s application ' +
          'entry (RFC 9635 section 11.4); pinned (development\'s) takes ' +
          'the certificate the key names, self-signed included. The ' +
          'answer is access tokens, subject information, an interaction to ' +
          'start, a continuation, or an error from section 3.6. OPTIONS is ' +
          'the discovery document of section 9: what this authorization ' +
          'server supports, read off the gnap.* settings and the ' +
          'authorization server profile rather than written down.' },
  { path: '/:as/gnap', group: 'GNAP', name: 'The grant endpoint of a named ' +
                                            'authorization server',
    specs: ['rfc9635'],
    what: 'The same endpoint for an authorization server profile from ' +
          '/admin/authorization-servers, whose GNAP members narrow what that ' +
          'profile advertises and accepts. The reserved first segments ' +
          '(admin, gnap, oauth2 and the rest) fall through to their own ' +
          'routes.' },
  { path: '/gnap/continue/:grant', group: 'GNAP', name: 'Grant continuation',
    specs: ['rfc9635'],
    what: 'Section 5, one URI and three methods. POST continues — a poll, or ' +
          'with an interact_ref after a finish — and answers too_fast before ' +
          'the stated wait. PATCH modifies the grant onto different access, ' +
          'which revokes the tokens already issued when gnap.revokeOnModify ' +
          'is on. DELETE revokes the whole grant and every token under it, ' +
          'and emits a CAEP session-revoked for the grant. Every call ' +
          'carries the continuation access token and the grant\'s key proof.' },
  { path: '/gnap/token/:handle', group: 'GNAP', name: 'Token management',
    specs: ['rfc9635'],
    what: 'Section 6. POST rotates the access token — a new value, the same ' +
          'rights, the old value dead — and, carrying a new key under ' +
          'section 6.1, rotates the client instance\'s key with a proof by ' +
          'both keys. DELETE revokes the token and emits a CAEP ' +
          'session-revoked for it.' },
  { path: '/gnap/interact/:id', group: 'GNAP', name: 'The redirect ' +
                                                     'interaction start',
    specs: ['rfc9635'],
    what: 'Section 4.1.1: the URI a client instance sends the resource ' +
          'owner\'s browser to. It signs the person in through the one ' +
          'authentication service this process has (a GNAP-authenticated ' +
          'person gets the same directory entry as any other) and leads to ' +
          'the approval page.' },
  { path: '/gnap/app/:id', group: 'GNAP', name: 'The app interaction start',
    specs: ['rfc9635'],
    what: 'Section 4.1.4: the same start reached by an application URI ' +
          'rather than a browser redirect.' },
  { path: '/gnap/code', group: 'GNAP', name: 'User code entry',
    specs: ['rfc9635'],
    what: 'Sections 4.1.2 and 4.1.3: the page a person types a user code ' +
          'into, for user_code and user_code_uri alike. A page of GNAP\'s ' +
          'interaction surface since #578: the code goes to ' +
          '/gnap-api/code, which spends it. Rate limited per address, and ' +
          'a code is single-use and case-folded.' },
  { path: '/gnap/approve/:id', group: 'GNAP', name: 'Resource owner approval',
    specs: ['rfc9635'],
    what: 'The page that asks the signed-in resource owner whether the ' +
          'client instance may have what it asked for, one right at a time. ' +
          'A page of GNAP\'s interaction surface since #578: the answer goes ' +
          'to /gnap-api/approve/{id}, protected by the session and a CSRF ' +
          'token. An approval is remembered in the consent register when ' +
          'gnap.rememberApprovals is on, so the same request from the same ' +
          'application is not asked twice. On a redirect finish the browser ' +
          'returns to the registered finish URI with the interaction hash; ' +
          'on push the hash is POSTed to it.' },
  { path: '/gnap/interaction.js', group: 'GNAP',
    name: 'The interaction pages\' script', specs: [],
    what: 'NON-SPEC (#578). The runtime and renderers of GNAP\'s ' +
          'interaction pages in one file, built by build-typescript.sh ' +
          '(gnap/gnap-interaction-spa.js) and served precompressed: it ' +
          'draws /gnap/code and /gnap/approve/{id} from /gnap-api and sends ' +
          'their acts there, and draws the pages a shell carries.' },
  { path: '/gnap-api', group: 'GNAP', name: 'The interaction API index',
    specs: [],
    what: 'NON-SPEC (#578). The operations of GNAP\'s interaction API, ' +
          'each with the page or control it is the door of (mirrors). ' +
          'Language-free.' },
  { path: '/gnap-api/code', group: 'GNAP',
    name: 'Enter a GNAP user code', specs: [],
    what: 'NON-SPEC door to sections 4.1.2 and 4.1.3 (#578). GET answers ' +
          'the user code page\'s CSRF token; POST spends a code — JSON, an ' +
          'Origin of this service and X-CSRF-Token bound to the sts_session ' +
          'cookie — and names the approval page it leads to. Rate limited ' +
          'per address.' },
  { path: '/gnap-api/approve/:id', group: 'GNAP',
    name: 'Answer a GNAP approval', specs: [],
    what: 'NON-SPEC door to section 4 (#578). GET answers what the ' +
          'approval page asks the signed-in resource owner, as facts, or ' +
          'sends the browser back to the page where it must sign in or ' +
          'step up first; POST is the answer — the rights left ticked, the ' +
          'limits as lowered, and whether to say who they are — bound as ' +
          'every act is, and answers the finish URI to go to or what to ' +
          'say.' },
  { path: '/gnap-api/transactions', group: 'GNAP',
    name: 'Create a transaction identifier', specs: [],
    what: 'NON-SPEC (#2447). Issues one identifier for a protected GNAP ' +
          'interaction operation, after the CSRF binding, bound to the ' +
          'browser\'s sign-on session (#2491). Nothing here is redeemed.' },
  { path: '/gnap-api/transactions/status', group: 'GNAP',
    name: 'Read a transaction identifier', specs: [],
    what: 'NON-SPEC (#2447). The state of one identifier, named by the ' +
          'status handle, after the CSRF binding. The question does not ' +
          'redeem it.' },
  { path: '/gnap-api/transactions/revoke', group: 'GNAP',
    name: 'Revoke a transaction identifier', specs: [],
    what: 'NON-SPEC (#2447). Revokes one issued identifier of this caller, ' +
          'named by the status handle, after the CSRF binding.' },
  { path: '/gnap-api/transactions/probe', group: 'GNAP',
    name: 'Redeem a transaction identifier', specs: [],
    what: 'NON-SPEC (#2447). The api probe, after the CSRF binding. One ' +
          'use, for this operation and this sign-on session. The ' +
          'interaction pages do not call it.' },
  { path: '/gnap-api/transactions/probe-navigation', group: 'GNAP',
    name: 'Redeem a navigation transaction identifier', specs: [],
    what: 'NON-SPEC (#2447). The navigation probe, after the CSRF binding. ' +
          'One use, for this operation and this sign-on session. The ' +
          'interaction pages do not call it.' },
  { path: '/.well-known/gnap-as-rs', group: 'GNAP', name: 'Resource server ' +
      'discovery',
    specs: ['rfc9767'],
    what: 'RFC 9767 section 3.1: the document a resource server reads before ' +
          'it talks to this authorization server — the grant endpoint, the ' +
          'introspection and resource registration endpoints, the key proofs ' +
          'and the token formats supported. Served no-store.' },
  { path: '/.well-known/gnap-as-rs/:as', group: 'GNAP', name: 'Resource ' +
      'server discovery for a named authorization server',
    specs: ['rfc9767'],
    what: 'The same document for one authorization server profile.' },
  { path: '/gnap/introspect', group: 'GNAP', name: 'Token introspection',
    // `macaroons` (#593): introspection verifies a macaroon in its own
    // format, and the demonstration resource server that also cited it is
    // gone.
    specs: ['rfc9767', 'macaroons'],
    what: 'RFC 9767 section 3.3: a resource server, proofed with its own ' +
          'key, asks whether a token is active and gets the section 2.1 ' +
          'token model back — in every format, including the three that are ' +
          'not JWTs. A token issued to a different resource server, revoked, ' +
          'expired or bound to a key that did not present it is answered ' +
          'active: false.' },
  { path: '/gnap/resource', group: 'GNAP', name: 'Resource set registration',
    specs: ['rfc9767'],
    what: 'RFC 9767 section 3.4: a resource server registers a set of access ' +
          'rights and receives a reference a client instance can ask for by ' +
          'name. Token derivation (section 3.5) goes to the grant endpoint ' +
          'with existing_access_token.' },
  { path: '/gnap/keys', group: 'GNAP', name: 'Verification material for the ' +
                                             'token formats',
    specs: ['rfc9767', 'biscuit', 'zcap-ld', 'di-jcs'],
    what: 'NOT A SPECIFICATION ENDPOINT: the public keys a resource server ' +
          'needs to verify the self-contained formats without introspection ' +
          '— the JWKS for jwt-signed, the Ed25519 public key for biscuit, ' +
          'and for zcap the controller document\'s URL and the one proof ' +
          'suite this realm signs and accepts. Macaroons are symmetric and ' +
          'never appear here. Served no-store.' },
  { path: '/gnap/biscuit/revocations', group: 'GNAP',
    name: 'Revoked biscuits',
    specs: ['rfc9767', 'biscuit'],
    what: 'NOT A SPECIFICATION ENDPOINT (#432): the revocation identifiers ' +
          'of every revoked biscuit access token that has not yet expired, ' +
          'as JSON { revocation_ids, ttl } — a biscuit\'s own answer to ' +
          'revocation is a list its verifier checks a token\'s identifiers ' +
          'against, and no document says where one is published. Named in ' +
          'the RS-facing discovery document (biscuit_revocation_endpoint) ' +
          'and on /gnap/keys. Macaroon and zcap tokens have no such ' +
          'mechanism: introspection, or a short lifetime, is their path. ' +
          'Cache-Control max-age is oauth2.accessTokenStatusListTtlS.' },
  { path: '/gnap/zcap/controller', group: 'GNAP', name: 'The ZCAP controller ' +
                                                        'document',
    specs: ['zcap-ld', 'di-jcs'],
    what: 'NOT A GNAP ENDPOINT: the controller document a zcap access ' +
          'token\'s root capability names, carrying the verification method ' +
          'its signature is checked against — a Multikey in a Controlled ' +
          'Identifiers v1.0 document under the JCS suites, an ' +
          'Ed25519VerificationKey2020 under Ed25519Signature2020. Served ' +
          'no-store.' },
  { path: '/admin-api/gnap', group: 'GNAP', name: 'The GNAP console page ' +
                                                  'over JSON',
    specs: ['rfc9635', 'rfc9767'],
    what: 'What GET /admin/gnap draws, out of the same view function.' },
  { path: '/admin-api/gnap/monitor', group: 'GNAP', name: 'GNAP grants over ' +
      'JSON',
    specs: ['rfc9635'],
    what:
      'What GET /admin/gnap/monitor draws, out of the same view function.' },
  { path: '/admin-api/gnap/:action', group: 'GNAP', name: 'Revoke a grant or ' +
      'delete a resource set',
    specs: ['rfc9635', 'rfc9767'],
    what: 'The two controls on /admin/gnap as one action resource: ' +
          'revoke-grant (the grant and every token under it, with the CAEP ' +
          'event a client\'s own DELETE would send) and delete-resource-set.' },
  // --- User-Managed Access 2.0 (#1168). uma/CLAUDE.md argues the family.
  { path: '/uma/rreg', group: 'UMA 2.0',
    name: 'Resource registration: create, list',
    specs: ['uma2-fedauthz'],
    what: 'Federated Authorization section 3. POST a resource description ' +
          '(resource_scopes required; name, type, description, icon_uri ' +
          'optional; a scope is a string and is never dialled) with a ' +
          'protection API token (PAT) as Bearer or DPoP: 201 with _id, ' +
          'user_access_policy_uri (the owner\'s /portal/shared) and a ' +
          'Location. GET lists the _ids this PAT\'s owner and resource ' +
          'server registered. THE PAT\'S SUBJECT IS THE OWNER of ' +
          'everything registered with it — a person on the code flow, the ' +
          'application itself on client_credentials where it carries ' +
          'umaOwnsResources — and nothing a resource server sends names ' +
          'an owner. The PAT is checked in every mode. Bounded by ' +
          'uma.maxResourcesPerOwner and uma.maxResourceScopes; 501 while ' +
          'uma.enabled is off.' },
  { path: '/uma/rreg/:id', group: 'UMA 2.0',
    name: 'Resource registration: read, update, delete',
    specs: ['uma2-fedauthz'],
    what: 'GET the resource description; PUT a new one (200 with _id); ' +
          'DELETE it (204). A resource another owner or another resource ' +
          'server registered is not_found (404) here, and nothing says ' +
          'which. unsupported_method_type (405) for any other method.' },
  { path: '/uma/perm', group: 'UMA 2.0',
    name: 'The permission endpoint',
    specs: ['uma2-fedauthz', 'uma2-grant'],
    what: 'Federated Authorization section 4. POST one object or an array ' +
          'of {resource_id, resource_scopes} with the PAT: 201 with one ' +
          'permission ticket for all of them, to hand the client in the ' +
          'WWW-Authenticate challenge of the Grant specification\'s ' +
          'section 3.2. Well-formedness is not policy: an unregistered ' +
          'resource is invalid_resource_id and an unregistered scope ' +
          'invalid_scope, both 400, before any question is asked. The ' +
          'ticket lives uma.ticketLifetimeS and is spent once across the ' +
          'cluster.' },
  { path: '/uma/claims', group: 'UMA 2.0',
    name: 'The claims interaction endpoint', specs: ['uma2-grant'],
    what: 'The Grant specification\'s section 3.3.2: a client told ' +
          'need_info sends the requesting party here with client_id, ' +
          'ticket, claims_redirect_uri and state. They sign in through ' +
          'this service\'s one sign-in, are recorded as the ticket\'s ' +
          'requesting party, and go back with ' +
          'authorization_state=claims_submitted and a new ticket. The ' +
          'claims_redirect_uri must be one the client registered ' +
          '(oauthClaimsRedirectUri), matched exactly; any other is told to ' +
          'the person and never redirected to.' },
  { path: '/.well-known/uma2-configuration', group: 'UMA 2.0',
    name: 'UMA discovery', specs: ['uma2-grant'],
    what: 'The Grant specification\'s section 2 document: RFC 8414\'s ' +
          'members for this realm\'s authorization server plus ' +
          'permission_endpoint, resource_registration_endpoint, ' +
          'introspection_endpoint, claims_interaction_endpoint and ' +
          'uma_profiles_supported (empty: no profile is implemented end to ' +
          'end), and the UMA grant in grant_types_supported only while it ' +
          'is performed. Cache-Control: no-store, as every document that ' +
          'carries a key. Answered 501 while uma.enabled is off: a document ' +
          'advertising endpoints that do not answer would be a lie.' },
  { path: '/.well-known/uma2-configuration/*', group: 'UMA 2.0',
    name: 'UMA discovery (inserted-path form)', specs: ['uma2-grant'],
    what: 'The same document at RFC 8414\'s inserted form, where the ' +
          'issuer is a realm\'s: /realm/<id> after the segment, answered ' +
          'inside that realm. Any other path names no realm and is a 404.' },
  { path: '/uma', group: 'UMA 2.0',
    name: 'The UMA description page', specs: ['uma2-grant', 'uma2-fedauthz'],
    what: 'This service\'s own page saying what UMA 2.0 is here: the ' +
          'endpoints, the resource servers declared in this realm, the ' +
          'four layers a permission is decided by, and the settings. A ' +
          'static surface\'s shell (#584); ?format=json, or an Accept ' +
          'preferring JSON, answers the same as data.' },
  { path: '/uma/description.js', group: 'UMA 2.0',
    name: 'The description page\'s script', specs: [],
    what: 'The description pages\' one bundle, on this family\'s path.' },
  { path: '/admin-api/uma', group: 'UMA 2.0',
    name: 'The UMA console page over JSON', specs: ['uma2-grant',
                                                    'uma2-fedauthz'],
    what: 'What GET /admin/uma draws, out of the same view function (#1195): ' +
          'the resource servers, resources, live tickets and RPTs, waiting ' +
          'requests, an owner and the dry-run what-if.' },
  { path: '/admin-api/uma/monitor', group: 'UMA 2.0',
    name: 'The UMA PEP\'s counts over JSON', specs: ['uma2-grant'],
    what: 'The uma row of the XACML monitor and, per resource server, what ' +
          'it holds now.' },
  { path: '/admin-api/uma/:action', group: 'UMA 2.0',
    name: 'The UMA console\'s nine acts', specs: ['uma2-grant',
                                                  'uma2-fedauthz'],
    what: 'Enable or disable a resource server, let it own resources, ' +
          'delete a resource, revoke an RPT, and share, unshare, approve or ' +
          'refuse on an application\'s own document.' },
  { path: '/pki/crl/:scope/:ca', group: 'PKI',
    name: 'The certificate revocation list of one authority',
    specs: ['rfc5280'],
    what: 'RFC 5280 section 5, DER, as `application/pkix-crl`. ONE PER ' +
          'CERTIFICATE AUTHORITY and deliberately not one per realm: a CRL ' +
          'is SIGNED BY AN ISSUER and lists serials that issuer minted, so a ' +
          'list per realm would be a document with no valid issuer. {scope} ' +
          'is `default`, a realm id, `service` (the Root) or `process` (the ' +
          'branch TLS and SPIFFE hang off); {ca} is `root`, `intermediate` ' +
          'or a use case \u2014 `jose`, `xml`, `assertions`, `spiffe`, ' +
          '`pep-tls`, `tls`. A `.crl` suffix is accepted and ignored. THE ' +
          'SCOPE IS ' +
          'IN THE PATH AND NOT TAKEN FROM THE REALM PREFIX, which is the one ' +
          'routing decision here: these addresses go INSIDE certificates and ' +
          'are fetched by clients that know nothing about this service\'s ' +
          'realm convention, and two of the scopes belong to no realm and ' +
          'could not otherwise be spelled. It is built and signed ON DEMAND ' +
          'rather than cached, so thisUpdate is always now; the ' +
          'Cache-Control says the same thing nextUpdate does, computed from ' +
          '`pki.crlLifetimeMinutes`. THE SAME DOCUMENT IS IN THE DIRECTORY, ' +
          'as `certificateRevocationList;binary` under ou=crl (RFC 4523 ' +
          'section 4), which is what the `ldap://` distribution point in ' +
          'every certificate this service issues resolves to. Ungated, and ' +
          'it has to be: a relying party fetches this before it has decided ' +
          'to trust anything. EVERY CERTIFICATE NAMES IT OVER PLAIN HTTP, on ' +
          '`pki.httpPort`, a second listener that answers /pki/ (and ' +
          'SCEP, since #210) and nothing else — RFC 5280 section 8 says a CA SHOULD NOT write an https or ' +
          'ldaps URI into an extension, and RFC 5019 section 5 says an OCSP ' +
          'responder MUST answer plain HTTP. The main port answers these ' +
          'paths too.' },
  { path: '/pki/ocsp/:scope/:ca', group: 'PKI',
    name: 'The OCSP responder of one authority (POST)',
    specs: ['rfc6960', 'rfc5019'],
    what: 'RFC 6960 over HTTP, appendix A.1.1: the DER request as the body, ' +
          '`application/ocsp-request` in and `application/ocsp-response` ' +
          'out. Same {scope} and {ca} as the CRL above, and the same ' +
          'argument for one responder per authority. It answers `good`, ' +
          '`revoked` or `unknown`, SIGNS WITH THE CA ITSELF rather than with ' +
          'a delegated responder certificate, and puts that CA\'s ' +
          'certificate in the response \u2014 so a client can verify without ' +
          'being configured with anything but the anchor it already has. THE ' +
          'NONCE IS ECHOED (section 4.4.1) when one is sent. EVEN A REFUSAL ' +
          'IS AN OCSP RESPONSE: `malformedRequest` and `unauthorized` are ' +
          'statuses inside the protocol, so the HTTP status stays 200 and a ' +
          'client can report what happened rather than guessing from a ' +
          'status code. The body is read raw and capped at 64KB, which is a ' +
          'thousand times a real request for one certificate.' },
  { path: '/pki/ocsp/:scope/:ca/*', group: 'PKI',
    name: 'The OCSP responder of one authority (GET)',
    specs: ['rfc6960', 'rfc5019'],
    what: 'THE OTHER TRANSPORT RFC 6960 APPENDIX A.1.1 DEFINES, and the one ' +
          'a cache can serve: the base64 of the DER request, URL-encoded, ' +
          'appended to the responder address. It needs decoding TWICE \u2014 ' +
          'base64 contains `+`, `/` and `=`, all of which a client must ' +
          'percent-encode and some do not, and express has already decoded ' +
          'the parameter once by the time it arrives \u2014 so a `+` that ' +
          'came through raw is a space and is put back, and a raw `/` is ' +
          'kept, because the route takes the REST of the path rather than ' +
          'one segment. Something that is not a request is answered ' +
          '`malformedRequest` inside the protocol (RFC 6960 section 2.3). ' +
          'An authoritative answer carries RFC 5019 section 6.2\'s cache ' +
          'headers \u2014 max-age to nextUpdate, Last-Modified, Expires, a ' +
          'strong ETag \u2014 and one carrying a nonce is private. ' +
          'Identical answer to the POST form. A GET of the address with ' +
          'NOTHING appended \u2014 which is what a person copying the URL out ' +
          'of a certificate does first \u2014 is a 400 naming both ' +
          'transports, and was an unrouted 404 until 2026-09-13.' },
  { path: '/pki/ca/:scope/:ca', group: 'PKI',
    name: 'One certificate authority\'s own certificate',
    specs: ['rfc5280'],
    what: 'DER, `application/pkix-cert`. This is the `caIssuers` address in ' +
          'the Authority Information Access extension of every certificate ' +
          'that authority signed, and it is what lets a client sent an ' +
          'incomplete chain finish building one. A `.cer` suffix is accepted ' +
          'and ignored. IT IS THE ONE PLACE THIS SERVICE PUBLISHES A ' +
          'CERTIFICATE WITH A CACHE HEADER RATHER THAN `no-store`: a CA ' +
          'certificate is durable by construction \u2014 an authority that ' +
          'changed would be a different authority with a different name ' +
          '\u2014 and the `caIssuers` fetch is meant to happen once. No ' +
          'private key is reachable through it in any scope.' },
  { path: '/pki/chain/:scope/:certificate', group: 'PKI',
    name: 'The certificate chain a signed token\'s x5u names',
    specs: ['rfc7515', 'rfc5280'],
    what: 'RFC 7515 section 4.1.5: the X.509 chain of the key that signed a ' +
          'JWS, in PEM, leaf first and the service Root last, as ' +
          '`application/pem-certificate-chain`. Every JWT this service signs ' +
          'with a certified key — access tokens, ID Tokens, the JWS inside a ' +
          'refresh token, signed UserInfo, both signed_metadata documents, ' +
          'OpenID4VCI credentials, OpenID4VP Request Objects, Security ' +
          'Event Tokens, WS-Trust JWTs and GNAP JWT access tokens — may ' +
          'carry an `x5u` pointing here, per a ' +
          'setting of its own on its protocol\'s page (`x5u` by default, or ' +
          '`x5c` inline, `both` or `none`), so a relying party holding only ' +
          'the token can reach every CRL distribution point, OCSP responder ' +
          'and caIssuers address the chain names. {scope} is `default` or a ' +
          'realm id, in the path for the reason the CRL\'s is; {certificate} ' +
          'is the leaf\'s SHA-256 in hex, with an optional `.pem` suffix, ' +
          'matched against the register rather than parsed. NAMED BY THE ' +
          'CERTIFICATE AND NOT BY THE KEY, so a URL names one certificate ' +
          'for ever and never a chain over a different key. A certificate ' +
          'the slot no longer holds — re-certified over the same key, or ' +
          'its key rotated — is still served, with the chain it was issued ' +
          'with, until it expires (#318; the newest eight per slot); then ' +
          'it is a 404. `no-store`, like every ' +
          'document publishing this service\'s key material. Ungated, ' +
          'because what it returns is already named by the token.' },
  { path: '/crypto/metadata', group: 'PKI',
    name: 'The crypto metadata document, by Accept',
    specs: ['rfc7515', 'rfc5280'],
    what: 'NON-SPEC: no specification defines such a document. By `Accept`: ' +
          'JSON by default, XML for application/xml, the signed JSON for ' +
          'application/jwt. ' +
          'Every signer of this realm, each key generation (current, next, ' +
          'and retired keys still within their grace), with its kid, JWK, ' +
          'chain to the Root, validity, SHA-256 fingerprint and its ' +
          'issuer\'s CRL, OCSP and caIssuers addresses; the algorithms per ' +
          'use case and the default of each; and the rotation policy the ' +
          'realm runs (#42). Per realm by the realm prefix; anonymous in ' +
          'both modes, because it is built from the lookups the JWKS and ' +
          'the SAML metadata are and holds public material only; ' +
          '`no-store`, like every document that describes a key. ' +
          'pki/crypto_metadata_document.ts.' },
  { path: '/crypto/metadata.json', group: 'PKI',
    name: 'The crypto metadata document, as JSON',
    specs: ['rfc7515', 'rfc5280'],
    what: 'NON-SPEC. The model itself. ' +
          'Every signer of this realm, each key generation (current, next, ' +
          'and retired keys still within their grace), with its kid, JWK, ' +
          'chain to the Root, validity, SHA-256 fingerprint and its ' +
          'issuer\'s CRL, OCSP and caIssuers addresses; the algorithms per ' +
          'use case and the default of each; and the rotation policy the ' +
          'realm runs (#42). Per realm by the realm prefix; anonymous in ' +
          'both modes, because it is built from the lookups the JWKS and ' +
          'the SAML metadata are and holds public material only; ' +
          '`no-store`, like every document that describes a key. ' +
          'pki/crypto_metadata_document.ts.' },
  { path: '/crypto/metadata.xml', group: 'PKI',
    name: 'The crypto metadata document, as XML',
    specs: ['rfc7515', 'rfc5280'],
    what: 'NON-SPEC. The same model, in the namespace ' +
          'urn:iya:sts:crypto-metadata:1, validating against ' +
          '/crypto/metadata.xsd. ' +
          'Every signer of this realm, each key generation (current, next, ' +
          'and retired keys still within their grace), with its kid, JWK, ' +
          'chain to the Root, validity, SHA-256 fingerprint and its ' +
          'issuer\'s CRL, OCSP and caIssuers addresses; the algorithms per ' +
          'use case and the default of each; and the rotation policy the ' +
          'realm runs (#42). Per realm by the realm prefix; anonymous in ' +
          'both modes, because it is built from the lookups the JWKS and ' +
          'the SAML metadata are and holds public material only; ' +
          '`no-store`, like every document that describes a key. ' +
          'pki/crypto_metadata_document.ts.' },
  { path: '/crypto/metadata.jwt', group: 'PKI',
    name: 'The crypto metadata document, signed as a JWS',
    specs: ['rfc7515', 'rfc5280'],
    what: 'NON-SPEC. The JSON as the claims of a JWS signed by the realm\'s ' +
          'current JOSE signer, through the one signer RFC 8414\'s ' +
          'signed_metadata uses (oauth2.signedMetadataAlgorithm), `sub` ' +
          'the issuer. ' +
          'Every signer of this realm, each key generation (current, next, ' +
          'and retired keys still within their grace), with its kid, JWK, ' +
          'chain to the Root, validity, SHA-256 fingerprint and its ' +
          'issuer\'s CRL, OCSP and caIssuers addresses; the algorithms per ' +
          'use case and the default of each; and the rotation policy the ' +
          'realm runs (#42). Per realm by the realm prefix; anonymous in ' +
          'both modes, because it is built from the lookups the JWKS and ' +
          'the SAML metadata are and holds public material only; ' +
          '`no-store`, like every document that describes a key. ' +
          'pki/crypto_metadata_document.ts.' },
  { path: '/crypto/metadata.signed.xml', group: 'PKI',
    name: 'The crypto metadata document, as signed XML',
    specs: ['rfc7515', 'rfc5280'],
    what: 'NON-SPEC. The XML with an enveloped XML Signature first in the ' +
          'root, by the realm\'s current XML signer and the algorithm ' +
          'saml2.signatureAlgorithm selects. ' +
          'Every signer of this realm, each key generation (current, next, ' +
          'and retired keys still within their grace), with its kid, JWK, ' +
          'chain to the Root, validity, SHA-256 fingerprint and its ' +
          'issuer\'s CRL, OCSP and caIssuers addresses; the algorithms per ' +
          'use case and the default of each; and the rotation policy the ' +
          'realm runs (#42). Per realm by the realm prefix; anonymous in ' +
          'both modes, because it is built from the lookups the JWKS and ' +
          'the SAML metadata are and holds public material only; ' +
          '`no-store`, like every document that describes a key. ' +
          'pki/crypto_metadata_document.ts.' },
  { path: '/crypto/metadata.xsd', group: 'PKI',
    name: 'The crypto metadata document\'s XML Schema',
    specs: ['rfc7515', 'rfc5280'],
    what: 'NON-SPEC: the XSD of urn:iya:sts:crypto-metadata:1, which the ' +
          'signed and the unsigned XML both validate against.' },
  { path: '/pki/revocation', group: 'PKI',
    name: 'Every CRL and OCSP responder this service publishes',
    specs: ['rfc5280', 'rfc6960'],
    what: 'NON-SPEC, and deliberately here anyway: a person pointing a ' +
          'client at these endpoints needs to know what the addresses ARE, ' +
          'and reading them out of a certificate with `openssl x509 -text` ' +
          'is a poor first step. One row per authority with its subject, how ' +
          'many certificates it has revoked, and its CRL in both schemes ' +
          '(http, ldap) beside its OCSP and caIssuers ' +
          'addresses. NO SERIAL NUMBERS ARE IN IT \u2014 the list of what is ' +
          'revoked is the CRL, and a JSON copy beside it would be a second ' +
          'answer to the same question: the one that goes stale, and the one ' +
          'nobody signed. It says in as many words that this service ' +
          'PUBLISHES revocation and cannot make anybody consult it, which is ' +
          'true of every certificate authority and is the reason a client ' +
          'author would point their stack here. Ungated, because everything ' +
          'in it is already inside every certificate this service hands out.' },
  { path: '/pki/ssh-user-ca/:scope', group: 'PKI',
    name: 'The realm OpenSSH user CA public key', specs: ['openssh-certkeys'],
    what: 'NON-SPEC (#1955 P3): the realm-scoped OpenSSH user CA key, ' +
          'published as an authorized-key line for SSH servers to trust. ' +
          'With `?algorithm=ssh-mldsa-65` it answers the realm\'s ML-DSA ' +
          'authority instead, which stock OpenSSH cannot verify yet. ' +
          'Ungated and `no-store`, on the main port only: the plain-HTTP ' +
          'revocation listener refuses it, because the key is a trust ' +
          'anchor. The corresponding CA private key never leaves this ' +
          'service.' },
  { path: '/pki/ssh-user-krl/:scope', group: 'PKI',
    name: 'The realm OpenSSH user key revocation list', specs: ['openssh-krl'],
    what: 'NON-SPEC (#1955 P3): the realm-scoped OpenSSH KRL, updated when ' +
          'a caller revokes a certificate or reports a hardware token lost. ' +
          'Ungated and `no-store`, on the main port only: the KRL is ' +
          'unsigned, so the plain-HTTP revocation listener refuses it. SSH ' +
          'servers must be configured to consult it because this service ' +
          'cannot make a relying party do so.' },
  { path: '/admin-api/xacml', group: 'XACML',
    name: 'The XACML console page over JSON', specs: ['xacml30'],
    what: 'What GET /admin/xacml draws, as data. Ungated, like the rest of ' +
          '/admin-api.' },
  { path: '/admin-api/xacml/policies', group: 'XACML',
    name: 'The policy repository over JSON', specs: ['xacml30'],
    what: 'Every policy with its static type-check problems, the root, and ' +
          'the templates with the parameters each takes.' },
  { path: '/admin-api/xacml/editor', group: 'XACML',
    name: 'One policy as an editable tree', specs: ['xacml30'],
    what: 'Each node carries the legal moves at that point, so a caller can ' +
          'walk the tree and POST one without a second copy of the grammar.' },
  { path: '/admin-api/xacml/decide', group: 'XACML',
    name: 'Ask the PDP a question over JSON', specs: ['xacml30'],
    what: 'What GET /admin/xacml/decide draws: the decision, which policies ' +
          'applied, and — separately — what the embedded PEP would do with ' +
          'it. NOT POST /xacml/pdp, which takes a JSON Profile request and ' +
          'is what a PEP calls; this builds a request out of three query ' +
          'parameters and is what a person asks.' },
  { path: '/admin-api/xacml/peps', group: 'XACML',
    name: 'The remote enforcement points over JSON', specs: ['xacml30'],
    what: 'The register, and what each PEP last reported: whether it holds ' +
          'the current repository, when it was last heard from, the bias it ' +
          'says it is running with, and what happened to the last nudge — ' +
          'which is the only place a failed nudge is recorded, because it ' +
          'is invisible from the receiving end by definition.' },
  { path: '/admin-api/xacml/pep-clusters', group: 'XACML',
    name: 'The remote PEP clusters over JSON', specs: ['xacml30'],
    what: 'Each cluster of remote PEPs that share one configuration: its ' +
          'reverse proxy, settings and listener definitions as every member ' +
          'pulls them, and each member with its own addresses and why a ' +
          'save would refuse it now.' },
  { path: '/admin-api/xacml/monitor', group: 'XACML',
    name: 'What authorization is doing, over JSON', specs: ['xacml30'],
    what: 'What GET /admin/xacml/monitor draws: the global decision figures ' +
          'and one row per enforcement point, embedded and remote. The ' +
          'three totals are kept apart on purpose — `here` is what this ' +
          'process counted as it happened, `remote` is what other processes ' +
          'report on a heartbeat and goes DOWN when one restarts, and ' +
          '`combined` is arithmetic over the two. On the `pdp` row ' +
          '`allowed` and `refused` are null rather than 0, because this ' +
          'service produced that decision and never saw the enforcement. ' +
          'There is no POST beside it: the page has no control, and a reset ' +
          'was refused rather than forgotten.' },
  { path: '/admin-api/xacml/:action', group: 'XACML',
    name: 'Change a policy, the repository or a remote PEP',
    specs: ['xacml30', 'alfa'],
    what: 'The console\'s three POST endpoints as ONE action resource — a ' +
          'caller should not have to work out which page owns "enable". ' +
          'The repository\'s, the editor\'s, and the three that end -pep, ' +
          'which are spelt that way because this endpoint dispatches on the ' +
          'action name and a second "disable" would be ambiguous between a ' +
          'policy and an enforcement point. Rule 7 is why this exists in ' +
          'the same commit as the pages.' },
  { path: '/.well-known/ssf-configuration', group: 'Shared Signals',
    name: 'Transmitter configuration metadata',
    specs: ['ssf'],
    what: 'What this transmitter is and where its endpoints are: the issuer, ' +
          'the JWKS every Security Event Token verifies against, the two ' +
          'delivery methods, the stream management, status, subject and ' +
          'verification endpoints, the complex subject members a receiver ' +
          'MUST understand, what an empty subject list means, and the ' +
          'authorization schemes these endpoints accept. NEVER GATED, ' +
          'whatever the endpoints it describes require, and that is not ' +
          'laxness: a receiver has to be able to read what the endpoints are ' +
          'before it can authenticate to one, and a transmitter whose ' +
          'discovery document needs a credential is one nothing can ' +
          'bootstrap against. It also answers while ssf.enabled is OFF, so a ' +
          'receiver can tell "this service does not speak SSF" from "the ' +
          'path is wrong".' },
  { path: '/.well-known/ssf-configuration/*', group: 'Shared Signals',
    name: 'Transmitter configuration metadata, inserted-path form',
    specs: ['ssf'],
    what: 'The same document for an issuer WITH A PATH, at the place SSF ' +
          '1.0 section 7.2 puts it: "/.well-known/ssf-configuration" ' +
          'inserted between the host and the issuer\'s path — so a trust ' +
          'realm\'s transmitter, whose issuer is https://host/realm/acme, is ' +
          'discovered at /.well-known/ssf-configuration/realm/acme. The ' +
          'realm is found by asking each one for its issuer, so an ' +
          'ssf.issuer configured with a path of its own is found too; a path ' +
          'no issuer has answers 404. Never gated, like the other form.' },
  { path: '/ssf', group: 'Shared Signals', name: 'What the Shared Signals ' +
                                                 'surface is',
    specs: ['ssf', 'rfc8417', 'rfc9493', 'rfc8935', 'rfc8936'],
    what: 'NOT an SSF endpoint — a real transmitter publishes none of this. ' +
          'What the framework is FOR (SAML and OpenID Connect authenticate ' +
          'at ONE INSTANT, and the relying party then holds a session for ' +
          'hours whatever happens next), the endpoints, both event types ' +
          'with every member, all eight RFC 9493 subject formats with an ' +
          'example of each, the six complex-subject members, the ' +
          'authentication schemes, the streams that exist right now ' +
          '(development mode only), the ten ' +
          'things you can do to make it fail, and the five things it ' +
          'deliberately does not do. The one to read first: SSF IS THE PIPE ' +
          'AND NOT THE VOCABULARY — it defines two events of its own, both ' +
          'about the pipe, and CAEP and RISC are the vocabularies spoken ' +
          'over it. Add ?format=json.' },
  { path: '/ssf/description.js', group: 'Shared Signals',
    name: 'The description page\'s script', specs: [],
    what: 'NON-SPEC (#584). The runtime and renderers of the six ' +
          'protocol families\' description pages, one file built by ' +
          'build-typescript.sh (common/description-pages-spa.js) and ' +
          'served precompressed on each family\'s own path: here it ' +
          'draws GET /ssf from the view its shell carries.' },
  { path: '/ssf/stream', group: 'Shared Signals', name: 'The stream ' +
                                                        'management API',
    specs: ['ssf', 'rfc9493'],
    what: 'One path and five methods, which is the specification\'s own ' +
          'shape: the configuration endpoint IS the resource. POST creates a ' +
          'stream — this service mints the stream_id and sets the iss, and ' +
          'answers with events_delivered, the INTERSECTION of what the ' +
          'receiver requested and what this transmitter supports, which is ' +
          'the member most often confused with events_requested. GET reads ' +
          'one (?stream_id=) or lists them all. PUT REPLACES and PATCH ' +
          'MERGES, and the difference is real: a PUT that behaved like a ' +
          'PATCH would let a receiver believe it had cleared ' +
          'events_requested when it had not. DELETE removes it. Needs a ' +
          'write scope ssf.manage for everything but the GET, which a ' +
          'read scope satisfies as well, because ssf.manage includes ' +
          'read.' },
  { path: '/ssf/status', group: 'Shared Signals', name: 'A stream\'s status',
    specs: ['ssf'],
    what: 'Read (GET) or set (POST) a stream\'s status: enabled, paused or ' +
          'disabled. The middle one is the one worth knowing about — a ' +
          'PAUSED stream keeps QUEUEING and delivers nothing, so what ' +
          'happened while it was paused is still there when it is enabled ' +
          'again, while a DISABLED one drops it. That is the difference ' +
          'between "I was not listening" and "it did not happen", which is ' +
          'the whole reason a Shared Signals receiver has a pause. A change ' +
          'here also emits a stream-updated event ON the stream, which is ' +
          'the one event a receiver gets without asking for it.' },
  { path: '/ssf/subjects/add', group: 'Shared Signals', name: 'Add a subject ' +
      'to a stream',
    specs: ['ssf', 'rfc9493'],
    what: 'Names somebody the stream is about, in any of RFC 9493\'s eight ' +
          'formats or as a COMPLEX subject naming a user AND a device AND a ' +
          'session at once. Answers 204 with no body, which is what the ' +
          'specification says and is worth not "improving". The path uses a ' +
          'SLASH where SSF\'s own examples write "subjects:add", because ' +
          'express reads a leading colon as a route parameter — the metadata ' +
          'publishes what is actually registered, so nothing about that is ' +
          'visible on the wire.' },
  { path: '/ssf/subjects/remove', group: 'Shared Signals',
    name: 'Remove a subject from a stream',
    specs: ['ssf', 'rfc9493'],
    what: 'The other half, and IDEMPOTENT: removing a subject that is not ' +
          'there is a 204 rather than a 404, because a receiver tidying up ' +
          'after a crash must not have to know what it had already removed.' },
  { path: '/ssf/verify', group: 'Shared Signals', name: 'Ask for a ' +
                                                        'verification event',
    specs: ['ssf', 'rfc8417'],
    what: 'THE ONLY END-TO-END TEST A STREAM HAS. Everything else a receiver ' +
          'can do — create the stream, read it back, add a subject — ' +
          'exercises the management API and proves nothing about whether an ' +
          'event can actually be delivered. The `state` a receiver sends ' +
          'comes back UNCHANGED inside the event and is the only thing tying ' +
          'the two together. The rate limit this transmitter PUBLISHES ' +
          '(min_verification_interval) is not enforced unless ' +
          'ssf.verificationRateLimit is on, which is what makes the 429 ' +
          'reachable.' },
  { path: '/federation/signals/:id', group: 'Shared Signals',
    name: 'Push endpoint for a federation partner\'s Shared Signals ' +
          '(RFC 8935)',
    specs: ['ssf', 'rfc8935', 'rfc8417'],
    what: 'Where the partner of a federation relationship pushes a ' +
          'Security Event Token (#153, #373): the relationship must be ' +
          'enabled with its signals on, then the Authorization header this ' +
          'realm gave the partner when the stream was created, then the ' +
          'SET, verified against the keys its SSF configuration names and ' +
          'acted on as the signal-response policy permits. 202, or 400 ' +
          'with {err, description}.' },
  { path: '/ssf/poll', group: 'Shared Signals',
    name: 'Poll delivery (RFC 8936)',
    specs: ['rfc8936', 'rfc8417'],
    what: 'The receiver comes HERE, so nothing is dialled — which is why a ' +
          'browser can be a receiver over this method and cannot over push. ' +
          'Answers {sets, moreAvailable}. `ack` names what the receiver ' +
          'stored and `setErrs` what it REFUSED, and both come off the ' +
          'queue: a receiver that could not process an event will not ' +
          'process it next time either, so redelivering would poll-loop ' +
          'forever. The refusal is recorded on the stream instead, where a ' +
          'person can see it. RFC 8936 has no stream_id member because a ' +
          'real poll endpoint is per stream; this transmitter publishes one ' +
          'URL, so the id goes in the body.' },
  { path: '/scim', group: 'SCIM', name: 'What the SCIM surface is',
    specs: ['rfc7642', 'rfc7643', 'rfc7644', 'rfc7235', 'rfc7617', 'rfc7616',
            'rfc7486', 'rfc4511', 'rfc4519'],
    what: 'NOT a SCIM endpoint — a real server publishes none of this. What ' +
          'the provisioning surface is, what it writes into (the embedded ' +
          'directory, entry for entry), what a SCIM id is here (the entry\'s ' +
          'DN, and what that costs on a rename), every authentication scheme ' +
          'it offers with the access control policy behind them, the things ' +
          'it deliberately does not do, and the dozen things you can do to ' +
          'make it fail. Two are worth reading before pointing anything at ' +
          'it: THESE ENDPOINTS CREATE AND DELETE ACCOUNTS AND ARE THE ONE ' +
          'SURFACE HERE THAT REQUIRES A CREDENTIAL — while checking almost ' +
          'nothing about it in development mode, since anybody can get a ' +
          'token with either scope, any password but "invalid" passes Basic ' +
          'and anybody can register a HOBA key (product mode verifies Basic, ' +
          'offers no Digest and lets only a signed-in owner register a key); ' +
          'and active:false DISABLES THE ACCOUNT — the password-policy lock ' +
          'every door refuses. Add ?format=json.' },
  { path: '/scim/description.js', group: 'SCIM',
    name: 'The description page\'s script', specs: [],
    what: 'NON-SPEC (#584). The runtime and renderers of the six ' +
          'protocol families\' description pages, one file built by ' +
          'build-typescript.sh (common/description-pages-spa.js) and ' +
          'served precompressed on each family\'s own path: here it ' +
          'draws GET /scim from the view its shell carries.' },
  { path: '/scim/v2/ServiceProviderConfig', group: 'SCIM',
    name: 'What this SCIM server supports',
    specs: ['rfc7643', 'rfc7644', 'rfc7235', 'rfc7617', 'rfc7616', 'rfc7486'],
    what: 'RFC 7643 section 5. Filtering, sorting, PATCH and bulk are ' +
          'supported; ETag and changePassword are NOT, and are advertised as ' +
          'unsupported rather than half-implemented — a version built over a ' +
          'one-second timestamp would be a concurrency control a client ' +
          'trusts and that is wrong, and no password here is checked so ' +
          'there is none to change. THE DOCUMENT IS THE SERVER: the same ' +
          'object the endpoints read their limits from builds it, so it ' +
          'cannot advertise a page size or a bulk limit that is not the one ' +
          'enforced — and the same table that builds every WWW-Authenticate ' +
          'challenge builds authenticationSchemes, so a scheme that is ' +
          'turned off disappears from both together. THREE of the seven ' +
          'schemes published have no canonical `type` in RFC 7643 section 5 ' +
          '(a client certificate, a cookie and HOBA, all three named by RFC ' +
          '7644 section 2) and carry an honest type of their own rather than ' +
          'being left out. READABLE WITHOUT A CREDENTIAL, unless ' +
          'scim.authDiscovery says otherwise: it is where a client learns ' +
          'which schemes exist.' },
  { path: '/scim/v2/ResourceTypes', group: 'SCIM', name: 'The resource types',
    specs: ['rfc7643'],
    what: 'User and Group, with the schema and the endpoint of each (RFC ' +
          '7643 section 6) — and, on User, the enterprise extension as a ' +
          'schemaExtension, because the extension is DECLARED here rather ' +
          'than only mapped. Agent as well, where scim.agents is on.' },
  { path: '/scim/v2/ResourceTypes/:id', group: 'SCIM',
    name: 'One resource type',
    specs: ['rfc7643'],
    what: 'One of the two above, by name.' },
  { path: '/scim/v2/Schemas', group: 'SCIM', name: 'The schemas',
    specs: ['rfc7643'],
    what: 'The core User and Group schemas with every attribute\'s ' +
          'characteristics — required, multi-valued, mutability, returned, ' +
          'uniqueness, canonical values. This is the half of SCIM that is ' +
          'genuinely hard to hand-roll and is why this service took a ' +
          'dependency rather than writing it.' },
  { path: '/scim/v2/Schemas/:id', group: 'SCIM', name: 'One schema',
    specs: ['rfc7643'],
    what: 'One schema by its URN.' },
  { path: '/scim/v2/Users', group: 'SCIM', name: 'Users: list and create',
    specs: ['rfc7644', 'rfc7643', 'rfc4511', 'rfc4519'],
    effect: 'POST creates an entry under ou=users in the embedded directory',
    what: 'GET is the list, with ?filter (section 3.4.2.2), ?sortBy, ' +
          '?sortOrder, ?startIndex, ?count, ?attributes and ' +
          '?excludedAttributes. POST creates — and what it creates is an ' +
          'ORDINARY DIRECTORY ENTRY at uid=<userName>,ou=users, the same DN ' +
          'a person who signed in would have got, so provisioning somebody ' +
          'and authenticating as them produce one entry rather than two. ' +
          'userName is unique (409 uniqueness); the userName "invalid" is ' +
          'refused on purpose (400 invalidValue), the same reserved value ' +
          'every other protocol here refuses.' },
  { path: '/scim/v2/Users/.search', group: 'SCIM',
    name: 'Users: search by POST',
    specs: ['rfc7644'],
    what: 'Section 3.4.3 — the same query as a POST body, for a filter too ' +
          'long to put in a URL. The body must carry the SearchRequest ' +
          'schema URN and is refused with 400 invalidSyntax if it does not: ' +
          'a POST to .search carrying a resource is a client that meant to ' +
          'create something, and answering it as an empty search would be ' +
          'the most confusing possible reply.' },
  { path: '/scim/v2/Users/:id', group: 'SCIM', name: 'One user: read, ' +
                                                     'replace, modify, delete',
    specs: ['rfc7644', 'rfc7643', 'rfc4511'],
    effect: 'PUT and PATCH rewrite an entry under ou=users; DELETE removes it',
    what: 'THE id IS THE ENTRY\'S entryUUID (the DN until 2026-09-14) — RFC ' +
          '7643 section 3.1 wants an identifier that is never reassigned, and ' +
          'a rename reassigns a DN; a DN presented as an id still resolves. ' +
          'PUT replaces ONLY THE MAPPED ATTRIBUTES and leaves the rest ' +
          'of the entry alone: read strictly, a SCIM PUT would delete ' +
          'schacDateOfBirth, authnMethod and every x509 attribute the moment ' +
          'a client updated a phone number, and those are facts SCIM never ' +
          'knew about and cannot restore. PATCH is section 3.5.2 in full, ' +
          'value-filter paths included. DELETE takes the member out of ' +
          'every group that lists it, because the directory keeps group ' +
          'membership to entries that exist.' },
  { path: '/scim/v2/Groups', group: 'SCIM', name: 'Groups: list and create',
    specs: ['rfc7644', 'rfc7643', 'rfc4519'],
    effect: 'POST creates an entry under ou=groups',
    what: 'The list is every group by BOTH of this directory\'s rules — ' +
          'under ou=groups, or carrying a group objectClass wherever it sits ' +
          '— because SCIM here is a view of that directory and a third ' +
          'opinion about what a group is would be the one that eventually ' +
          'disagrees. A created group gets placement AND a groupOfNames ' +
          'objectClass, so it stays a group if a client moves it.' },
  { path: '/scim/v2/Groups/.search', group: 'SCIM', name: 'Groups: search by ' +
      'POST',
    specs: ['rfc7644'],
    what: 'Section 3.4.3, for groups.' },
  { path: '/scim/v2/Groups/:id', group: 'SCIM', name: 'One group: read, ' +
                                                      'replace, modify, delete',
    specs: ['rfc7644', 'rfc7643', 'rfc4519'],
    effect: 'PUT and PATCH rewrite a group entry; DELETE removes it',
    what: 'READ resolves member, uniqueMember and memberUid alike and ' +
          'returns each member by its id — treating the three differently is ' +
          'how every posixGroup membership silently disappears. WRITE turns ' +
          'each member id into its DN and puts it in member, and clears ' +
          'the other two so that a client which removed everybody does not ' +
          'find the group still populated. A member naming nothing is ' +
          'REFUSED (400 invalidValue): a group lists only what is there, ' +
          'and a delete takes an entry out of every group.' },
  { path: '/scim/v2/Agents', group: 'SCIM', name: 'Agents: list and create',
    specs: ['rfc7644', 'rfc7643', 'scim-agent-governance'],
    effect: 'POST registers an agent, and activates it when active is true',
    what: 'Off by default (scim.agents): 501. The agent register over SCIM, ' +
          'through the same acts as /admin-api/agents. A list needs ' +
          'ADMIN_READ or ADMIN_WRITE beside the read scope, and a create ' +
          'ADMIN_WRITE beside the write scope. The names are those of ' +
          'draft-wzdk-scim-agent-resource-00, an expired individual draft; ' +
          'no conformance to it is claimed. scim.agentGovernance adds the ' +
          'extension of draft-kushwaha-scim-agent-governance-00, on the ' +
          'same terms.' },
  { path: '/scim/v2/Agents/.search', group: 'SCIM', name: 'Agents: search by ' +
      'POST',
    specs: ['rfc7644'],
    what: 'Section 3.4.3, for agents. Off with scim.agents.' },
  { path: '/scim/v2/Agents/:id', group: 'SCIM', name: 'One agent: read, ' +
                                                      'replace, modify, delete',
    specs: ['rfc7644', 'rfc7643', 'scim-agent-governance'],
    effect: 'PUT and PATCH update the agent, and active moves its lifecycle; ' +
            'DELETE terminates it',
    what: 'For an administrator, or for whoever owns or operates that agent. ' +
          'An agent is refused, whatever its client holds. active: false ' +
          'suspends, active: true activates or resumes, and nothing lifts a ' +
          'restriction or revives an ended agent. A PUT leaves out what it ' +
          'does not say of this service\'s own extension.' },
  { path: '/scim/v2/.search', group: 'SCIM', name: 'Search across both ' +
                                                   'resource types',
    specs: ['rfc7644'],
    what: 'Section 3.4.3 at the root, which is the one thing the per-type ' +
          '.search cannot do: one filter answered by Users AND Groups, ' +
          'merged into one ListResponse.' },
  { path: '/scim/v2/Bulk', group: 'SCIM', name: 'Bulk',
    specs: ['rfc7644'],
    effect: 'applies up to the advertised number of creates, updates and ' +
            'deletes in one request',
    what: 'Section 3.7. Each operation carries its own status, so a bulk in ' +
          'which one operation failed is still a 200 — the failure is inside ' +
          'it. The payload limit is checked against the number the ' +
          'ServiceProviderConfig ADVERTISES rather than against the express ' +
          'body parser\'s service-wide one, because a client reads a ' +
          'published limit as a promise.' },
  { path: '/scim/v2/*', group: 'SCIM', name: 'Any other path under the base',
    specs: ['rfc7644'],
    what: 'A path under /scim/v2 that names no endpoint, answered 404 in the ' +
          'SCIM Error schema (section 3.12) rather than by express as an ' +
          'HTML page, so a client that mistyped a resource type gets a body ' +
          'it can parse (#206). Registered after every endpoint above, per ' +
          'method.' },
  { path: '/scim/v2/Me', group: 'SCIM', name: '/Me, the authenticated subject',
    specs: ['rfc7644', 'rfc7235'],
    what: 'Section 3.11\'s alias for the subject the request authenticated ' +
          'as. GET, PUT, PATCH and DELETE resolve the credential to a ' +
          'directory entry and delegate to the SAME User handlers ' +
          '/Users/{id} uses, so there is no second read or write path to ' +
          'keep in step. It used to answer 501 on every method because ' +
          'nothing here authenticated, and TWO OF THOSE 501s ARE STILL RIGHT ' +
          'and are kept: an ANONYMOUS caller has no subject to alias (the ' +
          'alias is unavailable, which is not the same as the resource being ' +
          'missing), and POST would create a subject that by definition ' +
          'already exists. A credential naming somebody with no entry — a ' +
          'client_credentials token, a client certificate — gets 404 ' +
          'instead.' },
  // #1955 P6: THE WEB KEY DIRECTORY, the OpenPGP card's group.
  { path: '/.well-known/openpgpkey/:domain/hu/:hash', group: 'OpenPGP',
    name: 'Web Key Directory key (advanced method)', specs: ['wkd'],
    what: 'draft-koch-openpgp-webkey-service section 3.1, the advanced ' +
          'method, asked of openpgpkey.<domain>: the binary OpenPGP public ' +
          'key of the person whose address hashes to :hash (z-base-32 of ' +
          'the SHA-1 of the lower-cased local part, l= the local part), ' +
          'application/octet-stream and Cache-Control: no-store. Only a ' +
          'person who opted in on /portal/openpgp is answered, only where ' +
          'the realm turned openpgp.wkd on and serves :domain; anything ' +
          'else is 404. A path with no realm segment is answered by the ' +
          'realm that serves the domain.' },
  { path: '/.well-known/openpgpkey/:domain/policy', group: 'OpenPGP',
    name: 'Web Key Directory policy (advanced method)', specs: ['wkd'],
    what: 'The advanced method\'s policy file: empty, text/plain, 200 ' +
          'where a realm serves :domain and 404 otherwise. Its presence is ' +
          'what tells a client the directory exists; no Web Key Service ' +
          'is offered, so there is no submission-address.' },
  { path: '/.well-known/openpgpkey/hu/:hash', group: 'OpenPGP',
    name: 'Web Key Directory key (direct method)', specs: ['wkd'],
    what: 'The direct method: as the advanced one, the domain being the ' +
          'host the request was made to.' },
  { path: '/.well-known/openpgpkey/policy', group: 'OpenPGP',
    name: 'Web Key Directory policy (direct method)', specs: ['wkd'],
    what: 'The direct method\'s policy file, for the host the request was ' +
          'made to.' },
  { path: '/.well-known/hoba/register', group: 'SCIM',
    name: 'Register a HOBA public key',
    specs: ['rfc7486'],
    what: 'RFC 7486 section 7. A form-encoded POST carrying pub=<PEM public ' +
          'key> and (this service\'s own parameter) username=<who it is ' +
          'for>, answered with 201 and the Hobareg: regok header. ' +
          'UNAUTHENTICATED on purpose: it ' +
          'is how a caller GETS a credential, so requiring one to reach it ' +
          'would make the scheme unusable by anybody who did not already ' +
          'have another. Anybody may register any key for any name — the ' +
          'SIGNATURE is then really verified, which is the half that makes ' +
          'the scheme worth implementing. The key lands on the person\'s own ' +
          'entry under ou=users as hobaPublicKey, so an ldapsearch and ' +
          '/admin/users show it. GET describes the endpoint, because a ' +
          'well-known path that 404s to a browser is indistinguishable from ' +
          'one nobody implemented.' },

  // --- TLS ---
  //
  // THE BLIND SPOT THIS GROUP USED TO ILLUSTRATE IS GONE (2026-09-16). It was
  // two HTTPS listeners of this family's own — 8443 and 9443 — invisible to
  // this page because it walks the Express router of the main listener and
  // they were not on it. Both were deleted: the main port already asked every
  // connection for a client certificate and required none, and requiring one
  // at the handshake cannot be done on a socket that carries every other
  // protocol. So every row in this group is now an ordinary route on the main
  // port, and the router can see all of them.
  //
  // There is one other TLS socket in this process and it is not in this group:
  // the directory's LDAPS listener on 636, which serves the certificate below.
  // It is under LDAP because that is the protocol it speaks, and the only
  // reason to know it is here is the certificate — one anchor covers both.
  { path: '/tls/sign-in', group: 'TLS', name: 'Sign in with a client ' +
      'certificate',
    specs: ['rfc8446', 'rfc5280', 'fips201', 'rfc9440'],
    what: 'A VERIFIED CLIENT CERTIFICATE BECOMES A SESSION (2026-09-05), on ' +
          'this port since 2026-09-16 — it was a side effect of reaching ' +
          'either deleted TLS listener, which meant loading a diagnostic ' +
          'page signed you in. It answers what arrived, whether it verified, ' +
          'the thumbprint the token endpoint would bind a token to, what ' +
          'revocation found, and whether a session was started. It refuses ' +
          'nobody at the handshake and cannot: a certificate that does not ' +
          'verify, one this service issued that is not a TLS client ' +
          'identity, one from an outside certificate authority that is not ' +
          'stored in userCertificate on exactly one entry of the realm ' +
          '(never matched by its common name), and an application\'s ' +
          'certificate (an RFC 8705 credential, not a person) are each ' +
          'answered 200 with no session and the reason. Behind a ' +
          'TLS-terminating proxy the administrator named ' +
          '(tls.trustedProxyCertificates and tls.trustedProxyAddresses, ' +
          'off by default), the certificate is RFC 9440\'s Client-Cert ' +
          'and Client-Cert-Chain, verified here as a handshake\'s would ' +
          'be; from anybody else those headers are removed. When ' +
          'global.mtlsBaseUrl is set (#1342), a document navigation that ' +
          'presents no certificate is sent to the pinned public sign-in ' +
          'screen, a verified certificate that starts a session on a ' +
          'document navigation returns as certxfer, and a program that ' +
          'sends no Sec-Fetch headers is answered as before with ' +
          'mtls_sign_in and no navigation token. POST carries the ' +
          'navigation token in the body and is single-use on the home ' +
          'cell; an edge peer and a dead token are access_denied.' },
  { path: '/authn/certificate/continue', group: 'TLS',
    name: 'Certificate sign-in on its own listener',
    specs: ['rfc8446', 'rfc5280', 'fips201'],
    what: 'THE CERTIFICATE SIGN-IN HANDOFF (#2012, off by default: ' +
          'certSignIn.handoff). The sign-in screen links here, on the ' +
          'listener the certificate-sign-in application is mapped to — one ' +
          'whose clientAuth asks for a certificate — so the smart card and ' +
          'its PIN are asked for on this request alone. The certificate is ' +
          'held to what the screen\'s own certificate door asks, bound to ' +
          'the pending sign-in and to the browser\'s sign-on session (both ' +
          'requests carry it), and the browser is sent back to the screen, ' +
          'which continues as its holder. An unknown, used or expired ' +
          'handoff is answered 400, and one arriving without the starting ' +
          'browser\'s session 403. A cross-host handoff (#1342) is a POST ' +
          'whose body carries the proof; the browser is sent to the pinned ' +
          'public issuer with certcont and h in the fragment. A GET of ' +
          'that handoff writes nothing.' },
  { path: '/authn/certificate/accept', group: 'TLS',
    name: 'Accept a certificate continuation',
    specs: ['rfc8446', 'rfc5280'],
    what: 'POST. The public host consumes a cross-host certificate ' +
          'continuation (#1342). Flow A still requires the cookie session ' +
          'and the pending id. Flow B (certxfer) replaces sts_session with ' +
          'a new handle for the direct-name session and does not call ' +
          'startSession() on the arrival row. Origin and the arrival ' +
          'session\'s CSRF token fail closed.' },
  { path: '/authn/certificate/holder', group: 'TLS',
    name: 'The holder of a certificate continuation',
    specs: ['rfc8446', 'rfc5280'],
    what: 'POST. Returns the holder\'s name for a live certificate ' +
          'continuation (#1342) and writes nothing. Origin and the arrival ' +
          'session\'s CSRF token fail closed.' },
  { path: '/tls/server-certificate', group: 'TLS', name: 'The server ' +
      'certificate (PEM)',
    specs: ['rfc5280'],
    what: 'Everything a caller needs to VERIFY this service, as PEM: the ' +
          'certificate every TLS socket in this process presents — the main ' +
          'port and the directory\'s LDAPS listener on 636, which serves ' +
          'this same certificate and key rather than a second pair — ' +
          'followed by the chain between it and ' +
          'this service\'s own Root CA, and that Root. That is a decision ' +
          'about what a CALLER has to do rather than a saved keypair: one ' +
          'anchor covering the main port and 636 is ONE fetch, ' +
          'where two would make an ldapsearch fail with "unable to get local ' +
          'issuer certificate" against a truststore built for the HTTPS ' +
          'port — an error that names nothing and reads as a broken ' +
          'directory. SINCE 2026-09-11 THE CHAIN AND THE ROOT ARE IN THIS ' +
          'DOCUMENT, because the certificate stopped being self-signed that ' +
          'day: OpenSSL takes a self-signed leaf in a truststore as an ' +
          'anchor and refuses a certified one, so a caller pinning the leaf ' +
          'alone got that same error about a Root it had never been given. ' +
          'The LEAF IS FIRST, for a caller that wants only it. It is ' +
          'REGENERATED ON EVERY START in either mode (unless ' +
          'tls.certificateFile supplies it), like a development signing ' +
          'key, so it is an anchor nobody can have baked in and no cached ' +
          'copy of it stays valid — hence Cache-Control: no-store. It ' +
          'publishes no private key. Fetch it into your own truststore ' +
          'rather than switching verification off.' },

  // --- service ---
  { path: '/', group: 'Service', name: 'The front page',
    specs: [],
    what: 'What this service is, in one card: the project on GitHub, its ' +
          'issues, the documentation site, and the surfaces on this ' +
          'instance that a person rather than a client goes to — the admin ' +
          'console, the user portal and reports. It lists NO endpoints on ' +
          'purpose — ' +
          'this page is the ' +
          'list, it is generated, and a hand-written set of highlights on ' +
          'the front door would be a second copy of it that nothing checks. ' +
          'It was an unrouted path until 2026-08-24, so the answer to the ' +
          'one URL a person types first was Express\'s "Cannot GET /". ' +
          'Since #579 a static surface: this answers the shell, and ' +
          '/home.js draws the card in the browser\'s language from ' +
          '/home-api/front.' },
  { path: '/home.js', group: 'Service', name: 'The front page\'s script',
    specs: [],
    what: 'NON-SPEC (#579). The front door\'s runtime and renderer in one ' +
          'file over the public surfaces\' shared runtime, built by ' +
          'build-typescript.sh (home/home-spa.js) and served precompressed. ' +
          'Public: nothing in it is secret.' },
  { path: '/home.css', group: 'Service',
    name: 'The front page\'s stylesheet', specs: [],
    what: 'NON-SPEC (#579). The front door\'s own rules over ' +
          '/web/card.css: the wider card, the band behind the logo, the ' +
          'version line, the warning and the link rows.' },
  { path: '/home-api', group: 'Service', name: 'The front door API index',
    specs: [],
    what: 'NON-SPEC (#579). The front door API\'s operations, each with ' +
          'the page it is the door of (mirrors), as /account-api lists its ' +
          'own. Public and language-free.' },
  { path: '/home-api/front', group: 'Service',
    name: 'The front page\'s view', specs: [],
    what: 'NON-SPEC (#579). Everything the front page draws, as facts and ' +
          'no words: the name, the version and its build, whether a ' +
          'sign-in checks the password and whether the console is gated, ' +
          'the logo, and the six links as ids and addresses — the ' +
          'console, the portal and reports, each on the listener that ' +
          'answers it (#472). Public, no-store; it lists no endpoints, as ' +
          'the page never did.' },
  { path: '/logo.png', group: 'Service', name: 'The logo on the front page',
    specs: [],
    what: 'The front page\'s logo, `home/assets/logo.png`, read from ' +
          'disk once at startup. The front page has been a static page ' +
          'since #579 and names it in `GET /home-api/front` (`logo`), ' +
          'with `null` when it could not be read; this route then answers ' +
          '404 in its own words rather than Express\'s.' },
  { path: '/realms', group: 'Service', name: 'The trust realm directory',
    specs: [],
    what: 'NON-SPEC, and deliberately UNGATED. Every trust realm this ' +
          'process is running — a trust realm being a whole logical copy of ' +
          'this service, reached under a segment at the front of the path ' +
          'and holding its own configuration, signing key, sessions and ' +
          'tokens. It carries each realm\'s id, name, base URL and path ' +
          'prefix, the prefix SEGMENT itself (which is a setting, so a ' +
          'client cannot guess it), and which protocol families a realm ' +
          'actually separates. The last of those is the part nothing else ' +
          'answers: most families are separated by the path, but the ' +
          'directory is separated by DN, Kerberos by the realm NAME in the ' +
          'request, SPIFFE by socket address, and the TLS certificate is ' +
          'not separated at all — so somebody who assumed the path segment ' +
          'was the boundary everywhere would be wrong about four of them. ' +
          'A client being pointed at a realm cannot construct a ' +
          'single URL without this, which is why it is not behind the ' +
          'console\'s gate — the same argument every discovery document here ' +
          'rests on.' },

  { path: '/favicon.ico', group: 'Service', name: 'The service\'s icon',
    specs: [],
    what: 'NON-SPEC. The icon a browser asks for by itself on every page: ' +
          'the square mark of the logo (common/favicon.ico). Answered on ' +
          'every listener; kept for a day.' },
  { path: '/web/csp-report', group: 'Service',
    name: 'Content Security Policy violation reports', specs: [],
    what: 'NON-SPEC (#2164). The receiver of what CSP Level 3 and the ' +
          'Reporting API define a browser to send: every page\'s policy ' +
          'names it in report-uri and report-to, beside a ' +
          'Reporting-Endpoints header. POST only, no credential, at most ' +
          '16 KiB and 60 reports a minute from one address; it records the ' +
          'directive, the page\'s path without its query and the blocked ' +
          'origin, logs STS-HTTP-0027 and answers 204 with no body. ' +
          'Answered by the front process (common/csp_reports.ts).' },
  { path: '/web/card.css', group: 'Service',
    name: 'The public surfaces\' card stylesheet', specs: [],
    what: 'NON-SPEC (#570). The sign-in screen\'s card and the language ' +
          'chooser\'s rules, as one stylesheet a static public surface\'s ' +
          'shell links (common/web_card_css.ts). Answered on every ' +
          'listener; an address carrying this build\'s ?v= is cached for ' +
          'good.' },
  { path: '/web/footer.css', group: 'Service',
    name: 'The page footer\'s stylesheet', specs: [],
    what: 'NON-SPEC (2026-11-14). The rules of the footer every static ' +
          'surface\'s shell draws — the documentation, contact and about ' +
          'links, the social icons, the copyright and the version ' +
          '(common/web_footer.ts). Answered on every listener; an address ' +
          'carrying this build\'s ?v= is cached for good.' },
  { path: '/web/browser-check.js', group: 'Service',
    name: 'The browser check every shell runs first', specs: [],
    what: 'NON-SPEC (#2220). A script in ECMAScript 5, run before a static ' +
          'surface\'s bundle, that asks whether the browser has fetch, ' +
          'TextEncoder, URL and ECMAScript 2022 and, where it does not, ' +
          'shows the notice the shell drew hidden in the reader\'s language ' +
          '(common/web_browser_check.ts). Answered on every listener, ' +
          'no-cache.' },
  { path: '/web/theme.css', group: 'Service',
    name: 'A realm\'s sign-in appearance stylesheet', specs: [],
    what: 'NON-SPEC (#717). The realm\'s sign-in colours as the CSS custom ' +
          'properties /web/card.css reads (common/branding.ts): the four ' +
          'branding.* colours and the tones derived from them, built only ' +
          'from validated values. A shell links it after the card only ' +
          'where the realm\'s appearance differs from the service\'s; an ' +
          'address carrying its digest as ?v= is cached for good.' },
  { path: '/web/branding/logo', group: 'Service',
    name: 'A realm\'s sign-in logo', specs: [],
    what: 'NON-SPEC (#717). The PNG, JPEG or WebP logo uploaded for this ' +
          'realm through /admin-api/branding/logo, served from this origin ' +
          'so the sign-in pages\' img-src \'self\' admits it and no third ' +
          'party learns who is signing in; nosniff, sandboxed, an ETag of ' +
          'its digest. 404 where the realm has none.' },
  { path: '/web/client-logo/:id', group: 'Service',
    name: 'The copied logo of a client that describes itself',
    specs: ['client-id-metadata'],
    what: 'The logo_uri of a Client ID Metadata Document (#3516), copied ' +
          'when the document was read and served from this origin, so a ' +
          'consent screen asks no third party for it (section 10.9). PNG, ' +
          'JPEG or WebP; nosniff, sandboxed. 404 while ' +
          'oauth2.clientIdMetadataLogos is off, which is the default.' },
  { path: '/web/photo/:id', group: 'Service',
    name: 'A person\'s profile photo', specs: [],
    what: 'NON-SPEC in itself (#719), and what OpenID Connect Core 5.1\'s ' +
          'picture claim names for a person with a photo here. The JPEG or ' +
          'PNG they set on the portal or a federation partner\'s copy, at a ' +
          'random address that changes with the photo; no credential, ' +
          'because a relying party fetches it with none. nosniff, sandboxed, ' +
          'an ETag. 404 for a disabled or deleted person.' },
  { path: '/web/branding/preview', group: 'Service',
    name: 'A sign-in appearance preview', specs: [],
    what: 'NON-SPEC (#717). A sample of this realm\'s sign-in card drawn ' +
          'with pending colours and a layout (accent, page, card, text, ' +
          'layout in the query, each checked as the settings would be), ' +
          'for the console to open in a new tab before saving. Nothing on ' +
          'it signs anybody in.' },
  { path: '/web/locales/catalogs.json', group: 'Service',
    name: 'The locale catalog index', specs: ['bcp47'],
    what: 'NON-SPEC (#570). Which catalogs exist (tag, endonym, status, the ' +
          'base an overlay extends) and which locales the language chooser ' +
          'offers — common/locales/catalogs.json, for a static surface\'s ' +
          'runtime to negotiate the page\'s language in the browser in ' +
          '#539\'s order. Public, on every listener, cached for good under ' +
          'this build\'s ?v=.' },
  { path: '/web/locales/:ns/:file', group: 'Service',
    name: 'One namespace\'s messages in one catalog', specs: ['bcp47'],
    what: 'NON-SPEC (#570). The messages a static surface draws, as ' +
          'common/i18n.ts loaded them: <namespace>/<catalog>.json, a flat ' +
          'object key to ICU-subset message. An unknown namespace, catalog ' +
          'or file name is a 404 (STS-I18N-0012) — nothing is read from ' +
          'disk by a requested name; a known pair with no file is {}. ' +
          'Errors are not in any catalog: they stay English (#539).' },
  { path: '/healthcheck', group: 'Service', name: 'Health check',
    specs: [], what: 'Liveness only. Answers 200 with a JSON message; used ' +
                     'by the compose healthcheck.' },
  { path: '/docs', group: 'Service', name: 'Service documentation',
    specs: ['rfc8414'], what: 'What the RFC 8414 service_documentation ' +
                              'member points at.' },
  { path: '/policy', group: 'Service', name: 'Operator policy',
    specs: ['rfc8414'], what: 'What op_policy_uri points at.' },
  { path: '/tos', group: 'Service', name: 'Terms of service',
    specs: ['rfc8414'], what: 'What op_tos_uri points at.' },
  // Registered by app.options('*', ...) rather than by a protocol module,
  // and listed because it IS callable and the page's first duty is to be a true
  // list of what is. It was the first thing the drift check caught: a route
  // that exists and is described nowhere.
  { path: '*', group: 'Service', name: 'CORS preflight',
    specs: [], what: 'Answers the preflight for every path — with CORS ' +
                     'headers only for this service\'s own origins and those ' +
                     'an application in the realm lists in appCorsOrigin — ' +
                     'and sets Access-Control-Allow-Private-Network so a page ' +
                     'on an https origin can call this service on loopback ' +
                     '(Chrome Private Network Access).' },

  // --- Admin ---
  //
  // NON-SPEC, all of it: no specification describes an operator console, and
  // none of these paths is something a client should ever be pointed at. They
  // are listed because this page's first duty is to be a true list of what is
  // callable, and because two of them CHANGE WHAT THE PROTOCOL ENDPOINTS DO —
  // which is the single most surprising thing about this service and the last
  // thing that should be discoverable only by reading server.js.
  // --- SPIFFE ---
  //
  // The same blind spot the Kerberos, LDAP and TLS groups have, and it is wider
  // here than anywhere else: TWO of the three server-side SPIFFE surfaces
  // register no Express route at all. The Workload API and the SPIRE Server API
  // are gRPC on their own sockets — a Unix socket and a TCP port each, four in
  // all — so the walk that builds this page cannot see them, and everything
  // this document says about them is said in the text of the row below. GET
  // /spiffe reports whether each one actually bound, which is the only place
  // that can.
  { path: '/spiffe', group: 'SPIFFE', name: 'What the SPIFFE surfaces are',
    specs: ['spiffe-id', 'spiffe-bundle', 'spiffe-x509-svid', 'spiffe-jwt-svid',
            'spiffe-workload-api', 'spire-server-api'],
    what: 'THE ONE PAGE THAT DESCRIBES ALL THREE SERVER-SIDE SPIFFE ' +
          'SURFACES, and the only one that can report the two invisible ' +
          'ones. This service is the issuing authority for one trust domain ' +
          'per trust realm (spiffe.trustDomain, `example.org` by default; a ' +
          'realm created at runtime is seeded with its own DNS domain and ' +
          'binds sockets of its own only when its spiffe.enabled is on — ' +
          'what ' +
          'follows describes the default realm\'s): the BUNDLE ' +
          'ENDPOINT below is plain HTTPS; the SPIFFE WORKLOAD API (the gRPC ' +
          'service SpiffeWorkloadAPI, five of seven methods) is on a UNIX ' +
          'SOCKET at spiffe.workloadSocket — ' +
          '`/tmp/spire-agent/public/api.sock`, which is SPIRE\'s own path ' +
          'and what SPIFFE_ENDPOINT_SOCKET means to every real client — and ' +
          'on TCP spiffe.workloadPort (8092); the SPIRE SERVER API (Entry, ' +
          'Agent, Bundle, SVID, TrustDomain and Debug, 36 of 42 methods) is ' +
          'on TCP spiffe.serverPort (8181, because SPIRE\'s own 8081 is this ' +
          'service\'s HTTP port) and optionally on a socket of its own; the ' +
          'SPIFFE BROKER API (spiffe.broker.API, #170) is on TCP ' +
          'spiffe.brokerPort, mutual TLS, off by default. RAW ' +
          'SOCKETS, every one: this page is built by walking the Express ' +
          'router and cannot see one, so their state is reported by GET ' +
          '/spiffe and on /admin/spiffe rather than here. MOST OF THAT PAGE ' +
          'IS WHAT IS AND IS NOT CHECKED — node attestation verified or ' +
          'refused and the Unix socket\'s workload attested (#40), a TCP ' +
          'caller identified by its transport, endpoint and source address ' +
          'alone and therefore served in product only on a network ' +
          'declared to authenticate source addresses (#166), no revocation ' +
          'anywhere — the directory does record a `spiffeCredentialStatus` ' +
          'on an identity whose last registration entry was deleted or whose ' +
          'agent was banned or deleted, and that is not one: nothing reads ' +
          'it back and no certificate is refused because of it — and, on the ' +
          'other side, the WHOLE per-method authorization table for the ' +
          'SPIRE Server API, whose TCP port is MUTUAL TLS with an X509-SVID, ' +
          'unconditionally — because what comes out of these surfaces is a ' +
          'credential another service will believe. Add ?format=json.' },
  { path: '/spiffe/description.js', group: 'SPIFFE',
    name: 'The description page\'s script', specs: [],
    what: 'NON-SPEC (#584). The runtime and renderers of the six ' +
          'protocol families\' description pages, one file built by ' +
          'build-typescript.sh (common/description-pages-spa.js) and ' +
          'served precompressed on each family\'s own path: here it ' +
          'draws GET /spiffe from the view its shell carries.' },
  { path: '/spiffe/bundle', group: 'SPIFFE', name: 'The trust bundle',
    specs: ['spiffe-bundle'],
    what: 'THE FEDERATION SURFACE, and the whole of it: one GET returning a ' +
          'JWK Set with two extra members — `spiffe_sequence`, which changes ' +
          'when the bundle changes and never otherwise, and ' +
          '`spiffe_refresh_hint`. Every key carries `use` of `x509-svid` ' +
          '(with the certificate in `x5c`, base64 DER) or `jwt-svid`; a ' +
          'consumer MUST IGNORE a key whose `use` it does not recognise, ' +
          'which is why a bundle missing that member verifies nothing and ' +
          'reports no error. The path is spiffe.bundlePath and is ' +
          'restart-only, because the require order is the route order. ' +
          'Served no-store: the authorities are regenerated on every start, ' +
          'so a cached copy outlives the keys it describes. NOTE THE SCHEME ' +
          '— this is http unless global.https is set, and a real federation ' +
          'partner will refuse a plain-http bundle endpoint, correctly: the ' +
          'bundle is the root of trust for a whole trust domain.' },
  { path: '/spiffe/federated/:trustDomain', group: 'SPIFFE',
    name: 'A federated trust domain\'s bundle, as held',
    specs: ['spiffe-bundle'],
    what: 'What this realm actually holds for a foreign trust domain, ' +
          'exactly as it was given — federated bundles are per realm, and ' +
          'none may be named after a trust domain any realm of this service ' +
          'serves. Published so that "the bundle I pushed" and "the bundle ' +
          'you are serving to workloads" can be compared, which is most of ' +
          'debugging a federation. A FOREIGN BUNDLE IS ALWAYS GIVEN AND ' +
          'NEVER FETCHED: the relationship\'s bundle endpoint URL is ' +
          'recorded, RefreshBundle on the SPIRE Server API refuses to follow ' +
          'it, and the reason is the one this service gives for wreqptr and ' +
          'jwks_uri — fetching a URL somebody registered, to obtain a key ' +
          'that will verify credentials, is a server-side request forgery ' +
          'with a citation attached. Push one in with POST ' +
          '/admin-api/spiffe/federation-set or BatchSetFederatedBundle.' },
  { path: '/admin/api-explorer/explorer.js', group: 'Admin',
    name: 'API explorer script', specs: [],
    what:
      'NON-SPEC. The explorer\'s script. A separate resource rather than an ' +
          'inline block precisely so that script-src \'self\' suffices and ' +
          '\'unsafe-inline\' is never needed.' },
  { path: '/admin', group: 'Admin', name: 'Admin console',
    specs: [],
    what: 'NON-SPEC. The admin console, a STATIC APPLICATION since #446: ' +
          'this path and every one under it answer the same document, which ' +
          'loads the console\'s script and stylesheet. The script signs in ' +
          'as the public client sts-admin-console (PKCE, DPoP-bound tokens ' +
          'held in memory) and draws every page in the browser from ' +
          '/admin-api, and every act it performs is an /admin-api ' +
          'operation. Nothing here is gated: the document carries no fact ' +
          'and no credential, and the API is the only gate. A method other ' +
          'than GET is answered 404. The console\'s pages are listed in GET ' +
          '/admin-api/console.' },
  { path: '/admin/*', group: 'Admin', name: 'Every console page',
    specs: [],
    what: 'NON-SPEC. The same document as /admin, for every console path ' +
          '(#446): the path names the page, and the browser reads it, so a ' +
          'deep link and the history work. /admin/callback is where a ' +
          'sign-in comes back with a code; serving it registers the ' +
          'callback on the console\'s client entry as the relying party ' +
          'did (learnt in development, refused in product unless ' +
          'registered).' },
  { path: '/admin/signals/receive', group: 'Admin',
    name: 'The console\'s Shared Signals receive endpoint',
    specs: ['ssf', 'rfc8935', 'rfc8417'],
    effect: 'records a Security Event Token delivered to the admin console',
    what: 'RFC 8935 SECTION 2.1 PUSH DELIVERY, for a console stream set back ' +
          'to push (the seeded one is polled since #771). The #446 cutover ' +
          'deleted it with the server-rendered pages and #1042 restored it: ' +
          'the portal\'s twin, checked the same way — the bearer token on ' +
          'the console\'s own stream in constant time, the `aud`, then the ' +
          'signature — and not rate limited, for the same reason.',
    coverage: 'full for RFC 8935 section 2.1 receipt, as ' +
              '/portal/signals/receive.' },
  { path: '/admin/console.js', group: 'Admin', name: 'The console\'s script',
    specs: [],
    what: 'NON-SPEC. The static console (#446): its runtime and every ' +
          'page\'s renderer in one file, built by build-typescript.sh. ' +
          'Public, like the document: nothing in it is secret.' },
  { path: '/admin/console.css', group: 'Admin',
    name: 'The console\'s stylesheet',
    specs: [],
    what: 'NON-SPEC. The console\'s one stylesheet (#446).' },
  { path: '/admin/geo-outlines.json', group: 'Admin',
    name: 'The country outlines of the console\'s map',
    specs: [],
    what: 'NON-SPEC. Natural Earth\'s public-domain 1:50m countries, as ' +
          'admin-ui/natural_earth/countries.json ships them, which the ' +
          'console fetches once and draws Monitoring → Geolocation\'s ' +
          'map over in the browser (#444). Public, like the script.' },
  { path: '/portal', group: 'User portal',
    name: 'A person\'s own account',
    specs: [],
    what: 'NON-SPEC. THE FIRST SURFACE IN THIS SERVICE THAT BELONGS TO THE ' +
          'PERSON LOOKING AT IT, and a STATIC APPLICATION since #568: this ' +
          'path and every one under it answer the same document, which ' +
          'loads the portal\'s script and stylesheet. The script signs in ' +
          'as the public client sts-user-portal (PKCE, DPoP-bound tokens ' +
          'held in memory, account:manage) and draws every page in the ' +
          'browser from /account-api, and every act it performs is an ' +
          '/account-api operation — the admin console\'s pattern (#446). ' +
          'Nothing here is gated: the document carries no fact and no ' +
          'credential, and the API is the only gate. A method other than ' +
          'GET is answered 404. A bare /portal on a service with realms asks ' +
          'which realm first (common/realm_chooser.ts).' },
  { path: '/portal/*', group: 'User portal', name: 'Every portal page',
    specs: [],
    what: 'NON-SPEC. The same document as /portal, for every portal path ' +
          '(#568): the path names the page and the browser reads it, so a ' +
          'deep link — an activation or reset link, /portal/device?' +
          'user_code=, a CIBA request — and the history work. ' +
          '/portal/callback is where a sign-in comes back with a code; ' +
          'serving the shell registers it on the portal\'s client entry ' +
          '(learnt in development, refused in product unless registered). ' +
          'The pages an activation, reset or verification link opens are ' +
          'drawn for nobody, from operations that take no token.' },
  { path: '/portal/portal.js', group: 'User portal',
    name: 'The portal\'s script', specs: [],
    what: 'NON-SPEC. The static portal (#568): its runtime, every page\'s ' +
          'renderer and its WebAuthn ceremonies in one file, built by ' +
          'build-typescript.sh and served precompressed. Public, like the ' +
          'document: nothing in it is secret.' },
  { path: '/portal/portal.css', group: 'User portal',
    name: 'The portal\'s stylesheet', specs: [],
    what: 'NON-SPEC. The portal\'s one stylesheet (#568).' },
  { path: '/report/signals/receive', group: 'Reporting',
    name: 'The reports application\'s Shared Signals receive endpoint',
    specs: ['ssf', 'rfc8935', 'rfc8417'],
    effect: 'records a Security Event Token delivered to the reports ' +
            'application',
    what: 'RFC 8935 SECTION 2.1 PUSH DELIVERY, for a reports stream set ' +
          'back to push (#1042; the seeded one is polled, as the console\'s ' +
          'and the portal\'s are). Checked as /portal/signals/receive is.',
    coverage: 'full for RFC 8935 section 2.1 receipt, as ' +
              '/portal/signals/receive.' },
  { path: '/report', group: 'Reporting',
    name: 'The reports application', specs: [],
    what: 'NON-SPEC. The static reports application (#956). Every path ' +
          'answers one document, which loads /report/report.js and signs ' +
          'in as the public client sts-report.' },
  { path: '/report/*', group: 'Reporting',
    name: 'A reports page', specs: [],
    what: 'NON-SPEC. The same document as /report. The script chooses the ' +
          'page from the path.' },
  { path: '/report/report.js', group: 'Reporting',
    name: 'The reports script', specs: [],
    what: 'NON-SPEC. The reports runtime, built by build-typescript.sh ' +
          'and served precompressed. Public, like the document.' },
  { path: '/report/report.css', group: 'Reporting',
    name: 'The reports stylesheet', specs: [],
    what: 'NON-SPEC. The reports application\'s one stylesheet (#956).' },
  { path: '/report-api', group: 'Reporting',
    name: 'The reports API', specs: [],
    what: 'NON-SPEC. The index of /report-api. It takes this realm\'s ' +
          'DPoP-bound token for sts-report, scope report:use or ' +
          'report:admin.' },
  { path: '/report-api/openapi.json', group: 'Reporting',
    name: 'The reports OpenAPI document', specs: [],
    what: 'NON-SPEC. The API\'s own description. Behind the same token as ' +
          'the rest of /report-api, and served no-store.' },
  { path: '/report-api/catalog', group: 'Reporting',
    name: 'The report catalog', specs: [],
    what: 'NON-SPEC. The sources a query may name, and each field\'s type ' +
          'and operators. Credential attributes are absent.' },
  { path: '/report-api/catalog/:id', group: 'Reporting',
    name: 'One report source', specs: [],
    what: 'NON-SPEC. One source from the catalog, by its id.' },
  { path: '/report-api/realms', group: 'Reporting',
    name: 'The trust realms, for the reports application', specs: [],
    what: 'NON-SPEC. The realm this request is in and, where realms are ' +
          'active, every realm with its id, name and path prefix (#986): ' +
          'what the application\'s realm field and switch are drawn from. ' +
          'Behind the same token as the rest of /report-api.' },
  { path: '/report-api/signals', group: 'Reporting',
    name: 'The reports application\'s Shared Signals inbox',
    specs: ['ssf', 'caep', 'risc'],
    what: 'NON-SPEC. What the reports application, a receiver of this ' +
          'service\'s own transmitter (#1042), has received: every signal ' +
          'in the realm for a report administrator, only the signals about ' +
          'themselves for anybody else. Behind the same token as the rest ' +
          'of /report-api.' },
  { path: '/report-api/me', group: 'Reporting',
    name: 'What the reports application\'s user menu draws', specs: [],
    what: 'NON-SPEC (#719). The path of the signed-in person\'s own profile ' +
          'photo on this realm, empty where they have none. Behind the same ' +
          'token as the rest of /report-api.' },
  { path: '/report-api/announcements', group: 'Reporting',
    name: 'Announcements for the reports application', specs: ['ssf'],
    what: 'NON-SPEC (#1086). What an open reports tab collects every ' +
          'ssf.announcementPollMs: the announcements an administrator ' +
          'broadcast to this application, as its receiver kept them. ' +
          'Behind the same token as the rest of /report-api.' },
  { path: '/report-api/groups', group: 'Reporting',
    name: 'The group search, for the reports application', specs: [],
    what: 'NON-SPEC. The realm\'s groups whose name or DN contains q, five ' +
          'a page, each with its own mail attribute (#989): the definition ' +
          'page\'s pane. A definition\'s groups are who is emailed its ' +
          'result. Behind the same token as the rest of /report-api.' },
  { path: '/report-api/schedules', group: 'Reporting',
    name: 'The scheduled report definitions', specs: [],
    what: 'NON-SPEC. Every definition that carries a schedule, with its ' +
          'next run, the occurrence it last took, its skip notes and its ' +
          'recent scheduled jobs (#992). report:use sees its own and ' +
          'shared ones; report:admin the whole realm, and one owner by ' +
          'name. Behind the same token as the rest of /report-api.' },
  { path: '/report-api/queries', group: 'Reporting',
    name: 'Run a report query', specs: [],
    what: 'NON-SPEC. A catalog query. A small bounded one answers in the ' +
          'call; a larger one is queued and answered 202.' },
  { path: '/report-api/definitions', group: 'Reporting',
    name: 'Saved report definitions', specs: [],
    what: 'NON-SPEC. The definitions this token may see: its owner\'s, ' +
          'those shared with a group it is in, and every one when the ' +
          'token carries report:admin.' },
  { path: '/report-api/definitions/:id', group: 'Reporting',
    name: 'One report definition', specs: [],
    what: 'NON-SPEC. One definition. An unknown id and one this token may ' +
          'not see are the same answer.' },
  { path: '/report-api/definitions/:id/share', group: 'Reporting',
    name: 'Share a report definition', specs: [],
    what: 'NON-SPEC. Names the directory groups that may run the ' +
          'definition and read its results. The owner, or report:admin, ' +
          'is who may change that list.' },
  { path: '/report-api/definitions/:id/run', group: 'Reporting',
    name: 'Run a saved report', specs: [],
    what: 'NON-SPEC. Queues the definition\'s query as the caller. A ' +
          'share grants this and the result, not an edit.' },
  { path: '/report-api/jobs', group: 'Reporting',
    name: 'Report jobs', specs: [],
    what: 'NON-SPEC. The jobs this token may see, and the door that ' +
          'queues one from a query document.' },
  { path: '/report-api/jobs/:id', group: 'Reporting',
    name: 'One report job', specs: [],
    what: 'NON-SPEC. One job. An unknown id and one this token may not ' +
          'see are the same answer.' },
  { path: '/report-api/jobs/:id/cancel', group: 'Reporting',
    name: 'Cancel a report job', specs: [],
    what: 'NON-SPEC. Asks a queued or running job to stop. The bytes of ' +
          'one that already finished are left for retention.' },
  { path: '/report-api/jobs/:id/result', group: 'Reporting',
    name: 'A report result', specs: [],
    what: 'NON-SPEC. The stored bytes of a finished job, while ' +
          'report.artifactRetentionS has not passed. After that the ' +
          'result is gone.' },
  { path: '/report-api/transactions', group: 'Reporting',
    name: 'Create a transaction identifier', specs: [],
    what: 'NON-SPEC (#2447). Issues one identifier for a protected report ' +
          'operation. It is bound to the sign-on session of the token that ' +
          'created it and to that one operation. Nothing here is redeemed. ' +
          'report:use or report:admin.' },
  { path: '/report-api/transactions/status', group: 'Reporting',
    name: 'Read a transaction identifier', specs: [],
    what: 'NON-SPEC (#2447). The state of one identifier, named by the ' +
          'status handle. The question does not redeem it. report:read.' },
  { path: '/report-api/transactions/revoke', group: 'Reporting',
    name: 'Revoke a transaction identifier', specs: [],
    what: 'NON-SPEC (#2447). Revokes one issued identifier of this caller, ' +
          'named by the status handle. report:use or report:admin.' },
  { path: '/report-api/transactions/probe', group: 'Reporting',
    name: 'Redeem a transaction identifier', specs: [],
    what: 'NON-SPEC (#2447). The api probe. One use, for this operation ' +
          'and this sign-on session. It changes nothing else.' },
  { path: '/report-api/transactions/probe-navigation', group: 'Reporting',
    name: 'Redeem a navigation transaction identifier', specs: [],
    what: 'NON-SPEC (#2447). The navigation probe. One use, for this ' +
          'operation and this sign-on session. It changes nothing else.' },
  { path: '/portal/signals/receive', group: 'User portal',
    name: 'The portal\'s Shared Signals receive endpoint',
    specs: ['ssf', 'rfc8935', 'rfc8417'],
    effect: 'records a Security Event Token delivered to the user portal',
    what: 'RFC 8935 SECTION 2.1 PUSH DELIVERY, WITH THIS SERVICE AT BOTH ' +
          'ENDS (2026-09-10) — FOR A STREAM SET BACK TO PUSH since #771, ' +
          'which made the portal\'s seeded stream an RFC 8936 poll stream ' +
          'it collects from /ssf/poll; while it is one, a push here is ' +
          'refused. Set to push, the stream names this path as its ' +
          '`delivery.endpoint_url`, on this service\'s own loopback ' +
          'address, and `ssf/ssf_http.ts` POSTs each SET here as ' +
          'application/secevent+jwt with the stream\'s ' +
          '`authorization_header`. IT IS A REAL HTTP REQUEST ON PURPOSE: ' +
          'handing the event to the page in process would skip the body, the ' +
          'media type, the authorization header and the signature, which is ' +
          'everything a receiver does — the argument `common/oidc_rp.ts` ' +
          'makes about redeeming an authorization code in process, made ' +
          'again for a different protocol. UNAUTHENTICATED BY SESSION AND ' +
          'NOT UNGUARDED: what it checks is the bearer token on its own ' +
          'stream, minted per stream and per start and given to nothing but ' +
          'this service\'s own transmitter, compared in constant time; then ' +
          'the `aud`, refusing `invalid_audience` for a SET addressed to ' +
          'anybody else; then the signature. A malformed or misaddressed ' +
          'token is RECORDED AND REFUSED rather than dropped, because what ' +
          'arrived is the question being asked. Deliberately NOT rate ' +
          'limited, which every credential endpoint in that file is: a ' +
          'limiter would silently drop somebody\'s account-disabled notice ' +
          'under load.',
    coverage: 'full for RFC 8935 section 2.1 receipt: the media type, the ' +
              'authorization header, the 202 with an empty body, and section ' +
              '2.4\'s {err, description} refusal shape. It is the push half ' +
              'only — the portal\'s poll half is the ssf.internal-poll job ' +
              '(#771) — and nothing here retries, which is the ' +
              'transmitter\'s side of the same deliberate omission.' },
  { path: '/portal/claim-sources/callback', group: 'User portal',
    name: 'Connected claim sources — the provider\'s answer',
    specs: ['oidc-claims-aggregation'],
    effect: 'redeems the code, checks who the person is at the provider ' +
            'from its signed claims, and seals the tokens on their entry',
    what: 'The redirect URI a Claims Provider sends the person back to ' +
          '(#147).' },
  { path: '/admin-api', group: 'Management API', name: 'Management API index',
    specs: ['openapi'],
    what: 'NON-SPEC. What the API is and every operation in it, each naming ' +
          'the /admin control it mirrors. Nothing here changes anything. NOT ' +
          'PROTECTED — nothing in this service checks a credential.' },
  { path: '/admin-api/transactions', group: 'Management API',
    name: 'Create a transaction identifier', specs: [],
    what: 'NON-SPEC (#2447). Issues one identifier for a protected ' +
          'management operation. It is bound to the sign-on session of the ' +
          'token that created it and to that one operation. Nothing here is ' +
          'redeemed. admin:write. No console page mirrors it.' },
  { path: '/admin-api/transactions/:action', group: 'Management API',
    name: 'Read, revoke or redeem a transaction identifier', specs: [],
    what: 'NON-SPEC (#2447). status reads the state of one identifier, ' +
          'named by the status handle, without redeeming it (admin:read). ' +
          'revoke revokes one issued identifier of this caller; an ' +
          'identifier already used stays used. probe and ' +
          'probe-navigation redeem one, for this operation and this ' +
          'sign-on session, and change nothing else. The last three take ' +
          'admin:write.' },
  { path: '/admin-api/logout', group: 'Management API', name: 'Live ' +
      'sessions, and ending them',
    specs: ['openapi'],
    what: 'What this service is still holding for one identity across every ' +
          'protocol family, and the four operations that act on it — global, ' +
          'end, restore-token and restore-kerberos (the last refused in ' +
          'product mode). It mirrors /admin/logout ' +
          'and calls the same two functions, so the console and this API ' +
          'cannot come to disagree about what a live session is. The rows ' +
          'that CANNOT be ended are in the reply with a `why`, which is the ' +
          'member most likely to be mistaken for a defect and is the honest ' +
          'half of the answer.' },
  { path: '/admin-api/logout/:action', group: 'Management API',
    name: 'Live sessions: end them',
    specs: ['openapi'],
    what: 'The four actions above, each named in the path the way every ' +
          'other action resource here names its own.' },
  { path: '/admin-api/openapi.json', group: 'Management API',
    name: 'OpenAPI document', specs: ['openapi'],
    what: 'NON-SPEC. The OpenAPI 3.1 document for the management API, BUILT ' +
          'FROM THE ROUTE TABLE that registers those routes rather than kept ' +
          'beside it, so an operation cannot exist and be undocumented. ' +
          'servers[0].url is this service as the request reached it, so a ' +
          'document fetched through a published port names an address the ' +
          'caller can use.' },
  { path: '/admin-api/account-api', group: 'Management API',
    name: 'The account API\'s OpenAPI document', specs: ['openapi'],
    what: 'NON-SPEC (#568). The OpenAPI document of /account-api, the user ' +
          'portal\'s API, for the realm the call is in — the one ' +
          '/account-api/openapi.json publishes — with where it is published ' +
          'and how many operations it holds. The console\'s Account API ' +
          'page is drawn from it.' },
  { path: '/admin-api/console/language',
    group: 'Admin console API',
    name: 'The console\'s language, for yourself', specs: ['bcp47'],
    what: 'NON-SPEC. The console\'s language chooser (#539): writes the ' +
          'signed-in person\'s own preferredLanguage, or removes it for ' +
          'an empty lang, and answers the console\'s catalogs in the ' +
          'language now in force. Needs the console role alone. GET ' +
          '/admin-api/console carries the same data as its `locale` ' +
          'member.' },
  { path: '/admin-api/console/api-explorer',
    group: 'Admin console API',
    name: 'What the console\'s explorer reads', specs: [],
    what: 'NON-SPEC. Where the explorer page reads its document from, how ' +
          'many operations it describes, and the scopes the CALLER\'s roles ' +
          'grant. It does not repeat the document — the operation above is ' +
          'the document. Mirrors GET /admin/api-explorer, which is where the ' +
          'explorer itself moved on 2026-09-09.' },
  { path: '/admin-api/console/delegation/map',
    group: 'Admin console API',
    name: 'The delegation picture',
    specs: [],
    what: 'NON-SPEC. Mirrors GET /admin/delegation/map (#446): the acts of ' +
          'GET /admin-api/delegation as a graph, what each node is (its ' +
          'label, shape, identifier and console page, from the directory ' +
          'and the application registry), the counts the filter shows, and ' +
          'the drawing as SVG laid out on the server. `format=svg` answers ' +
          'the SVG document alone, with no links in it.' },
  { path: '/admin-api/console/delegation/chain',
    group: 'Admin console API',
    name: 'One delegation relationship, drawn',
    specs: [],
    what: 'NON-SPEC. Mirrors GET /admin/delegation/chain (#446): one chain ' +
          'named by its key — the chain, every act on it, the graph and ' +
          'the drawing laid out on the server. A key no act is held under ' +
          'is `found: false`. `format=svg` answers the SVG alone.' },
  { path: '/admin-api/delegation/application', group: 'Management API',
    name: 'One application\'s delegations, drawn',
    specs: [],
    what: 'NON-SPEC. Mirrors GET /admin/delegation/application (#446): ' +
          'every act an application took part in, in either role, with the ' +
          'role per act and the graph. The drawing is the console\'s ' +
          '(#454): GET /admin-api/console/delegation/application.' },
  { path: '/admin-api/console/delegation/application',
    group: 'Admin console API',
    name: 'One application\'s delegations, drawn',
    specs: [],
    what: 'NON-SPEC. The console\'s own (#454): what GET ' +
          '/admin-api/delegation/application answers, with every node\'s ' +
          'look, the drawing and the page\'s chooser. `format=svg` answers ' +
          'the SVG alone.' },
  { path: '/admin-api/delegation/user', group: 'Management API',
    name: 'Everything done in one person\'s name, drawn',
    specs: [],
    what: 'NON-SPEC. Mirrors GET /admin/delegation/user (#446): the ' +
          'identity and delegation registers unioned for one person — ' +
          'their credentials with the grant behind each, their acts and the ' +
          'graph. The drawing is the console\'s (#454): GET ' +
          '/admin-api/console/delegation/user.' },
  { path: '/admin-api/console/delegation/user', group: 'Admin console API',
    name: 'Everything done in one person\'s name, drawn',
    specs: [],
    what: 'NON-SPEC. The console\'s own (#454): what GET ' +
          '/admin-api/delegation/user answers, with every node\'s look, ' +
          'the drawing and the page\'s chooser. `format=svg` answers the ' +
          'SVG alone.' },
  { path: '/admin-api/console/delegation/allowed',
    group: 'Admin console API',
    name: 'The configured delegated permissions, drawn',
    specs: [],
    what: 'NON-SPEC. Mirrors GET /admin/delegation/allowed (#446): every ' +
          'configured grant as a graph with the drawing, and the groups of ' +
          'applications the grants join, paged. `format=svg` answers the ' +
          'SVG alone.' },
  { path: '/admin-api/console/delegation/cluster',
    group: 'Admin console API',
    name: 'One group of applications joined by permissions, drawn',
    specs: [],
    what: 'NON-SPEC. Mirrors GET /admin/delegation/cluster (#446): the ' +
          'group an application is in, its grants and permissions paged, ' +
          'and the drawing. `format=svg` answers the SVG alone.' },
  { path: '/admin-api/console/delegation-settings',
    group: 'Admin console API',
    name: 'The configured permissions register, as its page shows it',
    specs: [],
    what: 'NON-SPEC. Mirrors GET /admin/delegation-settings (#446): the ' +
          'register searched and paged, the applications for its selects, ' +
          'and the settings block.' },
  { path: '/admin-api/tokens/credential', group: 'Management API',
    name: 'One credential and every generation behind it',
    specs: [],
    what: 'NON-SPEC. Mirrors GET /admin/tokens/credential (#446): the ' +
          'lineage of one credential — each generation with the act that ' +
          'produced it, who holds it and the grant at its origin — the ' +
          'graph and the drawing. `format=svg` answers the SVG alone.' },
  { path: '/admin-api/console/federation/map',
    group: 'Admin console API',
    name: 'This realm\'s federation relationships, drawn',
    specs: [],
    what: 'NON-SPEC. Mirrors GET /admin/federation/map (#446): the ' +
          'relationships filtered by role, protocol and text, the graph, ' +
          'the drawing and its key. `format=svg` answers the SVG alone.' },
  { path: '/admin-api/console', group: 'Admin console API',
    name: 'What the console draws around every page',
    specs: [],
    what: 'NON-SPEC. The console\'s frame for the caller (#446): the gate ' +
          'and its role labels, the realm and the realms to choose from, ' +
          'the sections the caller may see, every page\'s label, a ' +
          'removal in progress, the runtime, persistence and the build.' },
  { path: '/admin-api/keys/history/certificate', group: 'Management API',
    name: 'One signing key\'s certificate chain',
    specs: [],
    what: 'NON-SPEC. The certificate a signing key was published with and ' +
          'its chain, leaf first, as PEM (#446; it was ' +
          '/admin/keys/history/certificate): a public document, named by ' +
          'unit and kid.' },
  { path: '/admin-api/sts-metadata', group: 'Management API',
    name: 'Every protocol, endpoint and specification this serves',
    specs: ['openapi'],
    what: 'NON-SPEC. Mirrors GET /admin/sts-metadata (#446): the families, ' +
          'every endpoint the running router registers, every ' +
          'specification, the drift between the router and the ' +
          'descriptions, and the authorization servers served.' },
  { path: '/admin-api/me', group: 'Management API', name: 'The caller',
    specs: [],
    what: 'NON-SPEC. What this API\'s gate decided for the access token ' +
          'on the request (#446): the token\'s subject, the realm that ' +
          'issued it and whether that is the service or a realm authority, ' +
          'the roles held now that the scopes carry, whether the caller may ' +
          'read and write, the roster\'s state, and the console pages the ' +
          'caller may reach. Mirrors no console page: the console draws its ' +
          'banner and its navigation from it.' },
  { path: '/admin-api/status', group: 'Management API', name: 'Service status',
    specs: [],
    what: 'NON-SPEC. The issuer, when this process started, and the running ' +
          'totals — calls, tokens held and revoked, other artifacts, users, ' +
          'sign-on sessions. The cheapest call here and the one to poll. ' +
          'Mirrors GET /admin.' },
  { path: '/admin-api/console/dashboard', group: 'Admin console API',
    name: 'The console\'s front page',
    specs: [],
    what: 'NON-SPEC. The console\'s own (#454): the totals GET ' +
          '/admin-api/status answers, with the base URL, what is persisted ' +
          'and the sections the caller may see, which is what /admin ' +
          'draws.' },
  { path: '/admin-api/console/operations', group: 'Admin console API',
    name: 'Every operation, for the console\'s forms',
    specs: [],
    what: 'NON-SPEC. The console\'s own (#454): every operation of both ' +
          'kinds with the console control it mirrors, the table the static ' +
          'console resolves a form to its operation through. The index, ' +
          'GET /admin-api, lists the management operations alone.' },
  { path: '/admin-api/console/openapi.json', group: 'Admin console API',
    name: 'The console operations\' OpenAPI document',
    specs: ['openapi'],
    what: 'NON-SPEC. The console\'s own (#454): the OpenAPI 3.1 document ' +
          'for the operations under /admin-api/console, built from the ' +
          'same route table as /admin-api/openapi.json, which describes ' +
          'the management operations alone.' },
  { path: '/admin-api/console/pki/:action', group: 'Admin console API',
    name: 'The certificate form\'s helpers',
    specs: [],
    what: 'NON-SPEC. The console\'s own (#454): apply-profile, ' +
          'generate-keys, generate-alt-keys and use-key fill the ' +
          'certificate form from a profile, a fresh key pair or a stored ' +
          'one, and write nothing. The issue they lead to is POST ' +
          '/admin-api/pki/issue-certificate.' },
  { path: '/admin-api/console/certificates/:action',
    group: 'Admin console API',
    name: 'Certificate sign-in\'s certificate reader',
    specs: ['rfc5280'],
    what: 'NON-SPEC. The console\'s own (#2080): inspect reads the PEM ' +
          'certificates handed in — subject, SHA-256, SubjectPublicKeyInfo ' +
          'SHA-256 — for the certificate sign-in profile editor, the PIV ' +
          'PEM lists and a person\'s binding editor, and with bindings ' +
          'answers the stsCertificateBinding values the first one is found ' +
          'by. It writes and keeps nothing; what it leads to is POST ' +
          '/admin-api/config/set or /admin-api/users/add-attribute.' },
  { path: '/admin-api/console/directory/:action',
    group: 'Admin console API',
    name: 'A masked value shown',
    specs: [],
    what: 'NON-SPEC. The console\'s own (ASVS 5.0.0 14.2.6): ' +
          'reveal-value records that an administrator pressed Show on a ' +
          'value the console draws masked (a telephone number, a date of ' +
          'birth, a custom attribute marked masked) — who, which entry, ' +
          'which attribute, never the value — and returns no value. Admin ' +
          'Read reaches it; the administrator\'s own entry records ' +
          'nothing.' },
  { path: '/admin-api/console/applications/:action',
    group: 'Admin console API',
    name: 'The new application form\'s helper',
    specs: [],
    what: 'NON-SPEC. The console\'s own (#454): generate-secret mints a ' +
          'client secret for a form about to be submitted and writes ' +
          'nothing. The create is POST /admin-api/applications/create.' },
  { path: '/admin-api/console/applications/new', group: 'Admin console API',
    name: 'New application form, as the console lays it out',
    specs: [],
    what: 'NON-SPEC. The console\'s own (#454): what GET ' +
          '/admin-api/applications/new answers, with the form\'s field ' +
          'groups, its combined protocol choices, the long text fields, ' +
          'the persistence note and the RFC 9728 import tab.' },
  { path: '/admin-api/keys', group: 'Management API', name: 'Key pairs',
    specs: [],
    what: 'NON-SPEC. Everything /admin/keys lists, as JSON: every key pair, ' +
          'its type, its identifier, whether it belongs to this realm or to ' +
          'the process, what it is used for, and which keystore formats it ' +
          'can be exported as. A LIST AND NEVER KEY MATERIAL. Mirrors GET ' +
          '/admin/keys.' },
  { path: '/admin-api/keys/history', group: 'Management API',
    name: 'The signing-key history',
    specs: [],
    what: 'NON-SPEC (#42\'s follow-up). Mirrors /admin/keys/history: every ' +
          'signing key this realm has ever held — when each was minted, ' +
          'promoted, retired and dropped, why, and the certificate that ' +
          'vouched for it. A retired key\'s PRIVATE half is still dropped ' +
          'at its grace; this is the record that it existed, and nothing ' +
          'here can produce a signature. `unit` names one signing unit and ' +
          'the answer is its generations, newest first and PAGED (`page`, ' +
          '`per`); with none it is the index of units and their counts. 400 ' +
          'with STS-KEYS-0068 for a unit this realm has no record of.' },
  { path: '/admin-api/keys/:action', group: 'Management API',
    name: 'Export a key pair, or rotate the signing keys', specs: [],
    what: 'NON-SPEC. `rotate` and `emergency` (#48) are /admin/keys/rotate\'s ' +
          'two forms: `{ "units": [...] }` (empty or "all" for every unit) ' +
          'and, for an emergency, `"confirm": "compromised"`; each answers ' +
          '202 with the runId of the queued signing.rotate-now run, to ' +
          'follow at /admin-api/scheduler?run=. `export`: ' +
          'THIS OPERATION RETURNS PRIVATE KEY MATERIAL, base64 in ' +
          'a JSON reply because this API answers JSON everywhere else. Takes ' +
          'a key id, a format (pem, der, jwk, pkcs12) and a password — ' +
          'required for pkcs12, optional elsewhere, where it encrypts the ' +
          'private half. This API is not gated at all, which is the same ' +
          'honest consequence every operation here has and is worth saying ' +
          'twice for this one. Mirrors POST /admin/keys/export.' },
  { path: '/admin-api/mdoc-iaca', group: 'Management API',
    name: 'This realm\'s mdoc Issuing Authority CA',
    specs: ['rfc5280', 'oid4vci'],
    what: 'NON-SPEC (#1862). The certificate GET /oid4vci/mdoc-iaca ' +
          'publishes, as JSON: the PEM, its subject, notBefore and ' +
          'notAfter. Minted on the first call, the same way that public ' +
          'read mints it. No private key. A failure to mint answers 500 ' +
          'in plain text.' },
  { path: '/admin-api/pki', group: 'Management API',
    name: 'The certificate authority this realm holds',
    specs: ['rfc5280', 'rfc7521', 'rfc7523', 'rfc7522'],
    what: 'NON-SPEC. Everything /admin/pki draws, as JSON: the three CA ' +
          'tiers with their subjects, serials, validity, algorithms, ' +
          'thumbprints and CERTIFICATES; the vocabularies a build may ask ' +
          'for; and ONE ROW PER APPLICATION PER PROFILE for everything ' +
          'holding an issued key pair, because every fact on such a row — ' +
          'the handle, the expiry, the declared issuer — is per profile and ' +
          'an application may hold both an RFC 7523 and an RFC 7522 one. ' +
          '**NO PRIVATE KEY IS EVER IN THIS REPLY**: common/pki.js drops ' +
          'them on the way out, so a caller here cannot leak the Root\'s key ' +
          'by forgetting. The certificates are in full, because a ' +
          'certificate is the half of a pair meant to be handed around. PER ' +
          'REALM, like the hierarchy itself. `revocation` IS THE REGISTER ' +
          'since 2026-09-11 — one entry per certificate authority with what ' +
          'it issued, what is on its list, and its CRL and OCSP addresses ' +
          'over http and ldap — and `revocationNote` beside it is the durable ' +
          'SENTENCE: revocation here is PUBLISHED and never CONSULTED, so a ' +
          'certificate revoked on this page still authenticates to this ' +
          'service. They are two members because an empty list and no lists ' +
          'at all are different answers and one field could only carry one ' +
          'of them. `residency` is the other limit: in development mode the ' +
          'hierarchy dies with the process. Mirrors GET /admin/pki.' },
  { path: '/admin-api/pki/trust', group: 'Management API',
    name: 'Paranoid PKI mode, the signer truststore and what is pinned',
    specs: ['rfc5280', 'openapi'],
    what: 'GET /admin/pki/trust over JSON (#1360): the master and every use ' +
          'case\'s row with what it adds and what its specification exempts, ' +
          'this realm\'s signer truststore, what the realm has pinned as the ' +
          'daily audit last found it (paged with ?pinsPage=), and the ' +
          'refusals the validation door has made in this process.' },
  { path: '/admin-api/pki/trust/:action', group: 'Management API',
    name: 'Change the signer truststore, a paranoid row, or recheck the pins',
    specs: ['rfc5280', 'openapi'],
    what: 'add | remove | recheck | set-row — the controls on ' +
          '/admin/pki/trust. add takes `certificates` (one or more PEM ' +
          'blocks, each through the admission rule and each refusal named), ' +
          'with `purposes` to restrict them; remove takes one `fingerprint`; ' +
          'recheck runs the audit now; set-row takes a `pki.paranoid*` ' +
          '`setting` and its `value`, through the ordinary settings write. ' +
          'Needs admin:write. Written to ou=signerTrustAnchors, so a change ' +
          'survives a restart.' },
  { path: '/admin-api/truststores', group: 'Management API',
    name: 'Named truststores and the use cases that trust them',
    specs: ['rfc5280', 'openapi'],
    what: 'The Truststores, Use cases and System truststore tabs of ' +
          '/admin/pki/trust over JSON (#2118): every truststore this realm ' +
          'can name (built-in, view, setting, SPIFFE bundle or named) with ' +
          'what it holds counted and the use cases that trust it, every use ' +
          'case with what it trusts now and its default, the limits, and ' +
          'node\'s default store described certificate by certificate ' +
          'without PEM.' },
  { path: '/admin-api/truststores/:action', group: 'Management API',
    name: 'Change a named truststore or what a use case trusts',
    specs: ['rfc5280', 'openapi'],
    what: 'show | create | delete | add | remove | assign | unassign — the ' +
          'controls of the Truststores and Use cases tabs of ' +
          '/admin/pki/trust (#2118). show takes a `name` (and `withPem`) and ' +
          'writes nothing; create takes a `name` and a `description`; delete ' +
          'is refused while a use case trusts the truststore; add takes ' +
          '`certificates`, each through the admission rule and each refusal ' +
          'named; remove takes a `fingerprint`; assign takes a `useCase` and ' +
          'its ordered `truststores`, and unassign returns the use case to ' +
          'its default. A service-wide use case is assigned from the default ' +
          'realm only. Needs admin:write. Written to ou=truststores, so a ' +
          'change survives a restart.' },
  { path: '/admin-api/pki/run', group: 'Management API',
    name: 'One hierarchy act that runs after its answer',
    specs: ['openapi'],
    what: 'NON-SPEC. A `build`, `build-scope` or `recertify` sent with ' +
          '`async` answers 201 with a `runId`; this answers that run: ' +
          'queued, running, done or failed, and once it is over what the ' +
          'act answered. Only this realm\'s runs.' },
  { path: '/admin-api/pki/:action', group: 'Management API',
    name: 'Build a hierarchy, issue a key pair, author a certificate',
    specs: ['rfc5280'],
    what: 'NON-SPEC. The TWELVE actions behind two console pages — build, ' +
          'clear, issue, revoke on /admin/pki, and apply-profile, ' +
          'generate-keys, generate-alt-keys, issue-certificate, use-key, ' +
          'remove-object, clear-store, export on the Certificate Workbench — ' +
          'through the same pkiAction() those pages ' +
          'call. **IT RESOLVES RATHER THAN RETURNING**: issuing is Web ' +
          'Crypto all the way down, so this is one of the two action ' +
          'handlers in this API that await (/admin-api/ssf is the other). ' +
          '`issue` HANDS THE PRIVATE KEY OVER ONCE and this service keeps no ' +
          'second copy of it; `export` returns key material base64\'d, like ' +
          '/admin-api/keys/export and for its reason. **For an application ' +
          '`revoke` REVOKES NOTHING**: it takes the key pair off the ' +
          'application, so this service stops ACCEPTING what that key signs, ' +
          'and the certificate goes on chaining — the reply says so in those ' +
          'words. `issue` and `revoke` take a `target` of application (the ' +
          'default) or person — a person holds several key pairs on their ' +
          'ou=users entry as stsAssertion*, each may only assert about ' +
          'themselves, and `revoke` with a `handle` puts ONE of them on its ' +
          'authority\'s CRL (#1290). Mirrors POST ' +
          '/admin/pki, POST /admin/pki/certificate and POST ' +
          '/admin/pki/person.' },
  { path: '/admin-api/certificates', group: 'Management API',
    name: 'Every certificate this realm holds, or one of them in full',
    specs: ['rfc5280'],
    what: 'NON-SPEC. What the certificate details dialog on /admin/pki and ' +
          '/admin/crypto-metadata opens, as JSON, from the same view layer ' +
          '(admin-core/certificate_views.ts) — so a certificate cannot be ' +
          'openable on one door and unknown on the other. Without ' +
          '`certificate` it is the LIST: one row per certificate with every ' +
          'place it appears, which is where a caller finds the SHA-256 ' +
          'fingerprint. With `certificate=<SHA-256>` it is that certificate ' +
          'WHOLE — every tbsCertificate field in RFC 5280 section 4.1\'s ' +
          'order, every extension decoded, both fingerprints — and `chain`, ' +
          'a path BUILT from what this service holds by matching names AND ' +
          'verifying signatures, with `chainStatus` saying where a path ' +
          'stopped. A certificate is NAMED by fingerprint and looked up in a ' +
          'per-realm catalogue, never parsed from the request, so a ' +
          'fingerprint of anything else is refused. PER REALM. Mirrors ' +
          '?certificate= on GET /admin/pki and GET /admin/crypto-metadata.' },
  { path: '/admin-api/secrets', group: 'Management API',
    name: 'The secret store, and whether this process read from it', specs: [],
    what: 'NON-SPEC. Everything /admin/secrets draws, as JSON: `secrets` — ' +
          'one member per secret with the provider, the location, the field, ' +
          'whether it shares the other secret\'s location, `lastRead` and ' +
          'its own probes — and `stores`, one member per STORE rather than ' +
          'per secret, because two secrets kept in one place share its ' +
          'state. **A PROBE THAT FAILED IS A MEMBER AND NOT AN ABSENCE**, ' +
          'with ok:false and the store\'s HTTP status in `status`, and here ' +
          'half of them are SUPPOSED to fail: the identity this service ' +
          'holds is bound to two read paths, so a 403 against anything else ' +
          'is the read-only policy working. **NOTHING IN THE REPLY IS A ' +
          'SECRET AND NOTHING IN IT CAME FROM READING ONE** — every probe is ' +
          'a metadata read and common/secrets.js deletes a deny-list of ' +
          'member names from whatever a provider answers before it leaves ' +
          'that module. admin:read, and there is deliberately no write ' +
          'beside it. Mirrors GET /admin/secrets.' },
  { path: '/admin-api/debugger', group: 'Management API',
    name: 'The embedded protocol debugger\'s listener and api process',
    specs: [],
    what: 'NON-SPEC. Everything /admin/debugger draws, as JSON: `embedded` ' +
          'and the setting and mode that decided it, the listener\'s `port` ' +
          'and whether it is `listening`, the client, the resource server, ' +
          'the permission and its audience, and under `api` the child ' +
          'process — state, pid, socket, starts, failures, last exit and ' +
          'last error, and the allowed address ranges in product mode. ' +
          'admin:read and read-only: the settings are config/set, and who ' +
          'may use the debugger is whoever holds Admin Read, Admin Write or ' +
          'Security Administrator. ' +
          'Answered by the front process, which is the only one holding the ' +
          'listener. ' +
          'Mirrors GET /admin/debugger.' },
  { path: '/admin-api/database', group: 'Management API',
    name: 'PostgreSQL metrics and schema statistics', specs: [],
    what: 'NON-SPEC. Everything /admin/database draws, as JSON. **IT IS THE ' +
          'ONE OPERATION ON THIS API WHOSE REPLY SHAPE IS DECIDED BY ' +
          'SOMETHING OUTSIDE THIS SERVICE**: the members under probes.*.row ' +
          'and probes.*.rows are PostgreSQL\'s own columns and differ ' +
          'between major versions, so a client reading a named column should ' +
          'treat its absence as ordinary rather than as an error. A probe ' +
          'that failed is a MEMBER with ok:false and PostgreSQL\'s SQLSTATE ' +
          'in `code`, not an absence. `derived` carries the four ratios ' +
          'PostgreSQL deliberately does not keep — it stores counters, ' +
          'because a counter can be subtracted between two readings and a ' +
          'ratio cannot — all cumulative since `stats_reset`, which is ' +
          'reported beside them. `schemaDrift` is the one ASSERTION rather ' +
          'than a measurement: what the driver declares against what the ' +
          'server has, which nothing else in this service checks. **IT ' +
          'ANSWERS 200 WITH available:false WHEN THERE IS NO DATABASE** — ' +
          'persistence.mode defaults to memory, the question was answerable, ' +
          'and `why` says which of three reasons. No connection string is in ' +
          'the reply and nothing here changes anything. Mirrors GET ' +
          '/admin/database.' },
  { path: '/admin-api/risk', group: 'Management API',
    name: 'Risk', specs: ['openapi'],
    what: 'NON-SPEC (#62). GET /admin/risk over JSON: the datasets, a lookup ' +
          'with ?address=, and a page of the realm\'s refused passwords.' },
  { path: '/admin-api/risk/metrics', group: 'Management API',
    name: 'Risk scoring metrics', specs: ['openapi'],
    what: 'NON-SPEC (#62). GET /admin/risk-scoring over JSON.' },
  { path: '/admin-api/geolocation', group: 'Management API',
    name: 'Geolocation', specs: ['openapi'],
    what: 'NON-SPEC (#255). GET /admin/geolocation over JSON.' },
  { path: '/admin-api/risk/upload', group: 'Management API',
    name: 'Risk dataset upload', specs: ['openapi'],
    what: 'NON-SPEC (#215). POST /admin/risk/upload for a machine: the body ' +
          'is the file (application/octet-stream, application/gzip or ' +
          'application/zip), the fields are query parameters; 202 once ' +
          'the file is stored and the version is loading.' },
  { path: '/admin-api/risk/:action', group: 'Management API',
    name: 'Risk actions', specs: ['openapi'],
    what: 'NON-SPEC (#62). import, activate, rollback, delete and ' +
          'accept-terms: the console\'s five forms.' },
  { path: '/admin-api/vc-status', group: 'Management API',
    name: 'Credential status', specs: ['token-status-list', 'openapi'],
    what: 'NON-SPEC. GET /admin/vc/monitor over JSON.' },
  { path: '/admin-api/vc-status/:action', group: 'Management API',
    name: 'Credential status actions', specs: ['openapi'],
    what: 'NON-SPEC. suspend, reinstate and revoke, with { idx }: the ' +
          'console\'s three buttons.' },
  { path: '/admin-api/scheduler', group: 'Management API',
    name: 'Scheduler', specs: ['openapi'],
    what: 'NON-SPEC (#49). Everything /admin/scheduler draws, as JSON: the ' +
          'leader, every registered job with its schedule, state, last run, ' +
          'nextRunAt, nextRunInMs (by the database clock) and nextRunState, ' +
          'per-process rows, the recent runs (job, outcome, page, per) and ' +
          'the queued commands; ?run=<id> for one run. Mirrors GET ' +
          '/admin/scheduler.' },
  { path: '/admin-api/scheduler/:action', group: 'Management API',
    name: 'Scheduler actions', specs: ['openapi'],
    what: 'NON-SPEC (#49). run, with { job, realm?, params? }: a queued run ' +
          'the leader starts at its next tick, 202 with its runId; and ' +
          'step-down: the leader gives up ops.scheduler at its next tick and ' +
          'another node takes it. The console\'s two buttons.' },
  { path: '/admin-api/broadcast', group: 'Management API',
    name: 'Broadcast Announcement', specs: ['openapi'],
    what: 'NON-SPEC (#1086). What GET /admin/broadcast draws: the ' +
          'applications an announcement can be shown in, whether the caller ' +
          'may send it to every realm, the longest message and whether ' +
          'anything can be delivered. Mirrors GET /admin/broadcast.' },
  { path: '/admin-api/broadcast/:action', group: 'Management API',
    name: 'Broadcast Announcement actions', specs: ['openapi', 'ssf'],
    effect: 'sends an announcement to everybody signed in',
    what: 'NON-SPEC (#1086). send, with { message, surfaces, everyRealm }: ' +
          'this service\'s own announcement SET on the receiver streams of ' +
          'the admin console, the user portal and the reports application, ' +
          'drawn as a banner in every tab of them open at the time.' },
  { path: '/admin-api/announcements', group: 'Management API',
    name: 'Console announcements', specs: ['openapi'],
    what: 'NON-SPEC (#1086). What an open console tab collects every ' +
          'ssf.announcementPollMs: the announcements the console\'s ' +
          'receiver took in after the tab\'s first ask.' },
  { path: '/admin-api/mail', group: 'Management API',
    name: 'Mail', specs: ['openapi'],
    what: 'NON-SPEC (#63). What GET /admin/mail draws, as data: the ' +
          'transport this realm sends through and whether it could be ' +
          'built, the From address, where a mailed link points, the outbox ' +
          'counts, every message with its placeholders and this realm\'s ' +
          'languages, and the Mail settings — never a secret. ?template= ' +
          'answers one message\'s wording. Mirrors GET /admin/mail.' },
  // THE MAIL SPECIFICATIONS ARE CLAIMED HERE since the cutover (#446): the
  // console's Mail page that sent a test message through them is drawn from
  // these operations now, and this is where a message is sent.
  { path: '/admin-api/mail/:action', group: 'Management API',
    name: 'Mail actions',
    specs: ['openapi', 'rfc5321', 'rfc3207', 'rfc8314', 'rfc4954', 'rfc5322',
            'rfc6376', 'rfc8463'],
    effect: 'queues a test message, or saves or resets a realm\'s wording',
    what: 'NON-SPEC (#63). test, with { user }: a test message to that ' +
          'person\'s own address (never an address); verify, with { user }: ' +
          'a single-use address verification link to it; save-template and ' +
          'reset-template, with { template, lang, … }: this realm\'s wording ' +
          'of a message, checked when saved. The console\'s three forms.' },
  // #1955 P6: Directory → OpenPGP keys.
  { path: '/admin-api/openpgp', group: 'Management API',
    name: 'OpenPGP keys',
    specs: ['openapi', 'rfc9580', 'rfc9980', 'wkd', 'rfc4880'],
    what: 'NON-SPEC (#1955). What Directory → OpenPGP keys draws: with ' +
          '?user=, that person\'s OpenPGP key, their outstanding ' +
          'registration challenge, their Web Key Directory publication, ' +
          'their S/MIME certificate and how their mail is encrypted; and ' +
          'the realm\'s Web Key Directory switch and domains. Mirrors GET ' +
          '/admin/openpgp.' },
  { path: '/admin-api/openpgp/:action', group: 'Management API',
    name: 'OpenPGP key actions',
    specs: ['openapi', 'rfc9580', 'rfc9980', 'rfc3156', 'rfc8551',
            'rfc5083', 'rfc5084', 'wkd', 'rfc4880', 'rfc9629',
            'rfc9935'],
    effect: 'issues a challenge, registers or removes an OpenPGP key, ' +
            'publishes it, or sets a person\'s mail encryption or S/MIME ' +
            'certificate',
    what: 'NON-SPEC (#1955). challenge, register (publicKey, signed: the ' +
          'person\'s challenge signed with gpg --clearsign), remove, ' +
          'publish, withdraw, mail-encryption (choice) and smime ' +
          '(certificate), each with { user }: what /portal/openpgp offers ' +
          'the person, for them. A key is registered only on the ' +
          'person\'s own proof.' },
  { path: '/admin-api/mail/outbox', group: 'Management API',
    name: 'Mail outbox', specs: ['openapi'],
    what: 'NON-SPEC (#63). What GET /admin/mail/outbox draws: every message ' +
          'this realm queued, whom it was for and what became of it, paged ' +
          'and filtered by state and search — never a body, except a ' +
          'captured message\'s (development) through ?message=. Mirrors GET ' +
          '/admin/mail/outbox.' },
  { path: '/admin-api/mail/outbox/:action', group: 'Management API',
    name: 'Mail outbox actions', specs: ['openapi'],
    effect: 'queues a dead letter again',
    what: 'NON-SPEC (#63). retry, with { message }: a dead letter sent ' +
          'again, a new generation, to the address the entry holds now.' },
  { path: '/admin-api/caches', group: 'Management API',
    name: 'Caches', specs: [],
    what: 'NON-SPEC (#74). Everything /admin/caches draws, as JSON: every ' +
          'registered cache with its size, valid and expired entries, bound, ' +
          'lifetime, settings, hits, misses and hit ratio; with ?cache=, ' +
          'that cache\'s summary and a page of its entries (page, per), ' +
          'each with its realm, key and time left. An unknown name answers ' +
          '200 with found: false. No cached value is in the reply. Mirrors ' +
          'GET /admin/caches.' },
  { path: '/admin-api/worker-pools', group: 'Management API',
    name: 'Worker pools', specs: [],
    what: 'NON-SPEC (#327). Everything /admin/worker-pools draws, as JSON: ' +
          'the request and hosted-surface pools of this node, each a set ' +
          'of worker threads, with its state, current, busy, free, ' +
          'maximum and initial workers, its crashes, failed starts and ' +
          'stops, and its response time. There is no post-quantum pool ' +
          'since #363. In a cluster, every node by name and the totals, ' +
          '?node= for one (#332). Mirrors GET /admin/worker-pools.' },
  { path: '/admin-api/node-health', group: 'Management API',
    name: 'Node health', specs: [],
    what: 'NON-SPEC (#329). Everything /admin/node-health draws, as JSON: ' +
          'the container\'s CPU utilisation and memory from its cgroup, ' +
          'the Node.js memory of every process of this node and their ' +
          'total, the ECS task metadata endpoint\'s figures where there is ' +
          'one, and the machine\'s own figures labelled as such; in a ' +
          'cluster every node by name and the totals, ?node= for one ' +
          '(#332). Mirrors GET /admin/node-health.' },
  { path: '/admin-api/node-health/:action', group: 'Management API',
    name: 'Node health actions', specs: ['openapi'],
    what: 'NON-SPEC (#611). collect-garbage, with { target? }: a full V8 ' +
          'garbage collection in this node\'s front process (front), one ' +
          'of its worker threads (its threadId) or all of them (all, the ' +
          'default), each isolate\'s heap before and after and its pause. ' +
          'A full collection stops the thread it runs in. The page\'s ' +
          'Collect buttons. Mirrors POST /admin/node-health.' },
  { path: '/admin-api/encryption', group: 'Management API',
    name: 'Encryption at rest', specs: ['pkcs11', 'rfc7512'],
    what: 'NON-SPEC. Everything /admin/encryption draws, as JSON: the mode, ' +
          'the key-encryption key (present, DURABLE or EPHEMERAL, and which ' +
          'of the five providers it is read from), the algorithm read out of ' +
          'common/crypto.js\'s own parameter table, the store, the six ' +
          'sealed data classes and the three deliberately unsealed ones each ' +
          'with its reason, and the operation counts. THE TWO KEY FLAGS ARE ' +
          'DIFFERENT QUESTIONS and both are answered: development mode HAS a ' +
          'key-encryption key — an ephemeral one, generated per run, so the ' +
          'request-worker pool can share minted rows — and persists nothing, ' +
          'so a client reading only `present` would report "encrypted" ' +
          'about a service whose key dies with the process. `unclassified` ' +
          'names any label the counters produced that the table has no row ' +
          'for, reported rather than dropped so that a call site added ' +
          'without a row shows up instead of quietly not adding up. NO ' +
          'CIPHERTEXT AND NO PLAINTEXT IS IN THE REPLY and no operation ' +
          'anywhere opens a sealed value on request. Mirrors GET ' +
          '/admin/encryption.' },
  { path: '/admin-api/encryption/:action', group: 'Management API',
    name: 'The data encryption keys\' four acts', specs: [],
    what: 'NON-SPEC, POST, admin:write (#391 P2, P5). rotate-data-keys, ' +
          'reencrypt-data-keys, count-data-keys and rotate-kek, through the ' +
          'one function POST /admin/encryption/data-keys calls: each QUEUES ' +
          'a run of the data-key jobs and answers 202 with its runId and ' +
          'the /admin-api/scheduler address to follow it, or 400 with the ' +
          'refusal. Mirrors POST /admin/encryption/data-keys.' },
  { path: '/admin-api/crypto', group: 'Management API', name: 'Cryptography',
    specs: [],
    what: 'NON-SPEC. Everything /admin/crypto-metadata reports, as JSON: ' +
          'every identity service with what it signs, verifies, encrypts and ' +
          'decrypts; the JWS, JWE, XML signature, XML encryption, ' +
          'canonicalization, COSE and Kerberos algorithm tables; the key ' +
          'material this process holds; the post-quantum posture; and the ' +
          'standards list with an honest coverage note on each. Mirrors GET ' +
          '/admin/crypto-metadata.' },
  { path: '/admin-api/metrics', group: 'Management API', name: 'Metrics',
    specs: [],
    what: 'NON-SPEC. Everything /admin/metrics counts, as JSON: calls by ' +
          'matched route and status class, tokens and artifacts by kind with ' +
          'the state of each, and sessions counted both ways. Mirrors GET ' +
          '/admin/metrics.' },
  { path: '/admin-api/users', group: 'Management API', name: 'Users',
    specs: [],
    what: 'NON-SPEC. Every identity this service has authenticated, filtered ' +
          'and paged; ?user= is the drill-down, with the sessions each holds ' +
          'and the tokens issued on them. A name never seen answers 200 with ' +
          'known:false rather than 404 — it is an answer about the identity, ' +
          'not about the route. Mirrors GET /admin/users.' },
  { path: '/admin-api/users/:action', group: 'Management API',
    name: 'User actions',
    specs: ['rfc4511', 'rfc4519', 'fido-u2f'],
    effect: 'creates an entry under ou=users in the embedded LDAP directory, ' +
            'and sets or issues the credential it is given',
    what: 'NON-SPEC path over the embedded directory. THREE URLs behind the ' +
          'pattern. create puts a person there BEFORE they authenticate — ' +
          'otherwise an entry appears only when somebody presents a ' +
          'credential somewhere in this service — and takes the attributes ' +
          'somebody knows about them, checked against the catalogue GET ' +
          '/admin-api/users/new publishes, with an unknown name REFUSED ' +
          'rather than dropped. invent defaults to TRUE and writes the ' +
          'invented person behind that name, which is what this operation ' +
          'has always done; invent:false records only what was sent. ONE ' +
          'ENTRY PER PERSON: a username already here is refused, whatever ' +
          'protocol brought them and whichever attribute their entry is ' +
          'named by, and an ldapadd under ou=users gets the same refusal as ' +
          'LDAP_ENTRY_ALREADY_EXISTS (68) — all the doors call one function. ' +
          'A CREDENTIAL MAY BE SET IN THE SAME CALL: a password, one ' +
          'generated and returned ONCE, or a single-use activation link ' +
          'returned ONCE; a credential step that fails does not undo the ' +
          'create and says so rather than answering ok:false. set-password ' +
          'sets or replaces one on somebody already here, hashed with scrypt ' +
          'and never readable back — the operation credentials.js has named ' +
          'in two messages since it was written and which did not exist ' +
          'until 2026-09-06. issue-activation mints a link for somebody ' +
          'provisioned with no way in. Creating the entry does not put the ' +
          'name in GET /admin-api/users: that lists identities this service ' +
          'has SEEN authenticate, and this writes what the directory HOLDS. ' +
          'Mirrors POST /admin/users.' },
  { path: '/admin-api/groups', group: 'Management API',
    name: 'Directory groups',
    specs: ['rfc4511', 'rfc4514', 'rfc4519'],
    what: 'NON-SPEC. Every group in the embedded LDAP directory; ?group=<dn> ' +
          'is the drill-down. A process with no directory answers 200 with ' +
          'directory:false and a group that is not there with found:false, ' +
          'because both are answers rather than errors. A GROUP HERE GRANTS ' +
          'NOTHING, with three exceptions: no endpoint decides anything on a ' +
          'group, and the only three that do are admin.readGroup, ' +
          'admin.writeGroup and admin.securityGroup, which say who may use ' +
          'the console. A token CAN ' +
          'carry one — groups.claim is on by default — and carrying a fact ' +
          'is not acting on one. Mirrors GET /admin/groups.' },
  { path: '/admin-api/groups/:action', group: 'Management API',
    name: 'Group actions',
    specs: ['rfc4511', 'rfc4514', 'rfc4519'],
    effect: 'creates an entry under ou=groups in the embedded LDAP ' +
            'directory, and writes membership values onto one',
    what: 'NON-SPEC path over the embedded directory, and NEW ON 2026-09-06 ' +
          '— until then this API could put a PERSON in the directory and had ' +
          'no way to put them in a GROUP, so the only two doors onto a group ' +
          'here were an ldapadd on the raw socket and POST /scim/v2/Groups. ' +
          'TWO URLs behind the pattern. create puts a groupOfNames at ' +
          'cn=<name>,ou=groups, so it is counted as a group by BOTH of the ' +
          'rules /admin/groups applies; the name becomes the cn AND the RDN, ' +
          'so one carrying a character RFC 4514 section 2.4 reserves in a DN ' +
          'is REFUSED rather than escaped, exactly as a username is. Members ' +
          'may be given and each may be a user name or any DN, since a group ' +
          'can hold another group. add-member writes ONE value onto an ' +
          'existing group and is IDEMPOTENT — somebody already listed ' +
          'answers ok with changed:false rather than an error — and it does ' +
          'not create the group as a side effect, because a typo in a name ' +
          'would then be a new group. A MEMBER THAT NAMES NOTHING IS ' +
          'REFUSED: the directory keeps group membership to entries that ' +
          'exist, in both directions, so a delete takes a DN out of every ' +
          'group and a write may not add one that names nothing. The ' +
          'PERSON\'s memberOf follows by itself: it is the directory\'s ' +
          'back-link of the groups that list them (#1622), no client may ' +
          'write it, and it grants nothing of its own. REMOVING a member ' +
          'is not here — it is an ' +
          'ldapmodify, a SCIM PATCH, or POST /admin-api/rbac for the three ' +
          'groups that grant the console. Mirrors POST /admin/groups.' },
  { path: '/admin-api/backup-codes', group: 'Management API',
    name: 'Recovery code settings',
    specs: [],
    what: 'NON-SPEC. The four `backupCodes.*` settings, with the mechanism ' +
          'beside them — the alphabet, the bits per code, how they are ' +
          'generated, how they are compared and how they are stored — read ' +
          'from common/backup_codes.ts rather than written down. **status ' +
          'HAS NO SPECIFICATION COLUMN BECAUSE THERE IS NO SPECIFICATION**: ' +
          'every field in it is a decision this service made. There is no ' +
          'operation that ISSUES a set and none that READS a code; POST ' +
          '/admin-api/users/clear-backup-codes deletes one, which is the ' +
          'only route to a second set. Who holds one is GET ' +
          '/admin-api/users, which reports the counts and never the codes. ' +
          'There is no POST beside this one: the forms post set-many to ' +
          '/admin/config. Mirrors GET /admin/backup-codes.' },
  { path: '/admin-api/totp', group: 'Management API',
    name: 'TOTP MFA settings',
    specs: ['rfc6238', 'rfc4226'],
    what: 'NON-SPEC. The eight `totp.*` settings, with the RFC 6238 ' +
          'algorithm table beside them — read from common/totp.ts rather ' +
          'than written down, so the report cannot describe a digest this ' +
          'service does not compute. Changing the digest, the digits or the ' +
          'period affects NEW enrolments only; the skew window is live for ' +
          'everybody. There is no POST beside this one and that is not a ' +
          'gap: every form on the page posts set-many to /admin/config. ' +
          'Mirrors GET /admin/totp.' },
  { path: '/admin-api/webauthn', group: 'Management API',
    name: 'WebAuthn settings',
    specs: ['webauthn'],
    what: 'NON-SPEC. The `webauthn.*` settings in four kinds — the ' +
          'CEREMONY (RP name, RP ID override, algorithms, user verification, ' +
          'attestation conveyance, timeout), CTAP2 (authenticator ' +
          'attachment, credProps) and POLICY (whether a key ' +
          'may be primary, whether it may be a second factor, how many per ' +
          'person) — with the COSE algorithm table beside them, read from ' +
          'authn/webauthn.js, the module that checks the signature. **ONE IS ' +
          'ENFORCED AND THE REST ARE REQUESTS**: userVerification is checked ' +
          'against the UV flag inside the bytes the authenticator signed. ' +
          'The attestation policy (#105) and the FIDO metadata in force are ' +
          'reported beside them. There is ' +
          'no POST beside this one: the forms post set-many to ' +
          '/admin/config. Mirrors GET /admin/webauthn.' },
  // #2049: the hardware-token mechanisms and OpenPGP, a Protocols page
  // each, and an operation per page.
  { path: '/admin-api/hardware-tokens-settings', group: 'Management API',
    name: 'Hardware token settings',
    specs: ['webauthn', 'ctap21', 'yubico-piv-attestation', 'rfc6030'],
    what: 'NON-SPEC (#2049). The Hardware tokens group: ' +
          'hardwareTokens.hardwareClaims, which decides whether a PKINIT ' +
          'inference and a passkey without trusted attestation still earn ' +
          'hwk, beside what a token register is and what a lost token ' +
          'retires. There is no POST beside this one: the forms post ' +
          'set-many to /admin/config. Mirrors GET ' +
          '/admin/hardware-tokens-settings.' },
  { path: '/admin-api/piv', group: 'Management API',
    name: 'PIV settings',
    specs: ['fips201', 'yubico-piv-attestation'],
    what: 'NON-SPEC (#2049). Every piv.* setting: the attestation roots, ' +
          'whether a PIV profile requires an attestation, the PIN and ' +
          'touch policies, card-authentication sign-in, key escrow and ' +
          'the outside issuers mapped by card UUID. There is no POST ' +
          'beside this one: the forms post set-many to /admin/config. ' +
          'Mirrors GET /admin/piv.' },
  { path: '/admin-api/yubiotp', group: 'Management API',
    name: 'YubiKey OTP settings',
    specs: ['yubico-otp', 'yk-val'],
    what: 'NON-SPEC (#2049). Every yubiotp.* setting: enrolment, the ' +
          'YK-VAL 2.0 verify endpoint and plaintext imports. There is no ' +
          'POST beside this one: the forms post set-many to /admin/config. ' +
          'Mirrors GET /admin/yubiotp.' },
  { path: '/admin-api/oath-tokens', group: 'Management API',
    name: 'OATH token settings',
    specs: ['rfc4226', 'rfc6030'],
    what: 'NON-SPEC (#2049). The hotp.* settings and ' +
          'pskc.allowPlaintextImport: the code length, the two windows and ' +
          'whether product mode accepts a plaintext PSKC seed file. There ' +
          'is no POST beside this one: the forms post set-many to ' +
          '/admin/config. Mirrors GET /admin/oath-tokens.' },
  { path: '/admin-api/ssh-user-ca', group: 'Management API',
    name: 'SSH user certificate settings', specs: [],
    what: 'NON-SPEC (#2049). Every pki.ssh* setting of the realm\'s ' +
          'OpenSSH user CA: its algorithms, the post-quantum rules, the ' +
          'longest certificate with and without hardware evidence, the ' +
          'extensions and the principals. There is no POST beside this ' +
          'one: the forms post set-many to /admin/config. Mirrors GET ' +
          '/admin/ssh-user-ca.' },
  { path: '/admin-api/openpgp-settings', group: 'Management API',
    name: 'OpenPGP settings',
    specs: ['rfc9580', 'rfc9980', 'rfc3156', 'rfc8551', 'rfc5083',
            'rfc5084', 'wkd', 'rfc4880', 'rfc9629', 'rfc9935'],
    what: 'NON-SPEC (#2049). Every openpgp.* setting: the Web Key ' +
          'Directory, the algorithms accepted, the smallest RSA key, the ' +
          'post-quantum rules, the challenge lifetime and the signature ' +
          'clock skew. There is no POST beside this one: the forms post ' +
          'set-many to /admin/config. Mirrors GET /admin/openpgp-settings.' },
  { path: '/admin-api/mfa', group: 'Management API',
    name: 'Who holds a second factor',
    specs: ['rfc6238', 'rfc4226', 'webauthn'],
    what: 'NON-SPEC. One row per person: password, security keys in the ' +
          '`mfa` role, whether an authenticator app is enrolled, and which ' +
          'of the two they will be asked for. `totpUsable: false` is the row ' +
          'to look for — an enrolment this process cannot read, whose holder ' +
          'is REFUSED at the code step rather than let through on one ' +
          'factor. **THE CONSOLE PAGE THIS MIRRORED IS GONE**: /admin/mfa ' +
          'lasted hours before splitting into the mechanism pages ' +
          '/admin/totp and /admin/webauthn and a roster that is now columns ' +
          'on /admin/users. This resource is kept and answers OUT OF THAT ' +
          'VIEW, so there is one tally rather than two scans. Mirrors GET ' +
          '/admin/users, and GET /admin-api/users carries the same facts as ' +
          '`factors` on each row.' },
  { path: '/admin-api/mfa/:action', group: 'Management API',
    name: 'Clear a second factor',
    specs: ['rfc6238', 'webauthn'],
    effect: 'clears an authenticator enrolment or removes a security key',
    what: 'NON-SPEC. Two URLs behind one pattern: clear-totp and clear-key. ' +
          'There is deliberately no ENROL operation — enrolling means being ' +
          'shown a shared secret, and a management API that handed one out ' +
          'would be an administrative door that mints a working second ' +
          'factor for any account. Both actions are also POST ' +
          '/admin-api/users/clear-totp and /clear-key — one switch, two ' +
          'spellings, because the console control moved and a caller\'s ' +
          'script did not. Mirrors POST /admin/users.' },
  { path: '/admin-api/rbac', group: 'Management API', name: 'Admin console ' +
      'roles',
    specs: ['rfc4511', 'rfc4514', 'rfc4519'],
    what: 'NON-SPEC. The three console roles with every grant, the four ' +
          'settings behind the gate, and who the CALLER is. The roles are ' +
          'three ordinary directory groups, so this and an ldapsearch answer ' +
          'about the same entries. Mirrors GET /admin/rbac.' },
  { path: '/admin-api/rbac/:action', group: 'Management API', name: 'Admin ' +
      'role actions',
    specs: ['rfc4511', 'rfc4514', 'rfc4519'],
    effect: 'grants or revokes access to the admin console',
    what: 'NON-SPEC. Two URLs behind one pattern: grant and revoke. IT TAKES ' +
          'A DIFFERENT CREDENTIAL FROM THE CONSOLE IT GRANTS — an access ' +
          'token carrying admin:write rather than a console session — which ' +
          'is what makes it the way back in when nobody holding a role can ' +
          'sign in, a state from which no browser can reach the console at ' +
          'all. IT WAS UNGATED ENTIRELY until ' +
          '2026-09-09, and the consequence was worth stating and is now ' +
          'closed: anybody who could reach this port could grant themselves ' +
          'every role. Granting a role somebody already holds, or revoking ' +
          'one they do not, answers 200 with changed:false. A role is ' +
          'granted only to a person who exists: a name with no directory ' +
          'entry is refused and nothing is written, so that a person ' +
          'created later under that name inherits nothing. Mirrors POST ' +
          '/admin/rbac.' },
  { path: '/admin-api/approvals', group: 'Management API',
    name: 'Pending approvals', specs: ['openapi'],
    what: 'NON-SPEC (#2166, ASVS 5.0.0 2.3.5). What GET /admin/approvals ' +
          'draws: whether two-person approval (admin.dualControl, off by ' +
          'default) is on and in force in this realm, the table of acts ' +
          'it holds, and every administrator act held for a second ' +
          'administrator, pending ones first; ?id= names one. Mirrors GET ' +
          '/admin/approvals.' },
  { path: '/admin-api/approvals/:action', group: 'Management API',
    name: 'Pending approval decisions', specs: ['openapi'],
    effect: 'runs, refuses or withdraws a held administrator act',
    what: 'NON-SPEC (#2166). approve, refuse and withdraw, with { id, ' +
          'reason }. Approve and refuse are a second, different person\'s ' +
          'holding the authority the act needs; an approval asks for a ' +
          'recent sign-in and runs the stored operation through its own ' +
          'handler as the requester\'s act. Withdraw is the requester\'s. ' +
          'Mirrors POST /admin/approvals.' },
  { path: '/admin-api/sessions', group: 'Management API', name: 'Live sessions',
    specs: ['openapi', 'oidc', 'rfc4120', 'rfc4511'],
    what: 'NON-SPEC. Every session this service is holding right now, across ' +
          'the three protocols that have one, filtered by ?q= and ?protocol= ' +
          'and paged with ?page= and ?per=. It is a SEPARATE resource from ' +
          '/admin-api/logout rather than a shape of it: that one answers ' +
          '"what is alice still signed into", keyed on one identity across ' +
          'eleven families, and this one answers "who is signed in at all", ' +
          'which has no user in it. Both read logout/logout.ts, the one ' +
          'model of what a live session is. Every row carries the key and id ' +
          'the revoke takes, the sessionId that GET ' +
          '/admin-api/tokens?session= takes, and an expiryRule saying which ' +
          'of the three arithmetics produced its expiresAt — where 0 means ' +
          'NO EXPIRY and not the epoch. Mirrors GET /admin/sessions.' },
  { path: '/admin-api/sessions/:action', group: 'Management API',
    name: 'Live sessions: end one',
    specs: ['openapi', 'rfc4120', 'rfc4511'],
    effect: 'ends one live session — and on a Kerberos row, every ' +
            'ticket-granting ticket that principal authenticated before now',
    what: 'NON-SPEC path. One action, revoke, and it is terminate() with a ' +
          'selection of one — the SAME function a global logout goes ' +
          'through, so it writes the same audit row and honours ' +
          'logout.kerberosSignOut and logout.ldapDisconnect. It is not one ' +
          'act across the three kinds: a browser session ends with its ' +
          'relying parties notified and its refresh tokens revoked, an LDAP ' +
          'row closes a socket, and a Kerberos row stamps an instant on the ' +
          'PRINCIPAL and still reaches no service ticket already in a cache. ' +
          'Mirrors POST /admin/sessions.' },
  { path: '/admin-api/tokens', group: 'Management API',
    name: 'Issued tokens, assertions and tickets, grouped by issuance',
    specs: ['rfc7009', 'rfc7662', 'oidc', 'saml2', 'saml11', 'rfc4120'],
    what: 'NON-SPEC. Everything issued and still remembered — every JWT, ' +
          'every SAML assertion and every Kerberos ticket — in one list, ' +
          'newest first, filtered by family, kind and state and paged with ' +
          '?page= and ?per=. AN ENTRY IS ONE ISSUANCE rather than one ' +
          'credential since 2026-09-05: OAuth 2.0 and OIDC are the only ' +
          'families that hand back several at once, so those arrive as one ' +
          'entry in `sets` carrying its `members`, and every other family is ' +
          'a set of one. `issued` is the same credentials flattened out of ' +
          '`sets`, so a caller written against the older shape reads what it ' +
          'read; what changed under it is that a page is a whole number of ' +
          'replies. `page`, `pages`, `matched` and `shown` count SETS; ' +
          '`held` and `matchedCredentials` count credentials. Claims and ' +
          'facts only, never the signed artifact. OID4VCI credentials are ' +
          'counted on /admin-api/metrics and are not in this list. Mirrors ' +
          'GET /admin/tokens.' },
  { path: '/admin-api/tokens/set', group: 'Management API',
    name: 'One issuance, and every credential it carried',
    specs: ['rfc6749', 'oidc', 'rfc7009'],
    what: 'NON-SPEC. What GET /admin-api/tokens groups, opened up: the one ' +
          'reply a `setKey` names, and its members in the order they were ' +
          'minted. Addressed by `setKey` and never by the issuer\'s set id, ' +
          'because a set of one has no issuance id at all — its key is ' +
          '`one:<row handle>`, so the key space covers every row of that ' +
          'list and a caller need not know which kind it holds. A key ' +
          'nothing holds answers 200 with `found: false` rather than 404: a ' +
          'set dropped to the registry\'s cap is the ordinary end of its ' +
          'life and not a caller\'s mistake. Mirrors GET /admin/tokens/set.' },
  { path: '/admin-api/tokens/:action', group: 'Management API',
    name: 'Token actions',
    specs: ['rfc7009', 'rfc7662', 'oidc'],
    effect: 'revokes one token, a whole issuance, a whole kind, everything ' +
            'for a subject or an identity, or everything',
    what: 'NON-SPEC path over an RFC 7009 operation. EIGHT URLs behind one ' +
          'pattern: revoke, restore, revoke-set, restore-set, revoke-kind, ' +
          'revoke-subject, revoke-user, revoke-all. It is the SAME ' +
          'revocation set /oauth2/revoke writes to, so introspection, ' +
          'UserInfo and the refresh grant honour it immediately. revoke-set ' +
          'acts on ONE REPLY and writes nowhere new — each member goes ' +
          'through the same act, one at a time — which is what stops ' +
          'somebody revoking two credentials of three and believing the ' +
          'grant is dead while the refresh token left behind mints another. ' +
          'TWO KINDS OF REVOCATION AND THE REPLY SAYS WHICH: a JWT is ' +
          'refused at introspection, UserInfo and the refresh grant, while ' +
          'revoke-artifact marks an assertion, a ticket or an SVID in THIS ' +
          'SERVICE\'S OWN RECORD and reaches its holder not at all, because ' +
          'nothing consults this service when one is presented. ' +
          '`reachedProtocol` and `recordOnly` on a set revocation report the ' +
          'split rather than folding it into one count. A set holding only ' +
          'credentials with no identifier to act on is REFUSED rather than ' +
          'answered "revoked 0". Every restore here is NON-SPEC: no real ' +
          'authorization server can undo a revocation. Mirrors POST ' +
          '/admin/tokens.' },
  // RFC 9728 since the cutover (#446): `load-resource-metadata`, which
  // reads a protected resource's metadata into the new-application form, is
  // this operation's, and the console page that claimed it is gone.
  { path: '/admin-api/applications/:action', group: 'Management API',
    name: 'Application actions',
    specs: ['rfc4511', 'rfc7591', 'rfc7592', 'rfc9700', 'rfc9728',
            'client-id-metadata'],
    effect: 'creates, edits or deletes an entry under ou=applications, which ' +
            'is what RFC 9700 mode then enforces',
    what: 'NON-SPEC path over the embedded directory. Six URLs behind one ' +
          'pattern: create, set, add, remove, revoke-registration, forget. ' +
          'NOT A THIRD STORE — each calls the same function in ' +
          'applications.js that a protocol path and an LDAP modify reach, ' +
          'against the same entries, so a POST here and an ldapmodify are ' +
          'one act arriving by two routes. WHAT MAY BE CHANGED IS DECLARED ' +
          'AND NOT DERIVED: the redirect URIs, grant types, scopes, secret ' +
          'and auth method say what an application is ALLOWED to do and are ' +
          'editable; the counters, the sightings, the kinds and the ' +
          'protocols are what HAPPENED and are refused with a list of what ' +
          'is not, because a call that could rewrite them would make this ' +
          'registry lie about the service\'s own behaviour. ldapmodify still ' +
          'reaches everything, which is deliberate. `create` is how a ' +
          'relying party is configured BEFORE it connects — otherwise an ' +
          'entry only appears when an identifier is accepted — and `forget` ' +
          'is the one operation that loses a fact, which is why it is ' +
          'separate from revoke-registration. `confirm-address` and ' +
          '`discard-address` (2026-09-12) decide a return address a ' +
          'DEVELOPMENT-mode request put on the entry and marked on ' +
          'appReturnAddressObserved: product mode refuses a marked address ' +
          'until it is confirmed, and discarding takes it off. Mirrors POST ' +
          '/admin/applications.' },
  { path: '/admin-api/applications', group: 'Management API',
    name: 'Applications',
    specs: ['rfc4511', 'rfc7591'],
    what: 'NON-SPEC. Every application this service has been asked about, as ' +
          'JSON: OAuth clients, OpenID Connect relying parties, SAML 2.0 and ' +
          '1.1 service providers, WS-Federation applications, WS-Trust ' +
          'relying parties, the OpenID4VP verifier and Kerberos services, ' +
          'one per unique identifier. Filtered by ?q= and ?kind= and paged ' +
          'with ?page= and ?per=; ?application=<id> answers with one of ' +
          'them, every attribute of its directory entry and what the ' +
          'published schema says each attribute is, its own list paged under ' +
          '?attributesPage=. The entries ARE the registry — they live under ' +
          'ou=applications and nothing caches them — so this reply reflects ' +
          'an ldapmodify made a second earlier. POST ' +
          '/admin-api/applications/{action} writes: create, set, add, ' +
          'remove, revoke-registration and forget, each calling the same ' +
          'function a protocol path or an LDAP modify reaches, so they are ' +
          'not a third store. What they will not change is the derived half ' +
          '— the counters and the sightings — which is refused with a list ' +
          'of what is editable. Note that ?kind= does not partition the ' +
          'list, since a record commonly carries two. Mirrors GET and POST ' +
          '/admin/applications.' },
  { path: '/admin-api/users/app-passwords', group: 'Management API',
    name: 'One person\'s app passwords', specs: ['rfc4513', 'rfc7617'],
    what: 'NON-SPEC (#101). The app passwords a person holds, PAGED (`page`, ' +
          '`per`): each one\'s public id, name, the password-only doors it ' +
          'is scoped to, when and by whom it was made, and when and where it ' +
          'was last used — never the password and never its hash — and ' +
          'which of the five doors refuse the person\'s own password. POST ' +
          '/admin-api/users/create-app-password makes one, returned once; ' +
          '/admin-api/users/revoke-app-password takes one away. Mirrors the ' +
          'App passwords block on the person\'s /admin/users page.' },
  { path: '/admin-api/users/devices', group: 'Management API',
    name: 'One person\'s devices', specs: ['oidc-native-sso'],
    what: 'NON-SPEC (#130). The person\'s entries in ou=devices: id, DN, ' +
          'label, the applications that used each, whether it holds a ' +
          'Native SSO secret and whether that secret\'s session is live. ' +
          'POST /admin-api/users/remove-device removes one. Mirrors the ' +
          'Devices block on the person\'s /admin/users page.' },
  { path: '/admin-api/users/certificates', group: 'Management API',
    name: 'One person\'s stored certificates', specs: ['rfc5280'],
    what: 'NON-SPEC (#1061). Each certificate stored in the person\'s ' +
          'userCertificate: the SHA-256 of its DER, its subject, issuer, ' +
          'serial and validity. A certificate from an outside authority ' +
          'signs its holder in only as the one entry storing it; POST ' +
          '/admin-api/users/add-certificate stores one and ' +
          '/remove-certificate takes it away. Mirrors the Stored ' +
          'certificates block on the person\'s /admin/users page.' },
  { path: '/admin-api/devices', group: 'Management API',
    name: 'The device register', specs: ['oidc-native-sso', 'openapi'],
    what: 'NON-SPEC (#164, #218). GET /admin/devices over JSON: every ' +
          'device in the realm, paged (devicesPaging) and filtered by q, ' +
          'ownerKind, owner, application, compliance, attestation, keyKind ' +
          'and status; ?device= is one device, found or not.' },
  { path: '/admin-api/devices/:action', group: 'Management API',
    name: 'Device register actions', specs: ['openapi'],
    effect: 'registers, edits or removes a device, adds or removes a key, ' +
            'sets its compliance, or marks it compromised or restores it',
    what: 'NON-SPEC (#164, #218). create, update, remove, add-key, ' +
          'remove-key, set-compliance and set-status: the console\'s seven ' +
          'forms. A key is recorded as proven by nobody and self-asserted.' },
  { path: '/admin-api/device-compliance', group: 'Management API',
    name: 'The device compliance feed (MDM / posture)',
    specs: ['caep', 'openapi'],
    effect: 'sets the compliance of one device or a batch',
    what: 'NON-SPEC (#164 decision 2). An MDM or posture feed reports ' +
          'device compliance — one report or up to ' +
          'devices.complianceFeedMaxReports, each naming its device by id, ' +
          'key thumbprint or certificate — with an access token carrying ' +
          'the PROTECTED device:compliance scope (#110: issued only to a ' +
          'client that declares it, in both modes) and no admin scope; ' +
          'an admin:write token is refused. Source mdm, the client as ' +
          'actor; a change sends CAEP device-compliance-change.' },
  { path: '/admin-api/pep-audit', group: 'Management API',
    name: 'A remote PEP\'s decision records',
    specs: ['xacml30', 'openapi'],
    effect: 'records a batch of decisions a remote PEP made as audit rows',
    what: 'NON-SPEC (#1827). A remote XACML PEP pushes the records of the ' +
          'decisions it made in its own process — /protected enforcements, ' +
          'the AuthZEN evaluations it decided, never one it forwarded, and ' +
          'its reverse proxy\'s requests to a route — ' +
          'at least once and in order, up to 500 a batch, each acknowledged ' +
          'by its seq. The token carries the PROTECTED xacml:pep-audit ' +
          'scope and nothing else here takes it: the PEP\'s own RFC 7523 ' +
          'self-assertion through the seeded public client sts-remote-pep, ' +
          'bound to its certificate, issued and honoured only while its ' +
          'entry is in the remote PEPs\' group (REMOTE_PEPS). The PEP must ' +
          'be registered in the realm. Rows xacml.remote.enforcement, ' +
          'authzen.remote.decision and, for the reverse proxy\'s requests, ' +
          'xacml.remote.proxy on /admin/audit.' },
  { path: '/admin-api/device-registration', group: 'Management API',
    name: 'Device registration', specs: ['openapi'],
    what: 'NON-SPEC (#218). GET /admin/device-registration over JSON: the ' +
          'enrolment methods and which are built, the recognition kinds, ' +
          'the vocabularies and the Devices settings.' },
  { path: '/admin-api/service-accounts', group: 'Management API',
    name: 'Service accounts and their rotation', specs: ['openapi'],
    what: 'NON-SPEC (#221). GET /admin/service-accounts over JSON: every ' +
          'service account (a person entry carrying stsServiceAccount) ' +
          'with its push destination, when its password last rotated and ' +
          'is next due, and how many rotations in a row failed; the ' +
          'realm\'s rotation settings and the totals. No secret value.' },
  { path: '/admin-api/ownership', group: 'Management API',
    name: 'Who owns an object, and whether its owners may administer it',
    specs: ['openapi'],
    what: 'NON-SPEC (#607). One role, group, service account or ' +
          'application: its owners, whether it is closed to them — so they ' +
          'may not read or change it with owner:read and owner:write — and ' +
          'why, the administrator\'s mark among the reasons. The facts the ' +
          'access-control policy\'s owner rule decides on.' },
  { path: '/admin-api/ownership/:action', group: 'Management API',
    name: 'Close an object to its owners, or open it again',
    specs: ['openapi'],
    what: 'NON-SPEC (#607). set-protected: the administrator\'s mark, ' +
          'stsOwnerProtected on the object\'s own entry — the Closed to its ' +
          'owners checkbox on each Owners tab of the console.' },
  { path: '/admin-api/devices/monitor', group: 'Management API',
    name: 'The device register, counted', specs: ['openapi'],
    what: 'NON-SPEC (#218). GET /admin/devices/monitor over JSON: the ' +
          'counts and the day-by-day timeline of registrations, removals ' +
          'and evictions (?days=).' },
  { path: '/admin-api/users/self-issued-subjects', group: 'Management API',
    name: 'One person\'s self-issued (SIOPv2) subjects', specs: ['siopv2'],
    what: 'NON-SPEC (#129). The DIDs and JWK thumbprints enrolled for a ' +
          'person, each with its label, who enrolled it and how (proved by ' +
          'the person\'s wallet, or by value), and a did:web with its ' +
          'pinned keys (#693), beside whether oid4vp.signInSelfIssued is ' +
          'on. POST /admin-api/users/enrol-self-issued-subject enrols one ' +
          'by value, fetching a did:web\'s document to pin its keys; ' +
          '/admin-api/users/remove-self-issued-subject takes one away. ' +
          'Mirrors the Self-issued IDs block on the person\'s /admin/users ' +
          'page.' },
  { path: '/admin-api/users/published-dids', group: 'Management API',
    name: 'One person\'s published DIDs', specs: ['did-core'],
    what: 'NON-SPEC (#1291). Each did:web this realm publishes for a ' +
          'person: its random id, the DID, its document\'s address, who ' +
          'holds its key (wallet, realm or download), its state, and every ' +
          'version with its keys and what authorized it, never a private ' +
          'key. POST /admin-api/users/deactivate-published-did deactivates ' +
          'one; an administrator never creates or changes one. Mirrors the ' +
          'Published DIDs block on the person\'s /admin/users page.' },
  { path: '/admin-api/users/verifications', group: 'Management API',
    name: 'One person\'s identity verifications', specs: ['oidc-ida'],
    what: 'NON-SPEC (#127). The identity verifications recorded for a ' +
          'person, PAGED (`page`, `per`), newest first: each one\'s id, ' +
          'source (admin, wallet, certificate), who recorded it, the ' +
          'verification element and the claims it covered with their ' +
          'verified values, beside the vocabularies a record is made from. ' +
          'POST /admin-api/users/record-verification records one; ' +
          '/admin-api/users/remove-verification takes one away. Mirrors the ' +
          'Identity verifications block on the person\'s /admin/users page.' },
  { path: '/admin-api/users/new', group: 'Management API',
    name: 'New user form', specs: ['rfc4511', 'rfc4519'],
    what: 'NON-SPEC. THE CLOSED ATTRIBUTE CATALOGUE A CREATE TAKES, as JSON: ' +
          'every attribute a person in this directory may be given, each ' +
          'naming the claim it reaches in an issued token or credential and ' +
          'the document its name comes from — which matters because this ' +
          'directory has NO SCHEMA and would refuse none of them anywhere — ' +
          'plus the ou=users container a new person would land in (THIS ' +
          'REALM\'S, because the directory is per realm) and the four ways ' +
          'they can be given a way in. uid is not on the list because it IS ' +
          'the username, and userPassword is not because a password goes ' +
          'through the credential option so that it is hashed rather than ' +
          'written down. IT CREATES NOBODY: the create is POST ' +
          '/admin-api/users/create, and this is the list that call validates ' +
          'against — an attribute name not on it is refused and the whole ' +
          'create fails, so a caller that reads this first cannot be told ' +
          'afterwards that half of what it sent was ignored. Mirrors GET ' +
          '/admin/users/new.' },
  { path: '/admin-api/groups/new', group: 'Management API',
    name: 'New group form', specs: ['rfc4511', 'rfc4519'],
    what: 'NON-SPEC. What a group may be created with, as JSON: each field ' +
          'of the create and whether the create refuses without it — the ' +
          'cn is required, the description, the address and the members ' +
          'are not — plus the ou=groups container a new group would land ' +
          'in, THIS REALM\'S. IT CREATES NOTHING: the create is POST ' +
          '/admin-api/groups/create. Mirrors GET /admin/groups/new.' },
  { path: '/admin-api/roles/new', group: 'Management API',
    name: 'New role form', specs: ['rfc4511'],
    what: 'NON-SPEC. What a role may be created with, as JSON: each field ' +
          'of the create and whether the create refuses without it — the ' +
          'name is required, the rest are not — plus the container roles ' +
          'are stored in and the applications a role may be for. IT ' +
          'CREATES NOTHING: the create is POST ' +
          '/admin-api/roles/create-role. Mirrors GET /admin/roles/new.' },
  { path: '/admin-api/devices/new', group: 'Management API',
    name: 'New device form', specs: ['rfc4511'],
    what: 'NON-SPEC. What a device may be registered with, as JSON: each ' +
          'field of the create and whether the create refuses without it ' +
          '— the owner is required, the rest are not — plus the closed ' +
          'sets its choices come from. IT REGISTERS NOTHING: the create ' +
          'is POST /admin-api/devices/create. Mirrors GET ' +
          '/admin/devices/new.' },
  { path: '/admin-api/attribute-sources/new', group: 'Management API',
    name: 'New attribute source form', specs: ['rfc4511'],
    what: 'NON-SPEC. What an attribute source may be added with, as JSON: ' +
          'each field of the create and whether the create refuses without ' +
          'it — the id, the host, the database, the user, the table, its ' +
          'key column and at least one column mapping are required, the ' +
          'rest have defaults — plus the closed sets its choices come ' +
          'from. IT ADDS NOTHING: the create is POST ' +
          '/admin-api/attribute-sources/add-source. Mirrors GET ' +
          '/admin/attribute-sources/new.' },
  { path: '/admin-api/secret-destinations/new', group: 'Management API',
    name: 'New secret destination form', specs: ['rfc4511'],
    what: 'NON-SPEC. What a secret push destination may be added with, as ' +
          'JSON: each field of the create and whether the create refuses ' +
          'without it — the identifier and the provider always, and some ' +
          'only for some providers (requiredWhen): the write credential ' +
          'for all but file, the region for aws, the endpoint for azure ' +
          'and vault, the directory for file. IT ADDS NOTHING: the create ' +
          'is POST /admin-api/secret-destinations/add-destination. Mirrors ' +
          'GET /admin/secret-destinations/new.' },
  { path: '/admin-api/policies/new', group: 'Management API',
    name: 'New policy form', specs: ['rfc4511'],
    what: 'NON-SPEC. The kinds a named policy may be made of and, for the ' +
          'kind asked, each field of its save and whether the save ' +
          'refuses without it — the name always, because a save with no ' +
          'name changes the default policy, and each field the save ' +
          'refuses empty. IT SAVES NOTHING: a named policy ' +
          'is the kind\'s save act under a name the realm does not hold ' +
          'yet. Mirrors GET /admin/policies/new.' },
  { path: '/admin-api/applications/new', group: 'Management API',
    name: 'New application form', specs: ['rfc4511', 'rfc7591'],
    what: 'NON-SPEC. THE TWO CLOSED VOCABULARIES A CREATE TAKES, as JSON: ' +
          'the eight kinds and the fourteen protocol families an application ' +
          'may be DECLARED for, each with what it means, plus the ' +
          'ou=applications container a new entry would land in — THIS ' +
          'REALM\'S, because the directory is per realm — how many it will ' +
          'hold, and the attributes a create cannot take but set/add/remove ' +
          'can. IT CREATES NOTHING: the create is POST ' +
          '/admin-api/applications/create, and this is the list that call ' +
          'validates against, published so a caller learns what it may send ' +
          'from the service rather than from a copy in a document. Declaring ' +
          'a family grants and refuses nothing — no endpoint reads ' +
          'appAllowedProtocol. Mirrors GET /admin/applications/new.' },
  { path: '/admin-api/authorization-servers', group: 'Management API',
    name: 'Authorization servers',
    specs: ['rfc8414', 'oidc-discovery', 'rfc9700'],
    what: 'NON-SPEC. Every authorization server profile as JSON, paged, each ' +
          'with its overrides, its removals, the two URLs it is published at ' +
          'and its DRIFT — the members whose published value does not ' +
          'describe this service. ?profile=<id> returns one. Mirrors GET ' +
          '/admin/authorization-servers.' },
  { path: '/admin-api/authorization-servers/:action', group: 'Management API',
    name: 'Authorization server actions', specs: ['rfc8414', 'rfc9700'],
    effect: 'changes what a discovery document publishes, on the next fetch',
    what: 'NON-SPEC. Five URLs behind one pattern: create, set, remove, ' +
          'reset, delete. ANY MEMBER NAME IS ACCEPTED, including one this ' +
          'service has never heard of — the difference between this and the ' +
          'applications registry, which refuses an attribute outside its ' +
          'schema, and it is deliberate: that schema is a contract about ' +
          'what an entry carries and this is a way to publish something a ' +
          'client did not expect. `remove` and `reset` are not the same ' +
          'operation: reset undoes an override, remove publishes an ABSENCE, ' +
          'and a client that cannot find a member learns nothing rather than ' +
          'learning the capability is missing. Mirrors POST ' +
          '/admin/authorization-servers.' },
  { path: '/admin-api/risc', group: 'Management API', name: 'RISC',
    specs: ['openapi', 'risc', 'ssf'],
    what: 'GET /admin/risc and /admin/risc-accounts over JSON: the fourteen ' +
          'event types opened out member by member, every account this ' +
          'service has been told anything about with the THREE states RISC ' +
          'tracks and a count per event type, and which streams would take a ' +
          'RISC event at all. The register outlives the account it ' +
          'describes, which makes this the only place a PURGED account is ' +
          'still visible — the directory cannot supply it, because the entry ' +
          'is gone.' },
  { path: '/admin-api/risc/accounts', group: 'Management API',
    name: 'RISC accounts', specs: ['openapi', 'risc', 'ssf'],
    what: 'What /admin/risc-accounts draws, as JSON: the register searched ' +
          'with ?acctq= and paged with ?accountsPage=, the per-RECEIVER ' +
          'statistics beside it (?rappq=), or ONE account with ?account= — ' +
          'the events actually sent about it, in order, with the jti and the ' +
          'stream each went out on. It exists because that page is a page of ' +
          'the console and one operation cannot mirror two pages; the GET ' +
          'above mirrors /admin/risc. The search reaches identifiers the ' +
          'account NO LONGER HAS, because identifier-changed is an event ' +
          'about the key itself and the address a caller is holding is ' +
          'routinely the superseded one. Mirrors GET /admin/risc-accounts.' },
  { path: '/admin-api/risc/:action', group: 'Management API',
    name: 'Emit a RISC event, or reset an account\'s RISC state',
    specs: ['openapi', 'risc', 'rfc8417', 'rfc9493'],
    what: 'emit, reset-account and clear — the same three the console\'s ' +
          'forms post, through the same action function, with the action ' +
          'taken from the URL instead of a hidden input. `emit` composes the ' +
          'account subject in the format risc.subjectFormat names and sends ' +
          'on every stream that both delivers the type and covers it; a type ' +
          'no stream takes is NOT an error. AN ACCOUNT THIS SERVICE HAS ' +
          'NEVER HELD IS ACCEPTED, which is the opposite of what the CAEP ' +
          'emit does with an unknown session — a session identifier this ' +
          'service never minted is one it can compose no subject from, and ' +
          'an account is a person, and RISC is aimed ACROSS providers so the ' +
          'account a receiver is warned about is usually one it has never ' +
          'seen. THERE IS DELIBERATELY NO WAY TO DISABLE OR DELETE AN ' +
          'ACCOUNT FROM HERE: emitting an account-disabled SAYS an account ' +
          'was disabled and does not disable one, and an API that did both ' +
          'would merge the two acts RISC exists to separate. It awaits, ' +
          'because emitting signs a JWS and then POSTs it.' },
  { path: '/admin-api/scim', group: 'Management API', name: 'SCIM',
    specs: ['rfc7643', 'rfc7644', 'openapi'],
    what: 'Everything /admin/scim shows, over JSON: the counters, the ' +
          'endpoint list, what SCIM here will not do, the reachable ' +
          'negatives and the whole attribute mapping. READ-ONLY, and the ' +
          'second of the two operations here with no POST beside it — the ' +
          'other is the audit log. In both cases that is the parity rule ' +
          'holding: the console page carries no control either, because ' +
          'everything about SCIM that can be changed is a configuration row ' +
          'and POST /admin-api/config/set is already the operation for it.' },
  { path: '/admin-api/scim/monitor', group: 'Management API',
    name: 'SCIM traffic', specs: ['rfc7643', 'rfc7644', 'openapi'],
    what: 'What GET /admin/scim/monitor draws: the call totals, one row per ' +
          'operation with its successes, failures, latency and bytes, one ' +
          'row per resource type, one row per authenticated client, the ' +
          'schemes with the ones at zero, the status/scimType tables and the ' +
          'last fifty requests. READ-ONLY, and the parity rule holding ' +
          'rather than being broken: the page it mirrors has no control ' +
          'either, because a reset was REFUSED — a console that could zero ' +
          'its own monitoring would make every number on it a number ' +
          'somebody might have zeroed. An absent measurement is null and ' +
          'never 0 throughout: `successRate`, `averageMs` and `maxMs` are ' +
          'null where nothing has been called, because an average over no ' +
          'samples is absent and a 100% success rate on nothing is the most ' +
          'misleading figure this reply could carry.' },
  { path: '/admin-api/ssf/transmitters', group: 'Management API',
    name: 'Signals from partners', specs: ['openapi', 'ssf'],
    what: 'GET /admin/ssf/transmitters over JSON (#153, #373). The acts are ' +
          'POST /admin-api/federation/signals-*.' },
  { path: '/admin-api/ssf', group: 'Management API', name: 'Shared Signals',
    specs: ['openapi', 'ssf', 'rfc8417'],
    what: 'GET /admin/ssf over JSON: the streams, their subjects, their ' +
          'queues and their counters, the event types this transmitter ' +
          'offers, and what its own receiver has taken in. No Security Event ' +
          'Token in the reply carries a credential — a SET is signed and its ' +
          '`aud` is the stream, which is the whole of what makes it safe to ' +
          'publish here.' },
  { path: '/admin-api/deliveries', group: 'Management API',
    name: 'Outbound deliveries',
    specs: ['openapi', 'oidc-bclogout', 'oidc-ciba',
            'oidc-provider-commands'],
    what: 'GET /admin/deliveries over JSON (#151): each kind\'s counts and ' +
          'rows, narrowed by ?state=, ?kind= and ?q=.' },
  { path: '/admin-api/deliveries/:action', group: 'Management API',
    name: 'Retry an outbound delivery',
    specs: ['openapi', 'oidc-bclogout', 'oidc-ciba',
            'oidc-provider-commands'],
    what: 'retry: a dead letter of any kind sent again as a new generation ' +
          '(#151).' },
  { path: '/admin-api/ssf/dead-letters', group: 'Management API',
    name: 'Dead letters', specs: ['openapi', 'ssf', 'rfc8935'],
    what: 'GET /admin/ssf/dead-letters over JSON: this realm\'s dead-letter ' +
          'queues counted by cause, error code, receiver status, event type, ' +
          'time and stream, and the letters narrowed by ?dlq=, ?dlstream= ' +
          'and ?dlcause= and paged by ?lettersPage= — the counts stay the ' +
          'whole realm\'s whatever is narrowed. `process` is the answering ' +
          'process\'s push cap and sweeps. No token is returned. Read-only; ' +
          'POST /admin-api/ssf/revive and /clear-dead-letters are the ' +
          'controls.' },
  { path: '/admin-api/signals', group: 'Management API',
    name: 'Signals received', specs: ['openapi', 'ssf', 'caep', 'risc'],
    what: 'GET /admin/signals over JSON: every Security Event Token ' +
          'DELIVERED to this service\'s own admin console in the realm the ' +
          'request was made in, searched with ?sigq= and paged with ' +
          '?receivedPage=, beside the state of the stream that delivers ' +
          'them. THE RECEIVING HALF, and it is a resource of its own rather ' +
          'than a member of /admin-api/ssf for one reason: that one is the ' +
          'TRANSMITTER\'s view — the streams and what went out on each — and ' +
          'this one goes empty when delivery is broken while that one does ' +
          'not, which is the disagreement worth being able to see. The token ' +
          'itself is not in the reply: it is 1-4kB of base64url per row. ' +
          'READ `status.why` BEFORE CONCLUDING NOTHING HAPPENED — an empty ' +
          'inbox has five causes and only one of them is that.' },
  { path: '/admin-api/signals/:action', group: 'Management API',
    name: 'Clear the console\'s Shared Signals inbox',
    specs: ['openapi', 'ssf'],
    what: 'clear — the one control on /admin/signals, through the same ' +
          'action function, with the action taken from the URL instead of a ' +
          'hidden input. IT DROPS WHAT IS HELD AND NOTHING ELSE: the stream ' +
          'is untouched and goes on delivering (tearing that down is ' +
          'POST /admin-api/ssf/delete-stream), and every delivery\'s ' +
          '`ssf.event.receive` row in the audit log stays, there being no ' +
          'clear operation for that anywhere.' },
  { path: '/admin-api/caep', group: 'Management API', name: 'CAEP',
    specs: ['openapi', 'caep', 'ssf'],
    what: 'GET /admin/caep and /admin/caep-sessions over JSON: the eight ' +
          'event types opened out member by member, every session this ' +
          'service has held with the CAEP state it is in and a count per ' +
          'event type, and which streams would take a CAEP event at all. The ' +
          'register outlives the session it describes, which is what makes ' +
          'this the only place a REVOKED session is still visible.' },
  { path: '/admin-api/caep/sessions', group: 'Management API',
    name: 'CAEP sessions', specs: ['openapi', 'caep', 'ssf'],
    what: 'What /admin/caep-sessions draws, as JSON: the register searched ' +
          'with ?sessq= and paged with ?sessionsPage=, the per-RECEIVER ' +
          'statistics beside it (?appq=, ?applicationsPage=), or ONE session ' +
          'with ?session= — the events actually sent about it, in order, ' +
          'with the jti and the stream each went out on. It exists because ' +
          'that page is a page of the console and one operation cannot ' +
          'mirror two pages; the GET above mirrors /admin/caep. NOT the same ' +
          'list as GET /admin-api/sessions, which is what is LIVE: this ' +
          'register outlives the session, which is the whole point of it. ' +
          'Mirrors GET /admin/caep-sessions.' },
  { path: '/admin-api/caep/:action', group: 'Management API',
    name: 'Emit a CAEP event, or reset a session\'s CAEP state',
    specs: ['openapi', 'caep', 'rfc8417', 'rfc9493'],
    what: 'emit, reset-session and clear — the same three the console\'s ' +
          'forms post, through the same action function, with the action ' +
          'taken from the URL instead of a hidden input. `emit` composes ' +
          'SSF\'s COMPLEX subject from the session named and sends on every ' +
          'stream that both delivers the type and covers that subject; a ' +
          'type no stream takes is NOT an error, because "the event happened ' +
          'and nobody had asked to hear about it" is a different fact from a ' +
          'failure and is the one that is usually true. THERE IS ' +
          'DELIBERATELY NO WAY TO END A SESSION FROM HERE: emitting a ' +
          'session-revoked SAYS a session was revoked and does not revoke ' +
          'one, and an API that did both would merge the two acts CAEP ' +
          'exists to separate. It awaits, like the Shared Signals action ' +
          'beside it, because emitting signs a JWS and then POSTs it.' },
  { path: '/admin-api/ssf/:action', group: 'Management API',
    name: 'Change a stream, or transmit an event',
    specs: ['openapi', 'ssf', 'rfc8935', 'rfc8936'],
    what: 'status, transmit, delete, revive, clear-dead-letters and verify ' +
          '— the actions the ' +
          'console\'s forms post, through the same action function, with the ' +
          'action taken from the URL instead of a hidden input. THERE IS ' +
          'DELIBERATELY NO `create`: a stream carries a delivery endpoint ' +
          'this service will DIAL, and the one place that URL may come from ' +
          'is a receiver that asked for it at POST /ssf/stream — an API that ' +
          'could mint one would be a second, ungated door onto the outbound ' +
          'request. It is also the ONE action handler in this API that ' +
          'awaits: transmitting signs a JWS, possibly on libuv\'s thread ' +
          'pool, and then POSTs it, and answering before either had happened would ' +
          'be reporting "sent" about nothing.' },
  { path: '/admin-api/spiffe', group: 'Management API', name: 'The SPIFFE ' +
      'trust domain',
    specs: ['openapi', 'spiffe-bundle'],
    what: 'GET /admin/spiffe over JSON: the authorities, the bundle and its ' +
          'sequence, the federated trust domains, and which of the four gRPC ' +
          'listeners bound. No private key is in the reply — the authority ' +
          'CERTIFICATE is published, the way GET /tls/server-certificate ' +
          'publishes that one.' },
  { path: '/admin-api/spiffe/:action', group: 'Management API',
    name: 'Rotate an authority, or set a federated bundle',
    specs: ['openapi', 'spiffe-bundle'],
    what: 'rotate, federation-set and federation-remove — the same three the ' +
          'console\'s forms post, through the same action function, with the ' +
          'action taken from the URL instead of a hidden input. Rotating ' +
          'PREPENDS an authority and keeps the old one published, so SVIDs ' +
          'already issued go on verifying; it is also the only way to add ' +
          'one, since AppendBundle on the SPIRE Server API is refused.' },
  { path: '/admin-api/spiffe/entries', group: 'Management API',
    name: 'The registration entries',
    specs: ['openapi', 'spiffe-id'],
    what: 'GET /admin/spiffe/entries over JSON, filtered and paged, with ' +
          '?entry= for one of them and its directory entry. The entries ARE ' +
          'the registry: they live under ou=entries,ou=spiffe and nothing ' +
          'caches them, so an ldapmodify is visible here on the next call.' },
  { path: '/admin-api/spiffe/entries/:action', group: 'Management API',
    name: 'Create, change or delete a registration entry',
    specs: ['openapi', 'spiffe-id'],
    what: 'create, update and delete, calling the same functions the ' +
          'console\'s forms and the SPIRE Server API\'s BatchCreateEntry do ' +
          '— three doors onto one store. Three refusals and no others: a ' +
          'SPIFFE ID that is not one, one in another trust domain, and one ' +
          'under the reserved /spire path.' },
  { path: '/admin-api/spiffe/agents', group: 'Management API', name: 'The ' +
      'attested agents',
    specs: ['openapi', 'spire-server-api'],
    what: 'GET /admin/spiffe/agents over JSON, filtered and paged, with ' +
          '?agent= for one of them. A RECORD rather than configuration — ' +
          'everything on these entries was written by this service when an ' +
          'agent attested, and none of it was verified.' },
  { path: '/admin-api/spiffe/agents/:action', group: 'Management API',
    name: 'Ban, unban or forget an agent, or mint a join token',
    specs: ['openapi', 'spire-server-api'],
    what: 'ban, unban, delete and join-token. The ban is ENFORCED at ' +
          'AttestAgent, which is what keeps it from being a lie; delete is ' +
          'forgetting rather than revoking, since the agent reappears the ' +
          'moment it attests again. join-token mints a join token for a ' +
          'sidecar agent (#324), answered once, its alias `agentId`.' },
  { path: '/admin-api/spiffe/brokers', group: 'Management API',
    name: 'The SPIFFE Broker API\'s brokers',
    specs: ['openapi', 'spiffe-broker-api'],
    what: 'GET /admin/spiffe/brokers over JSON, filtered and paged: each ' +
          'broker SPIFFE ID in spiffe.brokers, the workload references it ' +
          'may use, and where the realm\'s Broker endpoint is bound (#170).' },
  { path: '/admin-api/spiffe/brokers/:action', group: 'Management API',
    name: 'Authorize or remove a SPIFFE broker',
    specs: ['openapi', 'spiffe-broker-api'],
    what: 'set and remove. set writes a broker and the reference types it ' +
          'may use (pid, k8s, *) into spiffe.brokers in the realm; remove ' +
          'takes it off, and its next call is refused PERMISSION_DENIED.' },
  { path: '/admin-api/delegation', group: 'Management API',
    name: 'Delegation',
    specs: ['ms-sfu', 'rfc4120', 'ws-trust', 'rfc8693'],
    what: 'NON-SPEC. Every delegation this service has performed or REFUSED, ' +
          'as JSON: eight mechanisms across Kerberos, WS-Trust and OAuth 2.0 ' +
          'Token Exchange in one model, each naming the initial identity, ' +
          'the intermediary acting for them and the target reached. Filtered ' +
          'by type, mode, outcome, protocol and free text and paged with ' +
          '?page= and ?per=. Read `mode` first: an `impersonation` leaves ' +
          'nothing in the credential to say a middle tier was involved, so ' +
          'this is the only place that fact will ever be. A refused act ' +
          'carries the KDC\'s own reason and appears in no other resource ' +
          'here. Besides the paged acts the reply carries `chains` — the ' +
          'distinct (mechanism, initial, intermediary, target) tuples among ' +
          'what matched, one per edge — and `policy`, who may delegate to ' +
          'whom before anybody has tried. RESUME BY `at`, not by `seq` ' +
          '(#465). `seq` is unique and never reused and rises within each ' +
          'process, but each worker thread numbers from a block of its ' +
          'own, so it is not one order across them. READ ONLY, one ' +
          'of the two resources here that is: everything on it is an ' +
          'observation or somebody else\'s configuration, so there is ' +
          'nothing to change. Mirrors GET /admin/delegation.' },
  { path: '/admin-api/delegation/policy', group: 'Management API',
    name: 'Delegation policy (WS-Trust and token exchange)',
    specs: ['ws-trust', 'rfc8693', 'ms-sfu'],
    what: 'NON-SPEC (#108). Who may act for whom at WS-Trust OnBehalfOf / ' +
          'ActAs and the RFC 8693 token exchange, as JSON: Kerberos\'s model ' +
          'on application entries — appAllowedToDelegateTo on the ' +
          'intermediary, appAllowedToActOnBehalfOf on the target, ' +
          'appDelegationSubjectGroup and appDelegationSemantics — and the ' +
          'people carrying stsNotDelegated or stsMayAct. Three paged lists. ' +
          'Read only; the attributes are edited through ' +
          '/admin-api/applications/set, /add, /remove or /update-fields, ' +
          'and /admin-api/users/set-not-delegated and /set-may-act. ' +
          'Mirrors GET /admin/delegation.' },
  { path: '/admin-api/permissions', group: 'Management API',
    name: 'Delegated permissions',
    // Not the four the delegation resource cites: those are four ways of
    // PERFORMING a delegation, and nothing in this register has been
    // performed. What it can honestly cite is the scope parameter a client
    // asks with and the audience claim the answer carries.
    specs: ['openapi', 'rfc6749', 'rfc7519'],
    what: 'NON-SPEC. The CONFIGURED half of the delegation register, in ' +
          'Microsoft Entra ID\'s shape and the other side of ' +
          '/admin-api/delegation: that one is what HAPPENED and this one is ' +
          'what is ALLOWED. A resource application is given a base URI ' +
          '(oauthPermissionBaseUri) and permissions on it (oauthPermission); ' +
          'a permission is identified by the two joined — ' +
          'https://example.com/ + write = https://example.com/write — and a ' +
          'client application is granted some of them ' +
          '(oauthDelegatedPermission). All three are ordinary attributes on ' +
          'entries in ou=applications, so an ldapmodify is a configuration ' +
          'change here as it is for a redirect URI. A client then asks for ' +
          'one as an ORDINARY OAUTH SCOPE and the access token comes back ' +
          'AUDIENCED to the base URI with the permission NAME on its scope ' +
          'claim. `dangling` is a grant naming a permission nobody defines; ' +
          '`asked` is whether the client has ever requested it, which is the ' +
          'one field here that comes from what happened. READ ONLY — the ' +
          'five controls are on the resource below. Mirrors the ALLOWED half ' +
          'of GET /admin/delegation.' },
  { path: '/admin-api/permissions/groups', group: 'Management API',
    name: 'Which applications are joined to each other',
    // The same three the register above cites, and for its reason: this is
    // that register PARTITIONED, not a different subject.
    specs: ['openapi', 'rfc6749', 'rfc7519'],
    what: 'NON-SPEC. The configured register PARTITIONED into GROUPS: a ' +
          'group is a set of applications that can be reached from one ' +
          'another by following grants, IGNORING WHICH WAY EACH GRANT ' +
          'POINTS. The dropped direction is the decision — following the ' +
          'arrows would answer `what can this client eventually reach`, and ' +
          'a permission register has no chains in it, since holding a ' +
          'permission on an API grants nobody that API\'s own permissions; ' +
          'following a grant either way is the only reading under which an ' +
          'API and the front ends holding permissions on it come out as ONE ' +
          'group. The universe is what the configured register TOUCHES — an ' +
          'entry with a base URI or a permission of its own, or one holding ' +
          'a grant — so an ordinary entry in ou=applications is in no group. ' +
          'THREE STATES MAKE A GROUP OF ONE and each is in the answer rather ' +
          'than left out: a resource nobody holds anything on, a client ' +
          'holding only DANGLING grants, and an application granted its own ' +
          'permission. A group is named after the member whose identifier ' +
          'sorts first, which is a property of the set, so adding a grant ' +
          'inside a group does not rename it. With no ?application, every ' +
          'group with its counts and no rows, biggest first and paged; with ' +
          'one, the group that application is in, with its permissions, its ' +
          'grants and the graph — the same answer ' +
          '/admin/delegation/cluster?format=json gives. An application this ' +
          'register has never heard of is `group: null` and a 200, because ' +
          'having no permissions configured is the ordinary state of most ' +
          'entries. The identifier is matched EXACTLY; nothing here ' +
          'case-folds one. READ ONLY. Mirrors GET /admin/delegation/allowed ' +
          'and GET /admin/delegation/cluster.' },
  { path: '/admin-api/permissions/:action', group: 'Management API',
    name: 'Define and grant delegated permissions',
    specs: ['openapi', 'rfc6749'],
    what: 'set-permission-base, define-permission, remove-permission, ' +
          'grant-permission and revoke-permission — the same five the ' +
          'console\'s forms post to /admin/delegation, through the same ' +
          'functions, so neither door can enforce a rule the other does not. ' +
          'The forms are on two pages and the actions are all one handler: ' +
          'grant-permission is drawn on an application\'s own page under ' +
          '/admin/applications, where the client half of a grant is the ' +
          'entry being looked at rather than an option in a list of every ' +
          'application here, and revoke-permission is drawn on both as a row ' +
          'button. Moving a form is not moving an action. A PERMISSION MUST ' +
          'BE DEFINED BEFORE IT CAN BE GRANTED, which is the one ordering ' +
          'rule here and is checked in applications.updateApplication() so ' +
          'that these five, the generic POST /admin-api/applications/add ' +
          'and the console agree about it. An ungranted permission is ' +
          'refused invalid_scope in product mode; in development it is ' +
          'honoured, logged and marked unless ' +
          'oauth2.delegatedPermissionsEnforced is on. Removing a permission ' +
          'does ' +
          'not revoke the grants naming it — they become dangling, because ' +
          'tidying them would be one call writing to entries it did not ' +
          'name.' },
  { path: '/admin-api/attribute-sources', group: 'Management API',
    name: 'Attribute sources', specs: ['openapi'],
    what: 'NON-SPEC (#94). What GET /admin/attribute-sources draws, out of ' +
          'the same call: every source with its status, and the rules a ' +
          'definition is held to. Never a password.' },
  { path: '/admin-api/attribute-sources/:action', group: 'Management API',
    name: 'Change the attribute sources', specs: ['openapi'],
    what: 'NON-SPEC (#94). add-source, update-source, remove-source, ' +
          'test-source, refresh-source and refresh-person: the console\'s ' +
          'six acts, each audited.' },
  { path: '/admin-api/secret-destinations', group: 'Management API',
    name: 'Secret push destinations', specs: ['openapi'],
    what: 'NON-SPEC (#221). What Directory → Secret destinations draws: ' +
          'the application entries declared for secret-destination — ' +
          'where a service account\'s rotated password is pushed — each ' +
          'with its provider, location, payload and whether it is usable. ' +
          'Never a write credential.' },
  { path: '/admin-api/secret-destinations/:action', group: 'Management API',
    name: 'Change the secret push destinations', specs: ['openapi'],
    what: 'NON-SPEC (#221). add-destination, update-destination, ' +
          'remove-destination and test-push (a canary version written to a ' +
          'test secret): the console\'s four acts, each audited. The write ' +
          'credential is taken and never returned.' },
  { path: '/admin-api/xacml/authzen', group: 'Management API',
    name: 'The AuthZEN API\'s catalogue and callers', specs: ['openapi'],
    what: 'NON-SPEC (#563). What the AuthZEN tab of /admin/xacml draws: ' +
          'whether /access/v1 answers in the realm, how its callers ' +
          'authenticate, the AuthZEN settings, the attribute catalogue on ' +
          'sts-authzen-api, the members of roles.authzenPepGroup with ' +
          'the applications each may ask about and their registered ' +
          'callback URLs, and the realm\'s access requests (#1180).' },
  { path: '/admin-api/xacml/authzen/:action', group: 'Management API',
    name: 'Change the AuthZEN catalogue or a caller\'s scope',
    specs: ['openapi'],
    what: 'NON-SPEC (#563). set-attribute, remove-attribute, set-scope ' +
          'and set-callbacks, and the four acts on an access request ' +
          '(#1180) — approve, deny, revoke and cancel, the first three ' +
          'asked of the access-control policy as the portal asks them: ' +
          'the tab\'s acts, each audited. A catalogue row onto a reserved ' +
          'identifier is refused here as at every write.' },
  { path: '/admin-api/passkey-report', group: 'Management API',
    name: 'Who holds which passkey algorithm', specs: ['openapi', 'webauthn'],
    what: 'NON-SPEC (#942). What Monitoring → Passkeys draws: the realm\'s ' +
          'passkeys by algorithm and lane, its people by kind (post-quantum ' +
          'only, classical only, both, none), which authenticator models ' +
          'hold which algorithms, and each passkey profile\'s ' +
          'postQuantumRequired; filtered by a group, a passkey profile or ' +
          'an application, with a cursor-paged list of the people behind ' +
          'any count. The counts are a maintained aggregate — a daily ' +
          'recount of the holders plus the changes noted as keys are ' +
          'written — never a scan of the directory per request.' },
  { path: '/admin-api/passkey-report/export', group: 'Management API',
    name: 'Export the people behind a passkey count',
    specs: ['openapi', 'webauthn'],
    what: 'NON-SPEC (#942). The people one Monitoring → Passkeys count ' +
          'names, as CSV or JSON, read a page of holders at a time, at most ' +
          'a hundred thousand rows and said when cut. No key material.' },
  { path: '/admin-api/passkey-report/evidence', group: 'Management API',
    name: 'One passkey\'s RFC 4998 evidence record',
    specs: ['openapi', 'webauthn'],
    what: 'NON-SPEC (#947). The archived attestation object and its ' +
          'RFC 4998 EvidenceRecord for one passkey, named by username and ' +
          'credentialId. The TSA token verifies against the configured ' +
          'trust anchors. A key enrolled with no TSA, or whose attestation ' +
          'was not trusted and classical, has no record.' },
  { path: '/admin-api/passkey-report/:action', group: 'Management API',
    name: 'Recount the realm\'s passkeys', specs: ['openapi'],
    what: 'NON-SPEC (#942). recount: queues the passkeys.report-recount job ' +
          'for this realm on the scheduler\'s leader, which makes a fresh ' +
          'count of the holders the new baseline. The console\'s one act ' +
          'on that page; it runs where every job runs, never on the ' +
          'request.' },
  { path: '/admin-api/post-login-activities', group: 'Management API',
    name: 'Started post-login activities', specs: ['openapi'],
    what: 'NON-SPEC (#1111, #1123). What Directory → Post-login activities ' +
          'draws: every post-login activity started in the realm with its ' +
          'activity, groups, reminder interval, most mails per person, ' +
          'people per run, state and what its scheduler job has done so ' +
          'far; whether a mail transport and a post-login activity policy ' +
          'are on; and the start form\'s group search, a page of twenty ' +
          'groups from the directory\'s group index (groupq, groupfrom), ' +
          'with the groups chosen so far (groups) resolved. Who was mailed ' +
          'is the reports application\'s postLoginProgress source. ' +
          'Mirrors GET /admin/post-login-activities.' },
  { path: '/admin-api/post-login-activities/:action', group: 'Management API',
    name: 'Start, pause, resume or end a post-login activity',
    specs: ['openapi'],
    effect: 'starts, pauses, resumes or ends a post-login activity',
    what: 'NON-SPEC (#1111, #1123). start, with { activity, groups, ' +
          'intervalDays, maxMails, perRun }: the post-login.activity-mail ' +
          'job mails each person the activity is due for — everybody in ' +
          'the realm, or the union of the groups\' members, each person ' +
          'once — a reminder to sign in, at the ' +
          'address on their entry, with one link to the sign-in page and no ' +
          'credential in it. pause, resume and end, with { id }. The ' +
          'console\'s four acts on that page.' },
  { path: '/admin-api/registration/pending', group: 'Management API',
    name: 'Pending self-registrations', specs: ['openapi'],
    what: 'NON-SPEC (#1395). What Directory → Registration draws: people ' +
          'whose registration is pending, awaiting verification, awaiting ' +
          'approval, or inactive, with the Self-service settings. An ' +
          'administrator can list them after the master switch is off. ' +
          'Mirrors GET /admin/registration.' },
  { path: '/admin-api/registration/:action', group: 'Management API',
    name: 'Approve or reject a self-registration', specs: ['openapi'],
    effect: 'approves or rejects a pending or inactive registration',
    what: 'NON-SPEC (#1395). approve and reject, with { username }. ' +
          'approve sets the person active when their mail is already ' +
          'verified or they were awaiting approval or inactive, and ' +
          'pending-verification when mail is still unverified. reject ' +
          'sets the registration status to rejected and does not set ' +
          'pwdAccountLockedTime. Mirrors POST /admin/registration.' },
  { path: '/admin-api/registration/links', group: 'Management API',
    name: 'Linked provider subjects', specs: ['openapi'],
    what: 'NON-SPEC (#1395). Federation links recorded on directory ' +
          'entries, for Directory → Registration. Mirrors GET ' +
          '/admin/registration.' },
  { path: '/admin-api/registration/links/:action', group: 'Management API',
    name: 'Revoke a linked provider subject', specs: ['openapi'],
    effect: 'removes one federation link from a person',
    what: 'NON-SPEC (#1395). Removes the link the body names. Mirrors ' +
          'POST /admin/registration.' },
  { path: '/admin-api/agents', group: 'Management API',
    name: 'Agents', specs: ['openapi'],
    what: 'NON-SPEC (#3028). What Directory → Agents draws: the agents ' +
          'this realm has registered, each an entry of its own under ' +
          'ou=agents, paged and filtered by a substring, a lifecycle and ' +
          'an owner. An agent is not a person, a client, a service ' +
          'account or a device. One id is one agent. Mirrors GET ' +
          '/admin/agents.' },
  { path: '/admin-api/agent-operations', group: 'Management API',
    name: 'Agent operations', specs: ['openapi'],
    what: 'NON-SPEC (#3028). The operations this realm has named for its ' +
          'agents, each with its class and whether it is forbidden. ' +
          'Mirrors GET /admin/agents.' },
  { path: '/admin-api/agents/new', group: 'Management API',
    name: 'New agent form', specs: ['openapi'],
    what: 'NON-SPEC (#3256). What an agent may be registered with, as JSON: ' +
          'each field of the create and whether the create refuses without ' +
          'it — the owner and the sponsor are required, the rest are not. ' +
          'IT REGISTERS NOTHING: the create is POST ' +
          '/admin-api/agents/create. Mirrors GET /admin/agents/new.' },
  { path: '/admin-api/agents/clientTokens', group: 'Management API',
    name: 'Tokens a client would lose', specs: ['openapi'],
    what: 'NON-SPEC (#3028). How many live access and refresh tokens ' +
          'recording an OAuth client for an agent would revoke, and for ' +
          'how many people, as numbers only. The console asks it before ' +
          'it records one, with the scope that recording takes. It ' +
          'changes nothing. Mirrors POST /admin/agents.' },
  { path: '/admin-api/agents/:action', group: 'Management API',
    name: 'Agent acts', specs: ['openapi'],
    effect: 'registers an agent, moves its lifecycle, or records a ' +
            'credential',
    what: 'NON-SPEC (#3028). create starts an agent at pending. update ' +
          'changes its name, purpose, description, start, expiry, ' +
          'autonomy level, owner, deputy, operators or sponsor. ' +
          'activate, suspend, resume, restrict, unrestrict, ' +
          'quarantine, releaseQuarantine, expire, revoke and ' +
          'terminate move the lifecycle, and each that stops the agent also changes the ' +
          'credentials. askSponsor asks a person to take over as its ' +
          'sponsor. review records what a reviewer said of the agent ' +
          'and of each live delegation, and carries it out. runDrill ' +
          'suspends the agent, times each door until it refuses, and ' +
          'restores the agent. ' +
          'issueCredential, rotateCredential, activateCredential, ' +
          'suspendCredential and revokeCredential record a reference. ' +
          'attestWorkload stores a digest. resolveCredential names the ' +
          'agent a live reference is bound to. A credential confers no ' +
          'authority. Nothing here changes a token. Mirrors POST ' +
          '/admin/agents.' },
  { path: '/admin-api/agent-delegations', group: 'Management API',
    name: 'Agent delegations', specs: ['openapi'],
    effect: 'lists the delegations of an agent or a person, or reads one',
    what: 'NON-SPEC (#3028). A page of the delegations of the agent and ' +
          'the person named, or the newest of the realm, in the state ' +
          'asked for. With relationship, one: its limits, its status, its ' +
          'history, the chain above it, what was passed on from it, its ' +
          'open sessions and its approvals. Mirrors GET ' +
          '/admin/agent-delegations.' },
  { path: '/admin-api/agent-delegations/:action', group: 'Management API',
    name: 'Agent delegation acts', specs: ['openapi'],
    effect: 'grants, suspends, resumes, completes or revokes a delegation',
    what: 'NON-SPEC (#3028). grant records who an agent acts for, within ' +
          'which limits, for which operations and until when. A child ' +
          'cannot widen its parent. unattended lets the agent run with ' +
          'nobody present, and only its sponsor grants it. ' +
          'complete lists the operations of a ' +
          'delegation stored with none, which gets no token until then. ' +
          'Revoking a parent revokes what stands on it. suspend, resume ' +
          'and revoke take a reason for the history. Nothing here ' +
          'issues a token. Mirrors POST /admin/agent-delegations.' },
  { path: '/admin-api/agent-platforms', group: 'Management API',
    name: 'Agent platforms', specs: ['openapi'],
    effect: 'lists the platforms whose agent assertions the realm redeems',
    what: 'NON-SPEC (#3028). Each registration: the issuer, the grant it is ' +
          'for, its keys, its sponsor and its limits. Mirrors GET ' +
          '/admin/agent-platforms.' },
  { path: '/admin-api/agent-platforms/:action', group: 'Management API',
    name: 'Agent platform acts', specs: ['openapi'],
    effect: 'registers, changes, suspends or removes an agent platform',
    what: 'NON-SPEC (#3028). A Security Administrator\'s. A registration ' +
          'says who is believed and authorizes nothing: a redeemed grant ' +
          'still needs a live delegation. Mirrors POST ' +
          '/admin/agent-platforms.' },
  { path: '/admin-api/agent-sessions', group: 'Management API',
    name: 'Agent sessions', specs: ['openapi'],
    effect: 'lists the realm\'s agent execution sessions, or reads one',
    what: 'NON-SPEC (#3028). A session names the agent, the delegation and ' +
          'the audience it was opened for, whether it is live, the ' +
          'session it goes on from, and the workload credential the agent ' +
          'presented in it. An ended one stays readable for a time. ' +
          'Mirrors GET /admin/agent-sessions.' },
  { path: '/admin-api/agent-sessions/open', group: 'Management API',
    name: 'Open an agent session', specs: ['openapi'],
    effect: 'opens an execution session for an agent',
    what: 'NON-SPEC (#3028). A session confers no authority: the ' +
          'delegation is still read at each issuance. Mirrors POST ' +
          '/admin/agent-sessions/open.' },
  { path: '/admin-api/agent-sessions/terminate', group: 'Management API',
    name: 'Terminate an agent session', specs: ['openapi'],
    effect: 'ends one execution session',
    what: 'NON-SPEC (#3028). The delegation and the agent\'s other ' +
          'sessions stay as they are. Mirrors POST ' +
          '/admin/agent-sessions/terminate.' },
  { path: '/admin-api/agent-sessions/continuations',
    group: 'Management API', name: 'Continued work', specs: ['openapi'],
    effect: 'reads the work agents carry on from one another',
    what: 'NON-SPEC (#3513). Work an agent began for a person and others ' +
          'continue, each with its steps, a page at a time. No handle is ' +
          'answered. Mirrors GET /admin/agent-continuations.' },
  { path: '/admin-api/agent-sessions/continuations/end',
    group: 'Management API', name: 'End continued work', specs: ['openapi'],
    effect: 'stops further identity assertions of one piece of work',
    what: 'NON-SPEC (#3513). Tokens another authorization server issued ' +
          'already are not taken back. Mirrors POST ' +
          '/admin/agent-continuations.' },
  { path: '/admin-api/agent-sessions/continuations/revoke',
    group: 'Management API', name: 'Revoke a step of continued work', specs: ['openapi'],
    effect: 'stops one step, and every step after it',
    what: 'NON-SPEC (#3513). The other steps of the work go on. Mirrors ' +
          'POST /admin/agent-continuations.' },
  { path: '/admin-api/agent-decisions', group: 'Management API',
    name: 'Agent decisions', specs: ['openapi'],
    effect: 'reads why agents were permitted or refused',
    what: 'NON-SPEC (#3028). One decision by its id, or the newest of an ' +
          'agent, of a session or of the realm: the question, the ' +
          'delegation, the session, the facts, the policy with its ' +
          'revision and digest, and the reason. Each is kept for ' +
          'agents.decisionRetentionDays days, 30 unless that is set. ' +
          'Mirrors GET /admin/agent-decisions.' },
  { path: '/admin-api/agent-accountability', group: 'Management API',
    name: 'Agent accountability record', specs: ['openapi'],
    effect: 'reads who answers for each agent, and whether it is signed',
    what: 'NON-SPEC (#3028). One row for each agent of the realm: its ' +
          'purpose, reach, people, limits, last drill and last review, and ' +
          'whether each row is still what the accountable person signed. ' +
          'Mirrors GET /admin/agent-accountability.' },
  { path: '/admin-api/agent-audit-trail', group: 'Management API',
    name: 'Agent audit trail', specs: ['openapi', 'agent-audit-trail'],
    effect: 'exports what is held about one agent or session',
    what: 'draft-sharif-agent-audit-trail-12, an individual Internet-Draft ' +
          '(#3028). JSON Lines: each record names the digest of the one ' +
          'before it and is signed with a key of the realm. The chain is ' +
          'made when it is exported. Off by default ' +
          '(agents.auditTrailExport).' },
  { path: '/admin-api/agent-standing', group: 'Management API',
    name: 'Standing approvals', specs: ['openapi'],
    what: 'NON-SPEC (#3028). What people let agents repeat, newest ' +
          'first. None is granted here: one comes from the ' +
          'person\'s own approval in the user portal. Mirrors GET ' +
          '/admin/agent-standing.' },
  { path: '/admin-api/agent-standing/revoke', group: 'Management API',
    name: 'Revoke a standing approval', specs: ['openapi'],
    effect: 'ends one standing approval for good',
    what: 'NON-SPEC (#3028). The agent\'s next request asks the person. ' +
          'Mirrors POST /admin/agent-standing.' },
  { path: '/admin-api/agent-standing/restore', group: 'Management API',
    name: 'Restore a standing approval', specs: ['openapi'],
    effect: 'puts back one that ended on an error or on risk',
    what: 'NON-SPEC (#3028). After a review. A revoked one stays revoked. ' +
          'Mirrors POST /admin/agent-standing.' },
  { path: '/admin-api/agent-standing/schedule', group: 'Management API',
    name: 'Shorten a standing approval', specs: ['openapi'],
    effect: 'gives one fewer days or fewer runs',
    what: 'NON-SPEC (#3028). Only where the agent-approval policy lets an ' +
          'administrator choose, and never longer than the person ' +
          'approved. Mirrors POST /admin/agent-standing.' },
  { path: '/admin-api/agent-risk', group: 'Management API',
    name: 'Agent risk', specs: ['openapi'],
    what: 'NON-SPEC (#3028). The risk level of one agent, whether it is ' +
          'marked as compromised, and the assessments behind them. With ' +
          'no agent named, the agents that are marked. ' +
          'Mirrors GET /admin/agent-risk.' },
  { path: '/admin-api/agent-risk/:action', group: 'Management API',
    name: 'Agent risk acts', specs: ['openapi'],
    effect: 'scores an agent, or puts the compromise mark on or takes it off',
    what: 'NON-SPEC (#3028). A score, never a level: the agent ' +
          'authorization policy says what the level changes. A marked agent ' +
          'is suspended and refused everywhere, and only a Security ' +
          'Administrator takes the mark off. Mirrors POST ' +
          '/admin/agent-risk.' },
  { path: '/admin-api/agent-hosts', group: 'Management API',
    name: 'Agent hosts', specs: ['openapi'],
    what: 'NON-SPEC (#3028). A page of the hosts this realm\'s agents run ' +
          'on, found by ?q=, and their session counters. ?host= is one ' +
          'host, with its live sessions and the agents that run on it. ' +
          'Mirrors GET /admin/agent-hosts.' },
  { path: '/admin-api/agent-hosts/new', group: 'Management API',
    name: 'New agent host form', specs: ['openapi'],
    what: 'NON-SPEC (#3271). What an agent host may be created with, as ' +
          'JSON: each field of the create and whether the create refuses ' +
          'without it — the name and an owner are required, the rest are ' +
          'not. IT CREATES NOTHING: the create is POST ' +
          '/admin-api/agent-hosts/create. Mirrors GET ' +
          '/admin/agent-hosts/new.' },
  { path: '/admin-api/agent-hosts/create', group: 'Management API',
    name: 'Create an agent host', specs: ['openapi'],
    effect: 'creates an agent host',
    what: 'NON-SPEC (#3028). An administrator names the owners and ' +
          'operators, each a person or a group in the directory. ' +
          'Mirrors POST /admin/agent-hosts and POST ' +
          '/admin/agent-hosts/new.' },
  { path: '/admin-api/agent-hosts/update', group: 'Management API',
    name: 'Change an agent host', specs: ['openapi'],
    effect: 'changes an agent host',
    what: 'NON-SPEC (#3028). The last owner cannot be removed. ' +
          'Mirrors POST /admin/agent-hosts.' },
  { path: '/admin-api/agent-hosts/delete', group: 'Management API',
    name: 'Delete an agent host', specs: ['openapi'],
    effect: 'deletes an agent host',
    what: 'NON-SPEC (#3028). Its sessions and holds go with it, ' +
          'and its agents are refused for want of a host. Mirrors ' +
          'POST /admin/agent-hosts.' },
  { path: '/admin-api/agent-hosts/end-session', group: 'Management API',
    name: 'End an agent-host session', specs: ['openapi'],
    effect: 'ends one agent-host session',
    what: 'NON-SPEC (#3028). The ended session still counts ' +
          'among the unique sessions. Mirrors POST ' +
          '/admin/agent-hosts.' },
  { path: '/admin-api/agent-holds', group: 'Management API',
    name: 'Agent holds', specs: ['openapi'],
    what: 'NON-SPEC (#3028). One page of the restriction holds ' +
          'on this realm\'s agent hosts, held ones first, by ?host=, ' +
          '?agent=, ?delegation=, ?platform=, ?person= and ?state=. A ' +
          'hold is on one person at one host. Mirrors GET ' +
          '/admin/agent-holds.' },
  { path: '/admin-api/agent-holds/place', group: 'Management API',
    name: 'Hold agents on a host', specs: ['openapi'],
    effect: 'places a restriction hold',
    what: 'NON-SPEC (#3028). Stops the agents acting for one ' +
          'person on one agent host, in every process, and ' +
          'notifies the person and every administrator. Mirrors ' +
          'POST /admin/agent-holds.' },
  { path: '/admin-api/agent-holds/restore', group: 'Management API',
    name: 'Lift a hold on agents', specs: ['openapi'],
    effect: 'lifts a restriction hold',
    what: 'NON-SPEC (#3028). Lifts a hold once and keeps the ' +
          'standing approvals under it. Mirrors POST ' +
          '/admin/agent-holds.' },
  { path: '/admin-api/agent-holds/check', group: 'Management API',
    name: 'Check a hold', specs: ['openapi'],
    what: 'NON-SPEC (#3028). Whether an agent may proceed on a ' +
          'host. No host is a refusal. No console page has it: a gateway ' +
          'or a script asks.' },
  { path: '/admin-api/agent-evidence/offer', group: 'Management API',
    name: 'Offer a workload-evidence link', specs: ['openapi'],
    effect: 'mails a workload-evidence link',
    what: 'NON-SPEC (#3028). Mails a single-use link to the ' +
          'agent\'s owner, an operator or an administrator, at the ' +
          'address the directory holds. Mirrors POST ' +
          '/admin/agent-evidence/offer.' },
  { path: '/admin-api/hardware-tokens', group: 'Management API',
    name: 'Hardware tokens', specs: ['openapi'],
    what: 'NON-SPEC (#1955). What Directory → Hardware tokens draws: the ' +
          'physical security keys and smart cards this realm recorded, ' +
          'each from its own attestation, paged and searched by serial or ' +
          'person, with the passkeys and certificates on each. Mirrors GET ' +
          '/admin/hardware-tokens.' },
  { path: '/admin-api/hardware-tokens/oath', group: 'Management API',
    name: 'Imported OATH tokens', specs: ['openapi', 'rfc6030'],
    what: 'NON-SPEC (#1955 P4). The HOTP and TOTP tokens administrators ' +
          'imported from vendors\' PSKC seed files, unassigned, assigned ' +
          'or retired, paged and searched by serial or person. Never a ' +
          'secret. Mirrors GET /admin/hardware-tokens (its OATH tab).' },
  { path: '/admin-api/hardware-tokens/yubiotp', group: 'Management API',
    name: 'Imported YubiKey OTPs', specs: ['openapi', 'yubico-otp'],
    what: 'NON-SPEC (#2071). The YubiKey OTPs administrators imported ' +
          'from a CSV, unassigned, assigned or retired, paged and searched ' +
          'by serial or person; a person\'s are read off their entry, the ' +
          'master copy. Never a key. Mirrors GET /admin/hardware-tokens ' +
          '(its YubiKey OTP tab).' },
  { path: '/admin-api/hardware-tokens/:action', group: 'Management API',
    name: 'Hardware token acts',
    specs: ['openapi', 'rfc6030', 'yubico-piv-attestation',
          'lamps-csr-attestation'],
    effect: 'reports a hardware token lost and retires its credentials, ' +
            'issues a PIV slot certificate, hands over an escrowed key, or ' +
            'issues or revokes a person\'s SSH certificate',
    what: 'NON-SPEC (#1955). lost, with { key }: the token is marked lost, ' +
          'each passkey on it removed, each certificate on it revoked for ' +
          'keyCompromise, a CAEP credential-change sent for each and the ' +
          'sessions they signed in ended. enrol-piv, with { username, ' +
          'profile, csr, attestationCertificate?, attestationIssuer? }: a ' +
          'PIV slot certificate issued to that person over the EST Issuing ' +
          'CA, its YubiKey PIV attestation verified and the YubiKey ' +
          'recorded. recover-key, with { username, serial }: that person\'s ' +
          'escrowed piv-key-management key, which the access-control ' +
          'policy permits only to PIV_KEY_RECOVERY, after a recent sign-in. ' +
          'revoke-ssh, with { username, serial }: that person\'s SSH user ' +
          'certificate revoked and put on the realm\'s KRL. issue-ssh, ' +
          'with { username, publicKey, principals?, lifetimeS? }: an SSH ' +
          'user certificate issued to that person, written onto their ' +
          'entry first (#2071). The console\'s five acts on that page.' },
  { path: '/admin-api/hardware-tokens/ssh-certificates',
    group: 'Management API',
    name: 'A person\'s SSH user certificates',
    specs: ['openapi', 'openssh-certkeys'],
    what: 'NON-SPEC (the #1955 review). The OpenSSH user certificates ' +
          'issued to a person that have not expired, revoked ones marked: ' +
          'serial, key type and fingerprint, principals, validity and ' +
          'whether hardware evidence covered the key. Never a key. Mirrors ' +
          'GET /admin/hardware-tokens (its SSH certificates tab).' },
  { path: '/admin-api/hardware-tokens/escrowed', group: 'Management API',
    name: 'Escrowed PIV keys', specs: ['openapi'],
    what: 'NON-SPEC (#1955). A person\'s escrowed piv-key-management ' +
          'certificates (piv.keyEscrow): serial, subject, validity and ' +
          'whether each was revoked. Never a key. Mirrors GET ' +
          '/admin/hardware-tokens.' },
  { path: '/admin-api/scim/clients', group: 'Management API',
    name: 'Outbound SCIM clients', specs: ['openapi', 'rfc7644'],
    what: 'NON-SPEC (#552). What Protocols → SCIM → Clients draws: the ' +
          'application entries declared for scim-client — the service ' +
          'providers this realm pushes its people and groups to — each ' +
          'with its queue counts and backoff pause, and with ?client= one ' +
          'client\'s retry and dead-letter queues and discovery. Never a ' +
          'credential.' },
  { path: '/admin-api/scim/clients/:action', group: 'Management API',
    name: 'Change the outbound SCIM clients', specs: ['openapi', 'rfc7644'],
    what: 'NON-SPEC (#552). add-client, update-client, remove-client, ' +
          'issue-certificate, test-connection, reconcile, deliver-now, ' +
          'retry-delivery, retry-dead and purge-dead: the console\'s ten ' +
          'acts, each audited. A credential is taken and never returned.' },
  { path: '/admin-api/roles', group: 'Management API', name: 'Roles',
    specs: ['openapi', 'xacml30'],
    what: 'NON-SPEC. The role register, both relations. `roles` is ' +
          'MEMBERSHIP — one entry per role under ou=roles, with the users, ' +
          'groups and applications that hold it — and is written through the ' +
          'resource below. `requiring` is REQUIREMENT: appRequiredRole on an ' +
          'application\'s own entry, READ here and written through POST ' +
          '/admin-api/applications/add, because one store gets one door that ' +
          'writes it. Only NARROWED applications are listed; every other one ' +
          'requires EVERYBODY and refuses nobody. `requiring[].unknown` ' +
          'names a role an application demands that nothing defines, which ' +
          'is the one thing neither the application resource nor the role ' +
          'list can say. `gated: false` means the XACML family is not loaded ' +
          'in this process and nothing is decided at all; `enforced: false` ' +
          'is the same outcome from roles.enforceIssuance being off. READ ' +
          'ONLY — the five controls are on the resource below. Mirrors GET ' +
          '/admin/roles.' },
  { path: '/admin-api/roles/preview', group: 'Management API',
    name: 'Would this be issued?',
    specs: ['openapi', 'xacml30'],
    what: 'NON-SPEC. One issuance decision, made and thrown away: nothing is ' +
          'issued and nothing is recorded. It goes through the SAME call the ' +
          'nine issuance sites make — issuance_gate.check(), the embedded ' +
          'PEP and the PDP against the policy xacml.issuancePolicy names — ' +
          'so a preview that agreed with the enforcement only by coincidence ' +
          'is impossible, which is the only reason it exists. It is NOT POST ' +
          '/xacml/pdp, which asks the same engine about the repository ROOT: ' +
          'that document answers questions about somebody ELSE\'s boundary ' +
          'and this one answers a question about this service. `application` ' +
          'and `subject` are both required, because an issuance named with ' +
          'neither is allowed by definition rather than by policy. `kind` ' +
          'becomes the XACML action-id, so a policy may permit an access ' +
          'token and refuse a refresh token. `available: false` means the ' +
          'engine is not loaded here. Mirrors the dry run on /admin/roles.' },
  { path: '/admin-api/roles/eligibility', group: 'Management API',
    name: 'Is this person eligible for this dynamic role?',
    specs: ['openapi', 'xacml30'],
    what: 'NON-SPEC (#1072). One dynamic selectable role\'s own XACML ' +
          'eligibility policy decided by the PDP for one person, as a ' +
          'sign-in to `application` would ask it, without a sign-in: ' +
          'eligible or not, the code when not, the decision and status (a ' +
          'missing attribute names itself there). Only Permit is eligible. ' +
          'It writes nothing but the roles.eligibility audit row and never ' +
          'shows the policy or the person\'s attributes. `role` and `user` ' +
          'are both needed; with either missing it answers `answered: ' +
          'false`. Mirrors the test on a dynamic role\'s /admin/roles page.' },
  { path: '/admin-api/roles/:action', group: 'Management API',
    name: 'Make and change roles',
    specs: ['openapi', 'xacml30'],
    what: 'create-role, delete-role, describe-role, add-member and ' +
          'remove-member — the same five the console\'s forms post to ' +
          '/admin/roles, through the same function, so neither door can ' +
          'enforce a rule the other does not. `kind` on the two member ' +
          'actions chooses which of THREE lists the value goes in and they ' +
          'are looked up in three different places, so naming the wrong one ' +
          'succeeds and writes something that will never match. `member` is ' +
          'named apart from `role` deliberately: a body that confused them ' +
          'would succeed and create a role called alice. A BUILT-IN role is ' +
          'refused by name rather than falling through to "no such role", ' +
          'because those six are drawn in every menu on the page and have no ' +
          'membership to edit. delete-role SUCCEEDS even where applications ' +
          'still require the role and NAMES them: each of those is now ' +
          'issued nothing at all, and saying so at the moment it happens is ' +
          'better than refusing until every application entry has been ' +
          'edited. Nothing already ISSUED is touched by any of the five.' },
  { path: '/admin-api/policies', group: 'Management API', name: 'Policies',
    specs: ['openapi', 'rfc4519'],
    what: 'NON-SPEC. The policies register — every kind of policy, each a ' +
          'member named by its id: the password policy (`password`) and, ' +
          'since #64, the authentication policy (`authn`), which says which ' +
          'mechanisms are first and second factors and is inherited from ' +
          'the default realm by a realm with none. `password.profile` is the ' +
          'profile IN ' +
          'FORCE: the stored cn=default,ou=passwordPolicies entry where ' +
          'there is one and the built-in defaults where there is not, with ' +
          '`sources` saying which each value came from. `enforced` is ' +
          'whether this realm checks it, which is product mode. ' +
          '`password.rules` is what the user portal prints and ' +
          '`password.doors` names every door that sets a password. Paged ' +
          'like every list here, though one profile is all there is.' },
  { path: '/admin-api/policies/:action', group: 'Management API',
    name: 'Change a policy',
    specs: ['openapi', 'rfc4519'],
    what: 'save-<kind>-policy and reset-<kind>-policy for every kind — ' +
          'save-password-policy, reset-password-policy, save-authn-policy ' +
          'and reset-authn-policy today — the same the console posts to ' +
          '/admin/policies, through the same function. A ' +
          'save REPLACES the profile and every field is required, so a field ' +
          'left out is refused by name rather than quietly reset. A reset ' +
          'deletes the stored entry and puts the built-in defaults back. ' +
          'Either applies to the NEXT password set in the realm and to ' +
          'nothing already stored.' },
  { path: '/admin-api/policies/transfer', group: 'Management API',
    name: 'Policy transfer view',
    specs: ['openapi', 'rfc7515', 'rfc5280'],
    what: 'NON-SPEC. The read beside export, inspect and import (#1713): ' +
          'pki.policyExportAlgorithm in force, whether ' +
          'pki.paranoidPolicySigner is on, this realm\'s Policy Export ' +
          'Signing Issuing CA (subject, validity, its chain up to but not ' +
          'including the service Root, and the SHA-256 fingerprint and ' +
          'x5t#S256 another realm names to trust its exports; null until ' +
          'the first export builds it), and the signer truststore\'s ' +
          'entries for policy-signer: the other realms it has trusted. ' +
          'Certificates only, never a private key.' },
  { path: '/admin-api/policies/transfer/:action', group: 'Management API',
    name: 'Export and import policies',
    specs: ['openapi', 'rfc7515', 'rfc5280'],
    what: 'NON-SPEC. export, inspect and import (#1713): every profile a ' +
          'realm STORES on Directory \u2192 Policies as one JSON document, ' +
          'a JWS in the flattened JSON serialization signed by a fresh key ' +
          'under the realm\'s Policy Export Signing CA, the whole chain in ' +
          'its x5c. inspect verifies the signature and holds the chain to ' +
          'the validation door (purpose policy-signer, the full paranoid ' +
          'checks while pki.paranoidPolicySigner is on); import writes each ' +
          'profile through its kind\'s own save. This realm\'s own signer ' +
          'is trusted; another realm\'s only on an administrator\'s yes ' +
          'naming its Issuing CA, which adds that chain to the signer ' +
          'truststore for policy-signer alone.' },
  { path: '/admin-api/consent', group: 'Management API', name: 'Consent',
    specs: ['openapi', 'rfc6749', 'oidc'],
    what: 'NON-SPEC. The consent register, both halves, and the third in ' +
          'this family beside /admin-api/delegation (what HAPPENED) and ' +
          '/admin-api/permissions (what is ALLOWED between two ' +
          'applications): this is what a PERSON said yes to. `users` is the ' +
          'record — one oauthConsent value per (person, application, scope) ' +
          'on the person\'s entry, written when they pressed Allow at ' +
          '/oauth2/consent. `globals` is the override — oauthGlobalConsent ' +
          'on an APPLICATION\'s entry, one value per scope, which skips the ' +
          'prompt for everybody and writes nothing about anybody. ' +
          '`globals[].resource` says which application exposes the ' +
          'permission where the scope resolves to one and ' +
          '`globals[].granted` whether that client also HOLDS it, which are ' +
          'independent questions. `users[].unreadable` is a value an ' +
          'ldapmodify put on an entry that is not in the shape this service ' +
          'writes: it consents nothing and is reported rather than dropped. ' +
          '`storable: false` means no directory is installed behind the ' +
          'register, so an answer is honoured once and forgotten and the ' +
          'screen is drawn every time. READ ONLY — the four controls are on ' +
          'the resource below. Mirrors GET /admin/consent.' },
  { path: '/admin-api/consent/:action', group: 'Management API',
    name: 'Grant and revoke consent',
    specs: ['openapi', 'rfc6749'],
    what: 'grant-global-consent, revoke-global-consent, revoke-consent, ' +
          'revoke-application-consent and forget-user-consent — the same ' +
          'five the console\'s forms post to ' +
          '/admin/consent, through the same functions, so neither door can ' +
          'enforce a rule the other does not. THE TWO REVOKES ARE NOT ' +
          'INTERCHANGEABLE and the names say which is which: ' +
          'revoke-global-consent removes an override and therefore asks ' +
          'EVERYBODY again, and revoke-consent removes one person\'s answer ' +
          'and asks that one person. revoke-consent needs all three of ' +
          'username, client and scope, because one person may consent the ' +
          'same scope to several applications and revoking the wrong pair is ' +
          'invisible until somebody is asked again. A global consent must be ' +
          'a legal RFC 6749 section 3.3 scope token and need NOT name a ' +
          'permission any application defines — most scopes are not ' +
          'permissions, and refusing an unrecognised one would make it ' +
          'impossible to consent openid. EVERY REVOKE AND THE FORGET ' +
          'REVOKES WHAT WAS ISSUED UNDER THE CONSENT (#172) and records ' +
          'when, ' +
          'so the refresh grant refuses a refresh token granted before it; ' +
          '`revoked` in the reply is how many tokens went.' },
  { path: '/admin-api/used-assertions', group: 'Management API',
    name: 'Used assertions',
    specs: ['rfc7521', 'rfc7522', 'rfc7523'],
    what: 'NON-SPEC surface over a spec behaviour. The used-assertion history ' +
          'as JSON: every RFC 7523 and RFC 7522 assertion this realm accepted ' +
          'and that has not yet expired, with where the history is held ' +
          '(persistent, atomic across processes), the live count against ' +
          'oauth2.assertionReplayCacheSize, filtered by text, format, use and ' +
          'state and paged with ?page= and ?per=. No assertion and no ' +
          'credential in any row. READ ONLY. Mirrors GET ' +
          '/admin/used-assertions.' },
  { path: '/admin-api/error-codes', group: 'Management API',
    name: 'Error codes',
    specs: [],
    what: 'NON-SPEC. The central table of every failure condition this ' +
          'service can produce, STS-<SUBSYSTEM>-<NNNN>, as JSON: each code ' +
          'with its subsystem, what failed, what the CLIENT is told in its ' +
          'own protocol\'s vocabulary, and how many rows the held audit log ' +
          'carries it on in this realm — filtered by subsystem, text and ' +
          '?seen=1, paged with ?page= and ?per=. A CODE IS NEVER SENT TO A ' +
          'CLIENT: it is on the audit row and in the log line only. READ ' +
          'ONLY — the table is source. Mirrors GET /admin/error-codes; the ' +
          'same table is docs/v1.3.x/error-codes.md.' },
  { path: '/admin-api/audit-export', group: 'Management API',
    name: 'Audit export', specs: ['openapi'],
    what: 'NON-SPEC (#641). What Monitoring → Audit export draws: each ' +
          'destination without its secrets, and this process\'s queue and ' +
          'delivery counters. Each process delivers its own events.' },
  { path: '/admin-api/audit-export/:action', group: 'Management API',
    name: 'Change the audit export destinations', specs: ['openapi'],
    what: 'NON-SPEC (#641). add, update, remove, enable, disable and ' +
          'test: the console\'s six acts, each audited. A token is taken ' +
          'and never returned. The test event is not an audit row.' },
  { path: '/admin-api/branding', group: 'Management API',
    name: 'Sign-in appearance', specs: ['openapi'],
    what: 'NON-SPEC (#717). What Server configuration → Sign-in ' +
          'appearance draws, in the realm asked: the layout, the four ' +
          'colours and the tones derived from them, their contrast against ' +
          'WCAG 2.2 AA, the display name, the stored logo without its ' +
          'bytes, and the page\'s settings.' },
  { path: '/admin-api/branding/logo', group: 'Management API',
    name: 'Upload the sign-in logo', specs: ['openapi'],
    what: 'NON-SPEC (#717). The body is the image: a PNG, a JPEG or a ' +
          'WebP, which its bytes decide, at most branding.logoMaxBytes. ' +
          'It replaces the realm\'s logo and is audited with its digest.' },
  { path: '/admin-api/branding/:action', group: 'Management API',
    name: 'Change the sign-in appearance', specs: ['openapi'],
    what: 'NON-SPEC (#717). save writes the realm\'s branding settings ' +
          'together, refusing text or links below 4.5:1 against the card; ' +
          'remove-logo removes the logo and is audited.' },
  { path: '/admin-api/conditional-access', group: 'Management API',
    name: 'Conditional access policies', specs: ['openapi'],
    what: 'NON-SPEC (#1396). This realm\'s conditional access documents ' +
          'and whether conditionalAccess.enabled is on. The switch is a ' +
          'setting of the XACML group, drawn on /admin/xacml. There is ' +
          'no conditional-access page.' },
  { path: '/admin-api/conditional-access/:action', group: 'Management API',
    name: 'Change conditional access', specs: ['openapi'],
    what: 'NON-SPEC (#1396). save, remove, import, export, simulate, ' +
          'history and clear. Export, simulate and history only read, ' +
          'and take admin:read. A simulation explains a hypothetical ' +
          'context and changes nothing. clear lifts one person\'s ' +
          'stored caps and signals. A refusal\'s sentences do not ' +
          'carry an error code. No token, secret or password is ' +
          'accepted or returned.' },
  { path: '/admin-api/audit/integrity', group: 'Management API',
    name: 'Check the audit log\'s integrity',
    specs: ['openapi'],
    what: 'NON-SPEC (#1552). Compares each held audit row with its ' +
          'keyed checksum and reports any that no longer match. It ' +
          'changes nothing.' },
  { path: '/admin-api/audit', group: 'Management API', name: 'Audit log',
    specs: ['rfc4511'],
    what: 'NON-SPEC. What happened here, in order, as JSON: every ' +
          'authentication, sign-on session, LDAP directory operation, ' +
          'console interaction, management API call and protocol endpoint ' +
          'call, newest first, filtered by category, action, outcome, actor ' +
          'and free text and paged with ?page= and ?per=. NO CREDENTIAL IS ' +
          'EVER IN A ROW — no password, bearer token, assertion or body; a ' +
          'modify names the attributes it changed and never their values. ' +
          'RESUME BY `at`, not by `seq` (#465). `seq` is unique across ' +
          'every process of the service and never reused, and it rises ' +
          'within each process, but each worker thread numbers from a ' +
          'block of its own, so the numbers are not one order and ' +
          '"everything after 4102" misses a later event recorded under a ' +
          'lower number. `origin` breaks a tie with `seq`. Page 2 taken a ' +
          'second after page 1 can repeat a row that shifted onto it. ' +
          'READ ' +
          'ONLY — one of the two resources here that is, the other being ' +
          '/admin-api/delegation. There is no clear operation, because an ' +
          'erase control on an unprotected API would make an audit log ' +
          'unable to answer the one question it exists for. Mirrors GET ' +
          '/admin/audit.' },
  { path: '/admin-api/realms', group: 'Management API', name: 'Trust realms',
    specs: [],
    what: 'NON-SPEC. Every trust realm this process is running, each with ' +
          'its path prefix, its base URL, the kid of its own signing key, ' +
          'what it sets and the four discovery documents a client asks for ' +
          'first — plus which protocol families a realm actually separates ' +
          'and which are shared with every other realm. Mirrors GET ' +
          '/admin/realms. NOTE that this whole API is itself realm-scoped by ' +
          'the same prefix: /realm/acme/admin-api/config is that realm\'s ' +
          'configuration, so these two operations are only the ones that ' +
          'manage the REGISTRY.' },
  { path: '/admin-api/realms/:action', group: 'Management API',
    name: 'Trust realm actions',
    effect: 'defines and removes whole logical copies of this service, each ' +
            'with its own signing key — and removing one destroys its ' +
            'sessions, tokens, statistics and audit log',
    specs: [],
    what: 'NON-SPEC. Five URLs behind one pattern: create, update, set, ' +
          'unset, remove. Mirrors POST /admin/realms. A realm cannot remove ' +
          'ITSELF — the caller would be left on a prefix that had stopped ' +
          'existing — and the default realm cannot be removed at all, since ' +
          'every URL this service published before realms existed is a URL ' +
          'in it.' },
  { path: '/admin-api/cells', group: 'Management API', name: 'Cells',
    specs: ['openapi'],
    what: 'NON-SPEC (#98). GET /admin/cells over JSON: the cell map, the ' +
          'store\'s tiers, the channel and the sessions held across cells.' },
  { path: '/admin-api/cells/:action', group: 'Management API',
    name: 'Re-home a person',
    specs: ['openapi'],
    what: 'NON-SPEC (#98 §8.8). Moves a person homed in this cell to ' +
          'another: ended everywhere first, the entry with its entryUUID, ' +
          'devices and memberships sent, credentials sealed again there, the ' +
          'routing index moved, and the person taken out of this cell.' },
  { path: '/admin-api/cells/people', group: 'Management API',
    name: 'Cell residents',
    specs: ['openapi'],
    what: 'NON-SPEC (#98 D11). A page of another cell\'s residents, ' +
          'answered by that cell only where its release policy permits.' },
  { path: '/admin-api/csp-reports', group: 'Management API',
    name: 'CSP violation reports',
    specs: ['openapi'],
    what: 'NON-SPEC (#2164). GET /admin/csp-reports over JSON: the Content ' +
          'Security Policy violations browsers reported for this realm, ' +
          'counted by directive by this node\'s front process, and the ' +
          'forward setting. It changes nothing.' },
  { path: '/admin-api/account-review', group: 'Management API',
    name: 'Account review',
    specs: ['openapi'],
    what: 'NON-SPEC (ASVS 5.0.0 14.2.7). GET /admin/account-review over ' +
          'JSON: a page of the realm\'s dormant or disabled accounts, ' +
          'read from an index rather than the directory, and the settings ' +
          'that decide them. It changes nothing.' },
  { path: '/admin-api/malware-scanning', group: 'Management API',
    name: 'Malware scanning',
    specs: ['openapi'],
    what: 'NON-SPEC (#1501). GET /admin/malware-scanning over JSON: ' +
          'whether uploaded files are scanned and the ICAP service that ' +
          'scans them. It changes nothing.' },
  { path: '/admin-api/portal-pages', group: 'Management API',
    name: 'Portal pages',
    specs: ['openapi'],
    what: 'NON-SPEC (#2452). GET /admin/portal-pages over JSON: which ' +
          'pages of the user portal this realm shows, grouped as that ' +
          'portal\'s sidebar, each section collapsed until opened. ' +
          'Overview can also allow edits of directory attributes. It ' +
          'changes nothing.' },
  { path: '/admin-api/malware-scanning/:action', group: 'Management API',
    name: 'Test the malware scanner',
    specs: ['openapi'],
    what: 'NON-SPEC (#1501). Sends the configured ICAP service the EICAR ' +
          'test file and succeeds only if the service flags it.' },
  { path: '/admin-api/listeners', group: 'Management API',
    name: 'Listeners',
    specs: ['openapi'],
    what: 'NON-SPEC (#423, #472). GET /admin/listeners over JSON: the ' +
          'built-in listeners, the custom listeners the realm sees (the ' +
          'service\'s and its own), each hosted application with the ' +
          'listeners it is on and the one it is advertised on, what is ' +
          'wrong, and each listener\'s TLS policy and client ' +
          'authentication. It changes nothing.' },
  { path: '/admin-api/listeners/:action', group: 'Management API',
    name: 'Define custom listeners, or map applications to them',
    specs: ['openapi'],
    what: 'NON-SPEC (#472). set-listeners replaces the custom listeners ' +
          'of the realm the call is in (listeners.custom in the default ' +
          'realm, listeners.realm in another); set-applications replaces ' +
          'its mapping of hosted applications to listeners ' +
          '(listeners.applications), and needs confirm to take the ' +
          'management API off the listener the call arrived on.' },
  { path: '/admin-api/mode', group: 'Management API', name: 'Mode',
    specs: ['openapi'],
    what: 'NON-SPEC (#181). GET /admin/mode over JSON: the realm\'s mode, ' +
          'its requirements, its development-only settings as stored and ' +
          'as in force, and what product mode still does not check.' },
  { path: '/admin-api/config', group: 'Management API', name: 'Configuration',
    specs: [],
    what: 'NON-SPEC. Every setting, its effective value, and the source of ' +
          'that value — override, environment variable, the appconfig file ' +
          'or env/defaults.js under it. Mirrors GET /admin/config.' },
  { path: '/admin-api/config-dump', group: 'Management API',
    name: 'Configuration dump',
    specs: [],
    what: 'NON-SPEC. Every configuration parameter, global and per realm, ' +
          'with every sensitive value masked. Mirrors GET ' +
          '/admin/config-dump.' },
  { path: '/admin-api/config/:action', group: 'Management API',
    name: 'Configuration actions',
    specs: [],
    effect: 'changes what every FUTURE token, assertion, ticket and search ' +
            'is built with',
    what: 'NON-SPEC. Four URLs behind one pattern: set, set-many, reset, ' +
          'reset-all. set-many is ALL-OR-NOTHING, so a body with one bad ' +
          'field changes nothing and names it; a setting consumed at startup ' +
          'is refused with the reason rather than accepted, because an ' +
          'accepted change that does nothing reads as having worked. A ' +
          'change is a runtime override, and whether it outlives the process ' +
          'is persistence.appconfig (persistence.realms for a write made ' +
          'inside a realm) — written down and re-applied with a persistent ' +
          'store on, gone on restart only with persistence.mode=memory. ' +
          'Reset-all is ' +
          'what a test should call to put the service back either way, and a ' +
          'reset is written down too. Mirrors POST /admin/config.' },
  // ---------------------------------------------------------------------------
  // THE EIGHT PROTOCOL SETTINGS RESOURCES, mirroring the eight console pages
  // added on 2026-08-27. Each is READ-ONLY and none has a POST beside it: every
  // form on the page it mirrors posts `set-many` to /admin/config, which
  // POST /admin-api/config/set-many already mirrors, so a POST here would be
  // another door onto one function. That is the same answer /admin-api/scim
  // and /admin-api/audit give, for the same rule.
  //
  // TWO OF THE PATHS CARRY `-settings` AND THAT IS A COLLISION RATHER THAN A
  // STYLE: /admin-api/credential-claims and /admin-api/verifier-request already
  // mirror the other two pages of those two families, so the bare names would
  // have read as theirs.
  // ---------------------------------------------------------------------------
  { path: '/admin-api/oauth2', group: 'Management API',
    name: 'OAuth 2.0 / OIDC settings',
    specs: ['rfc6749', 'oidc', 'rfc9700', 'oauth21', 'openapi'],
    what: 'GET /admin/oauth2 over JSON: the oauth2.* settings ' +
          'described — value, source, whether it can be changed while the ' +
          'service runs — and the prose and caveats the page carries, ' +
          'including that oauth2.breakIdTokenNonce makes this service wrong ' +
          'on purpose, in development mode only. Read-only; POST ' +
          '/admin-api/config/set-many is how ' +
          'they are written.' },
  { path: '/admin-api/oid4vci-settings', group: 'Management API',
    name: 'OpenID4VCI settings',
    specs: ['oid4vci', 'did-core', 'openapi'],
    what: 'GET /admin/oid4vci over JSON: the oid4vci.* settings, ' +
          'including the two restart-only ones that decide whether the ' +
          'SD-JWT VC and ldp_vc issuers name themselves by did:web or by ' +
          'URL. What a credential CONTAINS is /admin-api/credential-claims, ' +
          'which is why this path carries -settings. Read-only.' },
  { path: '/admin-api/oid4vp-settings', group: 'Management API',
    name: 'OpenID4VP settings',
    specs: ['oid4vp', 'openapi'],
    what: 'GET /admin/oid4vp over JSON: the oid4vp.* settings, one of ' +
          'which is DERIVED — the wallet falls back to the OID4VCI one. The ' +
          'DCQL query itself is /admin-api/verifier-request, which is why ' +
          'this path carries -settings. Read-only.' },
  { path: '/admin-api/kerberos', group: 'Management API', name: 'Kerberos ' +
      'settings',
    specs: ['rfc4120', 'rfc4178', 'rfc4559', 'openapi'],
    what: 'GET /admin/kerberos over JSON: the krb5.* settings, most ' +
          'of them restart-only because the principal database and every ' +
          'long-term key in it are built from them at startup. Two of them ' +
          'exist to make failures reachable — krb5.unknownUsers and ' +
          'krb5.clockOffset, the second development mode\'s alone (#181) ' +
          '— and the reply says so. Read-only.' },
  { path: '/admin-api/ldap', group: 'Management API', name: 'LDAP / LDAPS ' +
      'settings',
    specs: ['rfc4511', 'rfc4519', 'openapi'],
    what: 'GET /admin/ldap over JSON: the ldap.* settings. It also ' +
          'carries the sentence a caller most needs about this family — no ' +
          'bind is ever refused and no setting is missing that would refuse ' +
          'one. What is IN the directory is /admin-api/users and ' +
          '/admin-api/groups. Read-only.' },
  // ---------------------------------------------------------------------
  // THE FIVE ADDED ON 2026-09-01, and the reason they are five separate
  // rows rather than one. They mirror the five DIRECTORY PAGES that moved
  // into the console that day (`/admin/ldap/*`), one operation per page,
  // because that is rule 7 — and the operations are what a caller uses when
  // it does not want to sign a browser in, since the pages are behind the
  // console's gate and this API is not.
  // ---------------------------------------------------------------------
  { path: '/admin-api/ldap/directory', group: 'LDAP',
    name: 'Every entry in the directory',
    specs: ['rfc4511', 'rfc4514', 'openapi'],
    what: 'GET /admin/ldap/directory over JSON: the whole store, DN by DN, ' +
          'with where each entry came from and every attribute with every ' +
          'value — the operational ones included, because this is not a ' +
          'search and RFC 4511 section 4.5.1.8 is about searches. Paged, and ' +
          'the filter matches the DN, any attribute NAME and any attribute ' +
          'VALUE. This realm\'s subtree and no other. Read-only.' },
  { path: '/admin-api/ldap/applications', group: 'Management API',
    name: 'The application registry as the directory holds it',
    specs: ['rfc4511', 'rfc4512', 'rfc4519', 'rfc7591', 'openapi'],
    what: 'GET /admin/ldap/applications over JSON: one entry per identifier ' +
          'under ou=applications with every attribute on it, AND the ' +
          'published vocabulary — the object classes and every attribute ' +
          'name with what sets it. The vocabulary is why this is not GET ' +
          '/admin-api/applications, which is the same entries as the console ' +
          'works with them: this directory is schemaless, so an entry ' +
          'carrying thirty invented attribute names is otherwise guesswork. ' +
          'Two attributes hold credentials in the clear. Read-only.' },
  { path: '/admin-api/ldap/federations', group: 'Management API',
    name: 'The federation register as the directory holds it',
    specs: ['rfc4511', 'rfc4512', 'rfc4519', 'openapi'],
    what: 'GET /admin/ldap/federations over JSON: the applications ' +
          'resource\'s twin, for ou=federations — the one container in this ' +
          'directory where an ldapmodify is a SECURITY change, since ' +
          'fedSigningCertificate decides whose assertions this service will ' +
          'believe. The schema carries a column the applications one has no ' +
          'need of: which DIRECTION each attribute is for. fedClientSecret ' +
          'is redacted in the relationship records and present in the ' +
          'entries\' own attributes, which is the same split the page makes. ' +
          'Read-only.' },
  { path: '/admin-api/ldap/spiffe', group: 'Management API',
    name: 'The SPIFFE containers as the directory holds them',
    specs: ['rfc4511', 'rfc4519', 'spiffe-id', 'openapi'],
    what: 'GET /admin/ldap/spiffe over JSON: ou=entries, which is ' +
          'CONFIGURATION deciding what the next SVID looks like, and ' +
          'ou=agents, which is a RECORD of what has attested — plus the ' +
          'schema for both, because roughly thirty of these attribute names ' +
          'are this service\'s own inventions. The one directory resource ' +
          'with TWO lists in it, so it pages the way a console drill-down ' +
          'does: entriesPage and agentsPage move one list each and per is ' +
          'shared. Read-only; the entries are edited through ' +
          '/admin-api/spiffe/entries.' },
  { path: '/admin-api/ldap/roles', group: 'Management API',
    name: 'The role entries as the directory holds them',
    specs: ['rfc4511', 'rfc4512', 'rfc4519', 'openapi'],
    what: 'GET /admin/ldap/roles over JSON: the MEMBERSHIP half of the role ' +
          'register, one entry per role under ou=roles, with a person, a ' +
          'GROUP and an APPLICATION all first-class members of one. The ' +
          'other half is not in this container — which roles an application ' +
          'DEMANDS is appRequiredRole on the application entry — so nothing ' +
          'in this reply refuses anybody by itself and a caller wanting both ' +
          'halves resolved wants GET /admin-api/roles. builtIn names the six ' +
          'roles that are COMPUTED and in no container at all, which is why ' +
          'an empty roles array is the ordinary state of a service refusing ' +
          'nobody rather than a sign the feature is unloaded. Read-only; the ' +
          'register is edited through /admin-api/roles.' },
  { path: '/admin-api/ldap/policies', group: 'Management API',
    name: 'The policy repository as the directory holds it',
    specs: ['rfc4511', 'rfc4512', 'xacml30', 'openapi'],
    what: 'GET /admin/ldap/policies over JSON: ou=policies IS the XACML ' +
          'policy repository, one entry per policy or policy set holding the ' +
          'document itself, with exactly one of them the root. It says one ' +
          'thing GET /admin-api/xacml/policies does not: A WRITE OVER LDAP ' +
          'SKIPS THE TYPECHECKER. Every write through the console and ' +
          'through /admin-api/xacml is statically validated, so a policy ' +
          'that does not typecheck is refused at write time rather than ' +
          'answering Indeterminate on every request; an ldapmodify of ' +
          'xacmlPolicyDocument reaches the entry directly, and nothing ' +
          'caches these entries. Read-only; the repository is edited through ' +
          '/admin-api/xacml.' },
  { path: '/admin-api/ldap/devices', group: 'Management API',
    name: 'The device register as the directory holds it',
    specs: ['rfc4511', 'rfc4512', 'rfc4519', 'openapi'],
    what: 'GET /admin/ldap/devices over JSON (#218): every ou=devices entry ' +
          'with every attribute but the withheld Native SSO hash, paged and ' +
          'searched, and the schema. Read-only; the register is edited ' +
          'through /admin-api/devices.' },
  { path: '/admin-api/ldap/peps', group: 'Management API',
    name: 'The registered remote PEPs as the directory holds them',
    specs: ['rfc4511', 'rfc4512', 'xacml30', 'openapi'],
    what: 'GET /admin/ldap/peps over JSON: the remote Policy Enforcement ' +
          'Points that have registered with this PDP, under ou=peps. Almost ' +
          'every attribute is a RECORD this service wrote rather than ' +
          'configuration, which is what this container has in common with ' +
          'ou=agents — an identity here was taken from the CLIENT ' +
          'CERTIFICATE the PEP presented and never from the body it sent. ' +
          'The two that are not a record are xacmlPepEnabled, which a ' +
          'reconnecting PEP does not clear, and xacmlPepNotifyUrl. An empty ' +
          'peps array is not a feature that is off: a PEP pulls ' +
          '/xacml/pep/policies and converges without ever registering. ' +
          'Read-only; PEPs are managed through /admin-api/xacml.' },
  { path: '/admin-api/ldap/service', group: 'LDAP',
    name: 'What the directory IS, right now',
    specs: ['rfc4511', 'rfc4512', 'rfc4513', 'rfc4514', 'rfc4515', 'openapi'],
    what: 'GET /admin/ldap/service over JSON: the two RAW SOCKETS as they ' +
          'actually are rather than as they are configured — whether TCP 389 ' +
          'and LDAPS 636 bound and the error if either did not, each ' +
          'realm\'s naming context and what a subtree search from it answers ' +
          'about, the bind policy, the structural rules this schemaless ' +
          'directory still enforces, the entry counts and the persistence ' +
          'status. It is NOT /admin-api/ldap, which is the six settings: ' +
          'that one says what the sockets are SET to and this one says what ' +
          'happened. On a host whose own slapd already holds 389 the two ' +
          'disagree, and nothing else here can report that — this page is ' +
          'built by walking the express router and a raw TCP listener is not ' +
          'on it. Read-only.' },
  { path: '/admin-api/cluster', group: 'Management API',
    name: 'Cluster',
    specs: ['openapi'],
    what: 'GET /admin/cluster over JSON: the five cluster.* settings and a ' +
          '`status` member — this node, a snapshot of every member and ' +
          'lease, the active-active capability table and the shared ' +
          'secrets\' sources. Read-only; the settings are written through ' +
          'POST /admin-api/config/set-many like every other.' },
  { path: '/admin-api/persistence', group: 'Management API',
    name: 'Persistence',
    specs: ['rfc2849', 'openapi'],
    what: 'GET /admin/persistence over JSON: the persistence.* settings ' +
          'and — uniquely in this group — a `status` member saying whether ' +
          'the store is open, healthy and writing, or whether it fell back ' +
          'to memory. persistence.databaseUrl is never echoed back there: it ' +
          'carries a password, so the host, port, database and user are ' +
          'parsed out of it instead. `status.coordinates` is false and says ' +
          'so — several processes on one store do not see each other. The ' +
          'same status is on GET /admin/ldap/service, which is a console ' +
          'page and therefore behind the console gate; this operation is ' +
          'not. Read-only; the settings are written through POST ' +
          '/admin-api/config/set-many like every other.' },
  { path: '/admin-api/wstrust', group: 'Management API', name: 'WS-Trust ' +
      'settings',
    specs: ['ws-trust', 'openapi'],
    what: 'GET /admin/wstrust over JSON: the wstrust.* settings, and ' +
          'where the rest of a WS-Trust response is configured — the ' +
          'assertion is built by the SAML modules, so its attributes are ' +
          '/admin-api/saml-attributes. Its Issuer is the realm\'s OAuth ' +
          'issuer (#523). Read-only.' },
  { path: '/admin-api/wsfed', group: 'Management API', name: 'WS-Federation ' +
      'settings',
    specs: ['ws-federation', 'openapi'],
    what: 'GET /admin/wsfed over JSON: the one wsfed.* setting, how wauth ' +
          'is answered (a step-up where the session cannot meet it) and that ' +
          'wreqptr is never dereferenced. Read-only.' },
  { path: '/admin-api/wsfed/:action', group: 'Management API',
    name: 'WS-Federation relying party actions',
    specs: ['ws-federation', 'saml2-metadata'],
    effect: 'writes to the LDAP directory — the application entry, in one ' +
            'save',
    what: 'NON-SPEC. One action, upload-metadata (#2993): a relying ' +
          'party\'s WS-Federation 1.2 metadata, pasted or uploaded and ' +
          'never fetched, consumed onto its application. The ' +
          'fed:ApplicationServiceType role\'s encryption key becomes ' +
          'samlEncryptionCertificate, and its PassiveRequestorEndpoint ' +
          'the reply address where the entry has none. Mirrors POST ' +
          '/admin/wsfed.' },
  { path: '/admin-api/tls', group: 'Management API', name: 'TLS / mutual TLS ' +
      'settings',
    specs: ['rfc8446', 'rfc5280', 'openapi'],
    what: 'GET /admin/tls over JSON: the tls.* settings, all ' +
          'restart-only because the certificate is minted and the sockets ' +
          'bound before anything is listening. Whether the MAIN port is ' +
          'HTTPS is global.https, on /admin-api/config with the process\'s ' +
          'own settings. Read-only.' },
  { path: '/admin-api/tls/key-exchange', group: 'Management API',
    name: 'TLS key exchange negotiated',
    specs: ['rfc8446', 'openapi'],
    what: 'NON-SPEC (#2220). The key exchange group every completed TLS ' +
          'handshake on this node\'s listeners negotiated since its front ' +
          'process started, counted per listener and group, and how many ' +
          'were post-quantum (an ML-KEM group). Drawn on ' +
          '/admin/crypto-metadata. It changes nothing.' },
  { path: '/admin-api/tls/trust', group: 'Management API',
    name: 'Client-certificate truststore',
    specs: ['rfc5280', 'openapi'],
    what: 'GET /admin/tls/trust over JSON: every client-certificate trust ' +
          'anchor with its subject, issuer, serial, validity, fingerprint, ' +
          'PEM and source (`file` or `runtime`), paged with ?page= and ' +
          '?per=. One truststore for the PROCESS, so it answers the same ' +
          'under every realm prefix. No private key is in it — the ' +
          'truststore holds certificates and nothing else. A runtime anchor ' +
          'is persisted in the directory; a `file` anchor is not.' },
  { path: '/admin-api/tls/trust/:action', group: 'Management API',
    name: 'Add or remove a client-certificate trust anchor',
    specs: ['rfc5280', 'openapi'],
    what: 'add | remove — the two controls on /admin/tls/trust, through the ' +
          'same action function, with the action taken from the URL. add ' +
          'takes `certificates` (one or more PEM blocks, refused whole if ' +
          'OpenSSL cannot read one); remove takes one `fingerprint`. NO BULK ' +
          'CLEAR, deliberately. Needs admin:write, works in both modes, and ' +
          'is the one runtime door (the open POST /tls/trust is gone). ' +
          'Written to ou=trustAnchors, so a change survives a restart.' },
  { path: '/admin-api/tls-connection', group: 'Management API',
    name: 'What this service saw of a request\'s TLS connection',
    specs: ['rfc8446', 'rfc5280', 'rfc9700', 'openapi'],
    what: 'NON-SPEC (#597). GET /admin/tls-connection over JSON: the ' +
          'request that asked, as this service saw and believed it — its ' +
          'TLS version and cipher, the client certificate the connection ' +
          'presented (whether it verified against the truststore, what the ' +
          'identity gate made of it, its revocation verdict), and every ' +
          'forwarding header with what global.trustProxy and ' +
          'global.trustedProxies let this service believe of it, the ' +
          'effective base URL among them. No client certificate is ever ' +
          'read from a header. Admin Read, in both modes; it changes ' +
          'nothing. It replaced the development pages /tls and ' +
          '/tls/forwarded.' },
  { path: '/admin-api/kerberos/claims', group: 'Management API',
    name: 'Kerberos PAC claims',
    specs: ['ms-pac', 'openapi'],
    what: 'GET /admin/kerberos/claims over JSON (#493): the kerberos-pac ' +
          'claim set — the claims PAC_CLIENT_CLAIMS_INFO carries while ' +
          'krb5.pacClaims is on — each row with its ad://ext/<name>:<hex> ' +
          'claim id, the four PAC claim types, and what one person\'s next ' +
          'TGT would carry (?user=).' },
  { path: '/admin-api/kerberos/claims/:action', group: 'Management API',
    name: 'Add, remove, clear or replace a Kerberos PAC claim',
    specs: ['ms-pac', 'openapi'],
    what: 'add | add-attribute-claim | remove | clear | replace — the ' +
          'controls on /admin/kerberos/claims, through the claim sets\' one ' +
          'action function, audited as claims.change and announced to ' +
          'holders of live tickets as CAEP token-claims-change. Every row ' +
          'takes a `type` of string, int64, uint64 or boolean.' },
  { path: '/admin-api/kerberos/principals', group: 'Management API',
    name: 'Kerberos principals',
    specs: ['rfc4120', 'rfc3961', 'openapi'],
    what: 'GET /admin/kerberos/principals over JSON: the directory people ' +
          'holding Kerberos keys derived from their password and the service ' +
          'principals holding a stored random key, each with kvno, enctypes ' +
          'and dates, paged with ?peoplePage=, ?servicesPage= and ?per=. NO ' +
          'KEY MATERIAL, sealed or otherwise. A KDC per trust realm since ' +
          '2026-09-15, so a realm prefix answers that realm\'s principals.' },
  { path: '/admin-api/kerberos/principals/:action', group: 'Management API',
    name: 'Create, rotate or delete a service principal, clear a person\'s ' +
          'keys, drop previous key versions, or rotate the krbtgt key',
    specs: ['rfc4120', 'rfc3961', 'openapi'],
    what: 'create-service | rotate-service | delete-service | ' +
          'clear-person-keys | drop-previous-service-keys | ' +
          'drop-previous-person-keys | reset-person-keytab | rotate-krbtgt ' +
          '| rotate-krbtgt-invalidate — the controls on ' +
          '/admin/kerberos/principals, through the same action function. ' +
          'The two krbtgt actions (#169) QUEUE a run of the scheduler job ' +
          'krb5.krbtgt-rotate-now and return no key; the invalidate form ' +
          'keeps no previous version and needs confirm: "invalidate". ' +
          'create-service and rotate-service take `spn` and return an MIT ' +
          'keytab (format 0x502), base64, ONCE — the only replies on this ' +
          'API carrying key material, and the keytab cannot be fetched ' +
          'again; a rotate\'s keytab also carries the previous kvno it ' +
          'keeps. delete-service and drop-previous-service-keys take `spn`; ' +
          'clear-person-keys and drop-previous-person-keys take `username`. ' +
          'The two drops end the window in which a ticket under a previous ' +
          'key version is still accepted. Needs admin:write.' },
  { path: '/admin-api/kerberos/trusts', group: 'Management API',
    name: 'Kerberos trusts',
    specs: ['rfc4120', 'ms-pac', 'openapi'],
    what: 'NON-SPEC. GET /admin/kerberos\'s Trusts tab over JSON: the ' +
          'realm\'s trust records, paged (?trustsPage=, ?per=), one whole ' +
          'with ?trust=, each key described by kvno, source and when set ' +
          '— never the key or the password — with the health findings, ' +
          'what the forms are drawn from and the trust settings. Needs ' +
          'admin:read.' },
  { path: '/admin-api/kerberos/trusts/:action', group: 'Management API',
    name: 'Add, change, enable, disable, rotate, remove or pair a ' +
          'Kerberos trust',
    specs: ['rfc4120', 'rfc3961', 'openapi'],
    what: 'NON-SPEC. add | update | enable | disable | rotate-key | remove ' +
          '| pair — the controls on the Trusts tab, through the same action ' +
          'function. A generated key is returned ONCE in `shown`; a trust ' +
          'password is never returned. rotate-key keeps the incoming ' +
          'version it replaces for krb5.trustKeyGraceSeconds; remove needs ' +
          '`confirm` repeating the partner realm; pair, and rotate-key with ' +
          'mirror, write the partner trust realm\'s record too and are a ' +
          'service administrator\'s. Every act is audited by the trust\'s ' +
          'name. Needs admin:write.' },
  { path: '/admin-api/token-lifetimes', group: 'Management API',
    name: 'Token lifetimes',
    specs: ['rfc6749', 'rfc7519', 'oidc'],
    what: 'NON-SPEC. The three lifetimes and the clock skew, as full ' +
          'configuration rows (bounds, source, default) and as four plain ' +
          'numbers, with a count of what has already been issued under them ' +
          'and how much of it has expired. Mirrors GET ' +
          '/admin/token-lifetimes.' },
  { path: '/admin-api/token-lifetimes/:action', group: 'Management API',
    name: 'Token lifetime actions',
    specs: ['rfc6749', 'rfc7519', 'oidc'],
    effect: 'changes how long every FUTURE token issued here is good for',
    what: 'NON-SPEC. Two URLs behind one pattern: set and defaults. set is ' +
          'ALL-OR-NOTHING and, unlike POST /admin-api/config/set-many, ' +
          'REFUSES a property that is not one of the four rather than ' +
          'ignoring it — that door is for a form posting a whole section, ' +
          'this one is for a caller that means to set a lifetime, where a ' +
          'misspelt key that succeeded and changed nothing is the worst ' +
          'possible answer. defaults clears the override on these four only, ' +
          'leaving any other setting alone. Nothing already issued changes. ' +
          'Mirrors POST /admin/token-lifetimes.' },
  { path: '/admin-api/saml-assertions', group: 'Management API',
    name: 'SAML assertions',
    specs: ['saml2', 'saml11'],
    what: 'NON-SPEC. The two assertion lifetimes and the issued-in clock ' +
          'skew, as full configuration rows (bounds, source, default) and as ' +
          'plain numbers — including saml2WindowS and saml11WindowS, the ' +
          'whole width of the stated window, which is the lifetime plus ' +
          'TWICE the skew and which no single setting states. With a count ' +
          'of what has already been issued per profile and how much of it ' +
          'has expired. Mirrors GET /admin/saml-assertions.' },
  { path: '/admin-api/saml-assertions/:action', group: 'Management API',
    name: 'SAML assertion actions',
    specs: ['saml2', 'saml11'],
    effect: 'changes the validity window of every FUTURE assertion issued here',
    what: 'NON-SPEC. Two URLs behind one pattern: set and defaults. set is ' +
          'ALL-OR-NOTHING and, unlike POST /admin-api/config/set-many, ' +
          'REFUSES a property that is not one of the three rather than ' +
          'ignoring it, for the reason /admin-api/token-lifetimes/:action ' +
          'gives. defaults clears the override on these three only, leaving ' +
          'any other setting alone. Nothing already issued changes — a ' +
          'window is stamped into an assertion when it is signed. Mirrors ' +
          'POST /admin/saml-assertions.' },
  { path: '/admin-api/claims', group: 'Management API', name: 'Custom claims',
    specs: ['rfc7519', 'oidc'],
    what: 'NON-SPEC. The two JWT claim sets and the rules that govern them: ' +
          'the claim names this service sets itself and will not let you ' +
          'override, and the placeholders a value may use. Mirrors GET ' +
          '/admin/claims.' },
  { path: '/admin-api/claims/:action', group: 'Management API',
    name: 'Custom claim actions',
    specs: ['rfc7519', 'oidc'],
    effect: 'changes what every FUTURE access token and ID Token contains',
    what: 'NON-SPEC. Seven URLs behind one pattern: add, remove, clear, ' +
          'replace, and the three that set the DIRECTORY ATTRIBUTE half — ' +
          'attributes, attributes-all, attributes-clear. ADDITIVE only — a ' +
          'claim this service sets itself is refused rather than overridden, ' +
          'because every one of those is load-bearing. A `set` of saml2 or ' +
          'saml11 is refused here and named: that door is ' +
          '/admin-api/saml-attributes. Nothing already issued changes. ' +
          'Mirrors POST /admin/claims.' },
  { path: '/admin-api/userinfo-claims', group: 'Management API',
    name: 'UserInfo claims',
    specs: ['oidc'],
    what: 'NON-SPEC. The UserInfo claim set of the same store, the catalogue ' +
          'of LDAP attribute types it chooses from, and the one thing no ' +
          'operation here sets: OIDC Core section 5.5\'s claims request — ' +
          'every name a client may ask for, the four layers of precedence, ' +
          'what is carried and NOT enforced (essential, value, values), and ' +
          'the non-spec way to send one straight to /oauth2/userinfo. ' +
          '?request= previews what a given claims request would return, ' +
          'computed by the two functions that endpoint itself calls. Mirrors ' +
          'GET /admin/userinfo-claims.' },
  { path: '/admin-api/userinfo-claims/:action', group: 'Management API',
    name: 'UserInfo claim actions',
    specs: ['oidc'],
    effect: 'changes what EVERY UserInfo response carries, including for ' +
            'clients already holding their tokens',
    what: 'NON-SPEC. The same seven URLs behind one pattern, on the one ' +
          'UserInfo set: add, remove, clear, replace, attributes, ' +
          'attributes-all, attributes-clear. One action function and one ' +
          'store behind this, /admin-api/claims/:action and ' +
          '/admin-api/saml-attributes/:action alike; what differs is which ' +
          'sets each accepts, and a `set` this door does not carry is ' +
          'refused by name. UNLIKE the other two, what it changes is visible ' +
          'immediately to a client that is already holding its tokens — a ' +
          'UserInfo response is built on every call. Mirrors POST ' +
          '/admin/userinfo-claims.' },
  { path: '/admin-api/federation', group: 'Management API',
    name: 'Federation relationships',
    specs: ['saml2-profiles', 'saml11-profiles', 'ws-federation', 'oidc',
            'rfc6749'],
    what: 'NON-SPEC. Every federation relationship in both directions, with ' +
          'the fields each still needs before it can work — read off the ' +
          'same per-protocol rule the endpoint applies, so a caller can ' +
          'check its own configuration without reimplementing it. Mirrors ' +
          'GET /admin/federation. fedClientSecret is never returned; that is ' +
          'not a security boundary and is not claimed as one, since an ' +
          'ldapsearch shows it — it is this API not being a second way to ' +
          'read a credential belonging to somebody else\'s service out of ' +
          'this process.' },
  { path: '/admin-api/federation/:action', group: 'Management API',
    name: 'Configure a federation relationship',
    specs: ['saml2-profiles', 'saml11-profiles', 'ws-federation', 'oidc',
            'rfc6749'],
    effect: 'the same seven writes the console\'s forms make, and this API ' +
            'is NOT GATED',
    what: 'NON-SPEC. create, set, add-value, remove-value, enable, disable, ' +
          'rotate-key, delete, and the partner\'s Shared Signals acts ' +
          '(signals-discover, -create-stream, -read-stream, -update-stream, ' +
          '-delete-stream, -set-status, -add-subject, -remove-subject, ' +
          '-verify, -poll-now and -unblock, #373) — calling ' +
          'federationAction(), which is the ' +
          'same function the console posts to. **It is how a test configures ' +
          'a federation partner with no browser at all**, which is the only ' +
          'way this feature can be exercised automatically. The honest ' +
          'consequence, stated rather than buried: anybody who can reach ' +
          'this port can configure a signing certificate this service will ' +
          'then believe. That is not a new hole — the same caller can ' +
          'already grant itself every admin role and mint a token for any ' +
          'username — but it is the sharpest form of it.' },
  { path: '/admin-api/saml2', group: 'Management API',
    name: 'SAML 2.0 identity provider',
    specs: ['saml2', 'saml2-metadata', 'saml2-profiles'],
    what: 'NON-SPEC. Every SAML 2.0 service provider and the FOUR ENDPOINT ' +
          'URLS each one is configured from — which is a per-row fact rather ' +
          'than a constant, because the metadata is per application. A ' +
          'caller that guessed the slug rule would be a second ' +
          'implementation of it. Also the saml2.* settings as read, and ' +
          'two numbers about the profile that are invisible until they are ' +
          'wrong: artifacts awaiting resolution and requests held for ' +
          'sign-in. Mirrors GET /admin/saml2.' },
  { path: '/admin-api/saml2/:action', group: 'Management API',
    name: 'SAML 2.0 service provider actions',
    specs: ['saml2', 'saml2-profiles'],
    effect: 'writes to the LDAP directory — the application entry, through ' +
            'the same function an ldapmodify reaches',
    what: 'NON-SPEC. Four URLs behind one pattern: register, ' +
          'set-logout-service, remove-logout-service, ' +
          'set-signing-certificate. None of them decides whether a request ' +
          'is ACCEPTED — any entityID is — they decide where a ' +
          'LogoutResponse goes and what is recorded. Mirrors POST ' +
          '/admin/saml2.' },
  { path: '/admin-api/saml11', group: 'Management API',
    name: 'SAML 1.1 identity provider',
    specs: ['saml11', 'saml11-profiles', 'saml2-metadata'],
    what: 'NON-SPEC. Every SAML 1.1 relying party and the THREE ENDPOINT ' +
          'URLS each one is configured from, per row for the same reason the ' +
          'SAML 2.0 resource\'s are. Also the saml11.* settings as ' +
          'read, and THREE numbers about the profile: artifacts awaiting ' +
          'resolution and flows held for sign-in, which behave like the 2.0 ' +
          'ones, and assertions held by reference, which does NOT — it is ' +
          'capped rather than swept, so sitting at its ceiling is the ' +
          'healthy state. Mirrors GET /admin/saml11.' },
  { path: '/admin-api/saml11/:action', group: 'Management API',
    name: 'SAML 1.1 relying party actions',
    specs: ['saml11', 'saml11-profiles'],
    effect: 'writes to the LDAP directory — the application entry, through ' +
            'the same function an ldapadd reaches',
    what: 'NON-SPEC. ONE action, `register`, where the SAML 2.0 resource has ' +
          'four: there is no logout service to declare and no signing ' +
          'certificate to record, because SAML 1.1 has neither a Single ' +
          'Logout nor a request for a relying party to sign. Registering is ' +
          'optional and buys two things — a metadata document to hand ' +
          'somebody, and a NAME to put in providerId so the audience is not ' +
          'guessed. Mirrors POST /admin/saml11.' },
  { path: '/admin-api/saml-idp-initiated', group: 'Management API',
    name: 'SAML applications a sign-in may start here for',
    specs: ['saml2-profiles', 'saml11-profiles'],
    what: 'NON-SPEC (#749). The SAML 2.0 service providers and SAML 1.1 ' +
          'relying parties for which an identity-provider-initiated ' +
          'sign-in is allowed — the realm setting or the entry\'s ' +
          'override, asked through the function /launch/{app} asks — one ' +
          'row per application and family, each with its /launch link and ' +
          'the protocol\'s own unsolicited endpoint, paged. Mirrors the ' +
          'IdP-Initiated SSO tab of /admin/saml2.' },
  { path: '/admin-api/saml-attributes', group: 'Management API',
    name: 'Custom SAML attributes',
    specs: ['saml2', 'saml11'],
    what: 'NON-SPEC. The two SAML attribute sets of the same store, the ' +
          'catalogue of LDAP attribute types they choose from, and the one ' +
          'rule that is theirs: the AttributeNamespace a SAML 1.1 attribute ' +
          'gets when the call does not name one. There is no reserved-name ' +
          'list here and the absence is the answer — that list is a JWT ' +
          'rule. Mirrors GET /admin/saml-attributes.' },
  { path: '/admin-api/saml-attributes/:action', group: 'Management API',
    name: 'Custom SAML attribute actions',
    specs: ['saml2', 'saml11'],
    effect: 'changes what every FUTURE SAML assertion contains',
    what: 'NON-SPEC. The same seven URLs behind one pattern, on the two SAML ' +
          'sets: add, remove, clear, replace, attributes, attributes-all, ' +
          'attributes-clear. One action function and one store behind this ' +
          'and /admin-api/claims/:action alike; what differs is which sets ' +
          'each accepts. Mirrors POST /admin/saml-attributes.' },
  { path: '/admin-api/credential-claims', group: 'Management API',
    name: 'Credential claims',
    specs: ['oid4vci', 'sd-jwt-vc', 'vcdm', 'rfc4519'],
    what: 'NON-SPEC. Which claims an issued Verifiable Credential carries — ' +
          'the catalogue of LDAP attribute types, what is selected from it, ' +
          'which terms ldp_vc cannot carry, and a preview of what one ' +
          'person\'s credential would contain if it were issued now. Mirrors ' +
          'GET /admin/vc.' },
  { path: '/admin-api/credential-claims/:action', group: 'Management API',
    name: 'Credential claim actions',
    specs: ['oid4vci', 'sd-jwt-vc', 'vcdm', 'rfc4519'],
    effect: 'changes what every FUTURE Verifiable Credential contains, AND ' +
            'writes to the LDAP directory',
    what: 'NON-SPEC. Five URLs behind one pattern: select, add, remove, ' +
          'defaults, populate. Changing the selection SWEEPS the directory — ' +
          'every person under ou=users gains the selected attributes they ' +
          'are missing, invented deterministically from their username, and ' +
          'an attribute already there is never overwritten. The issuer ' +
          'metadata is built from the same selection, so what is advertised ' +
          'cannot drift from what is minted. Mirrors POST /admin/vc.' },
  { path: '/admin-api/verifier-request', group: 'Management API',
    name: 'Verifier request (the bar door)',
    specs: ['oid4vp', 'sd-jwt-vc', 'vcdm', 'rfc4519'],
    what: 'NON-SPEC. What the OID4VP Verifier asks a wallet for, in which ' +
          'credential format, and the dcql_query they ' +
          'build — from the function that builds the real one, so it is the ' +
          'next Authorization Request rather than a description of it. Each ' +
          'catalogue row also says whether the ISSUER currently mints that ' +
          'claim. Mirrors GET /admin/vc-verifier-config.' },
  { path: '/admin-api/verifier-request/:action', group: 'Management API',
    name: 'Verifier request actions',
    specs: ['oid4vp', 'sd-jwt-vc', 'vcdm'],
    effect: 'changes the dcql_query of every FUTURE OID4VP Authorization ' +
            'Request',
    what: 'NON-SPEC. Five URLs behind one pattern: select, add, remove, ' +
          'defaults, format. A claim NOT in the catalogue can be asked for ' +
          'and that is the point — nothing here issues it, so it is the only ' +
          'way to exercise what a wallet does with a request it cannot ' +
          'satisfy. Requesting NOTHING is also a setting: DCQL reads an ' +
          'absent claims member as the whole credential. A request already ' +
          'in flight keeps the claims it was built with. Mirrors POST ' +
          '/admin/vc-verifier-config.' },
  { path: '/admin-api/verifications/:action', group: 'Management API',
    name: 'Start a verification',
    specs: ['oid4vp', 'siopv2', 'rfc9101'],
    effect: 'builds an OID4VP Authorization Request and records its ' +
            'transaction',
    what: 'NON-SPEC (#587). Where a verification starts, for an ' +
          'administrator or an application holding Admin Write (#594: the ' +
          'development companion\'s bar door is one). The body names ' +
          'format, by, client_id_prefix, response_type, response_mode, ' +
          'mode, wallet, and redirect_uri — the caller\'s page the Response ' +
          'Endpoint sends the wallet to afterwards, one of the calling ' +
          'client\'s registered redirect URIs where only registered ' +
          'addresses are accepted. The answer is JSON: the state, the ' +
          'wallet URL a same-device start goes to, the openid4vp:// (or ' +
          'siopv2://) URI a cross-device QR code carries, and the ' +
          'request_uri by reference. Answered in every mode. Mirrors the ' +
          'Start a verification form on /admin/vc.' },
  { path: '/admin-api/verifications', group: 'Management API',
    name: 'A verification\'s outcome',
    specs: ['oid4vp'],
    what: 'NON-SPEC (#587). With ?state=, what the Verifier decided — ' +
          'every check and the disclosed claims (404 for a state with no ' +
          'record); without, the realm\'s open verifications and what each ' +
          'decided, newest first — the list the Verifier request tab ' +
          'draws. A wallet sign-in is not listed.' },
  { path: '/admin-api/oid4vci/last-request', group: 'Management API',
    name: 'The last Credential Request',
    specs: ['oid4vci', 'rfc7516'],
    what: 'NON-SPEC (#594). How the OpenID4VCI issuer\'s last Credential ' +
          'Request arrived: its media type and, encrypted, its JWE\'s kid, ' +
          'alg and enc — never the request. A wallet cannot prove it ' +
          'encrypted; only the issuer knows what arrived. Admin Read; until ' +
          '#594 the development-only /oid4vci/last_request.' },
  { path: '/admin-api/oid4vci/notifications', group: 'Management API',
    name: 'A credential\'s notification',
    specs: ['oid4vci'],
    what: 'NON-SPEC (#594). With ?id=, what a wallet told the Notification ' +
          'Endpoint about the credential that notification_id names: the ' +
          'event, its description and when (404 for an id this issuer did ' +
          'not issue). Admin Read; until #594 the development-only ' +
          '/oid4vci/notification/:id.' },

  // --- WS-Trust ---
  { path: '/sts', group: 'WS-Trust', name: 'Security Token Service',
    specs: ['ws-trust', 'wss-username', 'wss-kerberos', 'saml2', 'xmldsig'],
    what: 'POST a SOAP RequestSecurityToken; dispatches on wst:RequestType ' +
          '(Issue, Renew, Validate, Cancel) and returns an RSTR. GET ' +
          'describes the endpoint. An application may require named ' +
          'elements of the request and of the response to be XML ' +
          'Encryption (xenc:EncryptedData). A message that does not match ' +
          'that map is a fault, and processing stops.' },
  { path: '/sts/metadata', group: 'WS-Trust', name: 'WS-Trust metadata',
    specs: ['ws-trust', 'wss-username', 'wss-kerberos', 'saml2', 'xmldsig'],
    what: 'WSDL 1.1 with WS-SecurityPolicy. Each trust version (May 2004, ' +
          'February 2005, 1.3 and 1.4) has a port type of its own with ' +
          'the operations it defines, each input and output naming its ' +
          'wsa:Action, and a SOAP 1.1 and a SOAP 1.2 port at /sts. The ' +
          'credentials are a UsernameToken, a SAML 2.0 or SAML 1.1 ' +
          'assertion, a JWT, an X.509 signature, a Kerberos token when ' +
          'wstrust.acceptKerberos is on, and a TLS client certificate when ' +
          'wstrust.acceptClientCertificate is on. Served with ' +
          'Cache-Control: no-store.' },
  { path: '/sts/metadata/capabilities', group: 'WS-Trust',
    name: 'WS-Trust token capabilities',
    specs: ['ws-trust'],
    what: 'An Iya-STS extension (urn:iya-sts:metadata:token-capabilities:1' +
          '): every credential /sts accepts, every token type it issues, ' +
          'and each pair as supported, conditional or unsupported with ' +
          'its conditions, built from the running settings. Served with ' +
          'Cache-Control: no-store.' },
  { path: '/sts/metadata/capabilities.xsd', group: 'WS-Trust',
    name: 'WS-Trust token capabilities schema',
    specs: ['ws-trust'],
    what: 'The XML Schema of the token capability document.' },
  { path: '/sts/mex', group: 'WS-Trust', name: 'WS-MetadataExchange',
    specs: ['ws-trust', 'ws-mex'],
    what: 'POST a WS-Transfer Get or a WS-MetadataExchange GetMetadata ' +
          '(2004/09), SOAP 1.1 or 1.2; the answer is a mex:Metadata ' +
          'holding the WSDL, the token capability document and its ' +
          'schema as three sections.' },
  { path: '/sts/cert', group: 'WS-Trust', name: 'STS certificate',
    specs: ['ws-trust'], what: 'The PEM certificate whose key signs the ' +
                               'assertions, so a relying party can verify ' +
                               'them.' },

  // --- WS-Federation ---
  { path: '/wsfed', group: 'WS-Federation', name: 'Passive requestor endpoint',
    specs: ['ws-federation', 'saml11', 'saml2', 'xmldsig', 'ws-trust'],
    effect: 'with no wa it describes itself; wa=wsignin1.0 shows the sign-in ' +
            'screen, or POSTs a token to wreply when a session already exists',
    what: 'GET or POST, dispatching on wa: wsignin1.0 signs in and POSTs an ' +
          'RSTR to wreply (section 13.2.2 — a form POST, never a redirect, ' +
          'so the token is not length-limited and never reaches a URL or a ' +
          'Referer header); wsignout1.0 ends the session and sends a cleanup ' +
          'request to every relying party it signed into; wsignoutcleanup1.0 ' +
          'ends it without fanning out. Reads wtrealm (required, and the ' +
          'audience), wreply (optional — defaults to the registered ' +
          'wsfedReplyUrl), wctx ' +
          '(echoed byte for byte), wct, wfresh (MINUTES), wauth (a hardware ' +
          'or multi-factor demand the session does not meet is a step-up ' +
          'through the sign-in, refused only if that fails), whr and a ' +
          'wreq RST by value. The token is a SAML 1.1 assertion by default ' +
          'because that is what AD FS issues; ?tokenType=saml2 and ' +
          '?trust=1.3 are NON-SPEC switches for the other token type and the ' +
          'ws-sx RSTR Collection wrapper. wattr1.0 and wpseudo1.0 answer ' +
          '501; wreqptr is refused.' },
  { path: '/wsfed/autopost.js', group: 'WS-Federation', name: 'Sign-in ' +
      'response auto-post script',
    specs: ['ws-federation'],
    what: 'Submits the section 13.2.2 form. A separate resource rather than ' +
          'an inline script for the reason the WebAuthn one is: this service ' +
          'sets script-src \'none\' on every response, and that page admits ' +
          'only this script, by its hash and a nonce fresh for each ' +
          'response, never \'self\'. With scripting off the page\'s submit ' +
          'button is the whole mechanism, which is why it is labelled for a ' +
          'person rather than hidden.' },
  { path: '/FederationMetadata/2007-06/FederationMetadata.xml',
    group: 'WS-Federation',
    name: 'Federation metadata', specs: ['ws-federation', 'xmldsig', 'saml11',
                                         'saml2'],
    what: 'A SIGNED EntityDescriptor with a fed:SecurityTokenServiceType ' +
          'role: the signing certificate, fed:TokenTypesOffered (SAML 1.1 ' +
          'and 2.0), fed:ClaimTypesOffered, and both the ' +
          'PassiveRequestorEndpoint and the SecurityTokenServiceEndpoint. At ' +
          'AD FS\'s path because WS-Federation names none and that is where ' +
          'relying parties look. The signature is the FIRST child of ' +
          'EntityDescriptor, where the SAML metadata schema requires it. ' +
          'Since #524 it is the WS-Federation VIEW of the realm\'s one ' +
          'entity: the SAML IDPSSODescriptor and AttributeAuthorityDescriptor ' +
          '(SAML 2.0 and 1.1) beside the WS-Federation role. ' +
          '/saml2/metadata and /saml11/metadata serve the same document ' +
          'without that role, whose xsi:type a SAML-only validator cannot ' +
          'resolve.' },
  { path: '/wsfed/metadata/:rp', group: 'WS-Federation',
    name: 'Federation metadata for ONE relying party',
    specs: ['ws-federation', 'xmldsig', 'saml11', 'saml2'],
    what: 'THE SAME DOCUMENT, PER APPLICATION (#494): its entityID is the ' +
          'realm\'s one issuer, its OAuth issuer, as everywhere (#523). ' +
          'The segment is ' +
          'the application\'s identifier (its wtrealm) or its slug. A ' +
          'segment naming no REGISTERED application is a 404 in both modes ' +
          '(STS-WSFED-0019). no-store.' },
  { path: '/wsfed/initiate/:rp', group: 'WS-Federation',
    name: 'Identity-provider-initiated sign-in',
    specs: ['ws-federation', 'saml11', 'saml2', 'xmldsig', 'ws-trust'],
    effect: 'signs the person in if need be, then POSTs a section 13.2.2 ' +
            'sign-in response to the relying party\'s registered reply ' +
            'address',
    what: 'NON-SPEC (#712): WS-Federation 1.2 defines no request for this ' +
          'identity provider to start a sign-in, so the link is this ' +
          'service\'s. The segment is a REGISTERED relying party\'s ' +
          'identifier (its wtrealm) or slug (else 404, STS-WSFED-0024). OFF ' +
          'until wsfed.idpInitiatedSso or the entry\'s wsfedIdpInitiatedSso ' +
          'turns it on (403, STS-WSFED-0025). A wreply is refused ' +
          '(STS-WSFED-0026): the response goes only to the first ' +
          'wsfedReplyUrl registered for it, never an observed one ' +
          '(STS-WSFED-0027 when there is none). wctx is echoed byte for ' +
          'byte; tokenType and trust mean what they mean at /wsfed. The ' +
          'issuance is a wsignin1.0\'s — the session, the issuance policy, ' +
          'session-presented, the realm recorded for /logout — and a ' +
          'denial on risk steps the person up once.' },
  { path: '/wsfed/initiate', group: 'WS-Federation',
    name: 'Identity-provider-initiated sign-in, by wtrealm',
    specs: ['ws-federation', 'saml11', 'saml2', 'xmldsig', 'ws-trust'],
    what: 'NON-SPEC (#712): /wsfed/initiate/{rp} with the relying party as ' +
          '?wtrealm= rather than a path segment, for an identifier whose ' +
          'slashes a path carries badly. The same rules.' },

  // --- SAML 2.0 ---
  // The profile whose absence this file documented at length until 2026-08-24.
  // The `saml2` coverage note above was rewritten in the same change; if one of
  // them says there is no Web SSO profile here, it is that note that is wrong.
  { path: '/saml2', group: 'SAML 2.0', name: 'What the profile is',
    specs: ['saml2', 'saml2-bindings', 'saml2-profiles', 'saml2-metadata'],
    what: 'A description page: the endpoints, the four bindings, and how ' +
          'the per-service-provider metadata works. GET /sts and GET /wsfed ' +
          'answer the same way for the same reason — an endpoint that 400s ' +
          'at somebody who wanted to know what it was is a bad first ' +
          'impression. Drawn in the browser since #584; ?format=json, or an ' +
          'Accept preferring JSON, answers its view as data.' },
  { path: '/saml2/description.js', group: 'SAML 2.0',
    name: 'The description page\'s script', specs: [],
    what: 'NON-SPEC (#584). The runtime and renderers of the six ' +
          'protocol families\' description pages, one file built by ' +
          'build-typescript.sh (common/description-pages-spa.js) and ' +
          'served precompressed on each family\'s own path: here it ' +
          'draws GET /saml2 from the view its shell carries.' },
  { path: '/saml2/metadata', group: 'SAML 2.0', name: 'Identity provider ' +
                                                      'metadata',
    specs: ['saml2-metadata', 'xmldsig'],
    what: 'The SIGNED IDPSSODescriptor: both SSO bindings, both SLO ' +
          'bindings, the artifact resolution service, the NameID formats and ' +
          'the signing certificate. ds:Signature goes FIRST inside ' +
          'EntityDescriptor, where the metadata schema puts it — a protocol ' +
          'message puts it after Issuer, so the two are not interchangeable. ' +
          'no-store, because the signing key is regenerated on every start.' },
  { path: '/saml2/metadata/:sp', group: 'SAML 2.0',
    name: 'Identity provider metadata for ONE service provider',
    specs: ['saml2-metadata', 'xmldsig'],
    what: 'THE SAME DOCUMENT, PER APPLICATION: endpoints scoped to that ' +
          'service provider, under the realm\'s one entityID, its OAuth ' +
          'issuer (#523). IN DEVELOPMENT IT 404s FOR NOTHING — ' +
          'an entityID nobody registered is registered BY THE ASK, so a ' +
          'service provider can be pointed here before anything is ' +
          'provisioned. IN PRODUCT (#112) it is a 404 for anything that is ' +
          'not a registered SAML 2.0 service provider, and so is every ' +
          'other {sp} path (STS-SAML-0082). The segment ' +
          'is the percent-encoded entityID, or a slug (app-<12 hex>) where ' +
          'the entityID is not safe in a path.' },
  { path: '/saml2/sso', group: 'SAML 2.0', name: 'Single Sign-On service',
    specs: ['saml2', 'saml2-bindings', 'saml2-profiles', 'xmldsig'],
    effect: 'starts a browser sign-on session — the SAME session OAuth 2.0 / ' +
            'OIDC and WS-Federation use',
    what: 'GET is the HTTP Redirect binding and POST is the HTTP POST ' +
          'binding, or HTTP-POST-SimpleSign when the form carries SigAlg and ' +
          'Signature; the RESPONSE goes back on whichever the ' +
          'AuthnRequest\'s ProtocolBinding asked for, HTTP POST by ' +
          'default. It has NO ' +
          'SIGN-IN SCREEN OF ITS OWN: a POST-binding request is held and ' +
          'turned into a GET so the SameSite=Lax session cookie is visible, ' +
          'and the screen is /authn/login. ANY entityID is accepted, and the ' +
          'first valid request from one creates its application entry. A ' +
          'request signature is VERIFIED against the service provider\'s ' +
          'registered certificate and refused when it does not verify; an ' +
          'unsigned request is refused where ' +
          'saml2.requireSignedAuthnRequests (on in product) or the service ' +
          'provider\'s metadata requires a signature, and every request is ' +
          'refused once that metadata has expired. Since #190 a request is ' +
          'also refused when its Destination is not this endpoint (or it is ' +
          'signed and names none), its IssueInstant is not fresh, its ' +
          'Version is not 2.0, or its ID has been answered before.' },
  { path: '/saml2/sso/:sp', group: 'SAML 2.0',
    name: 'Single Sign-On service for ONE service provider',
    specs: ['saml2', 'saml2-bindings', 'saml2-profiles', 'xmldsig'],
    effect: 'the same, and it is the same endpoint',
    what: 'In product, a 404 for a name nobody registered (#112). ' +
          'The address the per-application metadata publishes. The scope in ' +
          'the path decides which identity provider names itself in the ' +
          'answer; the AuthnRequest\'s own Issuer decides who the assertion ' +
          'is for either way, so a request that disagrees with the path is ' +
          'answered for its Issuer.' },
  { path: '/saml2/unsolicited', group: 'SAML 2.0',
    name: 'Identity-provider-initiated sign-in',
    specs: ['saml2', 'saml2-profiles', 'saml2-bindings', 'xmldsig'],
    effect: 'starts a browser sign-on session, as the SSO service does',
    what: 'An UNSOLICITED Response (saml-profiles-2.0-os section 4.1.5, ' +
          '#189): providerId names the service provider (the path segment ' +
          'may instead), shire one of its registered assertion consumer ' +
          'services (the default otherwise), target the RelayState, and ' +
          'binding post, simplesign or artifact (the endpoint\'s own ' +
          'binding otherwise; never HTTP-Redirect). Signs the person in ' +
          'through /authn/login when there is no session; the Response ' +
          'and its assertion carry no InResponseTo. The service provider ' +
          'must be registered in product, and it is answered only where ' +
          'saml2.idpInitiatedSso is on for it — OFF by default, ' +
          'saml2IdpInitiatedSso on its entry turning it on (#711). A ' +
          'step-up the issuance policy asks for on the session\'s risk ' +
          'sends the person to re-authenticate and back, once.' },
  { path: '/saml2/unsolicited/:sp', group: 'SAML 2.0',
    name: 'Identity-provider-initiated sign-in for ONE service provider',
    specs: ['saml2', 'saml2-profiles'],
    effect: 'the same, and it is the same endpoint',
    what: 'In product, a 404 for a name nobody registered (#112). The path ' +
          'segment names the service provider when providerId does not.' },
  { path: '/saml2/aa', group: 'SAML 2.0', name: 'Attribute authority',
    specs: ['saml2', 'saml2-bindings', 'saml2-profiles', 'xmldsig'],
    what: 'POST a SOAP 1.1 envelope carrying a <samlp:AttributeQuery> ' +
          '(the Assertion Query and Request profile, saml-profiles-2.0-os ' +
          'section 6; #189) and get back a Response with an assertion ' +
          'carrying the subject\'s attributes — signed, encrypted where ' +
          'the service provider\'s sign-ins are, and holding no ' +
          'AuthnStatement. A BACK CHANNEL with a release policy: the ' +
          'caller is the service provider its Issuer names, authenticated ' +
          'as the artifact resolver\'s caller is; the subject is one a ' +
          'live session here gave that service provider, by the NameID ' +
          'it was given (else UnknownPrincipal); the issuance policy is ' +
          'asked; and what is released is what its sign-in released, ' +
          'narrowed to the attributes the query names.' },
  { path: '/saml2/aa/:sp', group: 'SAML 2.0',
    name: 'Attribute authority for ONE service provider',
    specs: ['saml2', 'saml2-bindings'],
    what: 'In product, a 404 for a name nobody registered (#112). The ' +
          'AttributeService the per-application metadata publishes, in an ' +
          'AttributeAuthorityDescriptor of its own.' },
  { path: '/saml2/ars', group: 'SAML 2.0', name: 'Artifact Resolution Service',
    specs: ['saml2', 'saml2-bindings', 'saml2-profiles'],
    what: 'POST a SOAP 1.1 envelope carrying an ArtifactResolve and get one ' +
          'back carrying the message. A BACK CHANNEL: the browser never ' +
          'touches it, which is the whole point of the artifact profile — ' +
          'the assertion never passes through the user agent. The caller ' +
          'must be the service provider the artifact was issued to, and ' +
          'authenticated as it — a signature on the ArtifactResolve or its ' +
          'registered certificate as the TLS client certificate — where ' +
          'signed requests are required (product, by default). AN ARTIFACT ' +
          'RESOLVES EXACTLY ONCE (section 3.6.4.1): resolving destroys it, ' +
          'and the second attempt is refused with a status naming the ' +
          'reason. GET describes the endpoint and shows the curl.' },
  { path: '/saml2/ars/:sp', group: 'SAML 2.0',
    name: 'Artifact Resolution Service for ONE service provider',
    specs: ['saml2', 'saml2-bindings'],
    what: 'In product, a 404 for a name nobody registered (#112). ' +
          'The address the per-application metadata publishes, and the same ' +
          'service: an artifact is found by its own value rather than by the ' +
          'path it is resolved at.' },
  { path: '/saml2/slo', group: 'SAML 2.0', name: 'Single Logout service',
    specs: ['saml2', 'saml2-bindings', 'saml2-profiles', 'xmldsig'],
    effect: 'ENDS the browser sign-on session, which signs the OAuth 2.0 / ' +
            'OIDC and WS-Federation sides out too',
    what: 'Both directions. A LogoutRequest from a service provider ends the ' +
          'session and is answered with a LogoutResponse on the binding it ' +
          'arrived on; a bare GET ends the session and NAMES every service ' +
          'provider it signed into, with a LogoutRequest built for each. ' +
          'A LogoutRequest\'s or LogoutResponse\'s signature is verified ' +
          'under the same policy as an AuthnRequest\'s, and one that is ' +
          'refused ends no session. The LogoutResponse goes to the ' +
          'SingleLogoutService of the service provider\'s consumed ' +
          'metadata, else a declared one, else ' +
          'saml2.defaultSingleLogoutService — and is otherwise a GUESS, ' +
          'said out loud. A LogoutRequest arriving with NO cookie — a ' +
          'service provider\'s back-channel POST — ends the session its ' +
          'SessionIndex names when that session gave it that NameID ' +
          '(#192). The LogoutRequests identity-provider-initiated logout ' +
          'builds are signed on the Redirect binding\'s query string.' },
  { path: '/saml2/slo/:sp', group: 'SAML 2.0',
    name: 'Single Logout service for ONE service provider',
    specs: ['saml2', 'saml2-bindings', 'saml2-profiles'],
    effect: 'the same, and it is the same endpoint',
    what: 'In product, a 404 for a name nobody registered (#112). ' +
          'The address the per-application metadata publishes.' },
  { path: '/saml2/autopost.js', group: 'SAML 2.0', name: 'HTTP POST binding ' +
      'auto-post script',
    specs: ['saml2-bindings'],
    what: 'The FIFTH scripted page in this service, and the argument is made ' +
          'again in saml2_sso.js rather than by analogy: the HTTP POST ' +
          'binding IS a self-submitting form, so there is no version of it ' +
          'without a script. script-src admits only this one resource, by ' +
          'its hash and a nonce fresh for each response, never \'self\' or ' +
          '\'unsafe-inline\', and the page carries a REAL SUBMIT BUTTON — ' +
          'with scripting off the button is the whole mechanism.' },

  // --- SAML 1.1 ---
  { path: '/saml11', group: 'SAML 1.1', name: 'What the profile is',
    specs: ['saml11', 'saml11-bindings', 'saml11-profiles'],
    what: 'A description page: the endpoints, the two browser profiles, and ' +
          'the list of what SAML 1.1 spells differently from 2.0 — which is ' +
          'most of what makes this a separate implementation rather than a ' +
          'flag. GET /saml2, GET /sts and GET /wsfed answer the same way. ' +
          'Drawn in the browser since #584; ?format=json, or an Accept ' +
          'preferring JSON, answers its view as data.' },
  { path: '/saml11/description.js', group: 'SAML 1.1',
    name: 'The description page\'s script', specs: [],
    what: 'NON-SPEC (#584). The runtime and renderers of the six ' +
          'protocol families\' description pages, one file built by ' +
          'build-typescript.sh (common/description-pages-spa.js) and ' +
          'served precompressed on each family\'s own path: here it ' +
          'draws GET /saml11 from the view its shell carries.' },
  { path: '/saml11/metadata', group: 'SAML 1.1', name: 'Identity provider ' +
                                                       'metadata',
    specs: ['saml11', 'saml2-metadata', 'xmldsig'],
    what: 'SIGNED, and it is a SAML 2.0 METADATA DOCUMENT describing a SAML ' +
          '1.1 identity provider — which is correct rather than a ' +
          'compromise: SAML 1.1 has no metadata specification of its own, ' +
          'and what every relying party consumes is an EntityDescriptor ' +
          'whose protocolSupportEnumeration is ' +
          'urn:oasis:names:tc:SAML:1.1:protocol. TWO descriptors: an ' +
          'IDPSSODescriptor for the browser profiles and an ' +
          'AttributeAuthorityDescriptor for the responder\'s query half, ' +
          'because a Shibboleth service provider looks for its attribute ' +
          'authority in the second and will not find it in the first. THERE ' +
          'IS NO SingleLogoutService — SAML 1.1 has no Single Logout. ' +
          'no-store, because the signing key is regenerated on every start.' },
  { path: '/saml11/metadata/:rp', group: 'SAML 1.1',
    name: 'Identity provider metadata for ONE relying party',
    specs: ['saml11', 'saml2-metadata', 'xmldsig'],
    what: 'THE SAME DOCUMENT, PER APPLICATION, and the same rule the SAML ' +
          '2.0 one follows: in development it 404s for nothing, because an ' +
          'identifier nobody registered is registered BY THE ASK; in ' +
          'product (#112) it, /saml11/sso/{rp} and /saml11/responder/{rp} ' +
          'are a 404 for anything that is not a registered SAML 1.1 ' +
          'relying party (STS-SAML-0083). The segment is the ' +
          'percent-encoded identifier or a slug, and the slug is THE SAME ' +
          'ONE /saml2 uses — one application has one handle across both ' +
          'profiles, or the console would show one entry as two. The ' +
          'providerID is the realm\'s one issuer (#523).' },
  { path: '/saml11/sso', group: 'SAML 1.1', name: 'Inter-site transfer service',
    specs: ['saml11', 'saml11-bindings', 'saml11-profiles', 'xmldsig'],
    effect: 'starts a browser sign-on session — the SAME session OAuth 2.0 / ' +
            'OIDC, WS-Federation and SAML 2.0 use',
    what: 'SAML 1.1\'s name for what SAML 2.0 calls the Single Sign-On ' +
          'service, and the difference is not only vocabulary: THERE IS NO ' +
          'REQUEST MESSAGE. A flow starts with a TARGET and nothing else, so ' +
          'the relying party is named by Shibboleth\'s providerId parameter, ' +
          'by the path segment, or — failing both — GUESSED FROM THE ORIGIN ' +
          'of the TARGET, which is logged as a guess. It has no sign-in ' +
          'screen of its own and needs no POST-to-GET dance: the flow ' +
          'arrives as a top-level GET, which a SameSite=Lax cookie is ' +
          'carried on. ForceAuthn, IsPassive and RequestedAuthnContext have ' +
          'no spelling in this protocol, so they are absent rather than ' +
          'unimplemented. A request carrying shire (the Shibboleth ' +
          'AuthnRequest profile) is the relying party\'s start and is ' +
          'answered where saml11.spInitiatedSso is on for it; one with ' +
          'only a TARGET is a sign-in started here and is answered only ' +
          'where saml11.idpInitiatedSso is — OFF by default (#711).' },
  { path: '/saml11/sso/:rp', group: 'SAML 1.1',
    name: 'Inter-site transfer service for ONE relying party',
    specs: ['saml11', 'saml11-profiles'],
    effect: 'the same, and it is the same endpoint',
    what: 'In product, a 404 for a name nobody registered (#112). ' +
          'The address the per-application metadata publishes. With no ' +
          'providerId parameter the path segment is what names the relying ' +
          'party — which in SAML 1.1 matters more than it does in 2.0, where ' +
          'the request\'s own Issuer always could.' },
  { path: '/saml11/responder', group: 'SAML 1.1', name: 'SAML responder (SOAP)',
    specs: ['saml11', 'saml11-bindings', 'xmldsig'],
    what: 'POST a SOAP envelope carrying a <samlp:Request>. FOUR shapes are ' +
          'answered where the SAML 2.0 artifact service answers one, because ' +
          'this endpoint has to exist for the artifact profile anyway and an ' +
          'AttributeQuery is then the same builder behind the same envelope: ' +
          'AssertionArtifact (ONE-SHOT — resolving destroys it), ' +
          'AssertionIDReference (NOT one-shot; a reference is not a ' +
          'credential), AttributeQuery and AuthenticationQuery. The last two ' +
          'are SAML 1.1\'s ATTRIBUTE AUTHORITY, which is the half Shibboleth ' +
          'deployments leaned on. NOTHING AUTHENTICATES A QUERY in ' +
          'development — anybody who can reach this port can ask it about ' +
          'anybody, by name, every query is logged saying so, and product ' +
          'refuses both. An ARTIFACT is resolved only for the relying party ' +
          'it was issued to, authenticated by a signed Request or its ' +
          'registered certificate as the TLS client certificate where ' +
          'signed requests are required. GET describes the endpoint.' },
  { path: '/saml11/responder/:rp', group: 'SAML 1.1',
    name: 'SAML responder for ONE relying party',
    specs: ['saml11', 'saml11-bindings'],
    what: 'In product, a 404 for a name nobody registered (#112). ' +
          'The address the per-application metadata publishes, and the same ' +
          'service: an artifact is found by its own value rather than by the ' +
          'path it is resolved at. The scope decides the Recipient on the ' +
          'answer and the audience of a query\'s assertion when the query ' +
          'named no Resource.' },
  { path: '/saml11/autopost.js', group: 'SAML 1.1',
    name: 'Browser/POST profile auto-post script',
    specs: ['saml11-bindings', 'saml11-profiles'],
    what: 'The SIXTH scripted page in this service, and the argument is made ' +
          'again in saml11_sso.js rather than by analogy — which matters ' +
          'here precisely because the fifth was /saml2/autopost.js and "the ' +
          'same as next door" is the least useful thing that could be said. ' +
          'The Browser/POST profile IS a self-submitting form in its own ' +
          'older specification, arrived at independently. script-src ' +
          'admits only this one resource, by its hash and a nonce fresh for ' +
          'each response, never \'self\' or \'unsafe-inline\', and the page ' +
          'carries a REAL SUBMIT BUTTON — with scripting off the button is ' +
          'the whole mechanism.' },

  // --- Federation ---
  //
  // THE ONLY GROUP ON THIS PAGE WHERE THIS SERVICE IS THE CLIENT. Every other
  // endpoint listed here is something a caller asks OF this service; these are
  // where it consumes what somebody else issued, and where it will refuse.
  { path: '/federation', group: 'Federation', name: 'What federation is here',
    specs: ['saml2-profiles', 'saml11-profiles', 'ws-federation', 'oidc',
            'rfc6749'],
    what: 'A description page listing every configured relationship in both ' +
          'directions and the URL to configure at each partner. GET /saml2, ' +
          'GET /saml11 and GET /wsfed answer the same way and for the same ' +
          'reason. It is also the one page in this service that says out ' +
          'loud that a feature here REFUSES by default.' },
  { path: '/federation/pages.js', group: 'Federation',
    name: 'The federation pages\' script', specs: [],
    what: 'NON-SPEC (#580). The runtime and renderers of the federation ' +
          'pages that are this service\'s own, in one file built by ' +
          'build-typescript.sh (federation/federation-pages-spa.js) and ' +
          'served precompressed: it draws /federation, and what ' +
          '/federation/login/{id} and /federation/link/{handle} say when they ' +
          'refuse or sign somebody in with nowhere to send them, from the ' +
          'state each shell carries. The assertion consumer service\'s ' +
          'answers are not among them.' },
  { path: '/federation/login/:id', group: 'Federation',
    name: 'Start a federated sign-in',
    specs: ['saml2-profiles', 'saml11-profiles', 'ws-federation', 'oidc',
            'rfc6749'],
    effect: 'sends the browser to a FOREIGN identity provider — an ' +
            '<AuthnRequest>, an inter-site transfer URL, wa=wsignin1.0 or an ' +
            'OAuth 2.0 authorization request, whichever the relationship says',
    what: 'Takes ?returnTo=, a path on this service to land on afterwards, ' +
          'which is how a partner button on /authn/login satisfies whatever ' +
          'flow was already in progress. It REFUSES a relationship that is ' +
          'disabled (403) or enabled-and-half-configured (409) rather than ' +
          'starting something that cannot finish — the only endpoints in ' +
          'this service that refuse for a configuration reason. PKCE is ' +
          'always sent on the two OAuth-shaped protocols and there is no ' +
          'setting to stop it.' },
  { path: '/federation/initiate-login/:id', group: 'Federation',
    name: 'A sign-in the partner starts (initiate_login_uri)',
    specs: ['oidc'],
    effect: 'sends the browser to the partner OpenID Provider with an ' +
            'ordinary authorization request, as /federation/login/{id} does',
    what: 'OpenID Connect Core 1.0 section 4 (#930): the login initiation ' +
          'endpoint an OpenID Connect relationship registers at its partner ' +
          'as initiate_login_uri, GET or POST. REFUSED (403) unless the ' +
          'relationship sets fedInitiateLogin, because any page can send a ' +
          'browser here; `iss` is REQUIRED and must be the relationship\'s ' +
          'fedPeer (400 otherwise); `login_hint` is passed on to the ' +
          'partner; `target_link_uri` is followed only to a path on this ' +
          'service and dropped otherwise, so the endpoint is no open ' +
          'redirector.' },
  { path: '/federation/request/:id/:handle', group: 'Federation',
    name: 'A Request Object by reference',
    specs: ['oidc', 'rfc9101'],
    what: 'OpenID Connect Core 1.0 section 6.2 (#930): the Request Object ' +
          'an authorization request names in request_uri, for a ' +
          'relationship with fedRequestObject request_uri — ' +
          'application/oauth-authz-req+jwt, signed under ' +
          'fedRequestObjectSigningAlg with this realm\'s key (or unsigned, ' +
          'none). Answered ONCE: the handle is spent by the partner\'s ' +
          'fetch, and an address that names nothing is a 404.' },
  { path: '/federation/webfinger/:id', group: 'Federation',
    name: 'Find a person\'s OpenID Provider by WebFinger',
    specs: ['oidc-discovery', 'rfc7033'],
    effect: 'dials the host the typed identifier names — the one ' +
            'federation request whose host a caller chooses',
    what: 'OpenID Connect Discovery 1.0 section 2 (#930), for a ' +
          'relationship with fedWebFinger and fedDiscovery on: a form for ' +
          'an identifier (acct:user@host or a URL), and its answer — ' +
          'WebFinger at that host under the outbound policy (a private ' +
          'address dialled and pinned in product when ' +
          'security.outboundAllowedHosts admits it, and a literal public ' +
          'IP or cloud metadata address refused, no redirect, the cap), an ' +
          'issuer that must begin with fedPeer, its discovery document, ' +
          'and a link the person must follow to sign in there. Off, 403.' },
  { path: '/federation/fragment.js', group: 'Federation',
    name: 'The assertion consumer service\'s fragment script',
    specs: ['oidc', 'oauth-multiple-response-types'],
    what: 'NON-SPEC resource of a spec endpoint (#930): the one script the ' +
          'assertion consumer service\'s page runs when an OpenID Connect ' +
          'relationship chose fedResponseMode=fragment. A fragment never ' +
          'reaches a server, so the page reads it, removes it from the ' +
          'address and the history entry, and POSTs it to the same ' +
          'address, where it is consumed as a form_post response is. No ' +
          'markup can read a fragment, so there is no button to fall back ' +
          'on.' },
  { path: '/federation/acs/:id', group: 'Federation',
    name: 'Assertion consumer service / wreply / redirect_uri',
    specs: ['saml2', 'saml2-bindings', 'saml2-profiles', 'saml11',
            'saml11-bindings', 'ws-federation', 'oidc', 'rfc6749', 'xmldsig'],
    effect: 'STARTS A BROWSER SIGN-ON SESSION for somebody this service has ' +
            'never authenticated — the same session OAuth 2.0 / OIDC, ' +
            'WS-Federation, SAML and the admin console all read — and ' +
            'creates their directory entry',
    what: 'ONE PATH RECEIVES ALL FIVE PROTOCOLS: five would mean five URLs ' +
          'to configure at a partner and four ways to configure the wrong ' +
          'one, whose failure is a 404 in a browser AFTER a successful ' +
          'sign-in somewhere else. **THIS IS THE ONE ENDPOINT IN THIS ' +
          'SERVICE THAT IS NOT PERMISSIVE, AND CANNOT BE.** What arrives is ' +
          'an unauthenticated HTTP request claiming to be a person; the only ' +
          'thing between that and a session is the signature check against ' +
          'the certificate configured on the relationship. So: the signature ' +
          'must verify against THAT key and not against one the document ' +
          'brought, the issuer must be the configured partner, the assertion ' +
          'must be inside its validity window, and the response must answer ' +
          'a request this service sent unless fedAllowUnsolicited says ' +
          'otherwise. Every refusal draws a page naming the check and writes ' +
          'fedLastError on the relationship — it never redirects, because ' +
          'the person\'s sign-in already succeeded at the partner and the ' +
          'only interesting question is what this service disliked about the ' +
          'answer. An ENCRYPTED assertion, identifier or attribute, or a JWE ' +
          'ID Token, is decrypted with the relationship\'s own key under ' +
          'exactly the algorithms it publishes and its signature checked on ' +
          'what was inside (#168); every decryption failure is one code, so ' +
          'the answer is no oracle; AES-CBC and rsa-1_5 are refused in ' +
          'every mode, and a PLAINTEXT assertion is refused in product mode ' +
          'unless the relationship sets fedAllowUnencrypted.' },
  { path: '/federation/link/:handle', group: 'Federation',
    name: 'Link a partner\'s subject at first sign-in',
    specs: ['oidc', 'saml2', 'saml2-profiles', 'ws-federation', 'rfc6749'],
    effect: 'records a federationLink on the person\'s entry, writes the ' +
            'partner\'s attributes and STARTS the federated session — only ' +
            'after a local sign-in as that person',
    what: 'Where the local sign-in of fedSubjectPolicy link-at-first-sign-in ' +
          'returns (#109). A partner named an existing person whose account ' +
          'is not linked to its subject; a name is not an identifier (OpenID ' +
          'Connect Core section 5.7; SAML 2.0 Core section 8.3.7 links a ' +
          'persistent NameID rather than matching it), so the person signs ' +
          'in HERE as themselves first — password, and a second factor ' +
          'where one is held or required — and this path records the link. ' +
          'The handle is single-use and server-side, and bound by a cookie ' +
          'to the browser the partner\'s response arrived in (STS-FED-0111, ' +
          'the account-linking CSRF); it refuses a Cancel ' +
          '(STS-FED-0099), a spent or unknown handle (STS-FED-0100) and any ' +
          'browser whose latest sign-in is not that local one, as that ' +
          'person, just now (STS-FED-0101), and asks the subject policy, the ' +
          'rules and the administrator refusal again before writing ' +
          'anything.' },
  { path: '/federation/stepup/:handle', group: 'Federation',
    name: 'Finish a federated sign-in after a step-up on risk',
    specs: ['oidc', 'saml2', 'saml2-profiles', 'ws-federation', 'rfc6749'],
    effect: 'STARTS the federated session the partner\'s verified answer ' +
            'was held for — only after a second factor held HERE, as that ' +
            'person',
    what: 'Where a second factor returns when the issuance policy answered ' +
          'a federated sign-in with a step-up (#565). The partner\'s answer ' +
          'is the first factor, held server-side under a single-use handle ' +
          'bound by a cookie to the browser it arrived in (STS-FED-0111); ' +
          'the person proves an authenticator app or a security key they ' +
          'hold here — never a password, and never one enrolled now — and ' +
          'this path refuses a spent or unknown handle (STS-FED-0100) and ' +
          'any browser whose latest authentication is not that second ' +
          'factor, as that person, just now (STS-FED-0178). The session\'s ' +
          'amr is federated and the factor proved; its acr is mfa.' },
  { path: '/federation/profile/:handle', group: 'Federation',
    name: 'Give the details a consumer provider did not send (#729)',
    specs: ['oidc', 'rfc6749'],
    effect: 'CREATES the account a consumer provider\'s newcomer signs in ' +
            'to, once they have given what the realm requires',
    what: 'Where a consumer or social provider\'s newcomer is sent when ' +
          'this realm\'s attribute policy requires a value the provider ' +
          'did not send (STS-FED-0188), in product mode: GET draws a form ' +
          'asking for exactly the missing values, POST takes them. The ' +
          'provider\'s verified answer is held server-side under a ' +
          'single-use handle bound by a cookie to the browser it arrived ' +
          'in (STS-FED-0111), and the form carries a token held with it ' +
          '(STS-FED-0189). A value its attribute does not accept draws the ' +
          'form again (STS-FED-0190), five times at most (STS-FED-0191). ' +
          'Then the sign-in finishes as it began: the subject decision, the ' +
          'creation question and the issuance policy are asked again. A ' +
          'typed address is unverified. Nothing in the policy is relaxed.' },
  { path: '/federation/notifications/:id', group: 'Federation',
    name: 'A provider\'s server-to-server notification (#565)',
    specs: ['rfc7519'],
    effect: 'removes the person\'s link through the relationship on a ' +
            'consent revoked or an account deleted at the provider, which ' +
            'ends the sessions it started; records an address that stopped ' +
            'or started forwarding',
    what: 'Sign in with Apple\'s server-to-server notifications, for a ' +
          'relationship whose provider profile takes them. Apple POSTs ' +
          '{ payload }, a JWT verified against the relationship\'s keys and ' +
          'nothing else — issuer Apple, audience the client id — and ' +
          'accepted once ever by its jti (STS-FED-0186 otherwise). Its ' +
          'events name a type and the person\'s subject: consent-revoked ' +
          'and account-delete remove that subject\'s link through this ' +
          'relationship, never the entry, and email-disabled and ' +
          'email-enabled are recorded. 404 (STS-FED-0187) for a ' +
          'relationship that takes none.' },
  { path: '/federation/slo/:id', group: 'Federation',
    name: 'A partner\'s sign-out, in a browser (#167)',
    specs: ['saml2-profiles', 'saml2-bindings', 'saml2', 'ws-federation',
            'oidc-logout', 'xmldsig'],
    effect: 'ENDS the federated session the partner names, and the relying ' +
            'parties riding on it, through /logout\'s one model',
    what: 'ONE PATH for every sign-out a partner sends through a browser, ' +
          'for the ACS\'s reason: a SAML 2.0 <LogoutRequest> (the partner ' +
          'signing somebody out) and <LogoutResponse> (its answer to ours), ' +
          'on the Redirect or POST binding; a WS-Federation ' +
          'wsignoutcleanup1.0 or wsignout1.0; and the browser coming back ' +
          'from an OpenID Provider\'s end_session_endpoint. A SAML message ' +
          'is ' +
          'authenticated exactly as an assertion is — signed ' +
          '(saml-profiles-2.0-os section 4.4.4.1; fedRequireSignedLogout, ' +
          'off in development only), verified against fedSigningCertificate ' +
          'and nothing else, issued by fedPeer, addressed here, fresh, and ' +
          'accepted once ever (the used-assertion history) — and ends only ' +
          'the sessions carrying that NameID and SessionIndex through this ' +
          'relationship, answering a signed LogoutResponse (UnknownPrincipal ' +
          'where nothing matched). A WS-Federation cleanup is unsigned by ' +
          'its specification, so it draws a page with a real button and ' +
          'ends the session in THIS browser only when that is pressed. SAML ' +
          '1.1 and OAuth 2.0 define no sign-out and are refused naming ' +
          'that.' },
  { path: '/federation/backchannel-logout/:id', group: 'Federation',
    name: 'OpenID Connect Back-Channel Logout, as a relying party (#167)',
    specs: ['oidc-bclogout', 'oidc', 'rfc7519'],
    effect: 'ENDS the federated sessions the partner\'s Logout Token names',
    what: 'The backchannel_logout_uri to register at an OpenID Connect ' +
          'partner. The Logout Token is verified by the function that ' +
          'verifies the partner\'s ID Token — its keys, the key\'s algorithm ' +
          'family, aud = fedClientId, iss = fedPeer — and then held to ' +
          'section 2.6: the events member, no nonce, sub or sid, a jti ' +
          'accepted once ever, an iat inside federation.requestTtlMin. Ends ' +
          'the session with that sid (or every session of that sub, section ' +
          '2.7) through this relationship and no other; answers 200, or 400 ' +
          'with invalid_request (section 2.8).' },
  { path: '/federation/frontchannel-logout/:id', group: 'Federation',
    name: 'OpenID Connect Front-Channel Logout, as a relying party (#167)',
    specs: ['oidc-fclogout', 'oidc'],
    effect: 'ENDS the federated session with that sid',
    what: 'The frontchannel_logout_uri to register at an OpenID Connect ' +
          'partner, with frontchannel_logout_session_required: iss must be ' +
          'the partner and sid is required, because the page is loaded in ' +
          'the partner\'s iframe and must not end whatever session a ' +
          'browser holds on the strength of a URL any page can load. The ' +
          'one page here whose frame-ancestors names somebody else — the ' +
          'partner\'s origin, narrowed through ' +
          'app.framedContentSecurityPolicy() and never dropped — and it runs ' +
          'no script. Best-effort by nature (third-party cookies are not ' +
          'needed, but the iframe is); Back-Channel Logout is the reliable ' +
          'path.' },
  { path: '/federation/metadata/:id', group: 'Federation',
    name: 'This service\'s OWN SAML metadata, per partner',
    specs: ['saml2-metadata', 'saml2', 'saml11', 'ws-federation',
            'xmldsig'],
    what: 'An SPSSODescriptor rather than an IDPSSODescriptor — this is the ' +
          'half of this service that is a service provider. Per ' +
          'relationship, because this service calls itself something ' +
          'different to every partner. UNSIGNED, deliberately, and it is the ' +
          'one metadata document here that is: /saml2/metadata is signed ' +
          'because a service provider configuring its trust in this service ' +
          'gains from checking who wrote the document, and here the partner ' +
          'is being told where to send things by the very key a signature ' +
          'would be made with. It 404s for a relationship that is not SAML, ' +
          'where /saml2/metadata 404s for nothing — because that one mints a ' +
          'document for any entityID asked for and this one describes an ' +
          'arrangement that either exists or does not. Since #168 a SAML ' +
          '2.0 relationship\'s carries KeyDescriptor use="encryption" with ' +
          'the EncryptionMethods it accepts, and a WS-Federation ' +
          'relationship gets one too: an EntityDescriptor with a ' +
          'fed:ApplicationServiceType RoleDescriptor (WS-Federation 1.2 ' +
          'section 3.1), its PassiveRequestorEndpoint and its encryption ' +
          'key.' },
  { path: '/federation/atproto/client/:id', group: 'Federation',
    name: 'A Bluesky relationship\'s client metadata (#746)', specs: [],
    what: 'NON-SPEC in this service\'s catalogue: the AT Protocol\'s OAuth ' +
          'profile has no registration, so the address of this public JSON ' +
          'document is the client id, and Bluesky\'s server fetches it. It ' +
          'holds no key, and a relationship that is not usable answers 404.' },
  { path: '/federation/client-metadata/:id', group: 'Federation',
    name: 'A relationship\'s client metadata document (#3516)',
    specs: ['client-id-metadata', 'rfc7591'],
    what: 'This service as a client: the document at an OpenID Connect ' +
          'relationship\'s own client_id, for a partner that reads a ' +
          'client there in place of registering it. Served only where the ' +
          'relationship authenticates with a key (a FAPI profile) and its ' +
          'fedClientId is this address; 404 otherwise.' },
  { path: '/federation/jwks/:id', group: 'Federation',
    name: 'An OpenID Connect relationship\'s encryption key (#168)',
    specs: ['oidc-registration', 'rfc7515', 'rfc7516', 'oidc'],
    what: 'The relationship\'s CURRENT encryption key as a JWKS, use: enc, ' +
          'with the alg it accepts — what the partner registers as this ' +
          'relying party\'s jwks_uri (or its jwks) to encrypt the ID Token ' +
          'to (OpenID Connect Registration section 2, Core section 10.2). ' +
          'A key a rotation replaced still decrypts through ' +
          'federation.encryptionKeyGraceS and is never published. ' +
          'Cache-Control: no-store. 404 for anything but an OpenID Connect ' +
          'service-provider-side relationship.' },

  // --- OAuth 2.0 / OIDC ---
  { path: '/.well-known/oauth-authorization-server', group: 'OAuth 2.0 / OIDC',
    name: 'Authorization Server Metadata', specs: ['rfc8414'],
    what: 'Every member RFC 8414 section 2 defines, plus a genuinely signed ' +
          'signed_metadata.' },
  { path: '/.well-known/oauth-authorization-server/*',
    group: 'OAuth 2.0 / OIDC',
    name: 'Authorization Server Metadata (issuer with a path)', specs: [
      'rfc8414'],
    what: 'The same document at the section 3.1 shape, where the issuer ' +
          'identifier carries a path. The path is read as ' +
          '[realm/<id>][/<server>] and answered INSIDE that realm (#119), so ' +
          'a realm\'s document names the realm\'s issuer and keys; anything ' +
          'else is a 404 and creates no server.' },
  { path: '/.well-known/oauth-protected-resource',
    group: 'OAuth 2.0 / OIDC',
    name: 'Protected Resource Metadata',
    specs: ['rfc9728', 'rfc8414', 'mcp-authorization'],
    what: 'RFC 9728 section 3, for a resource identifier with no path. ' +
          'Served only when an administrator configured that resource on a ' +
          'Resource Authorization Server in this realm. application/json, ' +
          'Cache-Control: no-store. Absent, the path is a 404 and nothing ' +
          'is published for any other audience.' },
  { path: '/.well-known/oauth-protected-resource/*',
    group: 'OAuth 2.0 / OIDC',
    name: 'Protected Resource Metadata (a resource path)',
    specs: ['rfc9728', 'rfc8414', 'mcp-authorization'],
    what: 'RFC 9728 section 3 inserts ' +
          '/.well-known/oauth-protected-resource before the resource path, ' +
          'including a realm prefix. The returned resource member is that ' +
          'identifier. Served for this service\'s own APIs (/admin-api, ' +
          '/account-api, /report-api, /access/v1, /xacml/pep and /uma, ' +
          'each while it takes a token) and for a resource an administrator ' +
          'configured on a Resource Authorization Server, in the realm the ' +
          'path names. A query does not choose the document. Absent, the ' +
          'path is a 404.' },
  { path: '/.well-known/webfinger', group: 'OAuth 2.0 / OIDC',
    name: 'WebFinger issuer discovery', specs: ['oidc-discovery', 'rfc7033'],
    what: 'OpenID Connect Discovery section 2 (#119): the issuer for an ' +
          'acct: URI, an e-mail address or a host, resolved by the realm ' +
          'whose DNS domain it is, and for an https URL on this service by ' +
          'its /realm/<id> path. The person is never looked up, so no ' +
          'account can be enumerated; an unknown domain is a 404. A JRD with ' +
          'the http://openid.net/specs/connect/1.0/issuer link, rel ' +
          'filtering, and Access-Control-Allow-Origin: * (RFC 7033 section ' +
          '5).' },
  { path: '/.well-known/openid-configuration', group: 'OAuth 2.0 / OIDC',
    name: 'OpenID Provider Configuration',
    specs: ['oidc-discovery', 'oidc', 'oidc-logout', 'oidc-bclogout',
            'oidc-ida', 'oidc-native-sso', 'oidc-ciba', 'rfc8414',
                                                   'rfc9207', 'rfc9449',
            'oidc-eap-acr'],
    what: 'What an OIDC client looks for first. The RFC 8414 document ' +
          'extended with what OpenID Connect Discovery adds — ' +
          'subject_types_supported, id_token_signing_alg_values_supported, ' +
          'claims_supported, the request/claims parameter booleans and ' +
          'end_session_endpoint. Built from the same source as the RFC 8414 ' +
          'document so the two cannot drift. userinfo_endpoint names ' +
          '/oauth2/userinfo.' },
  { path: '/.well-known/openid-configuration/*', group: 'OAuth 2.0 / OIDC',
    name: 'OpenID Provider Configuration (RFC 8414 inserted-path form)',
    specs: ['oidc-discovery', 'rfc8414'],
    what: 'The same document where the well-known segment is INSERTED before ' +
          'the issuer\'s path, which is RFC 8414 section 3.1\'s shape rather ' +
          'than OIDC\'s. The path is [realm/<id>][/<server>], answered ' +
          'inside that realm, and anything else is a 404 (#119).' },
  { path: '/*/.well-known/openid-configuration', group: 'OAuth 2.0 / OIDC',
    name: 'OpenID Provider Configuration (issuer with a path)',
    specs: ['oidc-discovery'],
    what: 'Discovery 1.0 section 4 APPENDS the well-known path to an issuer ' +
          'that carries one, which is the other URL from the row above and ' +
          'the usual reason a discovery fetch 404s. Here the issuer in the ' +
          'document is rebuilt from the path, since a document a client ' +
          'fetched at /tenant1/... and that claims a different issuer is one ' +
          'it must reject.' },
  { path: '/oauth2/jwks', group: 'OAuth 2.0 / OIDC', name: 'JWKS',
    specs: ['rfc7515', 'rfc7519'],
    what: 'The signing key as a single RS256 JWK with its x5c. Regenerated ' +
          'on every start, so it is served no-store.' },
  { path: '/oauth2/client-documents/:id', group: 'OAuth 2.0 / OIDC',
    name: 'A development client\'s metadata document (#3516)',
    specs: ['client-id-metadata'],
    what: 'A document an administrator published for a client that has no ' +
          'public address of its own yet (section 10.13). Its URL is the ' +
          'client_id, it ends after oauth2.clientIdMetadataServiceDays, ' +
          'and only this realm reads it. 404 while ' +
          'oauth2.clientIdMetadataService is off, which is the default.' },
  { path: '/oauth2/identity-assertion-issuer',
    group: 'OAuth 2.0 / OIDC',
    name: 'Identity assertion issuer check', specs: ['rfc6749', 'rfc7523'],
    what: 'Tells a client that authenticates whether this authorization ' +
          'server would accept an identity assertion of one issuer from it. ' +
          'It is here only where the server accepts them.' },
  { path: '/oauth2/trust-policy', group: 'OAuth 2.0 / OIDC',
    name: 'Grant issuer trust policy', specs: ['rfc8414', 'rfc7523'],
    what: 'What an identity provider has to satisfy before this ' +
          'authorization server accepts its identity assertions. It is ' +
          'here only where the server has a trust policy, and the issuers ' +
          'it lists are not in it.' },
  { path: '/oauth2/authorize', group: 'OAuth 2.0 / OIDC',
    name: 'Authorization ' +
      'endpoint',
    specs: ['rfc6749', 'oidc', 'rfc7636', 'rfc9396', 'rfc9207',
            'oidc-enterprise', 'oidc-key-binding',
            'rfc9700', 'rfc9101', 'rfc9126', 'rfc9470', 'oidc-eap-acr',
            'oauth-multiple-response-types', 'jarm', 'fapi1-advanced'],
    effect: 'needs ' +
        'client_id and redirect_uri — answers 400 when followed bare, then ' +
        'redirects to the sign-in screen once they are supplied',
    what: 'GET, or POST with the request form-serialized (OIDC Core ' +
          'section 3.1.2.1, since #118). ' +
          'Redirects to the authentication service when there is no ' +
          'session — or, since RFC 9470, when the session does not meet the ' +
          'request\'s acr_values or max_age, refusing ' +
          'unmet_authentication_requirements if the sign-in did not meet ' +
          'them either — ' +
          'and is entered a second time when the person comes back signed in ' +
          '— the same request over again, which is why this endpoint keeps ' +
          'no state between the two. Then issues a code, token and/or ' +
          'id_token per response_type. Carries PKCE, nonce, ' +
          'authorization_details and OID4VCI issuer_state, response_mode ' +
          '(query, fragment and form_post — the last answers with a ' +
          'self-submitting form so the response is in no URL, no history ' +
          'entry and no Referer, errors included; a mode this authorization ' +
          'server does not advertise is REFUSED rather than answered with a ' +
          'redirect, because `web_message` silently answered with a 302 ' +
          'leaves a client waiting for a postMessage that never comes), and ' +
          'RFC 8707 `resource` — which becomes the access token\'s audience, ' +
          'may be repeated for a small set of resource servers, and must be ' +
          'an absolute URI with no fragment. SINCE 2026-08-26 it also reads ' +
          'OIDC Core section 5.5\'s `claims` parameter — its userinfo and ' +
          'id_token members, with essential/value/values carried — refuses a ' +
          'malformed one HERE with invalid_request (which is the last point ' +
          'at which the client is still being talked to), carries it on the ' +
          'authorization code and INSIDE the access token, and answers it ' +
          'from the person\'s entry under ou=users. SINCE 2026-09-13 it ' +
          'accepts RFC 9101 request objects — `request` by value, ' +
          '`request_uri` fetched only from an address the client ' +
          'registered, signed and optionally encrypted — and verifies one ' +
          'BEFORE any other check, so every check below runs on the signed ' +
          'parameters rather than the query\'s. In RFC ' +
          '9700 mode (oauth2.rfc9700, off by default) it also refuses what ' +
          'that BCP says to refuse: a redirect_uri that is not registered — ' +
          'answered HERE as a 400 rather than redirected, since redirecting ' +
          'an error to an unvalidated URI is the open redirector section 2.1 ' +
          'forbids — an http redirect URI off the loopback, a public client ' +
          'with no PKCE, code_challenge_method=plain, an id_token with no ' +
          'nonce, and any response type that would issue an access token ' +
          'from here. Section 4.11.2 closes the rest of the open-redirector ' +
          'question: a request naming NO client_id is answered here rather ' +
          'than redirected (RFC 6749 section 4.1.2.1), and an error is only ' +
          'AUTOMATICALLY redirected when somebody is signed in — otherwise ' +
          'the person is shown the client, the destination and the error and ' +
          'follows a link if they choose, because an authorization server ' +
          'that bounces an unauthenticated browser to a legitimate client\'s ' +
          'registered URI is a hop an attacker can send a victim through ' +
          'with no interaction. prompt=none and a refusal coming back from ' +
          'the sign-in screen are the two exceptions, both from the ' +
          'specification.' },
  // ---------------------------------------------------------------------
  // THE PROTOCOL-INDEPENDENT SIGN-OUT. In the Authentication group and not in
  // a group of its own, because it is the other end of what that group does —
  // and deliberately not under any protocol, which is the whole point of it.
  // ---------------------------------------------------------------------
  { path: '/launch/:app', group: 'Authentication',
    name: 'Identity-provider-initiated sign-in',
    specs: ['saml2-profiles', 'saml11', 'ws-federation', 'oidc'],
    effect: 'sends the browser to a protocol endpoint; issues nothing itself',
    what: 'ONE LINK PER APPLICATION THAT STARTS A SIGN-IN TO IT HERE (#426): ' +
          'the user portal\'s Sign in link and the URL at the top of each ' +
          'protocol sub-tab in the console. ?protocol= is saml2, saml11, ' +
          'wsfed or oidc, else the one switched on, else the entry\'s ' +
          'appLaunchProtocol; ?target= is where to land afterwards. It ' +
          'checks that identity-provider-initiated sign-in is on for the ' +
          'application in that protocol (off by default) and sends the ' +
          'browser to /saml2/unsolicited/{sp}, /saml11/sso/{rp} or ' +
          '/wsfed/initiate/{rp}, which sign the person in as for any ' +
          'sign-in and check the switch again; for OpenID Connect it signs ' +
          'the person in here, records the launch on the session and sends ' +
          'them to the client\'s initiate_login_uri (OpenID Connect Core ' +
          'section 4), which starts an ordinary authorization request. An ' +
          'unknown application is a 404.' },
  { path: '/logout', group: 'Authentication', name: 'Sign out of everything',
    specs: ['oidc-fclogout', 'oidc-bclogout', 'rfc7009', 'ws-federation',
            'saml2', 'rfc4120', 'rfc4511'],
    what: 'THE PROTOCOL-INDEPENDENT SIGN-OUT, and the only endpoint here ' +
          'that is about all sixteen families at once. GET lists everything ' +
          'this service is still holding for one identity — every browser ' +
          'sign-on session, every OIDC relying party, WS-Federation realm ' +
          'and SAML 2.0 service provider signed into on one, every token it ' +
          'can still revoke, every outstanding authorization and ' +
          'pre-authorized code, every directory connection bound as them, ' +
          'and the Kerberos ticket position — with a checkbox against each. ' +
          'POST ends what was ticked, and a POST that ticks NOTHING is a ' +
          'GLOBAL logout, which is the default and the point. It also sends ' +
          'what only a browser can send: the Front-Channel Logout iframes, ' +
          'the wsignoutcleanup1.0 images, and the SAML LogoutRequests as ' +
          'links. WHAT IT CANNOT COMMUNICATE IS LISTED WITH THE REASON — an ' +
          'assertion, a service ticket or an SVID already issued is DISOWNED ' +
          'here since 2026-09-05 and beyond recall out there, because ' +
          'nothing consults this service when one is presented, and hiding ' +
          'those would make a global logout look complete when it is not. No ' +
          'console role is needed; with no session it sends the browser to ' +
          '/authn/login and back. logout.anyUser decides whether ?username= ' +
          'may name somebody else in DEVELOPMENT mode, where it grants ' +
          'nothing that signing in as them would not; in PRODUCT mode a ' +
          'sign-out names only the signed-in caller, whatever that setting ' +
          'says. Add ?format=json.' },
  { path: '/logout/signout.js', group: 'Authentication',
    name: 'The sign-out page\'s script', specs: [],
    what: 'NON-SPEC (#577). A browser\'s GET /logout is a static page ' +
          'since #577, and this is its script: it draws the page from ' +
          '/authn-api/logout and sends the sign-out there. Public.' },
  { path: '/logout/signout.css', group: 'Authentication',
    name: 'The sign-out page\'s stylesheet', specs: [],
    what: 'NON-SPEC (#577). The rules the server-drawn sign-out page ' +
          'carried inline, for the static one.' },
  { path: '/logout/signed-out', group: 'Authentication',
    name: 'The signed-out page', specs: ['oidc-fclogout', 'ws-federation',
                                         'saml2'],
    effect: 'draws a sign-out\'s result; ends nothing',
    what: 'NON-SPEC (#577). Where a sign-out left the browser something ' +
          'to do, the page posts here the result it was answered, and this ' +
          'draws it as /logout always did, with the Front-Channel Logout ' +
          'iframes, the cleanup images and the LogoutRequest links. Only ' +
          'from this service\'s own pages, with a result it made.' },
  { path: '/authn/login', group: 'Authentication', name: 'Sign-in screen',
    specs: ['oidc'],
    effect: 'shows the sign-in screen for a request another endpoint sent ' +
            'here; needs an ?authn= id, so following it bare answers 400',
    what: 'THE AUTHENTICATION SERVICE. A static surface since #571: this ' +
          'answers the shell, and /authn/signin.js draws the screen from ' +
          '/authn-api/pending/{id} and sends what was typed there as JSON; ' +
          'the answer names the next step, and the browser follows it with ' +
          'a GET, as it followed the 303 the form was answered with (RFC ' +
          '9700 section 4.12). Every protocol here that needs a person ' +
          'identified sends them to this one screen with a return URL ' +
          'carrying its own request whole, and gets them back with a ' +
          'session cookie established. ' +
          // Both modes' truth (#543 round 2): it read "No password is
          // checked" unqualified.
          'In development mode no password is checked and the username ' +
          'typed becomes the identity in every token, assertion and ' +
          'credential that follows; in product mode the password, or the ' +
          'key or code the realm\'s authentication policy allows, is ' +
          'verified. It knows ' +
          'nothing about the protocol that sent anybody here: what the ' +
          'screen SHOWS about the request it interrupted is supplied by the ' +
          'caller, and a refusal comes back as authn_error=access_denied for ' +
          'the CALLER to turn into whatever its own specification says a ' +
          'refusal looks like. The return URL is checked to be a path on ' +
          'this service — an authentication service that will redirect ' +
          'anywhere after signing somebody in is a phishing tool with a ' +
          'login screen in front of it.' },
  { path: '/authn/select-idp', group: 'Authentication', name: 'Federation ' +
      'partner chooser',
    specs: ['oidc'],
    effect: 'asks which of an application\'s federated identity providers to ' +
            'sign in at; needs an ?authn= id, so following it bare answers 400',
    what: 'HOME REALM DISCOVERY, NARROWED TO ONE APPLICATION. An entry under ' +
          'ou=applications may name SEVERAL federation relationships in ' +
          'appFederationRelationship — a SAML 2.0 partner and an OpenID ' +
          'Connect one are the ordinary pair — and when more than one of ' +
          'them is usable this page is drawn instead of the sign-in screen. ' +
          'One button per partner, no password field and no form at all: the ' +
          'buttons are links, because a form control here would post to the ' +
          'sign-in handler, which signs somebody in on a typed name — the ' +
          'one thing an application that federates its authentication has ' +
          'said it does not want. Naming exactly one relationship still ' +
          'redirects straight to it and this page is never seen, which is ' +
          'what appFederationAutoRedirect has always done; that setting ' +
          'means "without the sign-in screen" and never "without a page", ' +
          'because there is no value of a boolean that can say which ' +
          'identity provider somebody\'s employer is. A value naming a ' +
          'relationship this service cannot use — disabled, half-configured, ' +
          'identity-provider-side, or absent from this realm — is PRINTED ' +
          'here rather than dropped: a list of three with one disabled draws ' +
          'two buttons, and two buttons is exactly what a correct list of ' +
          'two draws. The list is re-read when this page is drawn rather ' +
          'than taken from the redirect that produced it, and if fewer than ' +
          'two partners are left the sign-in screen is drawn instead. A ' +
          'static page since #571, drawn from ' +
          '/authn-api/pending/{id}/partners.' },
  { path: '/authn/accounts', group: 'Authentication',
    name: 'Account picker',
    specs: ['oidc'],
    effect: 'asks which of the browser\'s signed-in accounts a sign-in ' +
            'continues as; needs an ?authn= id, so following it bare ' +
            'answers 400',
    what: 'SEVERAL SIGNED-IN ACCOUNTS IN ONE BROWSER (#561), where ' +
          'authn.multipleAccounts is on (it is on by default). A request ' +
          'from a browser holding more than one signed-in account that ' +
          'names none of them — no account chosen in its flow, no ' +
          'login_hint or id_token_hint naming one — is sent here, and so is ' +
          'OpenID Connect\'s prompt=select_account (Core section 3.1.2.1). ' +
          'Each signed-in account continues the flow as itself, its ' +
          'session checked again and a demand for two factors it does not ' +
          'meet answered by signing in again as it; each signed-out account ' +
          'the browser remembers can be signed in to again or forgotten; ' +
          'Use another account is the ordinary sign-in. A static page, ' +
          'drawn from /authn-api/pending/{id}/accounts.' },
  { path: '/authn/spnego', group: 'Authentication',
    name: 'Sign in with a Kerberos ticket',
    specs: ['rfc4559', 'rfc4178', 'rfc4120', 'rfc3961', 'rfc8129',
            'oidc', 'rfc4121'],
    effect: 'answers 401 with "WWW-Authenticate: Negotiate" and, to a ' +
            'request carrying a valid service ticket, establishes the ' +
            'browser session and returns to whatever was interrupted',
    what: 'INTEGRATED AUTHENTICATION, AND THE ONE SIGN-IN HERE THAT RESTS ON ' +
          'A CREDENTIAL THIS SERVICE GENUINELY VERIFIED. Everywhere else the ' +
          'username typed IS the identity; Kerberos cannot work that way, ' +
          'because the password there is the key — so this door checks a ' +
          'real service ticket against a real long-term key, through this ' +
          'service\'s own acceptor and with no protocol code of ' +
          'its own. The KDC behind it is still as permissive as the protocol ' +
          'allows (any username, one shared password, an account created on ' +
          'first sight), which is what keeps development mode permissive — ' +
          'the ' +
          'verification is real, the account policy is not. It is AVAILABLE ' +
          'TO EVERY APPLICATION and registered for none: a button on ' +
          '/authn/login offers it for whatever flow is already in progress, ' +
          'spnego as the one first factor of the authentication policy an ' +
          'application names (appAuthnPolicy) sends that application\'s ' +
          'people straight here, and fedAuthnMechanism: ' +
          'spnego on an identity-provider-side federation relationship makes ' +
          'a Kerberos ticket satisfy a foreign partner that has never heard ' +
          'of Kerberos. What the session then claims is read off the ' +
          'TICKET\'s own flags — amr ["pwd"] for pre-authent, ["hwk"] for ' +
          'hw-authent, both for both, and nothing at all for a ticket ' +
          'claiming neither, because this service will not name a factor no ' +
          'credential evidenced. It takes ?authn= and NEVER a returnTo: the ' +
          'return address is on the pending record, so there is no ' +
          'open-redirect surface here at all. A client that cannot get a ' +
          'ticket meets a page with the sign-in screen linked from it, ' +
          'because a bare 401 Negotiate is a dead end in every browser not ' +
          'configured for this host. krb5.spnegoAuthentication turns it off, ' +
          'and it then answers 403 saying so rather than 404.' },
  { path: '/authn/wallet', group: 'Authentication',
    name: 'Sign in with a wallet',
    specs: ['oid4vp', 'dc-api', 'sd-jwt', 'sd-jwt-vc', 'vcdm', 'oidc',
            'siopv2'],
    effect: 'answers the sign-in surface\'s shell; its script starts an ' +
            'OpenID4VP request bound to the pending sign-in (or to a ' +
            'second-factor step) at /authn-api/wallet and goes to the wait ' +
            'page',
    what: 'A VERIFIED PRESENTATION AS A SIGN-IN (2026-09-17). Offered on ' +
          '/authn/login to every flow in progress, like the Kerberos ' +
          'button: it takes ?authn= (or ?mfa=, a wallet as the second ' +
          'factor after a password) and NEVER a returnTo. A route of the ' +
          'static sign-in surface since #574: the request is made by POST ' +
          '/authn-api/wallet, never by this GET. The request is ' +
          'always signed, asks for this issuer\'s credential in every ' +
          'format oid4vp.signInFormats names (a credential query each and ' +
          'a credential set), and is offered through the Digital ' +
          'Credentials API as well (openid4vp-v1-signed, expected_origins). ' +
          'Only a credential THIS REALM issued, on an access token it ' +
          'verified and nobody disowned, for a person, not disowned since, ' +
          'with a status of VALID, and presented with a fresh holder proof ' +
          'signs anybody in — as the directory entry it was issued for. ' +
          'amr ["pop"] and acr "1", or hwk and acr "mfa" where a verified ' +
          'key attestation says so; a request demanding two factors is ' +
          'asked for a second after the wallet. wallet as the one first ' +
          'factor of the authentication policy an application names ' +
          '(appAuthnPolicy) sends its people straight here. oid4vp.signIn ' +
          'turns it off, and it then answers 403 saying so.' },
  { path: '/authn/wallet/wait', group: 'Authentication',
    name: 'Wallet sign-in: wait, and finish',
    specs: ['oid4vp', 'dc-api', 'oidc'],
    effect: 'answers the sign-in surface\'s shell; its script finishes the ' +
            'sign-in at /authn-api/wallet once the wallet has answered',
    what: 'The page the browser waits on, drawn by the sign-in surface ' +
          'since #574 from GET /authn-api/wallet/{state}: a Digital ' +
          'Credentials API button, the same-device wallet link, and, only ' +
          'where oid4vp.signInCrossDevice is on (off by default), a QR ' +
          'code (?qr=1) drawn in the browser and polled every ' +
          'oid4vp.signInPollS seconds. A wallet\'s same-device answer ' +
          'sends the person back here with its response_code, and the ' +
          'page collects the sign-in. Once the wallet has answered it ' +
          'either signs the browser in or says why nobody was: the ' +
          'presentation did not verify, the credential was a trusted ' +
          'foreign issuer\'s, this realm has no record of issuing it to a ' +
          'person on a token it verified, it was disowned or its status is ' +
          'not VALID, or the entry is gone. It finishes ONLY in the browser ' +
          'that started the sign-in (a hashed binding cookie), ONLY with ' +
          'the right response_code where one is carried (OpenID4VP section ' +
          '8.2), and ONCE — across a cluster too; the transaction lives ' +
          'oid4vp.signInTtlS.' },
  { path: '/authn/password-factor', group: 'Authentication',
    name: 'Password as the second factor',
    specs: ['oidc', 'rfc8176'],
    effect: 'establishes the sign-on session once the password verifies',
    what: 'After a wallet sign-in on a request that demands two factors, ' +
          'for a person who holds no authenticator app or security key: ' +
          'their password, checked as the sign-in screen checks one and ' +
          'rate limited on the same bucket. The session records amr ' +
          '["pop","pwd"] and acr "mfa". A page of the sign-in surface ' +
          'since #572: the password goes to ' +
          '/authn-api/mfa/{id}/password.' },
  { path: '/authn/webauthn', group: 'Authentication', name: 'WebAuthn ' +
      'security-key step',
    specs: ['oidc', 'webauthn'],
    effect: 'enrols or asserts a security key, then completes the sign-in',
    what: 'The security-key step of the login flow, in EITHER of its two ' +
          'roles — as a SECOND FACTOR after the password step (reached when ' +
          'the authorization request named mfa in acr_values or the user ' +
          'ticked that box), or as the PRIMARY credential with no password ' +
          'at all (the passwordless box, which the caller can forbid by ' +
          'demanding a second factor). First use ENROLS a key for that ' +
          'username; later sign-ins ASSERT with it. The ceremony is verified ' +
          'here — challenge, origin, RP ID hash, flags and the signature ' +
          'over authenticatorData || SHA-256(clientDataJSON) — by an ' +
          'implementation written independently of the debugger\'s own, so ' +
          'the two can be checked against each other. The roles differ in ' +
          'what the session then claims and in nothing else: a second factor ' +
          'records amr ["pwd","hwk"] and acr "mfa", a passwordless sign-in ' +
          'records amr ["hwk"] and acr "1" — ONE factor, since this ceremony ' +
          'asks for user verification as preferred rather than required — ' +
          'and a password-only sign-in records amr ["pwd"] and acr "1". A ' +
          'returned userHandle must be the one the key was created under ' +
          '(Level 3 section 7.2 step 6) — 64 random bytes per person since ' +
          '#474, never the username. Where the passkey policy\'s ' +
          'allowUsernameless is on (#527), the ' +
          'sign-in screen itself (POST /authn/login, action=passkey) takes a ' +
          'discoverable credential with no username: the handle names the ' +
          'account, user verification is required, and the session records ' +
          'amr ["hwk","user"] and acr "mfa". Both ' +
          'key paths are authentications in their own right, so both appear ' +
          'on /admin/users and seed a directory entry; the second factor ' +
          'additionally flags that entry mfaAuthenticated TRUE. The RP ID is ' +
          'this origin\'s host and is not configurable: WebAuthn binds a ' +
          'ceremony to the calling origin, and that is the whole of its ' +
          'phishing resistance. A page of the sign-in surface since #572: ' +
          'its script runs the ceremony, armed by ' +
          '/authn-api/mfa/{id}/webauthn/options and answered to ' +
          '/authn-api/mfa/{id}/webauthn.' },
  { path: '/authn/backup-code', group: 'Authentication',
    name: 'Recovery code second-factor step',
    specs: [],
    effect: 'establishes the sign-on session once a recovery code verifies, ' +
            'and SPENDS it',
    what: 'NON-SPEC, AND IT IS THE ONLY AUTHENTICATION STEP HERE THAT ' +
          'IMPLEMENTS NO SPECIFICATION (2026-09-10). The way back in when ' +
          'the second factor is not to hand — the phone is lost or flat, the ' +
          'security key is at home. **IT IS NEVER WHAT A SIGN-IN ASKS FOR**: ' +
          'credentials.mechanismsFor().secondFactor answers webauthn or totp ' +
          'and never this, so the only way here is a link on one of those ' +
          'two screens, with a step id the person already holds. THE GET ' +
          'DRAWS THE PAGE FOR A STEP THAT ALREADY EXISTS and refuses one for ' +
          'somebody who holds no unspent code — a screen asking for a ' +
          'credential that cannot exist reads as a service that has lost it. ' +
          'THE CODE IS CHECKED FOR REAL IN BOTH MODES and SPENT ' +
          '(/authn-api/mfa/{id}/backup-code since #572): a ' +
          'failed spend REFUSES the sign-in, which is the opposite of what ' +
          '/authn/totp does with its counter and is argued in ' +
          'common/credentials.ts — a one-time code that cannot be counted is ' +
          'replayable for ninety seconds, and a recovery code that cannot be ' +
          'marked spent works for ever. On success the session records amr ' +
          '["pwd","otp"] and acr "mfa": RFC 8176 registers no value for a ' +
          'recovery code and inventing one would put a string in amr that no ' +
          'relying party can look up. Rate limited by identity AND by ' +
          'address, through the same buckets as the code step. **IT ISSUES ' +
          'NOTHING AND ENROLS NOBODY** — a set is created by the ACT of ' +
          'enrolling a second factor, once, in common/credentials.ts. A ' +
          'page of the sign-in surface since #572.' },
  // #64: the emailed code and the emailed sign-in link.
  // #725: Device Bound Session Credentials.
  { path: '/authn/dbsc/register', group: 'Authentication',
    name: 'Device-bound session registration',
    specs: ['dbsc'],
    effect: 'binds the sign-on session to the key the browser proves, and ' +
            'sets its bound cookie',
    what: 'Where authn.deviceBoundSessions is on, the answer that sets ' +
          'the session cookie offers this path in ' +
          'Secure-Session-Registration. The browser posts a dbsc+jwt proof ' +
          'of a new key over that challenge in Secure-Session-Response; ' +
          'the session records the key, and the answer is the session ' +
          'instructions, the sts_session_bound cookie and a first ' +
          'Secure-Session-Challenge. A session is bound once. 404 while ' +
          'the setting is off.' },
  { path: '/authn/dbsc/refresh', group: 'Authentication',
    name: 'Device-bound session refresh',
    specs: ['dbsc'],
    effect: 'renews the bound cookie, or ends the session for a proof that ' +
            'is not the bound key\'s',
    what: 'The browser posts here, with Sec-Secure-Session-Id, when the ' +
          'bound cookie runs out. Without a proof the answer is a 403 with ' +
          'Secure-Session-Challenge. With a proof of the bound key over a ' +
          'current challenge, a new bound cookie is set. A proof signed by ' +
          'another key, or replaying a challenge already spent, ends the ' +
          'session as a sign-out does. An id the session is not bound as ' +
          'is refused, and the session is left alone.' },
  { path: '/authn/email-code', group: 'Authentication',
    name: 'Emailed code step',
    specs: ['rfc8176', 'nist-800-63b'],
    effect: 'establishes the sign-on session once an emailed code verifies',
    what: 'NON-SPEC (#64). A six-digit code mailed to the person\'s VERIFIED ' +
          'address, as a first factor (the sign-in screen\'s "Email me a ' +
          'sign-in code") or a second (opted into on /portal/mfa), where the ' +
          'authentication policy allows it — OFF by default, because NIST SP ' +
          '800-63B-4 section 3.1.3.1 does not count email as an ' +
          'authenticator. The page sends nothing when it is drawn; ' +
          '/authn-api/mfa/{id}/email/send sends a code and ' +
          '/authn-api/mfa/{id}/email/code checks one (#573). Kept ' +
          'only as a scrypt hash on the step, valid for at most ten minutes, ' +
          'once for the cluster, a bounded number of wrong codes per step, ' +
          'rate limited as the one-time code step is. As a first factor the ' +
          'page is the same whether or not the account exists or has a ' +
          'verified address. amr ["otp"] and acr "1" alone, the first ' +
          'factor\'s amr plus "otp" and acr "mfa" as a second; it never ' +
          'meets a risk step-up. A page of the sign-in surface since #573.' },
  { path: '/authn/email-link', group: 'Authentication',
    name: 'Emailed sign-in link: the waiting page',
    specs: ['rfc8176', 'nist-800-63b'],
    what: 'NON-SPEC (#64). The page a person waits on after an emailed ' +
          'sign-in link is sent (/authn-api/mfa/{id}/email/send), asking ' +
          'again every few seconds. The link completes the sign-in ONLY in ' +
          'the browser that started it — the step keeps the hash of a ' +
          'cookie set when it was sent — so the sign-in continues in the ' +
          'tab the link opens, and this page then says so. A page of the ' +
          'sign-in surface since #573.' },
  { path: '/authn/email-link/open', group: 'Authentication',
    name: 'Emailed sign-in link: where it lands',
    specs: ['rfc8176', 'nist-800-63b'],
    effect: 'establishes the sign-on session once the link verifies',
    what: 'NON-SPEC (#64). The GET spends nothing — a mail scanner fetches ' +
          'every link in a message — and draws a Continue button, which ' +
          'sends the token to /authn-api/mfa/{id}/email-link/open (#573): ' +
          'the browser binding, the token\'s scrypt hash, the expiry and ' +
          'the single-use claim are checked there, and the person signed ' +
          'in. Opened in another browser it spends nothing and says where ' +
          'to open it.' },
  { path: '/authn/language', group: 'Authentication',
    name: 'Language chooser',
    specs: ['bcp47', 'oidc'],
    effect: 'sets the chooser cookie, writes a signed-in person\'s ' +
            'preferredLanguage, and returns to the page with a 303',
    what: 'THE LANGUAGE CHOOSER (#539, 2026-10-09). Every user-facing page ' +
          'carries a form posting `lang` and `return` here; a tag no catalog ' +
          'answers is refused (STS-I18N-0008), `return` is held to a local ' +
          'path, and a signed-in person\'s own preferredLanguage is written ' +
          'too, because it outranks the cookie. A page\'s language is ' +
          'ui_locales, then preferredLanguage, then this cookie, then ' +
          'Accept-Language, then the locale policy\'s default.' },
  { path: '/authn/leaving', group: 'Authentication',
    name: 'Leaving notice Continue',
    specs: ['oidc'],
    effect: 'keeps a destination origin on the sign-on session when the ' +
            'box was ticked, and sends the browser on with a 303 (or a 307 ' +
            'for a partner\'s form)',
    what: 'A HELD PROTOCOL HOP\'S CONTINUE (#2982, ASVS 5.0.0 3.7.3). The ' +
          'page a hop stops on while security.protocolLeavingNotice is on ' +
          'posts here with a ticket this service MACed over the realm, the ' +
          'session and the address; a ticked "do not ask again" box keeps ' +
          'the address\'s origin so this session is not asked about it ' +
          'again (security.leavingNoticeRemember). Refused from another ' +
          'site (STS-AUTHN-0643), without a signed-in session ' +
          '(STS-AUTHN-0644) and with a ticket that is not this session\'s ' +
          '(STS-AUTHN-0645). It takes no address a caller names, so it is ' +
          'not a redirector.' },
  { path: '/authn/password-change', group: 'Authentication',
    name: 'Forced password change step',
    specs: ['oidc'],
    effect: 'stores a new password and resumes the sign-in',
    what: 'THE FORCED PASSWORD CHANGE (2026-09-13). A password step that ' +
          'succeeded for somebody whose entry carries pwdReset TRUE — the ' +
          'draft-behera attribute, set on the bootstrap administrator the ' +
          'service creates in the default realm — lands here instead of ' +
          'being signed in, and this endpoint asks for a new password twice. ' +
          'The new password goes through credentials.setPassword(), so the ' +
          'password policy and its history apply in product mode; on success ' +
          'pwdReset is cleared, an authn.password.changed audit row is ' +
          'written and the sign-in continues exactly as the password step ' +
          'would have, second factor included. Needs a ?change= id minted by ' +
          'that step, so following it bare answers 400. Every other door ' +
          'that verifies a password refuses such an account in product mode ' +
          '(STS-AUTHN-0142) until the change is made here. A static page ' +
          'since #571, drawn from /authn-api/password-change/{id}, which ' +
          'also takes the new password.'
  },
  { path: '/authn/mfa-setup', group: 'Authentication',
    name: 'Required second factor set-up step',
    specs: ['rfc6238', 'oidc'],
    effect: 'enrols an authenticator app or starts a security-key ' +
            'registration, then establishes the sign-on session',
    what: 'A SECOND FACTOR REQUIRED OF SOMEBODY WHO HOLDS NONE (2026-09-13). ' +
          'A password step that succeeded for a person of whom a second ' +
          'factor is required — stsMfaRequired on their entry, set from ' +
          'their ' +
          '/admin/users page, or the realm\'s authentication policy — and ' +
          'who ' +
          'holds neither an authenticator app nor an mfa-role security key ' +
          'lands here instead of being signed in. They choose one: an ' +
          'authenticator app is enrolled on this page (a QR code the browser ' +
          'draws from the otpauth: URI and a code typed back, confirmed ' +
          'through ' +
          'credentials.confirmTotpEnrolment(), session amr ["pwd","otp"], ' +
          'acr ' +
          '"mfa"), and a security key goes to the ordinary /authn/webauthn ' +
          'registration. The step refuses anybody who already holds a second ' +
          'factor, because enrolling a second one at a sign-in is the bypass ' +
          'the security-key box is reserved against. Needs an ?mfa= id ' +
          'minted ' +
          'by the password step, so following it bare answers 400. A page ' +
          'of the sign-in surface since #572.'
  },
  { path: '/authn/post-login', group: 'Authentication',
    name: 'Post-login activity step',
    specs: ['webauthn', 'oidc'],
    effect: 'asks for a post-quantum passkey after a sign-in, then ' +
            'establishes the sign-on session it held',
    what: 'A POST-LOGIN ACTIVITY (#1096). Where the realm\'s post-login ' +
          'activity policy (Directory > Policies, off by default) reaches a ' +
          'person by group and they are due its activity — today a ' +
          'post-quantum (ML-DSA) passkey in the role they hold a classical ' +
          'one in, or one where they hold none — a sign-in at the sign-in ' +
          'screen lands here instead of being signed in: the session is ' +
          'HELD, not started. Register goes to the /authn/webauthn ' +
          'registration offering ML-DSA only (/authn-api/mfa/{id}/post-' +
          'login/register); Skip puts it off for the profile\'s snoozeDays ' +
          '(/authn-api/mfa/{id}/post-login/skip) and is refused once the ' +
          'allotted time since the first invitation has passed ' +
          '(STS-AUTHN-0474). Either way the held session then starts with ' +
          'the amr and acr of the sign-in. Needs an ?mfa= id minted by the ' +
          'held sign-in, so following it bare answers 400.'
  },
  { path: '/wsapi/2.0/verify', group: 'Yubico OTP',
    name: 'YK-VAL 2.0 verify',
    specs: ['yk-val', 'yubico-otp'],
    effect: 'checks a YubiKey OTP for a client that signed the request, ' +
            'or answers OPERATION_NOT_ALLOWED while yubiotp.ykval is off',
    what: 'YUBICO\'S VALIDATION PROTOCOL 2.0 (#1955 P5). GET or POST of ' +
          'id, otp, nonce and h. Off by default: the route answers ' +
          'OPERATION_NOT_ALLOWED and signs nothing. On, the client id and ' +
          'the HMAC-SHA1 are checked in every mode, including development; ' +
          'a nonce is remembered for five minutes; a matching OTP is ' +
          'spent. Cache-Control: no-store. Nothing is sent to YubiCloud.' },
  { path: '/authn/roles', group: 'Authentication',
    name: 'Dynamic role step',
    specs: ['xacml30', 'oidc'],
    effect: 'asks which dynamic selectable roles to use for this sign-in, ' +
            'then establishes the sign-on session it held with the choice',
    what: 'DYNAMIC SELECTABLE ROLES (#1072). After every factor, a sign-in ' +
          'to an application whose realm defines a dynamic role (and where ' +
          'roles.dynamicSelection or the application\'s ' +
          'appDynamicRoleSelection does not turn it off) is HELD while each ' +
          'dynamic role\'s own XACML eligibility policy is decided for the ' +
          'person — only Permit offers a role. Where the person ticked ' +
          '"Choose roles for this sign-in" on the sign-in screen, or a ' +
          'required role is offered, this page lists what may be chosen; ' +
          'Continue (/authn-api/mfa/{id}/roles) holds the choice to the ' +
          'step\'s own offer and to the policies again, and starts the ' +
          'session with it on the session record — never in the directory. ' +
          'A token for that application then carries the chosen roles, ' +
          'each asked of its policy again at every issuance. Needs an ?mfa= ' +
          'id minted by the held sign-in, so following it bare answers 400.'
  },
  { path: '/authn/terms', group: 'Authentication',
    name: 'New terms step',
    specs: ['oidc'],
    effect: 'asks a person to accept new terms or a new privacy notice, ' +
            'then establishes the sign-on session it held',
    what: 'ASKED AGAIN WHEN THE TERMS CHANGE (#1395). With ' +
          'selfService.reacceptance on (off by default), a sign-in at the ' +
          'sign-in screen by a person whose recorded acceptance names an ' +
          'older terms or privacy-notice version than the one required now ' +
          'is HELD after the role step and before any post-login activity, ' +
          'and this page names each new version with a link to it. Accept ' +
          '(/authn-api/mfa/{id}/terms) records the versions shown and starts ' +
          'the session; Decline records nothing, starts no session and ' +
          'returns to the sign-in screen. A person with no recorded ' +
          'acceptance is not asked, and a door that cannot draw this page ' +
          '(federation, a wallet, SPNEGO, a certificate) is not refused: ' +
          'the person is asked at their next sign-in at the screen. Needs ' +
          'an ?mfa= id minted by the held sign-in, so following it bare ' +
          'answers 400.'
  },
  { path: '/authn/totp', group: 'Authentication',
    name: 'One-time code second-factor step',
    specs: ['rfc6238', 'rfc4226', 'oidc'],
    effect: 'establishes the sign-on session once a code verifies',
    what: 'THE SECOND SECOND FACTOR (2026-09-10). A password step that ' +
          'succeeded for somebody with an authenticator app enrolled lands ' +
          'here, and this endpoint asks for the six digits their app is ' +
          'showing. On success the session records amr ["pwd","otp"] — RFC ' +
          '8176\'s value, whose registry entry names RFC 4226 and RFC 6238 — ' +
          'and acr "mfa", which is the one case where this service can say ' +
          'two factors honestly. **THE CODE IS CHECKED FOR REAL IN BOTH ' +
          'MODES**, unlike the password in front of it: a one-time password ' +
          'verifier that accepted any six digits would not be permissive, it ' +
          'would be broken, and it is the SPNEGO argument read a second ' +
          'time. Rate limited by identity AND by address, because six digits ' +
          'is a million values and this is the smallest search space in the ' +
          'service. THE GET IS THE *use a code instead* LINK from the ' +
          'security-key screen and creates nothing — it draws the page for a ' +
          'step that already exists, and refuses one for somebody who holds ' +
          'no enrolment. **IT ENROLS NOBODY**, which is the whole difference ' +
          'from /authn/webauthn beside it: enrolling means being shown a ' +
          'shared secret, so it happens at /portal/mfa or while an ' +
          'activation link is spent, and never at a sign-in screen. A page ' +
          'of the sign-in surface since #572: the code goes to ' +
          '/authn-api/mfa/{id}/totp.' },
  { path: '/authn/signin.js', group: 'Authentication',
    name: 'The sign-in screen\'s script', specs: [],
    what: 'NON-SPEC (#571). The sign-in surface\'s runtime and renderers in ' +
          'one file, built by build-typescript.sh (authn/authn-spa.js) and ' +
          'served precompressed: it draws /authn/login, /authn/select-idp, ' +
          '/authn/password-change and, since #572 and #573, every step ' +
          'after them from /authn-api and sends their acts ' +
          'there. Public: nothing in it is secret.' },
  { path: '/authn-api', group: 'Authentication',
    name: 'The sign-in API index', specs: [],
    what: 'NON-SPEC (#571). The sign-in API\'s operations, each with the ' +
          'page or control it is the door of (mirrors). Public and ' +
          'language-free.' },
  { path: '/authn-api/openapi.json', group: 'Authentication',
    name: 'The sign-in API\'s OpenAPI document', specs: [],
    what: 'NON-SPEC (#571). Generated from the operation table and its ' +
          'body schemas.' },
  { path: '/authn/register', group: 'Authentication',
    name: 'The self-registration shell', specs: [],
    what: 'NON-SPEC (#1395). The sign-in shell for self-registration. ' +
          'The script is /authn/signin.js. An arrival cookie is minted ' +
          'here. The page does not create a person.' },
  { path: '/authn-api/register/discovery', group: 'Authentication',
    name: 'What self-registration offers', specs: [],
    what: 'NON-SPEC (#1395). The closed discovery document. Public. ' +
          'It names no client, secret, role or rate limit.' },
  { path: '/authn-api/register/start', group: 'Authentication',
    name: 'Start a native registration with an address', specs: [],
    what: 'NON-SPEC (#1395). Step 1 of email-first native registration: ' +
          'mails a single-use link to a free address, or a notice to a ' +
          'held one\'s holders. Anonymous. Always the same 202.' },
  { path: '/authn-api/register/native', group: 'Authentication',
    name: 'Register with a password', specs: [],
    what: 'NON-SPEC (#1395). Step 2 of email-first native registration: ' +
          'spends the sign-up link and creates one person, its address ' +
          'verified. Anonymous. Does not start a session.' },
  { path: '/authn-api/register/social/start', group: 'Authentication',
    name: 'Start registration at a provider', specs: [],
    what: 'NON-SPEC (#1395). Returns the provider authorization URL when ' +
          'social registration is on. Anonymous.' },
  { path: '/authn/register/verify', group: 'Authentication',
    name: 'Follow a registration verification link', specs: [],
    what: 'NON-SPEC (#1395). Spends the same mail token the portal uses. ' +
          'Anonymous. Does not start a session.' },
  { path: '/authn-api/register/resend', group: 'Authentication',
    name: 'Ask for a new registration verification link', specs: [],
    what: 'NON-SPEC (#1395). Mails a new link to a registration waiting ' +
          'for verification that holds the address. Anonymous. Always ' +
          'the same 202.' },
  { path: '/authn-api/register/status', group: 'Authentication',
    name: 'The registration status of this ceremony', specs: [],
    what: 'NON-SPEC (#1395). The status of the person this arrival ' +
          'session just created. No username query.' },
  { path: '/authn-api/pending', group: 'Authentication',
    name: 'The sign-in shell with no pending id', specs: [],
    what: 'NON-SPEC (#1342). Answered only when global.mtlsBaseUrl is ' +
          'set. The arrival session is required. navigationToken and ' +
          'signInAction are present only when certSignIn.handoff is also ' +
          'on. An empty base is still a missing id. The screen\'s view ' +
          'for a named sign-in stays /authn-api/pending/{id}.' },
  { path: '/authn-api/pending/:id', group: 'Authentication',
    name: 'What the sign-in screen offers', specs: [],
    what: 'NON-SPEC (#571). The screen\'s view for a pending sign-in, as ' +
          'facts and no words, and the CSRF token its acts carry. The id ' +
          'is a bearer capability and is never logged.' },
  { path: '/authn-api/pending/:id/partners', group: 'Authentication',
    name: 'The federation partners to choose between', specs: [],
    what: 'NON-SPEC (#571). The chooser\'s view, resolved again from the ' +
          'application\'s entry.' },
  { path: '/authn-api/pending/:id/accounts', group: 'Authentication',
    name: 'The accounts a sign-in may continue as', specs: [],
    what: 'NON-SPEC (#561). The account picker\'s view: the browser\'s ' +
          'signed-in and remembered accounts, each by its key and never a ' +
          'sid, and the CSRF token its acts carry.' },
  { path: '/authn-api/pending/:id/accounts/select', group: 'Authentication',
    name: 'Continue as one of the browser\'s accounts', specs: [],
    what: 'NON-SPEC (#561). The account\'s session is checked again; the ' +
          'answer resumes the flow with a single-use selection ticket.' },
  { path: '/authn-api/pending/:id/accounts/another',
    group: 'Authentication',
    name: 'Sign in as another account', specs: [],
    what: 'NON-SPEC (#561). Use another account: the ordinary sign-in, ' +
          'refused while every place the browser has is signed in.' },
  { path: '/authn-api/pending/:id/accounts/forget', group: 'Authentication',
    name: 'Forget a signed-out account', specs: [],
    what: 'NON-SPEC (#561). Only an account that signed out in this ' +
          'browser; no session is touched.' },
  { path: '/authn-api/accounts', group: 'Authentication',
    name: 'The accounts this browser holds', specs: [],
    what: 'NON-SPEC (#561). The browser\'s signed-in and remembered ' +
          'accounts and their states, for an account menu — never a sid ' +
          'or a token; empty where authn.multipleAccounts is off.' },
  { path: '/authn-api/pending/:id/password', group: 'Authentication',
    name: 'Sign in with a password', specs: [],
    what: 'NON-SPEC (#571). The Sign In button: JSON, an Origin of this ' +
          'service and the X-CSRF-Token of the browser\'s session. Rate ' +
          'limited, risk-scored and decided by the issuance policy as the ' +
          'form was; the answer names the next step.' },
  { path: '/authn-api/pending/:id/cancel', group: 'Authentication',
    name: 'Decline the sign-in', specs: [],
    what: 'NON-SPEC (#571). Cancel: the caller is told access_denied.' },
  { path: '/authn-api/pending/:id/anonymous', group: 'Authentication',
    name: 'Continue without signing in', specs: [],
    what: 'NON-SPEC (#571). Where authn.unauthenticatedSessions is on.' },
  { path: '/authn-api/pending/:id/certificate', group: 'Authentication',
    name: 'Continue with your certificate', specs: [],
    what: 'NON-SPEC (#1051). The TLS client certificate on the ' +
          'connection as a first factor, amr ["swk"]: refused on ' +
          'revocation, by the identity gate, for another realm\'s ' +
          'authority, an outside certificate not stored on exactly one ' +
          'entry, or an application\'s certificate, as GET /tls/sign-in ' +
          'refuses it; then the authentication policy, the risk and a ' +
          'second factor where one is needed.' },
  { path: '/authn-api/pending/:id/email', group: 'Authentication',
    name: 'Sign in with an emailed code or link', specs: [],
    what: 'NON-SPEC (#571). Where the authentication policy accepts one.' },
  { path: '/authn-api/pending/:id/passkey/options', group: 'Authentication',
    name: 'Arm a passkey ceremony', specs: [],
    what: 'NON-SPEC (#571). A single-use challenge for a passkey with no ' +
          'username.' },
  { path: '/authn-api/pending/:id/passkey', group: 'Authentication',
    name: 'Sign in with a passkey and no username', specs: [],
    what: 'NON-SPEC (#571). The ceremony\'s result, verified with user ' +
          'verification required.' },
  { path: '/authn-api/wallet', group: 'Authentication',
    name: 'Start a wallet sign-in', specs: ['oid4vp', 'dc-api'],
    what: 'NON-SPEC (#574). GET answers what the start page needs and the ' +
          'CSRF token, and creates nothing; POST — JSON, an Origin of this ' +
          'service and the X-CSRF-Token of the browser\'s session — makes ' +
          'the signed OpenID4VP request, bound to the pending sign-in (or ' +
          'step, or enrolment) and to this browser by the ' +
          'sts_wallet_binding cookie it sets, and names the wait page.' },
  { path: '/authn-api/wallet/:state', group: 'Authentication',
    name: 'What the wallet sign-in\'s wait page draws', specs: [],
    what: 'NON-SPEC (#574). For the browser that started the transaction ' +
          'only: the Digital Credentials API request, the same-device ' +
          'link, the QR code\'s text where it is offered, and the time ' +
          'left. The state is a bearer capability and is never logged.' },
  { path: '/authn-api/wallet/:state/status', group: 'Authentication',
    name: 'Collect a wallet sign-in', specs: ['oid4vp'],
    effect: 'once the wallet has answered, establishes the browser session ' +
            '(or names a second factor) and names whatever was interrupted',
    what: 'NON-SPEC (#574). The wait page\'s poll: wait until the wallet ' +
          'has answered, then the sign-in finished in this request, once, ' +
          'with the response_code a same-device wallet sent the person ' +
          'back with where one is carried.' },
  { path: '/authn-api/wallet/:state/dc-api', group: 'Authentication',
    name: 'Wallet sign-in: the Digital Credentials API answer',
    specs: ['oid4vp', 'dc-api', 'rfc7516', 'di-jcs'],
    effect: 'verifies the wallet\'s answer and signs the posting browser in',
    what: 'What the wait page\'s script sends: the DigitalCredential ' +
          'navigator.credentials.get() returned (OpenID4VP Appendix A.4), ' +
          'decrypted where the request asked for dc_api.jwt, verified with ' +
          'origin:<origin> as the audience, and answered once. Accepted only ' +
          'from the browser that started the sign-in and from this ' +
          'service\'s own origin (STS-VC-0074); since #574 also only as ' +
          'JSON with the X-CSRF-Token of the browser\'s session.' },
  { path: '/authn-api/logout', group: 'Authentication',
    name: 'What a sign-out would end, and the sign-out', specs: [],
    effect: 'POST ends sessions and revokes what the person holds',
    what: 'NON-SPEC (#577). GET answers what the person the browser\'s ' +
          'session names still holds, and the CSRF token; POST, with that ' +
          'token, signs out of everything or of what was ticked.' },
  { path: '/authn-api/logout/accounts', group: 'Authentication',
    name: 'Which account a sign-out is for', specs: [],
    effect: 'POST with all signs every account in the browser out',
    what: 'NON-SPEC (#561). GET answers the sign-out\'s account step — ' +
          'the browser\'s signed-in accounts by key, never a sid; POST ' +
          'with the CSRF token chooses one (its sign-out page follows) or ' +
          'signs every one out. 400 where authn.multipleAccounts is off.' },
  { path: '/authn-api/consent/:id', group: 'OAuth 2.0 / OIDC',
    name: 'What the consent screen asks, and the answer', specs: ['rfc9396'],
    effect: 'POST records Allow or Deny and names the authorization request ' +
            'to go back to',
    what: 'NON-SPEC (#576). GET answers the consent screen\'s view — the ' +
          'application, each scope and authorization detail, the limits a ' +
          'person may lower, what was already agreed — and the CSRF token; ' +
          'POST takes Allow or Deny as JSON, with an Origin of this service ' +
          'and the X-CSRF-Token of the browser\'s session, and only from ' +
          'the person it was asked of. The id is a bearer capability and is ' +
          'never logged.' },
  { path: '/authn-api/password-change/:id', group: 'Authentication',
    name: 'A forced password change', specs: [],
    what: 'NON-SPEC (#571). GET answers whose password must change; POST ' +
          'stores the new one and continues the sign-in.' },
  { path: '/authn-api/password-change/:id/start-over',
    group: 'Authentication',
    name: 'Start a sign-in over from the password change', specs: [],
    what: 'NON-SPEC (2026-10-12). The forced password change\'s Start over: ' +
          'nothing is changed, and the pending sign-in it carries is put ' +
          'back for the sign-in screen.' },
  // #572, #573: the steps after the screen.
  { path: '/authn-api/mfa/:id', group: 'Authentication',
    name: 'What a sign-in step\'s page shows', specs: [],
    what: 'NON-SPEC (#572, #573). The view of a second-factor or emailed ' +
          'factor step\'s page (?page=), as facts and no words, and the ' +
          'CSRF token its acts carry; refused where the page could never ' +
          'be drawn for the step. The id is a bearer capability and is ' +
          'never logged.' },
  { path: '/authn-api/mfa/:id/totp', group: 'Authentication',
    name: 'Check a one-time code', specs: ['rfc6238'],
    what: 'NON-SPEC (#572). A code from an authenticator app, checked in ' +
          'every mode and rate limited; a wrong one keeps the step.' },
  { path: '/authn-api/mfa/:id/backup-code', group: 'Authentication',
    name: 'Spend a recovery code', specs: [],
    what: 'NON-SPEC (#572). Checked and spent; a code that cannot be ' +
          'marked spent is refused.' },
  { path: '/authn-api/mfa/:id/password', group: 'Authentication',
    name: 'Check a password as the second factor', specs: [],
    what: 'NON-SPEC (#572). After a wallet, rate limited on the sign-in ' +
          'bucket.' },
  { path: '/authn-api/mfa/:id/webauthn/options', group: 'Authentication',
    name: 'Arm a passkey step\'s ceremony', specs: ['webauthn', 'ctap21'],
    what: 'NON-SPEC (#572). The step\'s challenge, RP ID, user and keys, ' +
          'and the passkey policy\'s options.' },
  { path: '/authn-api/mfa/:id/webauthn', group: 'Authentication',
    name: 'Finish a passkey step', specs: ['webauthn', 'ctap21', 'fido-u2f'],
    what: 'NON-SPEC (#572). The ceremony\'s result, verified: a ' +
          'registration where the step enrols a key, an assertion ' +
          'otherwise — decided by the step.' },
  { path: '/authn-api/mfa/:id/setup/totp', group: 'Authentication',
    name: 'Begin setting up an authenticator app', specs: [],
    what: 'NON-SPEC (#572). At the set-up step; its secret is drawn next.' },
  { path: '/authn-api/mfa/:id/setup/confirm', group: 'Authentication',
    name: 'Confirm an authenticator app', specs: ['rfc6238'],
    what: 'NON-SPEC (#572). Its first code, rate limited; a session of two ' +
          'factors where it is right.' },
  { path: '/authn-api/mfa/:id/setup/webauthn', group: 'Authentication',
    name: 'Choose a passkey at the set-up step', specs: [],
    what: 'NON-SPEC (#572). The next step is the passkey page\'s ' +
          'registration.' },
  { path: '/authn-api/mfa/:id/skip', group: 'Authentication',
    name: 'Ignore an offered second factor', specs: [],
    what: 'NON-SPEC (#572, #246). Only where the step was offered: the ' +
          'sign-in finishes on the password.' },
  { path: '/authn-api/mfa/:id/post-login/register',
    group: 'Authentication',
    name: 'Register the passkey a post-login activity asks for',
    specs: ['webauthn'],
    what: 'NON-SPEC (#1096). The next step is the passkey page\'s ' +
          'registration, ML-DSA only; its finish starts the held session.' },
  { path: '/authn-api/mfa/:id/post-login/skip', group: 'Authentication',
    name: 'Put a post-login activity off', specs: [],
    what: 'NON-SPEC (#1096). For the profile\'s snoozeDays; refused once ' +
          'the allotted time has passed. The held session starts.' },
  { path: '/authn-api/mfa/:id/post-login/mail', group: 'Authentication',
    name: 'Register a post-quantum mail-encryption key',
    specs: ['rfc9580', 'rfc8551', 'rfc5083', 'rfc5084'],
    what: 'NON-SPEC (#2009 P2). The pqc-mail-encryption activity: an ' +
          'OpenPGP challenge and key, or an S/MIME certificate, whose ' +
          'encryption key is ML-KEM; the held session starts once it is ' +
          'registered.' },
  { path: '/authn-api/mfa/:id/post-login/piv', group: 'Authentication',
    name: 'Re-issue a PIV certificate a post-login activity asks for',
    specs: ['fips201'],
    what: 'NON-SPEC (#2009 P3). The piv-reissue activity: a slot\'s ' +
          'certificate request and its attestation, answered with the ' +
          're-issued certificate; the held session starts once it is ' +
          'written.' },
  { path: '/authn-api/mfa/:id/roles', group: 'Authentication',
    name: 'Choose the dynamic roles for this sign-in', specs: [],
    what: 'NON-SPEC (#1072). The role step\'s choice, held to the step\'s ' +
          'own offer and each role\'s eligibility policy now; the held ' +
          'session starts with it.' },
  { path: '/authn-api/mfa/:id/terms', group: 'Authentication',
    name: 'Accept or decline new terms after signing in', specs: [],
    what: 'NON-SPEC (#1395). The terms step\'s answer: accepted, the ' +
          'versions the step showed are recorded under the person\'s ' +
          'registration lock (a version raised meanwhile draws the step ' +
          'again) and the held session starts; declined, nothing is ' +
          'recorded and no session starts.' },
  { path: '/authn-api/mfa/:id/email/send', group: 'Authentication',
    name: 'Mail a sign-in code or link', specs: [],
    what: 'NON-SPEC (#573). To the verified address only; a resend ' +
          'replaces the last.' },
  { path: '/authn-api/mfa/:id/email/code', group: 'Authentication',
    name: 'Check an emailed code', specs: [],
    what: 'NON-SPEC (#573). Once for the cluster, a bounded number of ' +
          'wrong codes per step.' },
  { path: '/authn-api/mfa/:id/email-link/open', group: 'Authentication',
    name: 'Spend a mailed sign-in link', specs: [],
    what: 'NON-SPEC (#573). The Continue button of the page the link ' +
          'lands on, only in the browser that asked for it.' },
  { path: '/authn-api/mfa/:id/start-over', group: 'Authentication',
    name: 'Start a sign-in over from a step', specs: [],
    what: 'NON-SPEC (2026-10-12). Every step page\'s Start over: the step ' +
          'is ended with whatever it held, no session is started, and the ' +
          'pending sign-in it carries is put back for the sign-in screen, ' +
          'so the original request still completes.' },
  { path: '/authn-api/transactions', group: 'Authentication',
    name: 'Create a transaction identifier', specs: [],
    what: 'NON-SPEC (#2447). Issues one identifier for a protected sign-in ' +
          'operation, after the CSRF binding, bound to the browser\'s ' +
          'sign-on session (#2491). Nothing here is redeemed.' },
  { path: '/authn-api/transactions/status', group: 'Authentication',
    name: 'Read a transaction identifier', specs: [],
    what: 'NON-SPEC (#2447). The state of one identifier, named by the ' +
          'status handle, after the CSRF binding. The question does not ' +
          'redeem it.' },
  { path: '/authn-api/transactions/revoke', group: 'Authentication',
    name: 'Revoke a transaction identifier', specs: [],
    what: 'NON-SPEC (#2447). Revokes one issued identifier of this caller, ' +
          'named by the status handle, after the CSRF binding.' },
  { path: '/authn-api/transactions/probe', group: 'Authentication',
    name: 'Redeem a transaction identifier', specs: [],
    what: 'NON-SPEC (#2447). The api probe, after the CSRF binding. One ' +
          'use, for this operation and this sign-on session. The sign-in ' +
          'screens do not call it.' },
  { path: '/authn-api/transactions/probe-navigation', group: 'Authentication',
    name: 'Redeem a navigation transaction identifier', specs: [],
    what: 'NON-SPEC (#2447). The navigation probe, after the CSRF binding. ' +
          'One use, for this operation and this sign-on session. The ' +
          'sign-in screens do not call it.' },
  { path: '/authn/fingerprint.js', group: 'Authentication',
    name: 'Browser fingerprint script (optional)',
    specs: [],
    what: 'NON-SPEC (#62 P6). Served only while risk.fingerprinting is on in ' +
          'the realm — 404 otherwise — and then the sign-in screen loads ' +
          'it beside its own script: FingerprintJS (MIT, v5; it runs in the ' +
          'browser and sends nothing, its usage ping turned off) computes a ' +
          'visitorId the sign-in sends, and the service keeps only a keyed ' +
          'digest of it, scored as a device this person never used. The ' +
          'sign-in works without it. Off by default: it is personal data, and ' +
          'turning it on is the operator\'s decision, after the privacy ' +
          'impact assessment the risk-scoring page describes.' },
  { path: '/oauth2/check_session', group: 'OAuth 2.0 / OIDC',
    name: 'OP iframe (check_session_iframe)', specs: ['oidc-session'],
    what: 'Session Management section 3.2 (#121), while ' +
          'oauth2.sessionManagement is on in the realm, and a 404 naming ' +
          'that setting otherwise. A relying party frames it and posts "client_id ' +
          'session_state"; its script compares that with the OP browser ' +
          'state it can read and answers changed, unchanged or error. The ' +
          'one page here that may be framed, and only by the origins of the ' +
          'realm\'s registered redirect URIs.' },
  { path: '/oauth2/logout', group: 'OAuth 2.0 / OIDC', name: 'Session end ' +
      '(end_session_endpoint)',
    specs: ['oidc', 'oidc-logout', 'oidc-bclogout'],
    effect: 'ends the browser session (after confirmation unless a verified ' +
            'id_token_hint names it), and revokes the refresh tokens issued ' +
            'on it without offline_access',
    what: 'What end_session_endpoint in the OIDC discovery document points ' +
          'at, on GET and POST (#124). The request is validated BEFORE ' +
          'anything ends; an id_token_hint is verified as an ID Token this ' +
          'server issued (an expired one still counts) and names the ' +
          'client; the person is asked to confirm unless that hint is for ' +
          'this very session; post_logout_redirect_uri is followed only when ' +
          'the client registered it exactly — development still follows one ' +
          'for a client that registered none, product does not — and ' +
          'state goes back with it. Refusals are pages, not JSON.' },
  { path: '/oauth2/token', group: 'OAuth 2.0 / OIDC', name: 'Token endpoint',
    specs: ['rfc6749', 'oidc', 'rfc8693', 'txn-tokens', 'ena-oauth2-chaining',
            'mitre-token-chaining', 'rfc9396', 'oid4vci', 'rfc9449',
            'rfc7800', 'rfc9700', 'oidc-native-sso', 'oidc-ciba',
            'rfc8628', 'oidc-key-binding',
            'rfc8705', 'rfc8707', 'rfc7523', 'rfc7522', 'rfc9068',
            'oauth-attestation', 'wss-kerberos', 'id-jag', 'wag',
            'jwt-dpop', 'oauth-actor-profile', 'oauth-entity-profiles',
            'identity-continuation', 'id-assertion-framework', 'rfc10092',
            'mcp-enterprise-managed-authorization',
            'mcp-oauth-client-credentials'],
    what: 'authorization_code, refresh_token, client_credentials, password, ' +
          'token-exchange, RFC 8628\'s device_code (#150), and OID4VCI\'s ' +
          'pre-authorized_code with tx_code ' +
          'enforcement. An RFC 8693 exchange can come back with a REFRESH ' +
          'TOKEN beside the exchanged access token — an ordinary one of this ' +
          'service, redeemable at the refresh grant and bound and rotated ' +
          'like any other (section 2.2.1\'s offline case). ' +
          'oauth2.tokenExchangeRefreshToken decides, in three values: ' +
          '`when-requested` (the default — section 2.1 read literally, so ' +
          'the client asks with ' +
          '`requested_token_type=urn:ietf:params:oauth:token-type:refresh_token` ' +
          'and gets one only if it did), `never` (the ask succeeds without ' +
          'one, which is what this endpoint did before the parameter was ' +
          'implemented) and `always` (every exchange gets one, asked for or ' +
          'not). oauthTokenExchangeRefreshToken on the CLIENT application\'s ' +
          'entry overrides it for that client alone, and issued_token_type ' +
          'describes the access_token member throughout. A DPoP proof on the ' +
          'request binds the issued access and refresh tokens to its key ' +
          '(cnf.jkt) and makes token_type DPoP; without one the response is ' +
          'an ordinary Bearer token. A Token Request made over a connection ' +
          'carrying a CLIENT CERTIFICATE binds the access and refresh tokens ' +
          'to it as well (RFC 8705 cnf["x5t#S256"]), which needs the main ' +
          'port to be TLS. RFC 8707 `resource` narrows the audience, and may ' +
          'only narrow what the authorization request asked for. In RFC 9700 ' +
          'mode a client whose entry says it is CONFIDENTIAL must ' +
          'authenticate here, by any of the six methods — the two secret ' +
          'ones, the two assertion ones (RFC 7523, verified against a ' +
          'registered JWKS or the secret, with a jti replay refused) and RFC ' +
          '8705 section 2\'s two certificate ones. In RFC 9700 mode the ' +
          'authorization_code grant additionally refuses a code_verifier for ' +
          'a code that was issued without a challenge (the section 4.8.2 ' +
          'downgrade), a code redeemed by a client it was not issued to, and ' +
          'a Token Request with no redirect_uri on it. That mode also ' +
          'refuses the PASSWORD grant outright (section 2.4), ROTATES ' +
          'refresh tokens and revokes the whole chain when a retired one is ' +
          'presented again (section 2.2.2), refuses a refresh from another ' +
          'client, for a wider scope than was granted or for a RESOURCE ' +
          'SERVER the grant was not authorized for — a refresh token carries ' +
          'the RFC 8707 resources its grant had, so a renewal cannot widen ' +
          'its own audience — expires a refresh CHAIN that has been idle ' +
          '(oauth2.refreshIdleSeconds, measured from the last redemption ' +
          'rather than from issuance), and requires a client whose entry ' +
          'says it is confidential to authenticate by any of the six methods ' +
          '(section 2.5). And it turns off the REPLAY RELAXATION above: a ' +
          'code presented a second time is refused rather than answered with ' +
          'the tokens it already bought, and those tokens are revoked ' +
          '(section 4.5, and RFC 6749 section 10.5 for the revocation).' },
  { path: '/oauth2/consent', group: 'OAuth 2.0 / OIDC', name: 'Consent screen',
    specs: ['oidc', 'rfc6749'],
    effect: 'needs a pending consent id — answers 400 when followed bare',
    what: 'NON-SPEC SCREEN FOR A SPEC BEHAVIOUR. OAuth 2.0 and OpenID ' +
          'Connect both assume an authorization server obtains the resource ' +
          'owner\'s consent and neither says what that looks like; this is ' +
          'what it looks like here. The authorization endpoint sends a ' +
          'signed-in person here when the request names a scope they have ' +
          'not already agreed to for that client_id, and nothing is issued ' +
          'until they answer. Allow writes one oauthConsent value per scope ' +
          'onto their own entry under ou=users — <when> <scope> <client_id>, ' +
          'one value per (person, application, scope) — so the second ' +
          'sign-in is silent and an ldapsearch can read what somebody agreed ' +
          'to. Deny sends access_denied back to the client through the ' +
          'authorization endpoint, which is what decides how it travels: a ' +
          'form_post response is a form and not a redirect, and this screen ' +
          'must not know that. A delegated permission is recorded by its ' +
          'WHOLE identifier, never by the bare permission name, because two ' +
          'resources may both expose `read`. THE RECORD IS SERVER-SIDE and ' +
          'the only thing in the URL is an unguessable id, so there is no ' +
          'return address anybody can rewrite; the answer is a POST, because ' +
          'a GET that recorded consent would be consent anything that ' +
          'prefetches a link could give; and the session is checked against ' +
          'the person the question was asked of, which is the one failure ' +
          'here that would write something untrue into the directory. A ' +
          'PAGE OF THE SIGN-IN SURFACE since #576: this GET answers the ' +
          'shell once those checks pass, and /oauth2/consent.js draws the ' +
          'page from /authn-api/consent/{id} and sends Allow or Deny there ' +
          'as JSON; script is required. oauth2.consentRequired turns it ' +
          'off, and ' +
          'it is ON by default; /admin/consent is the register, and ' +
          'oauthGlobalConsent on an application entry skips the prompt for ' +
          'everybody without writing anything about anybody.' },
  { path: '/oauth2/consent.js', group: 'OAuth 2.0 / OIDC',
    name: 'The consent screen\'s script', specs: [],
    what: 'NON-SPEC (#576). The sign-in surface\'s bundle — the same file ' +
          'as /authn/signin.js — at the consent screen\'s own address, so ' +
          'the page\'s listener serves its script. Public: nothing in it is ' +
          'secret.' },
  { path: '/oauth2/autopost.js', group: 'OAuth 2.0 / OIDC',
    name: 'The form-post response script',
    specs: ['oauth-form-post', 'rfc9700'],
    what: 'The script that submits the form on a response_mode=form_post ' +
          'authorization response. A SEPARATE RESOURCE because this service ' +
          'sets script-src \'none\' on every response and that one page ' +
          'admits only this script, by its hash and a nonce fresh for each ' +
          'response, never \'self\'. With ' +
          'scripting off the button IS the mechanism, which is why it is a ' +
          'real button with a label rather than a hidden fallback. The same ' +
          'arrangement /wsfed/autopost.js has, for the same reason.' },
  { path: '/:as/oauth2/authorize', group: 'OAuth 2.0 / OIDC',
    name: 'Authorization endpoint (a named authorization server)',
    specs: ['rfc6749', 'oidc', 'rfc7636', 'rfc9396', 'rfc9207', 'rfc9700',
            'rfc8414', 'rfc9101', 'rfc9126', 'rfc9470'],
    effect: 'needs client_id and redirect_uri, like the unprefixed one',
    what: 'ONE ROUTE, AS MANY AUTHORIZATION SERVERS AS HAVE BEEN NAMED. The ' +
          'path component selects one and CREATES it on first sight with the ' +
          'same capabilities the default server has, so an arbitrary name ' +
          'works immediately and can then be configured at ' +
          '/admin/authorization-servers. What that configuration publishes ' +
          'is what this endpoint enforces — a server advertising ' +
          'code_challenge_methods_supported ["S256"] refuses `plain` HERE ' +
          'and nowhere else — so the document is the authorization server ' +
          'rather than a description of one. A code issued by one is not ' +
          'redeemable at another\'s token endpoint. The section above lists ' +
          'the ones this process has actually served.' },
  { path: '/:as/oauth2/token', group: 'OAuth 2.0 / OIDC',
    name: 'Token endpoint (a named authorization server)',
    specs: ['rfc6749', 'oidc', 'rfc8693', 'ena-oauth2-chaining',
            'mitre-token-chaining', 'rfc9396', 'rfc9449', 'rfc9700',
            'rfc8414', 'id-jag', 'jwt-dpop', 'oauth-actor-profile',
            'identity-continuation', 'id-assertion-framework', 'rfc10092'],
    what: 'The same grants the unprefixed token endpoint performs, ' +
          'restricted to the ones THIS authorization server advertises in ' +
          'grant_types_supported — and to the client authentication methods ' +
          'it advertises. Its tokens carry its own issuer and audience, so a ' +
          'conforming client that read its metadata finds them agreeing.' },
  { path: '/:as/oauth2/userinfo', group: 'OAuth 2.0 / OIDC',
    name: 'UserInfo endpoint (a named authorization server)',
    specs: ['oidc', 'rfc6750'],
    what: 'The same endpoint under a named authorization server\'s own path, ' +
          'which is what its OpenID Provider Configuration advertises.' },
  { path: '/:as/oauth2/introspect', group: 'OAuth 2.0 / OIDC',
    name: 'Introspection (a named authorization server)',
    specs: ['rfc7662', 'rfc9701', 'rfc9396', 'rfc9470'],
    what: 'The same honest active/inactive the unprefixed endpoint gives, ' +
          'under a named authorization server\'s own path. The REVOCATION ' +
          'SET is one set across every authorization server in this process, ' +
          'because a revoked token is revoked — so this reports inactive for ' +
          'a token revoked at any of them. That is deliberately unlike a ' +
          'credential, which does not cross between them: a code issued by ' +
          'one is refused at another\'s token endpoint.' },
  { path: '/:as/oauth2/par', group: 'OAuth 2.0 / OIDC',
    name: 'Pushed authorization requests (a named authorization server)',
    specs: ['rfc9126', 'rfc9101', 'rfc9449'],
    what: 'The same PAR endpoint under a named authorization server\'s own ' +
          'path, validating a push against that server\'s capabilities. A ' +
          'request_uri it issues is bound to it and refused at any other ' +
          'authorization server\'s authorization endpoint.' },
  { path: '/:as/oauth2/revoke', group: 'OAuth 2.0 / OIDC',
    name: 'Revocation (a named authorization server)', specs: ['rfc7009'],
    what: 'Revocation that takes effect, under a named authorization ' +
          'server\'s own path: introspection then reports inactive, at every ' +
          'authorization server here and not only this one, for the reason ' +
          'given one row above. The console\'s revoke control writes to that ' +
          'same set — two sets would each look correct alone and never see ' +
          'each other.' },
  { path: '/:as/oauth2/register', group: 'OAuth 2.0 / OIDC',
    name: 'Registration (a named authorization server)',
    specs: ['rfc7591', 'rfc9700'],
    what: 'Registers a client, which may then use ANY authorization server ' +
          'here — nothing restricts a client to the one it registered at, ' +
          'and /admin/applications records which ones it has actually used.' },
  { path: '/:as/oauth2/register/:client_id', group: 'OAuth 2.0 / OIDC',
    name: 'Registered client management (a named authorization server)',
    specs: ['rfc7592', 'rfc6750'],
    what: 'The RFC 7592 read, update and delete at the address a ' +
          'registration made here returns as registration_client_uri ' +
          '(#120). The registry is one, so this is the same client as at ' +
          '/oauth2/register/{client_id}.' },
  { path: '/:as/oauth2/logout', group: 'OAuth 2.0 / OIDC',
    name: 'Session end (a named authorization server)',
    specs: ['oidc', 'oidc-logout'],
    // GET and POST, as at /oauth2/logout (#124).
    what: 'The session is ONE session across every authorization server in ' +
          'this process, because it is one browser and one cookie.' },
  { path: '/:as/oauth2/identity-assertion-issuer',
    group: 'OAuth 2.0 / OIDC',
    name: 'Identity assertion issuer check (named server)', specs: ['rfc6749', 'rfc7523'],
    what: 'Tells a client that authenticates whether this authorization ' +
          'server would accept an identity assertion of one issuer from it. ' +
          'It is here only where the server accepts them.' },
  { path: '/:as/oauth2/trust-policy', group: 'OAuth 2.0 / OIDC',
    name: 'Grant issuer trust policy (a named authorization server)',
    specs: ['rfc8414', 'rfc7523'],
    what: 'The trust policy of that authorization server, where it has ' +
          'one.' },
  { path: '/:as/oauth2/jwks', group: 'OAuth 2.0 / OIDC',
    name: 'JWKS (a named authorization server)', specs: ['rfc7515', 'rfc7519'],
    what: 'The same signing key. Every authorization server in this process ' +
          'signs with it, which is a property of this implementation rather ' +
          'than ' +
          'of the model — they are separate issuers sharing one key, and a ' +
          'real ' +
          'deployment would not do that.' },
  { path: '/oauth2/rfc9700', group: 'OAuth 2.0 / OIDC',
    name: 'RFC 9700 mode report (not a spec endpoint)', specs: ['rfc9700'],
    what: 'NON-SPEC, because RFC 9700 defines no discovery member and no ' +
          'endpoint: a client has no way to learn from the protocol whether ' +
          'the server it is talking to enforces the Security BCP. So this ' +
          'says so, and says the uncomfortable half too — every requirement ' +
          'the mode has an opinion about, and whether it is ENFORCED, only ' +
          'DETECTED (the ones that are the client\'s to keep, which this ' +
          'server can see broken but cannot fix), ALWAYS true here, or NOT ' +
          'enforced with the reason attached. Read-only: the mode is the ' +
          'oauth2.rfc9700 setting, so it is turned on at /admin/oauth2 or ' +
          'through POST /admin-api/config like everything else configurable.' },
  { path: '/oauth2/fapi', group: 'OAuth 2.0 / OIDC',
    name: 'FAPI profile report (not a spec endpoint)',
    specs: ['fapi1-baseline', 'fapi1-advanced', 'fapi2-security',
            'fapi2-message-signing', 'fapi2-http-signatures'],
    what: 'NON-SPEC: FAPI defines no document saying which profile a server ' +
          'follows. The profile in force (oauth2.fapi, off by default), ' +
          'every requirement of FAPI 1.0 Part 1 section 5.2.2 by item, and ' +
          'whether it is enforced here, inherited from RFC 9700 mode (which ' +
          'every profile turns on) or already true. Read-only.' },
  { path: '/:as/oauth2/fapi', group: 'OAuth 2.0 / OIDC',
    name: 'FAPI profile report (a named authorization server)',
    specs: ['fapi1-baseline'],
    what: 'The same report for one named authorization server, answered ' +
          'inside that server\'s own profile: its fapi member when it has ' +
          'one, its realm\'s oauth2.fapi when it does not, and nothing when ' +
          'it opts out with off.' },
  { path: '/oauth2/oauth21', group: 'OAuth 2.0 / OIDC',
    name: 'OAuth 2.1 mode report (not a spec endpoint)', specs: ['oauth21'],
    what: 'NON-SPEC, for the RFC 9700 report\'s reason beside it: OAuth 2.1 ' +
          'defines no discovery member saying a server follows it. Every ' +
          'requirement the mode adds, citing draft-ietf-oauth-v2-1-16 by ' +
          'section, whether it is enforced, true in every mode, or inherited ' +
          'from RFC 9700 mode (which this mode turns on), and the grants it ' +
          'deliberately exempts. It says the draft is a draft. Read-only: ' +
          'the mode is the oauth2.oauth21 setting.' },
  { path: '/oauth2/userinfo', group: 'OAuth 2.0 / OIDC', name: 'UserInfo ' +
      'endpoint',
    specs: ['oidc', 'oidc-ida-claims', 'oidc-ida', 'rfc6750', 'rfc9449',
            'rfc7591', 'oidc-ephemeral', 'fapi2-http-signatures', 'rfc9421',
            'rfc9530',
            'rfc8705', 'rfc8707',
            'rfc9068', 'rfc9470'],
    effect: 'answers 401 with a WWW-Authenticate challenge when followed ' +
            'bare — it is a protected resource and needs the access token ' +
            'from an OIDC flow',
    what: 'THE SENDER CONSTRAINT AND THE AUDIENCE ARE CHECKED HERE and at ' +
          'the three credential endpoints, through the one function all four ' +
          'share: a DPoP-bound token gets its proof verified and ' +
          'replay-checked, a certificate-bound one gets the connection\'s ' +
          'certificate thumbprinted and compared, and a token issued for a ' +
          'DIFFERENT audience (RFC 8707 `resource`) is refused. OIDC Core ' +
          'section 5.3, on GET and POST. The claims about whoever the access ' +
          'token was issued for, gated by its scope (section 5.4) — which is ' +
          'the only place in this service a scope changes the answer. THE ' +
          'ONE ' +
          'PROTECTED ENDPOINT HERE THAT REFUSES A TOKEN IT DID NOT ISSUE: it ' +
          'verifies the signature, the typ (so a refresh token or an ' +
          'id_token is refused), revocation and the openid scope, each with ' +
          'its own error. Bearer or DPoP-bound, through the same check the ' +
          'credential endpoints use. Returns application/jwt instead of JSON ' +
          'to a client that registered userinfo_signed_response_alg=RS256. ' +
          'FOUR LAYERS SINCE 2026-08-26, later winning: the userinfo CUSTOM ' +
          'CLAIM SET configured at /admin/userinfo-claims (built on every ' +
          'call, so it reaches a client already holding its tokens), section ' +
          '5.4\'s scope-driven claims, the claims a client named in OIDC ' +
          'Core section 5.5\'s claims request — read off that person\'s ' +
          'entry under ou=users — and sub, which nothing may displace. ' +
          'NON-SPEC BESIDE THAT: it also accepts a claims request on the ' +
          'request itself (?claims={json} or repeated ?claim=), which ' +
          'section 5.3.1 does not define, as a UNION with what the access ' +
          'token carries and never as a way to take a claim away from it; a ' +
          'malformed one is refused invalid_request rather than ignored.' },
  { path: '/oauth2/groups', group: 'OAuth 2.0 / OIDC',
    name: 'Groups claim source',
    specs: ['oidc', 'rfc6750', 'rfc9068', 'rfc9449'],
    effect: 'answers 401 with a WWW-Authenticate challenge when followed ' +
            'bare — it needs an access token this service issued',
    what: 'THE DISTRIBUTED SOURCE OF A GROUPS CLAIM PAST ITS CAP (#2247). ' +
          'An access token or ID Token whose groups claim would be over ' +
          'groups.claimMaxBytes carries OpenID Connect Core section 5.6.2\'s ' +
          '_claim_names and _claim_sources instead, pointing here, and this ' +
          'answers the list for the presented access token\'s subject ' +
          'as a signed application/jwt (iss, sub, aud, iat, exp and the ' +
          'claim), as the section requires of a distributed source. The ' +
          'token is checked as UserInfo checks one — signature, issuer, ' +
          'sender constraint, typ, revocation — except its audience and the ' +
          'openid scope, because a resource server\'s token is the one whose ' +
          'claim pointed here. Only a token that itself carries the ' +
          'reference may redeem it, and it is answered what it would have ' +
          'carried below the cap, through its client\'s own group settings ' +
          'and release filter, and nothing more. A client_credentials token ' +
          'has no person and is refused.' },
  { path: '/oauth2/introspect', group: 'OAuth 2.0 / OIDC',
    name: 'Introspection ' +
      'endpoint',
    specs: ['rfc7662', 'rfc9701', 'rfc9396', 'rfc9470'],
    what: 'Honest active/inactive with the presented token\'s claims — acr ' +
          'and auth_time among them (RFC 9470 section 6.2) — as ' +
          'RFC 7662 JSON, or, when the Accept header names ' +
          'application/token-introspection+jwt, as an RFC 9701 JWT signed ' +
          '(and optionally encrypted) for the resource server that asked, ' +
          'with the algorithms it registered. A JWT request must ' +
          'authenticate as a client in every mode and is refused 400 ' +
          'invalid_client otherwise; a JSON request must authenticate in ' +
          'product mode (401) and need not in development.' },
  { path: '/status-lists/access-tokens', group: 'OAuth 2.0 / OIDC',
    name: 'Access-token status list',
    specs: ['token-status-list', 'rfc9068', 'rfc9767', 'rfc7519',
            'rfc8392', 'rfc9052'],
    what: 'The realm\'s ONE access-token Status List Token (#432): every ' +
          'OAuth RFC 9068 access token and every GNAP jwt-signed and ' +
          'jwt-encrypted token names an index in it ' +
          '(status.status_list), so a resource server that checks a token ' +
          'on its own sees it revoked. application/statuslist+jwt, or ' +
          'application/statuslist+cwt by Accept; one bit per token over ' +
          '16,777,216 indexes, the bit computed from the revocation register; ' +
          'ttl oauth2.accessTokenStatusListTtlS, exp ' +
          'oauth2.accessTokenStatusListLifetimeS, signed with the realm\'s ' +
          'RS256 access-token key. ?time= answers 501.' },
  { path: '/status-lists', group: 'OAuth 2.0 / OIDC',
    name: 'Access-token Status List Aggregation',
    specs: ['token-status-list'],
    what: 'The status_lists this authorization server publishes (section ' +
          '9): the access-token list. Named in the authorization server ' +
          'metadata and GNAP\'s RS-facing discovery as ' +
          'status_list_aggregation_endpoint.' },
  { path: '/oauth2/challenge', group: 'OAuth 2.0 / OIDC',
    name: 'Client attestation challenge endpoint',
    specs: ['oauth-attestation', 'rfc9449'],
    what: 'POST for { attestation_challenge }: a single-use challenge a ' +
          'Client Attestation PoP carries (draft-ietf-oauth-attestation-' +
          'based-client-auth-11 section 6.3), uncacheable, with a fresh ' +
          'DPoP-Nonce beside it where this realm asks for DPoP nonces. The ' +
          'realm\'s, whichever authorization server is asked; 400 in a ' +
          'realm that trusts no client attester, which advertises no ' +
          'challenge_endpoint either.' },
  { path: '/oauth2/par', group: 'OAuth 2.0 / OIDC',
    name: 'Pushed authorization request endpoint',
    specs: ['rfc9126', 'rfc9101', 'rfc9449', 'oauth-attestation'],
    what: 'POST the parameters of an authorization request, authenticated ' +
          'as at the token endpoint, and get 201 { request_uri, expires_in } ' +
          'to send the browser to /oauth2/authorize with. The push is ' +
          'validated as an authorization request would be and refused as ' +
          'JSON; a `request` object may carry the parameters; a DPoP proof ' +
          'binds the code. Every other method is 405.' },
  // The authorization server's monitoring page and its two management API
  // operations (2026-09-13), `/admin/acme/monitor`'s arrangement: the page,
  // the same view over JSON, and the one control as an action.
  { path: '/admin-api/oauth2/monitor', group: 'OAuth 2.0 / OIDC',
    name: 'OAuth 2.0 / OIDC activity over JSON',
    specs: ['rfc9126', 'rfc9470'],
    what: 'What GET /admin/oauth2/monitor draws, out of the same view ' +
          'function; the pushed requests paged by offset and limit as well ' +
          'as page and per.' },
  { path: '/admin-api/oauth2/monitor/:action', group: 'OAuth 2.0 / OIDC',
    name: 'The OAuth 2.0 / OIDC monitoring action',
    specs: ['rfc9126'],
    effect: 'withdraws a pushed authorization request',
    what: 'delete-pushed-request: a request_uri removed from the realm\'s ' +
          'store and refused invalid_request_uri at the authorization ' +
          'endpoint afterwards, through the same function as the console.' },
  { path: '/oauth2/grants/:grantId', group: 'OAuth 2.0 / OIDC',
    name: 'Grant Management API', specs: ['oauth-grant-management'],
    what: 'GET or DELETE (#142): the grant resource a client\'s grant_id ' +
          'names — scopes and resources, claims, authorization_details, ' +
          'created_at, last_updated, expires_at, updated_by — or its ' +
          'revocation (204), which revokes every token under it. An ' +
          'access token of the client, with grant_management_query or ' +
          'grant_management_revoke. no-store.' },
  { path: '/admin-api/grants', group: 'OAuth 2.0 / OIDC',
    name: 'The Grants console page over JSON',
    specs: ['oauth-grant-management'],
    what: 'What GET /admin/grants draws, out of the same call.' },
  { path: '/admin-api/grants/:action', group: 'OAuth 2.0 / OIDC',
    name: 'Revoke a grant', specs: ['oauth-grant-management'],
    what: 'revoke-grant: what a client\'s DELETE does, done by an ' +
          'administrator.' },
  { path: '/admin-api/commands', group: 'OAuth 2.0 / OIDC',
    name: 'The OpenID Provider Commands console page over JSON',
    specs: ['oidc-provider-commands', 'openapi'],
    what: 'GET /admin/commands\' report (#151).' },
  { path: '/admin-api/commands/:action', group: 'OAuth 2.0 / OIDC',
    name: 'Send a command, or retry one',
    specs: ['oidc-provider-commands', 'openapi'],
    what: 'send-account, send-tenant and retry-delivery: the console\'s ' +
          'three acts (#151).' },
  { path: '/oauth2/commands/callback', group: 'OAuth 2.0 / OIDC',
    name: 'OpenID Provider Commands callback endpoint',
    specs: ['oidc-provider-commands', 'rfc6750'],
    what: 'Where a relying party POSTs an _async command\'s result or asks ' +
          'for a fresh metadata or audit_tenant, Bearer the callback_token ' +
          'the command carried (#151). 204, or RFC 6750\'s errors.' },
  { path: '/admin-api/claim-providers', group: 'OAuth 2.0 / OIDC',
    name: 'The Claims Providers console page over JSON',
    specs: ['oidc-claims-aggregation'],
    what: 'What GET /admin/claim-providers draws, out of the same call.' },
  { path: '/admin-api/claim-providers/:action', group: 'OAuth 2.0 / OIDC',
    name: 'Change the Claims Provider register',
    specs: ['oidc-claims-aggregation'],
    what: 'add-provider, update-provider, remove-provider and revoke-link: ' +
          'the console\'s four acts.' },
  { path: '/oauth2/device_authorization', group: 'OAuth 2.0 / OIDC',
    name: 'Device Authorization Endpoint',
    specs: ['rfc8628', 'oidc-key-binding'],
    what: 'RFC 8628 section 3.1 (#150): a device with no usable browser ' +
          'asks for a device_code and a user_code, and the person approves ' +
          'on /portal/device. 404 where oauth2.deviceAuthorization is off.' },
  { path: '/oauth2/bc-authorize', group: 'OAuth 2.0 / OIDC',
    name: 'Backchannel Authentication Endpoint (CIBA)',
    specs: ['oidc-ciba', 'fapi-ciba', 'oauth-grant-management'],
    what: 'OpenID Connect CIBA section 7 (#131): a client that cannot show ' +
          'the person a browser asks to authenticate them elsewhere; the ' +
          'person approves on /portal/ciba. Answers the acknowledgement ' +
          '(auth_req_id, expires_in, interval). 404 where oauth2.ciba is ' +
          'off.' },
  { path: '/oauth2/revoke', group: 'OAuth 2.0 / OIDC', name: 'Revocation ' +
      'endpoint',
    specs: ['rfc7009', 'oidc-native-sso'],
    what: 'A Native SSO device secret is revoked too (#130). ' +
          'Revocation that takes effect: introspection ' +
                              'then reports inactive. The client ' +
                              'authenticates (in development only when it ' +
                              'presents a credential), revokes only its ' +
                              'own tokens, and a refresh token takes its ' +
                              'grant with it.' },
  { path: '/oauth2/register', group: 'OAuth 2.0 / OIDC', name: 'Dynamic ' +
      'client registration',
    specs: ['rfc7591', 'rfc9700', 'oidc-registration'],
    what: 'Registers a client and returns its credentials plus a ' +
          'registration access token. The registration IS the application ' +
          'entry under ou=applications — there is no second store — so ' +
          '/admin/applications and an ldapsearch see the same client. In RFC ' +
          '9700 mode it REFUSES metadata the other endpoints would refuse in ' +
          'use: the password grant (section 2.4), any response type naming ' +
          'token and the implicit grant unless id_token or code id_token ' +
          'needs it (2.1.2, which an administrator may waive per realm with ' +
          'oauth2.allowImplicitTokenResponses), and an http redirect URI off ' +
          'the loopback (2.6), each with invalid_client_metadata and the ' +
          'section. Recording a permission the token endpoint will always ' +
          'refuse is the discovery document\'s promise broken in the other ' +
          'direction. PRODUCT MODE CLOSES IT (403) unless ' +
          'oauth2.openRegistration is on — or the registration carries a ' +
          'software statement this realm trusts and ' +
          'oauth2.softwareStatementOpensRegistration is on, in which case ' +
          'registration_endpoint stays advertised; with neither, it leaves ' +
          'both discovery documents and an application is created on /admin ' +
          'or /admin-api. A SOFTWARE STATEMENT (RFC 7591 section 2.3) is ' +
          'verified before any other check of the metadata: issued by this ' +
          'realm (typed software-statement+jwt) or by an application ' +
          'declaring the issuer in oauthSoftwareStatementIssuer; a trusted ' +
          'one\'s claims take precedence and it is echoed unmodified; ' +
          'otherwise invalid_software_statement or ' +
          'unapproved_software_statement. The client_id prefix, the random ' +
          'sizes and ' +
          'client_secret_expires_at are settings ' +
          '(oauth2.registeredClientIdPrefix and its neighbours). While ' +
          'agents.registrationSponsor names a person, the member ' +
          'agent_registration, an extension of this service, registers an ' +
          'AI agent with the client: both or neither, the agent pending and ' +
          'owned by that person.' },
  { path: '/oauth2/register/:client_id', group: 'OAuth 2.0 / OIDC',
    name: 'Registered client management', specs: ['rfc7592', 'rfc6750'],
    what: 'Read, update or delete a registered client, guarded by its ' +
          'registration access token. An update applies a software ' +
          'statement as registration does, and a client admitted by a ' +
          'trusted statement at an otherwise closed endpoint must present a ' +
          'trusted statement from the same issuer with every update. An ' +
          'update names its own client_id and any client_secret it was ' +
          'issued; a token for a client that no longer exists is revoked ' +
          'and answered 401 (section 3, #120).' },

  // --- OID4VCI ---
  { path: '/.well-known/openid-credential-issuer', group: 'VC Issuance ' +
      '(OID4VCI)',
    name: 'Credential Issuer Metadata', specs: ['oid4vci'],
    what: 'The credential configurations on offer, the endpoints, batch and ' +
          'encryption support, and this issuer\'s DID (issuer_did, an ' +
          'extension).' },
  { path: '/.well-known/openid-credential-issuer/*', group: 'VC Issuance ' +
      '(OID4VCI)',
    name: 'Credential Issuer Metadata (issuer with a path)', specs: ['oid4vci'],
    what: 'The same document where the Credential Issuer Identifier carries ' +
          'a path, which is what forces well-known path insertion.' },
  { path: '/.well-known/jwt-vc-issuer', group: 'VC Issuance (OID4VCI)',
    name: 'JWT VC Issuer Metadata', specs: ['sd-jwt-vc'],
    what: 'SD-JWT VC key resolution: the issuer identifier and its jwks_uri, ' +
          'plus issuer_did beside them as an extension.' },
  { path: '/.well-known/jwt-vc-issuer/*', group: 'VC Issuance (OID4VCI)',
    name: 'JWT VC Issuer Metadata (issuer with a path)', specs: ['sd-jwt-vc'],
    what: 'The same document, well-known path inserted before the issuer\'s ' +
          'path.' },
  { path: '/oid4vci/nonce', group: 'VC Issuance (OID4VCI)', name: 'Nonce ' +
      'endpoint',
    specs: ['oid4vci'], what: 'A fresh c_nonce for a proof of possession. ' +
                              'Single use.' },
  { path: '/oid4vci/credential', group: 'VC Issuance (OID4VCI)',
    name: 'Credential ' +
      'endpoint',
    specs: ['oid4vci', 'sd-jwt', 'sd-jwt-vc', 'vcdm', 'di-bbs', 'rdf-c14n',
             'rfc7800', 'rfc7515',
             'rfc6750'],
    what: 'Mints dc+sd-jwt, jwt_vc_json, ldp_vc or mso_mdoc per the ' +
          'configuration asked for, each carrying its status-list ' +
          'reference. Verifies the ' +
          'wallet\'s proof — a jwt proof, with a key attestation in its ' +
          'header where one is sent or required, or the attestation proof ' +
          'type — supports batch issuance, and accepts an encrypted request ' +
          'and/or returns an encrypted response.' },
  { path: '/oid4vci/status-lists/1', group: 'VC Issuance (OID4VCI)',
    name: 'Token Status List',
    specs: ['token-status-list', 'rfc7519', 'rfc8392', 'rfc9052'],
    what: 'This realm\'s Status List Token: application/statuslist+jwt, or ' +
          'application/statuslist+cwt when Accept asks for it (a ' +
          'COSE_Sign1, not CWT-tagged). Two bits per credential; ttl ' +
          'oid4vci.statusListTtlS, exp oid4vci.statusListLifetimeS, signed ' +
          'with the credential key. ?time= answers 501: no historical ' +
          'lists are kept.' },
  { path: '/oid4vci/status-lists/mdoc', group: 'VC Issuance (OID4VCI)',
    name: 'mdoc Token Status List',
    specs: ['token-status-list', 'rfc8392', 'rfc9052', 'oid4vci'],
    what: 'The same bitstring as /oid4vci/status-lists/1, as ' +
          'application/statuslist+cwt signed by this realm\'s mdoc ' +
          'document signer. x5chain is that certificate. Cache-Control ' +
          'is max-age of the list\'s ttl, and Vary is Accept. ?time= ' +
          'answers 501. ?alg= names a post-quantum MSO algorithm (ML-DSA ' +
          'or a COSE composite, #2687): the list signed by that ' +
          'algorithm\'s document signer, for an algorithm one is held for ' +
          'or oid4vci.mdocSigningAlgorithm names, 404 otherwise.' },
  { path: '/oid4vci/mdoc-iaca', group: 'VC Issuance (OID4VCI)',
    name: 'mdoc Issuing Authority CA',
    specs: ['oid4vci'],
    what: 'This realm\'s mdoc Issuing Authority CA, PEM, ' +
          'application/pem-certificate-chain, Cache-Control no-store. ' +
          'Minted on the first call. No private key. The ML-DSA-87 IACA ' +
          'of the post-quantum document signers follows it once one is ' +
          'held or oid4vci.mdocSigningAlgorithm names one (#2687).' },
  { path: '/oid4vci/status-lists', group: 'VC Issuance (OID4VCI)',
    name: 'Status List Aggregation',
    specs: ['token-status-list'],
    what: 'The status_lists this realm publishes (section 9.3): one.' },
  { path: '/oid4vci/status-lists/bitstring/:purpose',
    group: 'VC Issuance (OID4VCI)',
    name: 'Bitstring Status List credential',
    specs: ['bitstring-status-list', 'vcdm', 'rfc7519', 'di-rdfc'],
    what: 'This realm\'s BitstringStatusListCredential for revocation or ' +
          'suspension, as application/vc+jwt: a GZIP bitstring of 131,072 ' +
          'entries, index 0 first, signed with the credential key — or, ' +
          'when Accept asks for JSON-LD or JSON and not the JWT first, the ' +
          'same credential with an eddsa-rdfc-2022 proof by the realm\'s ' +
          'Ed25519 key, issued as its did:key (#197).' },
  { path: '/oid4vci/trusted-list', group: 'VC Issuance (OID4VCI)',
    name: 'Trusted list (List of Trusted Entities)',
    specs: ['etsi-ts-119-602', 'rfc7515'],
    what: 'This realm\'s credential issuer and the service Root its ' +
          'credentials and Token Status List Tokens chain to, as a signed ' +
          'ETSI TS 119 602 list a wallet anchors both by: application/jwt, ' +
          'the signer\'s chain in x5c. Kept and signed again when what it ' +
          'says changes or NextUpdate (oid4vci.trustedListLifetimeH) draws ' +
          'near; 503 with no Root or no certified key.' },
  { path: '/oid4vci/deferred_credential', group: 'VC Issuance (OID4VCI)',
    name: 'Deferred credential endpoint', specs: ['oid4vci', 'rfc6750'],
    what: 'Collects a credential the issuer answered 202 for, against its ' +
          'transaction_id.' },
  { path: '/oid4vci/notification', group: 'VC Issuance (OID4VCI)',
    name: 'Notification ' +
      'endpoint',
    specs: ['oid4vci', 'rfc6750'], what: 'Section 11: the wallet reports ' +
                              'what it did with the credential. Validated ' +
                              'and recorded.' },
  { path: '/oid4vci/credential-offer/:id', group: 'VC Issuance (OID4VCI)',
    name: 'Credential Offer by reference', specs: ['oid4vci'],
    what: 'Serves an offer fetched via credential_offer_uri.' },
  { path: '/bbs/keys/:id', group: 'VC Issuance (OID4VCI)',
    name: 'BBS public key',
    specs: ['di-bbs'],
    what: 'The BLS12-381 key an ldp_vc proof is verified with, as a ' +
          'Multikey. `/bbs/keys/<kid>` is what a plain ldp_vc credential\'s ' +
          'verificationMethod dereferences to, for every live generation of ' +
          'the realm\'s BBS key (current, next, and retired ones within ' +
          'their grace — the key rotates with the realm\'s signing keys, ' +
          '#49); `/bbs/keys/1` is the current one. 404 for any other.' },

  // --- The W3C VC API (#194-#199; a product surface since #598) ---
  // Every one answers 501 until vcApi.enabled is on in the realm, and asks
  // for an access token carrying the scope it names in every mode.
  { path: '/vc-api/issuers', group: 'W3C VC API',
    name: 'The VC API issuers', specs: ['vc-api'],
    what: 'NON-SPEC listing, an implementation manifest\'s list of issuer ' +
          'instances: each issuer this service offers — a securing ' +
          'mechanism and the VC API key it signs with — with its did:key ' +
          'and endpoint. vc-api:issue.',
    effect: OFF_UNTIL_ENABLED },
  { path: '/vc-api/issuers/:issuer/credentials/issue',
    group: 'W3C VC API',
    name: 'Issue a credential (VC API)',
    specs: ['vc-api', 'vcdm', 'di-rdfc', 'di-jcs', 'di-ecdsa-sd',
            'vc-jose-cose', 'bitstring-status-list'],
    what: 'Secures the credential it is handed after checking every MUST ' +
          'of the data model and JSON-LD safe mode: an embedded Data ' +
          'Integrity proof (eddsa-rdfc-2022, eddsa-jcs-2022, ' +
          'ecdsa-rdfc-2019 and ecdsa-jcs-2019 over P-256 and P-384, ' +
          'ecdsa-sd-2023) or a VC-JOSE-COSE envelope (jose-p256, ' +
          'sd-jwt-p256, cose-p256). The credential\'s issuer must be the ' +
          'key\'s did:key; options.credentialStatus allocates an index in ' +
          'the realm\'s Bitstring Status Lists. Signed with the VC API\'s ' +
          'own keys, never the keys that sign this realm\'s tokens; an ' +
          'option it does not understand is refused. vc-api:issue. 201 ' +
          '{ verifiableCredential }.',
    effect: OFF_UNTIL_ENABLED },
  { path: '/vc-api/credentials/verify', group: 'W3C VC API',
    name: 'Verify a credential (VC API)',
    specs: ['vc-api', 'vcdm', 'di-rdfc', 'di-jcs', 'di-ecdsa-sd',
            'vc-jose-cose', 'bitstring-status-list'],
    what: 'The data model, JSON-LD safe mode, every proof of a proof set ' +
          'and chain (verification methods did:key and did:jwk, nothing ' +
          'fetched) or the envelope, and — asked, or named — the ' +
          'credential\'s status in this realm\'s lists. 200 or 400 ' +
          '{ verified, checks, warnings, errors }. vc-api:verify.',
    effect: OFF_UNTIL_ENABLED },
  { path: '/vc-api/presentations/verify',
    group: 'W3C VC API',
    name: 'Verify a presentation (VC API)',
    specs: ['vc-api', 'vcdm', 'di-rdfc', 'di-jcs', 'vc-jose-cose'],
    what: 'The presentation\'s own proof (authentication, the challenge ' +
          'and domain asked for) or envelope (its nonce and aud), and every ' +
          'credential in it as /vc-api/credentials/verify checks one. ' +
          'vc-api:verify.',
    effect: OFF_UNTIL_ENABLED },
  { path: '/vc-api/holders/:holder/presentations/prove',
    group: 'W3C VC API',
    name: 'Prove a presentation (VC API)',
    specs: ['vc-api', 'vcdm', 'di-rdfc', 'di-jcs', 'vc-jose-cose'],
    what: 'Secures a presentation as the VC API key\'s did:key: a Data ' +
          'Integrity proof with the challenge and domain given, or a ' +
          'VC-JOSE-COSE envelope. vc-api:issue.',
    effect: OFF_UNTIL_ENABLED },
  { path: '/vc-api/credentials/derive', group: 'W3C VC API',
    name: 'Derive a selective disclosure (VC API)',
    specs: ['vc-api', 'di-ecdsa-sd'],
    what: 'An ecdsa-sd-2023 derived proof from a base proof, revealing the ' +
          'mandatory statements and options.selectivePointers. ' +
          'vc-api:issue.',
    effect: OFF_UNTIL_ENABLED },
  { path: '/vc-api/credentials/status', group: 'W3C VC API',
    name: 'Change a credential\'s status (VC API)',
    specs: ['vc-api', 'bitstring-status-list'],
    what: 'Revokes, suspends or lifts a suspension of a credential this ' +
          'VC API issued with a status — the act /admin/vc/monitor ' +
          'performs, one of the three that disown a credential. A ' +
          'revocation is final. vc-api:issue.',
    effect: OFF_UNTIL_ENABLED },
  { path: '/vc-api/resolve', group: 'W3C VC API',
    name: 'Resolve a DID', specs: ['did-core', 'vc-api'],
    what: 'DID Core section 7.1\'s resolve or resolveRepresentation ' +
          '(?function=) for did:key, did:jwk and this realm\'s own did:web, ' +
          'answering the resolution result; any other did:web is notFound ' +
          'rather than fetched. vc-api:verify.',
    effect: OFF_UNTIL_ENABLED },
  { path: '/vc-api/dereference', group: 'W3C VC API',
    name: 'Dereference a DID URL', specs: ['did-core', 'vc-api'],
    what: 'DID Core section 7.2: the document, or the verification method a ' +
          'fragment names. vc-api:verify.',
    effect: OFF_UNTIL_ENABLED },

  // --- DIDs ---
  { path: '/.well-known/did.json', group: 'Decentralized Identifiers',
    name: 'DID document (did:web)', specs: ['did-core'],
    what: 'This issuer as a did:web, with the RS256 key as a JsonWebKey2020 ' +
          '(plus the oid4vci.credentialSigningAlgorithm key when that is not ' +
          'RS256) and the BBS key as a Multikey. The DID is derived from the ' +
          'base URL the request arrived on — the Host, or ' +
          'global.publicBaseUrl where it is pinned — so one container works ' +
          'at any address. A trust realm\'s base has a path, and its DID ' +
          'carries it as did:web components ' +
          '(did:web:host%3A8081:realm:acme), which resolve at /did.json ' +
          'below rather than here.' },
  { path: '/did.json', group: 'Decentralized Identifiers',
    name: 'DID document at a did:web path (trust realms)', specs: ['did-core'],
    effect: 'answers 404 when followed in the default realm with no pinned ' +
            'path — open it under /realm/<id>/',
    what: 'The same document, where the did:web method resolves a DID that ' +
          'has a PATH: did:web:host:realm:acme is fetched from ' +
          'https://host/realm/acme/did.json. Answered inside a realm, or ' +
          'under a pinned global.publicBaseUrl with a path; a DID with no ' +
          'path answers 404 naming the well-known location, because a ' +
          'document served where no resolver looks is a document nothing ' +
          'checks.' },
  { path: '/applications/:application/did.json',
    group: 'Decentralized Identifiers',
    name: 'An application\'s DID document', specs: ['did-core'],
    effect: 'answers 404 unless the application is declared for the did ' +
            'family and has a key',
    what: 'The DID document of an application declared for the ' +
          'Decentralized Identifier (DID) family, where the did:web method ' +
          'resolves did:web:<host>[:realm:<id>]:applications:<identifier>: ' +
          'its keys (didPublicKeyJwk) as JsonWebKey2020 methods under ' +
          'authentication and assertionMethod, its services (didService) ' +
          'and alsoKnownAs (didAlsoKnownAs). no-store. A key pair is ' +
          'generated on the application\'s Configuration tab or with ' +
          'POST /admin-api/applications/generate-did-key, which hands the ' +
          'private key out once.' },
  { path: '/users/:rid/did.json',
    group: 'Decentralized Identifiers',
    name: 'A person\'s published DID document', specs: ['did-core'],
    effect: 'answers 410 Gone once the DID is deactivated or the account ' +
            'is disabled, and 404 for an address never published',
    what: 'The DID document of a did:web this realm publishes for a person ' +
          '(#1291), where the did:web method resolves ' +
          'did:web:<host>[:realm:<id>]:users:<rid>, <rid> 128 random bits: ' +
          'the current version\'s keys as JsonWebKey2020 methods under ' +
          'authentication and assertionMethod, or the version DID Core\'s ' +
          'versionId or versionTime asks for, from a history that is never ' +
          'rewritten. application/did+json, no-store. Deactivated — by the ' +
          'person, by an administrator, or while the account is disabled — ' +
          'it answers 410 Gone with { id, deactivated: true }, and a ' +
          'resolver reports deactivated in didDocumentMetadata. Published ' +
          'from the person\'s portal where did.personPublishing is on.' },
  { path: '/.well-known/did-configuration.json', group: 'Decentralized ' +
                                                        'Identifiers',
    name: 'Domain Linkage Credential', specs: ['did-config', 'vcdm', 'rfc7519'],
    what: 'Proves this origin and this DID are the same entity. For did:web ' +
          'it is the only non-circular proof: resolving did:web:host means ' +
          'fetching host.' },

  // --- OID4VP ---
  { path: '/oid4vp/verifier-certificate', group: 'VC Presentation (OID4VP)',
    name: 'The Verifier\'s x509 identity',
    specs: ['oid4vp', 'rfc5280'],
    what: 'JSON: the x509_san_dns and x509_hash Client Identifiers this ' +
          'realm\'s Verifier signs under (OpenID4VP 1.0 section 5.9.3), ' +
          'each with its certificate, the x5c the Request Object carries ' +
          'and the trust anchor a wallet is configured with — what a ' +
          'wallet or a conformance suite needs before it will accept one ' +
          '(#230). Asking certifies the Verifier as a request would. ' +
          'no-store. The x509_san_dns half is null, with the refusal, ' +
          'where no name can be certified (product mode with neither ' +
          'oid4vp.x509DnsName nor global.publicBaseUrl); 409 when neither ' +
          'half can answer.' },
  { path: '/oid4vp/request/:id', group: 'VC Presentation (OID4VP)',
    name: 'Request ' +
      'Object',
    specs: ['oid4vp', 'rfc7519'],
    what: 'The signed Request Object fetched via request_uri.' },
  { path: '/oid4vp/response', group: 'VC Presentation (OID4VP)',
    name: 'Response ' +
      'URI',
    specs: ['oid4vp', 'sd-jwt', 'sd-jwt-vc', 'di-bbs', 'rdf-c14n', 'vcdm',
             'di-jcs', 'siopv2'],
    what: 'Where the wallet POSTs the vp_token — and, for a SIOPv2 request ' +
          '(#129), the self-issued id_token, by direct_post or through the ' +
          'browser by form_post — and where it is really ' +
          'verified: issuer signature (post-quantum included), every ' +
          'Disclosure digest against _sd, the Key Binding JWT including ' +
          'sd_hash — or the VP JWT, or the Data Integrity holder proof — ' +
          'the validity window, the credential\'s status list, and ' +
          'whether the claims asked for arrived. For a transaction started ' +
          'at /authn/wallet it also decides WHOM the presentation signs in, ' +
          'answers once, and sends a same-device wallet back with a ' +
          'response_code; the session itself is set on the browser\'s next ' +
          'request, never on this one, which is the wallet\'s.' },
  // ===== ACME endpoints (acme/) =====
  { path: '/enroll/acme/directory', group: 'ACME', name: 'The ACME directory',
    specs: ['rfc8555', 'acme-profiles', 'rfc9773'],
    what: 'RFC 8555 section 7.1.1: the URLs of every resource, and meta ' +
          'with externalAccountRequired true, the website and the allowed ' +
          'certificate profiles (draft-ietf-acme-profiles). A POST answers ' +
          '405.' },
  { path: '/enroll/acme/new-nonce', group: 'ACME', name: 'A fresh Replay-Nonce',
    specs: ['rfc8555'],
    what: 'Section 7.2: HEAD answers 200 and GET 204, each with a ' +
          'Replay-Nonce that is single-use, expires after ' +
          'acme.nonceLifetimeS, and carries its own MAC so any process of ' +
          'this service can check it.' },
  { path: '/enroll/acme/new-account', group: 'ACME',
    name: 'Create or find an account',
    specs: ['rfc8555', 'rfc7515'],
    effect: 'creates an account and spends an EAB key',
    what: 'Section 7.3: a JWS with jwk; an existing key answers 200 with ' +
          'its account, onlyReturnExisting finds without creating, and a ' +
          'new account REQUIRES an External Account Binding (section ' +
          '7.3.4) whose MAC is verified in every mode and whose key binds ' +
          'the account for life to the entry it was issued for.' },
  { path: '/enroll/acme/account/:id', group: 'ACME', name: 'An account',
    specs: ['rfc8555'],
    what: 'Section 7.3.2 and 7.3.6: POST-as-GET reads it, a payload ' +
          'updates the contact or deactivates it. Signed by that account ' +
          'only.' },
  { path: '/enroll/acme/account/:id/orders', group: 'ACME',
    name: 'An account\'s orders',
    specs: ['rfc8555'],
    what: 'Section 7.1.2.1: the URLs of the account\'s orders that are not ' +
          'invalid, a page at a time with a Link rel next.' },
  { path: '/enroll/acme/new-order', group: 'ACME', name: 'Create an order',
    specs: ['rfc8555', 'rfc8738', 'rfc8823',
            'acme-profiles', 'acme-device-attest', 'rfc9773'],
    what: 'Section 7.4: identifiers of type dns, ip (RFC 8738), email (RFC ' +
          '8823) or permanent-identifier, an optional profile and replaces ' +
          '(RFC 9773). Every identifier the bound entry owns is authorized ' +
          'at once; one it does not own refuses the order ' +
          'rejectedIdentifier.' },
  { path: '/enroll/acme/order/:id', group: 'ACME', name: 'An order',
    specs: ['rfc8555'],
    what: 'POST-as-GET: the order, its authorizations, its finalize URL ' +
          'and, once valid, its certificate URL. The status is derived on ' +
          'read.' },
  { path: '/enroll/acme/order/:id/finalize', group: 'ACME',
    name: 'Finalize an order',
    specs: ['rfc8555', 'rfc5280'],
    effect: 'issues a certificate and writes it onto the entry',
    what: 'Section 7.4: a CSR naming exactly the order\'s identifiers, ' +
          'verified for proof of possession, issued through ' +
          'common/cert_enrollment.ts from the realm\'s ACME Issuing CA and ' +
          'written onto the entry. A second finalize answers ' +
          'orderNotReady.' },
  { path: '/enroll/acme/authz/:id', group: 'ACME', name: 'An authorization',
    specs: ['rfc8555'],
    what: 'Section 7.5: an identifier the entry owns, valid, with one ' +
          'sts-entry-binding-01 challenge; a payload of status deactivated ' +
          'deactivates it (section 7.5.2).' },
  { path: '/enroll/acme/challenge/:id', group: 'ACME', name: 'A challenge',
    specs: ['rfc8555'],
    what: 'Section 7.5.1: the sts-entry-binding-01 challenge, already ' +
          'valid because the identifier was authorized from the directory ' +
          'rather than by fetching anything. Posting {} answers it.' },
  { path: '/enroll/acme/cert/:id', group: 'ACME',
    name: 'Download a certificate',
    specs: ['rfc8555', 'rfc5280'],
    what: 'Section 7.4.2: POST-as-GET by the account that ordered it, ' +
          'answered application/pem-certificate-chain — the certificate, ' +
          'the ACME Issuing CA and the realm Intermediate, never the Root.' },
  { path: '/enroll/acme/revoke-cert', group: 'ACME',
    name: 'Revoke a certificate',
    specs: ['rfc8555', 'rfc5280'],
    effect: 'revokes a certificate',
    what: 'Section 7.6: signed by an account bound to the certificate\'s ' +
          'entry or by the certificate\'s own key, with a subscriber ' +
          'reason code; the serial goes on the ACME Issuing CA\'s CRL.' },
  { path: '/enroll/acme/key-change', group: 'ACME',
    name: 'Roll an account over to a new key',
    specs: ['rfc8555'],
    effect: 'replaces the account key',
    what: 'Section 7.3.5: an inner JWS signed by the new key naming the ' +
          'account and the old key; a key already bound to another account ' +
          'answers 409.' },
  { path: '/enroll/acme/renewal-info/:id', group: 'ACME',
    name: 'Renewal information',
    specs: ['rfc9773'],
    what: 'RFC 9773 section 4: GET with a certificate identifier, answered ' +
          'with a suggested renewal window and Retry-After.' },
  { path: '/admin-api/acme', group: 'ACME',
    name: 'The ACME console page over JSON',
    specs: ['rfc8555'],
    what: 'What GET /admin/acme draws, out of the same view function.' },
  { path: '/admin-api/acme/monitor', group: 'ACME',
    name: 'ACME enrollments over JSON',
    specs: ['rfc8555'],
    what: 'What GET /admin/acme/monitor draws, out of the same view ' +
          'function.' },
  { path: '/admin-api/acme/:action', group: 'ACME',
    name: 'The ACME console actions',
    specs: ['rfc8555'],
    what: 'create-eab (the HMAC key answered once), delete-eab, ' +
          'deactivate-account, revoke-certificate, add-host-name and ' +
          'remove-host-name, through the same functions as the console.' },
  // ===== EST endpoints (est/) =====
  { path: '/.well-known/est/cacerts', group: 'EST', name: 'CA certificates',
    specs: ['rfc7030', 'rfc8951', 'rfc5280'],
    what: 'Unauthenticated (RFC 7030 section 4.1): the EST Issuing CA, this ' +
          'realm\'s Intermediate and the service Root as a certs-only CMS ' +
          'message, base64. 503 in a realm with no hierarchy.' },
  { path: '/.well-known/est/simpleenroll', group: 'EST',
    name: 'Simple enrollment',
    specs: ['rfc7030', 'rfc8951', 'rfc5967', 'rfc7617'],
    effect: 'issues a certificate and writes it onto the entry it names',
    what: 'A base64 application/pkcs10 request, authenticated by HTTP Basic ' +
          '(a person\'s password or an application\'s client secret) or a ' +
          'TLS client certificate this realm issued, answered with the ' +
          'certificate for est.defaultProfile. A person may enroll only for ' +
          'themselves; an Admin Write holder for anybody in the realm.' },
  { path: '/.well-known/est/simplereenroll', group: 'EST',
    name: 'Simple re-enrollment',
    specs: ['rfc7030', 'rfc8951', 'rfc5967'],
    effect: 'issues a certificate and supersedes the one it renews',
    what: 'Renews a certificate whose subject and subjectAltName the request ' +
          'repeats (section 4.2.2): the TLS client certificate presented, or ' +
          'with Basic the matching EST certificate on the entry. The renewed ' +
          'one goes on the EST CRL as superseded.' },
  { path: '/.well-known/est/serverkeygen', group: 'EST',
    name: 'Server-side key generation',
    specs: ['rfc7030', 'rfc8951'],
    effect: 'generates a key pair, issues a certificate, keeps a sealed copy ' +
            'of the key on the entry',
    what: 'The request is a template (section 4.4); the key pair is ' +
          'generated here in the template\'s algorithm and returned once as ' +
          'multipart/mixed: the PKCS#8 private key and a certs-only ' +
          'certificate. An encrypted private key is not offered (501).' },
  { path: '/.well-known/est/csrattrs', group: 'EST', name: 'CSR attributes',
    specs: ['rfc7030', 'rfc8951'],
    what: 'Unauthenticated (section 4.5): the signature algorithms a request ' +
          'may be signed with, the extensionRequest attribute, the ' +
          'profile\'s extended key usages and, where it needs one, the kind ' +
          'of subjectAltName it expects.' },
  { path: '/.well-known/est/fullcmc', group: 'EST', name: 'Full CMC',
    specs: ['rfc7030'],
    what: 'Registered so that a client asking gets 501 Not Implemented ' +
          'rather than a 404: Full CMC (section 4.3) is optional and not ' +
          'implemented here.' },
  { path: '/.well-known/est/:label/cacerts', group: 'EST',
    name: 'CA certificates (labelled)', specs: ['rfc7030', 'rfc8951'],
    what: 'The same as /cacerts. The label is a certificate profile id; an ' +
          'unknown one is 404 and a refused or disallowed one 403. A label ' +
          'that names a trust realm enters that realm instead (#251), ' +
          'before this route is matched: /.well-known/est/<realm>/cacerts, ' +
          'and /.well-known/est/<realm>/<profile>/cacerts inside it.' },
  { path: '/.well-known/est/:label/simpleenroll', group: 'EST',
    name: 'Simple enrollment (labelled)',
    specs: ['rfc7030', 'rfc8951', 'rfc5967'],
    effect: 'issues a certificate and writes it onto the entry it names',
    what: 'Simple enrollment for the profile the label names, which must be ' +
          'one of the nine est.allowedProfiles permits.' },
  { path: '/.well-known/est/:label/simplereenroll', group: 'EST',
    name: 'Simple re-enrollment (labelled)',
    specs: ['rfc7030', 'rfc8951', 'rfc5967'],
    effect: 'issues a certificate and supersedes the one it renews',
    what: 'Re-enrollment into the labelled profile; unlabelled, a renewal ' +
          'keeps the profile the renewed certificate was issued for.' },
  { path: '/.well-known/est/:label/serverkeygen', group: 'EST',
    name: 'Server-side key generation (labelled)',
    specs: ['rfc7030', 'rfc8951'],
    effect: 'generates a key pair, issues a certificate, keeps a sealed copy ' +
            'of the key on the entry',
    what: 'Server-side key generation for the labelled profile. An ML-KEM ' +
          'template is certified for key-encipherment only.' },
  { path: '/.well-known/est/:label/csrattrs', group: 'EST',
    name: 'CSR attributes (labelled)', specs: ['rfc7030', 'rfc8951'],
    what: 'What a request for the labelled profile should carry: its ' +
          'extended key usages and the subjectAltName kind it needs.' },
  { path: '/.well-known/est/:label/fullcmc', group: 'EST',
    name: 'Full CMC (labelled)', specs: ['rfc7030'],
    what: 'Answers 501 under a label as it does without one.' },
  { path: '/.well-known/est/nonce', group: 'EST',
    name: 'Attestation freshness nonce',
    specs: ['lamps-attestation-freshness', 'lamps-csr-attestation',
            'rfc7030', 'rfc7617'],
    effect: 'holds a nonce for the caller until it is spent or expires',
    what: 'GET, or POST application/est-attestation-freshness+json ' +
          '{ len?, reqTypeInfo? } (#257): authenticated as an enrollment, ' +
          'answered { nonce, expiry } and a sts_est_nonce cookie. The TPM ' +
          'key attestation in the caller\'s next device simpleenroll must ' +
          'carry the nonce as its extraData, sent with that cookie; product ' +
          'refuses one that does not (STS-DEVICE-0050).' },
  { path: '/.well-known/est/:label/nonce', group: 'EST',
    name: 'Attestation freshness nonce (labelled)',
    specs: ['lamps-attestation-freshness', 'rfc7030'],
    effect: 'holds a nonce for the caller until it is spent or expires',
    what: 'The same under a label. A label naming a profile other than ' +
          'device answers an empty nonce: nothing it issues reads an ' +
          'attestation, so no freshness proof is needed.' },
  { path: '/admin-api/est', group: 'EST', name: 'The EST console page over ' +
                                                'JSON',
    specs: ['rfc7030'],
    what: 'What GET /admin/est draws, out of the same view function.' },
  { path: '/admin-api/est/monitor', group: 'EST',
    name: 'EST enrollments over JSON', specs: ['rfc7030'],
    what: 'What GET /admin/est/monitor draws, out of the same view function.' },
  { path: '/admin-api/est/:action', group: 'EST',
    name: 'Issue with a server key, revoke, or change host names',
    specs: ['rfc7030', 'rfc5280'],
    what: 'The four controls on /admin/est as one action resource: ' +
          'issue-server-key (the private key returned once), ' +
          'revoke-certificate, add-host-name and remove-host-name.' },
  // ===== SCEP endpoints (scep/) =====
  // ===== OPENID FEDERATION 1.1 (#132, #133, 2026-09-23) =====
  { path: '/.well-known/openid-federation', group: 'OpenID Federation',
    name: 'The Entity Configuration',
    specs: ['openid-federation', 'openid-federation-connect', 'oid4vp',
            'siopv2'],
    what: 'This realm\'s Entity Configuration (section 9): an ' +
          'entity-statement+jwt signed with its Federation Entity Key, ' +
          'naming its keys, its federation_entity, openid_provider, ' +
          'oauth_authorization_server and openid_credential_verifier ' +
          'metadata, its authority_hints (none for a Trust Anchor), the ' +
          'Trust Marks it carries, and — as a Trust Anchor — ' +
          'trust_mark_issuers and trust_mark_owners. no-store.' },
  { path: '/oidfed/fetch', group: 'OpenID Federation',
    name: 'Fetch a Subordinate Statement', specs: ['openid-federation'],
    what: 'GET ?sub= (8.1): the statement this realm makes about one of ' +
          'its subordinates — its keys, metadata, metadata_policy and ' +
          'constraints. not_found for an entity it does not vouch for.' },
  { path: '/oidfed/list', group: 'OpenID Federation',
    name: 'Subordinate Listing', specs: ['openid-federation'],
    what: 'GET (8.2): the Immediate Subordinates, filtered by entity_type, ' +
          'trust_marked, trust_mark_type and intermediate.' },
  { path: '/oidfed/resolve', group: 'OpenID Federation',
    name: 'Resolve an entity', specs: ['openid-federation'],
    what: 'GET ?sub=&trust_anchor= (8.3): a resolve-response+jwt carrying ' +
          'the subject\'s resolved metadata, its Trust Chain and its ' +
          'verified Trust Marks — for this service\'s own realms and for ' +
          'what an administrator has resolved, never by a walk an ' +
          'unauthenticated caller starts (18.1).' },
  { path: '/oidfed/trust-mark', group: 'OpenID Federation',
    name: 'The Trust Mark endpoint', specs: ['openid-federation'],
    what: 'GET ?trust_mark_type=&sub= (8.6): a still-valid Trust Mark this ' +
          'realm issued to the entity, as application/trust-mark+jwt.' },
  { path: '/oidfed/extended-list', group: 'OpenID Federation',
    name: 'Extended Subordinate Listing',
    specs: ['openid-federation-extended-listing'],
    what: 'GET (#135): the Immediate Subordinates paged — from and limit, ' +
          'with an opaque next — filtered by every list parameter and by ' +
          'updated_after and updated_before, each entry its id and, asked ' +
          'for, its registered and updated times, its signed ' +
          'subordinate_statement, its Trust Marks and any claim of that ' +
          'statement. JSON.' },
  { path: '/oidfed/collection', group: 'OpenID Federation',
    name: 'Entity Collection', specs: ['openid-federation-entity-collection'],
    what: 'GET or POST (#136): every entity beneath this realm whose Trust ' +
          'Chain to it validates — entity_types, ui_infos and verified ' +
          'trust_marks — filtered by entity_type, trust_mark_type and query, ' +
          'paged, with last_updated. Answered from the last crawl; nothing ' +
          'an anonymous request asks for fetches anything.' },
  { path: '/oidfed/subordinate-events', group: 'OpenID Federation',
    name: 'Subordinate Events', specs: ['openid-federation-subordinate-events'],
    what: 'GET ?sub= (#137): a signed entity-events-statement+jwt of ' +
          'everything this realm recorded about a subordinate it has or ' +
          'had — registration, key, metadata, policy and constraint ' +
          'updates, suspensions, reinstatements, Trust Marks and its ' +
          'revocation. not_found for an entity that never was one.' },
  { path: '/oidfed/trust-mark-status', group: 'OpenID Federation',
    name: 'Trust Mark Status', specs: ['openid-federation'],
    what: 'POST trust_mark= (8.4): a signed ' +
          'trust-mark-status-response+jwt saying active, expired or revoked; ' +
          '404 for a mark this realm did not issue.' },
  { path: '/oidfed/trust-mark-list', group: 'OpenID Federation',
    name: 'Trust Marked Entities Listing', specs: ['openid-federation'],
    what: 'GET ?trust_mark_type=[&sub=] (8.5): the entities holding a ' +
          'still-valid mark of the type from this realm.' },
  { path: '/oidfed/historical-keys', group: 'OpenID Federation',
    name: 'Federation Historical Keys', specs: ['openid-federation'],
    what: 'GET (8.7): a signed jwk-set+jwt of every Federation Entity Key ' +
          'this realm has retired or revoked, with iat, exp and revoked.' },
  { path: '/oidfed/register', group: 'OpenID Federation',
    name: 'Explicit Registration', specs: ['openid-federation-connect'],
    what: 'POST (Connect 1.1, 12.2, #134): a relying party\'s Entity ' +
          'Configuration naming this OP as aud ' +
          '(application/entity-statement+jwt), or a Trust Chain beginning ' +
          'with it (application/trust-chain+json). The chain is validated ' +
          'to one of the realm\'s Trust Anchors, the resolved ' +
          'openid_relying_party metadata held to every RFC 7591 check, and ' +
          'the client registered until the chain expires; the answer is a ' +
          'signed explicit-registration-response+jwt. 404 where ' +
          'oidfed.clientRegistrationTypes leaves it out.' },
  { path: '/admin-api/oidfed', group: 'OpenID Federation',
    name: 'The OpenID Federation console page over JSON',
    specs: ['openid-federation'],
    what: 'What GET /admin/oidfed draws, out of the same view function.' },
  { path: '/admin-api/oidfed/:action', group: 'OpenID Federation',
    name: 'Subordinates, anchors, Trust Marks, resolution and keys',
    specs: ['openid-federation'],
    what: 'The controls on /admin/oidfed as one action resource: ' +
          'add-subordinate, remove-subordinate, suspend-subordinate, ' +
          'reinstate-subordinate, crawl-collection, add-trust-anchor, ' +
          'remove-trust-anchor, add-mark-type, remove-mark-type, ' +
          'set-mark-policy, remove-mark-policy, issue-trust-mark, ' +
          'revoke-trust-mark, add-held-mark, remove-held-mark, resolve, ' +
          'rotate-key and revoke-key.' },
  { path: '/enroll/scep', group: 'SCEP', name: 'The SCEP server',
    specs: ['rfc8894'],
    effect: 'PKIOperation issues a certificate and writes it onto the entry ' +
            'the challenge names',
    what: 'GET and POST, ?operation=GetCACaps | GetCACert | GetNextCACert | ' +
          'PKIOperation. A pkiMessage is a CMS SignedData signed by the ' +
          'requester and encrypted to the RA; the reply is a CertRep signed ' +
          'by the RA. Refusals after the message is read are CertRep FAILURE ' +
          'with a failInfo; not refused over plain HTTP in either mode, ' +
          'because the security is the CMS envelope (RFC 8894 section 2.1) ' +
          '— and served on the plain-HTTP listener (`pki.httpPort`) as well ' +
          'as the main port, since sscep and most device firmware speak no ' +
          'TLS (#210). A POST is application/x-pki-message, or ' +
          'application/octet-stream as micromdm\'s client sends it (#211).' },
  { path: '/enroll/scep/pkiclient.exe', group: 'SCEP',
    name: 'The SCEP server (CGI name)', specs: ['rfc8894'],
    effect: 'as /enroll/scep',
    what: 'The same server under the pkiclient.exe name older clients ' +
          'append to every SCEP URL.' },
  { path: '/enroll/scep/:profile/pkiclient.exe', group: 'SCEP',
    name: 'The SCEP server for one profile (CGI name)', specs: ['rfc8894'],
    effect: 'as /enroll/scep',
    what: 'The profile URL below under the pkiclient.exe name.' },
  { path: '/enroll/scep/:profile', group: 'SCEP',
    name: 'The SCEP server for one profile', specs: ['rfc8894'],
    effect: 'as /enroll/scep',
    what: 'The same server with a certificate profile named in the path; a ' +
          'PKIOperation whose challenge (or renewed certificate) is for ' +
          'another profile is refused badRequest.' },
  { path: '/admin-api/scep', group: 'SCEP',
    name: 'The SCEP console page over JSON', specs: ['rfc8894'],
    what: 'What GET /admin/scep draws, out of the same view function.' },
  { path: '/admin-api/scep/monitor', group: 'SCEP',
    name: 'SCEP enrollments over JSON', specs: ['rfc8894'],
    what: 'What GET /admin/scep/monitor draws, out of the same view ' +
          'function.' },
  { path: '/admin-api/scep/:action', group: 'SCEP',
    name: 'Challenges, the RA certificate, revocation and host names',
    specs: ['rfc8894'],
    what: 'The controls on /admin/scep as one action resource: ' +
          'create-challenge (the challenge in the reply once), ' +
          'delete-challenge, reissue-ra, revoke-certificate, add-host-name ' +
          'and remove-host-name.' },
];

const SPEC_BY_ID: Record<string, Spec> = {};
SPECS.forEach(function (s) {
  SPEC_BY_ID[s.id] = s;
});

// ---------------------------------------------------------------------------
// THE THIRTEEN PROTOCOL FAMILIES, AND WHY THIS LIST EXISTS AT ALL ON A PAGE
// WHOSE WHOLE DESIGN IS THAT IT DERIVES EVERYTHING.
//
// The tables below are the truth and they are unreadable as an ANSWER to the
// first question anybody brings here: what does this thing speak? Four hundred
// endpoint rows in fifteen groups, ordered by what the express router happened
// to be handed, do not add up to "Kerberos, and here is where it is" — and
// three of the families cannot be derived at all, because a family is only on
// the router if it is HTTP:
//
//   * SAML 2.0 and SAML 1.1 register NO ROUTE. The assertions are built by
//     saml/saml2.ts and saml/saml11.ts and travel inside somebody else's
//     envelope — a WS-Trust RSTR, a WS-Federation wresult — so a page built by
//     walking the router lists neither, and a reader would conclude this
//     service has no SAML in it.
//   * Kerberos, LDAP and SPIFFE each have their real surface on a RAW
//     SOCKET (port 88, 389 and 636, and four gRPC listeners),
//     which the walk cannot see either. What it sees are the explanatory HTTP
//     views beside them.
//
// So this list is hand-written, and the three drift checks below are what keep
// a hand-written list on a derived page honest: a `groups` entry naming a group
// with no rows is reported, a `specs` entry naming a specification that does
// not exist is reported, and a group of rows that NO protocol claims is
// reported — which is the direction that catches the seventeenth family being
// added without a row here. `NON_PROTOCOL_GROUPS` is the whole of the excuse
// list, and it is four entries long on purpose.
//
// `sockets` is the sentence the table cannot say for itself: where the protocol
// actually lives when it does not live on the router.
// ---------------------------------------------------------------------------
/**
 * The protocol families this service advertises, each a card naming its
 * endpoint groups, specifications and, where it has one, the socket it lives
 * on.
 */
const PROTOCOLS: Protocol[] = [
  { name: 'OAuth2 / OIDC', groups: ['OAuth 2.0 / OIDC'],
    specs: ['rfc6749', 'oidc', 'rfc8414', 'rfc9700', 'oauth21',
            'oauth-attestation', 'oidc-session', 'oidc-ida-claims', 'oidc-ida', 'oidc-native-sso',
            'oidc-ciba', 'fapi-ciba', 'oauth-grant-management',
            'oidc-claims-aggregation', 'oidc-enterprise', 'oidc-ephemeral',
            'oidc-provider-commands'],
    what: 'An authorization server and OpenID Provider: all five grants, ' +
          'PKCE, DPoP, introspection, revocation, dynamic registration, ' +
          'UserInfo and RP-initiated logout, with as many named ' +
          'authorization servers as have been asked for. RFC 9700 mode ' +
          'turns the BCP\'s refusals on, and OAuth 2.1 mode ' +
          '(draft-ietf-oauth-v2-1-16) turns those on and adds its own.' },
  { name: 'Model Context Protocol (MCP) authorization',
    groups: ['OAuth 2.0 / OIDC'],
    specs: ['mcp-authorization', 'mcp-enterprise-managed-authorization',
            'mcp-oauth-client-credentials', 'client-id-metadata', 'rfc9728',
            'rfc8707', 'id-jag'],
    what: 'THE IDENTITY PROVIDER AND AUTHORIZATION SERVER FOR MCP. It signs ' +
          'the person in, asks for their consent, and issues the access ' +
          'token an MCP client presents to an MCP server, addressed to ' +
          'that server alone. It is also the enterprise identity provider ' +
          'of the Enterprise-Managed Authorization extension. It is not an ' +
          'MCP client or server: the MCP messages pass between those two, ' +
          'or through a gateway, and never through here.' },
  { name: 'User portal', groups: ['User portal', 'Account API'],
    specs: [],
    // **THE ONE CARD ON THIS PAGE THAT IMPLEMENTS NO SPECIFICATION, AND IT
    // SAYS SO IN A FIELD RATHER THAN BY HAVING AN EMPTY LIST.** Every other
    // card names what it implements, and a test asserts that — correctly,
    // because a protocol family with no specification behind it is either
    // undocumented or invented. This is neither: it is an application, not a
    // protocol, and the marker is what lets the rule stay strict for
    // everything it was written for.
    notAProtocol: true,
    what: 'NOT A PROTOCOL, and it has a card because this page reports an ' +
          'endpoint group no card claims — which is the rule that keeps a ' +
          'new family from arriving unannounced, and it is worth paying here ' +
          'rather than making the rule conditional. THE FIRST SURFACE IN ' +
          'THIS SERVICE THAT BELONGS TO THE PERSON LOOKING AT IT: every ' +
          'other browser page here is for somebody else — the sign-in screen ' +
          'is a step in another protocol\'s flow, the consent screen asks ' +
          'one question and leaves, /admin is for an operator and is gated ' +
          'on three roles. This is where a person sees what this identity ' +
          'provider knows about them and changes how they authenticate: ' +
          'their password, and their security keys and whether each is a ' +
          'primary credential or a second factor. It is a SEPARATE ' +
          'APPLICATION from the admin console and shares nothing with it but ' +
          'the sign-on session at this service\'s authorization server: ' +
          'each is a public OAuth client (sts-user-portal here) holding its ' +
          'own DPoP-bound token in memory. /portal/activate is its ' +
          'unauthenticated half, where ' +
          'somebody provisioned through /admin-api or SCIM spends a ' +
          'single-use, time-limited activation link to set up a credential — ' +
          'hashed at rest like a password, rate limited, spent when the ' +
          'setup finishes rather than when the link is opened, and never ' +
          'signing anybody in. SINCE #568 IT IS A STATIC APPLICATION over ' +
          '/account-api, the Account API group below: an operation per page ' +
          'and per form, the person always the token\'s subject, described ' +
          'by its own OpenAPI document.' },
  { name: 'OpenPGP', groups: ['OpenPGP'],
    specs: ['rfc9580', 'rfc9980', 'rfc3156', 'rfc8551', 'rfc5083',
            'rfc5084', 'wkd', 'rfc4880', 'rfc9629', 'rfc9935'],
    what: 'A person\'s OpenPGP key (#1955), registered on the portal or by ' +
          'an administrator on a proof of possession — the person signs a ' +
          'challenge with gpg --clearsign, on a YubiKey\'s OpenPGP card ' +
          'the card signs — and held on their entry; published, if they ' +
          'choose and the realm turned it on, in the Web Key Directory; ' +
          'and the key their mail is encrypted to (PGP/MIME), or their ' +
          'S/MIME certificate is (S/MIME), as they chose. A realm can ' +
          'require encryption for chosen messages (mail.encryptionRequired), ' +
          'which are then never sent in the clear. Nothing is recorded as ' +
          'hardware-bound: the server cannot see a card. There is no ' +
          'sign-in with OpenPGP.' },
  { name: 'Reporting', groups: ['Reporting'],
    specs: [],
    notAProtocol: true,
    what: 'NOT A PROTOCOL. The reports application (#956): a static page ' +
          'at /report over /report-api, the public client sts-report, and ' +
          'a catalog of this realm\'s own records. It signs in in the ' +
          'browser, holds a DPoP-bound token, and never takes a SQL ' +
          'string. A saved definition belongs to its owner; a share with ' +
          'a directory group grants running and reading, not editing.' },
  { name: 'GNAP', groups: ['GNAP'],
    specs: ['rfc9635', 'rfc9767', 'rfc9421', 'rfc9530'],
    what: 'An authorization server for the Grant Negotiation and ' +
          'Authorization Protocol (RFC 9635) and the resource server ' +
          'connections of RFC 9767, per trust realm. Where OAuth 2.0 starts ' +
          'from a client_id and a redirect, GNAP starts from a KEY: every ' +
          'request a client instance makes is proofed with it, and the grant ' +
          'is a negotiation that can continue, be modified, and be revoked. ' +
          'Access tokens come in the five formats RFC 9767 registers — ' +
          'signed and encrypted JWTs, macaroons, biscuits and ZCAP-LD ' +
          'capabilities — and every GNAP client is an application entry in ' +
          'the registry, with its shared keys sealed at rest.\n\n**A GRANT ' +
          'IS A SESSION FOR SHARED SIGNALS PURPOSES**: revoking one, or a ' +
          'token under it, sends a CAEP session-revoked, and a stream owned ' +
          'by a GNAP web application hears only about people who approved a ' +
          'grant to it.',
    sockets: 'It makes an OUTBOUND request when a client instance asks for ' +
             'the push finish method: the interaction reference is POSTed to ' +
             'a finish URI registered on the client\'s application entry. ' +
             'gnap.pushFinish turns it off, gnap.pushAllowedHosts narrows ' +
             'it, and plain http is refused unless gnap.pushAllowHttp is ' +
             'set (and in product mode is allowed to loopback only). The ' +
             'client\'s certificate is verified — against node\'s store and ' +
             'gnap.pushCaFile — and gnap.pushSkipTlsVerification turns that ' +
             'off in development mode only (#171).' },
  { name: 'XACML', groups: ['XACML'],
    specs: ['xacml30', 'xacmljson', 'alfa'],
    what: 'A Policy Decision Point, a policy repository that IS ' +
          'ou=policies in the embedded directory, a Policy Information ' +
          'Point that reads attributes off the subject\'s own entry, and an ' +
          'embedded Policy Enforcement Point. THE ONLY FAMILY HERE THAT ' +
          'ANSWERS A QUESTION ABOUT SOMEBODY ELSE\'S BOUNDARY: every other ' +
          'protocol on this service authenticates or provisions somebody, ' +
          'and this one is handed a subject that has already been ' +
          'authenticated elsewhere and asked whether they may. Held to the ' +
          'OASIS conformance suite rather than to a test written here.' },
  { name: 'AuthZEN', groups: ['AuthZEN'],
    specs: ['authzen10', 'authzen-arap', 'authzen-arap-callback',
            'authzen-arap-catalog', 'authzen-arap-actor',
            'authzen-arap-bulk'],
    what: 'The AuthZEN Authorization API over the XACML engine: a Policy ' +
          'Enforcement Point asks one question per access and is told true ' +
          'or false, decided against the realm\'s root policy. An ADAPTER: ' +
          'the request is mapped onto an XACML request through a per-realm ' +
          'attribute catalogue and the one request builder, and the answer ' +
          'is mapped back fail-closed. The XACML endpoints and the remote ' +
          'PEP container are untouched by it.' },
  { name: 'UMA 2.0', groups: ['UMA 2.0'],
    specs: ['uma2-grant', 'uma2-fedauthz'],
    what: 'User-Managed Access 2.0, a GRANT and not a decision engine: a ' +
          'resource server registers the resources it holds for a ' +
          'resource owner through the protection API and asks a ' +
          'permission ticket when a client arrives; the client presents ' +
          'the ticket at the token endpoint; and each permission — one ' +
          'resource, one scope — is issued only when the realm\'s ' +
          'uma-authorization policy, the OWNER\'S OWN XACML DOCUMENT ' +
          '(authored by a form on the portal), the resource server\'s ' +
          'fine-grained policy where it enforces one, and the issuance ' +
          'gate all say Permit. The one thing UMA adds that nothing else ' +
          'here has is a policy a person writes; absence of one is never ' +
          'consent. Off until a realm turns it on (uma.enabled).' },
  { name: 'Federation', groups: ['Federation'],
    specs: ['saml2-profiles', 'saml11-profiles', 'ws-federation', 'oidc',
            'rfc6749'],
    what: 'BOTH ENDS OF A FEDERATION RELATIONSHIP, in five protocols: SAML ' +
          '2.0, SAML 1.1, WS-Federation 1.2, OpenID Connect and OAuth 2.0. ' +
          'As a SERVICE PROVIDER it consumes what a foreign identity ' +
          'provider issued, verifies it against a configured key, maps the ' +
          'attributes onto a directory entry and starts a session — the same ' +
          'session every other protocol here reads, which is what lets a ' +
          'federated identity satisfy an OAuth 2.0 authorization request or ' +
          'a SAML AuthnRequest without either of those knowing federation ' +
          'exists. As an IDENTITY PROVIDER it marks a partner as a ' +
          'federation partner rather than a test client and decides which ' +
          'attributes are released to it.\n\n**IT IS THE ONE FEATURE HERE ' +
          'THAT REFUSES BY DEFAULT AND HAS TO BE CONFIGURED BEFORE IT WILL ' +
          'DO ANYTHING**, and that is not an omission to fix: "accept any ' +
          'assertion" would not be a permissive form of federation, it would ' +
          'be an authentication bypass for every protocol in this process. A ' +
          'relationship is created disabled, at /admin/federation or POST ' +
          '/admin-api/federation/create.\n\n**A PARTNER\'S SIGN-OUT ENDS ' +
          'THE SESSION IT STARTED (#167)**: a SAML 2.0 LogoutRequest, an ' +
          'OpenID Connect Back-Channel or Front-Channel logout and a ' +
          'WS-Federation cleanup (confirmed by the person) are verified as ' +
          'a sign-in is and end only the session they name; a sign-out here ' +
          'offers the partner its own; and the partner\'s ' +
          'SessionNotOnOrAfter bounds the session. SAML 1.1 and OAuth 2.0 ' +
          'define no sign-out.\n\n**A PARTNER MAY ENCRYPT (#168)**: every ' +
          'SAML 2.0, WS-Federation and OpenID Connect relationship holds an ' +
          'encryption key of its own under the realm\'s Intermediate, ' +
          'published in its metadata or at /federation/jwks/{id}, rotated ' +
          'with a grace period; product mode requires the partner to use ' +
          'it.' },
  { name: 'OpenID Federation', groups: ['OpenID Federation'],
    specs: ['openid-federation', 'openid-federation-connect',
            'openid-federation-extended-listing',
            'openid-federation-entity-collection',
            'openid-federation-subordinate-events'],
    what: 'Trust between entities that were never configured with each ' +
          'other, through a chain of signed statements ending at a Trust ' +
          'Anchor: every realm is a federation entity — a Trust Anchor, an ' +
          'Intermediate or a Leaf — with an Entity Configuration, keys of ' +
          'its own, subordinates it vouches for and Trust Anchors it ' +
          'trusts, metadata policy and constraints, Trust Marks it issues ' +
          'and carries, and the federation endpoints — with the three ' +
          'extensions: the Extended Subordinate Listing, the Entity ' +
          'Collection and each subordinate\'s event history. By default the ' +
          'default realm vouches for every other, so one service is a whole ' +
          'federation.' },
  { name: 'Shared Signals', groups: ['Shared Signals'],
    specs: ['ssf', 'rfc8417', 'rfc9493', 'rfc8935', 'rfc8936'],
    what: 'A Shared Signals TRANSMITTER (OpenID SSF 1.0, final September ' +
          '2025), and the one protocol family here that talks back. Every ' +
          'other family answers a request; this one agrees a STREAM with a ' +
          'receiver and then delivers a Security Event Token at the moment ' +
          'something happens.\n\n**IT IS THE PIPE AND NOT THE ' +
          'VOCABULARY**, which is the thing to know before looking for an ' +
          'event about a session. SSF defines how two parties agree a ' +
          'stream, who the events are about (RFC 9493 subject identifiers, ' +
          'all eight formats plus the complex subject), what they travel in ' +
          '(RFC 8417 Security Event Tokens) and how they get there (RFC ' +
          '8935 push, RFC 8936 poll) — and exactly TWO events of its own, ' +
          'both about the pipe: verification and stream updated. The ' +
          'vocabularies are CAEP (what happened to a session) and RISC ' +
          '(what happened to an account), and neither is implemented here ' +
          'yet.\n\n**NOTHING GENERATES AN EVENT ON ITS OWN.** Every SET ' +
          'this service transmits was asked for — at the verification ' +
          'endpoint, on /admin/ssf or through the management API — and that ' +
          'is honest rather than unfinished: SSF defines no event about a ' +
          'session, so a transmitter that invented one would be inventing a ' +
          'vocabulary.',
    sockets: 'It is also the only protocol family here that makes an ' +
             'OUTBOUND request. Push delivery POSTs to a URL the RECEIVER ' +
             'chose, which is a weaker position than federation\'s ' +
             'back-channel and ssf/ssf_http.ts argues rather than cites: ' +
             'RFC 8935 push IS the receiver telling the transmitter where ' +
             'to post. ssf.pushDelivery turns it off entirely, and poll ' +
             'delivery dials nothing at all.' },
  { name: 'SAML 2.0', groups: ['SAML 2.0'],
    specs: ['saml2', 'saml2-bindings', 'saml2-profiles', 'saml2-metadata',
            'xmldsig'],
    what: 'A full identity provider since 2026-08-24: the Web Browser SSO ' +
          'profile over all four bindings — HTTP Redirect, HTTP POST and ' +
          'HTTP POST SimpleSign for the AuthnRequest, and HTTP POST, HTTP ' +
          'Redirect, HTTP POST SimpleSign or HTTP Artifact for the ' +
          'Response, with a SOAP artifact resolution service behind the ' +
          'last — plus Single Logout and SIGNED METADATA PER SERVICE ' +
          'PROVIDER, minted for any entityID asked for. **This card used to ' +
          'say NO ROUTE OF ITS OWN**, and it was true for years: the ' +
          'assertions were built by saml/saml2.ts and travelled inside ' +
          'somebody else\'s envelope. They still do — a WS-Trust RSTR and a ' +
          'WS-Federation wresult carry the same builder\'s output — and now ' +
          'there is a browser profile of their own beside it.',
    sockets: 'Also carried in a WS-Trust RSTR and in a WS-Federation ' +
             'wresult, which is where every SAML 2.0 assertion here went ' +
             'before this profile existed.' },
  { name: 'SAML 1.1', groups: ['SAML 1.1'],
    specs: ['saml11', 'saml11-bindings', 'saml11-profiles', 'xmldsig'],
    what: 'The same again in the older grammar (saml/saml11.ts), because a ' +
          'WS-Federation relying party is as likely to want SAML 1.1 as 2.0 ' +
          'and an implementation that only ever tested the newer one has ' +
          'tested half of what it claims. **This card used to say it had no ' +
          'groups**, and it was true: the assertions travelled only inside ' +
          'somebody else\'s envelope. Since 2026-08-24 /saml11 is a ' +
          'browser-facing identity provider of its own — BOTH browser ' +
          'profiles, the SOAP responder behind the artifact one, and an ' +
          'attribute authority answering AttributeQuery and ' +
          'AuthenticationQuery. It is a SEPARATE implementation from the ' +
          'SAML 2.0 profile rather than a mode of it, because SAML 1.1 has ' +
          'no request message, no Single Logout, and a different spelling ' +
          'for almost every element the two have in common.',
    sockets: 'Also carried in a WS-Federation wresult and in a WS-Trust ' +
             'RSTR, which is where every SAML 1.1 assertion here went before ' +
             'this profile existed.' },
  { name: 'WS-Federation', groups: ['WS-Federation'],
    specs: ['ws-federation', 'saml11', 'saml2'],
    what: 'The 1.2 Web (Passive) Requestor Profile: /wsfed ' +
          'dispatching on wa, the sign-in screen, signed federation ' +
          'metadata at the AD FS path, and wsignout1.0.' },
  { name: 'WS-Trust', groups: ['WS-Trust'],
    specs: ['ws-trust', 'wss-username', 'wss-kerberos', 'xmldsig',
            'ws-mex'],
    what: 'RST / RSTR over SOAP at /sts, in all four versions (1.0 through ' +
          '1.4), issuing either SAML dialect with the assertion signed and ' +
          'optionally encrypted to the requestor\'s certificate, a JWT, ' +
          'or a Kerberos ticket, described by a WSDL with a port type per ' +
          'version and published over WS-MetadataExchange.' },
  { name: 'Kerberos', groups: ['Kerberos'],
    specs: ['rfc4120', 'rfc3961', 'ms-pac', 'ms-kkdcp'],
    what: 'A KDC: AS-REQ / TGS-REQ, pre-authentication, four ' +
          'encryption types, a Microsoft PAC in the ticket, cross-realm ' +
          'referrals and constrained delegation. The row on this page is ' +
          'its MS-KKDCP proxy, which exists because a browser cannot open a ' +
          'socket.',
    sockets: 'The KDC itself is TCP and UDP port 88, which this page cannot ' +
             'see.' },
  { name: 'SPNEGO', groups: ['Kerberos'],
    specs: ['rfc4178', 'rfc4559', 'rfc4121'],
    what: 'Kerberos over HTTP: /authn/spnego answers 401 ' +
          'WWW-Authenticate: Negotiate, reads the NegTokenInit a browser ' +
          'sends back, accepts the AP-REQ inside it against the service ' +
          'principal\'s key, and signs its client in (the Authentication ' +
          'group).',
    sockets: 'The ticket it accepts comes from the KDC on port 88.' },
  { name: 'SPIFFE', groups: ['SPIFFE'],
    specs: ['spiffe-id', 'spiffe-bundle', 'spiffe-x509-svid',
            'spiffe-jwt-svid', 'spiffe-workload-api', 'spire-server-api',
            'spiffe-broker-api'],
    what: 'A trust domain per trust realm (2026-09-12), its bundle ' +
          'endpoint, the SPIFFE Workload API, ' +
          '36 of the 42 SPIRE Server API methods and the SPIFFE Broker API ' +
          '(#170). The Workload API ' +
          'authenticates NOBODY — a workload has no root of trust until ' +
          'that call gives it one — and the SPIRE Server API\'s TCP port and ' +
          'the Broker endpoint are mutual TLS with an X509-SVID.',
    sockets: 'The gRPC surfaces are raw sockets: a Unix socket and a TCP ' +
             'port each for the Workload and SPIRE Server APIs, and a TCP ' +
             'port for the Broker API. Only the bundle endpoint is on the ' +
             'router.' },
  { name: 'PKI', groups: ['PKI'],
    specs: ['rfc5280', 'rfc7521', 'rfc7523', 'rfc7522', 'openssh-certkeys',
            'openssh-krl'],
    what: 'A certificate authority for the SERVICE — ONE Root, an ' +
          'Intermediate per trust realm and per the process, and an ' +
          'Issuing CA under each per use case (2026-09-11). Was ' +
          'per-realm: Root, Intermediate, ' +
          'Issuing — and the signing key pairs it issues to applications and ' +
          'to people. It ' +
          'is here because RFC 7521 and RFC 7523 let an application ' +
          'authenticate, or present an authorization grant, with a signed ' +
          'assertion instead of a shared secret, and a signing key nobody ' +
          'vouched for is a key somebody has to move by hand. SPIFFE\'s ' +
          'SVIDs, the listener certificate and the certificates ACME, EST ' +
          'and SCEP enroll are all leaves of this same hierarchy. Every ' +
          'authority signs a CRL and answers OCSP (2026-09-11), and a ' +
          'presented certificate\'s revocation is consulted (2026-09-12).' },
  // ===== ACME card (acme/) =====
  { name: 'ACME', groups: ['ACME'],
    specs: ['rfc8555', 'rfc9773', 'rfc8738', 'rfc8823', 'acme-profiles',
            'acme-device-attest', 'lamps-csr-attestation'],
    what: 'An ACME server per trust realm at /enroll/acme: an account bound ' +
          'for life to one person or application by an External Account ' +
          'Binding key, orders for dns, ip, email and permanent-identifier ' +
          'identifiers that entry owns — authorized from the directory with ' +
          'no challenge dialling out — finalized with a CSR into a ' +
          'certificate from the realm\'s ACME Issuing CA, with revocation, ' +
          'key roll-over and renewal information.' },
  // ===== EST card (est/) =====
  { name: 'EST', groups: ['EST'],
    specs: ['rfc7030', 'rfc8951', 'rfc5967', 'lamps-csr-attestation',
            'lamps-attestation-freshness', 'yubico-piv-attestation',
            'fips201'],
    what: 'Enrollment over Secure Transport: a device or a person holding a ' +
          'password, a client secret or a certificate this realm issued sends ' +
          'a base64 PKCS#10 request and is handed a certificate from the ' +
          'realm\'s EST Issuing CA — for itself, or, as an administrator, for ' +
          'any entry — under a label per certificate profile, with ' +
          're-enrollment, server-side key generation and CSR attributes, ' +
          'and a freshness nonce for a device\'s TPM key attestation. ' +
          'Full CMC and tls-unique channel binding are not implemented.' },
  // ===== SCEP card (scep/) =====
  { name: 'SCEP', groups: ['SCEP'],
    specs: ['rfc8894', 'rfc5280', 'rfc6960', 'lamps-csr-attestation'],
    what: 'The Simple Certificate Enrolment Protocol: a device holding a ' +
          'single-use challenge password issued for one person or ' +
          'application and one profile sends a signed, encrypted PKCS#10 ' +
          'request and is handed a certificate from the realm\'s SCEP ' +
          'Issuing CA, as that entry — with renewal signed by the ' +
          'certificate it renews, CertPoll, GetCert and GetCRL. RSA keys ' +
          'only, because the reply is RSA-encrypted to the requester; ' +
          'GetNextCACert and PENDING are not implemented.' },
  { name: 'SCIM', groups: ['SCIM'],
    specs: ['rfc7642', 'rfc7643', 'rfc7644'],
    what: 'Provisioning, with no store of its own: a POST /scim/v2/Users and ' +
          'an ldapadd write the same directory entry, so a person created ' +
          'here signs in over every protocol above.' },
  { name: 'LDAP', groups: ['LDAP'],
    specs: ['rfc4511', 'rfc4512', 'rfc4513', 'rfc4514', 'rfc4515', 'rfc4519'],
    what: 'The embedded directory every other family reads: bind, search, ' +
          'add, modify, modifyDN, delete and compare, over the real ' +
          'protocol. The five rows on this page are this service describing ' +
          'its own store and are not LDAP at all — and since 2026-09-01 they ' +
          'are ADMIN CONSOLE PAGES, under /admin/ldap/, behind that ' +
          'console\'s gate. They are grouped here rather than with the other ' +
          'console pages because what they describe is this family.',
    sockets: 'BER over TCP 389, and TLS on 636. Neither is on the router.' },
  { name: 'PKI / X.509', groups: ['TLS'],
    specs: ['rfc5280', 'rfc8446', 'rfc9440', 'fips201'],
    what: 'The other end of a TLS and a MUTUAL-TLS connection: the ' +
          'certificate this service presents, the truststore it verifies a ' +
          'client certificate against, and what a verified one is worth — a ' +
          'session at GET /tls/sign-in, an RFC 8705 binding at the token ' +
          'endpoint, an identity at /xacml and /scim/v2. The main port asks ' +
          'every connection for one and requires none.',
    sockets: 'None of its own since 2026-09-16: the 8443 and 9443 listeners ' +
             'were deleted and a client certificate is presented to the main ' +
             'port, which every row here is on. LDAPS 636 shares the ' +
             'certificate and is under LDAP.' },
  { name: 'WebAuthn / CTAP', groups: ['Authentication'],
    specs: ['webauthn', 'ctap21', 'fido-u2f'],
    what: 'A second factor on the sign-in screen every protocol here sends a ' +
          'person to: registration and assertion ceremonies against a real ' +
          'security key, with the attestation and the authenticator data ' +
          'checked rather than merely parsed.' },
  { name: 'One-time passwords (TOTP)', groups: ['Authentication'],
    specs: ['rfc6238', 'rfc4226', 'rfc6030'],
    what: 'The other second factor on the sign-in screen every protocol here ' +
          'sends a person to, and the only credential besides a Kerberos ' +
          'ticket this service really CHECKS: the code is computed from the ' +
          'shared secret and the clock and compared, in both modes, with RFC ' +
          '6238 section 5.2\'s accept-once rule enforced. Enrolment is a QR ' +
          'code this server drew, at /portal/mfa or while an activation link ' +
          'is spent; the person\'s own row on /admin/users is where an ' +
          'operator clears one, and /admin/totp is where the mechanism is ' +
          'configured. Since #1955 P4 its counter-based sibling as well: an ' +
          'RFC 4226 HOTP token (a YubiKey OTP slot, enrolled on /portal/mfa, ' +
          'or a vendor\'s token imported from its RFC 6030 seed file on ' +
          'Directory → Hardware tokens and assigned or claimed by serial), ' +
          'its counter advanced by compare-and-set, accepted at every door ' +
          'that takes a code.' },
  { name: 'Yubico OTP', groups: ['Yubico OTP'],
    specs: ['yubico-otp', 'yk-val'],
    what: 'A YubiKey OTP slot checked on this service (#1955 P5). The ' +
          'AES-128 key stays here, so a sign-in is amr otp and never hwk. ' +
          'Enrolment, assignment and a claim are off until ' +
          'yubiotp.offered; a credential already held is still checked at ' +
          'the one-time-code step. GET and POST /wsapi/2.0/verify are ' +
          'YK-VAL 2.0 and stay OPERATION_NOT_ALLOWED until yubiotp.ykval. ' +
          'No request is sent to YubiCloud.' },
  { name: 'Recovery codes', groups: ['Authentication'],
    specs: ['nist-800-63b'],
    // **IT CARRIED `notAProtocol` UNTIL #283 (2026-10-07)**, on the claim that
    // nobody ever wrote a document for a recovery code. NIST SP 800-63B-4
    // did: section 3.1.2's LOOK-UP SECRETS are exactly this, with verifier
    // requirements this mechanism meets — an approved RBG, at least six
    // digits' worth, hashed with a password hashing scheme below 112 bits,
    // used successfully once, and rate limited. So the card names it, and
    // the rule that every card names a specification holds here too.
    what: 'NIST SP 800-63B-4 section 3.1.2\'s LOOK-UP SECRETS. A person ' +
          'generates a set of single-use codes on /portal/mfa, is shown it ' +
          'once and keeps it by confirming so; it stands ' +
          'in at /authn/backup-code for whichever of the other two they ' +
          'cannot produce. It is never what a sign-in asks for and never a ' +
          'first factor. Section 3.1.2 asks for an approved random bit ' +
          'generator, at least six digits\' worth, a salted password hash ' +
          'below 112 bits, single use and a rate limit (section 3.2.2), ' +
          'and each is met: node\'s randomInt per character, five attempts ' +
          'a minute by identity and by address, and the rest below. The ' +
          'decisions left are this service\'s own and ' +
          'common/backup_codes.ts argues each: fifty bits out of an alphabet ' +
          'with no confusable pair, because this is the one credential here ' +
          'somebody writes on paper; HASHED with scrypt since 2026-09-11 — ' +
          'the same form userPassword is stored in — which is why a set is ' +
          'SHOWN ONCE, at the moment it is generated, and why nothing on any ' +
          'surface can produce one again (it was ENCRYPTED until that date, ' +
          'precisely so that /portal/mfa could read a set back, and hashing ' +
          'is what made that impossible); and a failed spend REFUSES the ' +
          'sign-in, because a single-use code that cannot be marked spent ' +
          'works for ever. /admin/backup-codes configures it and ' +
          '/admin/users is where an operator clears a set.' },
  { name: 'Email codes and links', groups: ['Authentication'],
    specs: ['rfc8176', 'nist-800-63b'],
    // THE THIRD CARD THAT IS NOT A PROTOCOL (#64): a credential mechanism,
    // like Recovery codes beside it, with an endpoint, a verifier and a
    // store — and a guideline that says it is not an authenticator at all.
    notAProtocol: true,
    what: 'NOT A PROTOCOL. A six-digit code or a single-use link mailed to a ' +
          'person\'s VERIFIED address, as a first or a second factor where ' +
          'the authentication policy on /admin/policies allows it — OFF by ' +
          'default, because NIST SP 800-63B-4 section 3.1.3.1 says email ' +
          'SHALL NOT be used for out-of-band authentication. Each secret is ' +
          'a ' +
          'scrypt hash on the sign-in step, valid for at most ten minutes, ' +
          'spent once for the cluster; a link finishes only in the browser ' +
          'that started the sign-in; a person opts in to the second factor ' +
          'on /portal/mfa and loses it after 100 consecutive failures ' +
          '(section 3.2.2). amr "otp" (RFC 8176 has no value for email); it ' +
          'never meets a risk step-up, and the issuance policy may refuse a ' +
          'session standing on one (refuseEmailFactor).' },
  // #725: the session bound to a key the browser holds, after the
  // credential mechanisms it protects the session of.
  { name: 'Device Bound Session Credentials', groups: ['Authentication'],
    specs: ['dbsc'],
    what: 'The sign-on session bound to a key the browser holds, TPM-backed ' +
          'where it can. A copied session cookie stops working when the ' +
          'short-lived bound cookie beside it runs out, because only a ' +
          'proof of that key renews it; a proof by any other key ends the ' +
          'session. Off by default and per realm; a browser without it ' +
          'keeps an ordinary session.' },
  { name: 'Verifiable Credentials (OID4VCI / OID4VP)',
    groups: ['VC Issuance (OID4VCI)', 'VC Presentation (OID4VP)',
             'Decentralized Identifiers', 'W3C VC API'],
    specs: ['oid4vci', 'oid4vp', 'sd-jwt-vc', 'vcdm', 'did-core',
            'token-status-list', 'bitstring-status-list', 'dc-api',
            'di-jcs', 'di-rdfc', 'di-ecdsa-sd', 'vc-jose-cose', 'vc-api',
            'siopv2'],
    what: 'Both sides of it: an issuer (three credential formats, Credential ' +
          'Offers, pre-authorized codes, deferred and batch issuance, ' +
          'notifications, status lists, key attestations) and a verifier ' +
          'that checks a presentation properly — every disclosure digest, ' +
          'the holder proof, the status, and whether what was asked for ' +
          'arrived — and, at /authn/wallet, signs in the holder of a ' +
          'credential this realm issued, in any of the three formats and ' +
          'through the Digital Credentials API (the Authentication ' +
          'group).' }
];
// Groups of endpoints that are NOT a protocol family, and so are not expected
// to be claimed by a row above. Five, and each is the service talking about
// itself rather than speaking to somebody: liveness and the RFC 8414 documents
// (Service), the operator console (Admin), the console over JSON (Management
// API), the console's own operations that draw it (Admin console API, #454),
// and whatever the router has that nobody has described yet (Undocumented) —
// that last one is already reported on its own.
const NON_PROTOCOL_GROUPS = ['Service', 'Admin', 'Management API',
                             'Admin console API', 'Undocumented'];

// 'Admin' sits last of the real groups, before 'Undocumented': it is the only
// group that is not a protocol, and a reader looking for what this service
// SPEAKS should not have to scroll past an operator console to find it.
// 'Authentication' sits directly after 'Service' and before every protocol: it
// is not one of them, it is the thing they all send a person to, and a reader
// who finds it under OAuth would reasonably conclude WS-Federation has a second
// one.
const GROUP_ORDER = ['Service', 'Authentication', 'WS-Trust', 'WS-Federation',
                     'OAuth ' +
    '2.0 / OIDC',
                     'VC Issuance (OID4VCI)', 'Decentralized Identifiers',
                     'VC ' +
                         'Presentation (OID4VP)',
                     'W3C VC API',
                     'Admin', 'Management API', 'Admin console API',
                     'Undocumented'];

// ---------------------------------------------------------------------------
// THE SENTENCES THIS MODULE MAKES (#543 phase 3), each a template filled with
// `serverProse.fill()` where it is made, so the sentence and the template the
// server matches it against cannot differ: why a path is not a link, and
// what an undescribed route's row says. A method, a method list and a
// parameter name are data and stay as they are; 'a parameter' is the one
// phrase that is only ever a parameter.
// ---------------------------------------------------------------------------
const SENTENCES = Object.freeze({
  only: '{{method}} only',
  noGet: 'no GET ({{methods}})',
  takes: 'takes {{name}}',
  wildcard: 'wildcard',
  undocumented: 'This route is registered but sts_metadata.ts does not ' +
                'describe it.'
});

// The phrase `takes {{name}}` is filled with when the path names no
// parameter the pattern can read.
const A_PARAMETER = 'a parameter';

// The routes whose answers carry this namespace's prose (#543): the page's
// own operation. The two OpenAPI documents stay English.
const PROSE_ROUTES = ['/admin-api/sts-metadata'];

// One row of the router's own list: a path and the methods it answers.
interface RegisteredRoute {
  path: string;
  methods: string[];
}

// Everything a `StsMetadata` reads. The shared app is here because the page
// is a walk of ITS router, whichever app `registerRoutes()` was handed.
interface StsMetadataDeps {
  app: typeof app;
  log: typeof helpers.log;
  // The console's HTML escaper, `helpers.xmlEscape`.
  xmlEscape: typeof helpers.xmlEscape;
  baseUrlOf: typeof helpers.baseUrlOf;
  port: typeof helpers.PORT;
  config: typeof config;
  admin: typeof admin;
  authorizationServers: typeof authorizationServers;
  cryptoMetadata: typeof cryptoMetadata;
  version: typeof version;
  mode: typeof mode;
}

/**
 * The `/admin/sts-metadata` page: what this service is, protocol by protocol,
 * endpoint by endpoint and specification by specification.
 *
 * The endpoint list is read from the running router, and drift between it and
 * the descriptions is reported in both directions.
 */
class StsMetadata {
  // THE BUILD THIS PAGE REPORTS, read once when the instance is built — at
  // load, for a process without the root, which is when it was read before.
  private readonly appVersion: ReturnType<typeof version.load>;

  /**
   * Builds the page, reading the build's version once.
   *
   * @param deps - the app, logger, helpers, settings, the console shell, the
   *   authorization servers, the crypto page and the version module
   */
  constructor(private readonly deps: StsMetadataDeps) {
    deps.log.debug("Entering StsMetadata.constructor().");
    this.appVersion = deps.version.load();
    deps.log.debug("Leaving StsMetadata.constructor().");
  }

  // What the composition root passes: the real modules, as the load-time
  // code used before R2 (#50).
  /**
   * Returns the dependencies the default instance is built from.
   *
   * @returns the modules the load-time code used before #50's R2
   */
  static defaultDeps(): StsMetadataDeps {
    helpers.log.debug("Entering StsMetadata.defaultDeps().");
    helpers.log.debug("Leaving StsMetadata.defaultDeps().");
    return {
      app: app,
      log: helpers.log,
      xmlEscape: helpers.xmlEscape,
      baseUrlOf: helpers.baseUrlOf,
      port: helpers.PORT,
      config: config,
      admin: admin,
      authorizationServers: authorizationServers,
      cryptoMetadata: cryptoMetadata,
      version: version,
      mode: mode
    };
  }

  /**
   * The routes whose answers carry this module's prose (#543).
   */
  static readonly PROSE_ROUTES = PROSE_ROUTES;

  /**
   * Extracts the stsmetadata namespace (#543 phase 3): every
   * specification's coverage note and `what`, every endpoint's `what`,
   * `effect` and `coverage`, every protocol card's `what` and `sockets`,
   * and the sentences this module makes.
   *
   * NOT HARVESTED, because each is a join key or a name rather than prose:
   * a specification's `id`, `name`, `where` and `url`; a card's `name`,
   * which `/admin/crypto-metadata` and `realms.realmSupport()` join on; an
   * endpoint's `path`, `group` and `specs`. An endpoint's `name` is the
   * `endpoints` namespace's (`admin-core/protocol_endpoints.ts`), which
   * every Protocols page carries as well. Each table is keyed by what
   * identifies a row — a specification by its id, an endpoint by its path,
   * a card by its name — since `harvest()` would key a specification by its
   * name and an endpoint by a name five rows share.
   *
   * @returns key → English
   */
  static prose(): Record<string, string> {
    helpers.log.debug("Entering StsMetadata.prose().");
    const harvest = serverProse.harvest;
    const out: Record<string, string> = Object.assign({},
      harvest('stsmetadata.specs', SPECS.map(function (one) {
        return { key: one.id, coverage: one.coverage, what: one.what };
      }), ['coverage', 'what']),
      harvest('stsmetadata.endpoints', ENDPOINTS.map(function (one) {
        return { key: one.path, what: one.what, effect: one.effect,
                 coverage: one.coverage };
      }), ['what', 'effect', 'coverage']),
      harvest('stsmetadata.protocols', PROTOCOLS.map(function (one) {
        return { key: one.name, what: one.what, sockets: one.sockets };
      }), ['what', 'sockets']),
      harvest('stsmetadata.sentence', SENTENCES, Object.keys(SENTENCES)),
      { 'stsmetadata.param.aParameter': A_PARAMETER });
    helpers.log.debug("Leaving StsMetadata.prose(). " +
                      Object.keys(out).length);
    return out;
  }

  // -------------------------------------------------------------------------
  // HAND THE FAMILY LIST TO THE CRYPTO PAGE, at require time, so that its
  // report on "every identity service this mock advertises" is checked against
  // the list this page actually advertises rather than agreeing with it by
  // hand. Both directions of drift are then reported THERE, the way both
  // directions of endpoint drift are reported here. See the note above the
  // require.
  //
  // It is done here, immediately below the table, rather than at the bottom of
  // the file: a second edit that has to be remembered is the thing this whole
  // arrangement exists to remove, and beside the data is where somebody adding
  // a fifteenth family will be looking.
  //
  // It was load-time work until #50's R2, a statement just below PROTOCOLS;
  // it is this `wire` step now, run once for whichever instance is installed
  // — by the composition root at the point in the sequence where requiring
  // this file used to run it, or when a process without the root loads this
  // module. The table it hands over is still the one just above.
  // -------------------------------------------------------------------------
  /**
   * Hands the protocol list to the crypto metadata page, so its family list is
   * checked against this one.
   *
   * @param instance - the installed instance
   */
  static wire(instance: StsMetadata): void {
    helpers.log.debug("Entering StsMetadata.wire().");
    instance.deps.cryptoMetadata.setProtocolFamilies(PROTOCOLS);
    helpers.log.debug("Leaving StsMetadata.wire().");
  }

  // The protocol list, joined to what is actually on the page: how many
  // endpoint rows each family has here, and the three kinds of drift a
  // hand-written list on a derived page can carry.
  private protocolReport(rows) {
    const { log } = this.deps;
    log.debug("Entering StsMetadata.protocolReport().");
    const countBy = {};
    rows.forEach(function (r) {
      countBy[r.group] = (countBy[r.group] || 0) + 1;
    });
    const claimed = {};
    const missingGroups = [];
    const missingSpecs = [];
    const list = PROTOCOLS.map(function (p) {
      let endpoints = 0;
      const groups = p.groups.slice();
      groups.forEach(function (group) {
        claimed[group] = true;
        if (!Object.prototype.hasOwnProperty.call(countBy, group)) {
          missingGroups.push(p.name + ' -> ' + group);
          return;
        }
        endpoints += countBy[group];
      });
      (p.specs || []).forEach(function (id) {
        if (!SPEC_BY_ID[id]) {
          missingSpecs.push(p.name + ' -> ' + id);
        }
      });
      return { name: p.name,
               what: p.what,
               sockets: p.sockets || '',
               groups: groups,
               specs: (p.specs || []).slice(),
               // CARRIED INTO THE DOCUMENT rather than left on the table, so
               // the drift test can see it. A card that names no
               // specification has to say why, and the reason travels with
               // the card — a list of exemptions kept in the test would be a
               // second place to edit and the one that gets forgotten.
               notAProtocol: !!p.notAProtocol,
               endpoints: endpoints };
    });
    // The direction that catches a new protocol family arriving with no row in
    // PROTOCOLS: a group of endpoints nobody claims and nothing excuses.
    const unclaimed = Object.keys(countBy).filter(function (group) {
      return !claimed[group] && NON_PROTOCOL_GROUPS.indexOf(group) === -1;
    });
    log.debug("Leaving StsMetadata.protocolReport(). " + list.length +
              " protocol(s), " + missingGroups.length +
              " missing group(s), " + unclaimed.length +
              " unclaimed group(s).");
    return { protocols: list, missingGroups: missingGroups,
             missingSpecs: missingSpecs, unclaimedGroups: unclaimed };
  }

  // -------------------------------------------------------------------------
  // The router's own list of what is registered, grouped by path so the three
  // methods on /oauth2/register/:client_id read as one endpoint.
  //
  // Express 4 keeps the routes on app._router.stack. It is a private member,
  // which is worth a word: the alternative is a list maintained by hand, and
  // this page exists precisely because that list cannot be trusted. If a
  // future Express moves it, the tests fail loudly (the page reports every
  // described path as stale) rather than quietly reporting nothing.
  // -------------------------------------------------------------------------
  /**
   * Lists what the router has registered, one row per path with its methods.
   *
   * @returns the registered routes
   */
  registeredRoutes(): RegisteredRoute[] {
    const { log } = this.deps;
    log.debug("Entering StsMetadata.registeredRoutes().");
    const shared = this.deps.app as any;
    const router = shared._router || shared.router;
    const stack = (router && router.stack) || [];
    const byPath = new Map<string, Set<string>>();
    stack.forEach(function (layer) {
      if (!layer.route || !layer.route.path) {
        return;
      }
      const path = String(layer.route.path);
      const methods = Object.keys(layer.route.methods || {})
        .filter(function (m) {
          return m !== '_all';
        })
        .map(function (m) {
          return m.toUpperCase();
        });
      if (!byPath.has(path)) {
        byPath.set(path, new Set());
      }
      methods.forEach(function (m) {
        byPath.get(path).add(m);
      });
    });
    const out: RegisteredRoute[] = [];
    byPath.forEach(function (methods, path) {
      out.push({ path: path, methods: Array.from(methods).sort() });
    });
    log.debug("Leaving StsMetadata.registeredRoutes(). " + out.length +
              " path(s).");
    return out;
  }

  /**
   * The account API's endpoint rows, from its operation table (#568).
   *
   * @returns one row per path
   */
  accountApiEndpoints(): EndpointEntry[] {
    const { log } = this.deps;
    log.debug("Entering StsMetadata.accountApiEndpoints().");
    let ops: any[] = [];
    try {
      ops = require('./account-api/account_api').operations();
    } catch (e) {
      // No account API in this process (a module loaded on its own): its
      // routes are not registered either, so nothing goes undescribed.
      log.debug("Caught in StsMetadata.accountApiEndpoints(): " +
                ((e && e.message) || e));
      ops = [];
    }
    const byPath = new Map<string, any[]>();
    ops.forEach(function (op) {
      if (!byPath.has(op.path)) {
        byPath.set(op.path, []);
      }
      byPath.get(op.path).push(op);
    });
    const out: EndpointEntry[] = [];
    byPath.forEach(function (rows, path) {
      out.push({ path: path, group: 'Account API',
        name: rows.map(function (op) {
          return op.summary;
        }).join('; '),
        specs: ['openapi'],
        what: 'NON-SPEC (#568). ' + rows.map(function (op) {
          return op.method + ': ' + op.description +
            (op.mirrors ? ' The door of the portal\'s ' + op.mirrors + '.'
                        : '') +
            (op.access === 'person' ? ''
              : ' Takes no token' + (op.access === 'link'
                ? ': it spends the single-use link it carries.' : '.'));
        }).join(' ') });
    });
    log.debug("Leaving StsMetadata.accountApiEndpoints(). " + out.length);
    return out;
  }

  // Join the router's paths to their descriptions, and report both kinds of
  // drift.
  /**
   * Joins the router's paths to their descriptions and reports both kinds of
   * drift.
   *
   * @returns the described rows, the paths registered and undescribed, the
   *   descriptions naming no registered path, unknown specification ids, and
   *   the protocol cards' own drift
   */
  describeEndpoints() {
    const { log } = this.deps;
    log.debug("Entering StsMetadata.describeEndpoints().");
    const described = new Map<string, EndpointEntry>();
    ENDPOINTS.forEach(function (e) {
      described.set(e.path, e);
    });
    // THE ACCOUNT API'S ROWS ARE ITS OPERATION TABLE'S (#568), not a second
    // hand-written copy: the table registers the routes and builds the
    // OpenAPI document, so a row read from it cannot go stale, and an
    // operation cannot exist undescribed. One row per path, its methods'
    // summaries and the portal page or form each is the door of.
    this.accountApiEndpoints().forEach(function (e) {
      described.set(e.path, e);
    });

    const rows = [];
    const undocumented = [];
    this.registeredRoutes().forEach(function (route) {
      const entry = described.get(route.path);
      if (entry) {
        rows.push(Object.assign({}, entry,
                                { methods: route.methods, documented: true }));
        described.delete(route.path);
        return;
      }
      undocumented.push(route.path);
      rows.push({ path: route.path, methods: route.methods,
                  group: 'Undocumented',
                  name: '(undocumented)', specs: [],
                  what: SENTENCES.undocumented,
                  documented: false });
    });
    // Whatever is left was described and is not registered.
    const stale = Array.from(described.keys());
    // Any spec id that no entry references, and any reference to a spec that
    // does not exist. Both are drift in the same table.
    const referenced = new Set<string>();
    rows.forEach(function (r) {
      (r.specs || []).forEach(function (id) {
        referenced.add(id);
      });
    });
    const unknownSpecs = Array.from(referenced)
                              .filter(function (id) {
                                return !SPEC_BY_ID[id];
                              });
    // The hand-written half of the page, checked against the derived half.
    // See the header above PROTOCOLS for the three kinds of drift this reports
    // and why a list that cannot be derived still has to be checked.
    const protocols = this.protocolReport(rows);
    log.debug("Leaving StsMetadata.describeEndpoints(). " + rows.length +
              " row(s), " + undocumented.length +
              " undocumented, " + stale.length + " stale, " +
              protocols.protocols.length + " protocol(s).");
    return { rows: rows, undocumented: undocumented, stale: stale,
             unknownSpecs: unknownSpecs,
             protocols: protocols.protocols,
             unknownProtocolGroups: protocols.missingGroups,
             unknownProtocolSpecs: protocols.missingSpecs,
             unclaimedGroups: protocols.unclaimedGroups };
  }

  // -------------------------------------------------------------------------
  // Whether a path can be turned into a link a reader can actually follow.
  //
  // The temptation is to link all of them, and it produces a page with 22 dead
  // links out of 41. A path is followable from a browser only if it answers a
  // GET and is a concrete URL:
  //
  //   * no GET — a link on POST /oauth2/token issues a GET, and the router has
  //     no GET for it, so the reader lands on Express's "Cannot GET
  //     /oauth2/token". That reads as a broken service rather than as a wrong
  //     link.
  //   * a parameter — "/oauth2/register/:client_id" is a route pattern. The
  //     literal string with the colon in it is not an address of anything.
  //   * a wildcard — same, and the concrete form of each of these is already
  //     listed as its own row (the well-known documents), so nothing is lost.
  //
  // So the ones that work become links and the rest say why not. The reason
  // is worth showing rather than hiding: "POST only" is the single most useful
  // thing to know about an endpoint you were about to click.
  private linkabilityOf(row) {
    const { log } = this.deps;
    log.debug("Entering StsMetadata.linkabilityOf().");
    const methods = row.methods || [];
    if (methods.indexOf('GET') === -1) {
      log.debug("Leaving StsMetadata.linkabilityOf().");
      return { linkable: false,
               reason: methods.length === 1
                 ? serverProse.fill(SENTENCES.only, { method: methods[0] })
                 : serverProse.fill(SENTENCES.noGet,
                                    { methods: methods.join(', ') }) };
    }
    if (row.path.indexOf(':') !== -1) {
      const name = (/:([A-Za-z0-9_]+)/.exec(row.path) || [])[0] ||
        A_PARAMETER;
      log.debug("Leaving StsMetadata.linkabilityOf().");
      return { linkable: false,
               reason: serverProse.fill(SENTENCES.takes, { name: name }) };
    }
    if (row.path.indexOf('*') !== -1) {
      log.debug("Leaving StsMetadata.linkabilityOf().");
      return { linkable: false, reason: SENTENCES.wildcard };
    }
    log.debug("Leaving StsMetadata.linkabilityOf().");
    return { linkable: true, reason: '' };
  }

  private metadataJson(base, report) {
    const { log, port, mode } = this.deps;
    const self = this;
    const APP_VERSION = this.appVersion;
    log.debug("Entering StsMetadata.metadataJson().");
    log.debug("Leaving StsMetadata.metadataJson().");
    return {
      // The service's own name since the 2026-09-15 rename (it read
      // 'idptools mock Security Token Service', the parent project's), as
      // the OpenAPI documents and the README spell it.
      service: 'Iya-STS — Security Token Service',
      // WHICH BUILD PRODUCED THIS DOCUMENT. The endpoint list below is read
      // from the running router, so it describes the process that answered —
      // and this says which process that was. Downloaded, the two travel
      // together, which is the point: an endpoint list with no build on
      // it is a claim about a service and not about a release of one.
      version: APP_VERSION.version,
      // `version` is M.N.O.<build> (#1317); `build` breaks it out — the
      // build number, whether it is a release build, the commit and the
      // instant.
      build: {
        number: APP_VERSION.build || undefined,
        release: APP_VERSION.release === true,
        commit: APP_VERSION.commit || undefined,
        at: APP_VERSION.builtAt,
        // See the management API index for what this distinction is worth.
        stamped: APP_VERSION.stamped === true
      },
      issuer: base,
      wsTrustIssuer: IssuerNames.issuer(),
      port: port,
      // True only where it is true: development checks no password and
      // validates no access token; product does both. It was the literal
      // `true` in both modes.
      testDouble: mode.describesItselfAsTestDouble(),
      endpoints: report.rows.map(function (r) {
        const link = self.linkabilityOf(r);
        return { path: r.path, methods: r.methods, name: r.name,
                 group: r.group,
                 description: r.what, specs: r.specs,
                 documented: r.documented !== false,
                 // Whether the path can be followed from a browser, and the
                 // absolute URL when it can. Reported rather than left for a
                 // client to work out, because getting it wrong is what
                 // produces a dead link.
                 linkable: link.linkable,
                 notLinkableBecause: link.linkable ? undefined : link.reason,
                 url: link.linkable ? base + r.path : undefined,
                 effect: r.effect };
      }),
      specifications: SPECS,
      // The protocol list, with the endpoint count each family actually has on
      // this page. It is in the document rather than only on the page for the
      // reason everything else here is: a test can then assert that this
      // service still speaks the thirteen it claims to, which is not a
      // question the endpoint list answers — two of the thirteen register no
      // route at all.
      protocols: report.protocols,
      // The drift report is part of the document, not just the page: a test
      // asserts these are empty, which is the only thing that keeps the
      // descriptions honest.
      undocumentedPaths: report.undocumented,
      stalePaths: report.stale,
      unknownSpecIds: report.unknownSpecs,
      // The same, for the hand-written half. `unclaimedGroups` is the one that
      // catches the direction nothing else can: a protocol family added to
      // this service and not to the list at the top of the page.
      unknownProtocolGroups: report.unknownProtocolGroups,
      unknownProtocolSpecIds: report.unknownProtocolSpecs,
      unclaimedGroups: report.unclaimedGroups
    };
  }
  // THE PAGE'S ANSWER (#446): `metadataJson()`, and what the page draws
  // beside it — the router's rows as the page groups them, two settings the
  // lead states, the authorization servers this process has served, and
  // the group order. `GET /admin-api/sts-metadata` answers it.
  /**
   * Builds `/admin/sts-metadata`'s answer.
   *
   * @param base - this service's base URL
   * @param shown - whether `endpoints` is left out: `rows` lists the same
   *   paths, and the page draws those (#3398)
   * @returns the metadata and what the page draws beside it
   */
  pageJson(base, shown = false) {
    const { log, config, authorizationServers } = this.deps;
    log.debug("Entering StsMetadata.pageJson().");
    const report = this.describeEndpoints();
    const json = Object.assign({}, this.metadataJson(base, report), {
      rows: report.rows,
      https: !!config.value('global.https'),
      rfc9700: !!config.value('oauth2.rfc9700'),
      namedServers: authorizationServers.list().filter(function (one) {
        return one.id !== authorizationServers.DEFAULT_ID;
      }),
      defaultServerId: authorizationServers.DEFAULT_ID,
      groupOrder: GROUP_ORDER
    });
    if (shown) {
      Reflect.deleteProperty(json, 'endpoints');
    }
    log.debug("Leaving StsMetadata.pageJson(). " + report.rows.length +
              " endpoint(s).");
    return json;
  }


  // REGISTERS NOTHING SINCE THE #446 CUTOVER (2026-10-05), and kept so the
  // composition root's `register()` call — last of all — still has something
  // to call. `/admin/sts-metadata` is the static console's document, answered
  // by the console's shell for every `/admin/*` path, and its data is
  // `GET /admin-api/sts-metadata`, which `mgmt-api/admin_api.ts` registers
  // over `pageJson()`. The page still reads the router WHEN IT IS ASKED,
  // which is why this module stays last in `common/protocol_stack.ts`.
  /**
   * Registers nothing: the page is the static console's document and its
   * data `GET /admin-api/sts-metadata` (`pageJson()`); kept for the
   * composition root's last `register()` call.
   *
   * @param _app - the express app
   */
  registerRoutes(_app: { get: Function }): void {
    const { log } = this.deps;
    log.debug("Entering StsMetadata.registerRoutes().");
    log.debug("Leaving StsMetadata.registerRoutes().");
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
const slot = new InstanceSlot<StsMetadata>(
  'sts_metadata',
  () => new StsMetadata(StsMetadata.defaultDeps()),
  StsMetadata.wire,
  helpers.log);

// ROUTES ARE REGISTERED BY THE COMPOSITION ROOT (#50, R1): requiring this
// module registers nothing. `common/protocol_stack.ts` calls the exported
// `registerRoutes(app)` last, where requiring this module used to register
// the page — and since #446 that call registers nothing either.

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * The `/admin/sts-metadata` page and its three tables: the specifications, the
 * protocol families and the endpoints.
 *
 * Required and registered last, because it reads the router to list what
 * everything else registered.
 *
 * @namespace
 */
export = {
  /**
   * Registers nothing (see `StsMetadata.registerRoutes()`); forwarded to
   * the installed instance for the composition root.
   */
  registerRoutes: slot.forward('registerRoutes'),
  /**
   * Builds `/admin/sts-metadata`'s answer, for `GET /admin-api/sts-metadata`.
   */
  pageJson: slot.forward('pageJson'),
  StsMetadata: StsMetadata,
  /**
   * The routes whose answers carry this module's prose (#543).
   */
  PROSE_ROUTES: StsMetadata.PROSE_ROUTES,
  /**
   * Extracts the stsmetadata namespace (#543).
   */
  prose: StsMetadata.prose,
  /**
   * Installs the instance the module-level functions forward to.
   */
  installInstance: (instance: StsMetadata): void =>
    slot.install(instance),
  /**
   * Says where the installed instance came from.
   */
  instanceOrigin: (): string => slot.origin(),
  // The three tables are data, not instance state: the same arrays they
  // always were.
  SPECS: SPECS,
  PROTOCOLS: PROTOCOLS,
  ENDPOINTS: ENDPOINTS,
  registeredRoutes: slot.forward('registeredRoutes'),
  // The account API's rows, from its own table (#568).
  accountApiEndpoints: slot.forward('accountApiEndpoints'),
  describeEndpoints: slot.forward('describeEndpoints')
};
