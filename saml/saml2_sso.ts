// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: saml2_sso.ts
//
// ===========================================================================
// SAML 2.0 — the Web Browser SSO profile, on all four bindings (Redirect,
// POST, POST-SimpleSign and Artifact), and Single Logout.
//
// **THIS FILE REVERSES A DOCUMENTED NON-GOAL.** Until 2026-08-24 the sentence
// "there is no SAML 2.0 Web SSO profile" appeared in README.md, in the root
// `CLAUDE.md`, in `saml/CLAUDE.md`, in `ws-federation/wsfed.ts` (which is why
// its federation metadata publishes no IDPSSODescriptor), and in
// `sts_metadata.js` twice — once in the `saml2` coverage note and once on the
// SAML 2.0 protocol card, which said NO ROUTE OF ITS OWN. Every one of those
// had to be qualified rather than deleted, because the reason each of them
// EXISTED is still worth a reader's attention: this service was an assertion
// issuer with no browser-facing profile for a long time, deliberately, and the
// absence was documented so that nobody would take it for an oversight. What
// follows is the profile.
//
//   GET|POST /saml2/sso[/{sp}]      the Single Sign-On service. HTTP Redirect
//                                   (section 3.4) and HTTP POST (3.5) alike —
//                                   the binding is how the request ARRIVED, and
//                                   the AuthnRequest's own ProtocolBinding says
//                                   how the response goes back.
//   POST     /saml2/ars[/{sp}]      the Artifact Resolution Service, SOAP over
//                                   HTTP (3.2.3). This is the back channel the
//                                   Browser/Artifact profile rests on.
//   GET|POST /saml2/slo[/{sp}]      Single Logout (saml-profiles §4.4), both
//                                   directions: a LogoutRequest arriving from a
//                                   service provider, and this identity
//                                   provider starting one itself.
//   GET      /saml2/metadata[/{sp}] the SIGNED IdP metadata, and the
//            interesting
//                                   half of this feature — see below.
//   GET      /saml2/autopost.js     the one script an HTTP POST response runs.
//
//   There is NO mock service provider (#592): `/saml2/sp` was deleted with
//   the other two mock relying parties, and the test peer (`tests/peer/`)
//   plays the service provider a test needs.
//   GET      /saml2                 what all of that is, for somebody who
//                                   clicked the link.
//
// ---------------------------------------------------------------------------
// SIX DECISIONS HERE ARE NOT OBVIOUS FROM THE SPECIFICATIONS.
//
// 1. **THE METADATA IS PER SERVICE PROVIDER, and in DEVELOPMENT it is
//    minted for any entityID that is asked for.** `/saml2/metadata/{sp}`
//    publishes this identity provider with its own SSO, SLO and artifact
//    endpoints under that same `{sp}` segment. **Its entityID is the ONE
//    name of this realm since #523 — the realm's OAuth issuer, every JWT's
//    `iss` — for every service provider** (`idpEntityId()`); until then it
//    was `urn:sts:idp:{sp}`, an identity provider per service provider. In development it 404s for nothing: an entityID nobody has
//    registered is registered BY THE ASK, so a service provider can be pointed
//    at this service before anything at all has been provisioned. **IN
//    PRODUCT (#112, 2026-09-23) EVERY `{sp}` PATH IS A 404 FOR A NAME THAT IS
//    NOT A REGISTERED SAML 2.0 SERVICE PROVIDER** — the metadata, the SSO, the
//    SLO and the artifact resolution service alike (`STS-SAML-0082`,
//    `mode.publishesMetadataForUnregisteredProviders()`), because a signed
//    document naming an identity provider for a party nobody agreed to serve
//    is this service vouching for something an operator never decided. A
//    per-SP document is this service's own extension (SAML Metadata 2.0
//    section 4.1 defines one document per entity), so the 404 breaks no
//    specification. The ENDPOINTS are per application, which is what makes
//    the documents worth having separately; the name is not
//    (`saml2.perApplicationEntityId` is retired, #523).
//
// 2. **THERE IS NO SIGN-IN SCREEN IN THIS FILE, and that was once the
//    deliberate difference from `ws-federation/wsfed.ts`.** That module had
//    one, because section 13.2.1 lets a WS-Federation sign-in request arrive
//    as a cross-site form POST, which `SameSite=Lax` keeps the session cookie
//    off, so it could not read the session it would need to skip the screen.
//    The HTTP POST binding has exactly the same problem — and the answer here
//    is to STASH the request and 303 the browser to a GET on this same
//    endpoint, which is a top-level GET navigation and therefore DOES carry a
//    Lax cookie. So this profile reaches `authn.js`'s screen through
//    `beginAuthentication()` like the authorization endpoint does, and gets
//    single sign-on with OAuth in one session, a WebAuthn ceremony at the
//    screen, and one fewer place asking for a username. (WS-Federation gave
//    up its own screen for the same funnel on 2026-08-26 — `wsfed.ts` says
//    why.) A screen of this profile's own would have been a second
//    authentication service for no reason at all.
//
// 3. **EVERY ENTITYID IS ACCEPTED — AND SINCE 2026-09-17 (#37) A SIGNATURE IS
//    VERIFIED.** This decision used to read "nothing is verified, including a
//    signature the service provider went to the trouble of making": a signed
//    AuthnRequest's certificate was written onto the entry off its own
//    `ds:KeyInfo` and nothing checked it. Now a signature that is present —
//    the Redirect binding's query-string signature or the POST binding's
//    enveloped one, on an AuthnRequest, a LogoutRequest or a LogoutResponse —
//    is verified in every mode against the service provider's REGISTERED
//    certificates (`samlSigningCertificate`, from consumed metadata or an
//    operator) and refused when it does not verify; the certificate a request
//    carries is recorded as OBSERVED and verifies nothing; and an unsigned
//    request is refused where `saml2.requireSignedAuthnRequests` (on in
//    product by default) or the service provider's own metadata requires a
//    signature. `saml/request_signature.ts` is the policy and argues it. An
//    entityID nobody registered is still accepted in development — that half
//    of this decision stands.
//
// 4. **THE ASSERTION IS BUILT BY `saml2.ts` AND NOT BY THIS FILE.** That module
//    gained five options for this profile (a NameID format, a
//    SubjectConfirmationData, a session index, an authentication instant and an
//    issuer) rather than a second builder, for the reason its own header gives:
//    one assertion writer means one place where the element order, the
//    namespace and the signature location are decided, and those are exactly
//    what a service provider's parser is strict about. It also means the custom
//    SAML 2.0 attributes configured on `/admin/saml-attributes` reach an
//    assertion issued HERE with no wiring at all — the same line that puts them
//    in a WS-Trust or WS-Federation assertion puts them in this one, which is
//    the property that would have been lost by writing a second builder.
//
// 5. **THE RESPONSE IS SIGNED AS WELL AS THE ASSERTION, and both are
//    settings.** `saml2.signAssertion` and `saml2.signResponse` are ON by
//    default because that is what AD FS and Keycloak do and it is what a strict
//    service provider checks. Turning either off is a test case rather than a
//    mistake: a service provider that accepts an unsigned assertion has a hole
//    in it, and this is how somebody finds that out. On the HTTP Redirect
//    binding `signResponse` means the QUERY STRING signature of section
//    3.4.4.1, which is what a redirect response is really verified by — an XML
//    signature is there too and is not what that binding's verifier reads.
//
// 6. **THE ARTIFACT IS ONE-SHOT.** Section 3.6.4.1 requires that an artifact
//    be resolvable exactly once, and no lifetime setting can express that — so
//    resolving one DESTROYS it, and a second ArtifactResolve for the same
//    artifact gets the EMPTY response saml-core-2.0-os section 3.5.3 requires
//    (Success, no message) rather than the message again. It is the single
//    easiest thing to get wrong in this profile and the hardest to notice,
//    because the happy path passes either way. Until #160 that second answer
//    was a Requester status naming the reason, which section 3.5.3 does not
//    allow; the reason is the log line's and the error code's now.
// ===========================================================================

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape: `Saml2Sso` takes every module this file used to require (node's
// `zlib`, the XML parser, the realm and application registries,
// helpers, the SAML 2.0 builders, the SP-metadata reader, the session
// functions of `authn.js`, the issuance gate, `mode`, this directory's four
// libraries and the two cluster libraries) through its constructor, typed as
// `typeof` each module. Its routes are registered by `registerRoutes(app)`, in
// the order they always were. Loading the module does not call it (#50, R1):
// the module exports it, and `common/protocol_stack.ts` calls it at the point
// in the route order where requiring this module used to register the routes
// (rule 1). Since #50's R2 that root also BUILDS the instance; the module's
// old names are FACADES forwarding to it, for `admin-ui/admin.ts`,
// `saml11_sso.ts`, `logout/logout.ts` and the others, and a process without
// the root builds a default at load. The three stores stay module-level
// `realms.map()` declarations, which is where a store becomes per realm.
// ---------------------------------------------------------------------------

import zlib = require('zlib');
// TRUST REALMS: the stores below are partitioned by realm. It requires only
// config.js and error_codes.js here, so it cannot join a cycle and it
// registers no route, so its position is not a position at all.
import realms = require('../common/realms');
import ScriptIntegrity = require('../common/script_integrity');
import RedirectNotice = require('../common/redirect_notice');
// The other listeners SAML 2.0 is on, for its metadata (#472). A LEAF.
import listenerMap = require('../common/listener_map');
import xmldom = require('../common/xml_parser');
import ClosedSets = require('../common/closed_sets');
// Every signature and every cipher in this service is in one module since
// 2026-08-27. This file signs four documents and verifies two, and xml-crypto
// is no longer required here: `common/crypto.js` sits over the parent
// project's own signer, so a Response minted here canonicalizes with the same
// code the debugger uses to check it.
import stsCrypto = require('../common/crypto');
import app = require('../common/app');
import helpers = require('../common/helpers');
import signaturePolicy = require('../common/signature_policy');
import InstanceSlot = require('../common/instance_slot');
// The input validator. A LEAF (rule 3): it registers no route and closes no
// cycle.
import validation = require('../common/validation');
// Read per request rather than captured at require time, so that /admin/config
// and /admin-api can change what the next response says and how it is signed.
import config = require('../common/config');
// The error-code registry, a leaf: every refusal below is marked with its code
// on the response object, never in anything the service provider is sent.
import errorCodes = require('../common/error_codes');
// The one assertion writer. See decision 4.
import saml2 = require('./saml2');
// #523: this identity provider's one name, the realm's OAuth issuer.
import IssuerNames = require('../common/issuer_names');
import spMetadata = require('./sp_metadata');
// The TLS client certificate a SOAP caller presented (#37 follow-up), read the
// one way the service reads it. A library of `helpers`, `config` and
// `crypto`, so this require closes no cycle.
import mtls = require('../oauth-oidc/mtls');
// Whether a service provider's request is signed by it (#37). A library that
// registers nothing and requires only leaves.
import requestSignature = require('./request_signature');
// The audit log, for the one row per checked request signature (#37). A leaf
// that requires nothing that reaches back here.
import audit = require('../common/audit');
// What a signature that could not be made is thrown as, and the guard every
// route answers it through (#1865). A leaf.
import SigningFailure = require('./signing_failure');
// WHERE A BACK-CHANNEL REQUEST IS ANSWERED IN A SERVICE DEPLOYED AS CELLS
// (#98 D10): the artifact's tag, the cell holding a query's session, and the
// relay. Libraries that register no route.
import samlCells = require('./saml_cells');
import cellPlacement = require('../common/cell_placement');
import cells = require('../common/cells');
// The session, from the service that owns it. This profile starts none of its
// own: `beginAuthentication()` sends the browser to authn.js's screen and back.
import authn = require('../authn/authn');
// THE ROLE GATE. A LEAF (rule 3) requiring only `helpers`, `config` and
// `error_codes`, so it can be required from 10a without moving a route or
// closing a cycle — which is the whole reason `common/issuance_gate.js` exists
// rather than this module reaching into `xacml/` at 23c. An unfilled decider
// answers "allowed".
import gate = require('../common/issuance_gate');
// The application registry, which lives under ou=applications in the embedded
// directory. A library that registers no route, so requiring it here changes
// nothing about the route order this module's position in
// `common/protocol_stack.ts` fixes.
import applications = require('../common/applications');
// THE MODE, and four libraries beside this file (2026-09-12), each a leaf that
// registers nothing: the one reading of how a session authenticated, the
// configured signature algorithms and metadata organisation, the rule for
// where a response may be delivered, and the persona facts an assertion
// carries in each mode. Their headers argue them; none can move a route.
import mode = require('../common/mode');
import authnContext = require('./authn_context');
// The EAP class URIs (#736). A leaf; requiring it moves no route.
import PhishingResistance = require('../common/phishing_resistance');
import SsoConsent = require('../common/sso_consent');
import documentSettings = require('./document_settings');
// SAML 2.0's vocabularies, the AuthnRequest's attributes and the order of
// every element this file writes are the model's (#1579): see
// `saml/saml_model.ts`. A leaf.
import SamlModel = require('./saml_model');
// The certificate the back channel presents, as a metadata key (#248).
import listenerKeys = require('./listener_keys');
import returnAddress = require('./return_address');
import personAttributes = require('./person_attributes');
// THE LANGUAGE A PAGE IS DRAWN IN (#539): a library and a leaf, so it moves
// no route and closes no cycle. Only the pages a PERSON passes through use it
// — the hand-off pages, the sign-out pages and, since #1327, the refusals.
import PageLocale = require('../common/page_locale');
// THE ONE ERROR PAGE (#1326, #1327): `samlError()` draws it. A library that
// requires `audit`, `realms` and the page's language, none of which requires
// this module, so it closes no cycle and moves no route.
import ErrorPage = require('../common/error_page');
// A parameter given more than once (#3041): a leaf over `helpers` and
// `mode`, so it closes no cycle and moves no route.
import ProtocolRepeats = require('../common/protocol_repeats');
// The description page's shell and script (#584).
import DescriptionPages = require('../common/description_pages');
// THE CLUSTER CLAIM (2026-09-14, #46): the atomic "once" an artifact is spent
// through, so that two nodes against one store cannot both resolve it. A
// LIBRARY that registers no route and requires persistence lazily, so it
// neither moves a route nor closes a cycle. See resolveArtifact(), and the
// capability this file provides below for both profiles.
import clusterClaims = require('../cluster/cluster_claims');
import capabilities = require('../cluster/cluster_capabilities');
// THE ARTIFACT STORE'S ROW ON `/admin/caches` AND ITS BOUND (#614): a leaf
// over `config`, so this require closes no cycle and moves no route.
import cacheRegistry = require('../common/cache_registry');
import HttpStatus = require('../common/http_status');

// --- the vocabulary --------------------------------------------------------
// EVERY URI BELOW IS A TERM OF `models/saml/saml2.tsp` (#1579), asked for by
// name, so a value is written once and the model is its source.
const NS_SAMLP = SamlModel.term('saml2.namespace', 'protocol');

const NS_SAML = SamlModel.term('saml2.namespace', 'assertion');

// SAML V2.0 Metadata Profile for Algorithm Support Version 1.0 (#1368).
const NS_ALG = SamlModel.term('saml2.namespace', 'algorithmSupport');
const NS_MD = SamlModel.term('saml2.namespace', 'metadata');

const NS_DS = SamlModel.term('saml2.namespace', 'xmlSignature');

const NS_SOAP = SamlModel.term('saml2.namespace', 'soap');

/**
 * The SAML 2.0 HTTP-Redirect binding's URI.
 */
const BINDING_REDIRECT = SamlModel.term('saml2.binding', 'redirect');

/**
 * The SAML 2.0 HTTP-POST binding's URI.
 */
const BINDING_POST = SamlModel.term('saml2.binding', 'post');

/**
 * The SAML 2.0 HTTP-Artifact binding's URI.
 */
const BINDING_ARTIFACT = SamlModel.term('saml2.binding', 'artifact');

// THE HTTP-POST-SimpleSign BINDING (#37 follow-up; OASIS "SAML V2.0 HTTP POST
// 'SimpleSign' Binding"): the POST binding's form, with the message NOT
// enveloped-signed and a detached `Signature`/`SigAlg` pair over the form
// values instead — the Redirect binding's signature without its length limit.
// Accepted for AuthnRequest, LogoutRequest and LogoutResponse, answered on
// when a request or a consumed endpoint asks for it, and published.
/**
 * The SAML 2.0 HTTP-POST-SimpleSign binding's URI.
 */
const BINDING_SIMPLESIGN = SamlModel.term('saml2.binding', 'simpleSign');

/**
 * The SAML 2.0 SOAP binding's URI.
 */
const BINDING_SOAP = SamlModel.term('saml2.binding', 'soap');

// The bindings a Response may be delivered on: the model's `response` ones.
const RESPONSE_BINDINGS = SamlModel.terms('saml2.binding', 'response');

const STATUS_SUCCESS = SamlModel.term('saml2.status', 'Success');

const STATUS_REQUESTER = SamlModel.term('saml2.status', 'Requester');

const STATUS_RESPONDER = SamlModel.term('saml2.status', 'Responder');

const STATUS_NO_PASSIVE = SamlModel.term('saml2.status', 'NoPassive');

const STATUS_PARTIAL_LOGOUT = SamlModel.term('saml2.status', 'PartialLogout');

const STATUS_UNKNOWN_PRINCIPAL =
    SamlModel.term('saml2.status', 'UnknownPrincipal');

const STATUS_REQUEST_DENIED = SamlModel.term('saml2.status', 'RequestDenied');

const STATUS_INVALID_NAMEID_POLICY =
    SamlModel.term('saml2.status', 'InvalidNameIDPolicy');

const STATUS_AUTHN_FAILED = SamlModel.term('saml2.status', 'AuthnFailed');

const STATUS_NO_AUTHN_CONTEXT =
    SamlModel.term('saml2.status', 'NoAuthnContext');

const NAMEID_UNSPECIFIED = SamlModel.term('saml2.nameIdFormat', 'unspecified');

const NAMEID_TRANSIENT = SamlModel.term('saml2.nameIdFormat', 'transient');

const NAMEID_EMAIL = SamlModel.term('saml2.nameIdFormat', 'emailAddress');

// `SigAlg` is a QUERY PARAMETER of the HTTP Redirect binding
// (saml-bindings-2.0-os section 3.4.4.1), sent so the far end knows what to
// verify with. It was the constant SIG_RSA_SHA256 here until 2026-09-12 and is
// now read, per message, from `saml.signatureAlgorithm` through
// `document_settings.ts` — the SAME call that decides what the query string is
// signed with, so the string a verifier is told to use and the algorithm this
// service actually signs with still cannot drift apart. See redirectUrlFor().

// The NameID formats this identity provider ADVERTISES. It is not a list of
// what it will accept: a NameIDPolicy naming something outside this list is
// answered with the format it asked for (see nameIdFormatFor), because a
// service provider being handed back its own format is the behaviour worth
// exercising — unless that service provider's CONSUMED METADATA declares its
// formats and the one asked for is not among them, which is
// InvalidNameIDPolicy (#37, `nameIdPolicyProblem()`). The list is what goes in
// the metadata, and a service provider's configuration UI is usually built
// from exactly this.
/**
 * The NameID formats this identity provider advertises in its metadata.
 */
const NAMEID_FORMATS = SamlModel.terms('saml2.nameIdFormat', 'advertised');

// How the End-User authenticated, in SAML 2.0's vocabulary. **SINCE 2026-09-12
// THIS IS `saml/authn_context.ts` AND NOT A COPY HERE.** This file used to say
// it would not share the answer with `wsfed.ts` because a require from `saml/`
// into `ws-federation/` points the wrong way — which stays true, and is why the
// shared reading lives in THIS directory and `wsfed.ts` requires it. What the
// three copies had in common was a defect: every session that was not two
// factors or a key alone was called PasswordProtectedTransport, including a TLS
// client certificate, a Kerberos ticket, a federated sign-in and the
// unauthenticated session. See that file's header.

// A RequestedAuthnContext naming one of these is read as "a second factor is
// required", and the sign-in screen is asked for one rather than the request
// being refused. WS-Federation's `wauth` does the same with the same demand
// since 2026-09-17 (#36) — it used to refuse, on the argument that its own
// screen could not run the ceremony, which stopped being true when that
// profile moved onto this screen.
// The model's `mfaDemand` classes (#1579); AC_MULTIFACTOR is among them.
const AC_MFA_DEMANDS = SamlModel.terms('saml2.authnContext', 'mfaDemand');

// A RequestedAuthnContext naming the EAP phishing-resistant class URIs is
// read by common/phishing_resistance.ts (#736), not by a second list here.
// Comparison defaults to exact, so any named class can satisfy: a list that
// also names one of the classes above, or any other class, does not force
// a key. When the request names nothing, the assertion's class is unchanged.

const BASE_PATH = '/saml2';

const SSO_PATH = BASE_PATH + '/sso';

const SLO_PATH = BASE_PATH + '/slo';

const ARS_PATH = BASE_PATH + '/ars';

const METADATA_PATH = BASE_PATH + '/metadata';

// Identity-provider-initiated SSO (#189): an unsolicited Response,
// saml-profiles-2.0-os section 4.1.5.
const UNSOLICITED_PATH = BASE_PATH + '/unsolicited';

// The parameter an unsolicited link carries back from its ONE trip to the
// sign-in screen (#711) — a re-prompt for an allowed mechanism or a step-up
// on risk. See unsolicitedSignOn() for why it may live in the URL.
const REPROMPTED_PARAM = 'reprompted';

// The attribute authority (#189): the Assertion Query and Request profile's
// AttributeQuery, over SOAP (saml-profiles-2.0-os section 6).
const AA_PATH = BASE_PATH + '/aa';

// PER TRUST REALM. `realms.map()` is a Map that holds a separate one for each
// realm and hands out the ambient realm's — so every reader below is
// unchanged and every one of them is now realm-correct. In the default realm,
// and in a service with no realms defined, there is exactly one partition and
// this behaves as the plain Map it replaced. See common/realms.js.
const pendingRequests = realms.map({ persist: 'saml2_sso.pendingRequests',
                                     retain: 'age',
                                     // #333: the request's `expires`, ms.
                                     expiresAt: realms.expiryField('expires',
                                                                   1) });

// Artifact -> the message it stands for. See decision 6: resolving one deletes
// it, so this map is also the record of what has NOT been resolved yet.
//
// **KEYED BY `credentialDigest(artifact)`, NEVER BY THE ARTIFACT (#614).** The
// MessageHandle is the one secret in an artifact, and the artifact is only
// ever LOOKED UP here: minted, stashed, found once and deleted. So the key is
// its SHA-256, computed at the moment the artifact is minted and again at the
// moment it is presented, and no copy of the bearer value is in this map, in a
// heap snapshot, in an `sts_minted` row or in an `sts_changes` name. The VALUE
// stays whole — artifact resolution hands back the message itself
// (saml-bindings-2.0-os section 3.6.4), so there is nothing to digest it to.
// A row written under the old key shape is simply not found, and expires.
//
// **BOUNDED BY `saml2.maxArtifacts` PER REALM, AND FULL MEANS REFUSE.** It had
// a lifetime and no count, so a burst of sign-ins nobody resolved grew it
// without limit until the lifetime caught up. At the bound the expired go
// first and a store still full refuses the NEXT artifact rather than forget
// an unresolved one — `used_assertions`' stance: an artifact dropped before
// its service provider resolved it is a sign-in lost after it succeeded,
// which is worse than one refused before it is handed out. See deliver().
// PER TRUST REALM. `realms.map()` is a Map that holds a separate one for each
// realm and hands out the ambient realm's — so every reader below is
// unchanged and every one of them is now realm-correct. In the default realm,
// and in a service with no realms defined, there is exactly one partition and
// this behaves as the plain Map it replaced. See common/realms.js.
const artifacts = realms.map({ persist: 'saml2_sso.artifacts', retain: 'age',
                               // #333: the artifact's `expires`, ms.
                               expiresAt: realms.expiryField('expires', 1) });

// The artifact store's bound, read in the ambient realm.
function maxArtifacts(): number {
  helpers.log.debug("Entering maxArtifacts().");
  helpers.log.debug("Leaving maxArtifacts().");
  return Number(config.value('saml2.maxArtifacts'));
}

// Described to `/admin/caches` (#614, rule 3ap), in `docs/v1.3.x/caches.md`'s
// other protocols. A one-time value made to work once, so a `replay` store: its
// entries cannot be rebuilt. The key shown is the stored digest, clipped
// again by `digestKey()` so the page shows the same short form every other
// credential-keyed row does.
const artifactsCount = cacheRegistry.register({
  name: 'saml2.artifacts',
  title: 'SAML 2.0 artifacts',
  description: 'The messages SAML 2.0 artifacts stand for, until each is ' +
    'resolved once at the Artifact Resolution Service. Keyed by the ' +
    'SHA-256 of the artifact, never by the artifact.',
  owner: 'saml/saml2_sso.ts',
  scope: 'realm',
  kind: 'replay',
  persisted: true,
  hitMeaning: 'an artifact resolved',
  settings: ['saml2.maxArtifacts', 'saml2.artifactTtlS'],
  maxEntries: function (): number {
    return maxArtifacts();
  },
  bound: 'Enforced: saml2.maxArtifacts per realm. Expired artifacts are ' +
    'cleared at the bound; a store still full REFUSES the next artifact ' +
    'rather than forget an unresolved one.',
  lifetime: function (): string {
    return 'Until resolved once, or until saml2.artifactTtlS passes.';
  },
  // The artifacts `resolveArtifact()` would already refuse as expired.
  eject: cacheRegistry.realmMapEjector(realms, artifacts,
    function (held: any, key: unknown, now: number): boolean {
      return Number(held && held.expires) < now;
    }),
  entries: function (): unknown[] {
    return cacheRegistry.realmMapRows(realms, artifacts,
      function (held: any, key: unknown): object {
        return { key: cacheRegistry.digestKey(key),
                 validUntil: Number(held && held.expires) || null };
      });
  }
});

// ---------------------------------------------------------------------------
// WHICH SERVICE PROVIDER A PATH NAMES.
//
// `{sp}` is a URL PATH SEGMENT, and an entityID is usually a URL — so it cannot
// simply be the entityID. Two spellings are accepted and they cover between
// them everything anybody types:
//
//   * the entityID itself, percent-encoded, which is what a machine generates
//     and what `/admin/saml2` links to;
//   * a SLUG, which is the entityID when it is already safe in a path segment
//     and `app-<12 hex of its sha256>` when it is not — the same device
//     `applications.js`'s shortName() uses on an RDN, and for the same reason:
//     the short form is not the identity, it is a handle for it.
//
// The consequence to keep in mind is that a slug is NOT reversible, so
// resolving one means asking the registry which of the applications it holds
// has that slug. That is a scan, and it is a scan of a mock's in-memory
// directory rather than of anything expensive.
// ---------------------------------------------------------------------------
const SAFE_SEGMENT = /^[A-Za-z0-9._~-]{1,64}$/;

// The attributes. Written from the one user object, in the shape a SAML 2.0
// service provider reads: a full URI in `Name` with the NameFormat that says
// so, plus the short unqualified spellings that a great many service providers
// (Keycloak's own default mappers among them) are configured with instead.
//
// **The custom SAML 2.0 attributes from /admin/saml-attributes are NOT added
// here**, and that is the point: `buildSamlAssertion()` appends them to
// whatever this returns, filtered by name so that a configured attribute cannot
// displace one of these — see decision 4 and the note in saml2.ts. Adding them
// here as well would put every one of them in twice.
const CLAIM_NS = 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims';

const ATTRNAME_FORMAT_URI = SamlModel.term('saml2.attrNameFormat', 'uri');

const ATTRNAME_FORMAT_BASIC = SamlModel.term('saml2.attrNameFormat', 'basic');

// --- delivering it ----------------------------------------------------------
// Written with no regular expressions and nothing to escape, for the reason
// oauth2.js's ceremony script records: a backslash in a script that passes
// through a JavaScript string literal on its way out does not survive the trip.
const AUTOPOST_SCRIPT = [
  '(function () {',
  '  var f = document.getElementById("saml2-form");',
  '  if (f) { f.submit(); }',
  '})();',
  ''
].join('\n');

// ---------------------------------------------------------------------------
// SPENDING AN ARTIFACT ACROSS THE CLUSTER (2026-09-14, #46).
//
// The delete above is atomic in ONE process and nowhere else: `artifacts` is a
// `realms.map({ persist })`, so the delete reaches another node through the
// change log a moment later, and a service provider that retries its
// ArtifactResolve against a load balancer — or an attacker who read the
// artifact out of a browser history and races the service provider — can land
// both requests inside that moment on two nodes, and both would answer with the
// assertion. Section 3.6.4.1 allows one.
//
// So the in-memory check stays FIRST (the fast refusal for the common replay,
// and exactly the behaviour a single process always had), and an artifact this
// process still holds is then SPENT THROUGH `cluster_claims.claim()` before it
// is answered. On a postgres store that is one INSERT under the primary key, so
// exactly one node wins; on any other store it is this process's memory, which
// is as atomic as the delete it follows and changes nothing a single process
// did.
//
// The claim lives as long as the artifact could still be found by a node whose
// map has not caught up — its own remaining lifetime — plus CLAIM_SKEW_MS for
// two nodes' clocks disagreeing about when it expired. A store that cannot be
// asked REFUSES (fail closed, cluster_claims.js's rule): an artifact this
// service cannot prove unresolved is not one it may resolve. Nothing releases
// the claim: the delete above has already spent the artifact in this process
// whatever the answer, and a claim released where the map is not restored
// would only be a second node's licence to resolve it again.
// ---------------------------------------------------------------------------
import SamlProperties = require('./properties');
const CLAIM_SKEW_MS = SamlProperties.CLAIM_SKEW_MS;


interface Saml2SsoDeps {
  zlib: typeof zlib;
  realms: typeof realms;
  xmldom: typeof xmldom;
  stsCrypto: typeof stsCrypto;
  app: typeof app;
  helpers: typeof helpers;
  validation: typeof validation;
  config: typeof config;
  errorCodes: typeof errorCodes;
  saml2: typeof saml2;
  spMetadata: typeof spMetadata;
  mtls: typeof mtls;
  requestSignature: typeof requestSignature;
  audit: typeof audit;
  authn: typeof authn;
  gate: typeof gate;
  applications: typeof applications;
  mode: typeof mode;
  authnContext: typeof authnContext;
  documentSettings: typeof documentSettings;
  listenerKeys: typeof listenerKeys;
  returnAddress: typeof returnAddress;
  personAttributes: typeof personAttributes;
  clusterClaims: typeof clusterClaims;
  capabilities: typeof capabilities;
}

/**
 * The SAML 2.0 identity provider: the Web Browser SSO profile over the
 * Redirect, POST, SimpleSign and Artifact bindings, Single Logout, artifact
 * resolution, the attribute authority, the metadata, and a mock service
 * provider.
 */
class Saml2Sso {
  /**
   * Builds an instance over the modules it depends on.
   *
   * @param deps - the helpers, settings, the assertion builder, the sign-on
   * session, the registers and the SAML libraries this profile reads
   */
  constructor(private readonly deps: Saml2SsoDeps) {
    deps.helpers.log.debug("Entering Saml2Sso.constructor().");
    deps.helpers.log.debug("Leaving Saml2Sso.constructor().");
  }

  // What the composition root passes, from the real modules — what
  // loading this module passed before #50's R2.
  /**
   * Answers the real modules the composition root passes to the constructor.
   *
   * @returns the dependencies of a default instance
   */
  static defaultDeps(): Saml2SsoDeps {
    helpers.log.debug("Entering Saml2Sso.defaultDeps().");
    helpers.log.debug("Leaving Saml2Sso.defaultDeps().");
    return {
      zlib: zlib,
      realms: realms,
      xmldom: xmldom,
      stsCrypto: stsCrypto,
      app: app,
      helpers: helpers,
      validation: validation,
      config: config,
      errorCodes: errorCodes,
      saml2: saml2,
      spMetadata: spMetadata,
      mtls: mtls,
      requestSignature: requestSignature,
      audit: audit,
      authn: authn,
      gate: gate,
      applications: applications,
      mode: mode,
      authnContext: authnContext,
      documentSettings: documentSettings,
      listenerKeys: listenerKeys,
      returnAddress: returnAddress,
      personAttributes: personAttributes,
      clusterClaims: clusterClaims,
      capabilities: capabilities
    };
  }

  // How many artifacts are waiting to be resolved, for the console.
  /**
   * Answers how many artifacts are waiting to be resolved, for the console.
   *
   * @returns the count
   */
  // WHAT THIS REALM CAN VERIFY, PUBLISHED (#1368): the SAML V2.0 Metadata Profile
  // for Algorithm Support 1.0, inside md:Extensions, which a consumer that does
  // not know the profile ignores (SAML metadata section 2.3.1).
  private algorithmSupport(): string {
    const { config, stsCrypto } = this.deps;
    const { log, xmlEscape } = this.deps.helpers;
    log.debug("Entering Saml2Sso.algorithmSupport().");
    if (config.value('saml2.publishAlgorithmSupport') === false) {
      log.debug("Leaving Saml2Sso.algorithmSupport(). Off.");
      return '';
    }
    const digests: Record<string, any> = {};
    stsCrypto.xmlSignatureAlgorithms().digests.forEach(function (row: any) {
      digests[row.uri] = row;
    });
    const support = stsCrypto.signaturePolicy.xmlAlgorithmSupport(digests);
    const element = function (name: string, uri: string): string {
      return '<alg:' + name + ' xmlns:alg="' + NS_ALG + '" Algorithm="' +
        xmlEscape(uri) + '"/>';
    };
    const out = support.digests.map(function (uri: string) {
      return element('DigestMethod', uri);
    }).concat(support.signing.map(function (uri: string) {
      return element('SigningMethod', uri);
    })).join('');
    log.debug("Leaving Saml2Sso.algorithmSupport().");
    return out;
  }

  artifactCount(): number {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.artifactCount().");
    log.debug("Leaving Saml2Sso.artifactCount().");
    return artifacts.size;
  }

  // How many AuthnRequests are held for a sign-in, for the console.
  /**
   * Answers how many AuthnRequests are held for a sign-in, for the console.
   *
   * @returns the count
   */
  pendingRequestCount(): number {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.pendingRequestCount().");
    log.debug("Leaving Saml2Sso.pendingRequestCount().");
    return pendingRequests.size;
  }

  // Every route this profile answers, in the order the file always registered
  // them. The four handlers mounted twice are bound once.
  /**
   * Registers every route this profile answers under `/saml2`, in the order the
   * file always registered them.
   *
   * @param app - the shared express app
   */
  registerRoutes(app: typeof import('../common/app')): void {
    const { baseUrlOf, iso, log, xmlEscape } = this.deps.helpers;
    const self = this;
    log.debug("Entering Saml2Sso.registerRoutes().");
    // A SIGNATURE THAT COULD NOT BE MADE (#1865) is answered by the route it
    // happened under, never sent unsigned: an error page on a browser route,
    // a 500 on metadata, an unsigned Responder status with nothing in it on
    // the SOAP attribute authority. `SigningFailure.guard()` passes every
    // other error on untouched, and a synchronous answer stays synchronous.
    const toPage = function (req, res, failure) {
      log.debug("Entering Saml2Sso.registerRoutes.toPage().");
      log.debug("Leaving Saml2Sso.registerRoutes.toPage().");
      return self.signingFailedPage(res, failure, {});
    };
    const serveMetadata = SigningFailure.guard(this.serveMetadata.bind(this),
      function (req, res, failure) {
        log.debug("Entering Saml2Sso.registerRoutes.metadataFailed().");
        log.debug("Leaving Saml2Sso.registerRoutes.metadataFailed().");
        return self.metadataSigningFailed(res, failure);
      });
    const singleSignOn = SigningFailure.guard(this.singleSignOn.bind(this),
                                              toPage);
    const resolveArtifact = this.resolveArtifact.bind(this);
    const singleLogout = SigningFailure.guard(this.singleLogout.bind(this),
                                              toPage);
    // EVERY /saml2 ROUTE IS THE SAML 2.0 XML SURFACE (#2696): what it signs,
    // verifies, encrypts and decrypts follows saml2.*.
    // A test's stand-in registrar may have no `use`.
    if (typeof (app as any).use === 'function') {
      (app as any).use([BASE_PATH],
        signaturePolicy.xmlSurfaceMiddleware('saml2'));
    }
    // **THIS IS THE FIFTH SCRIPTED PAGE IN THIS SERVICE AND THE ARGUMENT IS
    // MADE AGAIN RATHER THAN BY ANALOGY**, which is what the root CLAUDE.md
    // asks for. `app.js` sets `script-src 'none'` on every response, and the
    // reason is in its own comment: it makes the family of reflected-content
    // problems moot rather than merely unlikely. The HTTP POST binding (section
    // 3.5) IS a self-submitting form — the message travels in the body of a
    // form POST, which is what keeps a response that can be several kilobytes
    // of signed XML out of a URL, a log and a Referer header — so there is no
    // version of this binding without one. The exception is the same shape as
    // the other four and no wider: `script-src` naming ONE resource by its
    // hash and the response's nonce, never `'self'` or `'unsafe-inline'`
    // (#2402). And the submit button is not a fallback nobody
    // sees — with scripting off the button IS the mechanism, so it is labelled
    // for a person rather than hidden.
    //
    // `form-action` is deliberately absent from the policy, here as everywhere:
    // the form posts to the assertion consumer service, which is by definition
    // another origin, and `form-action 'self'` would block the response from
    // ever reaching the service provider. The symptom is a sign-in that appears
    // to succeed while the service provider never hears anything.
    app.get(BASE_PATH + '/autopost.js', function (req, res) {
      log.debug("Serving the SAML 2.0 HTTP POST binding auto-post script.");
      res.set('Content-Security-Policy',
              app.contentSecurityPolicy({ 'style-src': null,
                                                                     'img-src':
                                                                       null }));
      res.type('application/javascript')
         .set('Cache-Control', 'no-store')
         .send(AUTOPOST_SCRIPT);
    });

    // THE DESCRIPTION PAGE (#584): a path no specification defines, this
    // service's own documentation for a person, drawn in the browser from
    // the view its shell carries (`common/description_pages.ts`). Its JSON
    // form is new with #584 — `?format=json`, or an Accept preferring
    // JSON — and is that view. `GET /saml2/sso` and `GET /saml2/ars` below
    // are a specification's endpoints and are not converted.
    app.get(BASE_PATH, function (req, res) {
      log.debug("Entering the SAML 2.0 description page.");
      const view = self.descriptionView(req);
      if (DescriptionPages.asksForJson(req,
            String(req.query.format || '').toLowerCase() === 'json')) {
        res.status(HttpStatus.OK).set('Cache-Control', 'no-store').json(view);
        log.debug("Leaving the SAML 2.0 description page. JSON.");
        return;
      }
      DescriptionPages.send(req, res, { base: BASE_PATH,
        title: 'SAML 2.0 — Web Browser SSO', view: view });
      log.debug("Leaving the SAML 2.0 description page.");
    });
    // Its script (#584): the description pages' one bundle, on this
    // application's own path so a listener of its own serves it (#472).
    app.get(DescriptionPages.scriptPath(BASE_PATH), function (req, res) {
      log.debug("Entering the SAML 2.0 description page's script.");
      DescriptionPages.script(req, res);
      log.debug("Leaving the SAML 2.0 description page's script.");
    });

    app.get(METADATA_PATH, serveMetadata);
    app.get(METADATA_PATH + '/:sp', serveMetadata);

    // Each door that refuses a repeated parameter in its own shape is
    // declared to `common/protocol_repeats.ts` on the line that registers it;
    // every other path here is refused by its prefix-wide check (#3077).
    app.get(ProtocolRepeats.door('GET', SSO_PATH), singleSignOn);
    app.get(ProtocolRepeats.door('GET', SSO_PATH + '/:sp'), singleSignOn);
    // The HTTP POST binding (section 3.5). The one thing to know about it is
    // decision 2: this handler holds the request and turns it into a GET,
    // because the session cookie is SameSite=Lax and does not arrive on a
    // cross-site POST.
    app.post(ProtocolRepeats.door('POST', SSO_PATH), singleSignOn);
    app.post(ProtocolRepeats.door('POST', SSO_PATH + '/:sp'), singleSignOn);

    // IDENTITY-PROVIDER-INITIATED SSO (#189): a GET a link on this service,
    // or a portal, sends a browser to; see unsolicitedSignOn().
    const unsolicitedSignOn = SigningFailure.guard(
      this.unsolicitedSignOn.bind(this), toPage);
    app.get(ProtocolRepeats.door('GET', UNSOLICITED_PATH), unsolicitedSignOn);
    app.get(ProtocolRepeats.door('GET', UNSOLICITED_PATH + '/:sp'),
            unsolicitedSignOn);

    // THE ATTRIBUTE AUTHORITY (#189), SOAP like the resolver below.
    const attributeQuery = SigningFailure.guard(
      this.attributeQuery.bind(this), function (req, res, failure) {
        log.debug("Entering Saml2Sso.registerRoutes.queryFailed().");
        log.debug("Leaving Saml2Sso.registerRoutes.queryFailed().");
        return self.soapSigningFailed(req, res, failure);
      });
    app.post(AA_PATH, attributeQuery);
    app.post(AA_PATH + '/:sp', attributeQuery);

    app.post(ARS_PATH, resolveArtifact);
    app.post(ARS_PATH + '/:sp', resolveArtifact);
    // A GET on the artifact resolution service is a person who clicked it, and
    // answering "Cannot POST" would send them looking for a typo.
    app.get(ARS_PATH, function (req, res) {
      log.debug("Entering the artifact resolution service description page.");
      // The base this request reached — global.publicBaseUrl when that is set —
      // rather than the literal http://localhost:8081 this example carried
      // until 2026-09-12, which was wrong for every deployment but one.
      const base = baseUrlOf(req);
      self.sendPage(res, 200, 'Artifact Resolution Service — SAML 2.0',
             '<h1>Artifact Resolution Service</h1><p class="sub">SOAP over ' +
             'HTTP (saml-bindings-2.0-os section 3.2.3), at <code>' +
             ARS_PATH + '</code></p><p>This endpoint takes a POST whose body ' +
             'is a SOAP 1.1 envelope carrying a ' +
             '<code>&lt;samlp:ArtifactResolve&gt;</code>, and answers with ' +
             'one carrying a <code>&lt;samlp:ArtifactResponse&gt;</code> ' +
             'with the message inside it. It is a BACK CHANNEL: the browser ' +
             'never touches it, which is the whole point of the artifact ' +
             'profile — the assertion never passes through the user agent at ' +
             'all.</p><h2>By hand</h2><pre>' + xmlEscape(
               'curl -s -X POST ' + base + ARS_PATH + " \\\n  -H " +
               "'Content-Type: text/xml; charset=utf-8' -H 'SOAPAction: " +
               "\"\"' \\\n  -d '<soap:Envelope xmlns:soap=\"" + NS_SOAP +
                 "\"><soap:Body>" +
               '<samlp:ArtifactResolve xmlns:samlp="' + NS_SAMLP +
                 '" xmlns:saml="' +
               NS_SAML + '" ' +
               'ID="_1" Version="2.0" IssueInstant="' + iso(0) + '">' +
               '<saml:Issuer>https://sp.example.com/saml</saml:Issuer>' +
               '<samlp:Artifact>THE-SAMLart-VALUE</samlp:Artifact>' +
               "</samlp:ArtifactResolve></soap:Body></soap:Envelope>'") +
                 '</pre><div ' +
             'class="meta"><div>An artifact resolves EXACTLY ONCE — section ' +
             '3.6.4.1 — so running that command twice with the same artifact ' +
             'is refused the second time, by design. It also expires: ' +
             '<code>saml2.artifactTtlS</code>.</div></div>');
      log.debug("Leaving the artifact resolution service description page.");
    });

    app.get(ProtocolRepeats.door('GET', SLO_PATH), singleLogout);
    app.get(ProtocolRepeats.door('GET', SLO_PATH + '/:sp'), singleLogout);
    app.post(ProtocolRepeats.door('POST', SLO_PATH), singleLogout);
    app.post(ProtocolRepeats.door('POST', SLO_PATH + '/:sp'), singleLogout);

    log.debug("Leaving Saml2Sso.registerRoutes().");
  }

  // The AuthnRequest interrupted by the sign-in screen, and the AuthnRequest
  // that arrived by POST and has to become a GET before the session cookie is
  // visible. One map for both, because they are the same thing: a request this
  // service is holding while the browser goes somewhere and comes back.
  //
  // `saml2.requestTtlMin` since 2026-09-12 (it was the constant REQUEST_TTL_MS,
  // ten minutes, and the refusal said "ten minutes" in words). Read per use so
  // the console can change it, and the refusal is built from the value.
  private requestTtlMs() {
    const { config } = this.deps;
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.requestTtlMs().");
    log.debug("Leaving Saml2Sso.requestTtlMs().");
    return Number(config.value('saml2.requestTtlMin')) * 60 * 1000;
  }

  /**
   * Answers the path segment an application identifier is written as: itself
   * when it is a safe segment, otherwise `app-` and a short SHA-256 digest.
   *
   * @param identifier - the application's identifier
   * @returns the segment
   */
  slugOf(identifier) {
    const { stsCrypto } = this.deps;
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.slugOf().");
    const text = String(identifier == null ? '' : identifier);
    if (SAFE_SEGMENT.test(text)) {
      log.debug("Leaving Saml2Sso.slugOf().");
      return text;
    }
    log.debug("Leaving Saml2Sso.slugOf().");
    return 'app-' + stsCrypto.digest('sha256', text, 'hex').slice(0, 12);
  }

  // The entityID a path segment names, and whether this service had heard of
  // it. It never answers "no such service provider" itself: a segment that
  // matches nothing is taken to BE an entityID, which is what makes the
  // metadata endpoint answer for anything asked of it in development — and
  // what `refusedUnregistered()` turns into a 404 in product (decision 1).
  private entityIdFromSegment(segment) {
    const { applications } = this.deps;
    const { log } = this.deps.helpers;
    const self = this;
    log.debug("Entering Saml2Sso.entityIdFromSegment(). segment=" +
              (segment || '(none)'));
    const text = String(segment == null ? '' : segment).trim();
    if (!text) {
      log.debug("Leaving Saml2Sso.entityIdFromSegment(). The unscoped " +
                "endpoint.");
      return { entityId: '', known: false, unscoped: true };
    }
    // Express has already percent-decoded the parameter, so an entityID that
    // was encoded into the path arrives whole here.
    const direct = applications.get(text);
    if (direct) {
      log.debug("Leaving Saml2Sso.entityIdFromSegment(). It is a known " +
                "identifier.");
      return { entityId: text, known: true, unscoped: false };
    }
    // A slug, then — which has to be looked for, because it cannot be reversed.
    const match = applications.list().filter(function (row) {
      return self.slugOf(row.identifier) === text;
    })[0];
    if (match) {
      log.debug("Leaving Saml2Sso.entityIdFromSegment(). A slug for " +
                match.identifier +
                ".");
      return { entityId: match.identifier, known: true, unscoped: false };
    }
    log.debug("Leaving Saml2Sso.entityIdFromSegment(). Nothing here knows " +
              "it; it IS the entityID.");
    return { entityId: text, known: false, unscoped: false };
  }

  // IS THE SEGMENT A REGISTERED SAML 2.0 SERVICE PROVIDER (#112)? An entry
  // of the kind, or one DECLARED for the SAML 2.0 family
  // (`appAllowedProtocol`) — not merely any application whose slug matches,
  // because an OAuth client's name is not a service provider this identity
  // provider has agreed to publish itself to.
  //
  // AND, IN PRODUCT, ONE SOMEBODY REGISTERED (#496): `appRegisteredBy` on
  // the entry, #494's word. A development sighting writes the
  // `saml2-service-provider` kind onto an entry, so the kind alone let an
  // entry development had merely seen through every per-SP path in product.
  private isRegisteredServiceProvider(entityId): boolean {
    const { applications, mode } = this.deps;
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.isRegisteredServiceProvider().");
    const record: any = entityId ? applications.get(entityId) : null;
    const answer = !!record &&
      (mode.issuesToUnregisteredApplications() ||
       !!String(record.registeredBy || '')) &&
      ((record.kinds || []).indexOf('saml2-service-provider') >= 0 ||
       applications.declaredFamiliesOf(record).indexOf('saml2') >= 0);
    log.debug("Leaving Saml2Sso.isRegisteredServiceProvider(). " + answer);
    return answer;
  }

  // THE PER-SERVICE-PROVIDER PATHS ANSWER ONLY FOR A REGISTERED ONE, IN
  // PRODUCT (#112, `mode.publishesMetadataForUnregisteredProviders()`):
  // `/saml2/metadata/{sp}`, `/saml2/sso/{sp}`, `/saml2/slo/{sp}` and
  // `/saml2/ars/{sp}`. A 404 sent HERE, text/plain and `no-store`, with
  // `STS-SAML-0082` — not Express's own 404 body, which is what tells an
  // unrouted path apart (the root CLAUDE.md), and this path IS routed.
  // Development answers for anything, decision 1. True when it answered.
  private refusedUnregistered(res, scoped, path): boolean {
    const { errorCodes, mode } = this.deps;
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.refusedUnregistered(). " + path);
    if (!scoped.entityId || mode.publishesMetadataForUnregisteredProviders() ||
        this.isRegisteredServiceProvider(scoped.entityId)) {
      log.debug("Leaving Saml2Sso.refusedUnregistered(). Answered for.");
      return false;
    }
    errorCodes.mark(res, 'STS-SAML-0082');
    res.status(HttpStatus.NOT_FOUND)
       .type('text/plain')
       .set('Cache-Control', 'no-store')
       // The name as ClosedSets.saidName() says one: a caller's markup is
       // percent-encoded rather than repeated.
       .send('There is no SAML 2.0 service provider registered here as ' +
             ClosedSets.saidName(scoped.entityId) + ', so ' + path +
             ' has nothing to answer ' +
             'for it. This identity provider publishes itself only to a ' +
             'service provider an operator registered (product mode).\n');
    log.debug("Leaving Saml2Sso.refusedUnregistered(). 404.");
    return true;
  }

  // THIS IDENTITY PROVIDER'S entityID (#523): the realm's OAuth issuer, at
  // the base of the request being answered — the <saml:Issuer> of every
  // Response and assertion, the metadata's entityID and the artifact
  // SourceID's input, one string for every service provider and the same one
  // every JWT carries as `iss`. It was `saml2.entityId`, per service provider
  // as `<entityId>:<sp>` with `saml2.perApplicationEntityId` (#494, decision
  // 1), both retired with no override (rcbj). There is always a name, so
  // nothing here refuses for want of one (STS-SAML-0004 is retired).
  /**
   * The SAML 2.0 description page's view (#584): the identity provider,
   * its endpoints' paths and the generic endpoints at the base this request
   * reached. It is the page's JSON form too.
   *
   * @param req - the request
   * @returns the view
   */
  descriptionView(req) {
    const { baseUrlOf, log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.descriptionView().");
    const base = baseUrlOf(req);
    const where = this.endpointsFor(base, '');
    log.debug("Leaving Saml2Sso.descriptionView().");
    return {
      kind: 'saml2',
      idpEntityId: this.idpEntityId(),
      base: base,
      paths: { sso: SSO_PATH, ars: ARS_PATH, slo: SLO_PATH,
               unsolicited: UNSOLICITED_PATH, aa: AA_PATH,
               metadata: METADATA_PATH },
      generic: { sso: where.sso, slo: where.slo, ars: where.ars }
    };
  }

  /**
   * Answers this identity provider's entityID: the realm's OAuth issuer at
   * the ambient request's base (#523).
   *
   * @returns the entityID
   */
  idpEntityId() {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.idpEntityId().");
    const out = IssuerNames.issuer();
    log.debug("Leaving Saml2Sso.idpEntityId(). " + out);
    return out;
  }


  // Where this service provider's endpoints live. One function so that the
  // metadata document and the handlers cannot disagree about a URL — the
  // failure that produces is a service provider configured from a document,
  // posting to a path nothing serves, and a 404 that looks like the identity
  // provider is down.
  /**
   * Answers where a service provider's endpoints live, for the metadata and the
   * handlers alike.
   *
   * @param base - the realm's base URL
   * @param spEntityId - the service provider's entityID
   * @returns the `sso`, `slo`, `ars`, `aa`, `unsolicited` and `metadata`
   *   URLs
   */
  endpointsFor(base, spEntityId) {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.endpointsFor().");
    const suffix = spEntityId ? '/' +
                   encodeURIComponent(this.slugOf(spEntityId)) : '';
    log.debug("Leaving Saml2Sso.endpointsFor().");
    return {
      sso: base + SSO_PATH + suffix,
      slo: base + SLO_PATH + suffix,
      ars: base + ARS_PATH + suffix,
      aa: base + AA_PATH + suffix,
      unsolicited: base + UNSOLICITED_PATH + suffix,
      metadata: base + METADATA_PATH + suffix
    };
  }

  // ---------------------------------------------------------------------------
  // THE REGISTRY.
  //
  // Every entityID this profile answers for gets an application entry, and this
  // is the one place that happens. `counts` is the argument that matters:
  // `applications.seen()` counts an AUTHENTICATION unless told otherwise, and
  // an AuthnRequest arriving is not one — the person may never sign in. So the
  // request records the sighting with `counts: false` and the RESPONSE, which
  // is the moment this service has decided to tell that service provider who
  // somebody is, records the authentication.
  // ---------------------------------------------------------------------------
  private recordServiceProvider(detail) {
    const { applications, config } = this.deps;
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.recordServiceProvider(). identifier=" +
              (detail.identifier || '(none)'));
    if (!config.value('saml2.autocreateApplications')) {
      log.debug("Leaving Saml2Sso.recordServiceProvider(). " +
                "saml2.autocreateApplications is off.");
      return null;
    }
    const record = applications.seen(detail);
    log.debug("Leaving Saml2Sso.recordServiceProvider().");
    return record;
  }

  // What the registry already knows about this service provider, as plain
  // fields. Absent everywhere the directory is (see applications.js's header —
  // without ldap_server.js there is no registry at all), so every caller has to
  // cope with an empty object rather than with null.
  private fieldsOf(spEntityId) {
    const { applications } = this.deps;
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.fieldsOf().");
    const row = spEntityId ? applications.get(spEntityId) : null;
    log.debug("Leaving Saml2Sso.fieldsOf().");
    return (row && row.fields) || {};
  }

  // ---------------------------------------------------------------------------
  // A SERVICE PROVIDER'S SIGNATURE (#37). Decision 3, and
  // `saml/request_signature.ts` for the policy; what is here is the plumbing
  // this file owns — the raw query string, the one implicit anchor, and the
  // audit row.
  // ---------------------------------------------------------------------------

  // The query string EXACTLY AS IT ARRIVED, without the '?'. `req.query` is
  // decoded, and a Redirect-binding signature is over the encoded octets.
  private rawQueryOf(req): string {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.rawQueryOf().");
    const url = String(req.originalUrl || req.url || '');
    const at = url.indexOf('?');
    log.debug("Leaving Saml2Sso.rawQueryOf().");
    return at < 0 ? '' : url.slice(at + 1);
  }

  // Assess one message's signature, write the audit row, and say whether to
  // refuse. `what` is the root element's local name.
  private checkSignature(req, base, opts): any {
    const { audit, requestSignature, spMetadata } = this.deps;
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.checkSignature(). " + opts.what);
    const fields = this.fieldsOf(opts.spEntityId);
    // EXPIRED METADATA FIRST (#37 follow-up): a service provider whose
    // consumed metadata is past its effective validUntil is not believed
    // about anything — its keys and endpoints are the expired document's —
    // so its messages are refused, in every mode, before the signature is
    // looked at. A stale document still works; the refresher replaces it.
    // A service provider with NO consumed metadata starts an MDQ lookup the
    // request never waits on (`sp_metadata.ts`) — which, for an entityID
    // nobody registered, in product is made only with a realm trust anchor
    // and registers only an answer that verifies against one (#112).
    const fresh = spMetadata.freshness(fields);
    if (fresh.state === 'none' && opts.spEntityId &&
        !fields.samlSpMetadataUrl) {
      spMetadata.queueMdqLookup(opts.spEntityId);
    }
    if (fresh.state === 'expired') {
      const expired = {
        signed: false, outcome: 'metadata-expired', binding: '',
        sigAlg: '', weak: false, why: fresh.why, errorCode: 'STS-SAML-0074',
        keyInfoCertificate: '', registered: 0
      };
      audit.audit({
        action: 'saml2.request.signature', outcome: 'refused',
        errorCode: 'STS-SAML-0074', protocol: 'SAML 2.0', channel: 'http',
        target: String(opts.spEntityId || ''),
        summary: 'The ' + opts.what + ' from "' + opts.spEntityId + '" was ' +
                 'refused: ' + fresh.why,
        detail: { message: opts.what, outcome: expired.outcome,
                  expiresAt: fresh.expiresAt }
      });
      log.warn('saml2: refused the ' + opts.what + ' from "' +
               opts.spEntityId + '": ' + fresh.why + '.');
      log.debug("Leaving Saml2Sso.checkSignature(). Metadata expired.");
      return { assessment: expired, observed: '',
               summary: 'metadata-expired - -',
               refusal: { refuse: true, errorCode: 'STS-SAML-0074',
                          title: 'This service provider\'s metadata has ' +
                                 'expired',
                          why: 'The metadata registered for "' +
                               opts.spEntityId + '" expired at ' +
                               fresh.expiresAt + ' (its validUntil), so ' +
                               'nothing it sends is accepted until it is ' +
                               'refreshed — press Refresh or upload a newer ' +
                               'document on the SAML 2.0 page.' } };
    }
    const assessment = requestSignature.assess({
      binding: req.method === 'POST' ? 'post' : 'redirect',
      rawQuery: this.rawQueryOf(req),
      params: opts.params,
      xml: opts.xml,
      rootLocalName: opts.what,
      messageField: opts.field,
      fields: fields
    });
    const refusal = requestSignature.refusal(assessment, fields);
    const registered = requestSignature.registeredCertificates(fields);
    // THE OBSERVED CERTIFICATE: what this request carried, when it is not
    // already trusted. Written onto the entry by the sighting at step 3, never
    // onto samlSigningCertificate.
    const observed = assessment.keyInfoCertificate &&
      registered.indexOf(assessment.keyInfoCertificate) < 0
      ? assessment.keyInfoCertificate : '';
    audit.audit({
      action: 'saml2.request.signature',
      outcome: refusal.refuse ? 'refused' : 'success',
      errorCode: refusal.refuse ? refusal.errorCode : '',
      protocol: 'SAML 2.0', channel: 'http',
      target: String(opts.spEntityId || ''),
      summary: 'The ' + opts.what + ' from "' +
               (opts.spEntityId || '(unnamed)') + '": signature ' +
               assessment.outcome +
               (assessment.binding ? ' (' + assessment.binding + ' binding, ' +
                                     (assessment.sigAlg || 'no SigAlg') + ')'
                                   : '') +
               (refusal.refuse ? ' — refused' : ''),
      detail: { message: opts.what, outcome: assessment.outcome,
                binding: assessment.binding, sigAlg: assessment.sigAlg,
                weak: assessment.weak, registered: registered.length,
                observedCertificate: !!observed, why: assessment.why }
    });
    if (refusal.refuse) {
      log.warn('saml2: refused the ' + opts.what + ' from "' +
               (opts.spEntityId || '(unnamed)') + '": ' + refusal.why);
    } else if (assessment.outcome !== 'unsigned') {
      log.info('saml2: the ' + opts.what + ' from "' +
               (opts.spEntityId || '(unnamed)') + '" is signed — ' +
               assessment.why + '.');
    }
    log.debug("Leaving Saml2Sso.checkSignature(). " + assessment.outcome +
              (refusal.refuse ? ', refused' : ''));
    return { assessment: assessment, refusal: refusal, observed: observed,
             summary: requestSignature.summary(assessment) };
  }

  // ---------------------------------------------------------------------------
  // THE CONSUMED ENDPOINTS (#37). `samlAcsEndpoint` and `samlSloEndpoint` hold
  // one endpoint per value with the URL last; see their schema rows.
  // ---------------------------------------------------------------------------
  private acsEndpointsOf(fields): any[] {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.acsEndpointsOf().");
    const values = Array.isArray(fields.samlAcsEndpoint)
      ? fields.samlAcsEndpoint
      : (fields.samlAcsEndpoint ? [fields.samlAcsEndpoint] : []);
    const out = values.map(function (value) {
      const parts = String(value).trim().split(/\s+/);
      return parts.length < 4 ? null : {
        index: parts[0] === '-' ? '' : parts[0],
        isDefault: parts[1],
        binding: parts[2],
        location: parts.slice(3).join(' ')
      };
    }).filter(function (one) { return !!one; });
    log.debug("Leaving Saml2Sso.acsEndpointsOf(). " + out.length);
    return out;
  }

  private sloEndpointsOf(fields): any[] {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.sloEndpointsOf().");
    const values = Array.isArray(fields.samlSloEndpoint)
      ? fields.samlSloEndpoint
      : (fields.samlSloEndpoint ? [fields.samlSloEndpoint] : []);
    const out = values.map(function (value) {
      const parts = String(value).trim().split(/\s+/);
      return parts.length < 2 ? null : {
        binding: parts[0], location: parts[1],
        responseLocation: parts[2] || ''
      };
    }).filter(function (one) { return !!one; });
    log.debug("Leaving Saml2Sso.sloEndpointsOf(). " + out.length);
    return out;
  }

  // Can this identity provider deliver on that binding?
  private deliverable(binding): boolean {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.deliverable().");
    log.debug("Leaving Saml2Sso.deliverable().");
    return binding === BINDING_POST || binding === BINDING_REDIRECT ||
           binding === BINDING_ARTIFACT || binding === BINDING_SIMPLESIGN;
  }

  // ---------------------------------------------------------------------------
  // WHICH REGISTERED ASSERTION CONSUMER SERVICE ANSWERS THIS REQUEST, when the
  // service provider's metadata has been consumed (#37). saml-core-2.0-os
  // section 3.4.1 and saml-metadata-2.0-os section 2.2.3, in that order:
  //
  //   * AssertionConsumerServiceIndex names an endpoint: that endpoint, on its
  //     own binding. An index nothing registered is refused (STS-SAML-0069).
  //   * AssertionConsumerServiceURL: it must be one of the registered
  //     locations — IN EVERY MODE, because consuming the metadata was an
  //     operator's registration and a request naming another address is
  //     asking for a response somewhere that registration does not cover
  //     (STS-SAML-0070). The endpoint on the requested ProtocolBinding is
  //     preferred; a URL registered only on another binding is answered on
  //     the binding the request asked for.
  //   * neither: the DEFAULT endpoint — isDefault="true", else the first not
  //     marked false, else the first — among those on the requested
  //     ProtocolBinding if it named one, and among those this identity
  //     provider can deliver on.
  //
  // `{ consumed: false }` when there is nothing consumed, and the caller goes
  // on exactly as it always did.
  // ---------------------------------------------------------------------------
  private registeredAcsFor(request, fields): any {
    const { log } = this.deps.helpers;
    const self = this;
    log.debug("Entering Saml2Sso.registeredAcsFor().");
    const endpoints = this.acsEndpointsOf(fields);
    if (!endpoints.length) {
      log.debug("Leaving Saml2Sso.registeredAcsFor(). Nothing consumed.");
      return { consumed: false };
    }
    if (request.acsIndex !== '') {
      const byIndex = endpoints.filter(function (one) {
        return one.index === String(request.acsIndex);
      })[0];
      if (!byIndex || !this.deliverable(byIndex.binding)) {
        log.debug("Leaving Saml2Sso.registeredAcsFor(). Unknown index.");
        return { consumed: true, ok: false, errorCode: 'STS-SAML-0069',
                 why: 'The AuthnRequest names AssertionConsumerServiceIndex ' +
                      '"' + request.acsIndex + '", and ' +
                      (byIndex
                        ? 'that endpoint\'s binding (' + byIndex.binding +
                          ') is not one this identity provider delivers on.'
                        : 'no AssertionConsumerService in this service ' +
                          'provider\'s consumed metadata has that index. The ' +
                          'registered indexes are: ' +
                          endpoints.map(function (one) {
                            return one.index || '(none)';
                          }).join(', ') + '.') };
      }
      log.debug("Leaving Saml2Sso.registeredAcsFor(). By index.");
      return { consumed: true, ok: true, url: byIndex.location,
               binding: byIndex.binding,
               from: 'AssertionConsumerServiceIndex ' + request.acsIndex +
                     ' in the consumed metadata' };
    }
    const asked = String(request.protocolBinding || '');
    if (request.acsUrl) {
      const same = endpoints.filter(function (one) {
        return one.location === request.acsUrl;
      });
      if (!same.length) {
        log.debug("Leaving Saml2Sso.registeredAcsFor(). URL not registered.");
        return { consumed: true, ok: false, errorCode: 'STS-SAML-0070',
                 why: 'The AssertionConsumerServiceURL "' + request.acsUrl +
                      '" is not one of the ' + endpoints.length +
                      ' assertion consumer service(s) in this service ' +
                      'provider\'s consumed metadata, and a response goes ' +
                      'only where that registration says (compared exactly, ' +
                      'in every mode). Refresh or re-upload the metadata if ' +
                      'the service provider has a new endpoint.' };
      }
      const exact = same.filter(function (one) {
        return !asked || one.binding === asked;
      })[0];
      log.debug("Leaving Saml2Sso.registeredAcsFor(). By URL.");
      return { consumed: true, ok: true, url: request.acsUrl,
               binding: exact ? exact.binding : (asked || same[0].binding),
               from: 'the request, and it is registered in the consumed ' +
                     'metadata' };
    }
    const candidates = endpoints.filter(function (one) {
      return self.deliverable(one.binding) &&
             (!asked || one.binding === asked);
    });
    const chosen = candidates.filter(function (one) {
      return one.isDefault === 'true';
    })[0] || candidates.filter(function (one) {
      return one.isDefault !== 'false';
    })[0] || candidates[0];
    if (!chosen) {
      log.debug("Leaving Saml2Sso.registeredAcsFor(). No usable default.");
      return { consumed: true, ok: false, errorCode: 'STS-SAML-0072',
               why: 'The AuthnRequest names no assertion consumer service, ' +
                    'and none of the ' + endpoints.length + ' in this ' +
                    'service provider\'s consumed metadata is on a binding ' +
                    'this identity provider delivers on' +
                    (asked ? ' that is also the ProtocolBinding asked for (' +
                             asked + ')' : '') + '.' };
    }
    log.debug("Leaving Saml2Sso.registeredAcsFor(). The default.");
    return { consumed: true, ok: true, url: chosen.location,
             binding: chosen.binding,
             from: 'the default assertion consumer service in the consumed ' +
                   'metadata' };
  }

  // The NameIDFormats a service provider's consumed metadata declares.
  private declaredNameIdFormats(fields): string[] {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.declaredNameIdFormats().");
    const raw = fields.samlSpNameIdFormat;
    const list = Array.isArray(raw) ? raw : (raw ? [raw] : []);
    log.debug("Leaving Saml2Sso.declaredNameIdFormats().");
    return list.map(function (one) {
      return String(one).trim();
    }).filter(function (one) {
      return one !== '';
    });
  }

  // saml-core-2.0-os section 3.4.1.1: a NameIDPolicy the identity provider
  // cannot satisfy is answered InvalidNameIDPolicy. That is decided here ONLY
  // for a service provider whose consumed metadata declares its formats — for
  // everybody else a format asked for is a format answered, which is the
  // behaviour this profile exists to exercise. `unspecified` is always
  // acceptable: it asks for nothing in particular.
  private nameIdPolicyProblem(request, fields): string {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.nameIdPolicyProblem().");
    const asked = String(request.nameIdFormat || '');
    const declared = this.declaredNameIdFormats(fields);
    if (!asked || !declared.length || declared.indexOf(asked) >= 0 ||
        asked === NAMEID_UNSPECIFIED) {
      log.debug("Leaving Saml2Sso.nameIdPolicyProblem(). Acceptable.");
      return '';
    }
    log.debug("Leaving Saml2Sso.nameIdPolicyProblem(). Not declared.");
    return 'The NameIDPolicy asks for Format "' + asked + '", and this ' +
           'service provider\'s consumed metadata declares only ' +
           declared.join(', ') + '.';
  }

  // --- reading a message off the wire ----------------------------------------
  // Both bindings, one function. The difference between them is entirely in the
  // ENCODING and in where the signature lives:
  //
  //   HTTP Redirect (3.4)  SAMLRequest is DEFLATE (raw, no zlib header) then
  //                        base64 then URL-encoded, and the signature is a
  //                        DETACHED one over the query string in `Signature`,
  //                        with `SigAlg` naming the algorithm.
  //   HTTP POST (3.5)      SAMLRequest is base64 of the XML with no
  //                        compression, and the signature is an enveloped
  //                        ds:Signature INSIDE the document.
  //
  // The decode accepts either shape whichever binding it arrived on, and that
  // is deliberate: a service provider that DEFLATEs a POST-binding message is
  // out of profile and is also common, and refusing it would produce "invalid
  // request" where the useful answer is the assertion it was asking for. What
  // is NOT guessed at is which binding it was — that comes from the HTTP
  // method.
  // ---------------------------------------------------------------------------
  // **THE INFLATE IS BOUNDED, AND WITHOUT THE BOUND THIS WAS A DECOMPRESSION
  // BOMB (2026-09-06).**
  //
  // The HTTP-Redirect binding carries a DEFLATEd, base64'd message in a query
  // parameter, so this function inflates bytes a caller chose. `inflateRawSync`
  // with no `maxOutputLength` inflates as far as the data says — node's default
  // ceiling is `buffer.kMaxLength`, about two gigabytes.
  //
  // Measured on 2026-09-06: **a 163 KB query string inflates to 120 MB in 100
  // ms at a ratio of 1029:1**, and the ratio is a property of the attacker's
  // input rather than of anything here. A few hundred kilobytes reaches
  // gigabytes.
  //
  // **AND IT IS SYNCHRONOUS ON THE THREAD THAT OWNS EVERY SOCKET.** That is the
  // argument `common/CLAUDE.md` makes about post-quantum signing, and why that
  // runs on libuv's thread pool (`common/pq_native.js`): this process runs
  // every listener
  // family on one thread, so a computation like this does not slow the service
  // down, it STOPS it — the KDC stops answering, the directory stops answering,
  // and from the outside that is indistinguishable from a service that is not
  // running.
  //
  // `maxOutputLength` refuses in about a millisecond instead. The ceiling is
  // `CAP.LARGE`, which is the same one `validation.parseXml()` applies to the
  // XML that comes out of here — a SAML message that inflates past a megabyte
  // is not a message this service was going to be able to read anyway.
  //
  // **THE REFUSAL FALLS THROUGH TO THE EXISTING catch**, which reads the bytes
  // as plain XML and hands them on; `parseXml()` then refuses them properly. So
  // a bomb is answered by the same 400 a malformed message gets, and no caller
  // of this function had to change.
  // ---------------------------------------------------------------------------
  private decodeMessage(encoded) {
    const { validation } = this.deps;
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.decodeMessage().");
    const buf = Buffer.from(String(encoded || ''), 'base64');
    if (buf.length && buf[0] === 0x3c) {
      log.debug("Leaving Saml2Sso.decodeMessage(). Plain base64 XML.");
      return buf.toString('utf8');
    }
    try {
      const inflated = validation.inflate(buf, 'SAML message');
      if (!inflated.ok) {
        // Not DEFLATEd, or a bomb. Either way the bytes are handed on as plain
        // XML below and `parseXml()` refuses them properly — so a bomb is
        // answered by the same 400 a malformed message gets, and no caller of
        // this function had to change.
        log.debug("Leaving Saml2Sso.decodeMessage(). " + inflated.code + ".");
        return buf.toString('utf8');
      }
      log.debug("Leaving Saml2Sso.decodeMessage(). DEFLATEd.");
      return inflated.value.toString('utf8');
    } catch (e) {
      log.debug("Caught in Saml2Sso.decodeMessage(): " +
                ((e && e.message) || e));
      // Not DEFLATEd after all — a POST-binding message with leading
      // whitespace, most often. Read as plain XML, which is what it then is.
      log.debug("Leaving Saml2Sso.decodeMessage(). Not DEFLATEd: " + e.message);
      return buf.toString('utf8');
    }
  }

  private encodeRedirect(xml) {
    const { zlib } = this.deps;
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.encodeRedirect().");
    log.debug("Leaving Saml2Sso.encodeRedirect().");
    return zlib.deflateRawSync(Buffer.from(xml, 'utf8')).toString('base64');
  }

  private encodePost(xml) {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.encodePost().");
    log.debug("Leaving Saml2Sso.encodePost().");
    return Buffer.from(xml, 'utf8').toString('base64');
  }

  // The parameters of a SAML message, from a GET query or a form POST, the
  // body winning on a collision (`common/protocol_repeats.ts`'s merge). In
  // product a parameter given twice never gets this far: `refusedRepeat()`
  // answers it first (#3041).
  private paramsOf(req): any {
    const { log, parseBody } = this.deps.helpers;
    log.debug("Entering Saml2Sso.paramsOf(). method=" + req.method);
    const out = ProtocolRepeats.merged(req.query,
      req.method === 'POST' ? parseBody(req) : null);
    log.debug("Leaving Saml2Sso.paramsOf(). " + Object.keys(out).length +
              " parameter(s).");
    return out;
  }

  // A PARAMETER GIVEN MORE THAN ONCE (ASVS 5.0.0 15.3.7, #3041): neither
  // binding defines one, so product refuses it on the error page every
  // malformed request here gets — there is no validated address to send a
  // Response to. Development keeps the merge. True when it answered.
  private refusedRepeat(req, res): boolean {
    const { errorCodes } = this.deps;
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.refusedRepeat().");
    const name = ProtocolRepeats.refusedOf(req);
    if (!name) {
      log.debug("Leaving Saml2Sso.refusedRepeat(). No repeat to refuse.");
      return false;
    }
    errorCodes.mark(res, 'STS-CORE-0173');
    this.samlError(res, HttpStatus.BAD_REQUEST,
                   'A parameter was given more than once',
                   'The request gives "' + name + '" more than once, in the ' +
                   'query string, in the body, or in both. A SAML binding ' +
                   'defines one value of each parameter.');
    log.debug("Leaving Saml2Sso.refusedRepeat(). Refused.");
    return true;
  }

  // --- the pages -------------------------------------------------------------
  // One shell, and it is `wsfed.ts`'s: the CSS is inline because app.js sets
  // `default-src 'none'` with `style-src 'unsafe-inline'`, so a stylesheet as a
  // separate resource would need its own exception to buy nothing.
  //
  // `t` is the page's translator (#539), for a page a person passes through;
  // without one the page is English and says so exactly as it always did.
  private page(title, inner, t?) {
    const { log, xmlEscape } = this.deps.helpers;
    log.debug("Entering Saml2Sso.page().");
    log.debug("Leaving Saml2Sso.page().");
    return '<!DOCTYPE html>\n<html' +
      (t ? PageLocale.htmlAttributes(t) : ' lang="en"') +
      '><head><meta charset="utf-8">' +
      '<meta name="viewport" content="width=device-width, initial-scale=1">' +
      '<title>' + xmlEscape(title) +
      '</title><style>body{font-family:system-ui,-apple-system,"Segoe UI",' +
      'Arial,sans-serif;background:#f4f4f7;margin:0;padding:2rem;color:#222;' +
      'line-height:1.45}.card{background:#fff;border:1px solid ' +
      '#d5d5dd;border-radius:10px;padding:24px 28px;max-width:56rem;margin:0 ' +
      'auto;box-shadow:0 6px 24px ' +
      'rgba(0,0,0,.08)}h1{font-size:1.3em;margin:0 0 ' +
      '4px;color:#12107c}h2{font-size:1em;margin:1.4em 0 ' +
      '.4em}p.sub{color:#666;font-size:.85em;margin:0 0 ' +
      '18px}.row{display:flex;gap:10px;margin-top:20px}button{padding:9px ' +
      '14px;border-radius:5px;border:1px solid ' +
      '#12107c;background:#12107c;color:#fff;font-size:.95em;cursor:pointer}' +
      'button.secondary{background:#fff;color:#12107c}' +
      '.err{background:#fdecea;' +
      'border:1px solid #f5c6c2;color:#b00020;padding:8px 10px;' +
      'border-radius:5px;font-size:.9em;margin-bottom:12px}' +
      '.ok{background:#e8f5e9;border:1px solid #a5d6a7;padding:8px 10px;' +
      'border-radius:5px;font-size:.9em;margin-bottom:12px}' +
      'table{border-collapse:collapse;width:100%;margin:.5rem 0 ' +
      '1rem;font-size:.85em}th,td{border:1px solid #ddd;padding:.35rem ' +
      '.55rem;text-align:left;vertical-align:top}th{background:#f0f0f5}' +
      '.pass{color:#0b6b4f;font-weight:600;white-space:nowrap}' +
      '.fail{color:#b00020;font-weight:600;white-space:nowrap}' +
      '.meta{margin-top:18px;padding-top:12px;border-top:1px solid ' +
      '#eee;font-size:.78em;color:#666;word-break:break-all}.meta ' +
      'div{margin:3px 0}pre{background:#f4f4f8;border:1px solid #e2e2ea;' +
      'border-radius:5px;padding:.6rem;font-size:.75rem;overflow-x:auto;' +
      'white-space:pre-wrap;word-break:break-all}' +
      'code{font-family:ui-monospace,' +
      'SFMono-Regular,Menlo,monospace;font-size:.85em;background:#f4f4f8;' +
      'padding:.1rem .25rem;border-radius:3px;word-break:break-all}' +
      'a{color:#12107c}ul{margin:.3em 0;padding-left:1.2em}li{margin:.2em ' +
      '0}</style></head><body><div ' +
      'class="card">' + inner + '</div></body></html>\n';
  }

  private sendPage(res, status, title, inner, t?) {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.sendPage().");
    res.status(status)
       .type('text/html')
       .set('Cache-Control', 'no-store')
       .send(this.page(title, inner, t));
    log.debug("Leaving Saml2Sso.sendPage().");
  }

  // A sentence naming what was wrong, and a status. It is a PAGE and not a SAML
  // error response, and which of the two a failure gets is a real distinction
  // this profile makes: once the assertion consumer service URL is known, an
  // error goes BACK TO THE SERVICE PROVIDER as a <samlp:Response> with a status
  // code, because that is what section 3.2.2 says and because a service
  // provider's error handling is the half of it least likely to have been
  // tested. Before that point there is nowhere to send anything, and the page
  // is the only honest answer — the same position `wsfed.ts` is in for its
  // whole profile.
  //
  // **THE PAGE IS `common/error_page.ts`'s SINCE #1327** (rcbj's design on
  // #1326): the sentence in the box in the page's language, chosen by the
  // error code the caller marked (`samlErrors.refusal.<code>`, or the
  // `pageKey` a caller names where one code covers two cases), else a
  // general one; why it is a page and not a Response collapsed below it; the
  // way back; and the diagnostics. The caller's English `title` and `detail`
  // are no longer the page's prose: they are shown AS DATA in the
  // diagnostics (the summary and the detail an operator quotes), beside the
  // service provider, the assertion consumer service URL, the binding and
  // the RelayState where the caller or the request knows them. The status is
  // the caller's, unchanged. No protocol error is in the box: nothing here
  // sends one, and the STS code is an operator's name, never shown.
  //
  // `background` is a key under `samlErrors.background.` the caller names for
  // a case with something more to explain; `diag` is `{ sp, acs, binding,
  // relayState, pageKey, caseBackgroundOnly }`, each optional.
  // error-code: none — the helper's definition, not a call to it
  private samlError(res, status, title, detail, background?, diag?) {
    const { errorCodes } = this.deps;
    const { log } = this.deps.helpers;
    const { sessionOf } = this.deps.authn;
    // error-code: none — the helper's own debug line; each caller marks its
    // code
    log.debug("Entering Saml2Sso.samlError(). status=" + status + ", title=" +
              title);
    const req: any = res.req || { headers: {}, query: {} };
    const known = diag || {};
    let params: any = {};
    try {
      params = this.paramsOf(req);
    } catch (e) {
      // A body that cannot be read leaves the request's own values out of
      // the diagnostics; the page still says what was wrong.
      log.debug("Caught in Saml2Sso.samlError(): " + ((e && e.message) || e));
    }
    let username = '';
    try {
      const session: any = sessionOf(req);
      username = String((session && session.user &&
                         session.user.username) || '');
    } catch (e) {
      // No session is readable here: the page names nobody signed in.
      log.debug("Caught in Saml2Sso.samlError(): " + ((e && e.message) || e));
    }
    const sp = String(known.sp || params.providerId || '');
    const t = PageLocale.translatorFor(req, { application: sp,
                                              username: username });
    const code = String(errorCodes.codeOf(res) || '');
    const signOut = String(req.path || '').indexOf(SLO_PATH) >= 0;
    const heading = status === HttpStatus.SERVICE_UNAVAILABLE ? t
      .text('samlErrors.title.busy')
      : (signOut ? t.text('samlErrors.title.signOut')
                 : t.text('samlErrors.title.signIn'));
    ErrorPage.send(res, {
      t: t,
      chooser: ErrorPage.chooser(t, req),
      status: status,
      title: heading,
      message: ErrorPage.sentence(t, [
        known.pageKey ? 'samlErrors.refusal.' + known.pageKey : '',
        code ? 'samlErrors.refusal.' + code : '',
        'samlErrors.refusal.general']),
      // Why a page: the profile's reason, and the case's own after it — or
      // the case's alone where the profile's ("the request never named
      // somewhere to send one") is not why (`caseBackgroundOnly`, #1865).
      background: (known.caseBackgroundOnly && background ? ''
        : '<p>' + t.html('samlErrors.background.saml2') + '</p>') +
        (background
          ? '<p>' + ErrorPage.sentence(t,
              ['samlErrors.background.' + background]) + '</p>'
          : ''),
      diagnostics: [
        { label: t.text('errorPages.entityId'), value: sp },
        { label: t.text('errorPages.acsUrl'), value: known.acs },
        { label: t.text('errorPages.binding'), value: known.binding },
        { label: t.text('errorPages.relayState'),
          // An unsolicited sign-in carries it as `target` (#189).
          value: known.relayState !== undefined ? known.relayState
            : (params.RelayState || params.target) },
        { label: t.text('errorPages.signedInAs'), value: username },
        { label: t.text('errorPages.summary'), value: title },
        { label: t.text('errorPages.detail'), value: detail }
      ]
    });
    // error-code: none — the helper's own debug line; each caller marks its
    // code
    log.debug("Leaving Saml2Sso.samlError().");
  }

  // ---------------------------------------------------------------------------
  // A SIGNATURE THAT COULD NOT BE MADE (#1865). Every signer in this file
  // and the assertion builder throw `SigningFailure` rather than send a
  // document unsigned; these are the answers, chosen per door from what the
  // specification asks of it and what can still be said. `saml/CLAUDE.md`,
  // *A SIGNATURE THAT FAILED IS NOT A SIGNATURE SWITCHED OFF*, argues each.
  // Every one is in every mode: no mode predicate weakens it. The failure
  // was logged and audited where it was detected (`SigningFailure.refuse()`)
  // and its code is marked on the response by the guard or the caller.
  // ---------------------------------------------------------------------------

  // A browser route: the error page, and nothing posted or redirected to the
  // service provider. 500, because nothing about the request was wrong.
  private signingFailedPage(res, failure, diag) {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.signingFailedPage(). " + failure.errorCode);
    // error-code: none — the caller marked the failure's own code on `res`
    this.samlError(res, HttpStatus.INTERNAL_SERVER_ERROR,
                   'The ' + failure.what + ' could not be signed',
                   'This identity provider could not sign the ' +
                   failure.what + ', so it sent nothing to the service ' +
                   'provider. Why is in the log, under the code the ' +
                   'failure was recorded with.',
                   'signingFailed',
                   Object.assign({ pageKey: 'signingFailed',
                                   caseBackgroundOnly: true }, diag || {}));
    log.debug("Leaving Saml2Sso.signingFailedPage().");
  }

  // The metadata routes (`/saml2/metadata`, `/saml11/metadata`, the
  // WS-Federation views): a 500 and no document — never the unsigned one in
  // its place. A consumer polling it keeps the copy it holds.
  /**
   * Answers a metadata request whose document could not be signed (#1865):
   * a 500 with no document, under the failure's code.
   *
   * @param res - the response
   * @param failure - the signing failure
   */
  metadataSigningFailed(res, failure) {
    const { errorCodes } = this.deps;
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.metadataSigningFailed().");
    errorCodes.mark(res, failure.errorCode);
    // error-code: none — the failure's own code (STS-SAML-0014) is marked on
    // the line above
    res.status(HttpStatus.INTERNAL_SERVER_ERROR)
       .type('text/plain; charset=utf-8')
       .set('Cache-Control', 'no-store')
       .send('The identity provider metadata could not be signed, so it is ' +
             'not served.\n');
    log.debug("Leaving Saml2Sso.metadataSigningFailed().");
  }

  // The SOAP attribute authority: a <samlp:Response> carrying Responder and
  // NO assertion, UNSIGNED — the one unsigned document a signing failure
  // produces, and it says only that this provider could not answer. The SOAP
  // binding's channel is the caller's TLS connection to this service
  // (saml-bindings-2.0-os section 3.2.2.2), the caller was authenticated
  // before anything was built, and a Response with nothing in it carries
  // nothing a signature would protect. Signing it would fail the same way.
  private soapSigningFailed(req, res, failure) {
    const { validation } = this.deps;
    const { firstByLocal, log, logArtifact, textByLocal } = this.deps.helpers;
    log.debug("Entering Saml2Sso.soapSigningFailed().");
    let inResponseTo = '';
    let spEntityId = '';
    const read = validation.parseXml(
      typeof req.body === 'string' ? req.body : '', 'AttributeQuery');
    const query = read.ok ? firstByLocal(read.value, 'AttributeQuery') : null;
    if (query) {
      inResponseTo = query.getAttribute('ID') || '';
      spEntityId = textByLocal(query, 'Issuer') || '';
    }
    const draft = this.responseDraft({
      issuer: this.idpEntityId(), sp: spEntityId, destination: '',
      // error-code: none — the SigningFailure's code is on the response
      inResponseTo: inResponseTo, status: STATUS_RESPONDER,
      statusMessage: 'the identity provider could not sign its answer, so ' +
                     'none is given' });
    const envelope = this.soapEnvelope(
      SamlModel.hold('saml2.Response', draft.xml, 'SAML 2.0 Response'));
    logArtifact('SAML 2.0 attribute query Response', 'as returned over ' +
                'SOAP after a signing failure', envelope);
    res.status(HttpStatus.OK)
       .type('text/xml; charset=utf-8')
       .set('Cache-Control', 'no-store')
       .send(envelope);
    log.debug("Leaving Saml2Sso.soapSigningFailed(). " + failure.errorCode);
  }

  // A sign-in whose assertion or Response could not be signed, once the
  // assertion consumer service is known: what saml-core-2.0-os section 3.2.2
  // gives an identity provider that cannot do what was asked, a Response
  // carrying Responder and NO assertion — signed where `saml2.signResponse`
  // holds for the service provider, as every Response is. If THAT cannot be
  // signed either (the usual case: one key signs both), the error page, and
  // nothing goes to the service provider.
  private async signingFailedAnswer(res, ctx, failure) {
    const { errorCodes } = this.deps;
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.signingFailedAnswer(). " +
              failure.errorCode);
    errorCodes.mark(res, failure.errorCode);
    let refusal;
    try {
      refusal = await this.buildResponseAsync({
        issuer: ctx.idpEntityId, sp: ctx.spEntityId,
        destination: ctx.acsUrl, inResponseTo: ctx.request.id,
        // error-code: none — the SigningFailure's code is on the response
        status: STATUS_RESPONDER,
        statusMessage: 'The identity provider could not sign the ' +
                       failure.what + ', so none was sent.'
      });
    } catch (e) {
      log.debug("Caught in Saml2Sso.signingFailedAnswer(): " +
                ((e && e.message) || e));
      if (!SigningFailure.of(e)) {
        log.debug("Leaving Saml2Sso.signingFailedAnswer(). Another failure.");
        throw e;
      }
      this.signingFailedPage(res, failure, {
        sp: ctx.spEntityId, acs: ctx.acsUrl, binding: ctx.binding,
        relayState: ctx.relayState });
      log.debug("Leaving Saml2Sso.signingFailedAnswer(). The page.");
      return;
    }
    await this.deliver(res, {
      binding: ctx.binding, destination: ctx.acsUrl, field: 'SAMLResponse',
      xml: refusal.xml, relayState: ctx.relayState, issuer: ctx.idpEntityId,
      spEntityId: ctx.spEntityId, inResponseTo: ctx.request.id,
      note: { title: 'Refused — SAML 2.0',
              sub: 'A <samlp:Response> carrying Responder and no ' +
                   'assertion: the ' + failure.what + ' could not be ' +
                   'signed.' }
    });
    log.debug("Leaving Saml2Sso.signingFailedAnswer(). Responder.");
  }

  // --- signing ---------------------------------------------------------------
  // The enveloped XML signature this service puts on a Response, a logout
  // message and its own metadata — never on an ArtifactResponse, which is
  // deliberately unsigned (see `resolveArtifact()`). The DIFFERENCE between
  // them is the reference and where the signature goes, and both are
  // schema-mandated rather than a matter of taste: a protocol message puts
  // ds:Signature after Issuer, and a metadata EntityDescriptor puts it FIRST.
  // Getting either wrong produces a document that verifies and that a strict
  // parser rejects, which is the worst of both.
  private signDocument(xml, rootLocalName, id, placement) {
    const { stsCrypto } = this.deps;
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.signDocument(). root=" + rootLocalName +
              ", placement=" +
              placement);
    // `after-issuer` for a protocol message, `prepend` for metadata — the two
    // spellings this file has always used, mapped onto the shared signer's
    // names. Kept as two locations rather than two functions because everything
    // else about the signature is identical, and a second function is where the
    // two drift.
    //
    // THE ALGORITHMS ARE THE CONFIGURED ONES since 2026-09-12 —
    // `saml.signatureAlgorithm` and `saml.canonicalizationAlgorithm`, through
    // `document_settings.ts` so every signer in this directory reads one
    // answer.
    const signed = stsCrypto.signXml(xml, this.signDocumentOptions(
      rootLocalName, id, placement));
    log.debug("Leaving Saml2Sso.signDocument(). " + signed.length +
              " characters.");
    return signed;
  }

  // `signDocument()` with a realm key in the HSM signing off the event loop
  // (#1955 P8 follow-up): `stsCrypto.signXmlOffLoop()`, which for a software
  // key is `signXml()` itself, called in place — the same bytes.
  private async signDocumentAsync(xml, rootLocalName, id, placement) {
    const { stsCrypto } = this.deps;
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.signDocumentAsync(). root=" + rootLocalName);
    const signed = await stsCrypto.signXmlOffLoop(xml,
      this.signDocumentOptions(rootLocalName, id, placement));
    log.debug("Leaving Saml2Sso.signDocumentAsync(). " + signed.length +
              " characters.");
    return signed;
  }

  // What both document signers hand `signXml()`.
  private signDocumentOptions(rootLocalName, id, placement) {
    const { documentSettings, stsCrypto } = this.deps;
    const { STS, log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.signDocumentOptions().");
    const how = documentSettings.signatureOptions();
    log.debug("Leaving Saml2Sso.signDocumentOptions().");
    return {
      // The XML signing key (#42, D2): `STS.xml`, not the JOSE key — and
      // `STS.xmlSigner`, the one for the configured algorithm (#68).
      privateKeyPem: STS.xmlSigner.privateKeyPem,
      privateKey: STS.xmlSigner.privateKey,
      certPem: STS.xmlSigner.certPem,
      // The chain through the service Root in KeyInfo (#1064).
      keyInfoXml: helpers.xmlSignerKeyInfo(STS.xmlSigner),
      sigAlg: how.sigAlg,
      c14nAlg: how.c14nAlg,
      placement: placement === 'prepend'
        ? stsCrypto.PLACEMENT.FIRST : stsCrypto.PLACEMENT.AFTER_ISSUER,
      // The id is passed explicitly rather than left to the signer to find,
      // because this function is given one and the caller's is authoritative:
      // three of the four documents here are built by a template that put it
      // there, and re-deriving it would be a second opinion about the same
      // value.
      refUri: id ? ('#' + id) : '',
      what: 'SAML 2.0 ' + rootLocalName
    };
  }

  // The HTTP Redirect binding's DETACHED signature (section 3.4.4.1). It is a
  // signature over the QUERY STRING and not over the document, and the order of
  // the parameters in the signed octet string is part of the specification:
  // SAMLRequest or SAMLResponse, then RelayState if there is one, then SigAlg.
  // A verifier rebuilds that string from the parameters as they arrived, so a
  // signer that used a different order produces a signature that verifies
  // nowhere and whose only symptom at the far end is "invalid signature".
  //
  // `sigAlg` is passed in by the caller, which has already written that SAME
  // value into the query string as `SigAlg` — see redirectUrlFor(). Reading the
  // setting a second time here could straddle a console change and sign with
  // one algorithm while telling the verifier another.
  private signQueryString(queryString, sigAlg) {
    const { stsCrypto } = this.deps;
    const { STS, log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.signQueryString().");
    // The XML signing key (#42, D2), which the metadata publishes for it —
    // for the configured algorithm, `STS.xmlSigner` (#68).
    const signer = STS.xmlSigner;
    const signature = stsCrypto.signQueryString(queryString,
                                                signer.privateKeyPem, sigAlg,
                                                signer.privateKey);
    log.debug("Leaving Saml2Sso.signQueryString().");
    return signature;
  }

  // `signQueryString()` off the event loop for a realm key in the HSM (#1955
  // P8 follow-up); a software key's signature is the synchronous door's.
  private async signQueryStringAsync(queryString, sigAlg) {
    const { stsCrypto } = this.deps;
    const { STS, log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.signQueryStringAsync().");
    const signer = STS.xmlSigner;
    const signature = await stsCrypto.signQueryStringOffLoop(queryString,
      signer.privateKeyPem, sigAlg, signer.privateKey);
    log.debug("Leaving Saml2Sso.signQueryStringAsync().");
    return signature;
  }

  // --- what a session says ---------------------------------------------------
  // The shape this file has always used — `{ classRef, multiFactor, hardwareKey
  // }` — over the one shared reading in `saml/authn_context.ts`. See the note
  // on how the End-User authenticated, near the top of this file, for why the
  // reading moved and what it fixed.
  private authnContextFor(session) {
    const { authnContext } = this.deps;
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.authnContextFor().");
    const read = authnContext.forSession(session);
    log.debug("Leaving Saml2Sso.authnContextFor(). " + read.kind + ".");
    return { classRef: read.saml2, multiFactor: read.multiFactor,
             hardwareKey: read.hardwareKey, kind: read.kind };
  }

  // --- reading an AuthnRequest
  // ------------------------------------------------ Everything section 3.4.1
  // of saml-core puts on one, plus the two things the bindings put beside it.
  // Nothing here REFUSES anything: an attribute this service does not act on is
  // recorded so that the log and the console can show what the service provider
  // actually sent, which for a debugging service is the whole point.
  private readAuthnRequest(xml): any {
    const { validation } = this.deps;
    const { firstByLocal, log, textByLocal } = this.deps.helpers;
    log.debug("Entering Saml2Sso.readAuthnRequest().");
    // **THIS PARSE ANSWERED 500 TO A MALFORMED `SAMLRequest` UNTIL
    // 2026-09-06.** `@xmldom/xmldom` 0.9.10 THROWS a ParseError from its
    // default handler where older versions carried on with a partial tree, and
    // this call sat outside any try/catch — so a malformed message was an
    // uncaught exception rather than the refusal three lines below, which this
    // function already knew how to give. `validation.parseXml()` never throws.
    const read = validation.parseXml(xml, 'AuthnRequest');
    if (!read.ok) {
      log.debug("Leaving Saml2Sso.readAuthnRequest(). " + read.detail);
      return { ok: false, why: read.detail };
    }
    const doc = read.value;
    const root = doc.documentElement;
    if (!root || root.localName !== 'AuthnRequest') {
      log.debug("Leaving Saml2Sso.readAuthnRequest(). It is not an " +
                "AuthnRequest.");
      return { ok: false,
               why: 'the message is <' + (root ? root.localName : 'nothing') +
                               '> and this endpoint reads ' +
                               '<samlp:AuthnRequest>' };
    }
    const policy = firstByLocal(root, 'NameIDPolicy');
    const requested = firstByLocal(root, 'RequestedAuthnContext');
    // THE ATTRIBUTES ARE READ AS THE MODEL SAYS (#1579): the ones
    // `models/saml/saml2.tsp` marks `read`, an xs:boolean true for "true"
    // or "1" (until 2026-11-11 only for "true"), anything else its text —
    // `id`, `version`, `issueInstant`, `destination`, `forceAuthn`,
    // `isPassive`, `protocolBinding`, `acsIndex` and `acsUrl`, and the NameIDPolicy's `nameIdFormat` and `allowCreate`.
    const asRead = SamlModel.read('saml2.AuthnRequest', root);
    const policyRead = policy
      ? SamlModel.read('saml2.NameIDPolicy', policy)
      : { nameIdFormat: '', allowCreate: false };
    const out = Object.assign({ ok: true, xml: xml }, asRead, {
      issuer: textByLocal(root, 'Issuer'),
      nameIdFormat: policyRead.nameIdFormat,
      allowCreate: policyRead.allowCreate,
      subjectHint: '',
      subjectHintFormat: '',
      requestedAuthnContexts: [],
      signed: !!firstByLocal(root, 'Signature'),
      signingCertificate: ''
    });
    // A <saml:Subject> on an AuthnRequest is the service provider saying WHO it
    // expects — section 3.4.1 allows it and most identity providers ignore it.
    // This one reads it as a hint to pre-fill the sign-in screen with, which is
    // exactly what OIDC's `login_hint` gets, and never as an assertion about
    // who is at the browser.
    const subject = firstByLocal(root, 'Subject');
    if (subject) {
      const nameId = firstByLocal(subject, 'NameID');
      out.subjectHint = nameId ? (nameId.textContent || '').trim() : '';
      // Its Format too (#561), because a `transient` value names a session
      // of another sign-in and nobody's account: it is never offered as a
      // hint about which account in the browser the request is for.
      out.subjectHintFormat = nameId ? (nameId.getAttribute('Format') || '')
                                     : '';
    }
    if (requested) {
      const refs = requested.getElementsByTagNameNS('*',
                                                    'AuthnContextClassRef');
      for (let i = 0; i < refs.length; i++) {
        out.requestedAuthnContexts.push((refs[i].textContent || '').trim());
      }
    }
    // `signed` and `signingCertificate` above are provisional: whether the
    // request is signed, and which certificate its OWN signature carries, are
    // `saml/request_signature.ts`'s to say (decision 3), and singleSignOn()
    // replaces both with its assessment. A `ds:X509Certificate` anywhere in
    // the document is not evidence of anything — it could sit in a Subject
    // or an Extensions element — so this no longer reads one.
    log.debug("Leaving Saml2Sso.readAuthnRequest(). id=" + out.id +
              ", issuer=" +
              out.issuer +
              ", binding=" + (out.protocolBinding || '(unstated)'));
    return out;
  }

  // Which binding the RESPONSE goes back on. The request's ProtocolBinding
  // says, and HTTP POST is the default when it says nothing — which is section
  // 4.1.2's own default and is what every service provider that omits it
  // expects. A binding this service does not implement is named in the refusal
  // rather than silently downgraded to POST: a service provider that asked for
  // PAOS and received a form post would conclude that PAOS worked.
  private responseBindingFor(request) {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.responseBindingFor(). asked=" +
              (request.protocolBinding || '(none)'));
    const asked = String(request.protocolBinding || '');
    if (!asked) {
      log.debug("Leaving Saml2Sso.responseBindingFor(). HTTP POST, the " +
                "default.");
      return { binding: BINDING_POST, stated: false };
    }
    if (RESPONSE_BINDINGS.indexOf(asked) >= 0) {
      log.debug("Leaving Saml2Sso.responseBindingFor(). " + asked);
      return { binding: asked, stated: true };
    }
    log.debug("Leaving Saml2Sso.responseBindingFor(). It is not one this " +
              "service has.");
    return { error: asked };
  }

  // ---------------------------------------------------------------------------
  // THE FIVE SETTINGS ON THIS PAGE ARE PER SERVICE PROVIDER, AND THIS IS THE
  // ONE PLACE THAT IS DECIDED.
  //
  // `settingFor(sp, 'saml2.signAssertion')` is the value for THAT service
  // provider: what its application entry says if it carries the matching
  // attribute, and `saml2.signAssertion` itself if it does not. The five are
  // the assertion lifetime, the two signature switches, the default NameID
  // format and the artifact lifetime; `/admin/saml-assertions` draws the
  // defaults and names the attribute beside each one.
  //
  // EVERY CALLER PASSES AN ENTITYID AND SOME OF THEM HAVE TO BE HANDED ONE.
  // That is the whole cost of this feature in this file: `buildResponse()`,
  // `deliver()` and `stashArtifact()` are reached from paths that knew the
  // service provider and were not carrying it, so they now take it. A caller
  // with nothing to pass passes '' and gets the service-wide value, which is
  // what this service did everywhere before 2026-08-27.
  //
  // IT IS NOT CACHED, deliberately. The lookup is a read of an in-memory
  // directory, and a cache would be a second place the value lived — the thing
  // `applications.js`'s header spends three paragraphs refusing.
  private settingFor(spEntityId, key) {
    const { applications, config } = this.deps;
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.settingFor().");
    log.debug("Leaving Saml2Sso.settingFor().");
    return applications.settingFor(spEntityId, key, config);
  }

  // ---------------------------------------------------------------------------
  // ENCRYPTION: WHOSE KEY, WHICH ALGORITHMS, AND WHAT HAPPENS WHEN THERE IS NO
  // KEY AT ALL.
  //
  // THE CERTIFICATE IS LOOKED FOR IN THREE PLACES, most specific first:
  //
  //   1. `samlEncryptionCertificate` on the entry — which the metadata refresh
  //      writes from a <md:KeyDescriptor use="encryption">, and which can also
  //      be typed for a service provider whose metadata this service cannot
  //      reach.
  //   2. a REGISTERED `samlSigningCertificate` — from consumed metadata or an
  //      operator. Using a signing key to encrypt to is not what a careful
  //      deployment does; it is the right default for a mock.
  //   3. the OBSERVED `samlObservedSigningCertificate` off a signed
  //      AuthnRequest's ds:KeyInfo — IN DEVELOPMENT ONLY since 2026-09-17
  //      (#37), `mode.encryptsToObservedCertificates()`. It is what lets a
  //      service provider that signs its requests receive an encrypted
  //      assertion with no configuration at all; product does not encrypt to a
  //      key anybody could have put in a request, until an operator confirms
  //      it. Until #37 this step was the second, and the certificate it read
  //      was written straight onto `samlSigningCertificate`.
  //   4. Nothing, and this is the case the whole design turns on.
  //
  // WITH NO CERTIFICATE THE DOCUMENT GOES OUT IN CLEAR AND SAYS SO LOUDLY. It
  // is not refused: a mock that stopped issuing because a key was missing would
  // be useless exactly when somebody is setting this up. It is not silent
  // either — silently sending plaintext while a console page says "encrypted"
  // is the worst of the three, because the person testing their client would
  // believe the wrong thing about what their client accepted. So it is logged
  // at WARN, every time, naming the application and what to do about it.
  // The certificate chosen, held to its use case under paranoid PKI mode (#1360):
  // in date, may encipher, not revoked. It is registered on the application,
  // which named it, so it needs no chain (rcbj). Refused, there is no certificate
  // and the answer says why, so `encryptFor()` does not send what it was asked
  // to seal.
  private heldRecipient(pem: string, source: string): any {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.heldRecipient(). " + source);
    const held = require('../common/certificate_trust')
      .pinnedSync('encryption-recipient', pem, { named: true });
    if (!held.ok) {
      log.warn(this.deps.errorCodes.tag(held.code) + 'saml2: ' + source +
               ' is not encrypted to: ' + held.why);
      log.debug("Leaving Saml2Sso.heldRecipient(). Refused.");
      return { pem: '', source: '', refused: held.why };
    }
    log.debug("Leaving Saml2Sso.heldRecipient().");
    return { pem: pem, source: source };
  }

  private encryptionCertificateFor(spEntityId): any {
    const { applications, mode, spMetadata } = this.deps;
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.encryptionCertificateFor(). sp=" +
              (spEntityId || '(none)'));
    const record = spEntityId ? applications.get(spEntityId) : null;
    const fields = (record && record.fields) || {};
    const first = function (value) {
      log.debug("Entering first().");
      const one = Array.isArray(value) ? value[0] : value;
      log.debug("Leaving first().");
      return String(one == null ? '' : one).trim();
    };
    const configured = first(fields.samlEncryptionCertificate);
    if (configured) {
      log.debug("Leaving Saml2Sso.encryptionCertificateFor(). Its own " +
                "encryption certificate.");
      return this.heldRecipient(spMetadata.toPem(configured),
                                'samlEncryptionCertificate');
    }
    // THE FIRST REGISTERED SIGNING CERTIFICATE THAT CAN BE ENCRYPTED TO:
    // since the #37 follow-up a service provider may sign with EC, EdDSA or a
    // post-quantum key, and key transport here wraps to RSA (an ML-KEM key,
    // #2601, is never a signing certificate).
    const rsaOnly = function (value) {
      log.debug("Entering rsaOnly().");
      const list = Array.isArray(value) ? value : (value ? [value] : []);
      log.debug("Leaving rsaOnly().");
      return list.map(function (one) {
        return String(one).trim();
      }).filter(function (one) {
        return one && !spMetadata.certificateProblem(one);
      })[0] || '';
    };
    const signing = rsaOnly(fields.samlSigningCertificate);
    if (signing) {
      log.debug("Leaving Saml2Sso.encryptionCertificateFor(). Its signing " +
                "certificate.");
      return this.heldRecipient(spMetadata.toPem(signing),
                                'samlSigningCertificate');
    }
    const observed = rsaOnly(fields.samlObservedSigningCertificate);
    // An OBSERVED certificate is what the request itself supplied, so under
    // paranoid PKI mode nothing is ever encrypted to it (#1360), in either mode.
    if (observed && mode.encryptsToObservedCertificates() &&
        !require('../common/certificate_trust')
          .applies('encryption-recipient')) {
      log.debug("Leaving Saml2Sso.encryptionCertificateFor(). The observed " +
                "certificate, in development.");
      return { pem: spMetadata.toPem(observed),
               source: 'samlObservedSigningCertificate (observed, not ' +
                       'confirmed — development mode only)' };
    }
    log.debug("Leaving Saml2Sso.encryptionCertificateFor(). There is none.");
    return { pem: '', source: '',
             observedWithheld: !!observed };
  }

  // The two algorithm choices for one service provider, each falling back to
  // the setting. A value the enum does not know is IGNORED with a warning
  // rather than used — `applications.settingFor()` already refuses one that
  // fails the setting's own check, and this second guard catches the case where
  // the SETTING itself was widened and an entry still names something retired.
  private encryptionAlgorithmsFor(spEntityId) {
    const { log } = this.deps.helpers;
    const { BLOCK_CIPHERS, KEY_TRANSPORTS } = this.deps.saml2;
    log.debug("Entering Saml2Sso.encryptionAlgorithmsFor().");
    const algorithm = String(this.settingFor(spEntityId,
                                             'saml2.encryptionAlgorithm') ||
                                               '');
    const keyTransport = String(
      this.settingFor(spEntityId, 'saml2.keyTransportAlgorithm') || '');
    log.debug("Leaving Saml2Sso.encryptionAlgorithmsFor().");
    return {
      algorithm: BLOCK_CIPHERS[algorithm] ? algorithm : 'aes256-gcm',
      keyTransport: KEY_TRANSPORTS[keyTransport] ?
        keyTransport : 'rsa-oaep-mgf1p'
    };
  }

  // Encrypt `xml` for this service provider, or hand back the plaintext and say
  // why. ONE function for the assertion and the logout NameID, differing only
  // in the wrapper element — the same argument encryptElement() itself makes.
  private encryptFor(spEntityId, xml, wrapper, what) {
    const { errorCodes } = this.deps;
    const { log } = this.deps.helpers;
    const { encryptElement } = this.deps.saml2;
    log.debug("Entering Saml2Sso.encryptFor(). sp=" + (spEntityId || '(none)') +
              ", as=" +
              wrapper);
    const cert = this.encryptionCertificateFor(spEntityId);
    if (cert.refused) {
      log.debug("Leaving Saml2Sso.encryptFor(). The certificate is refused.");
      return { xml: xml, encrypted: false, refused: true, why: cert.refused };
    }
    if (!cert.pem) {
      log.warn('saml2: ' + (spEntityId || 'this service provider') + ' is ' +
               'configured to have ' +
               'its ' + what + ' ENCRYPTED and this service holds no ' +
               'certificate to encrypt to, so it is going out IN CLEAR. Set ' +
               'samlSpMetadataUrl and refresh the metadata, upload its ' +
               'metadata, or set samlEncryptionCertificate by hand' +
               (cert.observedWithheld
                 ? '. A signed request\'s certificate is on the entry as ' +
                   'OBSERVED and this realm does not encrypt to it until it ' +
                   'is confirmed on the SAML 2.0 page.'
                 : ' — in development mode a signed request\'s certificate ' +
                   'is used as a fallback.'));
      log.debug("Leaving Saml2Sso.encryptFor(). No certificate; plaintext.");
      return { xml: xml, encrypted: false, why: 'no certificate' };
    }
    const how = this.encryptionAlgorithmsFor(spEntityId);
    try {
      const out = encryptElement(xml, cert.pem,
        { algorithm: how.algorithm, keyTransport: how.keyTransport,
          wrapper: wrapper });
      log.info('saml2: the ' + what + ' for ' + (spEntityId || '(unnamed)') +
               ' ' +
               'is encrypted ' +
               '(' + how.algorithm + ', key wrapped with ' + how.keyTransport +
               ', ' +
               'to the certificate on ' + cert.source + ').');
      log.debug("Leaving Saml2Sso.encryptFor(). Encrypted.");
      return { xml: out, encrypted: true, algorithm: how.algorithm,
               keyTransport: how.keyTransport, source: cert.source };
    } catch (e) {
      log.debug("Caught in Saml2Sso.encryptFor(): " +
                ((e && e.message) || e));
      // A certificate that parsed and will not encrypt — an EC key, most
      // likely, since XML Encryption key transport here wraps to RSA. Plaintext
      // and a warning, for the reason the missing-certificate case above gives.
      log.error(errorCodes.tag('STS-SAML-0012') + 'saml2: the ' + what +
                ' for ' +
                (spEntityId || '(unnamed)') + ' ' +
                'could not be encrypted ' +
                '(' + e.message + '), so it is going out IN CLEAR. ' +
                'The certificate ' +
                'on ' + cert.source + ' is readable but cannot be encrypted ' +
                'to — an EC key is the usual cause, since key transport here ' +
                'wraps to RSA.');
      log.debug("Leaving Saml2Sso.encryptFor(). Failed; plaintext.");
      return { xml: xml, encrypted: false, why: e.message };
    }
  }

  // The NameID Format to answer with. See `saml2.nameIdFormat`: a request
  // naming a format gets that format back, whatever it is — and where it does
  // not, the service provider's own `saml2NameIdFormat` decides before the
  // setting does.
  // The account hint an AuthnRequest carries (#561): its <saml:Subject>
  // NameID, which this identity provider issues as the username or the mail
  // address (`nameIdValueFor()`), so it is read as a login name. A
  // `transient` NameID is per session and names nobody, so it is no hint.
  private accountHintOf(request) {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.accountHintOf().");
    const value = String((request && request.subjectHint) || '');
    if (!value || String(request.subjectHintFormat || '') ===
        NAMEID_TRANSIENT) {
      log.debug("Leaving Saml2Sso.accountHintOf(). None.");
      return {};
    }
    log.debug("Leaving Saml2Sso.accountHintOf().");
    return { loginHint: value };
  }

  private nameIdFormatFor(request, spEntityId?) {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.nameIdFormatFor().");
    const asked = String(request.nameIdFormat || '');
    if (asked) {
      log.debug("Leaving Saml2Sso.nameIdFormatFor().");
      return asked;
    }
    const configured = String(
      this.settingFor(spEntityId, 'saml2.nameIdFormat') ||
      NAMEID_UNSPECIFIED);
    // A SERVICE PROVIDER THAT DECLARED ITS FORMATS (#37) is answered in one
    // of them: the configured default where it is declared, otherwise the
    // first declared format this identity provider publishes, otherwise the
    // first declared.
    const declared = spEntityId
      ? this.declaredNameIdFormats(this.fieldsOf(spEntityId)) : [];
    if (!declared.length || declared.indexOf(configured) >= 0) {
      log.debug("Leaving Saml2Sso.nameIdFormatFor().");
      return configured;
    }
    const published = declared.filter(function (one) {
      return NAMEID_FORMATS.indexOf(one) >= 0;
    });
    log.debug("Leaving Saml2Sso.nameIdFormatFor(). From the metadata.");
    return published[0] || declared[0];
  }

  // The NameID VALUE. Every format but one is answered with the username,
  // because this service invents no second identifier for somebody and a
  // `persistent` value that was really the username is at least honest about
  // being the username. `transient` is the exception and has to be: the
  // format's whole meaning is that the value is per-session and opaque, so
  // answering it with a stable username would be a lie a service provider
  // cannot detect.
  private nameIdValueFor(format, session) {
    const { stsCrypto, personAttributes } = this.deps;
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.nameIdValueFor(). format=" + format);
    const username = (session.user && session.user.username) || '';
    if (format === NAMEID_TRANSIENT) {
      // Derived from the session so that two requests inside one browser
      // session get the SAME transient id, which is what a service provider
      // correlating two logins in one session expects, and a new one after
      // signing out.
      const handle = stsCrypto.digest('sha256',
        String(session.id || '') + '|' + username, 'hex').slice(0, 32);
      log.debug("Leaving Saml2Sso.nameIdValueFor(). A transient identifier.");
      return '_' + handle;
    }
    if (format === NAMEID_EMAIL) {
      // The PERSON's mail address — invented in development, off the directory
      // entry in product (see person_attributes.ts). With neither, the
      // username, which is what this always fell back to.
      log.debug("Leaving Saml2Sso.nameIdValueFor(). The mail address.");
      return personAttributes.personFor(session.user).email || username;
    }
    log.debug("Leaving Saml2Sso.nameIdValueFor(). The username.");
    return username;
  }

  /**
   * The NameID a service provider is told for a person at sign-in, as the
   * RFC 9493 subject identifier of
   * draft-ietf-oauth-identity-assertion-authz-grant section 3.2.1 (#3513).
   *
   * @param spEntityId - the service provider's entity ID
   * @param username - the person
   * @returns the identifier, or null where the format is `transient`, which
   *   names nobody once the session is over
   */
  subjectNameAt(spEntityId: string, username: string) {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.subjectNameAt().");
    const format = this.nameIdFormatFor({}, spEntityId);
    const value = format === NAMEID_TRANSIENT ? ''
      : this.nameIdValueFor(format, { user: { username: username } });
    log.debug("Leaving Saml2Sso.subjectNameAt(). " + !!value);
    // The assertion this service signs puts a Format on the NameID and
    // neither qualifier, so none is stated here.
    return value ? { format: 'saml-nameid', issuer: this.idpEntityId(),
                     nameid: String(value), nameid_format: format } : null;
  }

  private attributesFor(sessionUser) {
    const { personAttributes } = this.deps;
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.attributesFor(). user=" +
              sessionUser.username);
    // THE PERSON, and the rows with nothing in them left OUT (2026-09-12). In
    // development `userFor()` invents all four persona facts and this is
    // exactly the list it always was. In product it invents none, so the facts
    // come off the directory entry or are omitted — see person_attributes.ts —
    // rather than being signed as <AttributeValue>undefined</AttributeValue>.
    const user = personAttributes.personFor(sessionUser);
    const attributes = personAttributes.withoutAbsent([
      { name: CLAIM_NS + '/name', nameFormat: ATTRNAME_FORMAT_URI,
        value: user.username },
      { name: CLAIM_NS + '/givenname', nameFormat: ATTRNAME_FORMAT_URI,
        value: user.given_name },
      { name: CLAIM_NS + '/surname', nameFormat: ATTRNAME_FORMAT_URI,
        value: user.family_name },
      { name: CLAIM_NS + '/emailaddress', nameFormat: ATTRNAME_FORMAT_URI,
        value: user.email },
      { name: CLAIM_NS + '/nameidentifier', nameFormat: ATTRNAME_FORMAT_URI,
        value: user.sub },
      // The unqualified four. A service provider configured against Keycloak or
      // Shibboleth keys off these, and one configured against AD FS keys off
      // the URIs above; sending both is what makes this mock usable against
      // either without a mapper being written first. They are distinct Name
      // values, so this is not one attribute said twice — it is the same fact
      // under the two names the ecosystem actually uses.
      { name: 'uid', nameFormat: ATTRNAME_FORMAT_BASIC, value: user.username },
      { name: 'mail', nameFormat: ATTRNAME_FORMAT_BASIC, value: user.email },
      { name: 'givenName', nameFormat: ATTRNAME_FORMAT_BASIC,
        value: user.given_name },
      { name: 'sn', nameFormat: ATTRNAME_FORMAT_BASIC,
        value: user.family_name },
      { name: 'displayName', nameFormat: ATTRNAME_FORMAT_BASIC,
        value: user.name },
      // AND THE SAML V2.0 X.500/LDAP ATTRIBUTE PROFILE'S NAMES (#189): the
      // LDAP attribute's OID as a `urn:oid:` URN in the `uri` name format,
      // with its LDAP name as FriendlyName. They are what a Shibboleth or
      // SimpleSAMLphp service provider's stock attribute map reads — the two
      // spellings above are Keycloak's and AD FS's — and without them the
      // Shibboleth SP 3 skipped every attribute this service sent.
      { name: 'urn:oid:0.9.2342.19200300.100.1.1', friendlyName: 'uid',
        nameFormat: ATTRNAME_FORMAT_URI, value: user.username },
      { name: 'urn:oid:0.9.2342.19200300.100.1.3', friendlyName: 'mail',
        nameFormat: ATTRNAME_FORMAT_URI, value: user.email },
      { name: 'urn:oid:2.5.4.42', friendlyName: 'givenName',
        nameFormat: ATTRNAME_FORMAT_URI, value: user.given_name },
      { name: 'urn:oid:2.5.4.4', friendlyName: 'sn',
        nameFormat: ATTRNAME_FORMAT_URI, value: user.family_name },
      { name: 'urn:oid:2.16.840.1.113730.3.1.241',
        friendlyName: 'displayName', nameFormat: ATTRNAME_FORMAT_URI,
        value: user.name }
    ]);
    log.debug("Leaving Saml2Sso.attributesFor(). " + attributes.length +
              " attribute(s).");
    return attributes;
  }

  // --- building the response
  // --------------------------------------------------
  private statusElement(code, subCode, message) {
    const { log, xmlEscape } = this.deps.helpers;
    log.debug("Entering Saml2Sso.statusElement().");
    log.debug("Leaving Saml2Sso.statusElement().");
    // In the model's order (#1579): the code, the second level inside it,
    // then the message.
    return '<samlp:Status>' + SamlModel.children('saml2.Status', {
      statusCode: '<samlp:StatusCode' +
        SamlModel.attributes('saml2.StatusCode', { value: code }) + '>' +
        SamlModel.children('saml2.StatusCode', {
          statusCode: subCode
            ? '<samlp:StatusCode' +
              SamlModel.attributes('saml2.StatusCode', { value: subCode }) +
              '/>'
            : '' }) +
        '</samlp:StatusCode>',
      statusMessage: message
        ? '<samlp:StatusMessage>' + xmlEscape(message) +
          '</samlp:StatusMessage>'
        : '' }) +
      '</samlp:Status>';
  }

  // A <samlp:Response>, with or without an assertion in it. One builder for the
  // success and the failure alike, because the two differ by exactly one child
  // element and a status code — and because an error response that took a
  // different code path is an error response nobody ever looks at. `opts.sp` is
  // the SERVICE PROVIDER'S entityID and is what makes the signature switch per
  // application — NOT `opts.issuer`, which is this identity provider's own
  // entityID (the realm's OAuth issuer since #523, one string for every
  // service provider). Passing the issuer here would find no application
  // entry under it, and silently use the service-wide default every time.
  private buildResponse(opts) {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.buildResponse(). status=" + opts.status);
    const draft = this.responseDraft(opts);
    if (!draft.signs) {
      log.debug("Leaving Saml2Sso.buildResponse(). Unsigned.");
      return draft.unsigned();
    }
    try {
      const signed = this.signDocument(draft.xml, 'Response', draft.id,
                                       'after-issuer');
      log.debug("Leaving Saml2Sso.buildResponse().");
      return draft.signedAs(signed);
    } catch (e) {
      log.debug("Caught in Saml2Sso.buildResponse(): " +
                ((e && e.message) || e));
      log.debug("Leaving Saml2Sso.buildResponse(). Not signed, so not " +
                "sent.");
      return draft.failed(e);
    }
  }

  // `buildResponse()` with a realm key in the HSM signing off the event
  // loop (#1955 P8 follow-up): the same Response, and the same answer to a
  // signature that failed. A software key signs in place, as before.
  private async buildResponseAsync(opts) {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.buildResponseAsync(). status=" +
              opts.status);
    const draft = this.responseDraft(opts);
    if (!draft.signs) {
      log.debug("Leaving Saml2Sso.buildResponseAsync(). Unsigned.");
      return draft.unsigned();
    }
    let signed;
    try {
      signed = await this.signDocumentAsync(draft.xml, 'Response', draft.id,
                                            'after-issuer');
    } catch (e) {
      log.debug("Caught in Saml2Sso.buildResponseAsync(): " +
                ((e && e.message) || e));
      log.debug("Leaving Saml2Sso.buildResponseAsync(). Not signed, so not " +
                "sent.");
      return draft.failed(e);
    }
    log.debug("Leaving Saml2Sso.buildResponseAsync().");
    return draft.signedAs(signed);
  }

  // Everything `buildResponse()` does but the signature: the document, and
  // what is answered once it is signed, unsigned, or failed to sign.
  private responseDraft(opts) {
    const { genId, iso, log, logArtifact, xmlEscape } = this.deps.helpers;
    log.debug("Entering Saml2Sso.responseDraft().");
    const id = genId();
    // The attributes and children in the model's order (#1579).
    const xml =
      '<samlp:Response xmlns:samlp="' + NS_SAMLP + '" xmlns:saml="' + NS_SAML +
        '"' +
        SamlModel.attributes('saml2.Response', {
          id: id, issueInstant: iso(0), destination: opts.destination,
          inResponseTo: opts.inResponseTo }) + '>' +
        SamlModel.children('saml2.Response', {
          issuer: '<saml:Issuer>' + xmlEscape(opts.issuer) + '</saml:Issuer>',
          status: this.statusElement(opts.status, opts.subStatus,
                                     opts.statusMessage),
          assertion: opts.assertion || '' }) +
      '</samlp:Response>';
    logArtifact('SAML 2.0 Response', 'before signing', xml);
    const signs = !!this.settingFor(opts.sp || '', 'saml2.signResponse');
    log.debug("Leaving Saml2Sso.responseDraft(). signs=" + signs);
    return {
      xml: xml, id: id, signs: signs,
      unsigned: function () {
        log.debug("Entering Saml2Sso.responseDraft.unsigned().");
        log.debug("Saml2Sso.responseDraft(): unsigned, saml2.signResponse " +
                  "is off.");
        log.debug("Leaving Saml2Sso.responseDraft.unsigned().");
        return { xml: SamlModel.hold('saml2.Response', xml,
                                     'SAML 2.0 Response'),
                 id: id, signed: false };
      },
      signedAs: function (signed) {
        log.debug("Entering Saml2Sso.responseDraft.signedAs().");
        logArtifact('SAML 2.0 Response', 'after signing', signed);
        log.debug("Leaving Saml2Sso.responseDraft.signedAs().");
        return { xml: SamlModel.hold('saml2.Response', signed,
                                     'SAML 2.0 Response'),
                 id: id, signed: true };
      },
      failed: function (e): never {
        log.debug("Entering Saml2Sso.responseDraft.failed().");
        // THROWN, NOT SENT UNSIGNED (#1865). It was returned unsigned until
        // #1865, as the assertion was, on the argument that a service
        // provider would reject it; saml-profiles-2.0-os section 4.1.3.5
        // requires the signature exactly because one may not. The door the
        // request came through answers instead (`SigningFailure.guard()`,
        // `signingFailedAnswer()`), in every mode.
        const failure = SigningFailure.refuse('STS-SAML-0013',
          'SAML 2.0 Response', e,
          { protocol: 'SAML 2.0', target: opts.sp || '' });
        log.debug("Leaving Saml2Sso.responseDraft.failed(). Not sent.");
        throw failure;
      }
    };
  }

  // The assertion, from the one builder. Everything the Web Browser SSO profile
  // requires of it and nothing this file decided for itself — see decision 4.
  private buildAssertionFor(request, session, spEntityId, idpEntityId, acsUrl) {
    const { log } = this.deps.helpers;
    const { buildSamlAssertion } = this.deps.saml2;
    log.debug("Entering Saml2Sso.buildAssertionFor(). sp=" + spEntityId);
    const asked = this.assertionAskFor(request, session, spEntityId,
                                       idpEntityId, acsUrl);
    const assertion = buildSamlAssertion(asked.subject, spEntityId,
                                         asked.lifetimeMin, asked.opts);
    log.debug("Leaving Saml2Sso.buildAssertionFor(). " + assertion.length +
              " characters.");
    return assertion;
  }

  // `buildAssertionFor()` through the builder's async twin (#1955 P8
  // follow-up): a realm key in the HSM signs off the event loop.
  private async buildAssertionForAsync(request, session, spEntityId,
                                       idpEntityId, acsUrl) {
    const { log } = this.deps.helpers;
    const { buildSamlAssertionAsync } = this.deps.saml2;
    log.debug("Entering Saml2Sso.buildAssertionForAsync(). sp=" +
              spEntityId);
    const asked = this.assertionAskFor(request, session, spEntityId,
                                       idpEntityId, acsUrl);
    const assertion = await buildSamlAssertionAsync(asked.subject,
      spEntityId, asked.lifetimeMin, asked.opts);
    log.debug("Leaving Saml2Sso.buildAssertionForAsync(). " +
              assertion.length + " characters.");
    return assertion;
  }

  // What the builder is asked for this service provider's assertion.
  private assertionAskFor(request, session, spEntityId, idpEntityId,
                          acsUrl) {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.assertionAskFor().");
    const user = session.user;
    const context = this.authnContextFor(session);
    // The asked EAP class, when the session earned it (#736). '' keeps the
    // class this assertion has always carried.
    const askedClass = PhishingResistance.assertionUri(
      session, request.requestedAuthnContexts);
    // Read as it stands (#39): the row's `min: 1` bounds it.
    const lifetimeMin = Number(this.settingFor(spEntityId,
                                               'saml2.assertionLifetimeMin'));
    const format = this.nameIdFormatFor(request, spEntityId);
    log.debug("Leaving Saml2Sso.assertionAskFor().");
    return { subject: user.username, lifetimeMin: lifetimeMin, opts: {
      issuer: idpEntityId,
      authnContextClassRef: askedClass || context.classRef,
      nameIdFormat: format,
      nameIdValue: this.nameIdValueFor(format, session),
      // saml-profiles-2.0-os section 4.1.4.2: the bearer assertion MUST carry a
      // Recipient that matches the assertion consumer service URL it was
      // delivered to, and an InResponseTo that matches the request. A service
      // provider that checks either — and most do — refuses an assertion
      // without them, with a message that reads like a signature problem.
      // NotOnOrAfter is omitted: the builder stamps the Conditions instant,
      // skew included, so the two expiries are one string. A second iso()
      // here disagreed with that instant by a millisecond.
      subjectConfirmation: {
        recipient: acsUrl,
        inResponseTo: request.id
      },
      // The SESSION, not the assertion, is what a LogoutRequest names later.
      // This is the line that makes Single Logout able to find anything.
      sessionIndex: session.id,
      // When they authenticated, read through the `Session` concept (#1579).
      authnInstant: new Date((authn.sessionView(session).authTime || 0) *
                             1000).toISOString(),
      attributes: this.attributesFor(user),
      // Only the PEP proxy's record says so (`pepProxyResponse()`): no
      // sign-on session starts about somebody nobody verified.
      unverifiedSubject: session.unverifiedSubject === true,
      sign: this.signsAssertionFor(spEntityId)
    } };
  }

  // ---------------------------------------------------------------------------
  // WHETHER THE ASSERTION IS SIGNED (#37). `saml2.signAssertion` for this
  // service provider — unless its consumed metadata says
  // WantAssertionsSigned="true", which a PRODUCT realm honours whatever the
  // setting says: an unsigned assertion to a service provider that asked for a
  // signed one is a response weaker than the registration asked for, which is
  // `mode.sendsWeakerThanAsked()`'s question. Development honours the setting,
  // because turning it off is the test case that setting exists for, and says
  // that the service provider asked otherwise.
  // ---------------------------------------------------------------------------
  private signsAssertionFor(spEntityId): boolean {
    const { mode } = this.deps;
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.signsAssertionFor().");
    const configured = !!this.settingFor(spEntityId, 'saml2.signAssertion');
    const wanted = String(this.fieldsOf(spEntityId)
                            .samlSpWantAssertionsSigned || '') === 'TRUE';
    if (configured || !wanted) {
      log.debug("Leaving Saml2Sso.signsAssertionFor(). " + configured);
      return configured;
    }
    if (!mode.sendsWeakerThanAsked()) {
      log.info('saml2: saml2.signAssertion is off for "' + spEntityId +
               '", and its metadata says WantAssertionsSigned="true"; this ' +
               'realm is in PRODUCT mode, so the assertion is signed.');
      log.debug("Leaving Saml2Sso.signsAssertionFor(). Signed anyway.");
      return true;
    }
    log.warn('saml2: saml2.signAssertion is off for "' + spEntityId + '", ' +
             'whose metadata says WantAssertionsSigned="true". Development ' +
             'mode sends the assertion UNSIGNED as configured; product would ' +
             'sign it.');
    log.debug("Leaving Saml2Sso.signsAssertionFor(). Unsigned, as set.");
    return false;
  }

  //
  // IN THE PERSON'S LANGUAGE (#539), the words only: `note.t` is the page's
  // translator, and a refusal's `note.title` and `note.sub` arrive in English
  // and stay so (rule 1). No language chooser: the page is drawn mid-flow, by
  // the POST or GET that carried the request, and no GET redraws it without
  // issuing again — it is on screen for an instant.
  private postBindingPage(destination, field, message, relayState, note,
                          extra?, hold?, req?) {
    const { log, xmlEscape } = this.deps.helpers;
    log.debug("Entering Saml2Sso.postBindingPage(). destination=" +
              destination);
    const t = note.t;
    // Cancel sits outside the form so it does not post the response
    // (ASVS 5.0.0 3.7.3, #2518). Absent unless the notice holds, so the
    // page a suite already reads stays the same bytes.
    const inner = '<h1>' + xmlEscape(note.title) + '</h1>' +
      '<p class="sub">' + note.sub + '</p>' +
      '<form method="post" action="' + xmlEscape(destination) + '" ' +
        'id="saml2-form"><input type="hidden" ' +
        'name="' + field + '" value="' + xmlEscape(message) + '">' +
        (relayState !== undefined && relayState !== null && relayState !== ''
          ? '<input type="hidden" name="RelayState" value="' +
            xmlEscape(relayState) + '">' : '') +
        (extra || []).map(function (pair) {
          return '<input type="hidden" name="' + pair[0] + '" value="' +
                 xmlEscape(pair[1]) + '">';
        }).join('') +
        '<div class="row"><button type="submit">' +
        t.html('handoff.saml2.continueToSp') +
        '</button></div>' +
      '</form>' +
      (hold ? RedirectNotice.rememberControl(req, t, String(destination),
                                             'saml2-form') +
              RedirectNotice.cancelMarkup(t) : '') +
      '<div class="meta">' +
      '<div>' + t.html('handoff.common.postingTo',
                       { destination: destination }) + '</div>' +
      '<div>' + t.html('handoff.common.field',
                       { field: field, length: message.length }) +
      '</div><div>' +
      (relayState
        ? t.html('handoff.saml2.relayStateEchoed', { relayState: relayState })
        : t.html('handoff.saml2.relayStateNone')) + '</div><div>' +
      (hold
        ? t.html('handoff.common.leaving.held')
        : t.html('handoff.common.autopost',
                 { script: BASE_PATH + '/autopost.js' })) +
      '</div></div>';
    log.debug("Leaving Saml2Sso.postBindingPage().");
    return inner;
  }

  private sendPostBinding(res, title, inner, t, hold?) {
    const { app } = this.deps;
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.sendPostBinding().");
    // ITS ONE SCRIPT BY ITS HASH AND THIS RESPONSE'S NONCE (ASVS 5.0.0
    // 3.4.3, #2402), drawn here after the body and the policy built from
    // what was drawn, never from the page, which carries the RelayState.
    // Not drawn while the notice holds (ASVS 5.0.0 3.7.3, #2518), so no
    // unused nonce is issued. Off, or not a browser, the form still
    // submits itself.
    const scripts = hold ? null : ScriptIntegrity.scripts();
    const tag = scripts
      ? scripts.tag(BASE_PATH + '/autopost.js',
                    ScriptIntegrity.of(AUTOPOST_SCRIPT))
      : '';
    inner = inner + tag;
    // While the notice holds, the page has no script.
    if (hold) {
      res.set('Content-Security-Policy', app.contentSecurityPolicy({}));
    } else if (scripts) {
      res.set('Content-Security-Policy',
              app.contentSecurityPolicy({
                'script-src': scripts.sources() }));
    }
    res.status(HttpStatus.OK)
       .type('text/html')
       .set('Cache-Control', 'no-store')
       .send(this.page(title, inner, t));
    log.debug("Leaving Saml2Sso.sendPostBinding().");
  }

  // A message on the HTTP Redirect binding: DEFLATE, base64, URL-encode, and —
  // when this service signs its responses — the detached signature of section
  // 3.4.4.1 over the octet string in the order that section fixes.
  private redirectUrlFor(destination, field, xml, relayState, spEntityId) {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.redirectUrlFor(). field=" + field);
    const query = this.redirectQueryFor(field, xml, relayState, spEntityId);
    const qs = query.sigAlg
      ? query.qs + '&Signature=' +
        encodeURIComponent(this.signQueryString(query.qs, query.sigAlg))
      : query.qs;
    const url = destination + (destination.indexOf('?') >= 0 ? '&' : '?') + qs;
    log.debug("Leaving Saml2Sso.redirectUrlFor(). " + url.length +
              " characters.");
    return url;
  }

  // `redirectUrlFor()` with a realm key in the HSM signing the query string
  // off the event loop (#1955 P8 follow-up); the same URL.
  private async redirectUrlForAsync(destination, field, xml, relayState,
                                    spEntityId) {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.redirectUrlForAsync(). field=" + field);
    const query = this.redirectQueryFor(field, xml, relayState, spEntityId);
    const qs = query.sigAlg
      ? query.qs + '&Signature=' +
        encodeURIComponent(await this.signQueryStringAsync(query.qs,
                                                           query.sigAlg))
      : query.qs;
    const url = destination + (destination.indexOf('?') >= 0 ? '&' : '?') + qs;
    log.debug("Leaving Saml2Sso.redirectUrlForAsync(). " + url.length +
              " characters.");
    return url;
  }

  // The query string a redirect carries up to its Signature, and the SigAlg
  // to sign it with (none where the response is not signed).
  private redirectQueryFor(field, xml, relayState, spEntityId) {
    const { documentSettings } = this.deps;
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.redirectQueryFor().");
    // THE ENVELOPED SIGNATURE COMES OFF (saml-bindings-2.0-os section
    // 3.4.4.1): on this binding the query string is what is signed, below. It
    // was left on until #192, and a LogoutRequest from here then reached
    // Keycloak with an XML signature it does not read on this binding and no
    // SigAlg, which it refuses.
    let qs = field + '=' + encodeURIComponent(this.encodeRedirect(
      this.withoutEnvelopedSignature(xml)));
    if (relayState) {
      qs += '&RelayState=' + encodeURIComponent(relayState);
    }
    if (this.settingFor(spEntityId || '', 'saml2.signResponse')) {
      // ONE read of the algorithm for both halves: the SigAlg the verifier is
      // told and the algorithm the octets are signed with. See
      // signQueryString().
      const sigAlg = documentSettings.signatureOptions().sigAlg;
      qs += '&SigAlg=' + encodeURIComponent(sigAlg);
      log.debug("Leaving Saml2Sso.redirectQueryFor(). Signed.");
      return { qs: qs, sigAlg: sigAlg };
    }
    log.debug("Leaving Saml2Sso.redirectQueryFor(). Unsigned.");
    return { qs: qs, sigAlg: '' };
  }

  // THE SimpleSign FORM (#37 follow-up): the message base64'd as the POST
  // binding does it, with its enveloped signature taken OFF — the binding
  // signs the form values, and says the XML signature is to be removed — and,
  // where `saml2.signResponse` holds for this service provider, `SigAlg` and
  // `Signature` over `SAMLResponse=<b64>[&RelayState=<rs>]&SigAlg=<alg>`, the
  // octets `request_signature.ts`'s `simpleSignOctets()` checks.
  // THE MESSAGE WITHOUT ITS OWN ENVELOPED SIGNATURE: the one after the
  // root's Issuer (or first in the root). Both detached bindings sign the
  // octets instead and say the XML signature is to be removed —
  // saml-bindings-2.0-os section 3.4.4.1 for HTTP-Redirect, and the
  // SimpleSign binding's section 2.5 — and a signature inside the assertion
  // is not touched.
  private withoutEnvelopedSignature(xml) {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.withoutEnvelopedSignature().");
    log.debug("Leaving Saml2Sso.withoutEnvelopedSignature().");
    return String(xml).replace(
      /^(<[^>]*>(?:\s*<(?:[A-Za-z_][\w.-]*:)?Issuer\b[\s\S]*?<\/(?:[A-Za-z_][\w.-]*:)?Issuer>)?)\s*<(?:[A-Za-z_][\w.-]*:)?Signature\b[\s\S]*?<\/(?:[A-Za-z_][\w.-]*:)?Signature>/,
      '$1');
  }

  // Async since #1955 P8 follow-up: the form's signature is made off the
  // event loop for a realm key in the HSM.
  private async simpleSignFields(field, xml, relayState, spEntityId) {
    const { documentSettings } = this.deps;
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.simpleSignFields().");
    const bare = this.withoutEnvelopedSignature(xml);
    const message = this.encodePost(bare);
    const extra = [];
    if (this.settingFor(spEntityId || '', 'saml2.signResponse')) {
      const sigAlg = documentSettings.signatureOptions().sigAlg;
      // THE RAW XML, NOT ITS BASE64 (the SimpleSign binding, section 2.5;
      // `request_signature.ts`'s `simpleSignOctets()` says what this got
      // wrong until #189).
      const octets = field + '=' + bare +
        (relayState ? '&RelayState=' + relayState : '') +
        '&SigAlg=' + sigAlg;
      extra.push(['SigAlg', sigAlg]);
      extra.push(['Signature', await this.signQueryStringAsync(octets,
                                                                sigAlg)]);
    }
    log.debug("Leaving Saml2Sso.simpleSignFields(). signed=" +
              (extra.length > 0));
    return { message: message, extra: extra };
  }

  // The artifact of section 3.6.4: a four-byte header and two twenty-byte
  // halves.
  //
  //   TypeCode        0x0004, which is the only artifact type SAML 2.0 defines
  //   EndpointIndex   which ArtifactResolutionService to come back to; this
  //                   service publishes one, at index 0
  //   SourceID        SHA-1 of the ISSUER's entityID — not a hash for security,
  //                   an INDEX, so that a service provider talking to several
  //                   identity providers can tell whose artifact it is holding
  //                   without asking anybody
  //   MessageHandle   twenty random bytes, and the only part that is a secret
  //                   — in a service deployed as cells (#98 D10) its last
  //                   four are the minting cell's keyed tag, which is how
  //                   `/saml2/ars` at another cell finds it (`saml_cells.ts`)
  //
  // The whole 44 bytes are base64, which is what travels in `SAMLart`.
  private mintArtifact(idpEntityId, endpointIndex) {
    const { stsCrypto } = this.deps;
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.mintArtifact(). idp=" + idpEntityId);
    const header = Buffer.alloc(4);
    header.writeUInt16BE(0x0004, 0);
    header.writeUInt16BE(endpointIndex || 0, 2);
    const sourceId = stsCrypto.samlArtifactSourceId(idpEntityId);
    const handle = samlCells.stampHandle(stsCrypto.randomBytes(20));
    const artifact = Buffer.concat([header, sourceId,
                                    handle]).toString('base64');
    log.debug("Leaving Saml2Sso.mintArtifact(). " + artifact.length +
              " base64 characters.");
    return artifact;
  }

  // IS THIS A TYPE 0x0004 ARTIFACT WHOSE SourceID NAMES AN ENTITY OTHER THAN
  // this realm's one issuer (#160, #523)? A value that is not a 44-byte
  // type 0x0004 artifact names no SourceID at all, and `mintArtifact()` never
  // stored one, so it is not answered here — it is the unknown artifact it
  // looks like, and `resolveArtifact()` says so as it always did.
  private isForeignArtifact(artifact): boolean {
    const { stsCrypto } = this.deps;
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.isForeignArtifact().");
    const bytes = Buffer.from(String(artifact || ''), 'base64');
    if (bytes.length !== 44 || bytes.readUInt16BE(0) !== 0x0004) {
      log.debug("Leaving Saml2Sso.isForeignArtifact(). Not a type 0x0004 " +
                "artifact.");
      return false;
    }
    const own = stsCrypto.samlArtifactSourceId(this.idpEntityId());
    const foreign = !own.equals(bytes.subarray(4, 24));
    log.debug("Leaving Saml2Sso.isForeignArtifact(). " + foreign);
    return foreign;
  }

  // The page for an artifact that could not be stored (#614): the realm's
  // artifact store is full of unresolved artifacts. Nothing reaches the
  // service provider — see deliver() for why not a Responder Response.
  private refuseFullArtifactStore(res, spEntityId) {
    const { config, errorCodes } = this.deps;
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.refuseFullArtifactStore().");
    log.warn(errorCodes.tag('STS-SAML-0110') + 'saml2: no artifact could ' +
             'be issued for "' + (spEntityId || '(unnamed)') + '": the ' +
             'realm already holds saml2.maxArtifacts (' +
             config.value('saml2.maxArtifacts') + ') unresolved artifacts, ' +
             'and a full store refuses rather than forget one.');
    errorCodes.mark(res, 'STS-SAML-0110');
    this.samlError(res, HttpStatus.SERVICE_UNAVAILABLE, 'Busy — SAML 2.0',
      'This service is holding as many unresolved SAML artifacts as it is ' +
      'configured to (saml2.maxArtifacts), so it cannot issue another one ' +
      'until some are resolved or expire. Nothing was sent to the service ' +
      'provider. Try again shortly.', undefined, { sp: spEntityId });
    log.debug("Leaving Saml2Sso.refuseFullArtifactStore().");
  }

  // Answers false, and stashes nothing, when the realm's store is full of
  // unresolved artifacts (`saml2.maxArtifacts`); the caller refuses.
  private stashArtifact(artifact, detail): boolean {
    const { stsCrypto } = this.deps;
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.stashArtifact().");
    // Off the service provider this artifact was minted FOR, which `detail`
    // already carried before this was per application.
    const ttlS = Number(this.settingFor(detail.spEntityId || '',
                                        'saml2.artifactTtlS'));
    // `|| 300` used to follow the read, which turned a configured 0 — an
    // artifact that expires the moment it is minted, a legitimate negative test
    // — into five minutes (2026-09-12). Only a value that is not a number at
    // all falls back.
    const ttlSUsable = isFinite(ttlS) && ttlS >= 0 ? ttlS : 300;
    // The sweep first, so the bound below counts only what is still live.
    artifacts.forEach(function (v, k) {
      if (v.expires < Date.now()) {
        artifacts.delete(k);
      }
    });
    // THE BOUND (#614). Refuse, never evict: see the note on `artifacts`.
    // The registry logs the refusal (STS-CORE-0097) at most once a minute;
    // the caller marks this request's own code.
    const room = cacheRegistry.makeRoom(artifacts, maxArtifacts(), {
      policy: 'refuse', counter: artifactsCount, name: 'saml2.artifacts',
      setting: 'saml2.maxArtifacts'
    });
    if (!room.ok) {
      log.debug("Leaving Saml2Sso.stashArtifact(). The store is full.");
      return false;
    }
    // THE DIGEST IS THE KEY (#614); the artifact itself goes to the browser
    // and nowhere else.
    artifacts.set(stsCrypto.credentialDigest(artifact),
                  Object.assign({ expires: Date.now() + ttlSUsable * 1000 },
                                detail));
    log.debug("Leaving Saml2Sso.stashArtifact().");
    return true;
  }

  // Deliver a built message to a service provider, on whichever binding was
  // asked for. One function for the sign-in response and the logout response
  // alike, because the four bindings are a property of SAML and not of the
  // message.
  // Async since #1955 P8 follow-up: a detached signature (HTTP-Redirect,
  // SimpleSign) is made off the event loop for a realm key in the HSM. Every
  // caller awaits it, so the response is sent before the caller's next line.
  private async deliver(res, opts) {
    const { config } = this.deps;
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.deliver(). binding=" + opts.binding);
    if (opts.binding === BINDING_ARTIFACT) {
      const artifact = this.mintArtifact(opts.issuer, 0);
      const stashed = this.stashArtifact(artifact, {
             xml: opts.xml, spEntityId: opts.spEntityId, issuer: opts.issuer,
             inResponseTo: opts.inResponseTo, createdAt: Date.now()
      });
      if (!stashed) {
        // THE STORE IS FULL (#614), and what is refused is the DELIVERY. A
        // <samlp:Response> carrying Responder is what section 3.2.2 would
        // have a failure be — but on this binding a Response travels only
        // as an artifact, and an artifact is exactly what cannot be stored.
        // Switching the binding is not this service's to do: the service
        // provider asked for HTTP-Artifact at this assertion consumer, and
        // an endpoint declared for one binding is under no obligation to
        // read another (saml-metadata-2.0-os section 2.2.2). So the person
        // gets this service's own page, 503 as for any exhausted resource,
        // and nothing is sent to the service provider — the position
        // `samlError()` describes for a request with nowhere to answer.
        this.refuseFullArtifactStore(res, opts.spEntityId);
        log.debug("Leaving Saml2Sso.deliver(). The artifact store is full.");
        return;
      }
      let url = opts.destination +
        (opts.destination.indexOf('?') >= 0 ? '&' : '?') +
        'SAMLart=' + encodeURIComponent(artifact);
      if (opts.relayState) {
        url += '&RelayState=' + encodeURIComponent(opts.relayState);
      }
      log.info('saml2: artifact ' + artifact.slice(0, 12) + '… stands for a ' +
               opts.field +
               ' for ' + (opts.spEntityId || '(unnamed)') + '; it is ' +
                   'resolvable once, at ' +
               this.endpointsFor('', opts.spEntityId).ars + '.');
      // 303, not 302: this may follow the POST that carried the AuthnRequest,
      // and a 307 would repeat that body at the service provider. The same
      // reasoning authn.js's returnToCaller() writes down at length.
      // A browser document navigation stops on the notice instead
      // (ASVS 5.0.0 3.7.3, #2518). Off, or not a browser, the 303 is
      // the binding's hop.
      if (!RedirectNotice.redirect(res, HttpStatus.SEE_OTHER, url)) {
        res.set('Cache-Control', 'no-store').redirect(HttpStatus.SEE_OTHER,
                                                      url);
      }
      log.debug("Leaving Saml2Sso.deliver(). By artifact.");
      return;
    }
    if (opts.binding === BINDING_REDIRECT) {
      const url = await this.redirectUrlForAsync(opts.destination,
                                                 opts.field, opts.xml,
                                                 opts.relayState,
                                                 opts.spEntityId);
      const warnAt = Number(config.value('saml2.redirectWarnLength'));
      if (url.length > warnAt) {
        // Not refused — reported. Section 4.1.2 says the Redirect binding MUST
        // NOT be used for a response because it will typically exceed what a
        // user agent permits, and this service lets it happen anyway because a
        // service provider with no server behind its ACS has no other way to
        // receive one. What it will not do is let the truncation be discovered
        // as a mystery.
        log.warn('saml2: this redirect-binding response is ' + url.length +
                 ' ' +
                 'characters, which is past saml2.redirectWarnLength ' +
                 '(' + warnAt + ') and past what ' +
                 'several browsers and most CDNs carry. Section 4.1.2 says ' +
                 'the Redirect binding MUST NOT be used for a response for ' +
                 'exactly this reason. It is being sent anyway; ask for ' +
                 'ProtocolBinding=HTTP-POST or HTTP-Artifact instead.');
      }
      // The same notice as the artifact hop (ASVS 5.0.0 3.7.3, #2518).
      if (!RedirectNotice.redirect(res, HttpStatus.SEE_OTHER, url)) {
        res.set('Cache-Control', 'no-store').redirect(HttpStatus.SEE_OTHER,
                                                      url);
      }
      log.debug("Leaving Saml2Sso.deliver(). By redirect.");
      return;
    }
    // THE PAGE'S LANGUAGE (#539): the service provider's (its entityID is
    // the application a locale policy names) and the person's, where the
    // caller knows them. A note with `words` is translated by them; one
    // without — a refusal — keeps its English title and sub.
    const t = PageLocale.forPage({ application: opts.spEntityId || '',
                                   username: opts.username || '' });
    const note = Object.assign({}, opts.note,
                               opts.note.words ? opts.note.words(t) : {},
                               { t: t });
    // A browser document navigation stops until Continue. The button is
    // Continue either way (ASVS 5.0.0 3.7.3, #2518).
    const hold = RedirectNotice.holds(res.req,
                                      String(opts.destination || ''));
    if (opts.binding === BINDING_SIMPLESIGN) {
      const form = await this.simpleSignFields(opts.field, opts.xml,
                                               opts.relayState,
                                               opts.spEntityId);
      this.sendPostBinding(res, note.title,
                           this.postBindingPage(opts.destination, opts.field,
                                                form.message, opts.relayState,
                                                note, form.extra, hold,
                                                res.req), t,
                           hold);
      log.debug("Leaving Saml2Sso.deliver(). By SimpleSign.");
      return;
    }
    this.sendPostBinding(res, note.title,
                         this.postBindingPage(opts.destination, opts.field,
                                              this.encodePost(opts.xml),
                                              opts.relayState, note,
                                              undefined, hold, res.req), t,
                         hold);
    log.debug("Leaving Saml2Sso.deliver(). By form POST.");
  }

  // ---------------------------------------------------------------------------
  // THE SINGLE SIGN-ON SERVICE.
  //
  // The whole of the profile's front half is here, and it runs in five steps
  // that are worth naming because each one can end the request:
  //
  //   1. read the message off whichever binding it arrived on
  //   2. hold it and become a GET, if it arrived by POST — see decision 2
  //   3. work out where the response goes, because after this point a failure
  //      can be REPORTED to the service provider instead of shown on a page
  //   4. get a session, which may mean going to the sign-in screen and back
  //   5. build the response and deliver it on the binding that was asked for
  // ---------------------------------------------------------------------------
  // ---------------------------------------------------------------------------
  // ONE AuthnRequest ID IS ANSWERED ONCE (#190).
  //
  // saml-core-2.0-os section 3.2.1 makes the ID unique per message, and a
  // request replayed at this service — out of a proxy log, or a browser's
  // history — would otherwise start a new sign-in and deliver a fresh
  // assertion in answer to a request its service provider sent long ago. So
  // the first arrival of a request CLAIMS its issuer and ID for as long as a
  // request can be fresh (`requestWindowMs()`), through the cluster's claim
  // store, before anything else reads it; a second arrival is refused with
  // STS-SAML-0088 once the rest of the request has been checked (below, in
  // singleSignOnChecked()). A store that cannot be asked refuses too
  //: fail closed, as the artifact's claim does.
  //
  // The claim is answered in this process, synchronously, where this process
  // holds no shared claims table (`claimInProcess()`), and awaited where it
  // does. A held request coming back (`rid`) was claimed on its first arrival.
  // ---------------------------------------------------------------------------
  private singleSignOn(req, res) {
    const { clusterClaims } = this.deps;
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.singleSignOn().");
    if (this.refusedRepeat(req, res)) {
      log.debug("Leaving Saml2Sso.singleSignOn(). A repeated parameter.");
      return undefined;
    }
    const params: any = this.paramsOf(req);
    if (params.rid || !params.SAMLRequest) {
      log.debug("Leaving Saml2Sso.singleSignOn(). Nothing to claim.");
      return this.singleSignOnChecked(req, res, null);
    }
    const request: any = this.readAuthnRequest(
      this.decodeMessage(params.SAMLRequest));
    const issuer = request.ok
      ? (request.issuer || this.entityIdFromSegment(req.params.sp).entityId)
      : '';
    if (!request.ok || !request.id || !issuer) {
      // Unreadable, or naming no issuer or no ID: refused by the checks the
      // claim would only have run ahead of.
      log.debug("Leaving Saml2Sso.singleSignOn(). Nothing claimable.");
      return this.singleSignOnChecked(req, res, null);
    }
    const spec = { scope: 'saml2.authnrequest',
                   value: issuer + '\n' + request.id,
                   ttlMs: this.requestWindowMs() + CLAIM_SKEW_MS };
    const now = clusterClaims.claimInProcess(spec);
    if (now) {
      log.debug("Leaving Saml2Sso.singleSignOn(). Claimed in process.");
      return this.singleSignOnChecked(req, res, now);
    }
    log.debug("Leaving Saml2Sso.singleSignOn(). Asking the claim store.");
    return clusterClaims.claim(spec).then((claimed) => {
      return this.singleSignOnChecked(req, res, claimed);
    });
  }

  // How long a request is FRESH (#190): as long as one may be held at the
  // sign-in screen (`saml2.requestTtlMin`). Older, and its IssueInstant is
  // refused; the ID claim above lives as long.
  private requestWindowMs() {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.requestWindowMs().");
    log.debug("Leaving Saml2Sso.requestWindowMs().");
    return this.requestTtlMs();
  }

  // ---------------------------------------------------------------------------
  // THE MESSAGE'S OWN ENVELOPE (#190): what the service provider said about
  // the message itself, checked after its signature and before anything is
  // acted on. pysaml2, scripted to send each of these wrong, found every one
  // of them ANSWERED until #190.
  //
  //   Version       "2.0" (saml-core-2.0-os section 3.2.2.1: anything else is
  //                 a version this service does not speak) — STS-SAML-0087
  //   IssueInstant  present, an xs:dateTime, no later than now plus a minute
  //                 of clock disagreement (CLAIM_SKEW_MS) and no earlier than
  //                 the freshness window before it — STS-SAML-0086
  //   Destination   where present, the URL the message ARRIVED at: section
  //                 3.2.1 requires the recipient to check it and to discard a
  //                 message addressed elsewhere, and saml-bindings-2.0-os
  //                 sections 3.4.5.2 and 3.5.5.2 require it on a signed
  //                 message — whose signature is then about THIS endpoint —
  //                 so it is REQUIRED when the message is signed.
  //                 STS-SAML-0085
  //
  // `null` when it is in order; otherwise { errorCode, title, why }.
  // ---------------------------------------------------------------------------
  private envelopeProblem(req, base, spec): any {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.envelopeProblem(). " + spec.what);
    if (SamlModel.accepts(spec.message || 'saml2.AuthnRequest', 'version')
          .indexOf(spec.version) < 0) {
      log.debug("Leaving Saml2Sso.envelopeProblem(). Version.");
      return { errorCode: 'STS-SAML-0087',
               title: 'That ' + spec.what + ' is not SAML 2.0',
               why: 'Its Version is "' + spec.version + '"; this endpoint ' +
                    'speaks SAML 2.0 (saml-core-2.0-os section 3.2.2.1).' };
    }
    const issued = Date.parse(String(spec.issueInstant || ''));
    const now = Date.now();
    if (!spec.issueInstant || isNaN(issued) ||
        issued > now + CLAIM_SKEW_MS ||
        issued < now - this.requestWindowMs() - CLAIM_SKEW_MS) {
      log.debug("Leaving Saml2Sso.envelopeProblem(). IssueInstant.");
      return { errorCode: 'STS-SAML-0086',
               title: 'That ' + spec.what + ' is not fresh',
               why: 'Its IssueInstant is "' + (spec.issueInstant || '') +
                    '". A request is accepted from a minute in the future ' +
                    'to ' + Math.round(this.requestWindowMs() / 60000) +
                    ' minute(s) in the past (saml2.requestTtlMin, plus a ' +
                    'minute of clock disagreement); an older one is a ' +
                    'replay or a stale page, and a missing one is not a ' +
                    'SAML message.' };
    }
    const arrivedAt = base + req.path;
    const destination = String(spec.destination || '');
    if (destination ? destination !== arrivedAt : spec.signed) {
      log.debug("Leaving Saml2Sso.envelopeProblem(). Destination.");
      return { errorCode: 'STS-SAML-0085',
               title: 'That ' + spec.what + ' was addressed elsewhere',
               why: destination
                 ? 'Its Destination is "' + destination + '", and it ' +
                   'arrived at "' + arrivedAt + '". saml-core-2.0-os ' +
                   'section 3.2.1 has the recipient discard a message whose ' +
                   'Destination is not the location it was received at — ' +
                   'a signature over a message sent to another endpoint is ' +
                   'not a signature about this one.'
                 : 'It is signed and carries no Destination, which ' +
                   'saml-bindings-2.0-os sections 3.4.5.2 and 3.5.5.2 ' +
                   'require of a signed message, so what it was signed for ' +
                   'cannot be told.' };
    }
    log.debug("Leaving Saml2Sso.envelopeProblem(). In order.");
    return null;
  }

  // Async since #1955 P8 follow-up: every Response it delivers is signed
  // off the event loop for a realm key in the HSM. singleSignOn() returns
  // its promise to the express guard.
  private async singleSignOnChecked(req, res, claimed) {
    const { applications, audit, config, errorCodes, gate, mode,
            returnAddress } = this.deps;
    const { beginAuthentication, notePresented, sessionOf } = this.deps.authn;
    const { baseUrlOf, log, logArtifact, nowSec, randomId } = this.deps.helpers;
    log.debug("Entering Saml2Sso.singleSignOnChecked(). method=" + req.method);
    const base = baseUrlOf(req);
    const params: any = this.paramsOf(req);
    const scoped = this.entityIdFromSegment(req.params.sp);
    if (this.refusedUnregistered(res, scoped, SSO_PATH + '/{sp}')) {
      log.debug("Leaving Saml2Sso.singleSignOnChecked(). Not registered.");
      return;
    }

    // --- step 2, first, because it decides whether there is anything to read
    // --- A held request being resumed: either the browser has come back from
    // the sign-in screen, or a POST-binding request has just been turned into a
    // GET.
    const held = params.rid ? pendingRequests.get(String(params.rid)) : null;
    if (params.rid && !held) {
      log.debug("Leaving Saml2Sso.singleSignOnChecked(). " +
                "The held request had " +
                "expired.");
      errorCodes.mark(res, 'STS-SAML-0001');
      log.debug("Leaving Saml2Sso.singleSignOnChecked().");
      return this.samlError(res, HttpStatus.BAD_REQUEST,
                            'This sign-in request has expired',
        'A request is held for ' + config.value('saml2.requestTtlMin') + ' ' +
        'minute(s) (saml2.requestTtlMin) while the browser is at the sign-in ' +
        'screen. Start the AuthnRequest again from the service provider.');
    }

    const encoded = held ? held.samlRequest : params.SAMLRequest;
    if (!encoded) {
      log.debug("Leaving Saml2Sso.singleSignOnChecked(). " +
                "No SAMLRequest, so it " +
                "describes itself.");
      return this.sendPage(res, HttpStatus.OK,
                           'SAML 2.0 Single Sign-On service',
                           this.describeSsoPage(base, scoped));
    }

    const relayState = held ? held.relayState : (params.RelayState || '');
    const arrivedBy = held ? held.arrivedBy :
                      (req.method !== 'POST' ? BINDING_REDIRECT
                        : (params.Signature ? BINDING_SIMPLESIGN
                                            : BINDING_POST));
    const xml = this.decodeMessage(encoded);
    logArtifact('SAML 2.0 AuthnRequest', 'as received on the ' +
                (arrivedBy === BINDING_REDIRECT ? 'HTTP Redirect'
                  : (arrivedBy === BINDING_SIMPLESIGN ? 'HTTP POST SimpleSign'
                                                      : 'HTTP POST')) +
                    ' ' +
                    'binding', xml);
    const request: any = this.readAuthnRequest(xml);
    if (!request.ok) {
      log.debug("Leaving Saml2Sso.singleSignOnChecked(). " +
                "The message could not be " +
                "read.");
      errorCodes.mark(res, 'STS-SAML-0002');
      log.debug("Leaving Saml2Sso.singleSignOnChecked().");
      return this.samlError(res, HttpStatus.BAD_REQUEST,
                            'That is not an AuthnRequest',
        request.why + '. The Single Sign-On service reads ' +
        '<samlp:AuthnRequest> (saml-core-2.0-os section 3.4.1); a ' +
        '<samlp:LogoutRequest> goes to ' +
        SLO_PATH + '.');
    }
    // --- THE SIGNATURE (#37, decision 3) ------------------------------------
    // Checked ONCE, on the request's first arrival, because that is the only
    // moment the Redirect binding's raw query string exists — the return trip
    // is a GET carrying `rid` and nothing else. The outcome rides on the held
    // record, which is this service's own copy and not something a browser
    // can edit. A signature that fails is refused in every mode; an unsigned
    // request only where one is required. Refused on a PAGE, for the reason an
    // unregistered address is: the AssertionConsumerServiceURL a Response
    // would go to is part of what the signature was meant to protect.
    // --- A SERVICE PROVIDER NOBODY REGISTERED GETS NOTHING, IN PRODUCT -------
    // (#496). rcbj: in product an unregistered application gets nothing but
    // a 404 or its protocol's own "unknown application" error, and nothing
    // is learnt from it. Asked on the request's first arrival, BEFORE the
    // signature check — which writes a `saml2.request.signature` audit row,
    // and on a refusal filed a sighting on any entry the Issuer named — and
    // answered on a PAGE: no Response may go to an AssertionConsumerService
    // nobody registered. "Registered" is #494's word (`appRegisteredBy`), so
    // an entry a development sighting filed is refused like none. ONE thing
    // is still asked first: a Metadata Query lookup for an entityID with no
    // entry, which `queueMdqLookup()` makes in product only with a realm
    // trust anchor and turns into a registration only when the answer
    // verifies (#112) — the operator's MDQ is consulted, nothing is taken
    // from the request, and the request itself is refused either way.
    if (!held && !mode.issuesToUnregisteredApplications()) {
      const named = String(request.issuer || scoped.entityId || '');
      const entry: any = named ? applications.get(named) : null;
      if (!entry || !String(entry.registeredBy || '')) {
        if (named && !entry) {
          this.deps.spMetadata.queueMdqLookup(named);
        }
        errorCodes.mark(res, 'STS-SAML-0103');
        log.debug("Leaving Saml2Sso.singleSignOnChecked(). The service " +
                  "provider is not registered.");
        return this.samlError(res, HttpStatus.FORBIDDEN,
                              'That service provider is not ' +
                              'registered',
          (named ? 'The AuthnRequest\'s Issuer is "' + named + '", and no '
                 : 'The AuthnRequest names no Issuer, so no ') +
          'SAML 2.0 service provider is registered under it in this realm. ' +
          'In product mode this identity provider answers only a service ' +
          'provider registered ahead of time (the console, /admin-api, ' +
          'RFC 7591, an LDAP add under ou=applications or verified ' +
          'metadata); one that was only seen is not registered, ' +
          'and no Response is sent anywhere.', undefined,
          { sp: named, relayState: relayState });
      }
    }

    let verification = held ? held.verification : null;
    if (!verification) {
      const claimed = request.issuer || scoped.entityId;
      const checked = this.checkSignature(req, base, {
        what: 'AuthnRequest', field: 'SAMLRequest', xml: xml,
        params: params, spEntityId: claimed
      });
      if (checked.refusal.refuse) {
        if (claimed && applications.get(claimed)) {
          this.recordServiceProvider({
            identifier: claimed, kind: 'saml2-service-provider',
            protocol: 'SAML 2.0', counts: false,
            note: 'sent an AuthnRequest to the Web Browser SSO profile',
            fields: {
              samlAuthnRequestSigned: checked.assessment.signed ? 'TRUE' :
                                                                  'FALSE',
              samlAuthnRequestVerification: checked.summary
            }
          });
        }
        errorCodes.mark(res, checked.refusal.errorCode || 'STS-SAML-0061');
        log.debug("Leaving Saml2Sso.singleSignOnChecked(). The signature was " +
                  "refused.");
        return this.samlError(res, HttpStatus.FORBIDDEN, checked.refusal
          .title ||
                              'That AuthnRequest\'s signature is not accepted',
                              checked.refusal.why, undefined,
        { sp: request.issuer || scoped.entityId, relayState: relayState });
      }
      verification = {
        signed: checked.assessment.signed,
        outcome: checked.assessment.outcome,
        binding: checked.assessment.binding,
        sigAlg: checked.assessment.sigAlg,
        weak: checked.assessment.weak,
        why: checked.assessment.why,
        summary: checked.summary,
        observed: checked.observed
      };
    }
    request.signed = !!verification.signed;
    request.sigAlg = String(verification.sigAlg || '');
    request.signingCertificate = String(verification.observed || '');
    request.verification = verification;

    // --- THE ENVELOPE AND THE ID (#190), on the FIRST arrival only: a held
    // request coming back is this service's own copy, already checked and
    // already claimed. Refused on a PAGE, for the signature's reason above.
    if (!held) {
      const problem = this.envelopeProblem(req, base, {
        what: 'AuthnRequest', version: request.version,
        issueInstant: request.issueInstant,
        destination: request.destination, signed: request.signed
      });
      const replay = claimed && !claimed.ok
        ? (claimed.reason === 'used'
          ? { errorCode: 'STS-SAML-0088',
              title: 'That AuthnRequest has already been answered',
              why: 'Its ID "' + request.id + '" from "' +
                   (request.issuer || scoped.entityId) + '" arrived ' +
                   'before. saml-core-2.0-os section 3.2.1 makes a request ' +
                   'ID unique, and one arriving twice is a replay — of a ' +
                   'page from a browser\'s history, or of a message ' +
                   'captured on its way here. Start again from the service ' +
                   'provider.' }
          : { errorCode: 'STS-SAML-0089',
              title: 'That AuthnRequest could not be checked for a replay',
              why: 'The store that remembers which requests were answered ' +
                   'could not be asked (' + String(claimed.why || '') +
                   '), and a request that cannot be shown to be new is ' +
                   'refused rather than answered.' })
        : null;
      const refusal = problem || replay;
      if (refusal) {
        audit.audit({
          action: 'saml2.authnrequest', outcome: 'refused',
          errorCode: refusal.errorCode, protocol: 'SAML 2.0',
          channel: 'http',
          target: String(request.issuer || scoped.entityId || ''),
          summary: 'An AuthnRequest was refused: ' + refusal.title,
          detail: { id: request.id, issueInstant: request.issueInstant,
                    destination: request.destination }
        });
        log.warn('saml2: refused an AuthnRequest from "' +
                 (request.issuer || scoped.entityId || '(unnamed)') + '": ' +
                 refusal.why);
        errorCodes.mark(res, refusal.errorCode);
        log.debug("Leaving Saml2Sso.singleSignOnChecked(). " +
                  refusal.errorCode);
        // error-code: none — marked above: refusal.errorCode is 0085–0089.
        return this.samlError(res, HttpStatus.BAD_REQUEST, refusal.title,
                              refusal.why, undefined,
          { sp: request.issuer || scoped.entityId, relayState: relayState });
      }
    }

    // --- step 2 proper -------------------------------------------------------
    // A POST-binding request has to become a GET before this service can see
    // its own session cookie: the cookie is SameSite=Lax, the POST is
    // cross-site, and the cookie is therefore NOT sent — so a signed-in person
    // would be shown the sign-in screen every time. Holding the request and
    // 303ing to a GET on this same endpoint is a top-level GET navigation,
    // which Lax does carry. This is the difference from ws-federation/wsfed.ts,
    // which answers the same problem with a sign-in screen of its own; see
    // decision 2.
    if (!held && (arrivedBy === BINDING_POST ||
                  arrivedBy === BINDING_SIMPLESIGN)) {
      const record = {
        id: randomId(18), samlRequest: String(encoded),
        relayState: String(relayState || ''),
        arrivedBy: arrivedBy, signature: String(params.Signature || ''),
        sigAlg: String(params.SigAlg || ''), expires: Date.now() +
          this.requestTtlMs(),
        verification: verification
      };
      pendingRequests.set(record.id, record);
      pendingRequests.forEach(function (v, k) {
        if (v.expires < Date.now()) pendingRequests.delete(k);
      });
      log.debug("Leaving Saml2Sso.singleSignOnChecked(). " +
                "Held and redirected so the " +
                "session cookie is visible.");
      return res.set('Cache-Control', 'no-store')
                .redirect(HttpStatus.SEE_OTHER,
                          req.path + '?rid=' + encodeURIComponent(record.id));
    }

    // --- step 3: where does the answer go ------------------------------------
    const spEntityId = request.issuer || scoped.entityId;
    if (!spEntityId) {
      log.debug("Leaving Saml2Sso.singleSignOnChecked(). " +
                "The request names no " +
                "issuer.");
      errorCodes.mark(res, 'STS-SAML-0003');
      log.debug("Leaving Saml2Sso.singleSignOnChecked().");
      return this.samlError(res, HttpStatus.BAD_REQUEST,
                            'The AuthnRequest names no issuer',
        'A <saml:Issuer> is what says which service provider this request is ' +
        'from, and it becomes the assertion\'s audience restriction. An ' +
        'assertion with no audience is one any service provider would be ' +
        'entitled to accept.');
    }
    const idpEntityId = this.idpEntityId();
    const known = this.fieldsOf(spEntityId);
    // The assertion consumer service URL, in the order a real identity provider
    // would take it — except that the middle step, SP metadata, is one this
    // service does not have.
    //
    // **WHETHER IT IS VALIDATED DEPENDS ON THE MODE (2026-09-12).** In
    // development it is not, exactly as WS-Federation's wreply is not and for
    // the same stated reason: that mode accepts arbitrary return URLs on
    // purpose, and a request naming none goes to the registered value, or is
    // refused when there is none (there is no mock to fall back on since
    // #592). In PRODUCT
    // (`mode.acceptsUnregisteredAddresses()` false) the URL must be one of the
    // `samlAssertionConsumerService` values on this service provider's entry, a
    // request naming another is REFUSED on a page — not delivered a failure
    // Response, because the address that Response would go to is the one in
    // question — and there is no demonstration fallback.
    // `saml/return_address.ts` is the
    // rule, shared with the other two profiles.
    //
    // Either way it must be an absolute http(s) URL, because a form action that
    // is not one posts back to this origin and the failure reads as a service
    // provider that ignored the response.
    //
    // WHICH OF THE ENTRY'S ADDRESSES COUNT is
    // `applications.returnAddressesOf()`'s to say (2026-09-12): in product an
    // ACS URL a development-mode request recorded is still marked OBSERVED and
    // is withheld until an operator confirms it. In development it answers
    // every value, as this line always read.
    //
    // **AND A SERVICE PROVIDER WHOSE METADATA WAS CONSUMED (#37)** is answered
    // at one of the endpoints that metadata registered — by index, by URL or
    // by default — in every mode; see registeredAcsFor(). What it chooses is
    // then held to the same rule as any other address, so an endpoint an
    // operator has since removed from samlAssertionConsumerService is refused
    // in product like any unregistered one.
    const consumedAcs = this.registeredAcsFor(request, known);
    if (consumedAcs.consumed && !consumedAcs.ok) {
      log.info('saml2: refused an AuthnRequest from "' + spEntityId + '": ' +
               consumedAcs.why);
      errorCodes.mark(res, consumedAcs.errorCode || 'STS-SAML-0070');
      log.debug("Leaving Saml2Sso.singleSignOnChecked(). Not a registered " +
                "assertion consumer service.");
      return this.samlError(res, HttpStatus.BAD_REQUEST,
                            'That assertion consumer service is ' +
                                      'not registered', consumedAcs.why,
        undefined,
        { sp: spEntityId, acs: request.acsUrl, relayState: relayState });
    }
    const acsKnown =
      applications.returnAddressesOf(known,
                                     'samlAssertionConsumerService');
    const acsWhere = returnAddress.resolve({
      requested: consumedAcs.consumed ? consumedAcs.url : request.acsUrl,
      registered: acsKnown.registered,
      unconfirmed: acsKnown.unconfirmed,
      attribute: 'samlAssertionConsumerService',
      parameter: 'AssertionConsumerServiceURL',
      application: spEntityId
    });
    if (!acsWhere.ok) {
      log.info('saml2: refused an AuthnRequest from "' + spEntityId + '": ' +
               acsWhere.why);
      log.debug("Leaving Saml2Sso.singleSignOnChecked(). " +
                "The assertion consumer " +
                "service is not registered.");
      errorCodes.mark(res, errorCodes.codeOf(acsWhere) || 'STS-SAML-0005');
      log.debug("Leaving Saml2Sso.singleSignOnChecked().");
      return this.samlError(res, HttpStatus.BAD_REQUEST,
                            'That assertion consumer service is ' +
                                      'not registered', acsWhere.why, undefined,
        { sp: spEntityId, acs: request.acsUrl, relayState: relayState });
    }
    const acsUrl = String(acsWhere.url);
    if (!/^https?:\/\//i.test(acsUrl)) {
      log.debug("Leaving Saml2Sso.singleSignOnChecked(). The ACS URL is not " +
                "absolute.");
      errorCodes.mark(res, 'STS-SAML-0006');
      log.debug("Leaving Saml2Sso.singleSignOnChecked().");
      return this.samlError(res, HttpStatus.BAD_REQUEST,
                            'The assertion consumer service URL ' +
                                      'must be absolute',
        'It is "' + acsUrl + '". The response is delivered to that address ' +
        'by form POST, by redirect or as an artifact, and a relative value ' +
        'addresses this service instead — which looks exactly like a service ' +
        'provider that ignored the response.', undefined,
        { sp: spEntityId, acs: acsUrl, relayState: relayState });
    }
    let wanted = this.responseBindingFor(request);
    if (wanted.error) {
      log.debug("Leaving Saml2Sso.singleSignOnChecked(). An unimplemented " +
                "ProtocolBinding was asked for.");
      errorCodes.mark(res, 'STS-SAML-0007');
      log.debug("Leaving Saml2Sso.singleSignOnChecked().");
      return this.samlError(res, HttpStatus.BAD_REQUEST,
                            'That response binding is not implemented',
        'This request asked for ProtocolBinding="' + wanted.error + '". This ' +
        'identity provider delivers a response over HTTP POST, HTTP Redirect ' +
        'and HTTP Artifact, which are the three its metadata advertises.',
        // It is refused rather than quietly answered over HTTP POST, because
        // a service provider that asked for PAOS and received a form post
        // would conclude that PAOS worked — said on the page, translated.
        'paos', { sp: spEntityId, acs: acsUrl, binding: wanted.error,
                  relayState: relayState });
    }
    // The registered endpoint's own binding, where the metadata chose it.
    if (consumedAcs.consumed && this.deliverable(consumedAcs.binding)) {
      wanted = { binding: consumedAcs.binding, stated: true };
    }
    const acsFrom = consumedAcs.consumed ? consumedAcs.from : acsWhere.from;

    // THE SERVICE PROVIDER, recorded now that the request has been understood
    // and before anything can go wrong at the sign-in screen. `counts: false`
    // because an AuthnRequest is not an authentication — the person may never
    // sign in — and counting one here would double every successful flow.
    this.recordServiceProvider({
           identifier: spEntityId,
           kind: 'saml2-service-provider',
           protocol: 'SAML 2.0',
           note: 'sent an AuthnRequest to the Web Browser SSO profile',
           counts: false,
           fields: {
             samlEntityId: spEntityId,
             samlAssertionConsumerService: acsUrl,
             samlNameIdFormat: request.nameIdFormat || '',
             samlResponseBinding: wanted.binding,
             samlAuthnRequestSigned: request.signed ? 'TRUE' : 'FALSE',
             samlAuthnRequestVerification: String(
               request.verification.summary || ''),
             // OBSERVED, never registered — decision 3. Empty when the request
             // carried no certificate or one already trusted.
             samlObservedSigningCertificate: request.signingCertificate || ''
           }
    });

    // MAY THIS SERVICE PROVIDER START A SIGN-IN AT ALL (#426, #711):
    // `saml2.spInitiatedSso` for it, the realm default (on) unless
    // `saml2SpInitiatedSso` on its entry says otherwise. Off, it is reached
    // only through identity-provider-initiated sign-in, and its request is
    // answered RequestDenied — the policy refusal's shape below, and for the
    // same reason: the request was well formed and this end declined it,
    // and section 3.2.2 has a status for that which the service provider
    // can act on. Here, after the request is understood and its sighting
    // recorded, and before the sign-in screen: a person is not made to sign
    // in for a Response that was always going to be a refusal.
    if (!this.settingFor(spEntityId, 'saml2.spInitiatedSso')) {
      log.info('saml2: refused an AuthnRequest from "' + spEntityId + '": ' +
               'saml2.spInitiatedSso is off for it.');
      pendingRequests.delete(String(params.rid || ''));
      errorCodes.mark(res, 'STS-SAML-0111');
      const closed = await this.buildResponseAsync({
        issuer: idpEntityId, sp: spEntityId,
        destination: acsUrl, inResponseTo: request.id,
        status: STATUS_RESPONDER,
        subStatus: STATUS_REQUEST_DENIED,
        statusMessage: 'This identity provider does not answer a sign-in ' +
                       'this service provider starts (saml2.spInitiatedSso ' +
                       'is off for it).'
      });
      await this.deliver(res, {
             binding: wanted.binding, destination: acsUrl,
             field: 'SAMLResponse', xml: closed.xml,
             relayState: relayState, issuer: idpEntityId,
             spEntityId: spEntityId, inResponseTo: request.id,
             note: { title: 'Refused — SAML 2.0',
                     sub: 'A <samlp:Response> carrying RequestDenied. ' +
                          'Service-provider-initiated sign-in is turned off ' +
                          'for this service provider.' }
      });
      log.debug("Leaving Saml2Sso.singleSignOnChecked(). Service-provider-" +
                "initiated sign-in is off.");
      return;
    }

    // THE NAMEIDPOLICY, against a service provider that DECLARED its formats
    // (#37). A Response carrying InvalidNameIDPolicy, which is what section
    // 3.4.1.1 says and what a service provider's error handling should meet.
    const policyProblem = this.nameIdPolicyProblem(request, known);
    if (policyProblem) {
      log.info('saml2: ' + policyProblem + ' Answering "' + spEntityId +
               '" with InvalidNameIDPolicy.');
      pendingRequests.delete(String(params.rid || ''));
      errorCodes.mark(res, 'STS-SAML-0071');
      const refusal = await this.buildResponseAsync({
        issuer: idpEntityId, sp: spEntityId,
        destination: acsUrl, inResponseTo: request.id,
        status: STATUS_REQUESTER,
        subStatus: STATUS_INVALID_NAMEID_POLICY,
        statusMessage: policyProblem
      });
      await this.deliver(res, {
             binding: wanted.binding, destination: acsUrl,
             field: 'SAMLResponse', xml: refusal.xml,
             relayState: relayState, issuer: idpEntityId,
             spEntityId: spEntityId, inResponseTo: request.id,
             note: { title: 'Refused — SAML 2.0',
                     sub: 'A <samlp:Response> carrying InvalidNameIDPolicy. ' +
                          policyProblem }
      });
      log.debug("Leaving Saml2Sso.singleSignOnChecked(). InvalidNameIDPolicy.");
      return;
    }

    // The person cancelled at the screen, or it failed. authn.js reports back
    // on the query string and leaves it to the CALLER to decide what its
    // protocol does — and what this one does is send a Response carrying a
    // status, because section 3.2.2 has one for exactly this and a service
    // provider's handling of it is worth exercising.
    //
    // **BEFORE THE SESSION IS LOOKED AT, AND IT WAS AFTER UNTIL 2026-09-14.** A
    // person who cancels has, by definition, no session — so step 4 found none,
    // sent them straight back to the sign-in screen, and Cancel never reached
    // this block at all: a loop between the screen and this endpoint. The
    // authorization endpoint has always checked `authn_error` before the
    // session for exactly this reason (`authn/CLAUDE.md`).
    if (params.authn_error) {
      log.debug("The sign-in did not complete: " + params.authn_error);
      pendingRequests.delete(String(params.rid || ''));
      errorCodes.mark(res, 'STS-SAML-0009');
      const refusal = await this.buildResponseAsync({
        issuer: idpEntityId, sp: spEntityId,
        destination: acsUrl, inResponseTo: request.id,
        status: STATUS_RESPONDER,
        subStatus: STATUS_AUTHN_FAILED,
        statusMessage: String(params.authn_error_description ||
                                   params.authn_error)
      });
      await this.deliver(res, {
             binding: wanted.binding, destination: acsUrl,
               field: 'SAMLResponse',
             xml: refusal.xml,
             relayState: relayState, issuer: idpEntityId,
               spEntityId: spEntityId,
             inResponseTo: request.id,
             note: { title: 'Sign-in failed — SAML 2.0',
                     sub: 'A <samlp:Response> carrying AuthnFailed. Unlike ' +
                          'WS-Federation\'s passive profile, this one has ' +
                          'somewhere to report a cancellation to.' }
      });
      log.debug("Leaving Saml2Sso.singleSignOnChecked(). AuthnFailed.");
      return;
    }

    // --- step 4: a session
    // ----------------------------------------------------
    // WHICH ACCOUNT, WHERE THE BROWSER HOLDS SEVERAL (#561): the
    // AuthnRequest's <saml:Subject> NameID is handed to the sign-in service
    // as a hint before the session is asked for, so the session answered is
    // the one it names — as OpenID Connect's `login_hint` is at the
    // authorization endpoint. A NameID naming no live account here answers
    // no session (never another account), and the sign-in screen is drawn
    // with that name filled in. Nothing changes with `authn.multipleAccounts`
    // off.
    this.deps.authn.hintAccount(req, this.accountHintOf(request));
    const session = sessionOf(req);
    const wantsMfa = request.requestedAuthnContexts.some(function (ref) {
      return AC_MFA_DEMANDS.indexOf(ref) >= 0;
    });
    // The EAP classes, from the one leaf (#736). A list that is not only
    // those URIs is not this demand: another named class can answer it.
    const eapDemand = PhishingResistance.signInFor(
      request.requestedAuthnContexts);
    const readNow = session ? this.authnContextFor(session) : null;
    const mfaUnmet = !!(session && wantsMfa && readNow &&
                        !readNow.multiFactor);
    const eapUnmet = !!(session && !PhishingResistance.eapDemandMet(
      session, request.requestedAuthnContexts));
    // A REQUIRED DYNAMIC ROLE THE SESSION CHOSE NOTHING FOR (#1072): single
    // sign-on carries no new choice, so the person signs in again, where the
    // role step is drawn — once, as a ForceAuthn is (`returned` below).
    const roleOwed = !!session &&
      typeof this.deps.authn.roleChoiceOwed === 'function' &&
      this.deps.authn.roleChoiceOwed(session, spEntityId);
    const stale = mfaUnmet || eapUnmet || roleOwed;
    // ---------------------------------------------------------------------
    // ONE TRIP TO THE SIGN-IN SCREEN PER REQUEST, AND NEVER A SECOND
    // (2026-09-14).
    //
    // The request is HELD while the person is at the screen, and the return
    // address reads it again from its XML — so `ForceAuthn="true"` was just as
    // true on the way back, the session the person had just made did not
    // change that, and they were sent to the screen again, for ever. The same
    // loop waited for a RequestedAuthnContext the sign-in could not meet (a
    // federated partner that authenticated with one factor, say).
    //
    // So the trip is RECORDED on the held request (`forcedAt`), and a request
    // that has made it is never redirected again: it is answered from a session
    // authenticated at or after that instant — which is what ForceAuthn asks
    // for, saml-core-2.0-os section 3.4.1 — and otherwise a Response with a
    // status goes back to the service provider: NoAuthnContext where the
    // authentication context is still not met, AuthnFailed where no fresh
    // authentication happened. RFC 9470's step-up takes the same shape at the
    // authorization endpoint (`step_up_honoured`), for the same reason.
    //
    // **FRESH IS COMPARED IN WHOLE SECONDS**, because `authTime` is one: a
    // session authenticated earlier in the same second as the trip counts as
    // fresh. The marker is on the SERVER's copy of the request, so a browser
    // cannot claim to have made the trip.
    // ---------------------------------------------------------------------
    const returned = !!(held && held.forcedAt);
    if (!returned && (!session || request.forceAuthn || stale)) {
      if (request.isPassive) {
        // IsPassive says the identity provider MUST NOT take control of the
        // user interface — so the answer is a Response carrying NoPassive,
        // delivered to the service provider, and not a sign-in screen. It is
        // one of the two status codes a service provider is most likely never
        // to have handled, which is exactly why it is implemented rather than
        // ignored.
        log.debug("IsPassive is set and there is no usable session, so " +
                  "NoPassive goes back.");
        // SEVERAL ACCOUNTS AND NOTHING TO CHOOSE BY (#561) is a case of the
        // same rule: the account picker is user interface, so it is
        // NoPassive too, recorded as the `account.ambiguous` row.
        // `accountChoiceNeeded()` is null with `authn.multipleAccounts`
        // off, and the message is then today's.
        //
        // **THE STATUS MESSAGE SAYS NOTHING ABOUT THE BROWSER'S ACCOUNTS**
        // (rcbj's decision on #561). The Response goes to the service
        // provider, and through the browser to whatever page posted the
        // AuthnRequest — so "signed in to 3 accounts" would tell any site
        // able to send a passive request how many people use this browser,
        // and "no session" where there are several would be a different
        // sentence for the same fact. One generic sentence for every
        // account-choice case (ambiguous, a hint naming nobody here, a
        // member that could not be read); how many and why is the audit
        // row's, for the operator.
        const accountChoice = session ? null
          : this.deps.authn.accountChoiceNeeded(req);
        const ambiguous = !!(accountChoice &&
                             accountChoice.reason === 'ambiguous');
        if (ambiguous) {
          this.deps.authn.noteAccountAmbiguous(req, 'SAML 2.0',
            'NoPassive was answered (IsPassive)');
        }
        errorCodes.mark(res, 'STS-SAML-0008');
        const refusal = await this.buildResponseAsync({
          issuer: idpEntityId, sp: spEntityId,
          destination: acsUrl, inResponseTo: request.id,
          status: STATUS_RESPONDER, subStatus: STATUS_NO_PASSIVE,
          statusMessage: session
            ? (eapUnmet && !mfaUnmet
              ? 'The session here does not meet the RequestedAuthnContext, ' +
                'and IsPassive forbids asking for it.'
              : 'The session here has one factor and this request asked ' +
                'for more, and IsPassive forbids asking for it.')
            : (accountChoice
              ? 'This request cannot be answered without asking the person ' +
                'at the browser, and IsPassive forbids asking.'
              : 'There is no browser session here, and IsPassive forbids ' +
                'asking for one.')
        });
        await this.deliver(res, {
               binding: wanted.binding, destination: acsUrl,
                 field: 'SAMLResponse',
               xml: refusal.xml,
               relayState: relayState, issuer: idpEntityId,
                 spEntityId: spEntityId,
               inResponseTo: request.id,
               note: { title: 'Refused — SAML 2.0',
                       sub: 'A <samlp:Response> carrying NoPassive. ' +
                            'IsPassive="true" forbids this identity provider ' +
                            'from taking control of the user interface, so ' +
                            'it reports rather than asks.' }
        });
        log.debug("Leaving Saml2Sso.singleSignOnChecked(). NoPassive.");
        return;
      }
      // Hold the request and go to authn.js's screen. The return address is a
      // GET on this endpoint carrying the held id, so coming back runs this
      // function again from the top with a session in place.
      const record = held || {
        id: randomId(18), samlRequest: String(encoded),
        relayState: String(relayState || ''),
        arrivedBy: arrivedBy, signature: String(params.Signature || ''),
        sigAlg: String(params.SigAlg || ''),
        verification: verification
      };
      record.expires = Date.now() + this.requestTtlMs();
      // The trip, recorded before it is made. See `returned` above.
      record.forcedAt = nowSec();
      pendingRequests.set(record.id, record);
      pendingRequests.forEach(function (v, k) {
        if (v.expires < Date.now()) pendingRequests.delete(k);
      });
      const returnTo = req.path + '?rid=' + encodeURIComponent(record.id);
      const where = beginAuthentication({
        returnTo: returnTo,
        hint: request.subjectHint,
        // The service provider's entityID is its identifier in the application
        // registry, so an entry naming a federation relationship federates a
        // SAML 2.0 sign-in exactly as it federates an OAuth one. Nothing in
        // this module knows that happened: what comes back is a session.
        application: spEntityId,
        presentsClientId: false,
        // A RequestedAuthnContext demanding more than one factor takes the
        // opt-out away rather than being refused — what WS-Federation's wauth
        // does with the same demand too. See the note on AC_MFA_DEMANDS.
        // An EAP-only list forces a key, and a hardware-only list narrows
        // that key (#736). Either is false when the request did not ask.
        forceMfa: wantsMfa,
        forceKey: eapDemand.forceKey,
        phishingClass: eapDemand.phishingClass,
        // WHETHER THE ACCOUNT PICKER COMES FIRST (#561), where the browser
        // holds several accounts: ForceAuthn asks for a fresh
        // authentication, so never — the prompt=login of this protocol.
        // Read only with `authn.multipleAccounts` on.
        accountChoice: request.forceAuthn ? 'never' : '',
        request: req,
        protocol: 'SAML 2.0',
        details: [
          { label: 'Service provider', value: spEntityId,
            note: 'the <saml:Issuer> of the AuthnRequest, and the audience ' +
                  'of the assertion.' },
          { label: 'Assertion consumer service', value: acsUrl,
            note: 'where the response is delivered — ' + acsFrom +
                  (mode.acceptsUnregisteredAddresses()
                    ? '. Not checked against any registration in this mode.'
                    : '. Checked against the registration, which this mode ' +
                      'requires.') },
          { label: 'Response binding', value: wanted.binding,
            note: wanted.stated ? 'asked for by ProtocolBinding.'
                                : 'the default, because the request named ' +
                                  'none.' },
          { label: 'Request signature',
            value: String(request.verification.outcome || 'unsigned'),
            note: String(request.verification.why || '') + '.' },
          { label: 'NameID format',
            value: this.nameIdFormatFor(request, spEntityId),
            note: request.nameIdFormat ? 'asked for by NameIDPolicy.'
                                       : 'this service\'s default: the ' +
                                         'request asked for none.' }
        ].concat(request.forceAuthn
          ? [{ label: 'ForceAuthn', value: 'true',
               note: 'why this screen appeared even though a session already ' +
                     'existed.' }]
          : []).concat(stale
          ? [{ label: 'RequestedAuthnContext',
               value: request.requestedAuthnContexts.join(' '),
               note: mfaUnmet
                 ? 'more than one factor was asked for and this session ' +
                   'has one.'
                 : 'a phishing-resistant class was required and this ' +
                   'session has not earned it.' }]
          : [])
      });
      log.debug("Leaving Saml2Sso.singleSignOnChecked(). " +
                "To the sign-in screen, " +
                "returning to " +
                returnTo + ".");
      return res.set('Cache-Control', 'no-store').redirect(HttpStatus.SEE_OTHER,
                                                           where);
    }

    // BACK FROM THE ONE TRIP, and what it did not achieve is REPORTED rather
    // than asked for again.
    if (returned) {
      const fresh = !!session &&
                    Number(session.authTime || 0) >= Number(held.forcedAt);
      // Re-read after the trip: the session may be a new authentication.
      const readBack = session ? this.authnContextFor(session) : null;
      const mfaUnmetNow = !!session && wantsMfa &&
                          !(readBack && readBack.multiFactor);
      const eapUnmetNow = !!session && !PhishingResistance.eapDemandMet(
        session, request.requestedAuthnContexts);
      const unmet = !session || (request.forceAuthn && !fresh)
        ? 'authn' : (mfaUnmetNow ? 'context' : (eapUnmetNow ? 'eap' : ''));
      if (unmet) {
        const why = unmet === 'authn'
          ? (!session
            ? 'The person came back from the sign-in screen with no session.'
            : 'ForceAuthn asked for a fresh authentication and the person ' +
              'came back from the sign-in screen without authenticating ' +
              'again.')
          : 'The person signed in, and the session still does not meet the ' +
            'RequestedAuthnContext (' +
              request.requestedAuthnContexts.join(' ') +
            ').';
        log.info('saml2: ' + why + ' Answering "' + spEntityId + '" with a ' +
                 'status rather than sending the person to the sign-in ' +
                 'screen a second time.');
        pendingRequests.delete(String(params.rid || ''));
        const subStatus = unmet === 'authn'
          ? STATUS_AUTHN_FAILED
          : STATUS_NO_AUTHN_CONTEXT;
        errorCodes.mark(res, unmet === 'authn' ? 'STS-SAML-0055'
          : (unmet === 'eap' ? 'STS-SAML-0116' : 'STS-SAML-0056'));
        const refusal = await this.buildResponseAsync({
          issuer: idpEntityId, sp: spEntityId,
          destination: acsUrl, inResponseTo: request.id,
          status: STATUS_RESPONDER, subStatus: subStatus, statusMessage: why
        });
        await this.deliver(res, {
               binding: wanted.binding, destination: acsUrl,
                 field: 'SAMLResponse',
               xml: refusal.xml,
               relayState: relayState, issuer: idpEntityId,
                 spEntityId: spEntityId,
               inResponseTo: request.id,
               note: { title: 'Refused — SAML 2.0',
                       sub: 'A <samlp:Response> carrying ' +
                            subStatus.split(':').pop() + '. ' + why }
        });
        log.debug("Leaving Saml2Sso.singleSignOnChecked(). " +
                  subStatus.split(':').pop() + ".");
        return;
      }
    }

    // --- step 5: the answer
    // ---------------------------------------------------
    //
    // SINGLE SIGN-ON JUST HAPPENED, IF THE SESSION WAS NOT MADE FOR THIS
    // REQUEST. CAEP is a vocabulary about SESSIONS and not about the protocol
    // that minted one, so a `session-presented` is as due here as it is at the
    // authorization endpoint — and until this call existed a receiver watching
    // a stream saw a SAML 2.0 session start and end while every single sign-on
    // between the two was silent. `authn.notePresented()` drops the FIRST
    // presentation of a brand-new session, because that one is the sign-in's
    // own return trip through this endpoint and not single sign-on; its header
    // argues it, and the flag it spends is set by `startSession()` whichever
    // protocol called it, so a sign-in HERE and a later OIDC authorization
    // request report exactly one presentation between them.
    //
    // Here rather than beside `sessionOf()` at step 4, for the reason that call
    // site gives: this is the branch that HONOURS the session, and the two
    // above it — IsPassive with nothing usable, and a sign-in that came back
    // carrying `authn_error` — end in a Response carrying a status instead. THE
    // ROLE GATE, asked once the session is known to be the one that will answer
    // this request and before anything is minted. A refusal is a
    // <samlp:Response> carrying a status and NOT a page on this service, for
    // the reason the AuthnFailed branch above gives: section 3.2.2 has a status
    // for this and a service provider's handling of it is worth exercising — a
    // person who is refused should land back at the application that sent them,
    // with the application knowing why.
    //
    // `Responder` with a second-level `RequestDenied`: the failure is at THIS
    // end (the request was well formed and the identity provider declined it),
    // which is what Responder means, and RequestDenied is the second-level code
    // the specification gives for a request the responder refused to act on.
    // AuthnFailed would be the wrong word — the person authenticated perfectly
    // well and is not permitted to have an assertion for this service provider.
    const roleAnswer = gate.check({
      application: spEntityId,
      presentsClientId: false,
      kind: gate.ISSUANCE.SAML_ASSERTION,
      // The family, for the protocol-declaration rule: a SAML assertion is
      // either version's unless the caller says which.
      protocolFamilies: ['saml2'],
      // WHETHER ANYBODY AUTHENTICATED, READ OFF THE SESSION (2026-09-05).
      //
      // This was the constant `true` until unauthenticated sessions existed,
      // and a constant is what it looked like: every session this service held
      // had somebody behind it. `authenticated !== false` rather than a plain
      // read, because a session object made before this field existed has no
      // such property and must go on meaning what it always meant.
      subject: { kind: 'user', name: String((session.user || {}).username ||
                                            ''),
                 authenticated: session.authenticated !== false },
      claims: null,
      // The session the assertion rests on, whose risk the issuance policy
      // reads (#62 P3).
      session: session
    });
    // -----------------------------------------------------------------------
    // A SESSION ON A SIGN-IN MECHANISM THE SERVICE PROVIDER DOES NOT ALLOW
    // (#457) is sent to sign in again — the screen offers only the allowed
    // ones, and a sign-in with any other is refused there — ONCE, on the
    // one-trip rule above: the request is held and the trip recorded on it,
    // as the ForceAuthn branch does. Back from that trip still unmet, or with
    // IsPassive, it is the RequestDenied Response below, with the policy's
    // sentence naming the mechanisms. The hold is that branch's, repeated
    // rather than shared: that branch is reached before the policy is asked.
    // -----------------------------------------------------------------------
    if (!roleAnswer.allowed && roleAnswer.mechanism && !returned &&
        !request.isPassive && session.authenticated !== false) {
      const again = held || {
        id: randomId(18), samlRequest: String(encoded),
        relayState: String(relayState || ''),
        arrivedBy: arrivedBy, signature: String(params.Signature || ''),
        sigAlg: String(params.SigAlg || ''),
        verification: verification
      };
      again.expires = Date.now() + this.requestTtlMs();
      again.forcedAt = nowSec();
      pendingRequests.set(again.id, again);
      // A second factor the service provider does not allow (#475) is
      // its own.
      errorCodes.mark(res, roleAnswer.mechanism.secondFactor
        ? 'STS-SAML-0106' : 'STS-SAML-0099');
      log.info('saml2: "' + spEntityId + '" allows signing in with ' +
               roleAnswer.mechanism.allowed.join(', ') + ', and the session ' +
               'of "' + String((session.user || {}).username) + '" used ' +
               'none of them; sent to sign in again.');
      const whereAgain = beginAuthentication({
        returnTo: req.path + '?rid=' + encodeURIComponent(again.id),
        hint: String((session.user || {}).username || ''),
        application: spEntityId,
        presentsClientId: false,
        // Keep the EAP demand across the mechanism re-prompt (#736): a
        // password that the service provider allows would otherwise replace
        // the class the request required, and the return would refuse it.
        forceKey: eapDemand.forceKey,
        phishingClass: eapDemand.phishingClass,
        protocol: 'SAML 2.0',
        details: [
          { label: 'Service provider', value: spEntityId,
            note: 'it allows signing in with ' +
                  roleAnswer.mechanism.allowed.join(', ') + ' only.' }
        ]
      });
      log.debug("Leaving Saml2Sso.singleSignOnChecked(). A re-prompt for " +
                "an allowed sign-in mechanism.");
      return res.set('Cache-Control', 'no-store').redirect(HttpStatus.SEE_OTHER,
                                                           whereAgain);
    }
    if (!roleAnswer.allowed) {
      log.info('saml2: the issuance policy refused an assertion for "' +
               String((session.user || {}).username) + '" to "' + spEntityId +
               '". ' + roleAnswer.why);
      pendingRequests.delete(String(params.rid || ''));
      // A realm being removed (#262) is its own code; a sign-in mechanism
      // still not allowed after the one trip (#457) is its own.
      errorCodes.mark(res, roleAnswer.retiring ? 'STS-CORE-0121'
        : (roleAnswer.mechanism
          ? (roleAnswer.mechanism.secondFactor ? 'STS-SAML-0107'
                                               : 'STS-SAML-0100')
          : 'STS-SAML-0010'));
      const denied = await this.buildResponseAsync({
        issuer: idpEntityId, sp: spEntityId,
        destination: acsUrl, inResponseTo: request.id,
        status: STATUS_RESPONDER,
        subStatus: STATUS_REQUEST_DENIED,
        statusMessage: roleAnswer.why
      });
      await this.deliver(res, {
             binding: wanted.binding, destination: acsUrl,
               field: 'SAMLResponse',
             xml: denied.xml, relayState: relayState, issuer: idpEntityId,
             spEntityId: spEntityId, inResponseTo: request.id,
             note: { title: 'Refused by policy — SAML 2.0',
                     sub: 'A <samlp:Response> carrying RequestDenied. The ' +
                          'person signed in; the XACML issuance policy would ' +
                          'not let this service provider have an assertion ' +
                          'for them.' }
      });
      log.debug("Leaving Saml2Sso.singleSignOnChecked(). RequestDenied.");
      return;
    }

    // -----------------------------------------------------------------------
    // CONSENT TO SIGN IN TO THIS SERVICE PROVIDER (ASVS 5.0.0 7.6.2,
    // `common/sso_consent.ts`), once per service provider, where
    // `saml2.ssoConsent` (or the entry's `saml2SsoConsent`) asks for it. The
    // request is held and resumed by `?rid=`, as the sign-in hop's is, so a
    // POST-binding request survives the trip. IsPassive is answered NoPassive
    // rather than shown the screen; a Deny is RequestDenied.
    // -----------------------------------------------------------------------
    const consentStep = SsoConsent.check({
      setting: 'saml2.ssoConsent', application: spEntityId,
      username: String((session.user || {}).username || ''),
      passive: !!request.isPassive,
      denied: !!String((req.query || {}).consent_error || '') });
    if (consentStep.action === 'ask') {
      const waiting = held || {
        id: randomId(18), samlRequest: String(encoded),
        relayState: String(relayState || ''),
        arrivedBy: arrivedBy, signature: String(params.Signature || ''),
        sigAlg: String(params.SigAlg || ''),
        verification: verification
      };
      waiting.expires = Date.now() + this.requestTtlMs();
      pendingRequests.set(waiting.id, waiting);
      const toScreen = SsoConsent.begin({
        returnTo: req.path + '?rid=' + encodeURIComponent(waiting.id),
        username: String((session.user || {}).username || ''),
        application: spEntityId, decision: consentStep.decision,
        protocol: 'SAML 2.0',
        details: [{ label: 'Service provider', value: spEntityId },
                  { label: 'Assertion consumer service', value: acsUrl }]
      });
      this.deps.authn.holdPresentation(session);
      log.debug("Leaving Saml2Sso.singleSignOnChecked(). To the consent " +
                "screen.");
      return res.set('Cache-Control', 'no-store').redirect(HttpStatus.SEE_OTHER,
                                                           toScreen);
    }
    if (consentStep.action === 'refuse') {
      pendingRequests.delete(String(params.rid || ''));
      errorCodes.mark(res, consentStep.passive ? 'STS-SAML-0119'
                                                : 'STS-SAML-0120');
      const declined = await this.buildResponseAsync({
        issuer: idpEntityId, sp: spEntityId,
        destination: acsUrl, inResponseTo: request.id,
        status: STATUS_RESPONDER,
        subStatus: consentStep.passive ? STATUS_NO_PASSIVE
          : STATUS_REQUEST_DENIED,
        statusMessage: consentStep.why
      });
      await this.deliver(res, {
             binding: wanted.binding, destination: acsUrl,
             field: 'SAMLResponse',
             xml: declined.xml, relayState: relayState, issuer: idpEntityId,
             spEntityId: spEntityId, inResponseTo: request.id,
             note: { title: 'No consent — SAML 2.0',
                     sub: consentStep.why }
      });
      log.debug("Leaving Saml2Sso.singleSignOnChecked(). No consent.");
      return;
    }

    pendingRequests.delete(String(params.rid || ''));
    notePresented(session, 'SAML 2.0', req, spEntityId);
    await this.issueSignInResponse(res, {
           request: request, session: session, spEntityId: spEntityId,
           idpEntityId: idpEntityId,
           acsUrl: acsUrl, binding: wanted.binding, relayState: relayState
    });
    log.debug("Leaving Saml2Sso.singleSignOnChecked(). A response went to " +
              spEntityId + ".");
  }

  // ---------------------------------------------------------------------------
  // IDENTITY-PROVIDER-INITIATED SSO (#189): an UNSOLICITED Response
  // (saml-profiles-2.0-os section 4.1.5), for a service provider that did not
  // ask — the sign-in starts HERE, at a link, and the service provider
  // receives an assertion carrying no InResponseTo. This was listed under
  // *What is still absent* in saml/CLAUDE.md until #189; the Shibboleth SP,
  // SimpleSAMLphp and pysaml2 all accept one, and a deployable identity
  // provider is expected to send one.
  //
  //   GET /saml2/unsolicited[/{sp}]?providerId=<entityID>
  //       [&shire=<ACS URL>][&target=<RelayState>][&binding=post|artifact]
  //
  // The parameter names are the Shibboleth identity provider's for the same
  // thing (its /profile/SAML2/Unsolicited/SSO), which is what a deployer's
  // links already say. `providerId` may be the path segment instead.
  //
  // WHAT IS HELD TO WHAT a solicited request is held to, since nothing here
  // is the service provider's word: the service provider must be one this
  // realm registered in product (a 404, STS-SAML-0082, as every per-SP path);
  // the assertion consumer service is one its CONSUMED metadata registered —
  // `shire` choosing among them, the default otherwise, in every mode — or,
  // with no metadata, an address on its entry, which product requires; the
  // Response goes on that endpoint's binding (never HTTP-Redirect, which
  // section 4.1.2 forbids for a Response); and the issuance policy is asked
  // as for any sign-in. The Response and its assertion carry no
  // InResponseTo, and the target travels as RelayState, byte for byte.
  //
  // **OFF UNTIL THE SERVICE PROVIDER OPTS IN (#426, #711).** Whether it is
  // answered at all is `saml2.idpInitiatedSso` FOR THAT SERVICE PROVIDER —
  // the realm default, false, unless `saml2IdpInitiatedSso` on its entry
  // says otherwise — read through settingFor() once the service provider is
  // known, and refused with a 403 page (STS-SAML-0091), not a Response: a
  // service provider that never asked for one and does not accept one is
  // exactly the one not to send it to. It was `saml2.unsolicitedSso`, a
  // realm switch that was ON, until #426.
  //
  // **AN IDP-INITIATED ISSUANCE RUNS WHAT A SOLICITED ONE RUNS** (#426's
  // decision 4): the session, through sessionOf() or beginAuthentication(),
  // naming the application and protocol; the issuance gate, with the
  // session whose risk it reads; `session-presented` (notePresented()); and
  // issueSignInResponse(), which records the service provider on the
  // session where /logout and back-channel logout read it.
  //
  // **AND A DENIAL THE PERSON CAN ANSWER IS A SIGN-IN, NOT A REFUSAL**: a
  // sign-in mechanism the service provider does not allow (#457) and a
  // step-up the issuance policy asks for on the session's risk (#62 P3,
  // #711) each send the person to the sign-in screen and back to this same
  // link — the authorization endpoint's road (oauth-oidc/oauth2.ts). ONCE:
  // the link comes back carrying `reprompted=1`, and a request carrying it
  // that is still denied is answered RequestDenied (STS-SAML-0100/0107 for
  // the mechanism, 0112 for risk). The marker is the browser's to send, and
  // that is enough: a forged one only makes the person get the refusal one
  // trip sooner, and stripping it only sends the person round again, which
  // following the link again would do too — neither can make the policy say
  // yes, and the guard exists to stop a LOOP, not an attacker. The
  // solicited path keeps its marker
  // on the held request (`forcedAt`) because it holds one anyway; there is
  // no request here to hold.
  // ---------------------------------------------------------------------------
  // Async since #1955 P8 follow-up (singleSignOnChecked()'s reason).
  private async unsolicitedSignOn(req, res) {
    const { applications, errorCodes, gate, mode,
            returnAddress } = this.deps;
    const { beginAuthentication, notePresented, sessionOf } = this.deps.authn;
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.unsolicitedSignOn().");
    if (this.refusedRepeat(req, res)) {
      log.debug("Leaving Saml2Sso.unsolicitedSignOn(). A repeated parameter.");
      return;
    }
    const params: any = this.paramsOf(req);
    const scoped = this.entityIdFromSegment(req.params.sp);
    if (this.refusedUnregistered(res, scoped, UNSOLICITED_PATH + '/{sp}')) {
      log.debug("Leaving Saml2Sso.unsolicitedSignOn(). Not registered.");
      return;
    }
    const spEntityId = String(params.providerId || '') || scoped.entityId;
    if (!spEntityId) {
      errorCodes.mark(res, 'STS-SAML-0092');
      log.debug("Leaving Saml2Sso.unsolicitedSignOn(). No service provider.");
      return this.samlError(res, HttpStatus.BAD_REQUEST,
                            'Which service provider?',
        'An unsolicited sign-in names the service provider it is for, as ' +
        'providerId or as the path segment, because that entityID is the ' +
        'assertion\'s audience.');
    }
    if (!mode.publishesMetadataForUnregisteredProviders() &&
        !this.isRegisteredServiceProvider(spEntityId)) {
      this.refusedUnregistered(res, { entityId: spEntityId },
                               UNSOLICITED_PATH);
      log.debug("Leaving Saml2Sso.unsolicitedSignOn(). Unregistered.");
      return;
    }
    // THE SWITCH, for THIS service provider (#711): after the registration
    // check, so an unregistered one in product is the 404 every per-SP path
    // answers rather than a sentence about a setting it cannot have.
    if (!this.settingFor(spEntityId, 'saml2.idpInitiatedSso')) {
      errorCodes.mark(res, 'STS-SAML-0091');
      log.info('saml2: refused an identity-provider-initiated sign-in to "' +
               spEntityId + '": saml2.idpInitiatedSso is off for it.');
      log.debug("Leaving Saml2Sso.unsolicitedSignOn(). Turned off.");
      return this.samlError(res, HttpStatus.FORBIDDEN,
                            'Identity-provider-initiated sign-in ' +
                                      'is turned off for this service provider',
        'saml2.idpInitiatedSso is off for "' + spEntityId + '" (the realm ' +
        'setting, or saml2IdpInitiatedSso on its entry), so this identity ' +
        'provider sends it a Response only in answer to an AuthnRequest. ' +
        'Start the sign-in from the service provider, or turn ' +
        'identity-provider-initiated sign-in on for it.', undefined,
        { sp: spEntityId });
    }
    const askedFor = String(params.binding || '').toLowerCase();
    const asked = askedFor === 'artifact' || askedFor === BINDING_ARTIFACT
      ? BINDING_ARTIFACT
      : (askedFor === 'post' || askedFor === BINDING_POST ? BINDING_POST
        : (askedFor === 'simplesign' || askedFor === BINDING_SIMPLESIGN
          ? BINDING_SIMPLESIGN : ''));
    if (askedFor && !asked) {
      errorCodes.mark(res, 'STS-SAML-0093');
      log.debug("Leaving Saml2Sso.unsolicitedSignOn(). Unknown binding.");
      return this.samlError(res, HttpStatus.BAD_REQUEST,
                            'That binding is not one a Response ' +
                                      'goes on',
        'binding="' + askedFor + '": an unsolicited Response goes on ' +
        'HTTP-POST, HTTP-POST-SimpleSign or HTTP-Artifact — never ' +
        'HTTP-Redirect, which saml-profiles-2.0-os section 4.1.2 forbids ' +
        'for a Response.', undefined,
        { sp: spEntityId, binding: askedFor });
    }
    const idpEntityId = this.idpEntityId();
    const known = this.fieldsOf(spEntityId);
    const shire = String(params.shire || '');
    const consumed = this.registeredAcsFor({ acsIndex: '', acsUrl: shire,
                                             protocolBinding: asked }, known);
    if (consumed.consumed && !consumed.ok) {
      errorCodes.mark(res, consumed.errorCode || 'STS-SAML-0070');
      log.debug("Leaving Saml2Sso.unsolicitedSignOn(). Not registered ACS.");
      return this.samlError(res, HttpStatus.BAD_REQUEST,
                            'That assertion consumer service is ' +
                                      'not registered', consumed.why, undefined,
        { sp: spEntityId, acs: shire, binding: asked });
    }
    const acsKnown = applications.returnAddressesOf(
      known, 'samlAssertionConsumerService');
    const where = returnAddress.resolve({
      requested: consumed.consumed ? consumed.url : shire,
      registered: acsKnown.registered,
      unconfirmed: acsKnown.unconfirmed,
      attribute: 'samlAssertionConsumerService',
      parameter: 'shire',
      application: spEntityId
    });
    const acsUrl = where.ok ? String(where.url || '') : '';
    if (!acsUrl || !/^https?:\/\//i.test(acsUrl)) {
      errorCodes.mark(res, errorCodes.codeOf(where) || 'STS-SAML-0005');
      log.debug("Leaving Saml2Sso.unsolicitedSignOn(). No ACS.");
      return this.samlError(res, HttpStatus.BAD_REQUEST,
                            'There is nowhere to send it',
        where.ok ? 'This service provider has no registered assertion ' +
                   'consumer service and the link named no shire.'
                 : String(where.why || ''), undefined,
        { sp: spEntityId, acs: shire, binding: asked });
    }
    const binding = consumed.consumed &&
                    consumed.binding !== BINDING_REDIRECT &&
                    this.deliverable(consumed.binding)
      ? consumed.binding : (asked || BINDING_POST);
    const relayState = String(params.target || params.RelayState || '');

    const session = sessionOf(req);
    // A LINK THAT ASKS FOR A FRESH SIGN-IN (#1072): `forceAuthn=true`, the
    // link's spelling of an AuthnRequest's ForceAuthn, which the portal's
    // "Sign in again" adds so a person may choose dynamic roles for this
    // service provider. STRIPPED from the return address, so the return
    // lands here with the new sign-in and goes on rather than forcing again.
    const forced = String(params.forceAuthn || '').toLowerCase() === 'true';
    // And a required dynamic role the session chose nothing for (#1072).
    const roleOwed = !!session && !forced &&
      typeof this.deps.authn.roleChoiceOwed === 'function' &&
      this.deps.authn.roleChoiceOwed(session, spEntityId);
    if (!session || forced || roleOwed) {
      const kept = new URLSearchParams(this.rawQueryOf(req));
      kept.delete('forceAuthn');
      const query = kept.toString();
      const where2 = beginAuthentication({
        returnTo: req.path + (query ? '?' + query : ''),
        application: spEntityId,
        presentsClientId: false,
        protocol: 'SAML 2.0',
        accountChoice: forced ? 'never' : '',
        details: [
          { label: 'Service provider', value: spEntityId,
            note: 'named by the link — an identity-provider-initiated ' +
                  'sign-in (saml-profiles-2.0-os section 4.1.5); the ' +
                  'service provider did not ask.' },
          { label: 'Assertion consumer service', value: acsUrl,
            note: consumed.consumed ? consumed.from
                                    : String(where.from || '') },
          { label: 'Response binding', value: binding, note: '' }
        ]
      });
      log.debug("Leaving Saml2Sso.unsolicitedSignOn(). To the sign-in " +
                "screen.");
      return res.set('Cache-Control', 'no-store').redirect(HttpStatus.SEE_OTHER,
                                                           where2);
    }
    this.recordServiceProvider({
      identifier: spEntityId, kind: 'saml2-service-provider',
      protocol: 'SAML 2.0', counts: false,
      note: 'was sent an unsolicited Response (identity-provider-initiated)',
      fields: { samlEntityId: spEntityId }
    });
    const roleAnswer = gate.check({
      application: spEntityId,
      presentsClientId: false,
      kind: gate.ISSUANCE.SAML_ASSERTION,
      // The family, for the protocol-declaration rule: a SAML assertion is
      // either version's unless the caller says which.
      protocolFamilies: ['saml2'],
      subject: { kind: 'user', name: String((session.user || {}).username ||
                                            ''),
                 authenticated: session.authenticated !== false },
      claims: null,
      session: session
    });
    // Whether this link is back from its one trip to the screen (#711); see
    // the header for why the marker may be the browser's.
    const reprompted = String(params[REPROMPTED_PARAM] || '') === '1';
    // A SESSION ON A SIGN-IN MECHANISM THE SERVICE PROVIDER DOES NOT ALLOW
    // (#457): sent to sign in again, back to this same link, which is asked
    // again with the new session. The screen offers only the allowed
    // mechanisms and refuses a sign-in with any other, so it should not
    // loop — and since #711 it cannot: the trip is made once.
    if (!roleAnswer.allowed && roleAnswer.mechanism && !reprompted &&
        session.authenticated !== false) {
      // A second factor the service provider does not allow (#475) is
      // its own.
      errorCodes.mark(res, roleAnswer.mechanism.secondFactor
        ? 'STS-SAML-0106' : 'STS-SAML-0099');
      log.info('saml2: "' + spEntityId + '" allows signing in with ' +
               roleAnswer.mechanism.allowed.join(', ') + ', and the session ' +
               'used none of them; sent to sign in again.');
      const whereAgain = beginAuthentication({
        returnTo: this.repromptReturnTo(req),
        hint: String((session.user || {}).username || ''),
        application: spEntityId,
        presentsClientId: false,
        protocol: 'SAML 2.0',
        details: [
          { label: 'Service provider', value: spEntityId,
            note: 'it allows signing in with ' +
                  roleAnswer.mechanism.allowed.join(', ') + ' only.' }
        ]
      });
      log.debug("Leaving Saml2Sso.unsolicitedSignOn(). A re-prompt for an " +
                "allowed sign-in mechanism.");
      return res.set('Cache-Control', 'no-store').redirect(HttpStatus.SEE_OTHER,
                                                           whereAgain);
    }
    // A STEP-UP ON RISK IS A SIGN-IN, NOT AN ERROR (#62 P3, #711) — exactly
    // the authorization endpoint's branch (oauth-oidc/oauth2.ts): the policy
    // denied on the risk of the session this assertion would rest on and
    // named a factor, and the person is here, in a browser, so they are sent
    // to re-authenticate with that factor demanded and back to this link. A
    // person holding no such factor is refused at the screen
    // (STS-RISK-0018); a session the re-authentication met is permitted when
    // the link comes round. Observe-only risk (`observed`) never denies, and
    // a session with nobody behind it has nobody to step up.
    if (!roleAnswer.allowed && roleAnswer.risk &&
        roleAnswer.risk.action === 'step-up' && !roleAnswer.risk.observed &&
        !reprompted && session.authenticated !== false) {
      errorCodes.mark(res, 'STS-RISK-0017');
      log.info('saml2: the issuance policy asks for a ' +
               roleAnswer.risk.factor + ' on the risk of the session of "' +
               String((session.user || {}).username || '') + '" before an ' +
               'unsolicited Response to "' + spEntityId + '"; sent to ' +
               're-authenticate.');
      const stepUp = beginAuthentication({
        returnTo: this.repromptReturnTo(req),
        hint: String((session.user || {}).username || ''),
        forceMfa: roleAnswer.risk.factor === 'second-factor',
        forceKey: roleAnswer.risk.factor === 'security-key',
        application: spEntityId,
        presentsClientId: false,
        protocol: 'SAML 2.0'
      });
      log.debug("Leaving Saml2Sso.unsolicitedSignOn(). A step-up on risk.");
      return res.set('Cache-Control', 'no-store').redirect(HttpStatus.SEE_OTHER,
                                                           stepUp);
    }
    if (!roleAnswer.allowed) {
      // A realm being removed (#262) is its own code; a mechanism (#457,
      // #475) or a risk step-up (#711) still unmet after the one trip is
      // its own.
      const steppedUp = !!(roleAnswer.risk &&
                           roleAnswer.risk.action === 'step-up' &&
                           !roleAnswer.risk.observed && reprompted);
      log.info('saml2: the issuance policy refused an unsolicited Response ' +
               'for "' + String((session.user || {}).username || '') +
               '" to "' + spEntityId + '"' +
               (reprompted ? ', back from its one sign-in trip' : '') +
               '. ' + roleAnswer.why);
      errorCodes.mark(res, roleAnswer.retiring ? 'STS-CORE-0121'
        : (roleAnswer.mechanism && reprompted
          ? (roleAnswer.mechanism.secondFactor ? 'STS-SAML-0107'
                                               : 'STS-SAML-0100')
          : (steppedUp ? 'STS-SAML-0112' : 'STS-SAML-0010')));
      const denied = await this.buildResponseAsync({
        issuer: idpEntityId, sp: spEntityId, destination: acsUrl,
        inResponseTo: '', status: STATUS_RESPONDER,
        subStatus: STATUS_REQUEST_DENIED,
        statusMessage: roleAnswer.why
      });
      await this.deliver(res, {
        binding: binding, destination: acsUrl, field: 'SAMLResponse',
        xml: denied.xml, relayState: relayState, issuer: idpEntityId,
        spEntityId: spEntityId, inResponseTo: '',
        note: { title: 'Refused by policy — SAML 2.0',
                sub: 'A <samlp:Response> carrying RequestDenied.' }
      });
      log.debug("Leaving Saml2Sso.unsolicitedSignOn(). RequestDenied.");
      return;
    }
    // CONSENT, AS FOR A REQUESTED SIGN-IN (ASVS 5.0.0 7.6.2): this link is
    // the one ANY page can send a browser to, so it asks too, after the
    // policy has allowed the sign-in and before anything is issued. The
    // link is a GET and comes back as itself, without `consent_error`; a
    // Deny is a RequestDenied Response, as a policy refusal is.
    const consentStep = SsoConsent.check({
      setting: 'saml2.ssoConsent', application: spEntityId,
      username: String((session.user || {}).username || ''),
      passive: false,
      denied: !!String((req.query || {}).consent_error || '') });
    if (consentStep.action === 'ask') {
      const back = this.rawQueryOf(req).split('&').filter(function (part) {
        return !!part && !/^consent_error(_description)?=/.test(part);
      }).join('&');
      const toScreen = SsoConsent.begin({
        returnTo: req.path + (back ? '?' + back : ''),
        username: String((session.user || {}).username || ''),
        application: spEntityId, decision: consentStep.decision,
        protocol: 'SAML 2.0',
        details: [{ label: 'Service provider', value: spEntityId },
                  { label: 'Assertion consumer service', value: acsUrl }]
      });
      this.deps.authn.holdPresentation(session);
      log.debug("Leaving Saml2Sso.unsolicitedSignOn(). To the consent " +
                "screen.");
      return res.set('Cache-Control', 'no-store').redirect(HttpStatus.SEE_OTHER,
                                                           toScreen);
    }
    if (consentStep.action === 'refuse') {
      errorCodes.mark(res, 'STS-SAML-0120');
      const declined = await this.buildResponseAsync({
        issuer: idpEntityId, sp: spEntityId, destination: acsUrl,
        inResponseTo: '', status: STATUS_RESPONDER,
        subStatus: STATUS_REQUEST_DENIED,
        statusMessage: consentStep.why
      });
      await this.deliver(res, {
        binding: binding, destination: acsUrl, field: 'SAMLResponse',
        xml: declined.xml, relayState: relayState, issuer: idpEntityId,
        spEntityId: spEntityId, inResponseTo: '',
        note: { title: 'No consent — SAML 2.0',
                sub: consentStep.why }
      });
      log.debug("Leaving Saml2Sso.unsolicitedSignOn(). No consent.");
      return;
    }
    notePresented(session, 'SAML 2.0', req, spEntityId);
    await this.issueSignInResponse(res, {
      request: { id: '', nameIdFormat: '', requestedAuthnContexts: [] },
      session: session, spEntityId: spEntityId, idpEntityId: idpEntityId,
      acsUrl: acsUrl, binding: binding, relayState: relayState
    });
    log.debug("Leaving Saml2Sso.unsolicitedSignOn(). An unsolicited " +
              "Response went to " + spEntityId + ".");
  }

  // This same unsolicited link, as it arrived, marked as back from its one
  // trip to the sign-in screen (#711). The query is kept byte for byte —
  // `target` is the service provider's RelayState and is echoed untouched —
  // and the marker is appended, never substituted: a request already
  // carrying it is never sent round again, so it cannot be added twice.
  private repromptReturnTo(req): string {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.repromptReturnTo().");
    const query = this.rawQueryOf(req);
    const marker = REPROMPTED_PARAM + '=1';
    log.debug("Leaving Saml2Sso.repromptReturnTo().");
    return req.path + '?' + (query ? query + '&' : '') + marker;
  }

  // ---------------------------------------------------------------------------
  // THE ATTRIBUTE AUTHORITY (#189): the Assertion Query and Request profile's
  // <samlp:AttributeQuery> over the SOAP binding (saml-profiles-2.0-os section
  // 6, saml-bindings-2.0-os section 3.2), published as an
  // AttributeAuthorityDescriptor in the per-SP metadata. It was listed under
  // *What is still absent* until #189; the Shibboleth SP's Query resolver
  // asks one after every SAML 2.0 sign-in that carried no attributes, and its
  // AttributeResolver handler on demand.
  //
  // WHO MAY ASK, AND ABOUT WHOM — the release policy SAML 1.1's responder
  // never had, and the reason this one is not refused in product:
  //
  //   * the caller is the service provider its <Issuer> names, AUTHENTICATED
  //     as the artifact resolver's caller is (`authenticateSoapCaller()`: a
  //     signature on the query or its registered certificate at the TLS
  //     handshake, required where signed requests are — product by default;
  //     a signature present and wrong refused in every mode);
  //   * the SUBJECT is a person that service provider holds a live session
  //     for FROM THIS SERVICE: the NameID in the query must be the one a
  //     session here gave it (`saml2ServiceProviders[sp].nameId`) — which is
  //     what makes a transient NameID answerable at all, and what keeps a
  //     service provider from asking about anybody it names. Otherwise
  //     Requester / UnknownPrincipal (STS-SAML-0094). A failed read of
  //     the sessions is Responder and STS-AUTHN-0338, not that miss;
  //   * the issuance policy is asked with that session, as a sign-in is;
  //   * what is released is what that sign-in released (`attributesFor()`),
  //     narrowed to the <saml:Attribute>s the query names when it names any.
  //
  // The assertion is signed as the service provider's sign-in assertions are,
  // and encrypted to it where they are. It carries no SubjectConfirmation and
  // no AuthnStatement (`attributeQuery` in saml2.ts).
  // ---------------------------------------------------------------------------
  private attributeQuery(req, res) {
    const { audit, errorCodes, mode, validation } = this.deps;
    const { firstByLocal, log, logArtifact, textByLocal } = this.deps.helpers;
    const self = this;
    log.debug("Entering Saml2Sso.attributeQuery().");
    const scoped = this.entityIdFromSegment(req.params.sp);
    if (this.refusedUnregistered(res, scoped, AA_PATH + '/{sp}')) {
      log.debug("Leaving Saml2Sso.attributeQuery(). Not registered.");
      return;
    }
    const raw = typeof req.body === 'string' ? req.body : '';
    logArtifact('SAML 2.0 AttributeQuery', 'as received over SOAP', raw);
    let inResponseTo = '';
    let spEntityId = '';
    // Async since #1955 P8 follow-up: the Response is signed off the
    // event loop for a realm key in the HSM; every caller returns it.
    const answer = async function (code, status, subStatus, message,
                                   assertion) {
      log.debug("Entering answer().");
      if (code) {
        errorCodes.mark(res, code);
      }
      audit.audit({
        action: 'saml2.attribute-query', outcome: code ? 'refused' : 'success',
        errorCode: code || '', protocol: 'SAML 2.0', channel: 'http',
        target: spEntityId,
        summary: 'An AttributeQuery from "' + (spEntityId || '(unnamed)') +
                 '": ' + (code ? 'refused — ' + message : 'answered')
      });
      const response = await self.buildResponseAsync({
        issuer: self.idpEntityId(),
        sp: spEntityId, destination: '', inResponseTo: inResponseTo,
        status: status,
        subStatus: subStatus, statusMessage: message, assertion: assertion
      });
      const envelope = self.soapEnvelope(response.xml);
      logArtifact('SAML 2.0 attribute query Response', 'as returned over ' +
                  'SOAP', envelope);
      res.status(HttpStatus.OK)
         .type('text/xml; charset=utf-8')
         .set('Cache-Control', 'no-store')
         .send(envelope);
      log.debug("Leaving answer().");
    };
    const read = validation.parseXml(raw, 'AttributeQuery');
    const query = read.ok ? firstByLocal(read.value, 'AttributeQuery') : null;
    if (!query) {
      log.debug("Leaving Saml2Sso.attributeQuery(). No AttributeQuery.");
      return answer('STS-SAML-0095', STATUS_REQUESTER, '',
                    'there is no <samlp:AttributeQuery> in the SOAP body: ' +
                    'this endpoint answers the Assertion Query and Request ' +
                    'profile\'s attribute query, over SOAP, and nothing ' +
                    'else.', '');
    }
    inResponseTo = query.getAttribute('ID') || '';
    spEntityId = textByLocal(query, 'Issuer') || '';
    if (!spEntityId) {
      log.debug("Leaving Saml2Sso.attributeQuery(). No issuer.");
      return answer('STS-SAML-0095', STATUS_REQUESTER, '',
                    'the AttributeQuery names no <Issuer>, and the Issuer is ' +
                    'who the answer is for.', '');
    }
    if (!mode.publishesMetadataForUnregisteredProviders() &&
        !this.isRegisteredServiceProvider(spEntityId)) {
      log.debug("Leaving Saml2Sso.attributeQuery(). Unregistered.");
      return answer('STS-SAML-0082', STATUS_REQUESTER,
                    STATUS_REQUEST_DENIED,
                    'no SAML 2.0 service provider is registered here as "' +
                    spEntityId + '".', '');
    }
    const envelopeProblem = this.envelopeProblem(req, this.deps.helpers
      .baseUrlOf(req), {
      what: 'AttributeQuery', version: query.getAttribute('Version') || '',
      issueInstant: query.getAttribute('IssueInstant') || '',
      destination: query.getAttribute('Destination') || '', signed: false
    });
    if (envelopeProblem) {
      log.debug("Leaving Saml2Sso.attributeQuery(). Its envelope.");
      return answer(envelopeProblem.errorCode, STATUS_REQUESTER, '',
                    envelopeProblem.why, '');
    }
    // THE CELL THAT HOLDS THE SESSION (#98 D10), before the caller is
    // authenticated: the query is answered only about the subject of a live
    // session that gave this service provider that NameID, and that session
    // is held in one cell — this one, asked first, or a peer
    // (`saml_cells.ts`, which argues why the person's home is not the
    // question). Single-cell mode goes straight on, as it always did.
    if (!cells.isMulti() || req.stsCellRelay) {
      log.debug("Leaving Saml2Sso.attributeQuery(). Answering here.");
      return this.answerAttributeQuery(req, res, query, spEntityId, answer);
    }
    const namedEl = firstByLocal(query, 'NameID');
    const named = namedEl ? String(namedEl.textContent || '').trim() : '';
    log.debug("Leaving Saml2Sso.attributeQuery(). Finding the session.");
    // The answer is made AFTER the placement's own failure is handled, so a
    // failure answering (a signature) is not reported as sessions that
    // could not be read: it reaches the route's guard, as it does in
    // single-cell mode (#1955 P8 follow-up).
    return samlCells.sessionHolder(req, 'saml2', spEntityId, named,
                                   namedEl ? String(namedEl.getAttribute(
                                     'Format') || '') : '')
      .then(function (holder: string) {
        if (cellPlacement.relayToCell(req, res, holder,
                                      'a SAML 2.0 attribute query')) {
          return false;
        }
        return true;
      }).then(function (here: boolean) {
        return here ? self.answerAttributeQuery(req, res, query, spEntityId,
                                                answer) : undefined;
      }, function (e) {
        log.error(errorCodes.tag('STS-AUTHN-0338') +
                  'saml2: an AttributeQuery could not be placed because ' +
                  'the sessions could not be read: ' +
                  ((e && e.message) || e));
        if (res.headersSent) {
          return undefined;
        }
        return answer('STS-AUTHN-0338', STATUS_RESPONDER, '',
                      'the sessions could not be read', '');
      });
  }

  // The attribute query, once it is known to be answered HERE: the caller,
  // the session, the issuance policy and the answer (see attributeQuery()).
  // Async since #1955 P8 follow-up: the assertion is signed off the event
  // loop for a realm key in the HSM.
  private async answerAttributeQuery(req, res, query, spEntityId, answer) {
    const { gate, mode } = this.deps;
    const { firstByLocal, log } = this.deps.helpers;
    const { buildSamlAssertionAsync } = this.deps.saml2;
    log.debug("Entering Saml2Sso.answerAttributeQuery().");
    const caller = this.authenticateQueryCaller(req, query, spEntityId);
    if (caller.refuse) {
      log.debug("Leaving Saml2Sso.answerAttributeQuery(). The caller.");
      return answer(caller.errorCode || 'STS-SAML-0077', STATUS_REQUESTER,
                    STATUS_REQUEST_DENIED,
                    caller.why, '');
    }
    const nameIdEl = firstByLocal(query, 'NameID');
    const nameId = nameIdEl ? String(nameIdEl.textContent || '').trim() : '';
    const nameIdFormat = nameIdEl
      ? (nameIdEl.getAttribute('Format') ||
         NAMEID_UNSPECIFIED) : '';
    const authnApi = this.deps.authn;
    const self = this;
    // The value and the Format the session gave it (#2744, `gaveNameId()`);
    // the Format was read above and only echoed into the answer until then.
    // A session from before #192 recorded no NameID and is not answered
    // about, as before.
    const live = nameId ? authnApi.sessionsMatching(function (session) {
      const there = (session.saml2ServiceProviders || {})[spEntityId];
      return !!there && there.nameId !== undefined &&
             self.gaveNameId(session, spEntityId, nameId, nameIdFormat) &&
             !authnApi.sessionEnded(session);
    }) : [];
    // Null is an unread page. UnknownPrincipal is a page that was read
    // and held no live session for this NameID.
    if (live == null) {
      log.debug("Leaving Saml2Sso.answerAttributeQuery(). Unread.");
      return answer('STS-AUTHN-0338', STATUS_RESPONDER, '',
                    'the sessions could not be read', '');
    }
    let session = live[0];
    if (!session) {
      log.info('saml2: an AttributeQuery from "' + spEntityId + '" named "' +
               nameId + '", which no live session here gave it; ' +
               'UnknownPrincipal.');
      log.debug("Leaving Saml2Sso.answerAttributeQuery(). Unknown principal.");
      return answer('STS-SAML-0094', STATUS_REQUESTER,
                    STATUS_UNKNOWN_PRINCIPAL,
                    'no session here gave this service provider that NameID ' +
                    '(or it has ended); an attribute query is answered only ' +
                    'about a subject the asking service provider was signed ' +
                    'in for by this identity provider.', '');
    }
    const now = await samlCells.subjectNow(session.user);
    if (!now.username) {
      log.debug("Leaving Saml2Sso.answerAttributeQuery(). The person.");
      return answer('STS-CELL-0056', now.unread ? STATUS_RESPONDER
        : STATUS_REQUESTER, now.unread ? '' : STATUS_UNKNOWN_PRINCIPAL,
                    now.why, '');
    }
    session = Object.assign({}, session, { user: Object.assign({},
      session.user, this.deps.helpers.userFor(now.username),
      { sub: (session.user || {}).sub }) });
    const roleAnswer = gate.check({
      application: spEntityId,
      presentsClientId: false,
      kind: gate.ISSUANCE.SAML_ASSERTION,
      // The family, for the protocol-declaration rule: a SAML assertion is
      // either version's unless the caller says which.
      protocolFamilies: ['saml2'],
      subject: { kind: 'user',
                 name: String((session.user || {}).username || ''),
                 authenticated: session.authenticated !== false },
      claims: null,
      session: session,
      // A BACK-CHANNEL QUERY, NOT A BROWSER SIGN-IN (#457): the sign-in
      // mechanism rule is browser authentication only (rcbj), and nobody is
      // here to sign in again.
      browser: false
    });
    if (!roleAnswer.allowed) {
      log.debug("Leaving Saml2Sso.answerAttributeQuery(). The issuance " +
                "policy.");
      return answer(roleAnswer.retiring ? 'STS-CORE-0121'
                                        : 'STS-SAML-0010',
                    STATUS_RESPONDER,
                    STATUS_REQUEST_DENIED,
                    roleAnswer.why, '');
    }
    // NARROWED TO WHAT WAS ASKED FOR (saml-core-2.0-os section 3.3.2.3): an
    // attribute the query names, by Name and — where it gives one — by
    // NameFormat; everything the sign-in released when it names none.
    const asked = [];
    const askedEls = query.getElementsByTagNameNS('*', 'Attribute');
    for (let i = 0; i < askedEls.length; i++) {
      asked.push({ name: askedEls[i].getAttribute('Name') || '',
                   nameFormat: askedEls[i].getAttribute('NameFormat') || '' });
    }
    const released = this.attributesFor(session.user).filter(function (a) {
      return !asked.length || asked.some(function (one) {
        return one.name === a.name &&
               (!one.nameFormat || one.nameFormat === a.nameFormat);
      });
    });
    const idpEntityId = this.idpEntityId();
    // Read as it stands (#39): the row's `min: 1` bounds it.
    const lifetimeMin = Number(this.settingFor(spEntityId,
                                               'saml2.assertionLifetimeMin'));
    const built = await buildSamlAssertionAsync(
      String((session.user || {}).username || ''), spEntityId, lifetimeMin, {
        issuer: idpEntityId, nameIdFormat: nameIdFormat, nameIdValue: nameId,
        // The query's qualifiers, repeated: the answer's Subject must STRONGLY
        // match the query's (saml-core-2.0-os section 3.3.4), and the
        // Shibboleth SP ignores an assertion whose NameID drops them.
        nameQualifier: nameIdEl ? nameIdEl.getAttribute('NameQualifier') || ''
                                : '',
        spNameQualifier: nameIdEl
          ? nameIdEl.getAttribute('SPNameQualifier') || '' : '',
        attributes: released, attributeQuery: true,
        // Where nobody has to authenticate, the answer says that nobody did
        // (`assertion_subject.ts`): no realm signs anybody in on it.
        unverifiedSubject: caller.via === 'none',
        sign: this.signsAssertionFor(spEntityId)
      });
    const wantsEncryption = !!this.settingFor(spEntityId,
                                              'saml2.encryptAssertion') ||
      String(this.fieldsOf(spEntityId).samlSpWantAssertionsEncrypted ||
             '') === 'TRUE';
    const sealed: any = wantsEncryption
      ? this.encryptFor(spEntityId, built, 'saml:EncryptedAssertion',
                        'assertion')
      : { xml: built, encrypted: false };
    if (wantsEncryption && !sealed.encrypted &&
        (sealed.refused || !mode.sendsWeakerThanAsked())) {
      log.debug("Leaving Saml2Sso.answerAttributeQuery(). Encryption " +
                "impossible.");
      return answer('STS-SAML-0011', STATUS_RESPONDER, '',
                    'the assertion for this service provider is to be ' +
                    'encrypted and could not be (' + (sealed.why ||
                    'unknown') + ').', '');
    }
    log.info('saml2: answered an AttributeQuery from "' + spEntityId +
             '" about ' + nameId + ' with ' + released.length +
             ' attribute(s).');
    log.debug("Leaving Saml2Sso.answerAttributeQuery(). Answered.");
    return answer('', STATUS_SUCCESS, '', '', sealed.xml);
  }

  // The attribute authority's caller: the artifact resolver's rule, without
  // an artifact (see authenticateArtifactCaller()).
  private authenticateQueryCaller(req, query, spEntityId): any {
    const { mtls, requestSignature, spMetadata } = this.deps;
    const { log } = this.deps.helpers;
    const { XMLSerializer } = this.deps.xmldom;
    log.debug("Entering Saml2Sso.authenticateQueryCaller().");
    const fields = this.fieldsOf(spEntityId);
    const fresh = spMetadata.freshness(fields);
    if (fresh.state === 'expired') {
      log.debug("Leaving Saml2Sso.authenticateQueryCaller(). Expired.");
      return { refuse: true, errorCode: 'STS-SAML-0074', why: fresh.why };
    }
    const peer = mtls.peerCertificate(req);
    const revoked = req.certificateRevocation &&
                    req.certificateRevocation.refused;
    const caller = requestSignature.authenticateSoapCaller({
      xml: new XMLSerializer().serializeToString(query),
      rootLocalName: 'AttributeQuery', fields: fields,
      tlsCertificate: peer && !revoked
        ? Buffer.from(peer.raw).toString('base64') : ''
    });
    log.debug("Leaving Saml2Sso.authenticateQueryCaller(). " +
              (caller.refuse ? caller.errorCode : 'via ' + caller.via));
    return caller;
  }

  // ---------------------------------------------------------------------------
  // A RESPONSE A REMOTE PEP'S PROXY CARRIES TO THE APPLICATION IT FRONTS
  // (#1760, D11). The proxy established who the caller is — a token, an
  // assertion or a Basic ticket this service validated a moment ago — and a
  // route whose identity mode is `saml` hands the application a signed
  // Response about that person, as an unsolicited Response would be: the
  // same assertion builder, the same issuance policy at the same kind
  // (SAML_ASSERTION, family saml2), the same signing and encryption rules,
  // and no InResponseTo. What differs is that nothing is delivered from
  // here: the PEP posts it to the application's registered ACS itself.
  // ---------------------------------------------------------------------------
  /**
   * Builds the signed Response a remote PEP forwards for a route in
   * `identity.mode` saml.
   *
   * @param opts - `session` (the record the assertion is about: `user`, `id`,
   *   `authTime`, `amr`), `spEntityId` and `acsUrl` (the application's own)
   * @returns `{ ok: true, xml, notOnOrAfter }`, or `{ ok: false, policy,
   *   why }` — `policy` true for the issuance policy's refusal
   */
  pepProxyResponse(opts: any): any {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.pepProxyResponse(). sp=" + opts.spEntityId);
    const draft = this.pepProxyDraft(opts);
    if (draft.answer) {
      log.debug("Leaving Saml2Sso.pepProxyResponse(). Refused by policy.");
      return draft.answer;
    }
    let built;
    let sealed;
    let response;
    try {
      built = this.buildAssertionFor(draft.request, draft.session,
        draft.spEntityId, draft.idpEntityId, draft.acsUrl);
      sealed = this.pepProxySeal(draft, built);
      if (sealed.answer) {
        log.debug("Leaving Saml2Sso.pepProxyResponse(). Not sealed.");
        return sealed.answer;
      }
      response = this.buildResponse(sealed.response);
    } catch (e) {
      log.debug("Caught in Saml2Sso.pepProxyResponse(): " +
                ((e && e.message) || e));
      log.debug("Leaving Saml2Sso.pepProxyResponse(). Not signed.");
      return this.pepProxyNotSigned(e);
    }
    log.debug("Leaving Saml2Sso.pepProxyResponse(). Built.");
    return this.pepProxyAnswer(response, sealed.expiry);
  }

  /**
   * `pepProxyResponse()`, with the assertion and the Response signed off the
   * event loop for a realm key in the HSM (#1955 P8 follow-up). The PEP
   * proxy awaits this one; the synchronous one stays for in-place readers.
   * The two share every step but the two signatures (`pepProxyDraft()`,
   * `pepProxySeal()`, `pepProxyAnswer()`), so they cannot drift.
   *
   * @param opts - as `pepProxyResponse()`'s
   * @returns a promise of `pepProxyResponse()`'s answer
   */
  async pepProxyResponseAsync(opts: any): Promise<any> {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.pepProxyResponseAsync(). sp=" +
              opts.spEntityId);
    const draft = this.pepProxyDraft(opts);
    if (draft.answer) {
      log.debug("Leaving Saml2Sso.pepProxyResponseAsync(). Refused by " +
                "policy.");
      return draft.answer;
    }
    let built;
    let sealed;
    let response;
    try {
      built = await this.buildAssertionForAsync(draft.request,
        draft.session, draft.spEntityId, draft.idpEntityId, draft.acsUrl);
      sealed = this.pepProxySeal(draft, built);
      if (sealed.answer) {
        log.debug("Leaving Saml2Sso.pepProxyResponseAsync(). Not sealed.");
        return sealed.answer;
      }
      response = await this.buildResponseAsync(sealed.response);
    } catch (e) {
      log.debug("Caught in Saml2Sso.pepProxyResponseAsync(): " +
                ((e && e.message) || e));
      log.debug("Leaving Saml2Sso.pepProxyResponseAsync(). Not signed.");
      return this.pepProxyNotSigned(e);
    }
    log.debug("Leaving Saml2Sso.pepProxyResponseAsync(). Built.");
    return this.pepProxyAnswer(response, sealed.expiry);
  }

  // A PEP proxy Response that could not be signed (#1865): the proxy's own
  // refusal, `{ ok: false, policy: false }` as for an encryption that could
  // not be made, and nothing for it to post. Any other error is rethrown.
  private pepProxyNotSigned(e: any): any {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.pepProxyNotSigned().");
    const failure = SigningFailure.of(e);
    if (!failure) {
      log.debug("Leaving Saml2Sso.pepProxyNotSigned(). Rethrown.");
      throw e;
    }
    log.debug("Leaving Saml2Sso.pepProxyNotSigned(). " + failure.errorCode);
    return { ok: false, policy: false, errorCode: failure.errorCode,
             why: 'the ' + failure.what + ' could not be signed, so none ' +
                  'was built' };
  }

  // The PEP proxy's Response before anything is signed: who it is about and
  // for, and the issuance policy's answer (`answer` set when it refused).
  private pepProxyDraft(opts: any): any {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.pepProxyDraft().");
    const session = opts.session;
    const spEntityId = String(opts.spEntityId || '');
    const acsUrl = String(opts.acsUrl || '');
    const idpEntityId = this.idpEntityId();
    const roleAnswer = gate.check({
      application: spEntityId,
      presentsClientId: false,
      kind: gate.ISSUANCE.SAML_ASSERTION,
      protocolFamilies: ['saml2'],
      subject: { kind: 'user',
                 name: String((session.user || {}).username || ''),
                 authenticated: true },
      claims: null,
      session: session
    });
    if (!roleAnswer.allowed) {
      log.debug("Leaving Saml2Sso.pepProxyDraft(). Refused by policy.");
      return { answer: { ok: false, policy: true, why: roleAnswer.why } };
    }
    log.debug("Leaving Saml2Sso.pepProxyDraft().");
    return { session: session, spEntityId: spEntityId, acsUrl: acsUrl,
             idpEntityId: idpEntityId,
             request: { id: '', requestedAuthnContexts: [] } };
  }

  // The signed assertion encrypted where the application asks, and the
  // Response's options; `answer` set where encryption was required and not
  // possible.
  private pepProxySeal(draft: any, built: string): any {
    const { mode } = this.deps;
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.pepProxySeal().");
    const spEntityId = draft.spEntityId;
    const expiry = /NotOnOrAfter="([^"]+)"/.exec(built);
    const wantsEncryption = !!this.settingFor(spEntityId,
                                              'saml2.encryptAssertion') ||
      String(this.fieldsOf(spEntityId).samlSpWantAssertionsEncrypted ||
             '') === 'TRUE';
    const sealed: any = wantsEncryption
      ? this.encryptFor(spEntityId, built, 'saml:EncryptedAssertion',
                        'assertion')
      : { xml: built, encrypted: false };
    if (wantsEncryption && !sealed.encrypted &&
        (sealed.refused || !mode.sendsWeakerThanAsked())) {
      log.debug("Leaving Saml2Sso.pepProxySeal(). Encryption required and " +
                "not possible.");
      return { answer: { ok: false, policy: false,
               why: 'the assertion for "' + spEntityId + '" is configured ' +
                    'to be encrypted and could not be (' +
                    (sealed.why || 'unknown') + ')' } };
    }
    log.debug("Leaving Saml2Sso.pepProxySeal().");
    return { expiry: expiry ? expiry[1] : '',
             response: { issuer: draft.idpEntityId, sp: spEntityId,
                         destination: draft.acsUrl, inResponseTo: '',
                         status: STATUS_SUCCESS, assertion: sealed.xml } };
  }

  // The PEP proxy's answer around a built Response.
  private pepProxyAnswer(response: any, expiry: string): any {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.pepProxyAnswer().");
    log.debug("Leaving Saml2Sso.pepProxyAnswer().");
    return { ok: true, xml: response.xml, notOnOrAfter: expiry };
  }

  // Async since #1955 P8 follow-up: the assertion and the Response are
  // signed off the event loop for a realm key in the HSM.
  //
  // A SIGNATURE THAT COULD NOT BE MADE (#1865) is answered here rather than
  // by the route's guard, because only here is the assertion consumer
  // service known: `signingFailedAnswer()` sends a Responder status there
  // where it can be signed, and draws the page where it cannot. Nothing in
  // `issueSignInResponseNow()` is recorded on the session before both
  // signatures exist, so a failure leaves no trace of a sign-in that did not
  // happen.
  private async issueSignInResponse(res, ctx) {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.issueSignInResponse(). sp=" + ctx.spEntityId);
    try {
      await this.issueSignInResponseNow(res, ctx);
    } catch (e) {
      log.debug("Caught in Saml2Sso.issueSignInResponse(): " +
                ((e && e.message) || e));
      const failure = SigningFailure.of(e);
      if (!failure || res.headersSent) {
        log.debug("Leaving Saml2Sso.issueSignInResponse(). Rethrown.");
        throw e;
      }
      await this.signingFailedAnswer(res, ctx, failure);
      log.debug("Leaving Saml2Sso.issueSignInResponse(). Not signed.");
      return;
    }
    log.debug("Leaving Saml2Sso.issueSignInResponse().");
  }

  // `issueSignInResponse()`'s work: the assertion, its encryption, the
  // Response, the session's record of the service provider, the delivery.
  private async issueSignInResponseNow(res, ctx) {
    const { errorCodes, mode } = this.deps;
    const { noteSessionChanged } = this.deps.authn;
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.issueSignInResponseNow(). sp=" +
              ctx.spEntityId);
    const session = ctx.session;
    const built = await this.buildAssertionForAsync(ctx.request, session,
      ctx.spEntityId, ctx.idpEntityId, ctx.acsUrl);
    // SIGNED FIRST, THEN ENCRYPTED, and that order is the specification's
    // rather than a preference: the signature lives INSIDE the ciphertext, so
    // what a service provider verifies is what it decrypted. Encrypting first
    // and signing the ciphertext would produce a document that verifies without
    // anybody being able to say what was signed. buildAssertionFor() has
    // already signed it by the time it gets here.
    // WANTED by the setting, or by the service provider itself: consumed
    // metadata that publishes a use="encryption" key (#37 follow-up) is
    // encrypted to in every mode, which is the one reading of that key the
    // interoperability profiles give.
    const wantsEncryption = !!this.settingFor(ctx.spEntityId,
                                              'saml2.encryptAssertion') ||
      String(this.fieldsOf(ctx.spEntityId).samlSpWantAssertionsEncrypted ||
             '') === 'TRUE';
    const sealed: any = wantsEncryption
      ? this.encryptFor(ctx.spEntityId, built, 'saml:EncryptedAssertion',
                        'assertion')
      : { xml: built, encrypted: false };
    // -------------------------------------------------------------------------
    // ENCRYPTION WAS ASKED FOR AND DID NOT HAPPEN (2026-09-12).
    //
    // Development sends the assertion IN CLEAR and says so loudly — the
    // argument at encryptionCertificateFor(): a mock that stopped issuing
    // because a key was missing is useless exactly when somebody is setting
    // this up. That argument is about a MOCK. In product the same fallback
    // means an assertion a deployment configured to be confidential crossing
    // the browser readable, and the WARN line is the only evidence. So a
    // product realm REFUSES: the service provider is sent a Response carrying
    // Responder, which is the status for "the identity provider could not do
    // this", and no assertion at all.
    //
    // `sendsWeakerThanAsked()` is the predicate — the question is what a
    // response may lose on the way out, which is not the same question as who
    // may drive a test control (`opensTestControls()`, which this used for an
    // hour for want of a predicate that named it).
    // -------------------------------------------------------------------------
    if (wantsEncryption && !sealed.encrypted &&
        (sealed.refused || !mode.sendsWeakerThanAsked())) {
      log.warn('saml2: refused to send an assertion for ' + ctx.spEntityId +
               ' ' +
               'in clear: saml2.encryptAssertion is on for it and the ' +
               'encryption did not happen (' +
               (sealed.why || 'unknown') + '). Development mode would have ' +
                                           'sent it anyway.');
      errorCodes.mark(res, 'STS-SAML-0011');
      const refusal = await this.buildResponseAsync({
        issuer: ctx.idpEntityId, sp: ctx.spEntityId,
        destination: ctx.acsUrl, inResponseTo: ctx.request.id,
        status: STATUS_RESPONDER,
        statusMessage: 'The assertion for this service provider is ' +
                            'configured to be ENCRYPTED and could not be ' +
                            '(' + (sealed.why || 'unknown') + '), ' +
                            'so none was sent. Register an encryption ' +
                            'certificate for it (samlEncryptionCertificate, ' +
                            'or its metadata).'
      });
      await this.deliver(res, {
             binding: ctx.binding, destination: ctx.acsUrl,
               field: 'SAMLResponse',
             xml: refusal.xml, relayState: ctx.relayState,
               issuer: ctx.idpEntityId,
             spEntityId: ctx.spEntityId, inResponseTo: ctx.request.id,
             note: { title: 'Refused — SAML 2.0',
                     sub: 'A <samlp:Response> carrying Responder and no ' +
                          'assertion: encryption was required and could not ' +
                          'be performed.' }
      });
      log.debug("Leaving Saml2Sso.issueSignInResponseNow(). Encryption " +
                "required and not possible.");
      return;
    }
    const assertion = sealed.xml;
    const response = await this.buildResponseAsync({
      issuer: ctx.idpEntityId, sp: ctx.spEntityId,
      destination: ctx.acsUrl, inResponseTo: ctx.request.id,
      status: STATUS_SUCCESS, assertion: assertion
    });

    // THE AUTHENTICATION, recorded here rather than when the request arrived:
    // this is the moment this service has decided to tell that service provider
    // who somebody is. The sighting was recorded at step 3 with `counts: false`
    // for exactly this reason.
    this.recordServiceProvider({
           identifier: ctx.spEntityId,
           kind: 'saml2-service-provider',
           protocol: 'SAML 2.0',
           sessionId: session.id || '',
           user: (session.user && session.user.username) || '',
           note: 'was issued a Web Browser SSO assertion',
           fields: {
             samlEntityId: ctx.spEntityId,
             samlAssertionConsumerService: ctx.acsUrl,
             samlResponseBinding: ctx.binding
           }
    });

    // Which service providers this session has signed into, so that Single
    // Logout has somewhere to fan out to. It lives ON the session rather than
    // in a map of its own because that is exactly the lifetime it should have:
    // when the session goes, so does the list, and nothing has to be swept. The
    // same decision `wsfed.ts` makes about `session.wsfedRealms`.
    session.saml2ServiceProviders = session.saml2ServiceProviders || {};
    // AND THE NameID IT WAS GIVEN THERE (#192): what a LogoutRequest from
    // that service provider names, and what one from here must name — a
    // transient or an emailAddress NameID is not the username.
    const issuedFormat = this.nameIdFormatFor(ctx.request || {},
                                              ctx.spEntityId);
    session.saml2ServiceProviders[ctx.spEntityId] = {
      acs: ctx.acsUrl, idpEntityId: ctx.idpEntityId, at: Date.now(),
      nameId: this.nameIdValueFor(issuedFormat, session),
      nameIdFormat: issuedFormat
    };
    // AND THE STORE IS TOLD (2026-09-14, #46): the line above edits an object
    // the session store holds, which it does not journal, so without this the
    // list never reached another node and its `/saml2/slo` offered nothing.
    // `authn.noteSessionChanged()` carries the argument.
    noteSessionChanged(session);

    await this.deliver(res, {
           binding: ctx.binding, destination: ctx.acsUrl, field: 'SAMLResponse',
           xml: response.xml,
           relayState: ctx.relayState, issuer: ctx.idpEntityId,
           spEntityId: ctx.spEntityId,
           inResponseTo: ctx.request.id,
           username: (session.user && session.user.username) || '',
           // In the person's language (#539): deliver() hands `words` the
           // page's translator.
           note: { words: function (t) {
             return { title: t.text('handoff.saml2.signingIn.title'),
                      sub: t.html('handoff.saml2.signingIn.sub') };
           } }
    });
    log.debug("Leaving Saml2Sso.issueSignInResponseNow(). " +
              ((session.user && session.user.username) || '?') +
              " signed in to " + ctx.spEntityId + ".");
  }

  // ---------------------------------------------------------------------------
  // THE ARTIFACT RESOLUTION SERVICE (section 3.6.3, over the SOAP binding
  // 3.2.3).
  //
  // This is the back channel the Browser/Artifact profile rests on, and it is
  // the one endpoint in this profile a BROWSER never touches: the service
  // provider calls it directly, server to server, with the artifact its user
  // agent carried. That is the whole reason the profile exists — the assertion
  // never passes through the browser at all.
  //
  // IT AUTHENTICATES ITS CALLER since the #37 follow-up — a signature on the
  // ArtifactResolve, or the service provider's registered certificate as the
  // TLS client certificate, required where signed requests are — and answers
  // only the service provider the artifact was minted for; see
  // `authenticateArtifactCaller()`. The MessageHandle's twenty random bytes
  // and the one-shot rule of decision 6 still stand behind that.
  // ---------------------------------------------------------------------------
  private soapEnvelope(inner) {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.soapEnvelope().");
    log.debug("Leaving Saml2Sso.soapEnvelope().");
    return '<?xml version="1.0" encoding="UTF-8"?>' +
      '<soap:Envelope xmlns:soap="' + NS_SOAP + '"><soap:Body>' + inner +
      '</soap:Body></soap:Envelope>';
  }

  private buildArtifactResponse(idpEntityId, inResponseTo, status,
                                statusMessage,
                                 payload) {
    const { genId, iso, log, xmlEscape } = this.deps.helpers;
    log.debug("Entering Saml2Sso.buildArtifactResponse(). status=" + status);
    // The attributes and children in the model's order (#1579), and held to
    // it: the message inside is held where it was built.
    const xml =
      '<samlp:ArtifactResponse xmlns:samlp="' + NS_SAMLP + '" xmlns:saml="' +
        NS_SAML + '"' +
        SamlModel.attributes('saml2.ArtifactResponse', {
          id: genId(), issueInstant: iso(0), inResponseTo: inResponseTo }) +
        '>' +
        SamlModel.children('saml2.ArtifactResponse', {
          issuer: '<saml:Issuer>' + xmlEscape(idpEntityId) + '</saml:Issuer>',
          status: this.statusElement(status, '', statusMessage),
          message: payload || '' }) +
      '</samlp:ArtifactResponse>';
    log.debug("Leaving Saml2Sso.buildArtifactResponse().");
    return SamlModel.hold('saml2.ArtifactResponse', xml,
                          'SAML 2.0 ArtifactResponse');
  }

  // The ArtifactResponse is DELIBERATELY NOT SIGNED, and it is worth saying why
  // rather than leaving it to look like an omission: what a service provider
  // verifies is the <samlp:Response> INSIDE it, which carries its own signature
  // and its own assertion signature, and which is the document its whole
  // security model is written about. A signature on the envelope would be a
  // second thing to check that no service provider library checks. The back
  // channel's own integrity is TLS's job, which is what the SOAP binding says.
  private resolveArtifact(req, res) {
    const { errorCodes, stsCrypto } = this.deps;
    const { firstByLocal, log, logArtifact, textByLocal } = this.deps.helpers;
    const { DOMParser } = this.deps.xmldom;
    const self = this;
    log.debug("Entering Saml2Sso.resolveArtifact().");
    const scoped = this.entityIdFromSegment(req.params.sp);
    if (this.refusedUnregistered(res, scoped, ARS_PATH + '/{sp}')) {
      log.debug("Leaving Saml2Sso.resolveArtifact(). Not registered.");
      return;
    }
    const raw = typeof req.body === 'string' ? req.body : '';
    logArtifact('SAML 2.0 ArtifactResolve', 'as received over SOAP', raw);
    // AN ARTIFACT THAT DOES NOT RESOLVE IS ONE ANSWER, AND IT IS SUCCESS
    // (#160). saml-core-2.0-os section 3.5.3: a responder that recognises the
    // artifact as valid answers with the message; "otherwise, it responds with
    // an <ArtifactResponse> element with no embedded message. In both cases,
    // the <Status> element MUST include a <StatusCode> element with the code
    // value ...:status:Success" — and a repeat of a resolved artifact, and a
    // requester that "cannot authenticate itself as the original intended
    // recipient", MUST get that same empty response. So every reason an
    // artifact is not handed over — never minted here, expired, already
    // resolved here or on another node, another entity's SourceID, a caller
    // that is not the intended recipient or cannot prove it, a claim store
    // that cannot be asked, an answer that failed after the spend — is
    // `empty()`: Success, no message, NO StatusMessage, byte for byte the
    // same whatever the reason, so the answer is no oracle for whether an
    // artifact exists or whom it was for. The reason is the operator's: an
    // error code on the response and the log line or audit row beside it.
    // Requester is kept for a request that is not an artifact resolution at
    // all (not XML, no ArtifactResolve, no Artifact) — section 3.5.3 is about
    // an artifact, and those carry none.
    const answer = function (status, message, payload, inResponseTo) {
      log.debug("Entering answer().");
      const envelope = self.soapEnvelope(self.buildArtifactResponse(
        self.idpEntityId(), inResponseTo, status, message,
          payload));
      logArtifact('SAML 2.0 ArtifactResponse', 'as returned over SOAP',
                  envelope);
      // 200 whatever the status: a SOAP fault is an HTTP-layer failure and this
      // is a SAML-layer refusal, and collapsing the two makes a service
      // provider's client throw a transport error where it should be reading a
      // status code.
      res.status(HttpStatus.OK)
         .type('text/xml; charset=utf-8')
         .set('Cache-Control', 'no-store')
         .send(envelope);
      log.debug("Leaving answer().");
    };

    let doc = null;
    try {
      doc = new DOMParser().parseFromString(raw, 'text/xml');
    } catch (e) {
      log.debug("Caught in Saml2Sso.resolveArtifact(): " +
                ((e && e.message) || e));
      // Kept as a SAML status rather than thrown, for the reason above.
      log.error(errorCodes.tag('STS-SAML-0015') + 'saml2: the ' +
                                                  'ArtifactResolve body is ' +
                                                  'not XML: ' + e.message);
      log.debug("Leaving Saml2Sso.resolveArtifact(). Unparseable.");
      errorCodes.mark(res, 'STS-SAML-0015');
      log.debug("Leaving Saml2Sso.resolveArtifact().");
      return answer(STATUS_REQUESTER, 'the request body is not XML: ' +
                    e.message,
                    '', '');
    }
    const resolve = firstByLocal(doc, 'ArtifactResolve');
    if (!resolve) {
      log.debug("Leaving Saml2Sso.resolveArtifact(). No ArtifactResolve.");
      errorCodes.mark(res, 'STS-SAML-0016');
      log.debug("Leaving Saml2Sso.resolveArtifact().");
      return answer(STATUS_REQUESTER, 'there is no <samlp:ArtifactResolve> ' +
                    'in the SOAP body. This endpoint speaks the SOAP binding ' +
                    '(saml-bindings-2.0-os section 3.2.3) and nothing ' +
                    'else.', '', '');
    }
    const inResponseTo = resolve.getAttribute('ID') || '';
    const empty = function (code) {
      log.debug("Entering empty(). " + code);
      errorCodes.mark(res, code);
      log.debug("Leaving empty().");
      return answer(STATUS_SUCCESS, '', '', inResponseTo);
    };
    const spEntityId = textByLocal(resolve, 'Issuer');
    const artifact = textByLocal(resolve, 'Artifact');
    if (!artifact) {
      log.debug("Leaving Saml2Sso.resolveArtifact(). No artifact in the " +
                "request.");
      errorCodes.mark(res, 'STS-SAML-0017');
      log.debug("Leaving Saml2Sso.resolveArtifact().");
      return answer(STATUS_REQUESTER, 'the ArtifactResolve carries no ' +
                                      '<samlp:Artifact>.',
                    '', inResponseTo);
    }
    // MINTED IN ANOTHER CELL (#98 D10): the whole ArtifactResolve goes to
    // the cell whose tag its MessageHandle carries, before the caller is
    // authenticated or anything is spent — the artifact, its one-shot claim
    // and the service provider's view of it are all that cell's.
    if (cellPlacement.relayToCell(req, res, samlCells.artifactCell(artifact,
                                                                   44),
                                  'a SAML 2.0 artifact')) {
      log.debug("Leaving Saml2Sso.resolveArtifact(). Relayed to the cell " +
                "that minted it.");
      return undefined;
    }
    // ANOTHER ENTITY'S ARTIFACT (#160): this resolver answers only for an
    // artifact whose SourceID is the SHA-1 of ITS OWN entityID. Until #523
    // every service provider's artifacts were minted under its own
    // `urn:sts:idp:app-…`, and the unscoped `/saml2/ars` resolved them under an
    // envelope naming another name; since #523 every artifact of this realm
    // is minted under the realm's one issuer, so what this refuses is another
    // ENTITY's — another realm's, or one minted at another base. The issuer
    // is read at the resolving request's base, which is why a deployment
    // pins `global.publicBaseUrl`: a back channel arriving under another host
    // name would otherwise compute another name. Section 3.6.4 has the SourceID
    // name the issuer so that a requester can find that issuer's resolver;
    // the answer here is the empty ArtifactResponse with Success of
    // saml-core-2.0-os section 3.5.3, and the artifact is LEFT ALONE.
    if (this.isForeignArtifact(artifact)) {
      log.warn(errorCodes.tag('STS-SAML-0098') + 'saml2: artifact ' +
               String(artifact).slice(0, 12) + '… was presented at the ' +
               'resolver of "' + this.idpEntityId() +
               '", but its SourceID names another entity. Answered empty, ' +
               'and the artifact is left for the resolver it belongs to.');
      log.debug("Leaving Saml2Sso.resolveArtifact(). Another entity's " +
                "artifact.");
      return empty('STS-SAML-0098');
    }
    // THE DIGEST IS THE KEY (#614): the presented artifact is hashed here,
    // and only its digest is looked up, deleted or kept.
    const key = stsCrypto.credentialDigest(artifact);
    let held = artifacts.get(key);
    if (held && !(Number(held.expires) >= Date.now())) {
      // EXPIRED IS NOT HELD, AT THE READ (#614). The sweep in
      // `stashArtifact()` and the `caches.eject-expired` job are
      // housekeeping; until one of them ran, an artifact past
      // saml2.artifactTtlS was found here and answered.
      artifacts.delete(key);
      held = undefined;
    }
    if (held) {
      // WHO IS ASKING, BEFORE ANYTHING IS SPENT (#37 follow-up): a caller that
      // is not the service provider the artifact was minted for — or cannot
      // show that it is — is refused, and the artifact stays resolvable by
      // the one it was issued to.
      const caller = this.authenticateArtifactCaller(req, resolve,
                                                     spEntityId, held);
      if (caller.refuse) {
        log.debug("Leaving Saml2Sso.resolveArtifact(). The caller was " +
                  "refused: " + caller.errorCode);
        return empty(caller.errorCode || 'STS-SAML-0077');
      }
    }
    if (!held) {
      // The one refusal in this file that is worth logging loudly, because it
      // is the same empty answer for three different mistakes and a service
      // provider cannot tell them apart from the response at all: an
      // artifact that was never minted here, one that has expired, and — the
      // interesting one — one that has ALREADY BEEN RESOLVED. Decision 6.
      log.warn('saml2: artifact ' + String(artifact).slice(0, 12) + '… does ' +
               'not resolve. It was never minted here, or it has expired ' +
               '(saml2.artifactTtlS), or it has already been resolved once — ' +
               'which destroys it, because section 3.6.4.1 says an artifact ' +
               'is resolvable exactly once.');
      artifactsCount.miss();
      log.debug("Leaving Saml2Sso.resolveArtifact(). Unknown artifact.");
      return empty('STS-SAML-0018');
    }
    // ONE-SHOT. Deleted BEFORE the answer is built rather than after it is
    // sent, so that two ArtifactResolve calls arriving together cannot both
    // find it.
    artifacts.delete(key);
    artifactsCount.hit();
    log.debug("Leaving Saml2Sso.resolveArtifact(). Claiming the artifact.");
    return this.spendArtifact(artifact, held).then(function (spent) {
      log.debug("Entering Saml2Sso.resolveArtifact()'s claim answer.");
      if (!spent.ok) {
        log.debug("Leaving Saml2Sso.resolveArtifact()'s claim answer. " +
                  "Refused.");
        return empty(spent.errorCode);
      }
      log.debug("Leaving Saml2Sso.resolveArtifact()'s claim answer. Spent.");
      return self.answerResolved(held, spEntityId, artifact, inResponseTo,
                                 answer);
    }).catch(function (e) {
      // `claim()` never rejects, so what lands here is the answer failing to be
      // built or sent — which is also what a synchronous throw from this
      // handler used to be, and Express's own handler answered that 500.
      log.error(errorCodes.tag('STS-SAML-0060') + 'saml2: the ' +
                'ArtifactResolve could not be answered after its claim: ' +
                ((e && e.message) || e));
      if (!res.headersSent) {
        empty('STS-SAML-0060');
      }
    });
  }

  // ---------------------------------------------------------------------------
  // THE ARTIFACT RESOLUTION SERVICE'S CALLER (#37 follow-up). Three checks, in
  // every mode, and each refuses WITHOUT spending the artifact:
  //
  //   1. the ArtifactResolve's <Issuer> must be the service provider the
  //      artifact was minted for (`STS-SAML-0078`) — saml-bindings-2.0-os
  //      section 3.6.4.1: the artifact is to be given only to its intended
  //      recipient. Until this follow-up that was logged and answered anyway;
  //   2. that service provider's consumed metadata must not have expired
  //      (`STS-SAML-0074`);
  //   3. the caller must be AUTHENTICATED as it — a signature on the
  //      ArtifactResolve or its registered certificate as the TLS client
  //      certificate — under the request policy
  //      (`request_signature.ts`'s `authenticateSoapCaller()`).
  // ---------------------------------------------------------------------------
  private authenticateArtifactCaller(req, resolve, spEntityId, held): any {
    const { audit, mtls, requestSignature, spMetadata } = this.deps;
    const { log } = this.deps.helpers;
    const { XMLSerializer } = this.deps.xmldom;
    log.debug("Entering Saml2Sso.authenticateArtifactCaller().");
    const intended = String(held.spEntityId || '');
    const refuse = function (code, why, via) {
      log.debug("Entering refuse().");
      audit.audit({
        action: 'saml2.artifact.resolve', outcome: 'refused',
        errorCode: code, protocol: 'SAML 2.0', channel: 'http',
        target: String(spEntityId || ''),
        summary: 'An ArtifactResolve from "' + (spEntityId || '(unnamed)') +
                 '" was refused: ' + why,
        detail: { intended: intended, via: via || '' }
      });
      log.warn('saml2: refused an ArtifactResolve from "' +
               (spEntityId || '(unnamed)') + '": ' + why + '.');
      log.debug("Leaving refuse().");
      return { refuse: true, errorCode: code, why: why };
    };
    if (intended && String(spEntityId || '') !== intended) {
      log.debug("Leaving Saml2Sso.authenticateArtifactCaller(). Wrong SP.");
      return refuse('STS-SAML-0078', 'that artifact was issued to another ' +
                    'service provider, and an artifact is resolved only by ' +
                    'the one it was issued to (section 3.6.4.1)' +
                    (spEntityId ? '' : ' — this ArtifactResolve names no ' +
                                       '<Issuer>'), '');
    }
    const fields = this.fieldsOf(spEntityId);
    const fresh = spMetadata.freshness(fields);
    if (fresh.state === 'expired') {
      log.debug("Leaving Saml2Sso.authenticateArtifactCaller(). Expired.");
      return refuse('STS-SAML-0074', fresh.why, '');
    }
    const peer = mtls.peerCertificate(req);
    const revoked = req.certificateRevocation &&
                    req.certificateRevocation.refused;
    const caller = requestSignature.authenticateSoapCaller({
      xml: new XMLSerializer().serializeToString(resolve),
      rootLocalName: 'ArtifactResolve', fields: fields,
      tlsCertificate: peer && !revoked
        ? Buffer.from(peer.raw).toString('base64') : ''
    });
    if (caller.refuse) {
      log.debug("Leaving Saml2Sso.authenticateArtifactCaller(). " +
                caller.errorCode);
      return refuse(caller.errorCode, caller.why, caller.via);
    }
    audit.audit({
      action: 'saml2.artifact.resolve', outcome: 'success',
      protocol: 'SAML 2.0', channel: 'http', target: String(spEntityId || ''),
      summary: 'An ArtifactResolve from "' + (spEntityId || '(unnamed)') +
               '": caller ' + (caller.via === 'none'
                 ? 'NOT authenticated, which the policy allows'
                 : 'authenticated by ' + caller.via),
      detail: { via: caller.via, why: caller.why }
    });
    log.debug("Leaving Saml2Sso.authenticateArtifactCaller(). via=" +
              caller.via);
    return { refuse: false, via: caller.via };
  }

  private spendArtifact(artifact, held) {
    const { clusterClaims, errorCodes } = this.deps;
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.spendArtifact().");
    const remaining = Math.max(0, Number(held && held.expires) - Date.now()) ||
                      0;
    log.debug("Leaving Saml2Sso.spendArtifact(). Asking the claim store.");
    return clusterClaims.claim({ scope: 'saml2.artifact', value: artifact,
                                 ttlMs: remaining + CLAIM_SKEW_MS })
      .then(function (claimed) {
        log.debug("Entering Saml2Sso.spendArtifact()'s answer.");
        if (claimed.ok) {
          log.debug("Leaving Saml2Sso.spendArtifact()'s answer. Spent here.");
          return { ok: true };
        }
        if (claimed.reason === 'used') {
          log.warn(errorCodes.tag('STS-SAML-0057') + 'saml2: artifact ' +
                   String(artifact).slice(0, 12) + '… was still held here ' +
                   'but has ALREADY BEEN RESOLVED by another node against ' +
                   'the same store. Refused: section 3.6.4.1 allows one ' +
                   'resolution.');
          log.debug("Leaving Saml2Sso.spendArtifact()'s answer. Used " +
                    "elsewhere.");
          return { ok: false, reason: 'used', errorCode: 'STS-SAML-0057' };
        }
        log.error(errorCodes.tag('STS-SAML-0059') + 'saml2: whether artifact ' +
                  String(artifact).slice(0, 12) + '… was already resolved ' +
                  'could not be asked of the claim store (' +
                  (claimed.why || 'no reason given') + '). It is refused.');
        log.debug("Leaving Saml2Sso.spendArtifact()'s answer. Store " +
                  "unavailable.");
        return { ok: false, reason: 'store', errorCode: 'STS-SAML-0059' };
      });
  }

  // The success half of resolveArtifact(), after the artifact is spent.
  private answerResolved(held, spEntityId, artifact, inResponseTo, answer) {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.answerResolved().");
    // A resolver that is not the artifact's service provider was refused
    // before the artifact was spent — `authenticateArtifactCaller()`.
    log.debug("Leaving Saml2Sso.answerResolved(). Resolved and destroyed.");
    return answer(STATUS_SUCCESS, '', held.xml, inResponseTo);
  }

  // ---------------------------------------------------------------------------
  // SINGLE LOGOUT (saml-profiles-2.0-os section 4.4).
  //
  // Both directions arrive here, and they are told apart by which message the
  // binding carried: a <samlp:LogoutRequest> is a service provider asking this
  // identity provider to end the session, and a bare GET is somebody asking
  // this identity provider to start one.
  //
  // **WHERE THE LogoutResponse GOES.** A LogoutRequest carries no return
  // address — only SP METADATA has one, in a SingleLogoutService element. So
  // the address is looked for in four places in order: the SingleLogoutService
  // endpoints of the service provider's CONSUMED metadata (#37) — the
  // ResponseLocation for a response, on the binding the request arrived on
  // where the service provider publishes one; the application entry's
  // `samlSingleLogoutService`, which is what an operator sets and what an
  // `ldapmodify` reaches; `saml2.defaultSingleLogoutService`; and finally the
  // assertion consumer service URL that service provider last used, which is
  // a GUESS and is logged as one. It is a guess that works — a service
  // provider's ACS and its SLO endpoint are commonly the same handler — and it
  // is the difference between Single Logout being testable here and not for a
  // service provider nobody registered.
  //
  // `want.response` asks for a LogoutResponse's address; `want.binding` is the
  // binding it would go back on. The answer's `binding` is the one to use.
  // ---------------------------------------------------------------------------
  private logoutReturnAddressFor(spEntityId, want?): any {
    const { applications, config } = this.deps;
    const { log } = this.deps.helpers;
    const self = this;
    log.debug("Entering Saml2Sso.logoutReturnAddressFor(). sp=" + spEntityId);
    const asked = want || {};
    const known = this.fieldsOf(spEntityId);
    const endpoints = this.sloEndpointsOf(known).filter(function (one) {
      return self.deliverable(one.binding) && one.binding !== BINDING_ARTIFACT;
    });
    // A LogoutRequest this service STARTS is sent as a link on the Redirect
    // binding (logoutTargetsFor()), so that is the endpoint it wants.
    const preferred = asked.response ? asked.binding : BINDING_REDIRECT;
    const endpoint = endpoints.filter(function (one) {
      return one.binding === preferred;
    })[0] || endpoints[0];
    if (endpoint) {
      const url = asked.response && endpoint.responseLocation
        ? endpoint.responseLocation : endpoint.location;
      log.debug("Leaving Saml2Sso.logoutReturnAddressFor(). From the " +
                "consumed metadata.");
      return { url: url, binding: endpoint.binding,
               from: 'the SingleLogoutService ' +
                     (asked.response && endpoint.responseLocation
                       ? 'ResponseLocation ' : '') +
                     'in its consumed metadata' };
    }
    const declared = known.samlSingleLogoutService;
    const first = Array.isArray(declared) ? declared[0] : declared;
    if (first) {
      log.debug("Leaving Saml2Sso.logoutReturnAddressFor(). From the " +
                "application entry.");
      return { url: String(first), from: 'the samlSingleLogoutService on its ' +
                                         'application entry' };
    }
    const configured =
      String(config.value('saml2.defaultSingleLogoutService') || '');
    if (configured) {
      log.debug("Leaving Saml2Sso.logoutReturnAddressFor(). From the " +
                "configuration.");
      return { url: configured, from: 'saml2.defaultSingleLogoutService' };
    }
    // The GUESS reads only what `applications.returnAddressesOf()` believes
    // (2026-09-12), for the reason the sign-in path does: in product an ACS URL
    // a development-mode request recorded and nobody confirmed is not somewhere
    // a signed LogoutResponse goes either. Development believes every value, so
    // this is the last one exactly as it was.
    const acsBelieved =
      applications.returnAddressesOf(known,
                                     'samlAssertionConsumerService')
        .registered;
    const acs = acsBelieved[acsBelieved.length - 1];
    if (acs) {
      log.warn('saml2: "' + spEntityId + '" has no SingleLogoutService ' +
               'recorded, so its LogoutResponse is going to the assertion ' +
               'consumer service URL it last used (' +
               acs + '). That is a GUESS — a LogoutRequest carries no return ' +
               'address, and this service provider has no consumed metadata ' +
               'saying where one goes. Consume its metadata, set ' +
               'samlSingleLogoutService on its application entry, or set ' +
               'saml2.defaultSingleLogoutService, to remove it.');
      log.debug("Leaving Saml2Sso.logoutReturnAddressFor(). Guessed from the " +
                "ACS URL.");
      return { url: String(acs), from: 'the assertion consumer service URL ' +
                                       'it last used — A GUESS' };
    }
    log.debug("Leaving Saml2Sso.logoutReturnAddressFor(). There is nowhere " +
              "to send it.");
    return { url: '', from: '' };
  }

  // Async since #1955 P8 follow-up: signed off the event loop for a realm
  // key in the HSM (`signDocumentAsync()`); in place for a software key.
  private async buildLogoutResponse(idpEntityId, destination, inResponseTo,
                                    status, message, sp, subStatus?) {
    const { genId, iso, log, logArtifact, xmlEscape } = this.deps.helpers;
    log.debug("Entering Saml2Sso.buildLogoutResponse(). status=" + status);
    const id = genId();
    const xml =
      '<samlp:LogoutResponse xmlns:samlp="' + NS_SAMLP + '" xmlns:saml="' +
        NS_SAML + '"' +
        SamlModel.attributes('saml2.LogoutResponse', {
          id: id, issueInstant: iso(0), destination: destination,
          inResponseTo: inResponseTo }) + '>' +
        SamlModel.children('saml2.LogoutResponse', {
          issuer: '<saml:Issuer>' + xmlEscape(idpEntityId) + '</saml:Issuer>',
          // THE SECOND-LEVEL CODE (#192): PartialLogout, or
          // UnknownPrincipal. It was computed by singleLogout() and never
          // passed here, so every LogoutResponse said a bare Success
          // whatever it had meant to say.
          status: this.statusElement(status, subStatus || '', message) }) +
      '</samlp:LogoutResponse>';
    logArtifact('SAML 2.0 LogoutResponse', 'before signing', xml);
    if (!this.settingFor(sp || '', 'saml2.signResponse')) {
      log.debug("Leaving Saml2Sso.buildLogoutResponse(). Unsigned.");
      return SamlModel.hold('saml2.LogoutResponse', xml,
                            'SAML 2.0 LogoutResponse');
    }
    try {
      const signed = await this.signDocumentAsync(xml, 'LogoutResponse', id,
                                                  'after-issuer');
      logArtifact('SAML 2.0 LogoutResponse', 'after signing', signed);
      log.debug("Leaving Saml2Sso.buildLogoutResponse(). Signed.");
      return SamlModel.hold('saml2.LogoutResponse', signed,
                            'SAML 2.0 LogoutResponse');
    } catch (e) {
      log.debug("Caught in Saml2Sso.buildLogoutResponse(): " +
                ((e && e.message) || e));
      // THROWN, NOT SENT UNSIGNED (#1865): the Single Logout profile has
      // its messages authenticated, which on the front-channel bindings is
      // the signature. `singleLogout()`'s guard draws the error page and
      // posts nothing to the service provider.
      const failure = SigningFailure.refuse('STS-SAML-0013',
        'SAML 2.0 LogoutResponse', e, { protocol: 'SAML 2.0',
                                        target: sp || '' });
      log.debug("Leaving Saml2Sso.buildLogoutResponse(). Not signed, so " +
                "not sent.");
      throw failure;
    }
  }

  // The <saml:NameID> of a LogoutRequest, or the <saml:EncryptedID> that stands
  // in for it. Separate from buildLogoutRequest() so the decision is one
  // expression rather than a branch around eight lines of markup, and so the
  // plaintext element is built exactly once whether or not it is then sealed —
  // two spellings of a NameID is how the encrypted and clear paths come to
  // disagree about a Format attribute.
  private subjectFor(sp, nameId, nameIdFormat) {
    const { log, xmlEscape } = this.deps.helpers;
    log.debug("Entering Saml2Sso.subjectFor().");
    const attributes = (nameIdFormat ?
                        ' Format="' + xmlEscape(nameIdFormat) + '"' : '');
    if (!this.settingFor(sp || '', 'saml2.encryptLogoutNameId')) {
      log.debug("Leaving Saml2Sso.subjectFor().");
      // In the document, so the prefix is declared on the LogoutRequest above
      // it.
      return '<saml:NameID' + attributes + '>' + xmlEscape(nameId) +
             '</saml:NameID>';
    }
    // ENCRYPTED, SO IT DECLARES ITS OWN NAMESPACE. Once this element is
    // ciphertext it has no parent to inherit `saml:` from — the service
    // provider decrypts it as a standalone fragment, and one that relies on a
    // declaration three levels up in a document it has not reassembled yet is a
    // NamespaceError on the other side. Found by decrypting our own output,
    // which is the only way this class of bug is ever found.
    const plain = '<saml:NameID xmlns:saml="' + NS_SAML + '"' + attributes +
                  '>' +
      xmlEscape(nameId) + '</saml:NameID>';
    log.debug("Leaving Saml2Sso.subjectFor().");
    return this.encryptFor(sp, plain, 'saml:EncryptedID', 'logout NameID').xml;
  }

  private buildLogoutRequest(idpEntityId, destination, nameId, nameIdFormat,
                              sessionIndex, sp) {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.buildLogoutRequest(). to=" + destination);
    const draft = this.logoutRequestDraft(idpEntityId, destination, nameId,
                                          nameIdFormat, sessionIndex, sp);
    if (!draft.signs) {
      log.debug("Leaving Saml2Sso.buildLogoutRequest(). Unsigned.");
      return draft.unsigned();
    }
    try {
      const signed = this.signDocument(draft.xml, 'LogoutRequest', draft.id,
                                       'after-issuer');
      log.debug("Leaving Saml2Sso.buildLogoutRequest(). Signed.");
      return draft.signedAs(signed);
    } catch (e) {
      log.debug("Caught in Saml2Sso.buildLogoutRequest(): " +
                ((e && e.message) || e));
      log.debug("Leaving Saml2Sso.buildLogoutRequest(). Not signed, so not " +
                "sent.");
      return draft.failed(e);
    }
  }

  // `buildLogoutRequest()` with a realm key in the HSM signing off the event
  // loop (#1955 P8 follow-up).
  private async buildLogoutRequestAsync(idpEntityId, destination, nameId,
                                        nameIdFormat, sessionIndex, sp) {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.buildLogoutRequestAsync(). to=" +
              destination);
    const draft = this.logoutRequestDraft(idpEntityId, destination, nameId,
                                          nameIdFormat, sessionIndex, sp);
    if (!draft.signs) {
      log.debug("Leaving Saml2Sso.buildLogoutRequestAsync(). Unsigned.");
      return draft.unsigned();
    }
    let signed;
    try {
      signed = await this.signDocumentAsync(draft.xml, 'LogoutRequest',
                                            draft.id, 'after-issuer');
    } catch (e) {
      log.debug("Caught in Saml2Sso.buildLogoutRequestAsync(): " +
                ((e && e.message) || e));
      log.debug("Leaving Saml2Sso.buildLogoutRequestAsync(). Not signed, so " +
                "not sent.");
      return draft.failed(e);
    }
    log.debug("Leaving Saml2Sso.buildLogoutRequestAsync(). Signed.");
    return draft.signedAs(signed);
  }

  // A LogoutRequest up to its signature, and its three endings.
  private logoutRequestDraft(idpEntityId, destination, nameId, nameIdFormat,
                             sessionIndex, sp) {
    const { genId, iso, log, logArtifact, xmlEscape } = this.deps.helpers;
    log.debug("Entering Saml2Sso.logoutRequestDraft().");
    const id = genId();
    const xml =
      '<samlp:LogoutRequest xmlns:samlp="' + NS_SAMLP + '" xmlns:saml="' +
        NS_SAML + '"' +
        SamlModel.attributes('saml2.LogoutRequest', {
          id: id, issueInstant: iso(0), destination: destination }) + '>' +
        SamlModel.children('saml2.LogoutRequest', {
          issuer: '<saml:Issuer>' + xmlEscape(idpEntityId) + '</saml:Issuer>',
          // THE ONLY THING IN A SAML 2.0 REQUEST THAT CAN BE ENCRYPTED. There
          // is no EncryptedAuthnRequest in the specification — a request is
          // signed, not sealed — so <saml:EncryptedID> in a LogoutRequest is
          // the whole of what "request encryption" means in this protocol.
          // saml-core-2.0-os section 3.7.1 allows it exactly where the
          // NameID would be.
          nameId: this.subjectFor(sp, nameId, nameIdFormat),
          sessionIndex: sessionIndex
            ? '<samlp:SessionIndex>' + xmlEscape(sessionIndex) +
              '</samlp:SessionIndex>'
            : '' }) +
      '</samlp:LogoutRequest>';
    logArtifact('SAML 2.0 LogoutRequest', 'before signing', xml);
    const signs = !!this.settingFor(sp || '', 'saml2.signResponse');
    log.debug("Leaving Saml2Sso.logoutRequestDraft(). signs=" + signs);
    return {
      xml: xml, id: id, signs: signs,
      unsigned: function () {
        log.debug("Entering Saml2Sso.logoutRequestDraft.unsigned().");
        log.debug("Leaving Saml2Sso.logoutRequestDraft.unsigned().");
        return SamlModel.hold('saml2.LogoutRequest', xml,
                              'SAML 2.0 LogoutRequest');
      },
      signedAs: function (signed) {
        log.debug("Entering Saml2Sso.logoutRequestDraft.signedAs().");
        log.debug("Leaving Saml2Sso.logoutRequestDraft.signedAs().");
        return SamlModel.hold('saml2.LogoutRequest', signed,
                              'SAML 2.0 LogoutRequest');
      },
      failed: function (e): never {
        log.debug("Entering Saml2Sso.logoutRequestDraft.failed().");
        // THROWN, NOT SENT UNSIGNED (#1865): `logoutTargetsFor()` leaves
        // that service provider without a link rather than offering an
        // unsigned request.
        const failure = SigningFailure.refuse('STS-SAML-0013',
          'SAML 2.0 LogoutRequest', e,
          { protocol: 'SAML 2.0', target: sp || '' });
        log.debug("Leaving Saml2Sso.logoutRequestDraft.failed(). Not sent.");
        throw failure;
      }
    };
  }

  // Async since #1955 P8 follow-up: an EncryptedID is opened, and the
  // LogoutResponse signed, off the event loop for a realm key in the HSM.
  private async singleLogout(req, res) {
    const { applications, errorCodes, mode, validation } = this.deps;
    const { endSession } = this.deps.authn;
    const { baseUrlOf, firstByLocal, log, logArtifact, textByLocal,
            xmlEscape } = this.deps.helpers;
    const { DOMParser, XMLSerializer } = this.deps.xmldom;
    log.debug("Entering Saml2Sso.singleLogout(). method=" + req.method);
    if (this.refusedRepeat(req, res)) {
      log.debug("Leaving Saml2Sso.singleLogout(). A repeated parameter.");
      return;
    }
    const base = baseUrlOf(req);
    const params: any = this.paramsOf(req);
    const scoped = this.entityIdFromSegment(req.params.sp);
    if (this.refusedUnregistered(res, scoped, SLO_PATH + '/{sp}')) {
      log.debug("Leaving Saml2Sso.singleLogout(). Not registered.");
      return;
    }

    // A LogoutResponse arriving HERE is another identity provider's answer to a
    // LogoutRequest this one sent, and this service is not a federation gateway
    // — it is reported and dropped rather than acted on, which is the same
    // decision wsfed.ts makes about a cleanup request arriving at the identity
    // provider.
    if (params.SAMLResponse) {
      const answered = this.decodeMessage(params.SAMLResponse);
      logArtifact('SAML 2.0 LogoutResponse', 'as received at the identity ' +
                                             'provider', answered);
      // ITS SIGNATURE IS CHECKED (#37) under the same policy as a request's,
      // although nothing is acted on: a LogoutResponse that does not verify is
      // a forged or altered message, and a page saying "received" about one
      // would tell the person testing their service provider that its signing
      // works.
      const readAnswer = validation.parseXml(answered, 'LogoutResponse');
      const answerRoot = readAnswer.ok ? readAnswer.value.documentElement
                                       : null;
      const answerFrom = (answerRoot && textByLocal(answerRoot, 'Issuer')) ||
                         scoped.entityId;
      let checkedAnswer = null;
      if (answerRoot && answerRoot.localName === 'LogoutResponse') {
        checkedAnswer = this.checkSignature(req, base, {
          what: 'LogoutResponse', field: 'SAMLResponse', xml: answered,
          params: params, spEntityId: answerFrom
        });
        if (checkedAnswer.refusal.refuse) {
          errorCodes.mark(res, checkedAnswer.refusal.errorCode ||
                               'STS-SAML-0061');
          log.debug("Leaving Saml2Sso.singleLogout(). A LogoutResponse's " +
                    "signature was refused.");
          return this.samlError(res, HttpStatus.FORBIDDEN, checkedAnswer.refusal
            .title ||
                                'That LogoutResponse\'s signature is not ' +
                                'accepted',
                                checkedAnswer.refusal.why, undefined,
                                { sp: answerFrom });
        }
      }
      log.debug("Leaving Saml2Sso.singleLogout(). A LogoutResponse was " +
                "received and dropped.");
      // In the person's language (#539); the signature's assessment is
      // data and stays as it was written. No language chooser: drawing it
      // again would mean the LogoutResponse arriving again.
      const t = PageLocale.forPage({ application: answerFrom || '' });
      return this.sendPage(res, HttpStatus.OK,
        t.text('handoff.saml2.logoutResponse.title'),
        '<h1>' + t.html('handoff.saml2.logoutResponse.heading') +
        '</h1><div class="ok">' + t.html('handoff.saml2.logoutResponse.ok') +
        '</div><p>' + t.html('handoff.saml2.logoutResponse.why') + '</p>' +
        (checkedAnswer
          ? '<p>' + t.html('handoff.saml2.logoutResponse.signature',
              { outcome: checkedAnswer.assessment.outcome,
                why: checkedAnswer.assessment.why }) + '</p>'
          : '') +
        '<pre>' + xmlEscape(answered) + '</pre>', t);
    }

    if (!params.SAMLRequest) {
      // IdP-initiated: somebody asked this identity provider to end the
      // session.
      log.debug("Leaving Saml2Sso.singleLogout(). " +
                "Identity-provider-initiated.");
      return this.identityProviderInitiatedLogout(req, res, base, params);
    }

    const xml = this.decodeMessage(params.SAMLRequest);
    logArtifact('SAML 2.0 LogoutRequest', 'as received from a service provider',
                xml);
    // Unguarded until 2026-09-06, for readAuthnRequest()'s reason exactly: a
    // malformed LogoutRequest was an uncaught ParseError rather than the
    // refusal below it.
    const readLogout = validation.parseXml(xml, 'LogoutRequest');
    if (!readLogout.ok) {
      log.debug("Leaving Saml2Sso.singleLogout(). " + readLogout.detail);
      errorCodes.mark(res, 'STS-SAML-0019');
      log.debug("Leaving Saml2Sso.singleLogout().");
      return this.samlError(res, HttpStatus.BAD_REQUEST,
                            'That is not a LogoutRequest',
                            readLogout.detail);
    }
    const doc = readLogout.value;
    const root = doc.documentElement;
    if (!root || root.localName !== 'LogoutRequest') {
      log.debug("Leaving Saml2Sso.singleLogout(). It is not a LogoutRequest.");
      errorCodes.mark(res, 'STS-SAML-0019');
      log.debug("Leaving Saml2Sso.singleLogout().");
      return this.samlError(res, HttpStatus.BAD_REQUEST,
                            'That is not a LogoutRequest',
        'This endpoint reads <samlp:LogoutRequest> (saml-core-2.0-os section ' +
        '3.7.1). An <samlp:AuthnRequest> goes to ' + SSO_PATH + '.');
    }
    const requestId = SamlModel.read('saml2.LogoutRequest.read', root).id;
    const spEntityId = textByLocal(root, 'Issuer') || scoped.entityId;
    // A SERVICE PROVIDER NOBODY REGISTERED ENDS NOTHING, IN PRODUCT (#496):
    // asked before the signature check (its audit row, its metadata lookup)
    // and before any session is looked at. With signed requests not
    // required, an unsigned LogoutRequest from an Issuer nobody registered
    // ended the browser's session. A page, for the reason the signature
    // refusal below is one: there is no registered SingleLogoutService to
    // send a LogoutResponse to.
    const sloEntry: any = spEntityId ? applications.get(spEntityId) : null;
    if (!mode.issuesToUnregisteredApplications() &&
        (!sloEntry || !String(sloEntry.registeredBy || ''))) {
      errorCodes.mark(res, 'STS-SAML-0104');
      log.debug("Leaving Saml2Sso.singleLogout(). The service provider is " +
                "not registered.");
      return this.samlError(res, HttpStatus.FORBIDDEN,
                            'That service provider is not ' +
                            'registered',
        (spEntityId ? 'The LogoutRequest\'s Issuer is "' + spEntityId +
                      '", and no '
                    : 'The LogoutRequest names no Issuer, so no ') +
        'SAML 2.0 service provider is registered under it in this realm. ' +
        'In product mode only a registered service provider may end a ' +
        'session here; nothing was ended.', undefined, { sp: spEntityId });
    }
    // THE SIGNATURE (#37), before anything is decrypted or ended: a
    // LogoutRequest whose signature fails, or an unsigned one where signed
    // requests are required, ends NO session. saml-profiles-2.0-os section
    // 4.4.3.1 asks for a logout message to be authenticated, and ending
    // somebody's session on the strength of a forged one is the attack.
    const checkedLogout = this.checkSignature(req, base, {
      what: 'LogoutRequest', field: 'SAMLRequest', xml: xml,
      params: params, spEntityId: spEntityId
    });
    if (checkedLogout.refusal.refuse) {
      errorCodes.mark(res, checkedLogout.refusal.errorCode || 'STS-SAML-0061');
      log.debug("Leaving Saml2Sso.singleLogout(). The signature was " +
                "refused.");
      return this.samlError(res, HttpStatus.FORBIDDEN, checkedLogout.refusal
        .title ||
                            'That LogoutRequest\'s signature is not accepted',
                            checkedLogout.refusal.why + ' The session was ' +
                            'NOT ended.', undefined, { sp: spEntityId });
    }
    // ITS ENVELOPE (#190): Version, IssueInstant and Destination, as an
    // AuthnRequest's — a LogoutRequest ending somebody's session is at least
    // as worth being sure of.
    // Read as the model says (#1579), as the AuthnRequest's are.
    const logoutRead = SamlModel.read('saml2.LogoutRequest.read', root);
    const logoutEnvelope = this.envelopeProblem(req, base, {
      what: 'LogoutRequest', message: 'saml2.LogoutRequest.read',
      version: logoutRead.version,
      issueInstant: logoutRead.issueInstant,
      destination: logoutRead.destination,
      signed: !!checkedLogout.assessment.signed
    });
    if (logoutEnvelope) {
      errorCodes.mark(res, logoutEnvelope.errorCode);
      log.warn('saml2: refused a LogoutRequest from "' +
               (spEntityId || '(unnamed)') + '": ' + logoutEnvelope.why);
      log.debug("Leaving Saml2Sso.singleLogout(). Its envelope was " +
                "refused.");
      // error-code: none — marked above: STS-SAML-0085, 0086 or 0087.
      return this.samlError(res, HttpStatus.BAD_REQUEST, logoutEnvelope.title,
                            logoutEnvelope.why + ' The session was NOT ' +
                            'ended.', undefined, { sp: spEntityId });
    }
    // THE SUBJECT, WHICH MAY BE ENCRYPTED. A service provider that has this
    // service's metadata has an encryption key to use, and section 3.7.1 lets
    // it send <saml:EncryptedID> in place of <saml:NameID>.
    //
    // IT IS ALWAYS DECRYPTED AND THERE IS NO SETTING FOR IT. Every other
    // encryption switch here governs what this service SENDS; refusing to
    // understand a message somebody encrypted to a key this service published
    // would make that key a lie. The outbound switches exist because a service
    // provider may not be able to READ what we send; nothing equivalent applies
    // in this direction.
    //
    // A FAILURE IS A REFUSAL WITH A SENTENCE, not a silent fall-through to an
    // empty NameID. An empty one would end the session anyway — endSession()
    // reads the cookie, not this value — and the LogoutResponse would say
    // Success, so the service provider would be told its logout worked while
    // this service had no idea who it was about.
    const encryptedIdEl = firstByLocal(root, 'EncryptedID');
    let nameIdEl = firstByLocal(root, 'NameID');
    let decrypted = null;
    if (encryptedIdEl && !nameIdEl) {
      // Any of this realm's RSA keys, every live generation (#42).
      decrypted = await this.deps.helpers.decryptOwnElementOffLoop(
        new XMLSerializer().serializeToString(encryptedIdEl),
        { logArtifact: this.deps.helpers.logArtifact });
      if (!decrypted.ok) {
        log.warn('saml2: a LogoutRequest from ' + (spEntityId || '(unnamed)') +
                 ' ' +
                 'carried an <saml:EncryptedID> that could not be read ' +
                 '— ' + decrypted.why + '.');
        // An rsa-1_5 key transport refused in product (#181) is recorded as
        // itself, because the operator's fix is the service provider's
        // algorithm rather than its certificate; every other failure is 0020.
        errorCodes.mark(res, errorCodes.codeOf(decrypted) === 'STS-KEYS-0070'
          ? 'STS-KEYS-0070' : 'STS-SAML-0020');
        log.debug("Leaving Saml2Sso.singleLogout().");
        return this.samlError(res, HttpStatus.BAD_REQUEST,
                              'That EncryptedID could not be decrypted',
          // Plain text since #1327: the detail is shown as data, escaped
          // once by the page (it was escaped twice before).
          'This LogoutRequest carries a <saml:EncryptedID> rather than ' +
          'a <saml:NameID>, and ' + decrypted.why + '. The ' +
          'session was NOT ended, because a logout this service cannot ' +
          'attribute to anybody is one it cannot honestly report as done. ' +
          'This service\'s current encryption certificate is in its ' +
          'metadata, which is regenerated on every start.', undefined,
          { sp: spEntityId });
      }
      const reparsed = new DOMParser().parseFromString(decrypted.xml,
                                                       'text/xml');
      nameIdEl = reparsed && reparsed.documentElement ?
                 reparsed.documentElement :
                 null;
      log.info('saml2: the LogoutRequest from ' + (spEntityId || '(unnamed)') +
               ' ' +
               'carried an encrypted NameID ' +
               '(' + decrypted.algorithm + ', key unwrapped ' +
                   'with ' +
               decrypted.keyTransport + '); it decrypted to ' +
               ((nameIdEl && nameIdEl.textContent) || '(nothing)') + '.');
    }
    const nameId = nameIdEl ? (nameIdEl.textContent || '').trim() : '';
    // A NameID is its value AND its Format (saml-core-2.0-os section 2.2.2),
    // and the request's is compared with the one the session gave this
    // service provider (#2744). Until then this was read and never used:
    // only the value was compared.
    const nameIdFormat = nameIdEl ?
                         (nameIdEl.getAttribute('Format') || '') : '';
    const sessionIndex = textByLocal(root, 'SessionIndex');
    const idpEntityId = this.idpEntityId();
    const arrivedBy = req.method !== 'POST' ? BINDING_REDIRECT
      : (params.Signature ? BINDING_SIMPLESIGN : BINDING_POST);

    // The session ends here. `endSession()` returns what it dropped, which is
    // how the page below can name the other service providers that were signed
    // in — and which is why the list has to be read BEFORE the answer is built.
    //
    // WHICH SESSION, IN A BROWSER HOLDING SEVERAL ACCOUNTS (#561, the plan's
    // section 5): the one in this browser's account set that the
    // SessionIndex — checked against this service provider and the NameID
    // by `sessionNamedBy()` — or else the NameID names; otherwise the
    // browser's default, as always. `endSession()` ends a named session only
    // where it is in this browser's set, and ignores it with
    // `authn.multipleAccounts` off.
    const account = this.sloAccountOf(req, spEntityId, sessionIndex, nameId,
                                      nameIdFormat);
    // THE RIGHT VALUE UNDER ANOTHER FORMAT ENDS NOTHING HERE EITHER (#2767).
    // Naming nobody in the set falls back to the browser's default session,
    // so once #2744 made the Format count, bob's NameID under a Format he
    // was not given ended ALICE's session, the default, and answered
    // Success. A NameID value no session here was given still falls back,
    // as it always has.
    const otherFormat = !account &&
      this.namedUnderAnotherFormat(req, spEntityId, nameId, nameIdFormat);
    let session = otherFormat ? null : endSession(req, res, account);
    // THE BACK CHANNEL (#192). A LogoutRequest a service provider sends
    // SERVER TO SERVER — Keycloak's broker does, and saml-profiles-2.0-os
    // section 4.4 allows every binding for it — arrives with no browser and
    // so no cookie, and until #192 it ended NOTHING while the LogoutResponse
    // said Success. The request names the session itself: its SessionIndex is
    // the session id this service put in the assertion. That session is ended
    // when it signed into this service provider and was issued THIS NameID
    // there; a SessionIndex naming anybody else's session ends nothing and is
    // answered UnknownPrincipal (STS-SAML-0090).
    let principalRefused = false;
    if (otherFormat) {
      principalRefused = true;
      errorCodes.mark(res, 'STS-SAML-0090');
      log.warn(errorCodes.tag('STS-SAML-0090') + 'saml2: a LogoutRequest ' +
               'from "' + spEntityId + '" named the NameID "' + nameId +
               '" (' + nameIdFormat + '), which a session in this browser ' +
               'was given under another Format; nothing was ended.');
    } else if (!session && sessionIndex) {
      const back = this.sessionNamedBy(spEntityId, sessionIndex, nameId,
                                       nameIdFormat);
      if (back.session) {
        session = this.deps.authn.endSessionById(
          back.session.id, 'a SAML 2.0 Single Logout request from ' +
          spEntityId, 'user');
        log.info('saml2: the back-channel LogoutRequest from "' +
                 spEntityId + '" ended the session it named (' +
                 sessionIndex + ').');
      } else if (back.mismatch) {
        principalRefused = true;
        errorCodes.mark(res, 'STS-SAML-0090');
        log.warn(errorCodes.tag('STS-SAML-0090') + 'saml2: a LogoutRequest ' +
                 'from "' + spEntityId + '" named session ' + sessionIndex +
                 ' and the NameID "' + nameId + '"' +
                 (nameIdFormat ? ' (' + nameIdFormat + ')' : '') +
                 ', which is not the NameID that session was issued there; ' +
                 'nothing was ended.');
      }
    }
    const others = (session && session.saml2ServiceProviders) || {};
    const otherNames = Object.keys(others)
                             .filter(function (name) {
                               return name !== spEntityId;
                             });

    this.recordServiceProvider({
           identifier: spEntityId,
           kind: 'saml2-service-provider',
           protocol: 'SAML 2.0',
           counts: false,
           note: 'sent a LogoutRequest',
           fields: { samlEntityId: spEntityId }
    });

    const back = this.logoutReturnAddressFor(spEntityId,
                                             { response: true,
                                               binding: arrivedBy });
    // PartialLogout rather than Success when this session had OTHER service
    // providers in it, because that is what happened: section 3.7.3.2 has a
    // status code for exactly this, and reporting Success would tell the
    // service provider that a federation-wide logout it never got was complete.
    // Every real identity provider that does not implement front-channel
    // fan-out gets this wrong.
    const partial = otherNames.length > 0;
    const status = principalRefused ? STATUS_REQUESTER : STATUS_SUCCESS;
    const subStatus = principalRefused ? STATUS_UNKNOWN_PRINCIPAL
      : (partial ? STATUS_PARTIAL_LOGOUT : '');
    const message = partial
      ? 'The browser session ended. ' + otherNames.length + ' other service ' +
        'provider(s) were signed in on it and were NOT sent a LogoutRequest ' +
        'from here — see ' + base + SLO_PATH + '.'
      : '';
    if (!back.url) {
      log.debug("Leaving Saml2Sso.singleLogout(). Nowhere to send the " +
                "LogoutResponse.");
      // In the person's language (#539). No language chooser: the GET that
      // drew it carried a LogoutRequest, and drawing it again would be
      // answering that request again — the session is already gone.
      const t = PageLocale.forPage({
        application: spEntityId,
        username: (session && session.user && session.user.username) || '' });
      return this.sendPage(res, HttpStatus.OK, t
        .text('handoff.saml2.signedOut.title'),
        '<h1>' + t.html('handoff.common.signedOut') + '</h1>' +
        '<div class="ok">' + (session
          ? t.html('handoff.saml2.sessionEnded', { username:
              (session.user && session.user.username) || '' })
          : t.html('handoff.common.noSession')) +
        '</div><p>' +
        t.html('handoff.saml2.slo.nowhere',
               { element: '<samlp:LogoutResponse>', sp: spEntityId }) +
        '</p><p>' + t.html('handoff.saml2.slo.fixBefore') + ' <a ' +
        'href="/admin/saml2">' + t.html('handoff.saml2.slo.fixLink') +
        '</a>' + t.html('handoff.saml2.slo.fixAfter') + '</p>', t);
    }

    const response = await this.buildLogoutResponse(idpEntityId, back.url,
                                                    requestId, status,
                                                    message, spEntityId,
                                                    subStatus);
    log.info('saml2: ' + spEntityId + ' logged out' +
             (nameId ? ' ' + nameId : '') +
             (sessionIndex ? ' (session index ' + sessionIndex + ')' : '') +
             '; the LogoutResponse goes to ' + back.url + ', from ' +
               back.from +
             '.');
    await this.deliver(res, {
           binding: back.binding || arrivedBy, destination: back.url,
           field: 'SAMLResponse',
           xml: response,
           relayState: params.RelayState ||
                       '', issuer: idpEntityId, spEntityId: spEntityId,
           inResponseTo: requestId,
           username: (session && session.user && session.user.username) || '',
           // In the person's language (#539). The element's name is a
           // parameter, so it is escaped — written into the markup raw, as it
           // was, a browser read it as an unknown tag and drew nothing.
           note: { words: function (t) {
             return { title: t.text('handoff.saml2.signedOut.title'),
                      sub: t.html('handoff.saml2.signedOut.sub',
                                  { element: '<samlp:LogoutResponse>',
                                    from: back.from }) };
           } }
    });
    log.debug("Leaving Saml2Sso.singleLogout(). A LogoutResponse went to " +
              spEntityId +
              ".");
    return undefined;
  }

  // The session a back-channel LogoutRequest names (#192): the one whose id is
  // its SessionIndex, when that session signed into this service provider and
  // was given this NameID there. `{ session }`, `{ mismatch: true }` when the
  // session exists and the rest does not hold, or `{}` when there is no such
  // session — already ended, which a logout may answer Success to.
  // The session of this browser's account set a front-channel LogoutRequest
  // names (#561): its SessionIndex where `sessionNamedBy()` finds that session
  // signed in to this service provider with this NameID, else the session in
  // the set that was issued this NameID there; '' for none, or with
  // `authn.multipleAccounts` off.
  private sloAccountOf(req, spEntityId, sessionIndex, nameId,
                       nameIdFormat): string {
    const { authn } = this.deps;
    const self = this;
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.sloAccountOf().");
    if (!authn.multipleAccounts()) {
      log.debug("Leaving Saml2Sso.sloAccountOf(). Off.");
      return '';
    }
    const named = sessionIndex
      ? this.sessionNamedBy(spEntityId, sessionIndex, nameId, nameIdFormat)
      : {};
    if (named.session) {
      log.debug("Leaving Saml2Sso.sloAccountOf(). By SessionIndex.");
      return String(named.session.id);
    }
    const byName = nameId ? authn.accountSessionsOf(req)
      .filter(function (one) {
        return self.gaveNameId(one, spEntityId, nameId, nameIdFormat);
      })[0] : null;
    log.debug("Leaving Saml2Sso.sloAccountOf(). " +
              (byName ? 'By NameID.' : 'None.'));
    return byName ? String(byName.id) : '';
  }

  // Whether a session of this browser gave the service provider this NameID's
  // VALUE, and none gave it under the Format asked (#2767): the accounts of
  // its set, or its one session with `authn.multipleAccounts` off.
  private namedUnderAnotherFormat(req, spEntityId, nameId,
                                  nameIdFormat): boolean {
    const { authn } = this.deps;
    const self = this;
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.namedUnderAnotherFormat().");
    if (!nameId) {
      log.debug("Leaving Saml2Sso.namedUnderAnotherFormat(). Nobody named.");
      return false;
    }
    const held = (authn.multipleAccounts() ? authn.accountSessionsOf(req)
                                           : [authn.sessionOf(req)])
      .filter(Boolean);
    const byValue = held.filter(function (one) {
      return self.gaveNameId(one, spEntityId, nameId, '');
    });
    const out = byValue.length > 0 && !byValue.some(function (one) {
      return self.gaveNameId(one, spEntityId, nameId, nameIdFormat);
    });
    log.debug("Leaving Saml2Sso.namedUnderAnotherFormat(). " + out);
    return out;
  }

  // WHETHER A SESSION GAVE THIS SERVICE PROVIDER THIS NameID (#2744): the
  // value, and the Format when the request names one. A NameID is the pair
  // (saml-core-2.0-os section 2.2.2), and until #2744 Single Logout and the
  // attribute query compared the value alone, so an emailAddress NameID and
  // a persistent one of the same spelling were the same principal. It
  // worked because the value nearly always tells sessions apart and a
  // SessionIndex pins the session; it was still the wrong question.
  //
  // A request with NO Format, or `unspecified`, matches whatever was given:
  // section 8.3.1 leaves `unspecified` to the parties, and an absent Format
  // is `unspecified` (section 2.2.2). The Format given is the one recorded
  // with the session, or for a session from before that was recorded the
  // service provider's configured format, as `logoutTargetsFor()` reads it.
  private gaveNameId(session, spEntityId, nameId, nameIdFormat): boolean {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.gaveNameId().");
    const there = ((session && session.saml2ServiceProviders) ||
                   {})[spEntityId];
    if (!there) {
      log.debug("Leaving Saml2Sso.gaveNameId(). Not signed in there.");
      return false;
    }
    const given = there.nameId !== undefined ? there.nameId
      : ((session.user && session.user.username) || '');
    if (given !== nameId) {
      log.debug("Leaving Saml2Sso.gaveNameId(). Another value.");
      return false;
    }
    const asked = String(nameIdFormat || '');
    if (!asked || asked === NAMEID_UNSPECIFIED) {
      log.debug("Leaving Saml2Sso.gaveNameId(). Any format.");
      return true;
    }
    const givenFormat = String(there.nameIdFormat ||
                               this.settingFor(spEntityId,
                                               'saml2.nameIdFormat') || '');
    const same = asked === givenFormat;
    log.debug("Leaving Saml2Sso.gaveNameId(). " +
              (same ? 'The same.' : 'Another format.'));
    return same;
  }

  private sessionNamedBy(spEntityId, sessionIndex, nameId,
                         nameIdFormat): any {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.sessionNamedBy().");
    const named = this.deps.authn.sessionById(sessionIndex);
    if (!named) {
      log.debug("Leaving Saml2Sso.sessionNamedBy(). No such session.");
      return {};
    }
    if (!this.gaveNameId(named, spEntityId, nameId, nameIdFormat)) {
      log.debug("Leaving Saml2Sso.sessionNamedBy(). Not this principal's.");
      return { mismatch: true };
    }
    log.debug("Leaving Saml2Sso.sessionNamedBy(). Found.");
    return { session: named };
  }

  // ---------------------------------------------------------------------------
  // THE LOGOUT REQUESTS ONE SESSION IS OWED, as data rather than as HTML.
  //
  // `session.saml2ServiceProviders` is written when a sign-in response goes
  // out. This turns it into the list Single Logout has to address, with the
  // LogoutRequest already built and encoded for the HTTP Redirect binding.
  //
  // It is a function of its own for ONE reason: the protocol-independent
  // `/logout` at the root of this service has to name exactly these, and a
  // second builder over there would be a second answer to what a LogoutRequest
  // for this session looks like — a message this service SIGNS, so two builders
  // would be two signed documents that could differ.
  //
  // A service provider with no logout return address is REPORTED with an empty
  // url rather than dropped, for the same reason the table below prints
  // "nowhere to send one": that is the interesting row.
  // ---------------------------------------------------------------------------
  /**
   * Lists the LogoutRequests one session is owed, each built and signed for the
   * HTTP-Redirect binding; read by `logout/logout.ts` as well.
   *
   * A service provider with no logout return address is reported with an empty
   * `url` rather than dropped.
   * @param session - the sign-on session
   * @returns one row per service provider: entityID, where the address came
   * from, the destination and the request's URL
   */
  logoutTargetsFor(session) {
    const { log } = this.deps.helpers;
    const self = this;
    log.debug("Entering Saml2Sso.logoutTargetsFor().");
    const signedInto = (session && session.saml2ServiceProviders) || {};
    const username = (session && session.user && session.user.username) || '';
    const out = Object.keys(signedInto).map(function (name) {
      const back = self.logoutReturnAddressFor(name);
      const idpEntityId = signedInto[name].idpEntityId ||
                          self.idpEntityId();
      // The NameID that service provider was GIVEN (#192), where the
      // session recorded one; the username in the configured format for a
      // session from before that was recorded.
      const given = signedInto[name] || {};
      let request;
      try {
        request = self.buildLogoutRequest(idpEntityId, back.url,
          given.nameId !== undefined ? given.nameId : username,
          String(given.nameIdFormat ||
                 self.settingFor(name, 'saml2.nameIdFormat')),
          (session && session.id) || '', name);
      } catch (e) {
        log.debug("Caught in Saml2Sso.logoutTargetsFor(): " +
                  ((e && e.message) || e));
        return self.unsignedLogoutTarget(name, back, e);
      }
      // THROUGH redirectUrlFor() (#192), so it is signed on the query
      // string as the binding requires, rather than carrying only the
      // enveloped signature the Redirect binding removes.
      return {
        entityId: name,
        from: back.from,
        destination: back.url,
        url: back.url
          ? self.redirectUrlFor(back.url, 'SAMLRequest', request, '', name)
          : ''
      };
    });
    log.debug("Leaving Saml2Sso.logoutTargetsFor(). " + out.length +
              " service " +
        "provider(s).");
    return out;
  }

  // A service provider whose LogoutRequest could not be signed (#1865): the
  // row is kept, so the page and `/logout` still name it, with NO link — an
  // unsigned LogoutRequest is not offered in its place. `notSigned` carries
  // the code it was logged and audited under. Any other error is rethrown.
  private unsignedLogoutTarget(name, back, e): any {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.unsignedLogoutTarget().");
    const failure = SigningFailure.of(e);
    if (!failure) {
      log.debug("Leaving Saml2Sso.unsignedLogoutTarget(). Rethrown.");
      throw e;
    }
    log.debug("Leaving Saml2Sso.unsignedLogoutTarget(). " +
              failure.errorCode);
    return { entityId: name, from: back.from, destination: back.url,
             url: '', notSigned: failure.errorCode };
  }

  /**
   * Where each service provider one session signed into would be sent a
   * LogoutRequest, with nothing built or signed (#1955 P8 follow-up): what
   * `logout/logout.ts` lists before anything is ended, which never needed
   * the signed request `logoutTargetsFor()` builds.
   *
   * @param session - the sign-on session
   * @returns `{ entityId, from, destination }` per service provider, in
   * `logoutTargetsFor()`'s order
   */
  logoutAddressesFor(session) {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.logoutAddressesFor().");
    const signedInto = (session && session.saml2ServiceProviders) || {};
    const out = Object.keys(signedInto).map((name) => {
      const back = this.logoutReturnAddressFor(name);
      return { entityId: name, from: back.from, destination: back.url };
    });
    log.debug("Leaving Saml2Sso.logoutAddressesFor(). " + out.length + ".");
    return out;
  }

  /**
   * `logoutTargetsFor()`, with each LogoutRequest and its query string signed
   * off the event loop for a realm key in the HSM (#1955 P8 follow-up): the
   * same rows in the same order. Every service caller awaits this one; the
   * synchronous one stays for the tests that read it in place.
   *
   * @param session - the sign-on session
   * @returns a promise of `logoutTargetsFor()`'s rows
   */
  async logoutTargetsForAsync(session) {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.logoutTargetsForAsync().");
    const signedInto = (session && session.saml2ServiceProviders) || {};
    const username = (session && session.user && session.user.username) || '';
    const names = Object.keys(signedInto);
    const out = [];
    // One at a time, in the synchronous door's order: each row's ids and
    // instants are minted as they were.
    for (let i = 0; i < names.length; i++) {
      const name = names[i];
      const back = this.logoutReturnAddressFor(name);
      const idpEntityId = signedInto[name].idpEntityId ||
                          this.idpEntityId();
      const given = signedInto[name] || {};
      let request;
      try {
        request = await this.buildLogoutRequestAsync(idpEntityId,
          back.url, given.nameId !== undefined ? given.nameId : username,
          String(given.nameIdFormat ||
                 this.settingFor(name, 'saml2.nameIdFormat')),
          (session && session.id) || '', name);
      } catch (e) {
        log.debug("Caught in Saml2Sso.logoutTargetsForAsync(): " +
                  ((e && e.message) || e));
        out.push(this.unsignedLogoutTarget(name, back, e));
        continue;
      }
      out.push({
        entityId: name,
        from: back.from,
        destination: back.url,
        url: back.url
          ? await this.redirectUrlForAsync(back.url, 'SAMLRequest', request,
                                           '', name)
          : ''
      });
    }
    log.debug("Leaving Saml2Sso.logoutTargetsForAsync(). " + out.length +
              " service provider(s).");
    return out;
  }

  // Identity-provider-initiated logout. The session ends and every service
  // provider it signed into is NAMED, with a LogoutRequest built for each.
  //
  // It is a page of links and not an automatic fan-out, and that is the same
  // decision wsfed.ts makes about its cleanup pings for a different reason: a
  // WS-Federation cleanup is an idempotent GET that works as a one-pixel image,
  // and a SAML LogoutRequest is a signed message that most service providers
  // expect over POST and that they ANSWER. Firing those into hidden frames
  // would produce a page that claims a federation-wide logout it cannot
  // observe. Naming them, with the message ready to send, is what this service
  // can honestly do.
  private async identityProviderInitiatedLogout(req, res, base, params) {
    const { endSession } = this.deps.authn;
    const { log, xmlEscape } = this.deps.helpers;
    log.debug("Entering Saml2Sso.identityProviderInitiatedLogout().");
    const session = endSession(req, res);
    // Signed off the event loop for a realm key in the HSM (#1955 P8
    // follow-up).
    const targets = await this.logoutTargetsForAsync(session);
    const names = targets.map(function (one) { return one.entityId; });
    const username = (session && session.user && session.user.username) || '';
    // In the person's language (#539). No language chooser: the GET that
    // drew it ENDED the session, and drawing it again would say there was
    // none — a different page.
    const t = PageLocale.forPage({ username: username });
    const rows = targets.map(function (target) {
      return '<tr><td><code>' + xmlEscape(target.entityId) + '</code></td>' +
        '<td>' + (target.url
          ? '<a href="' + xmlEscape(target.url) + '">' +
            t.html('handoff.saml2.idpLogout.send') + '</a><br><span ' +
            'class="sub">' + xmlEscape(target.from) + '</span>'
          : '<span class="fail">' + t.html(target.notSigned
              ? 'handoff.saml2.idpLogout.notSigned'
              : 'handoff.saml2.idpLogout.nowhere') +
            '</span>') + '</td></tr>';
    }).join('');
    const inner = '<h1>' + t.html('handoff.common.signedOut') + '</h1>' +
      '<p class="sub">' + t.html('handoff.saml2.idpLogout.sub') + '</p>' +
      '<div class="ok">' + (session
        ? t.html('handoff.saml2.sessionEnded', { username: username })
        : t.html('handoff.common.noSession')) +
      '</div>' +
      (names.length
        ? '<h2>' + t.html('handoff.saml2.idpLogout.count',
                          { n: names.length }) +
          '</h2><table><thead><tr><th>' +
          t.html('handoff.saml2.idpLogout.spHeader') +
          '</th><th>LogoutRequest</th></tr></thead><tbody>' + rows +
          '</tbody></table><p ' +
          'class="sub">' + t.html('handoff.saml2.idpLogout.linksNote') +
          '</p>'
        : '<p>' + t.html('handoff.saml2.idpLogout.none') + '</p>') +
      (params.RelayState ? '<div class="meta"><div>' +
        t.html('handoff.common.relayState',
               { relayState: String(params.RelayState) }) +
        '</div></div>' : '');
    this.sendPage(res, HttpStatus.OK, t.text('handoff.saml2.signedOut.title'),
                                             inner,
                  t);
    log.debug("Leaving Saml2Sso.identityProviderInitiatedLogout(). " +
              names.length + " " +
        "named.");
  }

  // ---------------------------------------------------------------------------
  // THE METADATA (saml-metadata-2.0-os).
  //
  // SIGNED, with ds:Signature FIRST inside EntityDescriptor — the metadata
  // schema puts it at the head of the sequence, where a protocol message puts
  // it after Issuer and a SAML 1.1 assertion puts it last. Four documents in
  // this service, three positions, all schema-mandated; see wsfed.ts's
  // federation metadata, which is the same argument for the same reason.
  //
  // It answers for ANY {sp}. See decision 1 — the ask is what registers it.
  //
  // AND IT DESCRIBES THE REALM'S ONE ENTITY (#523, #524): its
  // IDPSSODescriptor and AttributeAuthorityDescriptor name SAML 2.0, SAML 1.1
  // and Shibboleth's protocol together with each profile's endpoints, and
  // `/saml11/metadata[/{rp}]` serves the same document. The WS-Federation
  // paths serve the same document with that profile's
  // `fed:SecurityTokenServiceType` RoleDescriptor added (`withWsFederation`,
  // below says why only there).
  // ---------------------------------------------------------------------------
  /**
   * Builds this identity provider's metadata for a service provider — both
   * SAML versions, one entity (#523) — signed with the signature first inside
   * the EntityDescriptor.
   *
   * @param base - the realm's base URL
   * @param spEntityId - the service provider's entityID
   * @param withWsFederation - #524: true for the WS-Federation view, which
   * also carries that profile's RoleDescriptor
   * @returns the metadata document, signed; a signing failure is thrown
   * (`SigningFailure`, #1865)
   */
  metadataFor(base, spEntityId, withWsFederation?) {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.metadataFor(). sp=" +
              (spEntityId || '(unscoped)'));
    const draft = this.metadataDraft(base, spEntityId, withWsFederation);
    try {
      const signed = this.signDocument(draft.xml, 'EntityDescriptor',
                                       draft.id, 'prepend');
      log.debug("Leaving Saml2Sso.metadataFor(). Signed.");
      return draft.signedAs(signed);
    } catch (e) {
      log.debug("Caught in Saml2Sso.metadataFor(): " +
                ((e && e.message) || e));
      log.debug("Leaving Saml2Sso.metadataFor(). Not signed, so not served.");
      return draft.failed(e);
    }
  }

  /**
   * `metadataFor()`, signed off the event loop for a realm key in the HSM
   * (#1955 P8 follow-up): the same document. Every service caller awaits
   * this one; the synchronous one stays for the tests that read it in place.
   *
   * @param base - as `metadataFor()`'s
   * @param spEntityId - as `metadataFor()`'s
   * @param withWsFederation - as `metadataFor()`'s
   * @returns a promise of the metadata document
   */
  async metadataForAsync(base, spEntityId, withWsFederation?) {
    const { log } = this.deps.helpers;
    log.debug("Entering Saml2Sso.metadataForAsync(). sp=" +
              (spEntityId || '(unscoped)'));
    const draft = this.metadataDraft(base, spEntityId, withWsFederation);
    let signed;
    try {
      signed = await this.signDocumentAsync(draft.xml, 'EntityDescriptor',
                                            draft.id, 'prepend');
    } catch (e) {
      log.debug("Caught in Saml2Sso.metadataForAsync(): " +
                ((e && e.message) || e));
      log.debug("Leaving Saml2Sso.metadataForAsync(). Not signed, so not " +
                "served.");
      return draft.failed(e);
    }
    log.debug("Leaving Saml2Sso.metadataForAsync(). Signed.");
    return draft.signedAs(signed);
  }

  // The metadata document up to its signature, and its two endings.
  private metadataDraft(base, spEntityId, withWsFederation?) {
    const { documentSettings, listenerKeys,
            requestSignature } = this.deps;
    const { genId, log, logArtifact, xmlEscape } = this.deps.helpers;
    log.debug("Entering Saml2Sso.metadataDraft().");
    const id = genId();
    // At the base the document is built for — the request's in every route,
    // and the one a caller hands in otherwise — so the entityID and the
    // endpoints beside it cannot be read at two different bases (#524).
    const idpEntityId = IssuerNames.issuer(base);
    const where = this.endpointsFor(base, spEntityId);
    // ONE ENTITY, ONE DOCUMENT (#523). The SAML 1.1 profile names itself by
    // the same issuer, so its roles are this document's too: its fragments
    // join each descriptor (`saml11_sso.ts`'s `metadataParts()` argues the
    // shape), scoped to the same application's endpoints — the two profiles
    // share one slug. Lazily: that module is loaded after this one.
    const v11 = require('./saml11_sso').metadataParts(base, spEntityId);
    // And WS-Federation's role (#524), in the WS-FEDERATION VIEW only. The
    // same entity, so it belongs in the same EntityDescriptor — but its
    // `xsi:type="fed:SecurityTokenServiceType"` resolves only with the
    // WS-Federation schema, and a SAML-only consumer that validates strictly
    // has none: SimpleSAMLphp's validator refuses the whole document over it
    // (an abstract RoleDescriptor whose type does not resolve). So the SAML
    // paths serve the SAML roles and the WS-Federation paths serve those AND
    // its role, rcbj's "two views, one entity": one entityID, one signer,
    // consistent, the WS-Federation view a superset. Lazily, for the same
    // reason as above; it has no per-provider form.
    const wsfedRole = withWsFederation
      ? require('../ws-federation/wsfed').roleDescriptor(base) : '';
    const nameIdFormats = NAMEID_FORMATS.concat(
      v11.nameIdFormats.filter(function (one: string): boolean {
        return NAMEID_FORMATS.indexOf(one) < 0;
      }));
    // THE BACK CHANNEL'S TLS CERTIFICATE (#248), last among each role's
    // KeyDescriptors: the ArtifactResolutionService is the IdP role's and
    // the AttributeService the attribute authority's, and a service provider
    // authenticating the SOAP peer from metadata looks in the role whose
    // endpoint it is calling. saml/listener_keys.ts argues `use="signing"`.
    const backChannelKeys = listenerKeys.keyDescriptors();
    const keyDescriptor = function (use) {
      log.debug("Entering keyDescriptor().");
      log.debug("Leaving keyDescriptor().");
      // SIGNING: one KeyDescriptor per live generation of the XML key (#42)
      // — the `next` key published ahead of its promotion, and a retired key
      // still verifying. ENCRYPTION: the current key alone, so new encryption
      // goes to it while something encrypted to a retired one still opens.
      if (use === 'signing') {
        return helpers.ownXmlSigningCertificates().map(function (one: any) {
          // The certificate, its chain and the service Root (#1064):
          // helpers.x509DataXml(), the one writer of an X509Data here.
          return '<md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="' +
            NS_DS + '">' + helpers.x509DataXml(one.certPem, one.chainPem) +
            '</ds:KeyInfo></md:KeyDescriptor>';
        }).join('');
      }
      // ENCRYPTION: the realm's XML key — or, where an xml key is PINNED
      // (#263), that key: beside the generated one during its lead, alone
      // once it signs (helpers.ownXmlEncryptionCertificates()).
      return helpers.ownXmlEncryptionCertificates().map(function (one: any) {
        return '<md:KeyDescriptor use="' + use + '"><ds:KeyInfo xmlns:ds="' +
          NS_DS + '">' + helpers.x509DataXml(one.certPem, one.chainPem) +
          '</ds:KeyInfo></md:KeyDescriptor>';
      }).join('');
    };

    const service = function (element, binding, location, extra?) {
      log.debug("Entering service().");
      log.debug("Leaving service().");
      return '<md:' + element + ' Binding="' + binding + '" Location="' +
             xmlEscape(location) + '"' +
        (extra || '') + '/>';
    };
    // THE OTHER LISTENERS SAML 2.0 IS ON (#472, rcbj's D4: "advertise
    // services on multiple listeners"). An endpoint element is a list in the
    // metadata schema, so the same binding may be offered at a second
    // Location; the advertised listener's comes first, which is the one a
    // service provider picking the first of a binding takes. Single sign-on
    // and single logout only: the artifact resolution service is indexed,
    // and one is what a service provider resolves at.
    const elsewhere = listenerMap.alternatives('saml2')
      .filter(function (one: any): boolean {
        return !!one.base;
      }).map(function (one: any): string {
        return one.base + realms.currentPrefix();
      });
    const alsoAt = function (element, location): string {
      log.debug("Entering alsoAt(). " + element);
      const at = String(location || '');
      const out = elsewhere.map(function (to: string): string {
        const moved = at.indexOf(base) === 0 ? to + at.slice(base.length)
                                             : at;
        return service(element, BINDING_REDIRECT, moved) +
               service(element, BINDING_POST, moved) +
               service(element, BINDING_SIMPLESIGN, moved);
      }).join('');
      log.debug("Leaving alsoAt().");
      return out;
    };
    // EVERY DESCRIPTOR IS WRITTEN IN THE MODEL'S ORDER (#1579):
    // `models/saml/saml2.tsp`'s md.EntityDescriptor, md.IDPSSODescriptor and
    // md.AttributeAuthorityDescriptor state saml-metadata-2.0-os's sequence,
    // and `SamlModel.children()` joins the parts below in it.
    const nameIdFormatEls = nameIdFormats.map(function (format) {
      return '<md:NameIDFormat>' + format + '</md:NameIDFormat>';
    }).join('');
    const idpDescriptor =
        '<md:IDPSSODescriptor' +
          SamlModel.attributes('md.IDPSSODescriptor', {
            // WantAuthnRequestsSigned FOLLOWS WHAT IS ENFORCED (#37). It was
            // the literal "false" while nothing verified a request
            // signature, and that was the honest value then. Now it is true
            // exactly when an unsigned request would be refused:
            // saml2.requireSignedAuthnRequests (on in product by default),
            // or — in a document minted for one service provider — that
            // service provider's own metadata saying
            // AuthnRequestsSigned="true".
            wantAuthnRequestsSigned:
              requestSignature.wantsSignedRequests(
                spEntityId ? this.fieldsOf(spEntityId) : {}) ? 'true'
                                                            : 'false',
            protocolSupportEnumeration:
              [NS_SAMLP].concat(v11.ssoProtocols).join(' ') }) + '>' +
          SamlModel.children('md.IDPSSODescriptor', {
            // AN ENCRYPTION KEY after the signing ones, published since
            // 2026-08-27, and it is the SAME certificate as the signing one
            // because this service has one key. A real deployment separates
            // them; a mock that minted a second key pair per start to look
            // tidy would give a reader two certificates to keep straight
            // for no behaviour. What matters is that the descriptor is HERE
            // at all: without it a service provider has nowhere to learn the
            // key it must encrypt an <saml:EncryptedID> to, and the inbound
            // half of this feature would be unreachable.
            //
            // IT CHANGES ON EVERY START, like everything else this key
            // signs, so a service provider that cached this document
            // encrypts to a key that no longer exists — which
            // decryptElement() names as the usual cause when an unwrap
            // fails. Then the back channel's TLS keys (#248).
            keyDescriptor: keyDescriptor('signing') +
              keyDescriptor('encryption') + backChannelKeys,
            // Index 0, the default, is SAML 2.0's — the EndpointIndex every
            // artifact `mintArtifact()` makes carries; SAML 1.1's is index 1
            // on its own SOAP binding (#523).
            artifactResolutionService:
              service('ArtifactResolutionService', BINDING_SOAP, where.ars,
                      ' index="0" isDefault="true"') +
              v11.artifactResolution,
            singleLogoutService:
              service('SingleLogoutService', BINDING_REDIRECT, where.slo) +
              service('SingleLogoutService', BINDING_POST, where.slo) +
              service('SingleLogoutService', BINDING_SIMPLESIGN, where.slo) +
              alsoAt('SingleLogoutService', where.slo),
            nameIdFormat: nameIdFormatEls,
            // NO HTTP-Artifact SingleSignOnService (#191). A
            // SingleSignOnService names a binding an AuthnRequest may ARRIVE
            // on, and HTTP-Artifact as a request binding means an artifact
            // this service would resolve at the service provider's own
            // ArtifactResolutionService — which it does not do (the model's
            // `request` bindings). The ARTIFACT PROFILE everybody means is a
            // request over Redirect or POST carrying
            // ProtocolBinding=HTTP-Artifact, and that needs no endpoint
            // here. It was advertised anyway until #191, so a service
            // provider building a binding menu from this document offered
            // the artifact choice — and SimpleSAMLphp, which reads it
            // literally, sent its AuthnRequest AS an artifact nothing
            // resolved.
            singleSignOnService:
              service('SingleSignOnService', BINDING_REDIRECT, where.sso) +
              service('SingleSignOnService', BINDING_POST, where.sso) +
              service('SingleSignOnService', BINDING_SIMPLESIGN, where.sso) +
              alsoAt('SingleSignOnService', where.sso) +
              v11.singleSignOn }) +
        '</md:IDPSSODescriptor>';
    // THE ATTRIBUTE AUTHORITY (#189): its own role, after the IdP's, as
    // saml-metadata-2.0-os section 2.4.7 has it — a service provider looks
    // for an AttributeService here and nowhere else. The signing keys are
    // the same generations; the NameID formats the ones it can be asked
    // about (whatever a sign-in here gave).
    const aaDescriptor =
        '<md:AttributeAuthorityDescriptor' +
          SamlModel.attributes('md.AttributeAuthorityDescriptor', {
            protocolSupportEnumeration:
              [NS_SAMLP].concat(v11.aaProtocols).join(' ') }) + '>' +
          SamlModel.children('md.AttributeAuthorityDescriptor', {
            keyDescriptor: keyDescriptor('signing') + backChannelKeys,
            attributeService:
              service('AttributeService', BINDING_SOAP, where.aa) +
              v11.attributeService,
            nameIdFormat: nameIdFormatEls }) +
        '</md:AttributeAuthorityDescriptor>';
    const xml =
      '<?xml version="1.0" encoding="UTF-8"?>' +
      '<md:EntityDescriptor xmlns:md="' + NS_MD + '"' +
        SamlModel.attributes('md.EntityDescriptor', {
          id: id, entityId: idpEntityId }) + '>' +
        SamlModel.children('md.EntityDescriptor', {
          // WHERE EVERY SIGNER GENERATION IS DESCRIBED (#42, D8), in an
          // md:Extensions of this document's own namespace, which SAML
          // metadata section 2.3.1 lets any consumer ignore. After the
          // prepended ds:Signature and before the role, as the schema
          // orders.
          extensions: '<md:Extensions><cm:CryptoMetadataLocation ' +
            'xmlns:cm="urn:iya:sts:crypto-metadata:1">' +
            xmlEscape(helpers.rebaseTo(base, 'pki') +
                      '/crypto/metadata.xml') +
            '</cm:CryptoMetadataLocation>' +
            // IN EVERY VIEW (#1368, rcbj): the WS-Federation paths serve
            // this same md:EntityDescriptor, and no specification keeps the
            // elements out of its md:Extensions. They describe the entity,
            // not a protocol.
            this.algorithmSupport() +
            '</md:Extensions>',
          // The role descriptors are a choice the schema lets come in any
          // order; WS-Federation's first, where a WS-Federation relying
          // party looks for it.
          roleDescriptor: wsfedRole,
          idpSsoDescriptor: idpDescriptor,
          attributeAuthorityDescriptor: aaDescriptor,
          // `saml.organizationName` and its two siblings since 2026-09-12 —
          // the literal "iya-sts" / "Mock security token service" until
          // then — and omitted entirely when the name is emptied. See
          // document_settings.ts.
          organization: documentSettings.organizationElement(base) }) +
      '</md:EntityDescriptor>';
    logArtifact('SAML IdP metadata', 'before signing', xml);
    log.debug("Leaving Saml2Sso.metadataDraft().");
    return {
      xml: xml, id: id,
      signedAs: function (signed) {
        log.debug("Entering Saml2Sso.metadataDraft.signedAs().");
        logArtifact('SAML IdP metadata', 'after signing', signed);
        log.debug("Leaving Saml2Sso.metadataDraft.signedAs().");
        return SamlModel.hold('md.EntityDescriptor', signed,
                              'SAML identity provider metadata');
      },
      failed: function (e): never {
        log.debug("Entering Saml2Sso.metadataDraft.failed().");
        // THROWN, NOT SERVED UNSIGNED (#1865): an unsigned document in place
        // of the signed one this realm publishes is one nothing vouches for,
        // and a consumer not configured to require the signature takes it.
        // Each metadata route answers 500 under STS-SAML-0014 instead.
        const failure = SigningFailure.refuse('STS-SAML-0014',
          'SAML identity provider metadata', e,
          { protocol: 'SAML 2.0', target: spEntityId || '' });
        log.debug("Leaving Saml2Sso.metadataDraft.failed(). Not served.");
        throw failure;
      }
    };
  }

  private async serveMetadata(req, res) {
    const { baseUrlOf, log } = this.deps.helpers;
    log.debug("Entering the SAML 2.0 metadata endpoint.");
    const base = baseUrlOf(req);
    const scoped = this.entityIdFromSegment(req.params.sp);
    if (this.refusedUnregistered(res, scoped, METADATA_PATH + '/{sp}')) {
      log.debug("Leaving the SAML 2.0 metadata endpoint. Not registered.");
      return;
    }
    if (scoped.entityId) {
      // THE ASK IS WHAT REGISTERS IT. `counts: false` because fetching a
      // metadata document is not an authentication and is not even a request
      // from that service provider — it is somebody configuring one.
      this.recordServiceProvider({
             identifier: scoped.entityId,
             kind: 'saml2-service-provider',
             protocol: 'SAML 2.0',
             counts: false,
             note: scoped.known
               ? 'its identity provider metadata was fetched'
               : 'first seen when its identity provider metadata was asked for',
             fields: { samlEntityId: scoped.entityId }
      });
    }
    // no-store like every other document here that carries the signing key: the
    // key is regenerated on every start, so a cached copy describes a key that
    // is gone and the failure looks like a broken signature rather than a stale
    // document.
    // Signed off the event loop for a realm key in the HSM (#1955 P8
    // follow-up).
    const document = await this.metadataForAsync(base, scoped.entityId);
    res.status(HttpStatus.OK)
       .type('application/samlmetadata+xml')
       .set('Cache-Control', 'no-store')
       .send(document);
    log.debug("Leaving the SAML 2.0 metadata endpoint. sp=" +
              (scoped.entityId || '(unscoped)'));
  }

  // ---------------------------------------------------------------------------
  // THE PAGES A PERSON REACHES BY CLICKING.
  // ---------------------------------------------------------------------------
  private describeSsoPage(base, scoped) {
    const { mode, requestSignature } = this.deps;
    const { log, xmlEscape } = this.deps.helpers;
    log.debug("Entering Saml2Sso.describeSsoPage().");
    const where = this.endpointsFor(base, scoped.entityId);
    log.debug("Leaving Saml2Sso.describeSsoPage().");
    return '<h1>SAML 2.0 — Single Sign-On service</h1>' +
      '<p class="sub">Identity provider <code>' +
      xmlEscape(this.idpEntityId()) +
      '</code> at <code>' + xmlEscape(where.sso) + '</code></p><p>This ' +
      'endpoint takes a <code>SAMLRequest</code> carrying a ' +
      '<code>&lt;samlp:AuthnRequest&gt;</code>, on the HTTP Redirect binding ' +
      '(a GET) or the HTTP POST binding (a form POST), and answers with a ' +
      '<code>&lt;samlp:Response&gt;</code> on whichever binding the ' +
      'request\'s <code>ProtocolBinding</code> asked for. ' +
      (mode.verifiesCredentials()
        ? 'This realm is in PRODUCT mode, so the person signs in with the ' +
          'password on their directory entry, and a second factor where ' +
          'the realm\'s authentication policy asks for one.'
        : 'This realm is in development mode, so it checks no password: ' +
          'the username typed at the sign-in screen becomes the subject of ' +
          'the assertion.') +
      '</p><h2>Try it</h2><ul>' +
      '<li><a href="' + xmlEscape(where.metadata) +
      '">' +
        xmlEscape(where.metadata) +
      '</a> ' +
      '— the signed identity provider metadata, which is what a service ' +
      'provider should be configured from.</li></ul><h2>What it ' +
      'reads</h2><table><thead><tr><th>Where</th><th>What this service does ' +
      'with it</th></tr></thead><tbody>' +
      [['SAMLRequest', 'Required. DEFLATE + base64 on the Redirect binding, ' +
                       'plain base64 on POST — and either is accepted on ' +
                       'either, because a service provider that compresses a ' +
                       'POST message is out of profile and common.'],
       ['RelayState', 'Echoed back byte for byte and never interpreted. It ' +
                      'is the service provider\'s own state, and an identity ' +
                      'provider that decoded and re-encoded it produces the ' +
                      'same symptom as a lost session.'],
       ['SigAlg, Signature', 'The Redirect binding\'s detached signature ' +
                             '(section 3.4.4.1) — or, on POST, the enveloped ' +
                             'ds:Signature. VERIFIED against the service ' +
                             'provider\'s REGISTERED signing certificates ' +
                             '(from its consumed metadata or the console), ' +
                             'never the one in the request, and refused when ' +
                             'it does not verify. An unsigned request is ' +
                             (requestSignature.wantsSignedRequests({})
                               ? 'REFUSED in this realm ' +
                                 '(saml2.requireSignedAuthnRequests).'
                               : 'accepted in this realm unless the service ' +
                                 'provider\'s metadata says ' +
                                 'AuthnRequestsSigned.')],
       ['ProtocolBinding', 'Which binding the RESPONSE comes back on: ' +
                           'HTTP-POST (the default), HTTP-Redirect or ' +
                           'HTTP-Artifact. Anything else is refused by name.'],
       ['AssertionConsumerServiceURL', mode.acceptsUnregisteredAddresses()
         ? 'Where the response goes. In development mode — this realm\'s — ' +
           'it is not validated against any registration, like every other ' +
           'return URL here, UNLESS the service provider\'s metadata has ' +
           'been consumed, when it must be one of the endpoints that ' +
           'registered; with none the response goes to the registered ' +
           'default, and with no registered default the request is ' +
           'refused.'
         : 'Where the response goes. This realm is in PRODUCT mode, so it ' +
           'must be one of the samlAssertionConsumerService values ' +
           'registered on the service provider\'s entry, compared exactly; ' +
           'with none, the registered one is used; and there is no ' +
           'fallback.'],
       ['NameIDPolicy/@Format', 'Answered with the format it asks for, ' +
                                'whatever it is — unless the service ' +
                                'provider\'s consumed metadata declares its ' +
                                'formats and this is not one, which is ' +
                                'InvalidNameIDPolicy. With none, the ' +
                                'saml2.nameIdFormat setting.'],
       ['AssertionConsumerServiceIndex', 'Chooses a registered endpoint from ' +
                                         'the service provider\'s consumed ' +
                                         'metadata, and its binding; an ' +
                                         'index nothing registered is ' +
                                         'refused.'],
       ['ForceAuthn', 'Shows the sign-in screen even when a session already ' +
                      'exists.'],
       ['IsPassive', 'Never shows it: with no usable session the answer is a ' +
                     'Response carrying NoPassive, which is the status code ' +
                     'a service provider is least likely to have handled.'],
       ['RequestedAuthnContext', 'A class asking for more than one factor ' +
                                 'takes the opt-out away at the sign-in ' +
                                 'screen, as WS-Federation\'s wauth does ' +
                                 'with the same demand.'],
       ['Subject/NameID', 'Read as a hint to pre-fill the sign-in screen, ' +
                          'exactly as OIDC\'s login_hint is, and never as a ' +
                          'claim about who is at the browser.'],
       ['Destination', 'Where present, it must be the URL the request ' +
                       'arrived at, and a SIGNED request must carry one ' +
                       '(saml-core-2.0-os section 3.2.1, ' +
                       'saml-bindings-2.0-os sections 3.4.5.2 and ' +
                       '3.5.5.2); otherwise the request ' +
                       'is refused.'],
       ['IssueInstant', 'Required, and refused when it is more than a ' +
                        'minute in the future or older than ' +
                        'saml2.requestTtlMin — ' +
                        Math.round(this.requestWindowMs() / 60000) +
                        ' minute(s) in this realm — plus a minute of clock ' +
                        'disagreement.'],
       ['Version', 'Must be 2.0 (saml-core-2.0-os section 3.2.2.1); ' +
                   'anything else is refused.'],
       ['ID', 'Answered ONCE: the same issuer and ID arriving again inside ' +
              'the freshness window is refused as a replay, ' +
              'and so is every request while the store that records them ' +
              'cannot be asked.']
      ].map(function (r) {
        return '<tr><td><code>' + r[0] + '</code></td><td>' + r[1] +
               '</td></tr>';
      }).join('') + '</tbody></table><h2>Beside it</h2><ul><li><code>' +
      xmlEscape(where.unsolicited) + '?providerId=&lt;entityID&gt;</code> ' +
      '— identity-provider-initiated sign-in: an unsolicited Response ' +
      '(saml-profiles-2.0-os section 4.1.5) to the service provider it ' +
      'names. ' +
      // For THIS service provider when the page is scoped to one (#711),
      // and otherwise the realm default an entry may override.
      (this.settingFor(scoped.entityId || '', 'saml2.idpInitiatedSso')
        ? (scoped.entityId ? 'Answered for this service provider.'
                           : 'Answered in this realm unless a service ' +
                             'provider\'s entry turns it off.')
        : (scoped.entityId
          ? 'Turned OFF for this service provider (saml2.idpInitiatedSso).'
          : 'OFF in this realm (saml2.idpInitiatedSso) except for a ' +
            'service provider whose entry turns it on ' +
            '(saml2IdpInitiatedSso).')) +
      '</li><li><code>' + xmlEscape(where.aa) + '</code> — the attribute ' +
      'authority: a SOAP <code>&lt;samlp:AttributeQuery&gt;</code> (the ' +
      'Assertion Query and Request profile, section 6), answered for a ' +
      'service provider about a person it is signed in for.</li></ul>' +
      '<div class="meta"><div>Not implemented, and stated rather than left ' +
      'to be discovered: the ECP profile and its PAOS binding (refused by ' +
      'name), Name Identifier Management, and the Assertion Query and ' +
      'Request profile\'s AuthnQuery and AuthzDecisionQuery.</div></div>';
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
const slot = new InstanceSlot<Saml2Sso>(
  'saml/saml2_sso',
  () => new Saml2Sso(Saml2Sso.defaultDeps()),
  null,
  helpers.log);

// ROUTES ARE REGISTERED BY THE COMPOSITION ROOT (#50, R1): requiring this
// module no longer registers anything. `common/protocol_stack.ts` calls the
// exported `registerRoutes(app)` at the point in the route order where
// requiring this module used to register them.
// #46: an artifact is resolved once across the cluster — here by
// spendArtifact(), and in saml11_sso.ts by respond()'s claim. Provided from
// THIS file for both profiles because the capability row names it, and
// saml11_sso.ts requires this module, so the 1.1 half is always loaded with
// it in the protocol stack.
capabilities.provide('saml.artifacts-once');

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * SAML 2.0: the Web Browser SSO profile, all its bindings, and Single Logout,
 * with the functions the console and the global sign-out read.
 * @namespace
 */
export = {
  registerRoutes: slot.forward('registerRoutes'),
  Saml2Sso: Saml2Sso,
  /**
   * Installs the instance the composition root built and runs its
   * wire step; a second install is refused.
   */
  installInstance: (instance: Saml2Sso): void => slot.install(instance),
  /**
   * Says where the instance in use came from: `root`, `default` or
   * `none`.
   */
  instanceOrigin: (): string => slot.origin(),
  BINDING_REDIRECT: BINDING_REDIRECT,
  BINDING_POST: BINDING_POST,
  BINDING_SIMPLESIGN: BINDING_SIMPLESIGN,
  BINDING_ARTIFACT: BINDING_ARTIFACT,
  BINDING_SOAP: BINDING_SOAP,
  NAMEID_FORMATS: NAMEID_FORMATS,
  // Read by admin-ui/admin.ts, which draws the console page for this profile
  // and must not reimplement any of it — the same division /admin/groups keeps
  // with ldap_server.js.
  slugOf: slot.forward('slugOf'),
  idpEntityId: slot.forward('idpEntityId'),
  subjectNameAt: slot.forward('subjectNameAt'),
  endpointsFor: slot.forward('endpointsFor'),
  artifactCount: slot.forward('artifactCount'),
  pendingRequestCount: slot.forward('pendingRequestCount'),
  metadataFor: slot.forward('metadataFor'),
  metadataForAsync: slot.forward('metadataForAsync'),
  metadataSigningFailed: slot.forward('metadataSigningFailed'),
  // The LogoutRequests one session is owed. Read by ../logout/logout.ts so that
  // a global sign-out names exactly what Single Logout names — see the block
  // above logoutTargetsFor().
  logoutTargetsFor: slot.forward('logoutTargetsFor'),
  logoutTargetsForAsync: slot.forward('logoutTargetsForAsync'),
  logoutAddressesFor: slot.forward('logoutAddressesFor'),
  // A remote PEP's proxy, for a route forwarding a SAML Response (#1760).
  pepProxyResponseAsync: slot.forward('pepProxyResponseAsync'),
  pepProxyResponse: slot.forward('pepProxyResponse')
};
