// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: saml11_sso.ts
//
// ===========================================================================
// SAML 1.1 — the two browser profiles, and the SAML responder behind one of
// them.
//
// **THIS FILE FINISHES A REVERSAL `saml2_sso.ts` STARTED ON THE SAME DAY.**
// That module's header says it reverses a documented non-goal: "there is no
// SAML 2.0 Web SSO profile" was asserted in eight places and every one of them
// had to be qualified. This one is not a reversal of anything — nothing ever
// claimed there was no SAML 1.1 browser profile, because until 2026-08-24 there
// was no browser SAML at all and the 2.0 sentence covered the ground. What it
// does mean is that **`saml11.ts` is no longer a module only WS-Federation
// calls**, and the two places that said so (`../ws-federation/wsfed.ts`'s
// header, and this directory's `CLAUDE.md`) now have a second caller to name.
//
//   GET|POST /saml11/sso[/{rp}]        the INTER-SITE TRANSFER SERVICE. This is
//                                      SAML 1.1's name for what 2.0 calls the
//                                      Single Sign-On service, and the
//                                      difference is not only vocabulary — see
//                                      decision 1.
//   POST     /saml11/responder[/{rp}]  the SAML RESPONDER, over the SOAP binding
//                                      (saml-bindings-1.1 section 3.1). It
//                                      answers a <samlp:Request> carrying an
//                                      AssertionArtifact, an
//                                      AssertionIDReference, an AttributeQuery
//                                      or an AuthenticationQuery.
//   GET      /saml11/metadata[/{rp}]   the SIGNED identity provider metadata,
//                                      per relying party. SAML 1.1 has no
//                                      metadata specification of its own; see
//                                      decision 5.
//   GET      /saml11/autopost.js       the one script the Browser/POST profile
//                                      runs. The SIXTH scripted page in this
//                                      service, and the argument is made again
//                                      below rather than by analogy.
//   GET      /saml11                   what all of that is, for somebody who
//                                      clicked the link.
//
//   There is NO mock relying party (#592): `/saml11/rp` was deleted with the
//   other two, and the test peer (`tests/peer/`) plays the relying party a
//   test needs.
//
// ---------------------------------------------------------------------------
// SEVEN DECISIONS HERE ARE NOT OBVIOUS FROM THE SPECIFICATIONS, AND THE FIRST
// THREE ARE WHERE SAML 1.1 IS GENUINELY A DIFFERENT PROTOCOL RATHER THAN AN
// OLDER SPELLING OF THE SAME ONE. Reading `saml2_sso.ts`'s six decisions and
// assuming these are the same six is the specific mistake this list exists to
// prevent.
//
// 1. **THERE IS NO REQUEST MESSAGE, SO THERE IS NOTHING TO PARSE AND NOTHING TO
//    ANSWER.** SAML 1.1 has no `<AuthnRequest>`: the browser profiles are
//    IDENTITY-PROVIDER-INITIATED, and a flow starts when a browser arrives at
//    the inter-site transfer service carrying a `TARGET` — the URL at the
//    relying party it wants to end up at. Four consequences follow and every
//    one of them is a place where a reader who knows 2.0 will expect the
//    opposite:
//
//      * **The relying party does not identify itself.** There is no `Issuer`.
//        Who the assertion is FOR comes from the `{rp}` path segment, from
//        Shibboleth's `providerId` parameter, or — failing both — is INFERRED
//        FROM THE ORIGIN of the assertion consumer URL, which is a guess and is
//        made out loud. See relyingPartyFor().
//      * **Nothing asks for a NameIdentifier format, a binding or an
//        authentication context**, so `saml11.nameIdFormat` and
//        `saml11.defaultProfile` are answers rather than defaults a request
//        overrides — except that since #189 a relying party whose metadata
//        was consumed registered a profile WITH each assertion consumer
//        service, and the `shire` it sends picks it (`profileFor()`). There
//        is no request parameter for either: the non-spec `format` and
//        `profile` parameters that once chose them were removed for spec
//        compliance, because a `profile` that disagreed with the shire's
//        registered binding delivered over a profile that consumer does
//        not answer.
//      * **`ForceAuthn`, `IsPassive` and `RequestedAuthnContext` have no
//        spelling at all.** The 2.0 module implements all three. Here they are
//        absent from the protocol rather than unimplemented, which is why this
//        file has no `NoPassive` path — there is no way to ask for one.
//        The non-spec `authnContextClassRef` parameter (#736) is this
//        service's own device, marked as such: when it names an EAP class URI,
//        the sign-in is held to that class. When it is absent, the
//        AuthenticationMethod is unchanged.
//      * **A failure cannot be reported to the relying party.** With no request
//        there is no `InResponseTo`, and — the part that actually decides it —
//        an unsolicited `<samlp:Response>` carrying a failure status is not
//        something the Browser/POST profile defines. So an error here is a
//        PAGE, exactly as WS-Federation's is and unlike SAML 2.0's. samlError()
//        says so on the page rather than leaving it to be inferred.
//
//    Shibboleth 1.x bolted a request onto this and it is the one every real
//    SAML 1.1 service provider sends: a redirect to the identity provider with
//    `shire`, `target`, `providerId` and `time`, identified by the profile URI
//    `urn:mace:shibboleth:1.0:profiles:AuthnRequest`. **It is supported, it is
//    not a standard, and it is advertised in the metadata** — a SAML 1.1 relying
//    party that could not tell this service where to send the assertion would be
//    a mock nobody could point at anything.
//
// 2. **THE CONFIRMATION METHOD IS THE PROFILE, AND GETTING IT WRONG IS
//    INVISIBLE.** saml-profile-1.1 section 4.1.1.4 requires
//    `urn:oasis:names:tc:SAML:1.0:cm:artifact` for Browser/Artifact and section
//    4.2.1.4 requires `...:cm:bearer` for Browser/POST. They are not
//    interchangeable and they are not decoration: the confirmation method is
//    the assertion's own statement of HOW it reached the relying party, so an
//    artifact-profile assertion confirmed as `bearer` claims to have travelled
//    through the browser when it did not. A relying party that checks refuses
//    it; one that does not check works perfectly with either, which is why this
//    is worth a decision rather than a line of code. `saml11.ts` exports both
//    constants so this file cannot spell either differently.
//
// 3. **AN ARTIFACT STANDS FOR AN ASSERTION HERE, WHERE A SAML 2.0 ARTIFACT
//    STANDS FOR A MESSAGE.** In 2.0 the artifact is resolved into an
//    `<ArtifactResponse>` wrapping the whole `<Response>` that would otherwise
//    have been POSTed. In 1.1 the artifact references the ASSERTION, and the
//    `<samlp:Response>` around it is built AT RESOLUTION TIME — which is what
//    lets it carry `InResponseTo` naming the SOAP request's `RequestID`, and
//    `Recipient` naming whoever asked. Storing a pre-built Response and handing
//    it back, which is what porting the 2.0 code would do, produces a Response
//    whose InResponseTo is empty and whose Recipient names the browser's
//    destination rather than the SOAP caller. Both are things a strict relying
//    party checks, and neither shows up in a happy path.
//
//    The one-shot rule is the same as 2.0's and for the same reason
//    (saml-bindings-1.1 section 3.2.3): resolving an artifact DESTROYS it, and
//    a second attempt is refused with a status naming the reason rather than
//    answered with the assertion again.
//
// 4. **THE RESPONDER ANSWERS FOUR REQUEST TYPES, NOT ONE, AND THAT IS A REAL
//    DIFFERENCE FROM THE 2.0 MODULE RATHER THAN SCOPE CREEP.** `saml2_sso.ts`
//    has a SOAP endpoint that resolves artifacts and refuses everything else,
//    and its `CLAUDE.md` lists the Assertion Query and Request profile as not
//    implemented. Here the SOAP responder has to exist for the artifact profile
//    to work at all, and once it exists an `<AttributeQuery>` is the same
//    assertion builder behind the same envelope. So all four of SAML 1.1's
//    request types are answered: AssertionArtifact, AssertionIDReference,
//    AttributeQuery and AuthenticationQuery — the two QUERIES to anybody in
//    development mode, and in product only under #189's release policy: a
//    registered, authenticated relying party asking about a subject it holds
//    a live session for (`queryReleasePolicy()`, see answerQuery()).
//    **The attribute authority is the
//    half of SAML 1.1 that Shibboleth deployments actually leaned on**, and a
//    mock that spoke the browser profile without it would be missing the part a
//    Shibboleth service provider exercises on every sign-in.
//
// 5. **THE METADATA IS A SAML 2.0 DOCUMENT DESCRIBING A SAML 1.1 IDENTITY
//    PROVIDER, AND THAT IS CORRECT RATHER THAN A COMPROMISE.** SAML 1.1 has no
//    metadata specification — there was a `.well-known` file convention and
//    Shibboleth's own `sites.xml`, and neither is what anything reads now. What
//    every SAML 1.1 relying party consumes today is a `saml-metadata-2.0-os`
//    `<EntityDescriptor>` whose `IDPSSODescriptor` carries
//    `protocolSupportEnumeration="urn:oasis:names:tc:SAML:1.1:protocol"` and
//    whose endpoints name the 1.1 profile URIs as their bindings. That is what
//    is published here. It is per relying party and, in DEVELOPMENT, minted
//    for anything asked for, exactly as the 2.0 document is — see that
//    module's decision 1, which is the same argument and is not repeated. **IN
//    PRODUCT (#112, 2026-09-23) `/saml11/metadata/{rp}`, `/saml11/sso/{rp}` and
//    `/saml11/responder/{rp}` are a 404 for a name that is not a registered
//    SAML 1.1 relying party** (`STS-SAML-0083`,
//    `mode.publishesMetadataForUnregisteredProviders()`), for the reason that
//    decision now gives in product.
//
// 6. **NOTHING IS VERIFIED, AND IN THIS PROFILE THERE IS ALSO NOTHING TO
//    VERIFY.** The 2.0 module records an AuthnRequest's signature and its
//    certificate without checking either. Here there is no request to sign, so
//    the posture is not a decision this file makes — it is a property of the
//    protocol. What IS recorded is the relying party's identity, its assertion
//    consumer URL and which profile it used, on the application entry under
//    `ou=applications`, so `/admin/saml11` can show what was actually asked
//    for.
//
// 7. **THE ASSERTION IS BUILT BY `saml11.ts` AND NOT BY THIS FILE**, which is
//    the same decision `saml2_sso.ts` made about `saml2.ts` and is worth
//    restating because the pull to write a second builder was stronger here:
//    the browser profiles want a NameQualifier, a SubjectLocality, a
//    DoNotCacheCondition and a confirmation method that WS-Federation has no
//    use for. They became options on the one builder, and the property that
//    buys is the one a second builder would silently have lost: **the custom
//    SAML 1.1 attributes configured on `/admin/saml-attributes` reach an
//    assertion issued here with no wiring at all**, because the same
//    `stats.samlAttributes('saml11', …)` line that puts them in a WS-Federation
//    assertion puts them in this one.
// ===========================================================================

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape: `Saml11Sso` takes everything it reads of the rest of the service
// (the signer, the session and sign-in funnel of `authn/authn.ts`, the SAML
// 1.1 builder, the 2.0 profile's slug, the registry, the settings, the mode,
// the cluster claim, the four `saml/` libraries and the logger) through its
// constructor as `Saml11SsoDeps`, and nothing inside the class requires a
// module on its own.
//
// **THE MODULE STILL EXPORTS WHAT IT DID**, as FACADES forwarding to the
// instance the composition root builds (#50, R2), for `admin-ui/admin.ts`,
// the management API and the tests, which are not converted; a process
// without the root builds a default at load. Loading the module REGISTERS
// NOTHING (#50, R1): the module exports `registerRoutes(app)`, and
// `common/protocol_stack.ts` calls it exactly where rule 1 had the routes
// registered before. The three per-realm stores and the vocabulary stay
// module-level constants, declared as they were; the three counts that were
// anonymous functions in the exports are methods now.
// ---------------------------------------------------------------------------

// TRUST REALMS: the stores below are partitioned by realm. It requires only
// config.js and error_codes.js here, so it cannot join a cycle and it
// registers no route, so its position is not a position at all.
import realms = require('../common/realms');
import ScriptIntegrity = require('../common/script_integrity');
import RedirectNotice = require('../common/redirect_notice');
import xmldom = require('../common/xml_parser');
import ClosedSets = require('../common/closed_sets');
import HttpStatus = require('../common/http_status');
const { DOMParser } = xmldom;
// One signer and one verifier for the whole service since 2026-08-27.
import stsCrypto = require('../common/crypto');
import app = require('../common/app');
import helpers = require('../common/helpers');
import signaturePolicy = require('../common/signature_policy');
import InstanceSlot = require('../common/instance_slot');
// Read per request rather than captured at require time, so that /admin/config
// and /admin-api can change what the next response says and how it is signed.
import config = require('../common/config');
import IssuerNames = require('../common/issuer_names');
// The error-code registry, a leaf: every refusal below is marked with its code
// on the response object, never in anything the relying party is sent.
import errorCodes = require('../common/error_codes');
import cacheRegistry = require('../common/cache_registry');
// THE ROLE GATE. A LEAF (rule 3) requiring only `helpers`, `config` and
// `error_codes`, so a require from 10b moves no route and closes no cycle. See
// `common/issuance_gate.js`; an unfilled decider answers "allowed".
import gate = require('../common/issuance_gate');
// The one assertion writer for this version. See decision 7.
import saml11 = require('./saml11');
import AssertionSubject = require('./assertion_subject');
// The SLUG, and ONLY the slug. This is a require from the 1.1 profile to the
// 2.0 one and it is deliberate rather than convenient: the slug is a HANDLE FOR
// AN APPLICATION, and `/saml2/metadata/app-1a2b3c` and
// `/saml11/metadata/app-9f8e7d` naming one entry in one directory would be the
// same defect two spellings of a DN is — one thing that reads as two. It is
// also a require in the ordinary direction (`common/protocol_stack.ts` takes
// 2.0 at 10a and this file at 10b), so it closes no cycle and moves no route.
// Nothing else is taken from that module; the two profiles share a registry
// and a session and know nothing else about each other.
import saml2Sso = require('./saml2_sso');
// The session, from the service that owns it. This profile starts none of its
// own and has no sign-in screen: `beginAuthentication()` sends the browser to
// authn.js's screen and back, exactly as the 2.0 profile does. See the note
// above interSiteTransfer() for why that works here without the POST-to-GET
// dance that module needs.
//
// `sessionsOf` since 2026-09-12, for the responder's AuthenticationQuery: an
// answer about an authentication has to be read off a session that exists,
// and that store is authn.js's alone. See respond().
import authn = require('../authn/authn');
// The application registry, which lives under ou=applications in the embedded
// directory. A library that registers no route, so requiring it here changes
// nothing about the route order this module's position in
// `common/protocol_stack.ts` fixes.
import applications = require('../common/applications');
// THE MODE, and the four libraries beside this file that saml2_sso.ts takes too
// (2026-09-12): how a session authenticated, the configured signature
// algorithms and metadata organisation, where a response may be delivered, and
// the persona facts an assertion carries in each mode. Leaves; no route moves.
import mode = require('../common/mode');
import authnContext = require('./authn_context');
// The EAP class URIs (#736). A leaf; requiring it moves no route. SAML 1.1
// has no RequestedAuthnContext; the non-spec parameter below is the only
// way a request carries one.
import PhishingResistance = require('../common/phishing_resistance');
import SsoConsent = require('../common/sso_consent');
import documentSettings = require('./document_settings');
// SAML 1.1's vocabularies, its browser parameters and the order of every
// element this file writes are the model's (#1579): `saml/saml_model.ts`.
// A leaf.
import SamlModel = require('./saml_model');
// The certificate the back channel presents, as a metadata key (#248).
import listenerKeys = require('./listener_keys');
import returnAddress = require('./return_address');
import personAttributes = require('./person_attributes');
// THE LANGUAGE A PAGE IS DRAWN IN (#539): a library and a leaf, so it moves
// no route and closes no cycle. The Browser/POST hand-off page uses it, and
// since #1327 the refusals.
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
// THE CLUSTER CLAIM (2026-09-14, #46), which an artifact is spent through so
// two nodes against one store cannot both resolve it — the same arrangement as
// saml2_sso.ts's spendArtifact(), whose comment argues it. A library that
// registers no route and requires persistence lazily.
import clusterClaims = require('../cluster/cluster_claims');
// WHO IS RESOLVING AN ARTIFACT (#37 follow-up): the SAML 2.0 request policy,
// and the TLS client certificate read the one way this service reads it.
// Both libraries; neither requires anything reaching back here.
import requestSignature = require('./request_signature');
import mtls = require('../oauth-oidc/mtls');
// WHERE THE RESPONDER'S REQUEST IS ANSWERED IN A SERVICE DEPLOYED AS CELLS
// (#98 D10): the artifact's tag, the cell holding a query's session, and the
// relay. Libraries that register no route.
import samlCells = require('./saml_cells');
import cells = require('../common/cells');
import cellPlacement = require('../common/cell_placement');
// What a signature that could not be made is thrown as, and the guard every
// route answers it through (#1865). A leaf.
import SigningFailure = require('./signing_failure');

// --- the vocabulary --------------------------------------------------------
// SAML 1.1's namespaces carry `1.0` and that is not a typo anywhere in this
// file: the assertion and protocol schemas were never renamed between 1.0 and
// 1.1, and the version travels in MajorVersion/MinorVersion attributes instead.
// Writing `urn:oasis:names:tc:SAML:1.1:assertion` produces a document that
// looks right in a diff and that nothing will parse.
// EVERY URI BELOW IS A TERM OF `models/saml/saml11.tsp` (or, for the
// metadata, the signature and SOAP, of `saml2.tsp`), asked for by name.
const NS_SAML = SamlModel.term('saml11.namespace', 'assertion');

const NS_SAMLP = SamlModel.term('saml11.namespace', 'protocol');

const NS_SOAP = SamlModel.term('saml2.namespace', 'soap');

// The two browser profiles, by the URIs metadata names them with. Both carry
// `1.0` for the reason the namespaces do, and `artifact-01` is the real
// spelling rather than a truncation of something.
/**
 * The SAML 1.1 Browser/POST profile's URI.
 */
const PROFILE_POST = SamlModel.term('saml11.profile', 'post');

/**
 * The SAML 1.1 Browser/Artifact profile's URI.
 */
const PROFILE_ARTIFACT = SamlModel.term('saml11.profile', 'artifact');

// The SOAP binding the responder speaks.
/**
 * The SAML 1.1 SOAP binding's URI, which the responder speaks.
 */
const BINDING_SOAP = SamlModel.term('saml11.binding', 'soap');

// Shibboleth's request profile — decision 1. Advertised so that a service
// provider building its endpoint list from the metadata offers it.
/**
 * Shibboleth's AuthnRequest profile's URI, advertised in the metadata.
 */
const PROFILE_SHIB_AUTHN_REQUEST =
    SamlModel.term('saml11.profile', 'shibAuthnRequest');

// What `protocolSupportEnumeration` says. THIS one is spelled 1.1, because it
// names the PROTOCOL version rather than a schema namespace — the one place in
// this file where the digit changes, and the reason the constant exists rather
// than the literal being written inline next to the others.
const PROTOCOL_SAML11 = SamlModel.term('saml11.protocol', 'saml11');

// AND SHIBBOLETH'S, for the request profile above (#189). A relying party
// looks for an identity provider's Shib1 AuthnRequest endpoint only in an
// IDPSSODescriptor whose protocolSupportEnumeration names
// `urn:mace:shibboleth:1.0` — the Shibboleth SP's Shib1SessionInitiator asks
// its metadata for exactly that role — so a document advertising the profile's
// SingleSignOnService without the protocol offered an endpoint no Shibboleth
// SP would ever use: every SAML 1.1 sign-in it started failed with "None of
// the configured SessionInitiators handled the request" until #189.
const PROTOCOL_SHIB1 = SamlModel.term('saml11.protocol', 'shibboleth1');

// **SAML 1.1 STATUS CODES ARE QNames, NOT URIs**, and this is the single
// easiest thing in the file to get wrong by writing 2.0 out of habit. The value
// of `<samlp:StatusCode Value="...">` is a qualified name resolved against the
// document's namespace declarations — so `samlp:Success` is only correct while
// the `samlp` prefix is bound on an ancestor, and a relying party that resolves
// the QName properly reads a status of
// `{urn:oasis:names:tc:SAML:1.0:protocol}Success`. Writing the 2.0 URI here
// produces a document that looks plausible and whose status resolves to nothing
// at all.
const STATUS_SUCCESS = SamlModel.term('saml11.status', 'Success');

const STATUS_REQUESTER = SamlModel.term('saml11.status', 'Requester');

const STATUS_RESPONDER = SamlModel.term('saml11.status', 'Responder');

// The NameIdentifier formats this identity provider ADVERTISES. Shorter than
// the 2.0 list and deliberately so: the three 2.0-only formats (persistent,
// transient, entity) have no meaning in a 1.1 assertion, and advertising them
// would tell a relying party it could ask for something the protocol has no way
// to ask for. What is here is what SAML 1.1 defines plus the X.509 one every
// deployment used. As in 2.0, the list is what goes in the metadata and is NOT
// a list of what is chosen from: the relying party's saml11.nameIdFormat
// setting is what an assertion carries.
/**
 * The NameIdentifier formats this identity provider advertises in its metadata.
 */
const NAMEID_FORMATS = SamlModel.terms('saml11.nameIdFormat', 'advertised');

// The responder's request types, by the local name of the element that asks:
// the model's `saml11.request` terms.
const ASKS_ARTIFACT = SamlModel.term('saml11.request', 'assertionArtifact');

const ASKS_REFERENCE =
    SamlModel.term('saml11.request', 'assertionIdReference');

const ASKS_ATTRIBUTES = SamlModel.term('saml11.request', 'attributeQuery');

const ASKS_AUTHENTICATION =
    SamlModel.term('saml11.request', 'authenticationQuery');

// How the End-User authenticated, in SAML 1.1's vocabulary — `am:` URIs, where
// 2.0 has `ac:classes:`. THREE outcomes, because /authn/login can use a
// security key in either of two roles: after a password (two factors) or
// instead of one (one factor, and a key).
//
// **SINCE 2026-09-12 IT IS SHARED, WITH `saml2_sso.ts` AND `wsfed.ts`, IN
// `saml/authn_context.ts`.** This comment used to say it was deliberately not
// shared, because a require into `ws-federation/` would point the wrong way —
// which stays true, and is why the one reading lives in `saml/` and the
// passive requestor profile requires it. What the three copies shared was the
// defect that file's header describes: every session that was not two factors
// or a key alone came out as `am:password`, including a certificate, a Kerberos
// ticket, a federated sign-in and the unauthenticated session.

const BASE_PATH = '/saml11';

const SSO_PATH = BASE_PATH + '/sso';

const RESPONDER_PATH = BASE_PATH + '/responder';

const METADATA_PATH = BASE_PATH + '/metadata';

// PER TRUST REALM. `realms.map()` is a Map that holds a separate one for each
// realm and hands out the ambient realm's — so every reader below is
// unchanged and every one of them is now realm-correct. In the default realm,
// and in a service with no realms defined, there is exactly one partition and
// this behaves as the plain Map it replaced. See common/realms.js.
const pendingFlows = realms.map({ persist: 'saml11_sso.pendingFlows',
                                  retain: 'age',
                                  // #333: the flow's `expires`, ms.
                                  expiresAt: realms.expiryField('expires',
                                                                1) });

// Artifact -> the ASSERTION it stands for (decision 3), and the context needed
// to build a Response around it later. Resolving one deletes it, so this map is
// also the record of what has NOT been resolved yet.
// PER TRUST REALM. `realms.map()` is a Map that holds a separate one for each
// realm and hands out the ambient realm's — so every reader below is
// unchanged and every one of them is now realm-correct. In the default realm,
// and in a service with no realms defined, there is exactly one partition and
// this behaves as the plain Map it replaced. See common/realms.js.
//
// **KEYED BY `credentialDigest(artifact)` AND BOUNDED BY `saml11.maxArtifacts`,
// FULL MEANING REFUSE (#614)** — `saml2_sso.ts`'s note on its `artifacts` is
// the argument for both, and it is the same here: the AssertionHandle is a
// bearer secret that is only ever looked up, so the map holds its SHA-256;
// the value stays whole because the responder hands the assertion back; and
// an unresolved artifact is never evicted to make room for another.
const artifacts = realms.map({ persist: 'saml11_sso.artifacts',
                               retain: 'age',
                               // #333: the artifact's `expires`, ms.
                               expiresAt: realms.expiryField('expires', 1) });

// The artifact store's bound, read in the ambient realm.
function maxArtifacts(): number {
  helpers.log.debug("Entering maxArtifacts().");
  helpers.log.debug("Leaving maxArtifacts().");
  return Number(config.value('saml11.maxArtifacts'));
}

// Described to `/admin/caches` (#614, rule 3ap): the 2.0 row's twin.
const artifactsCount = cacheRegistry.register({
  name: 'saml11.artifacts',
  title: 'SAML 1.1 artifacts',
  description: 'The assertions SAML 1.1 artifacts stand for, until each is ' +
    'resolved once at the SAML responder. Keyed by the SHA-256 of the ' +
    'artifact, never by the artifact.',
  owner: 'saml/saml11_sso.ts',
  scope: 'realm',
  kind: 'replay',
  persisted: true,
  hitMeaning: 'an artifact resolved',
  settings: ['saml11.maxArtifacts', 'saml11.artifactTtlS'],
  maxEntries: function (): number {
    return maxArtifacts();
  },
  bound: 'Enforced: saml11.maxArtifacts per realm. Expired artifacts are ' +
    'cleared at the bound; a store still full REFUSES the next artifact ' +
    'rather than forget an unresolved one.',
  lifetime: function (): string {
    return 'Until resolved once, or until saml11.artifactTtlS passes.';
  },
  // The artifacts `respond()` would already refuse as expired.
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
// How much longer than an artifact's own remaining lifetime its cluster claim
// lives: two nodes' clocks may disagree about when it expired (#46). See
// respond().
import SamlProperties = require('./properties');
const ARTIFACT_CLAIM_SKEW_MS = SamlProperties.ARTIFACT_CLAIM_SKEW_MS;

// PER TRUST REALM. `realms.map()` is a Map that holds a separate one for each
// realm and hands out the ambient realm's — so every reader below is
// unchanged and every one of them is now realm-correct. In the default realm,
// and in a service with no realms defined, there is exactly one partition and
// this behaves as the plain Map it replaced. See common/realms.js.
//
// AssertionID -> `{ xml, expires }` (#614). It had a count and no lifetime,
// so an assertion stayed answerable by reference until 500 newer ones pushed
// it out — on a quiet realm, for ever, long after its own NotOnOrAfter. Now
// each entry expires with the assertion: at its <saml:Conditions
// NotOnOrAfter>, or `saml11.assertionCacheTtlS` after it was kept when it
// carries none. The expiry is checked where it is READ (an expired assertion
// is never handed back), the `caches.eject-expired` scheduler job deletes
// what has expired, and `saml11.assertionCacheMax` still bounds the count at
// the insert. A row of the old shape (the bare XML string) carries no
// `xml`, so it is not found.
const assertionsById = realms.map({ persist: 'saml11_sso.assertionsById',
                                    retain: 'age',
                                    // the entry's `expires`, ms.
                                    expiresAt: realms.expiryField('expires',
                                                                  1) });

// Described to `/admin/caches` (#74, rule 3ap), in `docs/v1.3.x/caches.md`'s
// other protocols. A register of issued assertions more than a cache — an entry
// cannot be rebuilt — and listed because that document lists it. A hit is an
// AssertionIDReference answered.
const assertionsCount = cacheRegistry.register({
  name: 'saml11.assertions',
  title: 'SAML 1.1 assertions',
  description: 'Issued SAML 1.1 assertions, kept so an attribute authority ' +
    'request naming one by AssertionIDReference can be answered.',
  owner: 'saml/saml11_sso.ts',
  scope: 'realm',
  persisted: true,
  hitMeaning: 'an AssertionIDReference answered',
  settings: ['saml11.assertionCacheMax'],
  maxEntries: function (): number | null {
    return Number(config.value('saml11.assertionCacheMax')) || null;
  },
  bound: 'Enforced: saml11.assertionCacheMax per realm, the oldest dropped; ' +
    'an artifact naming a dropped assertion is answered as unknown.',
  lifetime: function (): string {
    return 'Until the assertion\'s NotOnOrAfter, or ' +
      'saml11.assertionCacheTtlS when it carries none; the oldest is ' +
      'dropped past ' +
      'saml11.assertionCacheMax.';
  },
  // What `respond()` would already refuse as expired (#614).
  eject: cacheRegistry.realmMapEjector(realms, assertionsById,
    function (held: any, id: unknown, now: number): boolean {
      return !keptAssertionLive(held, now);
    }),
  entries: function (): unknown[] {
    return cacheRegistry.realmMapRows(realms, assertionsById,
      function (held: any, id: unknown): object {
        return { key: String(id),
                 validUntil: Number(held && held.expires) || null };
      });
  }
});

// Is a kept assertion still answerable (#614)? A row of the old shape, a
// bare string, has no `expires` and is not.
// A hot path for the ejector, which asks it of every row: no Entering/Leaving
// pair, or a sweep of a full cache would be a thousand log lines.
function keptAssertionLive(held: any, now: number): boolean {
  return !!(held && typeof held === 'object' && typeof held.xml === 'string' &&
            Number(held.expires) > now);
}

// ---------------------------------------------------------------------------
// THE REGISTRY.
//
// Every relying party this profile answers for gets an application entry, and
// this is the one place that happens. `counts` is the argument that matters,
// and it is `saml2_sso.ts`'s: `applications.seen()` counts an AUTHENTICATION
// unless told otherwise, and a browser ARRIVING is not one — the person may
// never sign in. So the arrival records the sighting with `counts: false` and
// the RESPONSE records the authentication.
//
// The kind is `saml11-relying-party`, which the registry already had before
// this file existed — it is what a WS-Federation relying party handed a 1.1
// assertion is recorded as. That is not a collision to be tidied up: a relying
// party that takes a SAML 1.1 assertion through WS-Federation and one that
// takes it through the Browser/POST profile are the same relying party with the
// same audience, and giving the browser profiles a kind of their own would
// split one application into two entries. `note` says which door it came
// through.
// ---------------------------------------------------------------------------
/**
 * The application kind a SAML 1.1 relying party is recorded as.
 */
const RP_KIND = 'saml11-relying-party';

// --- what goes in the assertion --------------------------------------------
// A SAML 1.1 attribute is `AttributeName` + `AttributeNamespace` — the two
// halves of a claim URI — where SAML 2.0 has one `Name`. So these are written
// as pairs, which is the shape `saml11.ts` takes and the shape `wsfed.ts`'s
// claimsFor() produces for the same builder.
//
// **The custom SAML 1.1 attributes from /admin/saml-attributes are NOT added
// here**, and that is decision 7's whole point: `buildSaml11Assertion()`
// appends them to whatever this returns, filtered on namespace AND name so that
// a configured attribute cannot displace one of these. Adding them here as well
// would put every one of them in twice.
const CLAIM_NS = 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims';

const MS_CLAIM_NS = 'http://schemas.microsoft.com/ws/2008/06/identity/claims';

// Shibboleth's names, which are the other half of the SAML 1.1 ecosystem: a
// service provider configured against a Shibboleth identity provider keys off
// `urn:mace:dir:attribute-def:*`, and one configured against AD FS keys off
// the claim URIs above. Sending both is what makes this service usable
// against either without a mapper being written first — the same argument
// `saml2_sso.ts` makes for sending the unqualified `uid`/`mail` spellings
// beside the URIs.
//
// **THE WHOLE URN IS THE AttributeName, IN SHIBBOLETH'S URI NAMESPACE**
// (#189). Until then this sent AttributeNamespace="urn:mace:dir:attribute-def"
// AttributeName="uid" — the URN split in two — and the Shibboleth SP 3, whose
// stock attribute map names `urn:mace:dir:attribute-def:uid` under the
// namespace `urn:mace:shibboleth:1.0:attributeNamespace:uri`, skipped every
// one of them.
const MACE_NS = 'urn:mace:shibboleth:1.0:attributeNamespace:uri';
const MACE_PREFIX = 'urn:mace:dir:attribute-def:';

// --- delivering it ----------------------------------------------------------
// Written with no regular expressions and nothing to escape, for the reason
// oauth2.js's ceremony script records: a backslash in a script that passes
// through a JavaScript string literal on its way out does not survive the trip.
const AUTOPOST_SCRIPT = [
  '(function () {',
  '  var f = document.getElementById("saml11-form");',
  '  if (f) { f.submit(); }',
  '})();',
  ''
].join('\n');

// What express's app is, to `registerRoutes()`.
type RouteApp = typeof app;

interface Saml11SsoDeps {
  stsCrypto: typeof stsCrypto;
  app: typeof app;
  log: typeof helpers.log;
  logArtifact: typeof helpers.logArtifact;
  STS: typeof helpers.STS;
  xmlEscape: typeof helpers.xmlEscape;
  genId: typeof helpers.genId;
  iso: typeof helpers.iso;
  baseUrlOf: typeof helpers.baseUrlOf;
  randomId: typeof helpers.randomId;
  parseBody: typeof helpers.parseBody;
  firstByLocal: typeof helpers.firstByLocal;
  textByLocal: typeof helpers.textByLocal;
  userFor: typeof helpers.userFor;
  config: typeof config;
  errorCodes: typeof errorCodes;
  gate: typeof gate;
  buildSaml11Assertion: typeof saml11.buildSaml11Assertion;
  buildSaml11AssertionAsync: typeof saml11.buildSaml11AssertionAsync;
  CONFIRMATION_BEARER: typeof saml11.CONFIRMATION_BEARER;
  CONFIRMATION_ARTIFACT: typeof saml11.CONFIRMATION_ARTIFACT;
  NAMEID_FORMAT_UNSPECIFIED: typeof saml11.NAMEID_FORMAT_UNSPECIFIED;
  slugOf: typeof saml2Sso.slugOf;
  sessionOf: typeof authn.sessionOf;
  sessionsOf: typeof authn.sessionsOf;
  sessionsMatching: typeof authn.sessionsMatching;
  sessionEnded: typeof authn.sessionEnded;
  beginAuthentication: typeof authn.beginAuthentication;
  notePresented: typeof authn.notePresented;
  holdPresentation: typeof authn.holdPresentation;
  noteSessionChanged: typeof authn.noteSessionChanged;
  applications: typeof applications;
  mode: typeof mode;
  authnContext: typeof authnContext;
  documentSettings: typeof documentSettings;
  listenerKeys: typeof listenerKeys;
  returnAddress: typeof returnAddress;
  personAttributes: typeof personAttributes;
  clusterClaims: typeof clusterClaims;
  requestSignature: typeof requestSignature;
  mtls: typeof mtls;
}

/**
 * The SAML 1.1 identity provider: the Browser/POST and Browser/Artifact
 * profiles, the SOAP responder behind the second, the metadata, and a mock
 * relying party.
 */
class Saml11Sso {
  /**
   * Builds an instance over the modules it depends on.
   *
   * @param deps - the helpers, settings, the assertion builder, the sign-on
   * session, the registers and the SAML libraries this profile reads
   */
  constructor(private readonly deps: Saml11SsoDeps) {
    deps.log.debug("Entering Saml11Sso.constructor().");
    deps.log.debug("Leaving Saml11Sso.constructor().");
  }

  // What the composition root passes, from the real modules — what
  // loading this module passed before #50's R2.
  /**
   * Answers the real modules the composition root passes to the constructor.
   *
   * @returns the dependencies of a default instance
   */
  static defaultDeps(): Saml11SsoDeps {
    helpers.log.debug("Entering Saml11Sso.defaultDeps().");
    helpers.log.debug("Leaving Saml11Sso.defaultDeps().");
    return {
      stsCrypto: stsCrypto,
      app: app,
      log: helpers.log,
      logArtifact: helpers.logArtifact,
      STS: helpers.STS,
      xmlEscape: helpers.xmlEscape,
      genId: helpers.genId,
      iso: helpers.iso,
      baseUrlOf: helpers.baseUrlOf,
      randomId: helpers.randomId,
      parseBody: helpers.parseBody,
      firstByLocal: helpers.firstByLocal,
      textByLocal: helpers.textByLocal,
      userFor: helpers.userFor,
      config: config,
      errorCodes: errorCodes,
      gate: gate,
      buildSaml11Assertion: saml11.buildSaml11Assertion,
      buildSaml11AssertionAsync: saml11.buildSaml11AssertionAsync,
      CONFIRMATION_BEARER: saml11.CONFIRMATION_BEARER,
      CONFIRMATION_ARTIFACT: saml11.CONFIRMATION_ARTIFACT,
      NAMEID_FORMAT_UNSPECIFIED: saml11.NAMEID_FORMAT_UNSPECIFIED,
      slugOf: saml2Sso.slugOf,
      sessionOf: authn.sessionOf,
      sessionsOf: authn.sessionsOf,
      sessionsMatching: authn.sessionsMatching,
      sessionEnded: authn.sessionEnded,
      beginAuthentication: authn.beginAuthentication,
      notePresented: authn.notePresented,
      holdPresentation: authn.holdPresentation,
      noteSessionChanged: authn.noteSessionChanged,
      applications: applications,
      mode: mode,
      authnContext: authnContext,
      documentSettings: documentSettings,
      listenerKeys: listenerKeys,
      returnAddress: returnAddress,
      personAttributes: personAttributes,
      clusterClaims: clusterClaims,
      requestSignature: requestSignature,
      mtls: mtls
    };
  }

  // A flow interrupted by the sign-in screen. Smaller than the 2.0 module's
  // equivalent in what it holds, because there is no request document to hold —
  // just the handful of parameters the browser arrived with.
  //
  // `saml11.requestTtlMin` since 2026-09-12; it was a ten-minute constant and
  // the refusal said "ten minutes" in words.
  private requestTtlMs() {
    const { config, log } = this.deps;
    log.debug("Entering Saml11Sso.requestTtlMs().");
    log.debug("Leaving Saml11Sso.requestTtlMs().");
    return Number(config.value('saml11.requestTtlMin')) * 60 * 1000;
  }

  // AssertionID -> the assertion, for <samlp:AssertionIDReference>. It is a
  // SEPARATE map from the artifacts above and outlives them on purpose: an
  // artifact is one-shot and an AssertionIDReference is not, because the
  // reference is not a credential — anybody holding the assertion already has
  // the assertion, and the reference is how a relying party asks for it AGAIN
  // after it dropped its copy. Bounded rather than swept on a timer, for the
  // reason every store in this service is: nothing here persists, and a mock
  // that ran out of memory overnight would be a worse mock than one that forgot
  // the oldest assertion.
  //
  // `saml11.assertionCacheMax` since 2026-09-12; it was the constant 500.
  private assertionCacheMax() {
    const { config, log } = this.deps;
    log.debug("Entering Saml11Sso.assertionCacheMax().");
    log.debug("Leaving Saml11Sso.assertionCacheMax().");
    return Number(config.value('saml11.assertionCacheMax'));
  }

  // ---------------------------------------------------------------------------
  // WHICH RELYING PARTY A REQUEST NAMES, which is decision 1's hardest
  // consequence.
  //
  // SAML 2.0 reads the `<saml:Issuer>` off the AuthnRequest and is done. There
  // is no request here, so the answer is looked for in four places in order,
  // and the LAST of them is a guess this service makes out loud:
  //
  //   1. `providerId`, Shibboleth's parameter. A real SAML 1.1 service provider
  //      sends it, and it is the only thing in this protocol that is the
  //      relying party SAYING WHO IT IS.
  //   2. the `{rp}` path segment, which is what /admin/saml11 links to and what
  //      the per-relying-party metadata document tells a service provider to
  //      use.
  //   3. `TARGET`'s origin, or the assertion consumer's — because a relying
  //      party that sent neither of the above has still told this service where
  //      it lives, and `https://app.example.com` is a better audience than
  //      nothing.
  //   4. nothing, and then the request is refused with a page saying which of
  //      the three to supply.
  //
  // The THIRD is the one to be careful about: it is a guess, it is logged as
  // one, and it is the reason the assertion's audience can differ from what a
  // relying party expected to see. That is stated on the page rather than left
  // to be discovered inside a signature.
  // ---------------------------------------------------------------------------
  private originOf(url) {
    const { log } = this.deps;
    log.debug("Entering Saml11Sso.originOf().");
    const m = /^(https?:\/\/[^/?#]+)/i.exec(String(url || ''));
    log.debug("Leaving Saml11Sso.originOf().");
    return m ? m[1] : '';
  }

  // The relying party a path segment names, and whether this service had heard
  // of it. It never answers "no such relying party" itself, for the reason
  // `saml2_sso.ts`'s decision 1 gives: in development the ask is what
  // registers it, so a service provider can be pointed here before anything
  // at all has been provisioned. In product `refusedUnregistered()` turns an
  // unregistered one into a 404 (#112).
  private relyingPartyFromSegment(segment) {
    const { applications, log, slugOf } = this.deps;
    log.debug("Entering Saml11Sso.relyingPartyFromSegment(). segment=" +
              (segment || '(none)'));
    const text = String(segment == null ? '' : segment).trim();
    if (!text) {
      log.debug("Leaving Saml11Sso.relyingPartyFromSegment(). The unscoped " +
                "endpoint.");
      return { id: '', known: false, unscoped: true };
    }
    // Express has already percent-decoded the parameter, so an identifier that
    // was encoded into the path arrives whole here.
    const direct = applications.get(text);
    if (direct) {
      log.debug("Leaving Saml11Sso.relyingPartyFromSegment(). It is a known " +
                "identifier.");
      return { id: text, known: true, unscoped: false };
    }
    // A slug, then — which cannot be reversed, so it has to be looked for. A
    // scan of a mock's in-memory directory.
    const match = applications.list().filter((row) => {
      return slugOf(row.identifier) === text;
    })[0];
    if (match) {
      log.debug("Leaving Saml11Sso.relyingPartyFromSegment(). A slug for " +
                match.identifier + ".");
      return { id: match.identifier, known: true, unscoped: false };
    }
    log.debug("Leaving Saml11Sso.relyingPartyFromSegment(). Nothing knows " +
              "it; it IS the identifier.");
    return { id: text, known: false, unscoped: false };
  }

  // IS THE SEGMENT A REGISTERED SAML 1.1 RELYING PARTY (#112)? An entry of
  // the kind, or one DECLARED for the SAML 1.1 family — not any application
  // whose slug happens to match.
  //
  // AND, IN PRODUCT, ONE SOMEBODY REGISTERED (#496): `appRegisteredBy`, so
  // an entry a development sighting filed — kind and all — is not one.
  private isRegisteredRelyingParty(id): boolean {
    const { applications, log, mode } = this.deps;
    log.debug("Entering Saml11Sso.isRegisteredRelyingParty().");
    const record: any = id ? applications.get(id) : null;
    const answer = !!record &&
      (mode.issuesToUnregisteredApplications() ||
       !!String(record.registeredBy || '')) &&
      ((record.kinds || []).indexOf(RP_KIND) >= 0 ||
       applications.declaredFamiliesOf(record).indexOf('saml11') >= 0);
    log.debug("Leaving Saml11Sso.isRegisteredRelyingParty(). " + answer);
    return answer;
  }

  // THE PER-RELYING-PARTY PATHS ANSWER ONLY FOR A REGISTERED ONE, IN PRODUCT
  // (#112): the metadata, the inter-site transfer service and the responder
  // under `{rp}`. A handler-sent 404, text/plain and `no-store`, with
  // `STS-SAML-0083` — Express's own 404 body is left for unrouted paths. True
  // when it answered.
  private refusedUnregistered(res, scoped, path): boolean {
    const { errorCodes, log, mode } = this.deps;
    log.debug("Entering Saml11Sso.refusedUnregistered(). " + path);
    if (!scoped.id || mode.publishesMetadataForUnregisteredProviders() ||
        this.isRegisteredRelyingParty(scoped.id)) {
      log.debug("Leaving Saml11Sso.refusedUnregistered(). Answered for.");
      return false;
    }
    errorCodes.mark(res, 'STS-SAML-0083');
    res.status(HttpStatus.NOT_FOUND)
       .type('text/plain')
       .set('Cache-Control', 'no-store')
       // The name as ClosedSets.saidName() says one (saml2_sso.ts).
       .send('There is no SAML 1.1 relying party registered here as ' +
             ClosedSets.saidName(scoped.id) + ', so ' + path +
             ' has nothing to answer for it. ' +
             'This identity provider publishes itself only to a relying ' +
             'party an operator registered (product mode).\n');
    log.debug("Leaving Saml11Sso.refusedUnregistered(). 404.");
    return true;
  }

  // The four-step search above. Returns the identifier AND how it was arrived
  // at, because the page and the log both say which — a guessed audience that
  // nobody was told about is the failure this function exists to make
  // impossible.
  private relyingPartyFor(params, scoped, acsUrl) {
    const { log } = this.deps;
    log.debug("Entering Saml11Sso.relyingPartyFor().");
    if (params.providerId) {
      log.debug("Leaving Saml11Sso.relyingPartyFor(). From the providerId " +
                "parameter.");
      return { id: String(params.providerId), from: 'the providerId parameter',
               guessed: false };
    }
    if (scoped.id) {
      log.debug("Leaving Saml11Sso.relyingPartyFor(). From the path segment.");
      return { id: scoped.id, from: 'the path segment', guessed: false };
    }
    const origin = this.originOf(params.TARGET) || this.originOf(acsUrl);
    if (origin) {
      log.warn('saml11: this flow names no relying party — SAML 1.1 has no ' +
               'request message for one to identify itself in, and neither ' +
               'providerId nor a path segment was supplied. The audience of ' +
               'the assertion is being GUESSED as "' + origin + '", ' +
               'from the origin of the TARGET. Send providerId, or use ' +
               '/saml11/sso/{rp}, to make it exact.');
      log.debug("Leaving Saml11Sso.relyingPartyFor(). Guessed from an origin.");
      return { id: origin, from: 'the origin of the TARGET, which is a guess',
               guessed: true };
    }
    log.debug("Leaving Saml11Sso.relyingPartyFor(). Nothing names one.");
    return { id: '', from: '', guessed: false };
  }

  // This identity provider's own providerID: the realm's ONE issuer, its OAuth
  // issuer URL, the same name SAML 2.0, WS-Federation, WS-Trust and every
  // JWT's `iss` carry (#523, `common/issuer_names.ts`). Until #523 it was
  // `saml11.providerId`, `urn:sts:idp:saml11:{rp}` per relying party with
  // `saml11.perApplicationProviderId`; both settings are retired, and so is
  // the product-mode refusal of an empty one, which nothing can be now.
  /**
   * Answers this identity provider's own providerID (#523).
   * @returns the realm's issuer
   */
  providerId() {
    const { log } = this.deps;
    log.debug("Entering Saml11Sso.providerId().");
    const out = IssuerNames.issuer();
    log.debug("Leaving Saml11Sso.providerId(). " + out);
    return out;
  }

  // Where this relying party's endpoints live. One function so that the
  // metadata document and the handlers cannot disagree about a URL — the
  // failure that produces is a service provider configured from a document,
  // posting to a path nothing serves, and a 404 that looks like the identity
  // provider is down.
  /**
   * Answers where a relying party's endpoints live, for the metadata and the
   * handlers alike.
   *
   * @param base - the realm's base URL
   * @param rpId - the relying party's identifier
   * @returns the `sso`, `responder` and `metadata` URLs
   */
  endpointsFor(base, rpId) {
    const { log, slugOf } = this.deps;
    log.debug("Entering Saml11Sso.endpointsFor().");
    const suffix = rpId ? '/' + encodeURIComponent(slugOf(rpId)) : '';
    log.debug("Leaving Saml11Sso.endpointsFor().");
    return {
      sso: base + SSO_PATH + suffix,
      responder: base + RESPONDER_PATH + suffix,
      metadata: base + METADATA_PATH + suffix
    };
  }

  private recordRelyingParty(detail) {
    const { applications, config, log } = this.deps;
    log.debug("Entering Saml11Sso.recordRelyingParty(). identifier=" +
              (detail.identifier || '(none)'));
    if (!config.value('saml11.autocreateApplications')) {
      log.debug("Leaving Saml11Sso.recordRelyingParty(). " +
                "saml11.autocreateApplications is off.");
      return null;
    }
    const record = applications.seen(detail);
    log.debug("Leaving Saml11Sso.recordRelyingParty().");
    return record;
  }

  // What the registry already knows about this relying party, as plain fields.
  // Absent everywhere the directory is (see applications.js's header — without
  // ldap_server.js there is no registry at all), so every caller has to cope
  // with an empty object rather than with null.
  private fieldsOf(rpId) {
    const { applications, log } = this.deps;
    log.debug("Entering Saml11Sso.fieldsOf().");
    const row = rpId ? applications.get(rpId) : null;
    log.debug("Leaving Saml11Sso.fieldsOf().");
    return (row && row.fields) || {};
  }

  // The parameters of a request, from a GET query or a form POST, the body
  // winning on a collision (`common/protocol_repeats.ts`'s merge). In product
  // a parameter given twice never gets this far: `refusedRepeat()` answers it
  // first (#3041).
  private paramsOf(req) {
    const { log, parseBody } = this.deps;
    log.debug("Entering Saml11Sso.paramsOf(). method=" + req.method);
    const out: Record<string, any> = ProtocolRepeats.merged(req.query,
      req.method === 'POST' ? parseBody(req) : null);
    log.debug("Leaving Saml11Sso.paramsOf(). " + Object.keys(out).length +
              " parameter(s).");
    return out;
  }

  // A PARAMETER GIVEN MORE THAN ONCE (ASVS 5.0.0 15.3.7, #3041): no SAML 1.1
  // browser profile defines one, so product refuses it on the error page
  // every malformed request here gets. Development keeps the merge. True when
  // it answered.
  private refusedRepeat(req, res): boolean {
    const { errorCodes, log } = this.deps;
    log.debug("Entering Saml11Sso.refusedRepeat().");
    const name = ProtocolRepeats.refusedOf(req);
    if (!name) {
      log.debug("Leaving Saml11Sso.refusedRepeat(). No repeat to refuse.");
      return false;
    }
    errorCodes.mark(res, 'STS-CORE-0173');
    this.samlError(res, HttpStatus.BAD_REQUEST,
                   'A parameter was given more than once',
                   'The request gives "' + name + '" more than once, in the ' +
                   'query string, in the body, or in both. A SAML 1.1 ' +
                   'profile defines one value of each parameter.');
    log.debug("Leaving Saml11Sso.refusedRepeat(). Refused.");
    return true;
  }

  // --- the pages -------------------------------------------------------------
  // One shell, and it is `wsfed.ts`'s and `saml2_sso.ts`'s: the CSS is inline
  // because app.js sets `default-src 'none'` with `style-src 'unsafe-inline'`,
  // so a stylesheet as a separate resource would need its own exception to buy
  // nothing.
  //
  // `t` is the page's translator (#539), for the page a person passes
  // through; without one the page is English, exactly as it always was.
  private page(title, inner, t?) {
    const { log, xmlEscape } = this.deps;
    log.debug("Entering Saml11Sso.page().");
    log.debug("Leaving Saml11Sso.page().");
    return '<!DOCTYPE html>\n<html' +
      (t ? PageLocale.htmlAttributes(t) : ' lang="en"') +
      '><head><meta charset="utf-8">' +
      '<meta name="viewport" content="width=device-width, initial-scale=1">' +
      '<title>' + xmlEscape(title) +
      '</title><style>body{font-family:system-ui,-apple-system,"Segoe ' +
      'UI",Arial,sans-serif;background:#f4f4f7;margin:0;padding:2rem;' +
      'color:#222;line-height:1.45}.card{background:#fff;border:1px solid ' +
      '#d5d5dd;border-radius:10px;padding:24px 28px;max-width:56rem;margin:0 ' +
      'auto;box-shadow:0 6px 24px rgba(0,0,0,.08)}h1{font-size:1.3em;' +
      'margin:0 0 4px;color:#12107c}h2{font-size:1em;margin:1.4em 0 .4em}' +
      'p.sub{color:#666;font-size:.85em;margin:0 0 18px}.row{display:flex;' +
      'gap:10px;margin-top:20px;flex-wrap:wrap}button{font:inherit;' +
      'padding:.5rem 1rem;border-radius:6px;border:1px solid #12107c;' +
      'background:#12107c;color:#fff;cursor:pointer}' +
      'button.alt{background:#fff;color:#12107c}.err{background:#fdf0f0;' +
      'border:1px solid #e7c3c3;border-radius:6px;padding:.7rem .9rem;' +
      'color:#8a1f1f;margin:.6em 0}.ok{color:#1a6b2a;font-weight:600}' +
      '.bad{color:#8a1f1f;font-weight:600}table{border-collapse:collapse;' +
      'width:100%;margin:.5em 0;font-size:.85em}th,td{border:1px solid ' +
      '#e2e2ea;padding:.35rem .5rem;text-align:left;vertical-align:top}' +
      'th{background:#f7f7fb}.meta{margin-top:18px;padding-top:12px;' +
      'border-top:1px solid #eee;font-size:.78em;color:#666;' +
      'word-break:break-all}.meta div{margin:3px 0}pre{background:#f4f4f8;' +
      'border:1px solid #e2e2ea;border-radius:5px;padding:.6rem;' +
      'font-size:.75rem;overflow-x:auto;white-space:pre-wrap;' +
      'word-break:break-all}' +
      'code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;' +
      'font-size:.85em;background:#f4f4f8;padding:.1rem .25rem;' +
      'border-radius:3px;word-break:break-all}a{color:#12107c}ul{margin:.3em ' +
      '0;padding-left:1.2em}li{margin:.2em 0}</style></head><body><div ' +
      'class="card">' + inner + '</div></body></html>\n';
  }

  private sendPage(res, status, title, inner) {
    const { log } = this.deps;
    log.debug("Entering Saml11Sso.sendPage().");
    res.status(status)
       .type('text/html')
       .set('Cache-Control', 'no-store')
       .send(this.page(title, inner));
    log.debug("Leaving Saml11Sso.sendPage().");
  }

  // A sentence naming what was wrong, and a 400.
  //
  // **THE ERROR IS A PAGE AND NOT A `<samlp:Response>`, WHICH IS THE OPPOSITE
  // OF WHAT THE 2.0 MODULE DOES** — and it is decision 1 rather than a
  // shortcut. That profile can report a failure to the service provider because
  // its response answers a request: there is an `InResponseTo` to fill in and
  // an assertion consumer expecting something. Here the browser arrived
  // unsolicited, so a failure `<samlp:Response>` POSTed to a relying party
  // would be a document it never asked for, carrying a status about a request
  // it never sent. WS-Federation reaches the same conclusion from the same
  // starting point, and says so in wsfedError().
  //
  // **THE PAGE IS `common/error_page.ts`'s SINCE #1327** (rcbj's design on
  // #1326): the sentence in the box in the page's language, chosen by the
  // error code the caller marked (`samlErrors.refusal.<code>`, or a
  // `pageKey` the caller names), else a general one; why it is a page and
  // not a Response collapsed below it, with the case's own explanation
  // (`background`, a key under `samlErrors.background.`) after it; the way
  // back; and the diagnostics. The caller's English `title` and `detail` are
  // shown there AS DATA, beside the relying party, the shire, the TARGET and
  // the profile where the caller or the request knows them. The status is
  // the caller's, unchanged, and no protocol error is in the box: this
  // profile has none to send, and the STS code is an operator's name.
  //
  // `diag` is `{ rp, acs, target, profile, pageKey }`, each optional.
  // error-code: none — the helper's definition (a method now), not a call
  private samlError(res, status, title, detail, background?, diag?) {
    const { log, errorCodes, sessionOf } = this.deps;
    // error-code: none — the helper's own debug line; each caller marks its code
    log.debug("Entering Saml11Sso.samlError(). status=" + status + ", title=" +
              title);
    const req: any = res.req || { headers: {}, query: {} };
    const known = diag || {};
    let params: any = {};
    try {
      params = this.paramsOf(req);
    } catch (e) {
      // A body that cannot be read leaves the request's own values out of
      // the diagnostics; the page still says what was wrong.
      log.debug("Caught in Saml11Sso.samlError(): " +
                ((e && e.message) || e));
    }
    let username = '';
    try {
      const session: any = sessionOf(req);
      username = String((session && session.user &&
                         session.user.username) || '');
    } catch (e) {
      // No session is readable here: the page names nobody signed in.
      log.debug("Caught in Saml11Sso.samlError(): " +
                ((e && e.message) || e));
    }
    const rp = String(known.rp || params.providerId || '');
    const t = PageLocale.translatorFor(req, { application: rp,
                                              username: username });
    const code = String(errorCodes.codeOf(res) || '');
    ErrorPage.send(res, {
      t: t,
      chooser: ErrorPage.chooser(t, req),
      status: status,
      title: status === HttpStatus.SERVICE_UNAVAILABLE ? t
        .text('samlErrors.title.busy')
                            : t.text('samlErrors.title.signIn'),
      message: ErrorPage.sentence(t, [
        known.pageKey ? 'samlErrors.refusal.' + known.pageKey : '',
        code ? 'samlErrors.refusal.' + code : '',
        'samlErrors.refusal.general']),
      // Why a page: the profile's reason, and the case's own after it — or
      // the case's alone where the profile's is not why
      // (`caseBackgroundOnly`, #1865).
      background: (known.caseBackgroundOnly && background ? ''
        : '<p>' + t.html('samlErrors.background.saml11') + '</p>') +
        (background
          ? '<p>' + ErrorPage.sentence(t,
              ['samlErrors.background.' + background]) + '</p>'
          : ''),
      diagnostics: [
        { label: t.text('errorPages.providerId'), value: rp },
        { label: t.text('errorPages.acsUrl'),
          value: known.acs || params.shire },
        { label: t.text('errorPages.target'),
          value: known.target !== undefined
            ? known.target : (params.TARGET || params.target) },
        { label: t.text('errorPages.binding'),
          value: known.profile },
        { label: t.text('errorPages.signedInAs'), value: username },
        { label: t.text('errorPages.summary'), value: title },
        { label: t.text('errorPages.detail'), value: detail }
      ]
    });
    // error-code: none — the helper's own debug line; each caller marks its code
    log.debug("Leaving Saml11Sso.samlError().");
  }

  // ---------------------------------------------------------------------------
  // A SIGNATURE THAT COULD NOT BE MADE (#1865): `saml2_sso.ts`'s answers,
  // for this profile's three doors. The failure was logged and audited
  // where it was detected (`SigningFailure.refuse()`), and the guard marked
  // its code. `saml/CLAUDE.md`, *A SIGNATURE THAT FAILED IS NOT A SIGNATURE
  // SWITCHED OFF*, argues each; none depends on the mode.
  // ---------------------------------------------------------------------------

  // The inter-site transfer service: the error page, and no form posted to
  // the relying party. SAML 1.1's browser profiles have no request and so
  // no error Response to send (the profile's own background says so), which
  // leaves the page as the one honest answer.
  private signingFailedPage(res, failure) {
    const { log } = this.deps;
    log.debug("Entering Saml11Sso.signingFailedPage(). " + failure.errorCode);
    // error-code: none — the guard marked the failure's own code on `res`
    this.samlError(res, HttpStatus.INTERNAL_SERVER_ERROR,
                   'The ' + failure.what + ' could not be signed',
                   'This identity provider could not sign the ' +
                   failure.what + ', so it sent nothing to the relying ' +
                   'party. Why is in the log, under the code the failure ' +
                   'was recorded with.',
                   'signingFailed',
                   { pageKey: 'signingFailed', caseBackgroundOnly: true });
    log.debug("Leaving Saml11Sso.signingFailedPage().");
  }

  // The responder: a <samlp:Response> carrying samlp:Responder and NO
  // assertion, UNSIGNED. The SOAP binding's channel is the relying party's
  // own connection to this service (saml-bindings-1.1 section 3.1), an
  // artifact's caller was authenticated before anything was built, and a
  // Response with nothing in it carries nothing a signature would protect;
  // signing it would fail the same way. The artifact is spent: the
  // assertion it stood for is not released unsigned on a second try either.
  private soapSigningFailed(req, res, failure) {
    const { firstByLocal, log, logArtifact } = this.deps;
    log.debug("Entering Saml11Sso.soapSigningFailed().");
    let inResponseTo = '';
    try {
      const doc = new DOMParser().parseFromString(
        typeof req.body === 'string' ? req.body : '', 'text/xml');
      const request = firstByLocal(doc, 'Request');
      inResponseTo = request ? request.getAttribute('RequestID') || '' : '';
    } catch (e) {
      // The body was read once already; an answer without InResponseTo is
      // still the answer.
      log.debug("Caught in Saml11Sso.soapSigningFailed(): " +
                ((e && e.message) || e));
    }
    const built = this.responseXml({
      // error-code: none — the SigningFailure's code is on the response
      status: STATUS_RESPONDER, inResponseTo: inResponseTo,
      statusMessage: 'the identity provider could not sign its answer, so ' +
                     'none is given' });
    const envelope = this.soapEnvelope(
      SamlModel.hold('saml11.Response', built.xml, 'SAML 1.1 Response'));
    logArtifact('SAML 1.1 Response', 'as returned over SOAP after a ' +
                'signing failure', envelope);
    res.status(HttpStatus.OK)
       .type('text/xml; charset=utf-8')
       .set('Cache-Control', 'no-store')
       .send(envelope);
    log.debug("Leaving Saml11Sso.soapSigningFailed(). " + failure.errorCode);
  }

  // The metadata routes: a 500 and no document (`saml2_sso.ts`'s
  // `metadataSigningFailed()`, which is the one document's answer).
  private metadataSigningFailed(res, failure) {
    const { log } = this.deps;
    log.debug("Entering Saml11Sso.metadataSigningFailed().");
    require('./saml2_sso').metadataSigningFailed(res, failure);
    log.debug("Leaving Saml11Sso.metadataSigningFailed().");
  }

  // --- signing ---------------------------------------------------------------
  // **A SAML 1.1 `<samlp:Response>` PUTS ds:Signature FIRST, and that is a
  // THIRD position for the same element in this one service.** The 1.1 schema's
  // ResponseAbstractType opens its sequence with `ds:Signature?`, so the
  // signature precedes `<samlp:Status>`. Counting what this repository now
  // contains: a SAML 1.1 ASSERTION signs last (saml11.ts, and xml-crypto's
  // default is right for once), a SAML 1.1 RESPONSE signs first, a SAML 2.0
  // protocol message signs after `<saml:Issuer>`, and a metadata
  // EntityDescriptor signs first. Getting one wrong produces a document that
  // verifies here and that a strict parser rejects, which is the worst of both
  // outcomes.
  //
  // The other half is the ID ATTRIBUTE. SAML 1.1 spells it `ResponseID` on a
  // Response and `AssertionID` on an assertion, and xml-crypto's reference
  // resolution knows about `Id`, `ID` and `id` only. SIGNING does not care —
  // the digest is computed over the node an xpath selected — but VERIFICATION
  // does, and a verifier that is not told resolves `#_abc` to nothing and
  // reports a perfectly good signature as broken. That cost `wsfed.ts` a
  // debugging session, and it is why both signers here and the mock relying
  // party (deleted, #592) used to thread an `idAttribute` argument around.
  // **NONE OF THEM DOES NOW**: `common/crypto.js` resolves `AssertionID`, `ResponseID`,
  // `RequestID` and `ID` from the document itself, so there is no argument left
  // to pass and no way to pass it wrongly.
  // Async since #1955 P8 follow-up: `stsCrypto.signXmlOffLoop()`, which
  // signs a realm key in the HSM off the event loop and a software key in
  // place, the same bytes as `signXml()`.
  private async signDocument(xml, rootLocalName, id, placement) {
    const { STS, documentSettings, log, stsCrypto } = this.deps;
    log.debug("Entering Saml11Sso.signDocument(). root=" + rootLocalName +
              ", placement=" +
              placement);
    // **THE `idAttribute` PARAMETER IS GONE AND ITS ABSENCE IS THE POINT.** It
    // used to carry a long warning: xml-crypto's ensureHasId() looks for the
    // first of `Id`, `ID`, `id` on the node being signed, and finding none —
    // `ResponseID` and `AssertionID` are none of them — it INVENTED `Id="_0"`
    // and rewrote the reference to match. A Browser/POST response is two signed
    // documents in one, so both got `Id="_0"` and xml-crypto then refused to
    // verify either, reporting its signature-wrapping guard on a document this
    // service built itself. Naming the attribute fixed it, and had to be got
    // right at each of the six signers independently.
    //
    // The shared signer resolves all four spellings natively. There is no list
    // to be told about, nothing is ever injected, and the caller cannot get it
    // wrong because there is no longer an argument to get wrong.
    // `saml/CLAUDE.md` records the original defect; this is what closed it for
    // good. The configured algorithms since 2026-09-12. See
    // saml/document_settings.ts.
    const how = documentSettings.signatureOptions();
    const signed = await stsCrypto.signXmlOffLoop(xml, {
      // The XML signing key (#42, D2): `STS.xml`, not the JOSE key — and
      // `STS.xmlSigner`, the one for the configured algorithm (#68).
      privateKeyPem: STS.xmlSigner.privateKeyPem,
      privateKey: STS.xmlSigner.privateKey,
      certPem: STS.xmlSigner.certPem,
      // The chain through the service Root in KeyInfo (#1064).
      keyInfoXml: helpers.xmlSignerKeyInfo(STS.xmlSigner),
      sigAlg: how.sigAlg,
      c14nAlg: how.c14nAlg,
      placement: placement === 'append'
        ? stsCrypto.PLACEMENT.LAST : stsCrypto.PLACEMENT.FIRST,
      refUri: id ? ('#' + id) : '',
      what: 'SAML 1.1 ' + rootLocalName
    });
    log.debug("Leaving Saml11Sso.signDocument(). " + signed.length +
              " characters.");
    return signed;
  }

  // --- what a session says ---------------------------------------------------
  // The shape this file has always used, over the one shared reading. See the
  // note in the vocabulary above.
  private authnMethodFor(session) {
    const { authnContext, log } = this.deps;
    log.debug("Entering Saml11Sso.authnMethodFor().");
    const read = authnContext.forSession(session);
    log.debug("Leaving Saml11Sso.authnMethodFor(). " + read.kind + ".");
    return { method: read.saml11, multiFactor: read.multiFactor,
             hardwareKey: read.hardwareKey, kind: read.kind };
  }

  private attributesFor(sessionUser, authnMethod, authnInstant) {
    const { log, personAttributes } = this.deps;
    log.debug("Entering Saml11Sso.attributesFor(). user=" +
              sessionUser.username);
    // THE PERSON, with absent facts left OUT (2026-09-12). Development is the
    // list it always was; product takes the persona facts off the directory
    // entry or omits them. See saml/person_attributes.ts.
    const user = personAttributes.personFor(sessionUser);
    const attributes = personAttributes.withoutAbsent([
      { namespace: CLAIM_NS, name: 'name', value: user.username },
      { namespace: CLAIM_NS, name: 'givenname', value: user.given_name },
      { namespace: CLAIM_NS, name: 'surname', value: user.family_name },
      { namespace: CLAIM_NS, name: 'emailaddress', value: user.email },
      { namespace: CLAIM_NS, name: 'nameidentifier', value: user.sub },
      // The UPN and the mail address are the same string here because userFor()
      // mints one address, and inventing a second identifier that differed
      // would be a distinction with nothing behind it. The same note wsfed.ts's
      // claimsFor() carries, for the same reason.
      { namespace: CLAIM_NS, name: 'upn', value: user.email },
      { namespace: MS_CLAIM_NS, name: 'authenticationmethod',
        value: authnMethod },
      { namespace: MS_CLAIM_NS, name: 'authenticationinstant',
        value: authnInstant },
      { namespace: MACE_NS, name: MACE_PREFIX + 'uid', value: user.username },
      { namespace: MACE_NS, name: MACE_PREFIX + 'mail', value: user.email },
      { namespace: MACE_NS, name: MACE_PREFIX + 'givenName',
        value: user.given_name },
      { namespace: MACE_NS, name: MACE_PREFIX + 'sn',
        value: user.family_name },
      { namespace: MACE_NS, name: MACE_PREFIX + 'displayName',
        value: user.name }
    ]);
    log.debug("Leaving Saml11Sso.attributesFor(). " + attributes.length +
              " attribute(s).");
    return attributes;
  }

  // The NameIdentifier VALUE. Shorter than the 2.0 module's equivalent because
  // two of the three cases it handles cannot arise here: SAML 1.1 has no
  // `transient` or `persistent` format to answer, so there is no opaque
  // identifier to derive and no lie to avoid telling.
  private nameIdValueFor(format, session) {
    const { log, personAttributes } = this.deps;
    log.debug("Entering Saml11Sso.nameIdValueFor(). format=" + format);
    const username = (session.user && session.user.username) || '';
    if (format === SamlModel.term('saml11.nameIdFormat', 'emailAddress')) {
      // Off the directory in product, invented in development; the username
      // when neither has one, which is what this always fell back to.
      log.debug("Leaving Saml11Sso.nameIdValueFor(). The mail address.");
      return personAttributes.personFor(session.user).email || username;
    }
    if (format === SamlModel.term('saml11.nameIdFormat',
                                  'windowsDomainQualifiedName')) {
      // `domain\user`, which is what the format means and what a relying party
      // asking for it is going to try to split on a backslash.
      log.debug("Leaving Saml11Sso.nameIdValueFor(). A Windows domain " +
                "qualified name.");
      return 'IYASTS\\' + username;
    }
    if (format ===
        SamlModel.term('saml11.nameIdFormat', 'x509SubjectName')) {
      log.debug("Leaving Saml11Sso.nameIdValueFor(). An X.509 subject name.");
      return 'CN=' + username;
    }
    log.debug("Leaving Saml11Sso.nameIdValueFor(). The username.");
    return username;
  }

  // --- building the response
  // -------------------------------------------------- A `<samlp:Response>`,
  // with or without an assertion in it. One builder for the success and the
  // failure alike, because the two differ by exactly one child element and a
  // status code — and because an error response that took a different code path
  // is an error response nobody ever looks at.
  //
  // THREE attributes here are 1.1-only and each is worth naming, because a
  // reader who knows 2.0 will look for the wrong spelling of all three:
  //
  //   ResponseID what 2.0 calls `ID`, and what the signature's reference has
  //                  to resolve through.
  //   Recipient      the assertion consumer this is being delivered TO. Section
  //                  4.2.1.4 requires it for Browser/POST and it is what stops
  //                  a response being replayed at a different relying party.
  //                  SAML 2.0 spells the same idea `Destination` on the
  //                  Response and `Recipient` inside SubjectConfirmationData.
  //   InResponseTo present ONLY when answering a SOAP request. It MUST be
  //   absent
  //                  in Browser/POST, because there was no request — writing
  //                  one there names a RequestID nobody minted.
  // ---------------------------------------------------------------------------
  // THE FIVE SETTINGS ON THIS PAGE ARE PER RELYING PARTY, AND THIS IS THE ONE
  // PLACE THAT IS DECIDED. The same arrangement saml2_sso.ts has, argued there;
  // what is different here is which string identifies the application. SAML 1.1
  // has no request message, so a relying party cannot name itself in the
  // protocol — `rpId` is what this service worked out from Shibboleth's
  // providerId, the path segment, or the TARGET's origin, and it is the string
  // the registry files this application under. It is therefore the right key,
  // and it is the ONLY one available.
  //
  // `opts.rpId` and never `opts.providerId`: the second is THIS identity
  // provider's own name (the realm's issuer, #523), which is no relying
  // party's and would find no entry.
  private settingFor(rpId, key) {
    const { applications, config, log } = this.deps;
    log.debug("Entering Saml11Sso.settingFor().");
    log.debug("Leaving Saml11Sso.settingFor().");
    return applications.settingFor(rpId, key, config);
  }

  // Async since #1955 P8 follow-up: signDocument()'s reason.
  private async buildResponse(opts) {
    const { log, logArtifact } = this.deps;
    // `opts.rp` is the relying party; see settingFor() above.
    log.debug("Entering Saml11Sso.buildResponse(). status=" + opts.status);
    const built = this.responseXml(opts);
    const id = built.id;
    const xml = built.xml;
    logArtifact('SAML 1.1 Response', 'before signing', xml);
    if (!this.settingFor(opts.rp || '', 'saml11.signResponse')) {
      log.debug("Leaving Saml11Sso.buildResponse(). Unsigned: " +
                "saml11.signResponse is off.");
      return { xml: SamlModel.hold('saml11.Response', xml,
                                   'SAML 1.1 Response'),
               id: id, signed: false };
    }
    try {
      // 'prepend' — ds:Signature is the FIRST child of a 1.1 Response. See
      // signDocument()'s header, where all four positions in this service are
      // counted.
      const signed = await this.signDocument(xml, 'Response', id, 'prepend');
      logArtifact('SAML 1.1 Response', 'after signing', signed);
      log.debug("Leaving Saml11Sso.buildResponse(). Signed.");
      return { xml: SamlModel.hold('saml11.Response', signed,
                                   'SAML 1.1 Response'),
               id: id, signed: true };
    } catch (e) {
      log.debug("Caught in Saml11Sso.buildResponse(): " +
                ((e && e.message) || e));
      // THROWN, NOT SENT UNSIGNED (#1865). It was returned unsigned until
      // #1865, on the argument that a relying party would reject it;
      // sstc-saml-bindings-1.1 section 4.1.2.4 says the Browser/POST
      // Response MUST be signed exactly because one may not. The route's
      // guard answers instead, in every mode: the error page on the
      // inter-site transfer service, a Responder status with no assertion
      // on the responder (`soapSigningFailed()`).
      const failure = SigningFailure.refuse('STS-SAML-0033',
        'SAML 1.1 Response', e, { protocol: 'SAML 1.1',
                                  target: opts.rp || '' });
      log.debug("Leaving Saml11Sso.buildResponse(). Not signed, so not " +
                "sent.");
      throw failure;
    }
  }

  // The <samlp:Response> up to its signature: its ResponseID and its XML.
  private responseXml(opts) {
    const { genId, iso, log, xmlEscape } = this.deps;
    log.debug("Entering Saml11Sso.responseXml().");
    const id = genId();
    // The attributes and children in the model's order (#1579).
    const xml =
      '<samlp:Response xmlns:samlp="' + NS_SAMLP + '" xmlns:saml="' + NS_SAML +
        '"' +
        SamlModel.attributes('saml11.Response', {
          responseId: id, issueInstant: iso(0), recipient: opts.recipient,
          inResponseTo: opts.inResponseTo }) + '>' +
        SamlModel.children('saml11.Response', {
          status: '<samlp:Status>' + SamlModel.children('saml11.Status', {
            statusCode: '<samlp:StatusCode ' +
              'Value="' + xmlEscape(opts.status) + '"/>',
            statusMessage: opts.statusMessage
              ? '<samlp:StatusMessage>' + xmlEscape(opts.statusMessage) +
                '</samlp:StatusMessage>'
              : '' }) +
            '</samlp:Status>',
          assertion: opts.assertion || '' }) +
      '</samlp:Response>';
    log.debug("Leaving Saml11Sso.responseXml().");
    return { id: id, xml: xml };
  }

  // The assertion, from the one builder. Everything the browser profiles
  // require of it and nothing this file decided for itself — see decision 7.
  // Async since #1955 P8 follow-up: the builder's async twin signs a realm
  // key in the HSM off the event loop.
  private async buildAssertionFor(ctx) {
    const { CONFIRMATION_ARTIFACT, CONFIRMATION_BEARER,
            NAMEID_FORMAT_UNSPECIFIED, buildSaml11AssertionAsync, config,
            log } = this.deps;
    log.debug("Entering Saml11Sso.buildAssertionFor(). rp=" + ctx.rpId +
              ", profile=" +
              ctx.profile);
    const session = ctx.session;
    const user = session.user;
    const how = this.authnMethodFor(session);
    // The asked EAP class, when the session earned it (#736). '' keeps the
    // method this assertion has always carried.
    const askedMethod = PhishingResistance.assertionUri(
      session, ctx.requestedUris);
    const method = askedMethod || how.method;
    // READ AS IT STANDS (#39, 2026-11-15): the row's `min: 1` bounds it, and
    // `|| 60` turned a value nothing refused into an hour; see the row.
    const lifetimeMin = Number(this.settingFor(
      ctx.rpId, 'saml11.assertionLifetimeMin'));
    // The relying party's saml11NameIdFormat, else saml11.nameIdFormat:
    // SAML 1.1 has no request message to ask for a format in.
    const format = String(this.settingFor(ctx.rpId, 'saml11.nameIdFormat') ||
                          NAMEID_FORMAT_UNSPECIFIED);
    // When they authenticated, read through the `Session` concept (#1579).
    const authnInstant = new Date((authn.sessionView(session).authTime || 0) *
                                  1000).toISOString();
    const assertion = await buildSaml11AssertionAsync({
      // The sign-on session (#1072): its chosen dynamic roles.
      sessionId: session.id,
      subject: user.username,
      audience: ctx.rpId,
      lifetimeMin: lifetimeMin,
      authnMethod: method,
      authnInstant: authnInstant,
      issuer: ctx.providerId,
      nameIdFormat: format,
      nameIdValue: this.nameIdValueFor(format, session),
      // The NameQualifier is this identity provider's own providerID, which is
      // what a Shibboleth service provider keys its attribute resolution off.
      nameQualifier: ctx.providerId,
      // DECISION 2. The profile IS the confirmation method, and the two are not
      // interchangeable.
      confirmationMethod: ctx.profile === 'artifact' ? CONFIRMATION_ARTIFACT :
                          CONFIRMATION_BEARER,
      // Section 4.2 asks the identity provider to record where the browser was.
      // It is the one element in the assertion written from the HTTP request
      // rather than from the session, and it is omitted entirely when there is
      // nothing to say rather than written empty.
      subjectLocality: ctx.locality,
      // The Browser/POST single-use policy: the assertion travels through the
      // browser, so the relying party is told not to keep it. Not set for the
      // artifact profile, where the assertion never passes through the browser
      // and caching it is the relying party's business. A realm turns it off
      // with `saml11.doNotCacheCondition` (#189): the profile does not ask for
      // it, and the Shibboleth SP's stock policy refuses it.
      doNotCache: ctx.profile === 'post' &&
                  !!config.value('saml11.doNotCacheCondition'),
      attributes: this.attributesFor(user, method, authnInstant),
      sign: this.settingFor(ctx.rpId, 'saml11.signAssertion')
    });
    log.debug("Leaving Saml11Sso.buildAssertionFor(). " + assertion.length +
              " characters.");
    return assertion;
  }

  // Remember an assertion by its AssertionID, for <samlp:AssertionIDReference>.
  // Oldest out first when the cache is full — a Map iterates in insertion
  // order, which makes this three lines rather than a data structure.
  private rememberAssertion(xml) {
    const { log } = this.deps;
    log.debug("Entering Saml11Sso.rememberAssertion().");
    const m = /\bAssertionID="([^"]+)"/.exec(xml);
    if (!m) {
      // Nothing to key on. It cannot happen with an assertion this service
      // built, and if it ever does the reference lookup simply misses rather
      // than this throwing inside a sign-in.
      log.debug("rememberAssertion(): no AssertionID, so it is not cached.");
      log.debug("Leaving Saml11Sso.rememberAssertion().");
      return '';
    }
    // ITS OWN LIFETIME (#614): the NotOnOrAfter of its Conditions, which
    // every assertion this service builds carries; the setting only when one
    // does not. Read off the XML rather than passed in, so the three callers
    // cannot disagree with the document about when it stops being valid.
    const until = /<(?:[A-Za-z_][\w.-]*:)?Conditions\b[^>]*?\bNotOnOrAfter="([^"]+)"/
      .exec(xml);
    const parsed = until ? Date.parse(until[1]) : NaN;
    const expires = isFinite(parsed) ? parsed
      : Date.now() + Number(config.value('saml11.assertionCacheTtlS')) * 1000;
    assertionsById.set(m[1], { xml: xml, expires: expires });
    const cap = this.assertionCacheMax();
    while (assertionsById.size > cap) {
      assertionsById.delete(assertionsById.keys().next().value);
    }
    log.debug("Leaving Saml11Sso.rememberAssertion().");
    return m[1];
  }

  // The Browser/POST form. `TARGET` travels beside `SAMLResponse` and is the
  // relying party's own state — SAML 1.1's equivalent of `RelayState`, and the
  // same rule applies to it: echoed byte for byte and never interpreted. An
  // identity provider that decoded and re-encoded it produces the same symptom
  // as a lost session.
  //
  // IN THE PERSON'S LANGUAGE (#539), the words only: `note.t` is the page's
  // translator. No language chooser: the page is drawn mid-flow and no GET
  // redraws it without issuing again — it is on screen for an instant.
  private postProfilePage(destination, message, target, note, hold?,
                          req?) {
    const { log, xmlEscape } = this.deps;
    log.debug("Entering Saml11Sso.postProfilePage(). destination=" +
              destination);
    const t = note.t;
    // Cancel sits outside the form so it does not post the response
    // (ASVS 5.0.0 3.7.3, #2518). Absent unless the notice holds.
    const inner = '<h1>' + xmlEscape(note.title) + '</h1>' +
      '<p class="sub">' + note.sub + '</p>' +
      '<form method="post" action="' + xmlEscape(destination) + '" ' +
        'id="saml11-form"><input type="hidden" name="SAMLResponse" ' +
        'value="' + xmlEscape(message) + '">' +
        (target ?
         '<input type="hidden" name="TARGET" value="' + xmlEscape(target) +
         '">' :
         '') +
        '<div class="row"><button type="submit">' +
        t.html('handoff.common.continueToRp') +
        '</button></div>' +
      '</form>' +
      (hold ? RedirectNotice.rememberControl(req, t, String(destination),
                                             'saml11-form') +
              RedirectNotice.cancelMarkup(t) : '') +
      '<div class="meta">' +
      '<div>' + t.html('handoff.common.postingTo',
                       { destination: destination }) + '</div>' +
      '<div>' + t.html('handoff.common.field',
                       { field: 'SAMLResponse', length: message.length }) +
      '</div><div>' +
      (target ? t.html('handoff.saml11.targetEchoed', { target: target })
              : t.html('handoff.saml11.targetNone')) +
      '</div><div>' +
      (hold
        ? t.html('handoff.common.leaving.held')
        : t.html('handoff.common.autopost',
                 { script: BASE_PATH + '/autopost.js' })) +
      '</div></div>';
    log.debug("Leaving Saml11Sso.postProfilePage().");
    return inner;
  }

  private sendPostProfile(res, title, inner, t, hold?) {
    const { app, log } = this.deps;
    log.debug("Entering Saml11Sso.sendPostProfile().");
    // ITS ONE SCRIPT BY ITS HASH AND THIS RESPONSE'S NONCE (ASVS 5.0.0
    // 3.4.3, #2402), drawn here after the body and the policy built from
    // what was drawn, never from the page, which carries the TARGET.
    // Not drawn while the notice holds (ASVS 5.0.0 3.7.3, #2518), so no
    // unused nonce is issued. Off, or not a browser, the form still
    // submits itself.
    const scripts = hold ? null : ScriptIntegrity.scripts();
    const tag = scripts
      ? scripts.tag(BASE_PATH + '/autopost.js',
                    ScriptIntegrity.of(AUTOPOST_SCRIPT))
      : '';
    inner = inner + tag;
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
    log.debug("Leaving Saml11Sso.sendPostProfile().");
  }

  // ---------------------------------------------------------------------------
  // THE ARTIFACT (saml-bindings-1.1 section 3.2.2).
  //
  // **TYPE 0x0001, NOT 0x0004**, and the two are not the same layout with a
  // different number on the front:
  //
  //   TypeCode 0x0001, the only artifact type SAML 1.1 defines SourceID SHA-1
  //   of the ISSUER's providerID. Not a hash for security —
  //                   an INDEX, so a relying party talking to several identity
  //                   providers can tell whose artifact it is holding without
  //                   asking anybody
  //   AssertionHandle twenty random bytes, and the only part that is a secret
  //                   — in a service deployed as cells (#98 D10) its last
  //                   four are the minting cell's keyed tag, which is how
  //                   the responder at another cell finds it
  //                   (`saml_cells.ts`)
  //
  // FORTY-TWO BYTES, where a SAML 2.0 artifact is forty-four: 2.0 added a
  // two-byte EndpointIndex after the type code so that an identity provider
  // could publish several resolution services. SAML 1.1 has no such field, so
  // there is exactly one responder and its address has to come from the
  // metadata or from configuration. A relying party that assumes the 2.0 layout
  // reads this artifact's SourceID two bytes late and matches no identity
  // provider it knows.
  // ---------------------------------------------------------------------------
  private mintArtifact(providerId) {
    const { log } = this.deps;
    log.debug("Entering Saml11Sso.mintArtifact(). providerId=" + providerId);
    const header = Buffer.alloc(2);
    header.writeUInt16BE(0x0001, 0);
    const sourceId = stsCrypto.samlArtifactSourceId(providerId);
    const handle = samlCells.stampHandle(stsCrypto.randomBytes(20));
    const artifact = Buffer.concat([header, sourceId,
                                    handle]).toString('base64');
    log.debug("Leaving Saml11Sso.mintArtifact(). " + artifact.length +
              " base64 characters.");
    return artifact;
  }

  // IS THIS A TYPE 0x0001 ARTIFACT WHOSE SourceID NAMES A PROVIDER OTHER THAN
  // this realm's one issuer (#160, #523)? saml-bindings-1.1 section 4.1.1.6:
  // the SourceID is how a destination site finds the responder of the source
  // site that issued the artifact, so a responder answers only for its own
  // providerID — the realm's one issuer since #523, so what this refuses is
  // another ENTITY's (another realm's, or one minted at another base). A value that is not a 42-byte
  // type 0x0001 artifact names no SourceID, and is the unknown artifact it
  // looks like. `saml2_sso.ts`'s `isForeignArtifact()` is the 2.0 form.
  private isForeignArtifact(artifact): boolean {
    const { log } = this.deps;
    log.debug("Entering Saml11Sso.isForeignArtifact().");
    const bytes = Buffer.from(String(artifact || ''), 'base64');
    if (bytes.length !== 42 || bytes.readUInt16BE(0) !== 0x0001) {
      log.debug("Leaving Saml11Sso.isForeignArtifact(). Not a type 0x0001 " +
                "artifact.");
      return false;
    }
    const own = stsCrypto.samlArtifactSourceId(this.providerId());
    const foreign = !own.equals(bytes.subarray(2, 22));
    log.debug("Leaving Saml11Sso.isForeignArtifact(). " + foreign);
    return foreign;
  }

  // The page for an artifact that could not be stored (#614): the realm's
  // artifact store is full of unresolved artifacts. Nothing reaches the
  // relying party — SAML 1.1's browser profiles have no failure message to
  // send it at all (see `samlError()`), so the page is the only answer there
  // is, 503 as for any exhausted resource.
  private refuseFullArtifactStore(res, rpId) {
    const { log } = this.deps;
    log.debug("Entering Saml11Sso.refuseFullArtifactStore().");
    log.warn(errorCodes.tag('STS-SAML-0110') + 'saml11: no artifact could ' +
             'be issued for "' + (rpId || '(unnamed)') + '": the realm ' +
             'already holds saml11.maxArtifacts (' +
             config.value('saml11.maxArtifacts') + ') unresolved ' +
             'artifacts, and a full store refuses rather than forget one.');
    errorCodes.mark(res, 'STS-SAML-0110');
    this.samlError(res, HttpStatus.SERVICE_UNAVAILABLE, 'Busy — SAML 1.1',
      'This service is holding as many unresolved SAML 1.1 artifacts as it ' +
      'is configured to (saml11.maxArtifacts), so it cannot issue another ' +
      'one until some are resolved or expire. Nothing was sent to the ' +
      'relying party. Try again shortly.', undefined, { rp: rpId });
    log.debug("Leaving Saml11Sso.refuseFullArtifactStore().");
  }

  // Answers false, and stashes nothing, when the realm's store is full of
  // unresolved artifacts (`saml11.maxArtifacts`); the caller refuses.
  private stashArtifact(artifact, detail): boolean {
    const { log } = this.deps;
    log.debug("Entering Saml11Sso.stashArtifact().");
    // Off the relying party this artifact was minted FOR, which `detail`
    // already carried before this was per application.
    const ttlS = Number(this.settingFor(detail.rpId || '',
                                        'saml11.artifactTtlS'));
    // `|| 300` used to follow the read, which turned a configured 0 — an
    // artifact that expires the moment it is minted, a legitimate negative test
    // — into five minutes (2026-09-12). Only a value that is not a number at
    // all falls back.
    const ttlSUsable = isFinite(ttlS) && ttlS >= 0 ? ttlS : 300;
    // The sweep first, so the bound below counts only what is still live.
    artifacts.forEach((v, k) => {
      if (v.expires < Date.now()) {
        artifacts.delete(k);
      }
    });
    // THE BOUND (#614): refuse, never evict. The registry logs the refusal
    // (STS-CORE-0097) at most once a minute; the caller marks its own code.
    const room = cacheRegistry.makeRoom(artifacts, maxArtifacts(), {
      policy: 'refuse', counter: artifactsCount, name: 'saml11.artifacts',
      setting: 'saml11.maxArtifacts'
    });
    if (!room.ok) {
      log.debug("Leaving Saml11Sso.stashArtifact(). The store is full.");
      return false;
    }
    // THE DIGEST IS THE KEY (#614); the artifact itself goes to the browser
    // and nowhere else.
    artifacts.set(stsCrypto.credentialDigest(artifact),
                  Object.assign({ expires: Date.now() + ttlSUsable * 1000 },
                                detail));
    log.debug("Leaving Saml11Sso.stashArtifact().");
    return true;
  }

  // Deliver a built assertion to a relying party, on whichever profile was
  // chosen. The two profiles differ in WHAT travels through the browser — the
  // assertion itself, or a reference to it — which is the whole distinction
  // between them.
  // Async since #1955 P8 follow-up: the Response is signed off the event
  // loop for a realm key in the HSM.
  private async deliver(res, opts) {
    const { log } = this.deps;
    log.debug("Entering Saml11Sso.deliver(). profile=" + opts.profile);
    if (opts.profile === 'artifact') {
      const artifact = this.mintArtifact(opts.providerId);
      // The ASSERTION is stashed, not a Response — decision 3. The Response is
      // built at resolution time so it can carry InResponseTo and a Recipient
      // naming the SOAP caller.
      const stashed = this.stashArtifact(artifact, {
        assertion: opts.assertion, rpId: opts.rpId, providerId: opts.providerId,
        // BOTH NAMES THE RELYING PARTY HAD IN THIS FLOW. `scopedId` is the
        // `{rp}` segment the browser arrived on and is what the responder is
        // reached at later; `rpId` may be the `providerId` parameter instead.
        // Recorded at MINT TIME rather than worked out at resolution, so an
        // artifact's fate depends on the flow that produced it and not on
        // what the application registry says minutes afterwards.
        scopedId: opts.scopedId,
        subject: opts.subject, createdAt: Date.now()
      });
      if (!stashed) {
        this.refuseFullArtifactStore(res, opts.rpId);
        log.debug("Leaving Saml11Sso.deliver(). The artifact store is full.");
        return;
      }
      let url = opts.destination +
        (opts.destination.indexOf('?') >= 0 ? '&' : '?') +
        'SAMLart=' + encodeURIComponent(artifact);
      if (opts.target) {
        url += '&TARGET=' + encodeURIComponent(opts.target);
      }
      log.info('saml11: artifact ' + artifact.slice(0, 12) + '… stands for ' +
          'an assertion for ' +
               (opts.rpId || '(unnamed)') + '; it is resolvable once, at ' +
          RESPONDER_PATH + '.');
      // 303, not 302: this may follow a POST, and a 307 would repeat that body
      // at the relying party. The same reasoning authn.js's returnToCaller()
      // writes down at length. A browser document navigation stops on the
      // notice instead (ASVS 5.0.0 3.7.3, #2518).
      if (!RedirectNotice.redirect(res, HttpStatus.SEE_OTHER, url)) {
        res.set('Cache-Control', 'no-store').redirect(HttpStatus.SEE_OTHER,
                                                      url);
      }
      log.debug("Leaving Saml11Sso.deliver(). By artifact.");
      return;
    }
    const response = await this.buildResponse({
      status: STATUS_SUCCESS, rp: opts.rpId,
      // Recipient, and NO InResponseTo: there was no request. See
      // buildResponse().
      recipient: opts.destination,
      assertion: opts.assertion
    });
    // THE PAGE'S LANGUAGE (#539): the relying party's (its providerId is the
    // application a locale policy names) and the person's. A note with
    // `words` is translated by them.
    const t = PageLocale.forPage({ application: opts.providerId ||
                                     opts.rpId || '',
                                   username: opts.subject || '' });
    const note = Object.assign({}, opts.note,
                               opts.note.words ? opts.note.words(t) : {},
                               { t: t });
    const hold = RedirectNotice.holds(res.req,
                                      String(opts.destination || ''));
    this.sendPostProfile(res, note.title,
                         this.postProfilePage(opts.destination,
                                              Buffer.from(response.xml, 'utf8')
                                                    .toString('base64'),
                                              opts.target, note, hold,
                                              res.req), t,
                         hold);
    log.debug("Leaving Saml11Sso.deliver(). By form POST.");
  }

  // ---------------------------------------------------------------------------
  // THE INTER-SITE TRANSFER SERVICE.
  //
  // SAML 1.1's name for the endpoint a browser is sent to in order to be signed
  // in. The whole of the profile's front half is here and it runs in four steps
  // rather than the 2.0 module's five, because the step that module spends most
  // of its length on — reading a request message and deciding what it asked for
  // — does not exist in this protocol:
  //
  //   1. read the parameters, and work out who this is for
  //   2. work out where the answer goes
  //   3. get a session, which may mean going to the sign-in screen and back
  //   4. build the assertion and deliver it on the chosen profile
  //
  // **THIS ENDPOINT NEEDS NO POST-TO-GET DANCE, and that is worth stating
  // because the 2.0 module's decision 2 is one of the most load-bearing
  // paragraphs in the directory.** That profile has to hold an AuthnRequest and
  // 303 to a GET, because the HTTP POST binding delivers the request as a
  // CROSS-SITE FORM POST, which `SameSite=Lax` keeps the session cookie off. A
  // SAML 1.1 flow arrives as a top-level GET navigation — a link, a redirect
  // from the relying party, a bookmark — which Lax does carry. So the session
  // is visible on the first request and there is nothing to stash. The POST
  // route below exists only because somebody's relying party will post a form
  // at it anyway, and answering that with a 405 would be a worse mock than
  // reading it.
  // ---------------------------------------------------------------------------
  private localityOf(req) {
    const { log } = this.deps;
    log.debug("Entering Saml11Sso.localityOf().");
    // `req.ip` carries the proxy's address when one is in front and
    // `global.trustProxy` is off, which is the ordinary state here. It is
    // written into the assertion as what THIS SERVICE SAW, which is the only
    // honest thing it could be, and the log says so rather than the assertion
    // pretending otherwise.
    const address = String(req.ip ||
                           (req.connection && req.connection.remoteAddress) ||
                           '');
    if (!address) {
      log.debug("Leaving Saml11Sso.localityOf().");
      return null;
    }
    // ::ffff:127.0.0.1 is how node reports an IPv4 client on a dual-stack
    // socket. Written as the IPv4 address a person would recognise, because a
    // SubjectLocality nobody can match against their own logs is decoration.
    log.debug("Leaving Saml11Sso.localityOf().");
    return { ipAddress: address.replace(/^::ffff:/, '') };
  }

  // Which profile to use: the binding registered for the `shire`, and
  // otherwise `saml11.defaultProfile`. SAML 1.1 has no way for a relying
  // party to ask in the protocol itself — in 2.0 this comes off the
  // AuthnRequest's ProtocolBinding — so the assertion consumer it names is
  // what decides, as in a Shibboleth identity provider and in the UK
  // federation's profile (each AssertionConsumerService location carries
  // the profile bound to it). The non-spec `profile` parameter that used to
  // come first is gone: one that disagreed with the shire's binding sent an
  // assertion over a profile that consumer does not answer.
  private profileFor(params, rpId?) {
    const { config, log } = this.deps;
    log.debug("Entering Saml11Sso.profileFor().");
    // THE SHIRE'S REGISTERED BINDING (#189). A relying party whose metadata
    // was consumed publishes each assertion consumer service WITH its
    // profile — Shibboleth's /SAML/POST as browser-post and /SAML/Artifact
    // as artifact-01 — so the `shire` it sends says which profile it wants
    // as surely as a SAML 2.0 ProtocolBinding does. That is how a Shibboleth
    // identity provider answers it, and the setting's default below sent a
    // POST form to an artifact consumer until #189.
    const shire = String(params.shire || '');
    if (shire && rpId) {
      const fields = this.fieldsOf(rpId);
      const listed = Array.isArray(fields.samlAcsEndpoint)
        ? fields.samlAcsEndpoint
        : (fields.samlAcsEndpoint ? [fields.samlAcsEndpoint] : []);
      const match = listed.map(function (value) {
        const parts = String(value).trim().split(/\s+/);
        return { binding: parts[2] || '', location: parts.slice(3).join(' ') };
      }).find(function (one) {
        return one.location === shire &&
               (one.binding === PROFILE_POST ||
                one.binding === PROFILE_ARTIFACT);
      });
      if (match) {
        const profile = match.binding === PROFILE_ARTIFACT ? 'artifact'
                                                           : 'post';
        log.debug("Leaving Saml11Sso.profileFor(). " + profile + ", the " +
                  "shire's registered binding.");
        return { profile: profile, from: 'shire' };
      }
    }
    const dflt = String(config.value('saml11.defaultProfile') || 'post');
    log.debug("Leaving Saml11Sso.profileFor(). " + dflt + ", the configured " +
        "default.");
    return { profile: dflt === 'artifact' ? 'artifact' : 'post',
             from: 'setting' };
  }

  // THE DEFAULT ASSERTION CONSUMER of a relying party's consumed metadata,
  // among those bound to a SAML 1.1 browser profile: isDefault="true", else
  // the first not marked false, else the first (saml-metadata-2.0-os section
  // 2.2.3). '' when the metadata bound none to either profile.
  private defaultConsumerOf(fields) {
    const { log } = this.deps;
    log.debug("Entering Saml11Sso.defaultConsumerOf().");
    const listed = Array.isArray(fields.samlAcsEndpoint)
      ? fields.samlAcsEndpoint
      : (fields.samlAcsEndpoint ? [fields.samlAcsEndpoint] : []);
    const candidates = listed.map(function (value) {
      const parts = String(value).trim().split(/\s+/);
      return parts.length < 4 ? null : {
        isDefault: parts[1], binding: parts[2],
        location: parts.slice(3).join(' ')
      };
    }).filter(function (one) {
      return !!one && (one.binding === PROFILE_POST ||
                       one.binding === PROFILE_ARTIFACT);
    });
    const chosen = candidates.filter(function (one) {
      return one.isDefault === 'true';
    })[0] || candidates.filter(function (one) {
      return one.isDefault !== 'false';
    })[0] || candidates[0];
    log.debug("Leaving Saml11Sso.defaultConsumerOf(). " +
              (chosen ? chosen.location : '(none)'));
    return chosen ? chosen.location : '';
  }

  private interSiteTransfer(req, res) {
    const { applications, baseUrlOf, beginAuthentication, config, errorCodes,
            gate, log, mode, notePresented, randomId, returnAddress,
            sessionOf } = this.deps;
    log.debug("Entering Saml11Sso.interSiteTransfer(). method=" + req.method);
    if (this.refusedRepeat(req, res)) {
      log.debug("Leaving Saml11Sso.interSiteTransfer(). A repeated " +
                "parameter.");
      return;
    }
    const base = baseUrlOf(req);
    const params = this.paramsOf(req);
    const scoped = this.relyingPartyFromSegment(req.params.rp);
    if (this.refusedUnregistered(res, scoped, SSO_PATH + '/{rp}')) {
      log.debug("Leaving Saml11Sso.interSiteTransfer(). Not registered.");
      return;
    }

    // A flow being resumed after the sign-in screen. There is no request
    // document to restore — just the parameters the browser first arrived with.
    const held = params.fid ? pendingFlows.get(String(params.fid)) : null;
    if (params.fid && !held) {
      log.debug("Leaving Saml11Sso.interSiteTransfer(). The held flow had " +
                "expired.");
      errorCodes.mark(res, 'STS-SAML-0025');
      log.debug("Leaving Saml11Sso.interSiteTransfer().");
      return this.samlError(res, HttpStatus.BAD_REQUEST,
                            'This sign-in has expired',
        'A flow is held for ' + config.value('saml11.requestTtlMin') + ' ' +
        'minute(s) (saml11.requestTtlMin) while the browser is at the ' +
        'sign-in screen. Start again from the relying party.');
    }
    // SHIBBOLETH'S REQUEST PROFILE SPELLS IT `target` (#189). The
    // inter-site transfer service's own parameter is `TARGET`, and the
    // urn:mace:shibboleth:1.0:profiles:AuthnRequest profile — `providerId`,
    // `shire`, `target`, `time`, the request every real SAML 1.1 service
    // provider sends — spells it in lower case. Reading only `TARGET` sent
    // the Shibboleth SP 3 a Browser/POST form with no TARGET, which it
    // refuses ("Request missing SAMLResponse or TARGET form parameters"),
    // and an artifact redirect without one. The value is still echoed byte
    // for byte, under the response's own name.
    const arrived = held ? held.params : params;
    const carried = (!arrived.TARGET && arrived.target)
      ? Object.assign({}, arrived, { TARGET: arrived.target })
      : arrived;

    // --- step 1: is there a flow here at all ---------------------------------
    // TARGET is what makes this a browser profile request. `shire` alone counts
    // too: a Shibboleth service provider sends both, and one without the other
    // is a request that named where to send the assertion but not where to send
    // the person, which is worth answering rather than refusing.
    if (!carried.TARGET && !carried.shire && !carried.providerId) {
      log.debug("Leaving Saml11Sso.interSiteTransfer(). Nothing was asked " +
                "for, so it describes itself.");
      return this.sendPage(res, HttpStatus.OK,
                           'SAML 1.1 inter-site transfer service',
                           this.describeSsoPage(base, scoped));
    }


    // --- step 2: where does the answer go ------------------------------------
    // `shire` is Shibboleth's name for the assertion consumer service, and it
    // is the only thing in this protocol that carries one. Failing that: what
    // the registry recorded for this relying party, and failing THAT the flow
    // is refused — there was a mock relying party to fall back on until #592,
    // and there is nowhere real to deliver to now.
    //
    // **THAT PRECEDENCE IS DEVELOPMENT MODE'S (2026-09-12).** In product
    // (`mode.acceptsUnregisteredAddresses()` false) `shire` must be one of the
    // `samlAssertionConsumerService` values on the relying party's own entry,
    // compared exactly, and there is no mock fallback —
    // `saml/return_address.ts` is the rule, shared with SAML 2.0 and
    // WS-Federation. The relying party is therefore worked out FIRST in
    // product, because the registration that decides the address is its entry;
    // in development the old order is kept, where the address could inform a
    // GUESSED relying party.
    const knownFirst = this.fieldsOf(scoped.id);
    const recordedAcs = knownFirst.samlAssertionConsumerService;
    // With no shire, the DEFAULT consumer of the consumed metadata, as
    // saml-metadata-2.0-os section 2.2.3 defines it and SAML 2.0 already
    // reads it (Saml2Sso.registeredAcsFor()); the last hand-registered
    // address only when no metadata bound one to a SAML 1.1 profile.
    const recorded = this.defaultConsumerOf(knownFirst) ||
      (Array.isArray(recordedAcs)
        ? recordedAcs[recordedAcs.length - 1]
        : recordedAcs || '');
    let acsUrl = String(carried.shire || recorded || '');
    if (!mode.acceptsUnregisteredAddresses()) {
      const early = this.relyingPartyFor(carried, scoped,
                                         String(carried.shire || ''));
      // A RELYING PARTY NOBODY REGISTERED GETS NOTHING, IN PRODUCT (#496):
      // before its addresses are read, on a page, as the shire refusal
      // below is one. "Registered" is #494's word (`appRegisteredBy`), so an
      // entry a development sighting filed is refused like none.
      const earlyEntry: any = early.id ? applications.get(early.id) : null;
      if (!mode.issuesToUnregisteredApplications() &&
          (!earlyEntry || !String(earlyEntry.registeredBy || ''))) {
        log.info('saml11: refused a browser flow in product mode for "' +
                 (early.id || '(none)') + '": not a registered relying ' +
                 'party.');
        errorCodes.mark(res, 'STS-SAML-0105');
        log.debug("Leaving Saml11Sso.interSiteTransfer(). The relying " +
                  "party is not registered.");
        return this.samlError(res, HttpStatus.FORBIDDEN,
                              'That relying party is not ' +
                                        'registered',
          (early.id ? 'The relying party is "' + early.id + '" (' +
                      early.from + '), and no '
                    : 'Nothing in the request names a relying party, so no ') +
          'SAML 1.1 relying party is registered under it in this realm. In ' +
          'product mode this identity provider answers only a relying ' +
          'party registered ahead of time (the console, /admin-api, RFC ' +
          '7591 or an LDAP add under ou=applications); one that was only ' +
          'seen is not registered.', undefined,
          { rp: early.id, acs: carried.shire, target: carried.TARGET });
      }
      // Which of the entry's addresses count is
      // `applications.returnAddressesOf()`'s to say (2026-09-12): one a
      // development-mode request recorded is withheld here until it is
      // confirmed.
      const shireKnown = applications.returnAddressesOf(
        early.id ? this.fieldsOf(early.id) : {},
            'samlAssertionConsumerService');
      const where = returnAddress.resolve({
        requested: carried.shire,
        registered: shireKnown.registered,
        unconfirmed: shireKnown.unconfirmed,
        attribute: 'samlAssertionConsumerService',
        parameter: 'shire',
        application: early.id || '(no relying party named)'
      });
      if (!where.ok) {
        log.info('saml11: refused a browser flow for "' +
                 (early.id || '(none)') +
                 '": ' + where.why);
        log.debug("Leaving Saml11Sso.interSiteTransfer(). The assertion " +
                  "consumer is not registered.");
        errorCodes.mark(res, errorCodes.codeOf(where) || 'STS-SAML-0028');
        log.debug("Leaving Saml11Sso.interSiteTransfer().");
        return this.samlError(res, HttpStatus.BAD_REQUEST,
                              'That assertion consumer is not ' +
                                        'registered',
                              where.why, undefined,
          { rp: early.id, acs: carried.shire, target: carried.TARGET });
      }
      acsUrl = String(where.url);
    }
    // NOTHING NAMED AND NOTHING REGISTERED (#592): development had the mock
    // relying party to deliver to; with it gone there is nowhere, in either
    // mode, and saying so beats an "is not absolute" about an empty string.
    if (!acsUrl) {
      log.info('saml11: refused a browser flow: no shire, and no ' +
               'samlAssertionConsumerService registered.');
      errorCodes.mark(res, 'STS-SAML-0028');
      log.debug("Leaving Saml11Sso.interSiteTransfer(). Nowhere to deliver.");
      return this.samlError(res, HttpStatus.BAD_REQUEST,
                            'There is nowhere to send it',
        'The request named no shire, and the relying party has no ' +
        'samlAssertionConsumerService registered, so there is no address ' +
        'to deliver the response to. Send a shire, or register one on the ' +
        'relying party\'s entry (the console, POST ' +
        '/admin-api/applications/add, or an ldapmodify).', undefined,
        { target: carried.TARGET });
    }
    if (!/^https?:\/\//i.test(acsUrl)) {
      log.debug("Leaving Saml11Sso.interSiteTransfer(). The assertion " +
                "consumer URL is not absolute.");
      errorCodes.mark(res, 'STS-SAML-0029');
      log.debug("Leaving Saml11Sso.interSiteTransfer().");
      return this.samlError(res, HttpStatus.BAD_REQUEST,
                            'The assertion consumer URL must be ' +
                                      'absolute',
        'It is "' + acsUrl + '". The response is delivered there by form ' +
        'POST ' +
        'or as an artifact on a redirect, and a relative value addresses ' +
        'this service instead — which looks exactly like a relying party ' +
        'that ignored the response.', undefined,
        { acs: acsUrl, target: carried.TARGET });
    }

    const who = this.relyingPartyFor(carried, scoped, acsUrl);
    if (!who.id) {
      log.debug("Leaving Saml11Sso.interSiteTransfer(). Nothing names a " +
                "relying party.");
      errorCodes.mark(res, 'STS-SAML-0030');
      log.debug("Leaving Saml11Sso.interSiteTransfer().");
      return this.samlError(res, HttpStatus.BAD_REQUEST,
                            'Nothing here names a relying party',
        'SAML 1.1 has no request message, so there is no <saml:Issuer> for a ' +
        'relying party to identify itself in. This service takes the ' +
        'audience from the providerId parameter, from the {rp} path segment, ' +
        'or — failing both — from the origin of the TARGET. This request ' +
        'carried none of the three, and an assertion with no audience ' +
        'restriction is one any relying party would be entitled to accept.',
        undefined,
        { acs: acsUrl, target: carried.TARGET });
    }
    const rpId = who.id;
    const providerId = this.providerId();
    // THE PROFILE IS THE ONE BOUND TO WHERE THE ANSWER GOES: the consumer
    // resolved above, not only a `shire` the request named. With no shire
    // the answer goes to a registered consumer, and answering on another
    // profile than that consumer's sent a Browser/POST form to an artifact
    // consumer.
    const wanted = this.profileFor({ shire: acsUrl }, rpId);

    // WHO STARTED THIS, AND MAY THEY (#426, #711). SAML 1.1 has no request
    // message, so the only thing that tells the two apart is `shire`: the
    // Shibboleth 1.3 AuthnRequest profile (urn:mace:shibboleth:1.0:profiles:
    // AuthnRequest — `providerId`, `shire`, `target`, `time`) is the relying
    // party's own start and names where the assertion goes, and a link
    // carrying only a TARGET (and `providerId` or the path segment) is a
    // sign-in started HERE, which is what the inter-site transfer service
    // of section 4.1/4.2 always was. The first answers to
    // `saml11.spInitiatedSso` for that relying party (on by default), the
    // second to `saml11.idpInitiatedSso` (OFF by default, #426's decision 1);
    // `saml11SpInitiatedSso` / `saml11IdpInitiatedSso` on its entry override
    // each, read through settingFor().
    //
    // **THE SERVICE-PROVIDER SWITCH CLOSES A DOOR, IT PROVES NOTHING.** The
    // AuthnRequest profile's request is a plain unsigned URL, so anybody can
    // write one with a `shire` — and anybody can leave the `shire` off.
    // Turning the service-provider switch off refuses requests SHAPED like
    // the relying party's; it says nothing about where a request came from,
    // and a link without a `shire` is held to the other switch instead.
    //
    // Refused on a page, as every refusal in this profile is (samlError()'s
    // header): there is no request to answer. Before the relying party is
    // recorded and before the sign-in screen, so a refused link files no
    // sighting and makes nobody sign in.
    const spStarted = String(carried.shire || '') !== '';
    const startKey = spStarted ? 'saml11.spInitiatedSso'
                               : 'saml11.idpInitiatedSso';
    if (!this.settingFor(rpId, startKey)) {
      pendingFlows.delete(String(params.fid || ''));
      log.info('saml11: refused a ' + (spStarted
        ? 'relying-party-initiated (shire)' : 'identity-provider-initiated') +
        ' sign-in to "' + rpId + '": ' + startKey + ' is off for it.');
      errorCodes.mark(res, spStarted ? 'STS-SAML-0114' : 'STS-SAML-0113');
      log.debug("Leaving Saml11Sso.interSiteTransfer(). " + startKey +
                " is off.");
      return this.samlError(res, HttpStatus.FORBIDDEN, spStarted
        ? 'Sign-in started by this relying party is turned off'
        : 'Identity-provider-initiated sign-in is turned off for this ' +
          'relying party',
        spStarted
          ? startKey + ' is off for "' + rpId + '" (the realm setting, or ' +
            'saml11SpInitiatedSso on its entry), so a request carrying a ' +
            'shire — the Shibboleth AuthnRequest profile — is not answered ' +
            'for it. It can be signed in to only from a link here.'
          : startKey + ' is off for "' + rpId + '" (the realm setting, or ' +
            'saml11IdpInitiatedSso on its entry), so a link carrying only ' +
            'a TARGET is not answered for it. Start the sign-in from the ' +
            'relying party, or turn identity-provider-initiated sign-in on ' +
            'for it.', undefined,
        { rp: rpId, acs: acsUrl, target: carried.TARGET });
    }

    // THE RELYING PARTY, recorded now that the request has been understood and
    // before anything can go wrong at the sign-in screen. `counts: false`
    // because a browser arriving is not an authentication — the person may
    // never sign in — and counting one here would double every successful flow.
    this.recordRelyingParty({
      identifier: rpId,
      kind: RP_KIND,
      protocol: 'SAML 1.1',
      note: 'arrived at the SAML 1.1 inter-site transfer service' +
            (who.guessed ? ', and its identity was guessed from the TARGET'
                         : ''),
      counts: false,
      fields: {
        samlEntityId: rpId,
        samlAssertionConsumerService: acsUrl,
        samlResponseBinding: wanted.profile === 'artifact' ? PROFILE_ARTIFACT :
                                  PROFILE_POST
      }
    });

    // --- step 3: a session
    // ----------------------------------------------------
    const session = sessionOf(req);
    // The non-spec parameter (#736). Absent, this demand is nothing and the
    // assertion's AuthenticationMethod is unchanged.
    const askedUris = PhishingResistance.uriList(
      carried.authnContextClassRef);
    const eapDemand = PhishingResistance.signInFor(askedUris);
    const eapUnmet = !!session && !PhishingResistance.eapDemandMet(
      session, askedUris);
    // A LINK THAT ASKS FOR A FRESH SIGN-IN (#1072): `forceAuthn=true`, which
    // the portal's "Sign in again" adds so a person may choose dynamic
    // roles for this relying party. Only on the link itself: the return
    // carries the held `fid`, and goes on with the new sign-in.
    const forced = !held && String((req.query || {}).forceAuthn || '')
      .toLowerCase() === 'true';
    // And a required dynamic role the session chose nothing for (#1072):
    // single sign-on carries no new choice, so the person signs in again,
    // where the role step is drawn. Not on the held return.
    const roleOwed = !held && !!session && !forced &&
      typeof authn.roleChoiceOwed === 'function' &&
      authn.roleChoiceOwed(session, rpId);
    if (!session || forced || roleOwed) {
      // Hold the parameters and go to authn.js's screen. The return address is
      // a GET on this endpoint carrying the held id, so coming back runs this
      // function again from the top with a session in place.
      //
      // There is no ForceAuthn and no RequestedAuthnContext in the protocol
      // (decision 1). This branch is reached only when there is no session.
      // An existing session is stepped up below only when
      // authnContextClassRef names an EAP class (#736).
      const record = held || { id: randomId(18), params: carried };
      record.expires = Date.now() + this.requestTtlMs();
      if (eapDemand.eapOnly) {
        record.contextAt = Date.now();
      }
      pendingFlows.set(record.id, record);
      pendingFlows.forEach((v, k) => {
        if (v.expires < Date.now()) {
          pendingFlows.delete(k);
        }
      });
      const returnTo = req.path + '?fid=' + encodeURIComponent(record.id);
      const where = beginAuthentication({
        returnTo: returnTo,
        forceKey: eapDemand.forceKey,
        phishingClass: eapDemand.phishingClass,
        protocol: 'SAML 1.1',
        // The relying party id is this application's identifier in the
        // registry; see the same line in saml2_sso.ts. Note it may be GUESSED
        // here — SAML 1.1 has no request message — and a guess that matches no
        // entry simply federates nothing.
        application: rpId,
        presentsClientId: false,
        details: [
          { label: 'Relying party', value: rpId,
            note: who.guessed
              ? 'GUESSED from the origin of the TARGET — SAML 1.1 has no ' +
                'request message for a relying party to name itself in. It ' +
                'becomes the assertion\'s audience.'
              : 'from ' + who.from + '. It becomes the assertion\'s audience ' +
                                     'restriction.' },
          { label: 'Assertion consumer', value: acsUrl,
            note: mode.acceptsUnregisteredAddresses()
              ? 'where the assertion is delivered. Not checked against any ' +
                'registration in this mode.'
              : 'where the assertion is delivered, registered on the relying ' +
                'party\'s entry — which this mode requires.' },
          { label: 'Browser profile', value: wanted.profile === 'artifact'
              ? 'Browser/Artifact (section 4.1)' : 'Browser/POST (section 4.2)',
            note: wanted.from === 'shire'
              ? 'the binding registered for this shire on the relying ' +
                'party\'s entry (samlAcsEndpoint).'
              : 'the saml11.defaultProfile setting; nothing in SAML 1.1 ' +
                'lets a relying party ask.' },
          { label: 'TARGET', value: String(carried.TARGET || '(none)'),
            note: 'the relying party\'s own state, echoed back untouched. ' +
                  'SAML ' +
                  '1.1\'s RelayState.' }
        ]
      });
      log.debug("Leaving Saml11Sso.interSiteTransfer(). To the sign-in " +
                "screen, returning to " + returnTo + ".");
      return res.set('Cache-Control', 'no-store').redirect(HttpStatus.SEE_OTHER,
                                                           where);
    }

    // The person cancelled at the screen, or it failed. authn.js reports back
    // on the query string and leaves it to the CALLER to decide what its
    // protocol does — and what this one does is show a page, because decision 1
    // says there is nowhere to report it to. That is the difference from the
    // 2.0 profile, which sends an AuthnFailed Response, and it is a property of
    // SAML 1.1 rather than a gap here.
    if (params.authn_error) {
      log.debug("The sign-in did not complete: " + params.authn_error);
      pendingFlows.delete(String(params.fid || ''));
      log.debug("Leaving Saml11Sso.interSiteTransfer(). The sign-in was not " +
                "completed.");
      errorCodes.mark(res, 'STS-SAML-0031');
      log.debug("Leaving Saml11Sso.interSiteTransfer().");
      return this.samlError(res, HttpStatus.BAD_REQUEST,
                            'The sign-in did not complete',
        String(params.authn_error_description || params.authn_error),
        // The SAML 2.0 profile answers this with AuthnFailed delivered to
        // the service provider; this one cannot, and the page says so.
        'authnFailed', { rp: carried.providerId, target: carried.TARGET });
    }

    // AN EAP CLASS THE NON-SPEC PARAMETER ASKED FOR (#736), still unmet
    // after the one trip. The protocol has no status to carry, so the
    // refusal is a page, as every refusal here is. The marker is on the
    // held flow, so a browser cannot claim the trip.
    if (eapUnmet) {
      if (held && held.contextAt) {
        pendingFlows.delete(String(params.fid || ''));
        log.info('saml11: the session of "' +
                 String((session.user || {}).username || '') +
                 '" does not meet authnContextClassRef (' +
                 askedUris.join(' ') + ') for "' + rpId +
                 '", and the one trip has been made.');
        errorCodes.mark(res, 'STS-SAML-0117');
        log.debug("Leaving Saml11Sso.interSiteTransfer(). The class was " +
                  "not earned.");
        return this.samlError(res, HttpStatus.FORBIDDEN,
          'The sign-in does not meet the requested class',
          'authnContextClassRef asked for ' + askedUris.join(' ') +
          ', and the session does not earn it.',
          // SAML 1.1 has no RequestedAuthnContext; said on the page.
          'noAuthnContext', { rp: rpId, acs: acsUrl,
                              target: carried.TARGET });
      }
      const again = held || { id: randomId(18), params: carried };
      again.expires = Date.now() + this.requestTtlMs();
      again.contextAt = Date.now();
      pendingFlows.set(again.id, again);
      log.info('saml11: "' + rpId + '" asked for ' +
               askedUris.join(' ') + ' and the session of "' +
               String((session.user || {}).username || '') +
               '" has not earned it; sent to sign in.');
      const whereClass = beginAuthentication({
        returnTo: req.path + '?fid=' + encodeURIComponent(again.id),
        hint: String((session.user || {}).username || ''),
        forceKey: eapDemand.forceKey,
        phishingClass: eapDemand.phishingClass,
        protocol: 'SAML 1.1',
        application: rpId,
        presentsClientId: false,
        details: [
          { label: 'authnContextClassRef', value: askedUris.join(' '),
            note: 'a non-spec parameter. The class was required and this ' +
                  'session has not earned it.' }
        ]
      });
      log.debug("Leaving Saml11Sso.interSiteTransfer(). A step-up for the " +
                "requested class.");
      return res.set('Cache-Control', 'no-store').redirect(HttpStatus.SEE_OTHER,
                                                           whereClass);
    }

    // --- step 4: the answer
    // ---------------------------------------------------
    //
    // SINGLE SIGN-ON JUST HAPPENED, IF THE SESSION WAS NOT MADE FOR THIS
    // REQUEST. CAEP is a vocabulary about SESSIONS and not about the protocol
    // that minted one, so a `session-presented` is as due here as it is at the
    // authorization endpoint — and until this call existed a receiver watching
    // a stream saw a SAML 1.1 session start and end while every single sign-on
    // between the two was silent. `authn.notePresented()` drops the FIRST
    // presentation of a brand-new session, because that one is the sign-in's
    // own return trip through this endpoint and not single sign-on; its header
    // argues it, and the flag it spends is set by `startSession()` whichever
    // protocol called it, so a sign-in HERE and a later OIDC authorization
    // request report exactly one presentation between them.
    //
    // This profile has no ForceAuthn and no RequestedAuthnContext — decision 1,
    // as step 3 says — so it has no branch that re-authenticates somebody who
    // is already signed in. Every arrival with a session is therefore either
    // single sign-on or that session's own sign-in coming back, which is
    // exactly the pair `notePresented()` tells apart. THE ROLE GATE, and its
    // refusal is a PAGE for exactly the reason the cancellation branch above
    // shows a page: this profile has no request message, so there is no
    // `InResponseTo` to name and nothing to answer. SAML 2.0 sends a
    // `RequestDenied` Response to the service provider; this one cannot, and
    // that is a property of SAML 1.1 rather than a gap here. 403 rather than
    // 400: the request was fine and the answer is that this person may not have
    // an assertion for this relying party.
    const roleAnswer = gate.check({
      application: rpId,
      presentsClientId: false,
      kind: gate.ISSUANCE.SAML_ASSERTION,
      // The family, for the protocol-declaration rule.
      protocolFamilies: ['saml11'],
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
    // A SESSION ON A SIGN-IN MECHANISM THE RELYING PARTY DOES NOT ALLOW
    // (#457) is sent to sign in again, ONCE: the flow is held as the branch
    // above holds it, and the trip recorded on it (`mechanismAt`), so a
    // flow back from that trip still unmet is the refusal page below — the
    // screen offers only the allowed mechanisms and refuses any other, so
    // that is a person who cancelled or could not.
    //
    // ONE TRIP PER FLOW, WHICHEVER BRANCH TOOK IT (#711): the risk step-up
    // below records `steppedUpAt` on the same held flow, and either marker
    // ends the re-prompting. The marker is on the SERVER's copy of the flow,
    // which this profile holds anyway, so — unlike SAML 2.0's unsolicited
    // link — the browser has no say in it.
    const tripped = !!(held && (held.mechanismAt || held.steppedUpAt));
    if (!roleAnswer.allowed && roleAnswer.mechanism &&
        !tripped && session.authenticated !== false) {
      const again = held || { id: randomId(18), params: carried };
      again.expires = Date.now() + this.requestTtlMs();
      again.mechanismAt = Date.now();
      pendingFlows.set(again.id, again);
      // A second factor the relying party does not allow (#475) is its
      // own.
      errorCodes.mark(res, roleAnswer.mechanism.secondFactor
        ? 'STS-SAML-0108' : 'STS-SAML-0101');
      log.info('saml11: "' + rpId + '" allows signing in with ' +
               roleAnswer.mechanism.allowed.join(', ') + ', and the session ' +
               'of "' + String((session.user || {}).username) + '" used ' +
               'none of them; sent to sign in again.');
      const whereAgain = beginAuthentication({
        returnTo: req.path + '?fid=' + encodeURIComponent(again.id),
        hint: String((session.user || {}).username || ''),
        forceKey: eapDemand.forceKey,
        phishingClass: eapDemand.phishingClass,
        protocol: 'SAML 1.1',
        application: rpId,
        presentsClientId: false,
        details: [
          { label: 'Relying party', value: rpId,
            note: 'it allows signing in with ' +
                  roleAnswer.mechanism.allowed.join(', ') + ' only.' }
        ]
      });
      log.debug("Leaving Saml11Sso.interSiteTransfer(). A re-prompt for an " +
                "allowed sign-in mechanism.");
      return res.set('Cache-Control', 'no-store').redirect(HttpStatus.SEE_OTHER,
                                                           whereAgain);
    }
    // A STEP-UP ON RISK IS A SIGN-IN, NOT AN ERROR (#62 P3, #711) — the
    // authorization endpoint's branch (oauth-oidc/oauth2.ts), for a profile
    // whose every sign-in has a person in a browser: the policy denied on
    // the risk of the session this assertion would rest on and named a
    // factor, so the person re-authenticates with that factor demanded and
    // the held flow is answered again. A person holding no such factor is
    // refused at the screen (STS-RISK-0018); one back from the trip and
    // still denied is the refusal page below (STS-SAML-0115). Observe-only
    // risk never denies, and a session with nobody behind it has nobody to
    // step up.
    const stepUp = !roleAnswer.allowed && roleAnswer.risk &&
                   roleAnswer.risk.action === 'step-up' &&
                   !roleAnswer.risk.observed;
    if (stepUp && !tripped && session.authenticated !== false) {
      const again = held || { id: randomId(18), params: carried };
      again.expires = Date.now() + this.requestTtlMs();
      again.steppedUpAt = Date.now();
      pendingFlows.set(again.id, again);
      errorCodes.mark(res, 'STS-RISK-0017');
      log.info('saml11: the issuance policy asks for a ' +
               roleAnswer.risk.factor + ' on the risk of the session of "' +
               String((session.user || {}).username || '') + '" before an ' +
               'assertion to "' + rpId + '"; sent to re-authenticate.');
      const whereStepUp = beginAuthentication({
        returnTo: req.path + '?fid=' + encodeURIComponent(again.id),
        hint: String((session.user || {}).username || ''),
        forceMfa: roleAnswer.risk.factor === 'second-factor',
        forceKey: roleAnswer.risk.factor === 'security-key' ||
                  eapDemand.forceKey,
        phishingClass: eapDemand.phishingClass,
        protocol: 'SAML 1.1',
        presentsClientId: false,
        application: rpId
      });
      log.debug("Leaving Saml11Sso.interSiteTransfer(). A step-up on risk.");
      return res.set('Cache-Control', 'no-store').redirect(HttpStatus.SEE_OTHER,
                                                           whereStepUp);
    }
    if (!roleAnswer.allowed) {
      log.info('saml11: the issuance policy refused an assertion for "' +
               String((session.user || {}).username) + '" to "' + rpId + '". ' +
               roleAnswer.why);
      pendingFlows.delete(String(params.fid || ''));
      log.debug("Leaving Saml11Sso.interSiteTransfer(). The issuance policy " +
                "refused it.");
      // The SAML 2.0 profile answers this with RequestDenied delivered to
      // the service provider; this one cannot, and the page says so. The
      // console's /admin/roles link is not drawn for the person (#1327): it
      // is an operator's page, and the diagnostics are what they forward.
      // A realm being removed (#262) is its own code.
      // A sign-in mechanism still not allowed after the one trip (#457) is
      // its own, and so is a risk step-up still unmet after it (#711).
      errorCodes.mark(res, roleAnswer.retiring ? 'STS-CORE-0121'
        : (roleAnswer.mechanism
          ? (roleAnswer.mechanism.secondFactor ? 'STS-SAML-0109'
                                               : 'STS-SAML-0102')
          : (stepUp && tripped ? 'STS-SAML-0115' : 'STS-SAML-0032')));
      log.debug("Leaving Saml11Sso.interSiteTransfer().");
      return this.samlError(res, HttpStatus.FORBIDDEN, 'Refused by policy',
                            roleAnswer.why,
        'policy', { rp: rpId, acs: acsUrl, target: carried.TARGET });
    }

    // CONSENT TO SIGN IN TO THIS RELYING PARTY (ASVS 5.0.0 7.6.2,
    // `common/sso_consent.ts`), once, where `saml11.ssoConsent` (or the
    // entry's `saml11SsoConsent`) asks. The flow is held and resumed by
    // `?fid=`, as the sign-in hop's is. SAML 1.1's browser profiles have no
    // passive request and no status to send the relying party, so a Deny is
    // this service's page, as a policy refusal is.
    const consentStep = SsoConsent.check({
      setting: 'saml11.ssoConsent', application: rpId,
      username: String((session.user || {}).username || ''),
      passive: false,
      denied: !!String((req.query || {}).consent_error || '') });
    if (consentStep.action === 'ask') {
      const waiting = held || { id: randomId(18), params: carried };
      waiting.expires = Date.now() + this.requestTtlMs();
      pendingFlows.set(waiting.id, waiting);
      const toScreen = SsoConsent.begin({
        returnTo: req.path + '?fid=' + encodeURIComponent(waiting.id),
        username: String((session.user || {}).username || ''),
        application: rpId, decision: consentStep.decision,
        protocol: 'SAML 1.1',
        details: [{ label: 'Relying party', value: rpId },
                  { label: 'Assertion consumer service', value: acsUrl }]
      });
      this.deps.holdPresentation(session);
      log.debug("Leaving Saml11Sso.interSiteTransfer(). To the consent " +
                "screen.");
      return res.set('Cache-Control', 'no-store').redirect(HttpStatus.SEE_OTHER,
                                                           toScreen);
    }
    if (consentStep.action === 'refuse') {
      pendingFlows.delete(String(params.fid || ''));
      errorCodes.mark(res, 'STS-SAML-0120');
      log.debug("Leaving Saml11Sso.interSiteTransfer(). No consent.");
      return this.samlError(res, HttpStatus.FORBIDDEN, 'Not signed in',
                            consentStep.why,
        undefined, { rp: rpId, acs: acsUrl, target: carried.TARGET });
    }

    pendingFlows.delete(String(params.fid || ''));
    notePresented(session, 'SAML 1.1', req, rpId);
    // RETURNED (#1955 P8 follow-up): the sign-in is signed off the event
    // loop, and the express guard answers a rejection.
    const issued = this.issueSignIn(res, req, {
      session: session, rpId: rpId, providerId: providerId, acsUrl: acsUrl,
      profile: wanted.profile, target: String(carried.TARGET || ''),
      how: who,
      requestedUris: askedUris,
      // THE PATH SEGMENT THIS FLOW ARRIVED ON, carried beside `rpId` because
      // they are two different NAMES for the same relying party and only one
      // of them is what an artifact is later resolved at. `rpId` is
      // relyingPartyFor()'s answer, which prefers the `providerId` parameter
      // — a service provider's own entity ID — while the artifact responder
      // is reached at `/saml11/responder/{rp}`, an application here. See
      // authenticateArtifactCaller(), which compares them.
      scopedId: scoped.id
    });
    log.debug("Leaving Saml11Sso.interSiteTransfer(). An assertion went to " +
              rpId + ".");
    return issued;
  }

  // Async since #1955 P8 follow-up: the assertion and the Response are
  // signed off the event loop for a realm key in the HSM.
  private async issueSignIn(res, req, ctx) {
    const { log, noteSessionChanged } = this.deps;
    log.debug("Entering Saml11Sso.issueSignIn(). rp=" + ctx.rpId + ", " +
        "profile=" +
              ctx.profile);
    const session = ctx.session;
    const assertion = await this.buildAssertionFor({
      session: session, rpId: ctx.rpId, providerId: ctx.providerId,
      profile: ctx.profile, locality: this.localityOf(req),
      requestedUris: ctx.requestedUris
    });
    this.rememberAssertion(assertion);

    // THE AUTHENTICATION, recorded here rather than when the browser arrived:
    // this is the moment this service has decided to tell that relying party
    // who somebody is. The sighting was recorded at step 2 with `counts: false`
    // for exactly this reason.
    this.recordRelyingParty({
      identifier: ctx.rpId,
      kind: RP_KIND,
      protocol: 'SAML 1.1',
      sessionId: session.id || '',
      user: (session.user && session.user.username) || '',
      note: 'was issued a ' +
            (ctx.profile === 'artifact' ? 'Browser/Artifact' : 'Browser/POST') +
            ' assertion',
      fields: {
        samlEntityId: ctx.rpId,
        samlAssertionConsumerService: ctx.acsUrl,
        samlResponseBinding: ctx.profile === 'artifact' ? PROFILE_ARTIFACT :
                                  PROFILE_POST
      }
    });

    // Which relying parties this session has signed into. It lives ON the
    // session rather than in a map of its own because that is exactly the
    // lifetime it should have: when the session goes, so does the list, and
    // nothing has to be swept. The same decision `wsfed.ts` makes about
    // `session.wsfedRealms` and `saml2_sso.ts` about
    // `session.saml2ServiceProviders`.
    //
    // **NOTHING READS IT YET, and that is deliberate rather than an oversight:
    // SAML 1.1 HAS NO SINGLE LOGOUT.** There is no LogoutRequest, no
    // LogoutResponse and no SingleLogoutService in the protocol — Single Logout
    // arrived with SAML 2.0. It is recorded because /admin/saml11 shows it and
    // because a person signing out of the console is entitled to see which
    // relying parties still hold an assertion nothing here can recall.
    session.saml11RelyingParties = session.saml11RelyingParties || {};
    session.saml11RelyingParties[ctx.rpId] = {
      acs: ctx.acsUrl, providerId: ctx.providerId, profile: ctx.profile,
      at: Date.now(),
      // The NameIdentifier it was GIVEN (#189): what the responder's release
      // policy matches an attribute query against in product.
      nameId: this.nameIdValueFor(
        String(this.settingFor(ctx.rpId, 'saml11.nameIdFormat') ||
               this.deps.NAMEID_FORMAT_UNSPECIFIED), session)
    };
    // AND THE STORE IS TOLD (2026-09-14, #46), so /admin/saml11 on another node
    // lists it too: `authn.noteSessionChanged()` carries the argument.
    noteSessionChanged(session);

    await this.deliver(res, {
      profile: ctx.profile, destination: ctx.acsUrl, assertion: assertion,
      target: ctx.target,
      providerId: ctx.providerId, rpId: ctx.rpId, scopedId: ctx.scopedId,
      subject: (session.user && session.user.username) || '',
      // In the person's language (#539): deliver() hands `words` the page's
      // translator.
      note: { words: function (t) {
        return { title: t.text('handoff.saml11.signingIn.title'),
                 sub: t.html('handoff.saml11.signingIn.sub') };
      } }
    });
    log.debug("Leaving Saml11Sso.issueSignIn(). " +
              ((session.user && session.user.username) || '?') +
              " signed in to " + ctx.rpId + ".");
  }

  // ---------------------------------------------------------------------------
  // THE SAML RESPONDER (saml-bindings-1.1 section 3.1, the SOAP binding).
  //
  // The back channel, and the one endpoint here a BROWSER never touches: the
  // relying party calls it directly, server to server. For the artifact profile
  // that is the whole point — the assertion never passes through the browser at
  // all — and for the three query types it is SAML 1.1's attribute authority,
  // which is the half of this protocol Shibboleth deployments leaned on
  // hardest. See decision 4 for why all four request types are answered where
  // the 2.0 module answers one.
  //
  // An artifact request is authenticated since the #37 follow-up — a
  // signature or a TLS client certificate, by `saml2.requireSignedAuthnRequests`
  // (`authenticateArtifactCaller()`) — and is resolved only for the relying
  // party it was issued to. The AssertionHandle's twenty random bytes and the
  // one-shot rule are still what protect it where no signature is required.
  //
  // **A QUERY, THOUGH, HAS NO SUCH THING**, and that is worth saying out loud
  // rather than leaving inside the sentence above: in DEVELOPMENT mode anybody
  // who can reach this port can ask this responder for an assertion about
  // anybody, by name, with no credential. A real attribute authority
  // authenticates the caller with mutual TLS and consults a policy. This one is
  // the same turnstile-free mock the rest of the service is in that mode, and
  // the log says so on every query. **In PRODUCT mode both query types are
  // refused** (2026-09-12) — see respond(), which also says why they are
  // refused outright rather than gated on a client certificate. And in BOTH
  // modes an AuthenticationQuery is answered only from a session that exists,
  // and an AttributeQuery carries no AuthenticationStatement: the old answers
  // signed a password sign-in that never happened.
  // ---------------------------------------------------------------------------
  private soapEnvelope(inner) {
    const { log } = this.deps;
    log.debug("Entering Saml11Sso.soapEnvelope().");
    log.debug("Leaving Saml11Sso.soapEnvelope().");
    return '<?xml version="1.0" encoding="UTF-8"?>' +
      '<soap:Envelope xmlns:soap="' + NS_SOAP + '"><soap:Body>' + inner +
      '</soap:Body></soap:Envelope>';
  }

  // A subject's username out of a query's <saml:Subject>. Both spellings are
  // read — a NameIdentifier is what the schema says and is what everything
  // sends — and the text is trimmed because a pretty-printed query puts a
  // newline inside the element.
  private subjectOf(el) {
    const { firstByLocal, log } = this.deps;
    log.debug("Entering Saml11Sso.subjectOf().");
    const nameId = el ? firstByLocal(el, 'NameIdentifier') : null;
    log.debug("Leaving Saml11Sso.subjectOf().");
    return nameId ? (nameId.textContent || '').trim() : '';
  }

  // ---------------------------------------------------------------------------
  // THE ARTIFACT'S RESOLVER (#37 follow-up), SAML 1.1's form of
  // `saml2_sso.ts`'s check. saml-bindings-1.1 section 3.1.3 asks the responder
  // to authenticate the requester, and saml-profiles-1.1 section 4.1.1.4
  // (Browser/Artifact) to give the assertion only to the relying party the
  // artifact was issued for. A SAML 1.1 Request names no issuer, so the party
  // is the artifact's own — and a path segment naming another is
  // refused (`STS-SAML-0078`).
  //
  // **A RELYING PARTY HAS TWO NAMES HERE AND THE ARTIFACT RECORDS BOTH**
  // (2026-09-18). `rpId` is `relyingPartyFor()`'s answer and that function
  // prefers the `providerId` PARAMETER — a service provider's own entity ID
  // — over the `{rp}` path segment. The responder, though, is reached at
  // `/saml11/responder/{rp}`, which is an application here. So a service
  // provider that does what this service's own error message tells it to do
  // (*"Send providerId, or use /saml11/sso/{rp}"*) and does BOTH was minted
  // an artifact named one way and refused it when it came back named the
  // other: every artifact, for the one caller this check exists to protect,
  // while this service's own mock relying party (deleted, #592) never
  // noticed because it resolved in process and never reached here.
  //
  // `scopedId` is therefore stashed beside `rpId` at mint time — see
  // `deliver()` — and the segment has to match one of the two. It is not a
  // lookup: resolving either name through the application registry would make
  // an artifact's fate depend on what that registry says minutes after the
  // artifact was minted, and these two are facts about the flow that minted
  // it. Section 4.1.1.4 is unchanged by this: both names belong to the party
  // the assertion was issued for, and a segment naming a THIRD party is
  // refused exactly as before.
  //
  // Authentication is a signature on the
  // <samlp:Request> or a TLS client certificate, against that party's
  // registered `samlSigningCertificate`, under the SAML 2.0 request policy
  // (`saml2.requireSignedAuthnRequests`: product requires it). Nothing is
  // spent by a refusal.
  // ---------------------------------------------------------------------------
  private authenticateArtifactCaller(req, request, scoped, held): any {
    const { applications, log, mtls, requestSignature } = this.deps;
    log.debug("Entering Saml11Sso.authenticateArtifactCaller().");
    const intended = String(held.rpId || '');
    // The `{rp}` segment this flow arrived on, when it had one. An artifact
    // minted before this was recorded carries none, and then the comparison
    // is the one it always was.
    const scopedAt = String(held.scopedId || '');
    const namesIt = scoped.id === intended ||
                    (scopedAt !== '' && scoped.id === scopedAt);
    if (scoped.id && intended && !namesIt) {
      log.warn(this.deps.errorCodes.tag('STS-SAML-0078') + 'saml11: an ' +
               'artifact issued to "' + intended + '"' +
               (scopedAt && scopedAt !== intended
                 ? ' (on /' + scopedAt + ')' : '') +
               ' was asked for at the responder of "' + scoped.id + '".');
      log.debug("Leaving Saml11Sso.authenticateArtifactCaller(). Wrong RP.");
      return { refuse: true, errorCode: 'STS-SAML-0078',
               why: 'that artifact was issued to another relying party' };
    }
    const row = intended ? applications.get(intended) : null;
    const peer = mtls.peerCertificate(req);
    const revoked = req.certificateRevocation &&
                    req.certificateRevocation.refused;
    const caller = requestSignature.authenticateSoapCaller({
      xml: new xmldom.XMLSerializer().serializeToString(request),
      rootLocalName: 'Request', fields: (row && row.fields) || {},
      tlsCertificate: peer && !revoked
        ? Buffer.from(peer.raw).toString('base64') : ''
    });
    if (caller.refuse) {
      log.warn(this.deps.errorCodes.tag(caller.errorCode) + 'saml11: ' +
               'refused an artifact request for "' + intended + '": ' +
               caller.why + '.');
    }
    log.debug("Leaving Saml11Sso.authenticateArtifactCaller(). via=" +
              caller.via + (caller.refuse ? ', refused' : ''));
    return caller;
  }

  // THE PRODUCT RELEASE POLICY FOR A SAML 1.1 QUERY (#189): see respond().
  // `{ refuse: false, session }` — the live session the answer is about — or
  // `{ refuse: true, errorCode, why }`.
  private queryReleasePolicy(req, request, query, attributeQuery,
                             scoped): any {
    const { applications, log, mtls, requestSignature, sessionEnded,
            sessionsMatching } = this.deps;
    log.debug("Entering Saml11Sso.queryReleasePolicy().");
    const rpId = String((attributeQuery &&
                         attributeQuery.getAttribute('Resource')) ||
                        scoped.id || '');
    if (!rpId || !this.isRegisteredRelyingParty(rpId)) {
      log.debug("Leaving Saml11Sso.queryReleasePolicy(). No relying party.");
      return { refuse: true, errorCode: 'STS-SAML-0039',
               why: 'the query names no registered relying party (its ' +
                    'Resource, or the responder\'s path segment), and a ' +
                    'query is answered only for one' };
    }
    const row = applications.get(rpId);
    const peer = mtls.peerCertificate(req);
    const revoked = req.certificateRevocation &&
                    req.certificateRevocation.refused;
    const caller = requestSignature.authenticateSoapCaller({
      xml: new xmldom.XMLSerializer().serializeToString(request),
      rootLocalName: 'Request', fields: (row && row.fields) || {},
      tlsCertificate: peer && !revoked
        ? Buffer.from(peer.raw).toString('base64') : ''
    });
    if (caller.refuse || caller.via === 'none') {
      log.debug("Leaving Saml11Sso.queryReleasePolicy(). The caller.");
      return { refuse: true,
               errorCode: caller.refuse ? caller.errorCode : 'STS-SAML-0039',
               why: caller.refuse ? caller.why
                 : 'the caller did not authenticate as "' + rpId + '" — ' +
                   'neither a signed Request nor its registered ' +
                   'certificate at the TLS handshake' };
    }
    const nameId = this.subjectOf(query);
    const live = nameId ? sessionsMatching(function (session) {
      const there = (session.saml11RelyingParties || {})[rpId];
      return !!there && there.nameId === nameId && !sessionEnded(session);
    }) : [];
    // Null is an unread page. STS-SAML-0096 is a real miss: no live
    // session gave this relying party the NameIdentifier.
    if (live == null) {
      log.debug("Leaving Saml11Sso.queryReleasePolicy(). Unread.");
      return { refuse: true, errorCode: 'STS-AUTHN-0338',
               why: 'the sessions could not be read' };
    }
    if (!live.length) {
      log.debug("Leaving Saml11Sso.queryReleasePolicy(). Unknown subject.");
      return { refuse: true, errorCode: 'STS-SAML-0096',
               why: 'no live session here gave "' + rpId + '" the ' +
                    'NameIdentifier "' + nameId + '", and a query is ' +
                    'answered only about a subject the asking relying party ' +
                    'was signed in for by this identity provider' };
    }
    log.debug("Leaving Saml11Sso.queryReleasePolicy(). Released, via " +
              caller.via + ".");
    return { refuse: false, session: live[0] };
  }

  private respond(req, res) {
    const { clusterClaims, errorCodes, firstByLocal, log,
            logArtifact, mode } = this.deps;
    log.debug("Entering Saml11Sso.respond().");
    const scoped = this.relyingPartyFromSegment(req.params.rp);
    if (this.refusedUnregistered(res, scoped, RESPONDER_PATH + '/{rp}')) {
      log.debug("Leaving Saml11Sso.respond(). Not registered.");
      return;
    }
    const raw = typeof req.body === 'string' ? req.body : '';
    logArtifact('SAML 1.1 Request', 'as received over SOAP', raw);

    // `rp` is the relying party whose per-application settings govern the
    // response — buildResponse() reads saml11.signResponse off it. It is a
    // PARAMETER and not a variable of respond(), because the four request types
    // work it out from four different places: an artifact carries the
    // identifier it was minted for, a query may name one in `Resource`, and a
    // refusal has only the path segment. Omitting it falls back to that
    // segment, which is the right answer for every refusal and for the unscoped
    // endpoint, where it is '' and settingFor() reads the service-wide value.
    // Async since #1955 P8 follow-up: the Response is signed off the event
    // loop for a realm key in the HSM; every caller returns it.
    const answer = async (status, message, assertion, inResponseTo, recipient,
                          rp?) => {
      log.debug("Entering answer().");
      const response = await this.buildResponse({
        status: status, statusMessage: message, assertion: assertion || '',
        inResponseTo: inResponseTo, recipient: recipient,
        rp: rp || scoped.id || ''
      });
      const envelope = this.soapEnvelope(response.xml);
      logArtifact('SAML 1.1 Response', 'as returned over SOAP', envelope);
      // 200 whatever the status: a SOAP fault is an HTTP-layer failure and this
      // is a SAML-layer refusal, and collapsing the two makes a relying party's
      // client throw a transport error where it should be reading a status
      // code.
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
      log.debug("Caught in Saml11Sso.respond(): " + ((e && e.message) || e));
      // Kept as a SAML status rather than thrown, for the reason above.
      log.error(errorCodes.tag('STS-SAML-0035') + 'saml11: the request body ' +
                                                  'is not XML: ' + e.message);
      log.debug("Leaving Saml11Sso.respond(). Unparseable.");
      errorCodes.mark(res, 'STS-SAML-0035');
      log.debug("Leaving Saml11Sso.respond().");
      return answer(STATUS_REQUESTER, 'the request body is not XML: ' +
                    e.message,
                    '', '', '');
    }
    const request = firstByLocal(doc, 'Request');
    if (!request) {
      log.debug("Leaving Saml11Sso.respond(). No samlp:Request.");
      errorCodes.mark(res, 'STS-SAML-0036');
      log.debug("Leaving Saml11Sso.respond().");
      return answer(STATUS_REQUESTER, 'there is no <samlp:Request> in the ' +
                    'SOAP body. This endpoint speaks the SAML 1.1 SOAP ' +
                    'binding (saml-bindings-1.1 section 3.1) and nothing ' +
                    'else. A SAML 2.0 <samlp:ArtifactResolve> goes to ' +
                    '/saml2/ars.', '', '', '');
    }
    const requestId = request.getAttribute('RequestID') || '';

    // --- an artifact ---------------------------------------------------------
    // AN ARTIFACT THAT DOES NOT RESOLVE IS ONE ANSWER, AND IT IS SUCCESS
    // (#160). saml-bindings-1.1 section 4.1.1.6: a source site that cannot
    // find or construct the assertions "responds with a <samlp:Response>
    // message with no assertions", whose status "MUST include a
    // <samlp:StatusCode> element with the value Success"; an artifact
    // presented again MUST get "the same message as it would if it were
    // queried with an unknown artifact"; and an artifact issued to another
    // destination site MUST get a response with no assertions and Success.
    // So every reason an assertion is not handed over — never minted here,
    // expired, already resolved here or on another node, another provider's
    // SourceID, a caller that is not the relying party or cannot prove it, a
    // claim store that cannot be asked, an answer that failed after the
    // spend — is `empty()`: Success, no assertion, NO StatusMessage, the same
    // whatever the reason. The reason is the operator's: the error code and
    // the log line or audit row beside it. `saml2_sso.ts`'s
    // `resolveArtifact()` is the same rule for SAML 2.0.
    const artifactEl = firstByLocal(request, ASKS_ARTIFACT);
    if (artifactEl) {
      const artifact = (artifactEl.textContent || '').trim();
      const empty = (code) => {
        log.debug("Entering empty(). " + code);
        errorCodes.mark(res, code);
        log.debug("Leaving empty().");
        return answer(STATUS_SUCCESS, '', '', requestId, '');
      };
      // MINTED IN ANOTHER CELL (#98 D10): the whole Request goes to the cell
      // whose tag the AssertionHandle carries, before the caller is
      // authenticated or the artifact is spent.
      if (cellPlacement.relayToCell(req, res,
                                    samlCells.artifactCell(artifact, 42),
                                    'a SAML 1.1 artifact')) {
        log.debug("Leaving Saml11Sso.respond(). Relayed to the cell that " +
                  "minted the artifact.");
        return undefined;
      }
      // ANOTHER PROVIDER'S ARTIFACT (#160), asked before anything is looked
      // up or spent — see isForeignArtifact().
      if (this.isForeignArtifact(artifact)) {
        log.warn(errorCodes.tag('STS-SAML-0098') + 'saml11: artifact ' +
                 String(artifact).slice(0, 12) + '… was presented at the ' +
                 'responder of "' + this.providerId() + '", but ' +
                 'its SourceID names another provider. Answered empty, and ' +
                 'the artifact is left for the responder it belongs to.');
        log.debug("Leaving Saml11Sso.respond(). Another provider's artifact.");
        return empty('STS-SAML-0098');
      }
      // THE DIGEST IS THE KEY (#614), and expired is not held, at the read —
      // `saml2_sso.ts`'s `resolveArtifact()` says why for both.
      const key = stsCrypto.credentialDigest(artifact);
      let held = artifacts.get(key);
      if (held && !(Number(held.expires) >= Date.now())) {
        artifacts.delete(key);
        held = undefined;
      }
      if (held) {
        // WHO IS ASKING, before the artifact is spent (#37 follow-up) — see
        // authenticateArtifactCaller().
        const caller = this.authenticateArtifactCaller(req, request, scoped,
                                                       held);
        if (caller.refuse) {
          log.debug("Leaving Saml11Sso.respond(). The caller was refused.");
          return empty(caller.errorCode || 'STS-SAML-0077');
        }
      }
      if (!held) {
        // The one refusal here worth logging loudly, because it is the same
        // empty answer for three different mistakes and a relying party
        // cannot tell them apart from the response at all: an artifact that
        // was never minted here, one that has expired, and — the interesting
        // one — one that has ALREADY BEEN RESOLVED.
        log.warn('saml11: artifact ' + String(artifact).slice(0, 12) +
                 '… does ' +
                 'not resolve. It was never minted here, or it has expired ' +
                 '(saml11.artifactTtlS), or it has already been resolved ' +
                 'once — which destroys it, because saml-bindings-1.1 ' +
                 'section 3.2.3 says an artifact is resolvable exactly once.');
        artifactsCount.miss();
        log.debug("Leaving Saml11Sso.respond(). Unknown artifact.");
        return empty('STS-SAML-0037');
      }
      // ONE-SHOT. Deleted BEFORE the answer is built rather than after it is
      // sent, so that two requests arriving together cannot both find it.
      artifacts.delete(key);
      artifactsCount.hit();
      // AND SPENT ACROSS THE CLUSTER before it is answered (2026-09-14, #46):
      // the delete above reaches another node a moment later, and inside that
      // moment the other node would resolve it too. saml2_sso.ts's
      // spendArtifact() argues the lifetime, the refusal and why nothing
      // releases the claim; this is the same decision for the other profile.
      const remaining = Math.max(0, Number(held.expires) - Date.now()) || 0;
      log.debug("Leaving Saml11Sso.respond(). Claiming the artifact.");
      return clusterClaims.claim({ scope: 'saml11.artifact', value: artifact,
                                   ttlMs: remaining + ARTIFACT_CLAIM_SKEW_MS })
        .then((claimed) => {
          log.debug("Entering Saml11Sso.respond()'s artifact claim answer.");
          if (!claimed.ok && claimed.reason === 'used') {
            log.warn(errorCodes.tag('STS-SAML-0058') + 'saml11: artifact ' +
                     String(artifact).slice(0, 12) + '… was still held here ' +
                     'but has ALREADY BEEN RESOLVED by another node against ' +
                     'the same store. Refused: saml-bindings-1.1 section ' +
                     '3.2.3 allows one resolution.');
            log.debug("Leaving Saml11Sso.respond()'s artifact claim answer. " +
                      "Used.");
            return empty('STS-SAML-0058');
          }
          if (!claimed.ok) {
            log.error(errorCodes.tag('STS-SAML-0059') + 'saml11: whether ' +
                      'artifact ' + String(artifact).slice(0, 12) + '… was ' +
                      'already resolved could not be asked of the claim ' +
                      'store ' +
                      '(' + (claimed.why || 'no reason given') + '). It is ' +
                      'refused.');
            log.debug("Leaving Saml11Sso.respond()'s artifact claim answer. " +
                      "Store.");
            return empty('STS-SAML-0059');
          }
          log.debug("Leaving Saml11Sso.respond()'s artifact claim answer. An " +
                    "artifact was resolved and destroyed.");
          // Decision 3: the Response is built HERE, so it carries InResponseTo
          // naming this SOAP request and a Recipient naming whoever asked.
          return answer(STATUS_SUCCESS, '', held.assertion, requestId,
                        scoped.id || held.rpId, scoped.id || held.rpId);
        }).catch((e) => {
          log.debug("Caught in Saml11Sso.respond(): " +
                    ((e && e.message) || e));
          // `claim()` never rejects; this is the answer failing to be built or
          // sent, which a synchronous throw here used to hand to Express.
          log.error(errorCodes.tag('STS-SAML-0060') + 'saml11: the artifact ' +
                    'request could not be answered after its claim: ' +
                    ((e && e.message) || e));
          if (!res.headersSent) {
            empty('STS-SAML-0060');
          }
        });
    }

    // --- an assertion by id --------------------------------------------------
    const referenceEl = firstByLocal(request, ASKS_REFERENCE);
    if (referenceEl) {
      const wanted = (referenceEl.textContent || '').trim();
      // AN AssertionID IS STAMPED WHERE IT IS MINTED (#98 D10, `saml11.ts`),
      // and the assertion is kept only in that cell's store.
      if (cellPlacement.relayIfElsewhere(req, res, wanted,
                                         'a SAML 1.1 AssertionIDReference')) {
        log.debug("Leaving Saml11Sso.respond(). Relayed to the cell that " +
                  "issued the assertion.");
        return undefined;
      }
      // EXPIRED IS NOT HELD, AT THE READ (#614): an assertion past its own
      // NotOnOrAfter is no longer one this service stands behind, and the
      // ejector is housekeeping. Deleted here as well, since it is dead.
      const kept = assertionsById.get(wanted);
      if (kept && !keptAssertionLive(kept, Date.now())) {
        assertionsById.delete(wanted);
      }
      const assertion = keptAssertionLive(kept, Date.now()) ? kept.xml : null;
      if (assertion) {
        assertionsCount.hit();
      } else {
        assertionsCount.miss();
      }
      if (!assertion) {
        log.debug("Leaving Saml11Sso.respond(). No such AssertionID.");
        errorCodes.mark(res, 'STS-SAML-0038');
        log.debug("Leaving Saml11Sso.respond().");
        return answer(STATUS_REQUESTER,
                      'no assertion with AssertionID "' + wanted + '" ' +
                      'is held here. This service keeps the ' +
                      'last ' + this.assertionCacheMax() + ' ' +
                      'it issued, each only until its NotOnOrAfter.',
                      '', requestId, '');
      }
      // NOT one-shot, unlike an artifact — see the note on assertionsById. A
      // reference is not a credential; whoever holds it holds the assertion
      // already.
      log.debug("Leaving Saml11Sso.respond(). An assertion was returned by " +
                "reference.");
      return answer(STATUS_SUCCESS, '', assertion, requestId, scoped.id);
    }

    // --- a query -------------------------------------------------------------
    const attributeQuery = firstByLocal(request, ASKS_ATTRIBUTES);
    const authnQuery = firstByLocal(request, ASKS_AUTHENTICATION);
    const query = attributeQuery || authnQuery;
    if (query) {
      // THE CELL THAT ANSWERS (#98 D10), before the caller is authenticated:
      // in product, the cell holding the live session that gave the asking
      // relying party this NameIdentifier (`saml_cells.ts` argues why that
      // and not the person's home); in development, where the query names a
      // person by username, that person's home. Single-cell mode goes
      // straight on, as it always did.
      if (!cells.isMulti() || req.stsCellRelay) {
        log.debug("Leaving Saml11Sso.respond(). A query, answered here.");
        return this.answerQuery(req, res, request, query, attributeQuery,
                                authnQuery, scoped, requestId, answer);
      }
      const named = this.subjectOf(query);
      const party = String((attributeQuery &&
                            attributeQuery.getAttribute('Resource')) ||
                           scoped.id || '');
      const placed: Promise<boolean> = mode.opensTestControls()
        ? cellPlacement.relayToHome(req, res, realms.currentId(), 'name',
                                    named, 'a SAML 1.1 query')
        : samlCells.sessionHolder(req, 'saml11', party, named)
          .then(function (holder: string) {
            return cellPlacement.relayToCell(req, res, holder,
                                             'a SAML 1.1 query');
          });
      log.debug("Leaving Saml11Sso.respond(). A query, being placed.");
      return placed.then((relayed) => {
        if (relayed) {
          return undefined;
        }
        return this.answerQuery(req, res, request, query, attributeQuery,
                                authnQuery, scoped, requestId, answer);
      }).catch((e) => {
        // The cell that holds the session could not be asked, because
        // the index could not be read. That is not a query with no subject.
        log.error(errorCodes.tag('STS-AUTHN-0338') +
                  'saml11: a query could not be placed because the ' +
                  'sessions could not be read: ' + ((e && e.message) || e));
        if (res.headersSent) {
          return undefined;
        }
        errorCodes.mark(res, 'STS-AUTHN-0338');
        return answer(STATUS_RESPONDER, 'the sessions could not be read',
                      '', requestId, '');
      });
    }

    log.debug("Leaving Saml11Sso.respond(). The request asked for nothing " +
              "this responder has.");
    errorCodes.mark(res, 'STS-SAML-0041');
    log.debug("Leaving Saml11Sso.respond().");
    return answer(STATUS_REQUESTER,
                  'this <samlp:Request> carries none of the four things this ' +
                  'responder answers: <samlp:AssertionArtifact>, ' +
                  '<samlp:AssertionIDReference>, <samlp:AttributeQuery> or ' +
                  '<samlp:AuthenticationQuery>. An ' +
                  'AuthorizationDecisionQuery ' +
                  'is the fifth SAML 1.1 request type and this service does ' +
                  'not make authorization decisions.', '', requestId, '');
  }

  // A query, once it is known to be answered HERE (see respond()): the
  // product release policy, then an AuthenticationQuery or an AttributeQuery.
  // Async since #1955 P8 follow-up: the assertion is signed off the event
  // loop for a realm key in the HSM; respond() returns its promise.
  private async answerQuery(req, res, request, query, attributeQuery,
                            authnQuery, scoped, requestId, answer) {
    const { CONFIRMATION_BEARER, buildSaml11AssertionAsync, errorCodes, iso,
            log,
            mode, sessionsOf, userFor } = this.deps;
    log.debug("Entering Saml11Sso.answerQuery().");
    // -----------------------------------------------------------------------
    // PRODUCT MODE DOES NOT ANSWER A QUERY FROM NOBODY (2026-09-12).
    //
    // In development this responder is an attribute authority anybody who can
    // reach the port may ask about anybody, by name, with no credential — the
    // posture this file has always stated, and a TEST CONTROL in exactly the
    // sense `mode.opensTestControls()` names: it exists so a relying party's
    // query half can be exercised. In product it is refused, and the choice
    // of how is worth stating: **refused entirely, rather than gated on a
    // client certificate.** The SAML 1.1 SOAP binding's own answer to caller
    // authentication is mutual TLS (saml-bindings-1.1 section 3.1.2), and the
    // piece that would make that a lock rather than a turnstile — a register
    // of which certificate may ask about which attributes, i.e. an attribute
    // release policy for SAML 1.1 relying parties — does not exist here. A
    // query gated on "presented some verified certificate" would answer any
    // holder of any certificate this service trusts about anybody, which is
    // the same hole with a handshake in front of it. Artifact resolution is
    // authenticated separately (`authenticateArtifactCaller()`), and it and
    // AssertionIDReference are protected by twenty random bytes nobody can
    // name without having been handed them.
    // -----------------------------------------------------------------------
    //
    // **AND SINCE #189 IT IS GATED, BECAUSE THE RELEASE POLICY NOW EXISTS**
    // — the one the paragraph above said was missing, and the SAML 2.0
    // attribute authority's (`saml2_sso.ts`, attributeQuery()): the query
    // names a REGISTERED relying party (`Resource`, or the path segment);
    // the caller AUTHENTICATES as it (a signed Request, or its registered
    // certificate at the TLS handshake — mutual TLS being the SOAP
    // binding's own answer); and the subject is somebody that relying party
    // holds a live session for FROM THIS SERVICE, under the NameIdentifier
    // it was given. Anything else is refused as before (STS-SAML-0039, and
    // STS-SAML-0096 for a subject no live session gave it). The Shibboleth
    // SP's Query resolver asks exactly this after a SAML 1.1 sign-in.
    let released = null;
    if (!mode.opensTestControls()) {
      const policy = this.queryReleasePolicy(req, request, query,
                                             attributeQuery, scoped);
      if (policy.refuse) {
        log.info('saml11: refused an ' +
                 (attributeQuery ? 'AttributeQuery'
                                 : 'AuthenticationQuery') +
                 ' in product mode — ' + policy.why);
        errorCodes.mark(res, policy.errorCode);
        log.debug("Leaving Saml11Sso.answerQuery(). A query was refused in " +
                  "product mode.");
        // error-code: none — marked above: STS-AUTHN-0338, STS-SAML-0039,
        // 0096 or 0077. An unread index is the responder's failure.
        const status = policy.errorCode === 'STS-AUTHN-0338'
          ? STATUS_RESPONDER : STATUS_REQUESTER;
        return answer(status, 'this realm is in PRODUCT mode, ' +
                      'which answers a query only for a registered, ' +
                      'authenticated relying party about a subject it ' +
                      'holds a live session for: ' + policy.why, '',
                      requestId, '');
      }
      released = policy.session;
    }
    // WHAT AN ANSWER TO SOMEBODY WHO DID NOT AUTHENTICATE SAYS OF ITSELF: its
    // subject was not verified (`assertion_subject.ts`), so no reader here
    // signs anybody in on it, whichever realm asked for it or trusts it.
    const unproved = released ? [] : [{ name: AssertionSubject.UNVERIFIED,
      value: 'true', namespace: AssertionSubject.UNVERIFIED_NAMESPACE }];
    // Whoever the session is of, and in development whoever is named.
    const asked = this.subjectOf(query);
    const whom = released || asked ? await samlCells.subjectNow(released
      ? released.user : { username: asked }) : { username: '' };
    if (whom.why) {
      log.debug("Leaving Saml11Sso.answerQuery(). The person.");
      errorCodes.mark(res, 'STS-CELL-0056');
      return answer(whom.unread ? STATUS_RESPONDER : STATUS_REQUESTER,
                    whom.why, '', requestId, '');
    }
    const username = whom.username;
    if (!username) {
      log.debug("Leaving Saml11Sso.answerQuery(). The query names no subject.");
      errorCodes.mark(res, 'STS-SAML-0040');
      log.debug("Leaving Saml11Sso.answerQuery().");
      return answer(STATUS_REQUESTER, 'the query carries no <saml:Subject> ' +
                    'with a <saml:NameIdentifier> in it, so there is ' +
                    'nobody to answer about.',
                    '', requestId, '');
    }
    // The `Resource` attribute is the relying party the query is on behalf
    // of, and it is the only thing in a SAML 1.1 query that names one.
    // Falling back to the path segment keeps a scoped responder's audience
    // right.
    const resource = attributeQuery ?
                     (attributeQuery.getAttribute('Resource') || '') : '';
    const rpId = resource || scoped.id || '';
    const providerId = this.providerId();
    const user = userFor(username);
    // **NO CREDENTIAL WAS CHECKED TO GET HERE**, and this is the line that
    // says so. A real attribute authority authenticates the caller over
    // mutual TLS and applies an attribute release policy; this one answers
    // anybody about anybody in development, which is what makes it useful for
    // exercising a relying party and is why product mode refuses it above.
    log.info('saml11: answering an ' +
             (attributeQuery ? 'AttributeQuery' : 'AuthenticationQuery') +
             ' about "' + username + '" for "' + (rpId ||
                                                  '(nobody named)') + '" ' +
             'with no credential presented and no attribute release policy ' +
             'applied. That is what development mode is for; it is not what ' +
             'an ' +
             'attribute authority does.');

    if (authnQuery) {
      // ---------------------------------------------------------------------
      // AN AUTHENTICATION QUERY IS ANSWERED FROM A SESSION THAT EXISTS, IN
      // BOTH MODES (2026-09-12).
      //
      // It used to be answered for ANYBODY, with `am:password` and an
      // AuthenticationInstant of the moment of the query — a signed statement
      // that the named person had just typed a password here, about somebody
      // who may never have been near this service. The old comment called
      // that a mock breaking a relying party's assumption; it is this service
      // SIGNING a falsehood, which no mode should do. So the answer is the
      // newest AUTHENTICATED, unexpired session this realm holds for that
      // name: its method from `saml/authn_context.ts` and its real authTime.
      // With none, the answer is Success with NO assertion and a message
      // saying so — saml-core-1.1 section 3.4.1 lets a Response carry zero
      // assertions, and "nothing is recorded" is the true answer to "how did
      // they sign in".
      // ---------------------------------------------------------------------
      const now = Date.now();
      const held = typeof sessionsOf === 'function' ? sessionsOf(username)
                                                    : [];
      // Null is an unread username index. Signing Success and "no
      // authentication is recorded" would be a statement this service
      // could not make.
      if (held == null) {
        log.debug("Leaving Saml11Sso.answerQuery(). The sessions of " +
                  username + " could not be read.");
        errorCodes.mark(res, 'STS-AUTHN-0338');
        return answer(STATUS_RESPONDER,
                      'the sessions of "' + username + '" could not be ' +
                      'read, so whether an authentication was recorded ' +
                      'cannot be said', '', requestId, rpId, rpId);
      }
      // Theirs, and not one of somebody who had the name before.
      const theirs = String(user.sub || '');
      const live = held.concat(released ? [released] : []).filter((one) => {
          const of = String((one && one.user && one.user.sub) || '');
          return one && one.authenticated !== false && !one.rpSurface &&
                 (!theirs || !of || of === theirs) &&
                 (!one.expires || one.expires > now);
        })[0];
      if (!live) {
        log.debug("Leaving Saml11Sso.answerQuery(). No recorded " +
                  "authentication " +
                  "for " +
                  username + ".");
        return answer(STATUS_SUCCESS,
                      'no authentication is recorded here for "' + username +
                      '", ' +
                      'so there is no AuthenticationStatement to ' +
                      'return', '', requestId, rpId, rpId);
      }
      const how = this.authnMethodFor(live);
      const assertion = await buildSaml11AssertionAsync({
        subject: username,
        audience: rpId,
        lifetimeMin: Number(this.settingFor(rpId,
                                            'saml11.assertionLifetimeMin')),
        authnMethod: how.method,
        authnInstant: new Date((authn.sessionView(live).authTime || 0) *
                               1000).toISOString(),
        issuer: providerId,
        nameQualifier: providerId,
        // A query's answer is confirmed by neither browser profile: it did
        // not travel through a browser and it is not an artifact. The bearer
        // method is the honest one — whoever holds it, holds it.
        confirmationMethod: CONFIRMATION_BEARER,
        // An AuthenticationQuery asks for the AuthenticationStatement alone;
        // passing no attributes is what leaves the attribute statement out.
        // Beside it, only that whoever asked did not authenticate.
        attributes: unproved,
        sign: this.settingFor(rpId, 'saml11.signAssertion')
      });
      this.rememberAssertion(assertion);
      log.debug("Leaving Saml11Sso.answerQuery(). An AuthenticationQuery was " +
                "answered from session " +
                live.id + ".");
      return answer(STATUS_SUCCESS, '', assertion, requestId, rpId, rpId);
    }

    // AN ATTRIBUTE QUERY IS A STATEMENT ABOUT ATTRIBUTES AND NOTHING ELSE
    // (2026-09-12). It carried an AuthenticationStatement too — `am:password`
    // at the instant of the query — because the builder always wrote one,
    // which said the person had just signed in. `authenticationStatement:
    // false` leaves it out; what is left is the attribute statement the query
    // asked for, in both modes.
    const now = iso(0);
    const assertion = await buildSaml11AssertionAsync({
      subject: username,
      audience: rpId,
      lifetimeMin: Number(this.settingFor(rpId,
                                          'saml11.assertionLifetimeMin')),
      issuer: providerId,
      nameQualifier: providerId,
      confirmationMethod: CONFIRMATION_BEARER,
      authenticationStatement: false,
      // The attribute list names an authentication method and instant as two
      // of its claims (Microsoft's), and there was no authentication — so
      // both are left out rather than invented.
      attributes: this.attributesFor(user, '', now).filter((a) => {
        return a.name !== 'authenticationmethod' &&
               a.name !== 'authenticationinstant';
      }).concat(unproved),
      sign: this.settingFor(rpId, 'saml11.signAssertion')
    });
    this.rememberAssertion(assertion);
    log.debug("Leaving Saml11Sso.answerQuery(). A query was answered about " +
              username +
              ".");
    return answer(STATUS_SUCCESS, '', assertion, requestId, rpId, rpId);
  }

  // ---------------------------------------------------------------------------
  // THE METADATA — decision 5, and since #523 ONE DOCUMENT FOR BOTH VERSIONS.
  //
  // The providerID is the realm's one issuer, the same string SAML 2.0's
  // entityID is, so the two profiles describe ONE ENTITY and saml-metadata-
  // 2.0-os gives one entity one <EntityDescriptor>. Two documents under one
  // entityID are a duplicate a relying party that reads both has to resolve
  // (a chaining metadata provider keeps one and loses the other profile), so
  // `saml2_sso.ts`'s `metadataFor()` builds the one document and this profile
  // contributes its fragments to it: its protocols to the IDPSSODescriptor's
  // and the AttributeAuthorityDescriptor's `protocolSupportEnumeration`, its
  // ArtifactResolutionService (index 1, the SAML 1.0 SOAP binding — the
  // binding is what tells a relying party which resolver is which), its
  // three SingleSignOnService profile URIs, its AttributeService and its
  // NameID formats. `/saml11/metadata[/{rp}]` serves that same document.
  // ---------------------------------------------------------------------------
  /**
   * The SAML 1.1 fragments of the realm's one identity provider metadata
   * document (#523), scoped to a relying party's endpoints when one is named.
   *
   * @param base - the realm's base URL
   * @param rpId - the relying party's identifier, or '' for the unscoped
   * endpoints
   * @returns the protocols and the endpoint elements, in schema order
   */
  metadataParts(base, rpId) {
    const { log, xmlEscape } = this.deps;
    log.debug("Entering Saml11Sso.metadataParts(). rp=" +
              (rpId || '(unscoped)'));
    const where = this.endpointsFor(base, rpId);
    const service = (element, binding, location, extra?) => {
      log.debug("Entering service().");
      log.debug("Leaving service().");
      return '<md:' + element + ' Binding="' + binding + '" Location="' +
             xmlEscape(location) + '"' + (extra || '') + '/>';
    };
    const out = {
      // Shibboleth's own protocol beside 1.1's: its SP looks for the Shib1
      // AuthnRequest endpoint only in a role naming it (#189).
      ssoProtocols: [PROTOCOL_SAML11, PROTOCOL_SHIB1],
      aaProtocols: [PROTOCOL_SAML11],
      artifactResolution: service('ArtifactResolutionService', BINDING_SOAP,
                                  where.responder, ' index="1"'),
      // No SingleLogoutService: SAML 1.1 has no Single Logout.
      // The two browser profiles, named by their PROFILE URIs — in a SAML
      // 1.1 endpoint the Binding attribute carries a profile identifier, the
      // 1.1 profiles bundling their binding — and Shibboleth's request
      // profile (decision 1).
      singleSignOn: service('SingleSignOnService', PROFILE_POST, where.sso) +
        service('SingleSignOnService', PROFILE_ARTIFACT, where.sso) +
        service('SingleSignOnService', PROFILE_SHIB_AUTHN_REQUEST,
                where.sso),
      // The responder is the attribute authority's AttributeService as well
      // as the ArtifactResolutionService: a Shibboleth SP reads the
      // AttributeAuthorityDescriptor for it and will not look elsewhere.
      attributeService: service('AttributeService', BINDING_SOAP,
                                where.responder),
      nameIdFormats: NAMEID_FORMATS.slice()
    };
    log.debug("Leaving Saml11Sso.metadataParts().");
    return out;
  }

  /**
   * The realm's one identity provider metadata document (#523): the same
   * document `/saml2/metadata` serves, with this relying party's SAML 1.1
   * and SAML 2.0 endpoints.
   *
   * @param base - the realm's base URL
   * @param rpId - the relying party's identifier
   * @returns the metadata document
   */
  metadataFor(base, rpId) {
    const { log } = this.deps;
    log.debug("Entering Saml11Sso.metadataFor(). rp=" + (rpId || '(unscoped)'));
    // Lazily: `saml2_sso` is loaded before this module (10a, 10b), and a
    // require at the top would only restate that order.
    const out = require('./saml2_sso').metadataFor(base, rpId);
    log.debug("Leaving Saml11Sso.metadataFor().");
    return out;
  }

  /**
   * `metadataFor()`, signed off the event loop for a realm key in the HSM
   * (#1955 P8 follow-up): `saml2_sso.metadataForAsync()`.
   *
   * @param base - the realm's base URL
   * @param rpId - the relying party's identifier
   * @returns a promise of the metadata document
   */
  async metadataForAsync(base, rpId) {
    const { log } = this.deps;
    log.debug("Entering Saml11Sso.metadataForAsync(). rp=" +
              (rpId || '(unscoped)'));
    const out = await require('./saml2_sso').metadataForAsync(base, rpId);
    log.debug("Leaving Saml11Sso.metadataForAsync().");
    return out;
  }

  private async serveMetadata(req, res) {
    const { baseUrlOf, log } = this.deps;
    log.debug("Entering the SAML 1.1 metadata endpoint.");
    const base = baseUrlOf(req);
    const scoped = this.relyingPartyFromSegment(req.params.rp);
    if (this.refusedUnregistered(res, scoped, METADATA_PATH + '/{rp}')) {
      log.debug("Leaving the SAML 1.1 metadata endpoint. Not registered.");
      return;
    }
    if (scoped.id) {
      // THE ASK IS WHAT REGISTERS IT. `counts: false` because fetching a
      // metadata document is not an authentication and is not even a request
      // from that relying party — it is somebody configuring one.
      this.recordRelyingParty({
        identifier: scoped.id,
        kind: RP_KIND,
        protocol: 'SAML 1.1',
        counts: false,
        note: scoped.known
          ? 'its SAML 1.1 identity provider metadata was fetched'
          : 'first seen when its SAML 1.1 identity provider metadata was ' +
            'asked for',
        fields: { samlEntityId: scoped.id }
      });
    }
    // no-store like every other document here that carries the signing key: the
    // key is regenerated on every start, so a cached copy describes a key that
    // is gone and the failure looks like a broken signature rather than a stale
    // document.
    // Signed off the event loop for a realm key in the HSM (#1955 P8
    // follow-up).
    const document = await this.metadataForAsync(base, scoped.id);
    res.status(HttpStatus.OK)
       .type('application/samlmetadata+xml')
       .set('Cache-Control', 'no-store')
       .send(document);
    log.debug("Leaving the SAML 1.1 metadata endpoint. rp=" +
              (scoped.id || '(unscoped)'));
  }

  // ---------------------------------------------------------------------------
  // THE PAGES A PERSON REACHES BY CLICKING.
  // ---------------------------------------------------------------------------
  private describeSsoPage(base, scoped) {
    const { log, mode, xmlEscape } = this.deps;
    log.debug("Entering Saml11Sso.describeSsoPage().");
    const where = this.endpointsFor(base, scoped.id);
    log.debug("Leaving Saml11Sso.describeSsoPage().");
    return '<h1>SAML 1.1 — inter-site transfer service</h1>' +
      '<p class="sub">Identity provider <code>' +
      xmlEscape(this.providerId()) +
      '</code> at <code>' + xmlEscape(where.sso) +
      '</code></p><p><strong>SAML ' +
      '1.1 has no request message.</strong> There is no ' +
      '<code>&lt;AuthnRequest&gt;</code> in this version of the protocol: a ' +
      'flow starts when a browser arrives here carrying a ' +
      '<code>TARGET</code>, ' +
      'and this service answers with a <code>&lt;samlp:Response&gt;</code> ' +
      'the ' +
      'relying party never asked for. That single fact is what most of the ' +
      'differences from <a href="/saml2">the SAML 2.0 profile</a> come out ' +
      'of, ' +
      'including why an error here is this page rather than a ' +
      'Response.</p><h2>Try it</h2><ul>' +
      '<li><a ' +
      'href="' + xmlEscape(where.metadata) + '">' + xmlEscape(where.metadata) +
      '</a> — the signed identity provider metadata, which is what a relying ' +
      'party should be configured from.</li></ul><h2>What it reads</h2>' +
      '<table><thead><tr><th>Parameter</th><th>What this service does with ' +
      'it</th></tr></thead><tbody>' +
      [['TARGET', 'The resource at the relying party the person wants to ' +
                  'reach. It is echoed back beside the response byte for ' +
                  'byte and never interpreted — SAML 1.1\'s RelayState. With ' +
                  'no providerId and no path segment, its ORIGIN is also ' +
                  'what the audience of the assertion is guessed from.'],
       ['shire', 'Where the assertion is delivered. Shibboleth\'s name for ' +
                 'the assertion consumer service, and the only thing in this ' +
                 'protocol that carries one. ' +
                 (mode.acceptsUnregisteredAddresses()
                   ? 'In development mode — this realm\'s — it is not ' +
                     'validated against any registration, like every other ' +
                     'return URL here; with none the response goes to the ' +
                     'one registered on the relying party\'s entry, and ' +
                     'with none registered the flow is refused.'
                   : 'This realm is in PRODUCT mode, so it must be one of ' +
                     'the samlAssertionConsumerService values on the relying ' +
                     'party\'s entry, compared exactly, and there is no ' +
                     'fallback.')],
       ['providerId', 'Who the assertion is FOR — the audience restriction. ' +
                      'Shibboleth\'s parameter, and the only way a SAML 1.1 ' +
                      'relying party can name itself.'],
       ['time', 'Accepted and ignored. Shibboleth sends it; nothing here ' +
                'reads it, because there is no clock skew setting for this ' +
                'profile to reject a request under.']
      ].map((r) => {
        return '<tr><td><code>' + r[0] + '</code></td><td>' + r[1] +
            '</td></tr>';
      }).join('') + '</tbody></table><h2>The two ' +
      'profiles</h2><p><strong>Browser/POST</strong> (section 4.2) puts the ' +
      'whole signed assertion in a self-submitting form. ' +
      '<strong>Browser/Artifact</strong> (section 4.1) sends a 42-byte ' +
      'reference on a redirect and the relying party fetches the assertion ' +
      'from the SAML responder at ' +
      '<code>' + xmlEscape(where.responder) + '</code> over SOAP — so the ' +
      'assertion never passes through the browser. The assertion says which ' +
      'of the two happened, in its <code>&lt;ConfirmationMethod&gt;</code>, ' +
      'and the two values are not interchangeable.</p><div class="meta"><div>' +
      'Not implemented, and stated rather than left to be discovered: SAML ' +
      '1.1 has NO SINGLE LOGOUT — that arrived with SAML 2.0 — so there is ' +
      'no SingleLogoutService here and no way to recall an assertion. No ' +
      'assertion is encrypted. The fifth SAML 1.1 request type, ' +
      'AuthorizationDecisionQuery, is refused by name: this service makes no ' +
      'authorization decisions.</div></div>';
  }

  // THE DESCRIPTION PAGE'S VIEW (#584). `GET /saml11` was drawn here until
  // #584; it is drawn in the browser now (`web_saml_description.ts`), from
  // this — which is also its JSON form, new with #584.
  /**
   * The SAML 1.1 description page's view: the endpoints' paths and the
   * metadata at the base this request reached.
   *
   * @param base - the base URL the request reached
   * @returns the view
   */
  descriptionView(base) {
    const { log } = this.deps;
    log.debug("Entering Saml11Sso.descriptionView().");
    const where = this.endpointsFor(base, '');
    log.debug("Leaving Saml11Sso.descriptionView().");
    return {
      kind: 'saml11',
      paths: { sso: SSO_PATH, responder: RESPONDER_PATH,
               metadata: METADATA_PATH },
      metadata: where.metadata
    };
  }

  // THE ROUTES, in the order this module registered them at load
  // (rule 1). Called once, by `common/protocol_stack.ts` through the
  // module's `registerRoutes(app)` (#50, R1).
  /**
   * Registers every route under `/saml11`: the inter-site transfer service, the
   * responder and the metadata.
   *
   * @param app - the shared express app
   */
  registerRoutes(app: RouteApp): void {
    const { baseUrlOf, log, xmlEscape } = this.deps;
    log.debug("Entering Saml11Sso.registerRoutes().");
    // A SIGNATURE THAT COULD NOT BE MADE (#1865) is answered by the route it
    // happened under, never sent unsigned; any other error goes on as
    // before (`SigningFailure.guard()`).
    const serveMetadata = SigningFailure.guard(this.serveMetadata.bind(this),
      (req, res, failure) => {
        log.debug("Entering Saml11Sso.registerRoutes.metadataFailed().");
        log.debug("Leaving Saml11Sso.registerRoutes.metadataFailed().");
        return this.metadataSigningFailed(res, failure);
      });
    const interSiteTransfer = SigningFailure.guard(
      this.interSiteTransfer.bind(this), (req, res, failure) => {
        log.debug("Entering Saml11Sso.registerRoutes.transferFailed().");
        log.debug("Leaving Saml11Sso.registerRoutes.transferFailed().");
        return this.signingFailedPage(res, failure);
      });
    const respond = SigningFailure.guard(this.respond.bind(this),
      (req, res, failure) => {
        log.debug("Entering Saml11Sso.registerRoutes.respondFailed().");
        log.debug("Leaving Saml11Sso.registerRoutes.respondFailed().");
        return this.soapSigningFailed(req, res, failure);
      });
    // EVERY /saml11 ROUTE IS THE SAML 1.1 XML SURFACE (#2696): what it signs
    // and verifies follows saml11.*.
    // A test's stand-in registrar may have no `use`.
    if (typeof (app as any).use === 'function') {
      (app as any).use([BASE_PATH],
        signaturePolicy.xmlSurfaceMiddleware('saml11'));
    }

    // **THIS IS THE SIXTH SCRIPTED PAGE IN THIS SERVICE AND THE ARGUMENT IS
    // MADE AGAIN RATHER THAN BY ANALOGY**, which is what the root CLAUDE.md
    // asks for — and it asks precisely because the fifth was
    // `/saml2/autopost.js`, which makes "the same as the one next door" the
    // most tempting and least useful thing to say here.
    //
    // The argument stands on its own: `app.js` sets `script-src 'none'` on
    // every response because that makes the family of reflected-content
    // problems moot rather than merely unlikely. The Browser/POST profile
    // (saml-bindings-1.1 section 4.1.2) **is** a self-submitting form — the
    // specification's own description of the profile is that the identity
    // provider returns a document containing a form whose action is the
    // assertion consumer and which submits itself — so there is no version of
    // this profile without a script. It is not the same requirement as SAML
    // 2.0's HTTP POST binding, it is an older and separate specification that
    // arrived at the same shape, and it would still be here if the 2.0 profile
    // had never been written.
    //
    // The exception is the same shape as the other five and no wider:
    // `script-src` naming ONE resource by its hash and the response's nonce,
    // never `'self'` or `'unsafe-inline'` (#2402). And the
    // submit button is not a fallback nobody sees — with scripting off the
    // button IS the mechanism, so it is labelled for a person rather than
    // hidden.
    //
    // `form-action` is deliberately absent from the policy, here as everywhere:
    // the form posts to the relying party's assertion consumer, which is by
    // definition another origin, and `form-action 'self'` would block the
    // response from ever arriving. The symptom is a sign-in that appears to
    // succeed while the relying party never hears anything.
    app.get(BASE_PATH + '/autopost.js', (req, res) => {
      log.debug("Serving the SAML 1.1 Browser/POST profile auto-post script.");
      res.set('Content-Security-Policy',
              app.contentSecurityPolicy({ 'style-src': null,
                                                                     'img-src':
                                                                       null }));
      res.type('application/javascript')
         .set('Cache-Control', 'no-store')
         .send(AUTOPOST_SCRIPT);
    });

    // -------------------------------------------------------------------------
    // THE ROUTES.
    //
    // Registered when `common/protocol_stack.ts` calls `registerRoutes(app)`,
    // which is rule 1: this module's position in that file IS its position in
    // the route order and on /admin/sts-metadata. Every path has a scoped and
    // an unscoped spelling, for the reason `saml2_sso.ts` gives — the scoped
    // one is what the per-relying-party metadata document tells a service
    // provider to use.
    // -------------------------------------------------------------------------
    // THE DESCRIPTION PAGE (#584): a path no specification defines, drawn
    // in the browser from the view its shell carries
    // (`common/description_pages.ts`); `?format=json`, or an Accept
    // preferring JSON, answers that view. `GET /saml11/sso` and
    // `GET /saml11/responder` are a specification's endpoints and are not
    // converted.
    app.get(BASE_PATH, (req, res) => {
      log.debug("Entering the SAML 1.1 landing page.");
      const view = this.descriptionView(baseUrlOf(req));
      if (DescriptionPages.asksForJson(req,
            String(req.query.format || '').toLowerCase() === 'json')) {
        res.status(HttpStatus.OK).set('Cache-Control', 'no-store').json(view);
        log.debug("Leaving the SAML 1.1 landing page. JSON.");
        return;
      }
      DescriptionPages.send(req, res, { base: BASE_PATH, title: 'SAML 1.1',
                                        view: view });
      log.debug("Leaving the SAML 1.1 landing page.");
    });
    // Its script (#584), on this application's own path (#472).
    app.get(DescriptionPages.scriptPath(BASE_PATH), (req, res) => {
      log.debug("Entering the SAML 1.1 description page's script.");
      DescriptionPages.script(req, res);
      log.debug("Leaving the SAML 1.1 description page's script.");
    });

    app.get(METADATA_PATH, serveMetadata);
    app.get(METADATA_PATH + '/:rp', serveMetadata);

    // The one door here that refuses a repeated parameter in its own shape,
    // declared to `common/protocol_repeats.ts`; every other path here is
    // refused by its prefix-wide check (#3077).
    app.get(ProtocolRepeats.door('GET', SSO_PATH), interSiteTransfer);
    app.get(ProtocolRepeats.door('GET', SSO_PATH + '/:rp'), interSiteTransfer);
    // The POST spelling exists because somebody's relying party will post a
    // form at this endpoint whatever the specification says, and answering that
    // with a 405 would be a worse mock than reading it. It needs no POST-to-GET
    // dance — see the note above interSiteTransfer().
    app.post(ProtocolRepeats.door('POST', SSO_PATH), interSiteTransfer);
    app.post(ProtocolRepeats.door('POST', SSO_PATH + '/:rp'),
             interSiteTransfer);

    app.post(RESPONDER_PATH, respond);
    app.post(RESPONDER_PATH + '/:rp', respond);

    // A GET on the responder describes it rather than 405ing, because the
    // address is in the metadata and somebody will paste it into a browser.
    app.get(RESPONDER_PATH, (req, res) => {
      log.debug("Entering the SAML 1.1 responder description.");
      const where = this.endpointsFor(baseUrlOf(req), '');
      this.sendPage(res, HttpStatus.OK, 'SAML 1.1 SAML responder',
        '<h1>SAML 1.1 — the SAML responder</h1>' +
        '<p class="sub">SOAP over HTTP POST at <code>' +
        xmlEscape(where.responder) + '</code></p><p>This is the back ' +
                                     'channel, ' +
        'and a browser never touches it: a relying party calls it directly, ' +
        'server to server. It answers a <code>&lt;samlp:Request&gt;</code> ' +
        'inside a SOAP envelope, and there are four it understands.</p>' +
        '<table><thead><tr><th>Request</th><th>What comes back</th></tr>' +
        '</thead><tbody><tr><td><code>&lt;samlp:AssertionArtifact&gt;</code>' +
        '</td><td>the assertion that artifact stands for. <strong>' +
        'One-shot</strong> — resolving destroys it (section 3.2.3).</td></tr>' +
        '<tr><td><code>&lt;samlp:AssertionIDReference&gt;</code></td><td>an ' +
        'assertion this service issued, by its AssertionID. Not one-shot: a ' +
        'reference is not a credential.</td></tr><tr><td><code>&lt;' +
        'samlp:AttributeQuery&gt;</code></td><td>an assertion carrying the ' +
        'attribute statement for the subject named. This is SAML 1.1\'s ' +
        'attribute authority, and it is the half Shibboleth deployments ' +
        'leaned on.</td></tr><tr><td><code>&lt;samlp:AuthenticationQuery&gt;' +
        '</code></td><td>an assertion carrying the authentication statement ' +
        'alone.</td></tr></tbody></table><div class="meta"><div><strong>' +
        'Nothing authenticates a caller here for a QUERY.</strong> In ' +
        'development anybody who can reach this port can ask this responder ' +
        'for an assertion about anybody, by name, with no credential and no ' +
        'attribute release policy. Product mode answers a query only for a ' +
        'REGISTERED relying party (its <code>Resource</code>, or this ' +
        'path\'s segment) that authenticates as itself — a signed ' +
        '<code>&lt;samlp:Request&gt;</code> or its registered certificate ' +
        'at the TLS handshake — about a subject it holds a live session for ' +
        'from this service, as a real attribute authority does. Every query ' +
        'is logged.</div><div><strong>An ARTIFACT is different:' +
        '</strong> it is resolved only for the relying party it was issued ' +
        'to, and that party must be authenticated — a signature on the ' +
        '<code>&lt;samlp:Request&gt;</code> or its registered certificate as ' +
        'the TLS client certificate — wherever ' +
        '<code>saml2.requireSignedAuthnRequests</code> requires it (product, ' +
        'by default).</div><div>The fifth SAML 1.1 request type, <code>' +
        'AuthorizationDecisionQuery</code>, is refused by name: this service ' +
        'makes no authorization decisions.</div></div>');
      log.debug("Leaving the SAML 1.1 responder description.");
    });

    log.debug("Leaving Saml11Sso.registerRoutes().");
  }

  // How many artifacts, cached assertions and interrupted sign-ins this realm
  // holds, for the console.
  /**
   * Answers how many artifacts the realm holds, for the console.
   *
   * @returns the count
   */
  artifactCount(): number {
    const { log } = this.deps;
    log.debug("Entering Saml11Sso.artifactCount().");
    log.debug("Leaving Saml11Sso.artifactCount().");
    return artifacts.size;
  }

  /**
   * Answers how many assertions the realm holds for artifact resolution, for
   * the console.
   *
   * @returns the count
   */
  cachedAssertionCount(): number {
    const { log } = this.deps;
    log.debug("Entering Saml11Sso.cachedAssertionCount().");
    log.debug("Leaving Saml11Sso.cachedAssertionCount().");
    return assertionsById.size;
  }

  /**
   * Answers how many interrupted sign-ins the realm holds, for the console.
   *
   * @returns the count
   */
  pendingFlowCount(): number {
    const { log } = this.deps;
    log.debug("Entering Saml11Sso.pendingFlowCount().");
    log.debug("Leaving Saml11Sso.pendingFlowCount().");
    return pendingFlows.size;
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
const slot = new InstanceSlot<Saml11Sso>(
  'saml/saml11_sso',
  () => new Saml11Sso(Saml11Sso.defaultDeps()),
  null,
  helpers.log);

// ROUTES ARE REGISTERED BY THE COMPOSITION ROOT (#50, R1): requiring this
// module no longer registers anything. `common/protocol_stack.ts` calls the
// exported `registerRoutes(app)` at the point in the route order where
// requiring this module used to register them.

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

// Exported for `../admin-ui/admin.ts`, which draws /admin/saml11 and needs to
// name the same endpoints and the same slug this file does — a console that
// derived a URL of its own would be a console that tells somebody to configure
// a path nothing serves.
/**
 * SAML 1.1: the Browser/POST and Browser/Artifact profiles and the SAML
 * responder behind the second, with the functions the console reads.
 * @namespace
 */
export = {
  registerRoutes: slot.forward('registerRoutes'),
  Saml11Sso: Saml11Sso,
  /**
   * Installs the instance the composition root built and runs its
   * wire step; a second install is refused.
   */
  installInstance: (instance: Saml11Sso): void => slot.install(instance),
  /**
   * Says where the instance in use came from: `root`, `default` or
   * `none`.
   */
  instanceOrigin: (): string => slot.origin(),
  PROFILE_POST: PROFILE_POST,
  PROFILE_ARTIFACT: PROFILE_ARTIFACT,
  BINDING_SOAP: BINDING_SOAP,
  PROFILE_SHIB_AUTHN_REQUEST: PROFILE_SHIB_AUTHN_REQUEST,
  NAMEID_FORMATS: NAMEID_FORMATS,
  RP_KIND: RP_KIND,
  slugOf: saml2Sso.slugOf,
  providerId: slot.forward('providerId'),
  endpointsFor: slot.forward('endpointsFor'),
  metadataFor: slot.forward('metadataFor'),
  metadataForAsync: slot.forward('metadataForAsync'),
  metadataParts: slot.forward('metadataParts'),
  artifactCount: slot.forward('artifactCount'),
  cachedAssertionCount: slot.forward('cachedAssertionCount'),
  pendingFlowCount: slot.forward('pendingFlowCount')
};
