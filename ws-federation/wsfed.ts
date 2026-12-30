// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: wsfed.ts
//
// ===========================================================================
// WS-Federation 1.2 — the Web (Passive) Requestor Profile, section 13.
//
// This is the profile that joins the pieces that were already here. Until it
// existed, this service could mint a SAML assertion and sign it, and it had a
// login screen, and it had no way to hand an assertion to a relying party
// through a browser — it was an assertion ISSUER with no browser-facing SSO
// profile, and README.md said so at some length rather than let the gap beside
// WS-Trust and SAML 2.0 be read as an oversight. What follows is that profile:
//
//   GET|POST /wsfed          the passive requestor endpoint. Dispatches on `wa`:
//                              wsignin1.0          sign in (13.2.1 / 13.2.2)
//                              wsignout1.0         sign out (13.2.4)
//                              wsignoutcleanup1.0  clean up (13.2.4)
//                              wattr1.0/wpseudo1.0 refused, and says why
//                            With no `wa` at all it describes itself, like GET /sts.
//   GET  /wsfed/autopost.js  the one script the sign-in response page runs
//   GET  /FederationMetadata/2007-06/FederationMetadata.xml
//                            the signed federation metadata, at the path AD FS
//                            publishes it at, because that is where every client
//                            looks first
//   GET  /wsfed/metadata/{rp} ONE registered relying party's own metadata
//                            (#494), naming the entityID its assertions are
//                            issued under; the shared document above stays
//
// There is NO mock relying party (#592): `/wsfed/rp` was deleted with the
// two SAML mocks, and the test peer (`tests/peer/`) plays the relying party a
// test needs.
//
// **The response is a form POST, not a redirect** (13.2.2), and that single
// fact is what makes this profile different from everything else in this
// service: the token travels in the body of a self-submitting form, so it is
// not length-limited and never lands in a URL, a log or a Referer header. The
// three things that follow from it are all recorded below — the CSP exception
// the auto-submit needs, why `form-action` must stay out of that policy, and
// the SameSite consequence of a sign-in request that arrives by POST.
//
// **It checks no credential itself.** The sign-in screen is `authn.js`'s (see
// decision 3): in development mode the username typed there is the subject of
// the assertion and the only password refused is the literal "invalid", so a
// negative test has something to fail on; in product mode the password is
// verified.
//
// ---------------------------------------------------------------------------
// Four decisions here are not obvious from the specification, and each is the
// record of what a relying party actually expects:
//
// 1. **SAML 1.1 is the default token, not SAML 2.0.** WS-Federation is
//    token-type agnostic and this service has issued SAML 2.0 for years, so 2.0
//    looks like the obvious default — but AD FS issues a SAML **1.1** assertion
//    to a WS-Federation relying party unless told otherwise, and the RP
//    libraries written against it read 1.1 first. A mock whose default was the
//    rarer of the two would exercise the wrong half of those clients. Both are
//    offered (see `tokenType` below and `fed:TokenTypesOffered` in the
//    metadata), and saml11.ts exists for this — though SINCE 2026-08-24 IT IS
//    NO LONGER ONLY FOR THIS: `saml/saml11_sso.ts` calls the same builder for
//    SAML 1.1's own browser profiles at /saml11. This profile is still the
//    reason it was written, and it is no longer the only reason it is here.
//
// 2. **The RSTR wrapper uses the WS-Trust 2005/02 namespace by default**, as a
//    single RequestSecurityTokenResponse rather than a Collection. That is what
//    AD FS emits for this profile and what WIF-era relying parties parse; ws-sx
//    200512 with an RSTRC is what /sts emits for WS-Trust proper. `?trust=1.3`
//    switches this endpoint over, so a client can be driven through both shapes
//    — which matters because an RP that only ever saw one of them usually turns
//    out to have hard-coded it.
//
// 3. **The session is the one authn.js owns** (it was oauth2.js's until the
//    sign-in service was split out), through its startSession/sessionOf —
//    this module is required after it in common/protocol_stack.ts, so the
//    dependency is one-way and no cycle exists — and since 2026-08-26 the
//    SCREEN that establishes it is `authn.js`'s too, rather than one of this
//    module's own. That change is argued at length in `signIn()`; the short
//    form is that owning a screen also meant owning the funnel, and three
//    features that live in the funnel — federation, `fedAuthnMechanism`, and
//    the WebAuthn step in either role — were inert for this profile alone as a
//    result. Single sign-on across the two protocols is the point: sign in at
//    the OIDC screen with a security key and arrive at `wsignin1.0`, and the
//    assertion's AuthenticationMethod says a hardware key was used because the
//    session recorded `amr: ["pwd","hwk"]`. Two session stores would have made
//    that invisible and each would have looked correct on its own.
//
// 4. **`wctx` is echoed byte for byte and never interpreted.** It is the
//    relying party's own state and the commonest thing for an IdP to mangle (by
//    decoding it, re-encoding it, or dropping it when it is long), and an RP
//    whose `wctx` comes back altered cannot tell that from a lost session. The
//    mock RP below checks the round trip explicitly for that reason.
// ===========================================================================

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape: `WsFederation` takes everything it reads of the rest of the service
// (the signer, the session and sign-in funnel of `authn/authn.ts`, the two
// assertion builders, the registry, the settings, the mode, the four `saml/`
// libraries and the logger) through its constructor as `WsFederationDeps`,
// and nothing inside the class requires a module on its own.
//
// **THE MODULE STILL EXPORTS WHAT IT DID**, for `logout/logout.ts`, the
// management API and the tests, which are not converted. It REGISTERS
// NOTHING at load (#50, R1): the module exports `registerRoutes(app)`, and
// `common/protocol_stack.ts` calls it exactly where rule 1 had the routes
// registered before. Since R2 that root also builds the instance and
// installs it, and the exported functions are FACADES that forward to it.
// `WsFederation.wire()` made a startup check of two issuer names until #523,
// when they became one; it is kept, empty, as the root's hook. The per-realm store and the vocabulary stay
// module-level constants, declared as they were.
// ---------------------------------------------------------------------------

import xmldom = require('../common/xml_parser');
import HttpStatus = require('../common/http_status');
const { DOMParser } = xmldom;
// One signer and one verifier for the whole service since 2026-08-27.
import stsCrypto = require('../common/crypto');
import ScriptIntegrity = require('../common/script_integrity');
import RedirectNotice = require('../common/redirect_notice');
import app = require('../common/app');
import helpers = require('../common/helpers');
import signaturePolicy = require('../common/signature_policy');
import InstanceSlot = require('../common/instance_slot');
import config = require('../common/config');
// #523: the one name this service issues under — the metadata's entityID
// and every assertion's Issuer, the realm's OAuth issuer (a library).
import IssuerNames = require('../common/issuer_names');
// THE ROLE GATE. A LEAF (rule 3) requiring only `helpers`, `config` and
// `error_codes`, so a require from 10 moves no route and closes no cycle. See
// `common/issuance_gate.js`; an unfilled decider answers "allowed".
import gate = require('../common/issuance_gate');
import saml2 = require('../saml/saml2');
import saml11 = require('../saml/saml11');
// The session, and the sign-in screen, from the service that owns both. This
// module drew a screen of its own until 2026-08-26 (see signIn()), but the
// SESSION it lands in always had to be the same one — single sign-on between
// the protocols is the interesting behaviour, and two stores would each look
// right alone.
import authn = require('../authn/authn');
// The application registry, which lives under ou=applications in the embedded
// directory. A library that registers no route, so requiring it here changes
// nothing about the route order this module's position in
// common/protocol_stack.ts fixes.
import applications = require('../common/applications');
// For the store below only. `realms.js` requires only config.js and
// error_codes.js here, so it registers no route and cannot join a cycle — see
// rule 3m.
import realms = require('../common/realms');
// THE MODE, and four libraries in `saml/` (2026-09-12) — the one reading of how
// a session authenticated, the configured signature algorithms, the rule for
// where a response may be delivered, and the persona facts a token carries in
// each mode. A require from here into `saml/` is the direction this module
// already had for the two builders, so it closes no cycle; each is a leaf and
// moves no route.
import mode = require('../common/mode');
import authnContext = require('../saml/authn_context');
import documentSettings = require('../saml/document_settings');
import returnAddress = require('../saml/return_address');
import personAttributes = require('../saml/person_attributes');
// What the assertion builders throw when the token cannot be signed (#1865).
// A leaf.
import SigningFailure = require('../saml/signing_failure');
// The error codes (common/error_codes.js). A LEAF that requires nothing; a code
// is marked on the response object and never drawn on the error page.
import errorCodes = require('../common/error_codes');
// RFC 9470's step-up, for its ONE-ATTEMPT MARKER (2026-09-17, #36): a `wauth`
// the session cannot meet sends the person to sign in again through
// `beginAuthentication({ forceMfa })`, exactly as `acr_values=mfa` does, and
// the return address carries `step_up.HONOURED` so a demand still unmet on
// the way back is refused rather than sent round again. A library that
// registers no route.
import stepUp = require('../oauth-oidc/step_up');
// The two EAP class URIs a wauth may name (#737). A leaf — bunyan and
// nothing of this service — so this require closes no cycle and moves no
// route. The URIs are not copied into a second table here.
import PhishingResistance = require('../common/phishing_resistance');
import SsoConsent = require('../common/sso_consent');
// THE LANGUAGE A PAGE IS DRAWN IN (#539): a library and a leaf, so it moves
// no route and closes no cycle. Every page a PERSON reads uses it — the
// sign-in response, the sign-out page and, since #1327, every refusal.
import PageLocale = require('../common/page_locale');
// The one error page (#1327; #1326's). A library: it requires `audit`,
// `realms`, `helpers` and the page's language, none of which requires this
// module, so it closes no cycle and moves no route.
import ErrorPage = require('../common/error_page');
// A parameter given more than once (#3041): a leaf over `helpers` and
// `mode`, so it closes no cycle and moves no route.
import ProtocolRepeats = require('../common/protocol_repeats');
// THE MODEL (#1579): every namespace, token type, `wa` action, `wauth` value
// and claim type below, the parameters' uses, and the order the sign-in
// response and the metadata role are written in are `models/ws/*.tsp`'s —
// SAML's terms among them are `models/saml/`'s — and both documents are held
// to it as they are built. A leaf: it requires only `common/xml_model`.
import WsModel = require('../ws-trust/ws_model');

// --- the vocabulary --------------------------------------------------------
// Every value here is the model's (`models/ws/wsfed.tsp`), asked by name.
const WSFED_NS = WsModel.term('wsfed.namespace', 'federation');

const WSFED_AUTH_NS = WsModel.term('wsfed.namespace', 'authorization');

// WS-Trust February 2005 — the namespace this profile's RSTR is written in by
// default. Not a typo for the ws-sx one /sts uses: see decision 2 above.
const TRUST_2005_02 = WsModel.term('wst.namespace', 'trust2005');

const TRUST_1_3 = WsModel.term('wst.namespace', 'trust13');

/**
 * The token type URI of a SAML 1.1 assertion: SAML 1.1's assertion
 * namespace, the model's `saml11` (and the default, its first term).
 */
const SAML11_TOKEN_TYPE = WsModel.term('wsfed.tokenType', 'saml11');

/**
 * The token type URI of a SAML 2.0 assertion: SAML 2.0's assertion
 * namespace.
 */
const SAML2_TOKEN_TYPE = WsModel.term('wsfed.tokenType', 'saml2');

// THE TWO ALGORITHMS A TOKEN IS ENCRYPTED WITH (#2981), fixed rather than
// settings: AES-GCM for the content (XML Encryption 1.1 section 5.2.4), and
// XML Encryption 1.1's RSA-OAEP with SHA-256 and MGF1-SHA-256 for the key
// (section 5.5.2) — exactly what a WS-Federation relationship of this
// service publishes and accepts. An EC certificate is reached by ECDH-ES
// key agreement and an ML-KEM one by encapsulation whatever the second
// says: `crypto.encryptElement()` decides by the key. Never AES-CBC, whose
// padding oracle is why XML Encryption 1.1 added GCM, and never rsa-1_5.
// `encryptToken()` argues why there is no per-application choice.
const TOKEN_CIPHER = 'aes256-gcm';

const TOKEN_KEY_TRANSPORT = 'rsa-oaep';

// The claim types a WS-Federation relying party keys off, and the metadata
// offers (`wsfed.claim`). They are the Microsoft namespaces rather than
// anything OASIS published, because that is what exists: WS-Federation
// defines a claim dialect and no claim vocabulary, and every RP in this
// ecosystem was written against these.
// A hot path of every sign-in response; no Entering/Leaving pair, which
// would drown the log.
const claimOf = function (name: string): { namespace: string; name: string } {
  const uri = WsModel.term('wsfed.claim', name);
  const cut = uri.lastIndexOf('/');
  return { namespace: uri.slice(0, cut), name: uri.slice(cut + 1) };
};

const ATTRNAME_FORMAT_URI = WsModel.term('saml2.attrNameFormat', 'uri');

// How the End-User authenticated, said twice because the two token types have
// separate vocabularies for it: SAML 1.1 has AuthenticationMethod URIs, SAML
// 2.0 has AuthnContextClassRef.
//
// The multi-factor value is Microsoft's `.../claims/multipleauthn` in BOTH, and
// that is deliberate rather than lazy: SAML 2.0's authentication context
// classes have no member that describes a WebAuthn hardware key without
// overstating what happened (SmartcardPKI, TimeSyncToken and X509 each claim a
// specific mechanism this service did not perform), while `multipleauthn` is
// exactly the claim being made — more than one factor — and is the value AD FS
// emits for it, so a relying party in this ecosystem already knows it.
const AM_MULTIFACTOR = WsModel.term('wsfed.wauth', 'multipleAuthn');

// And the THIRD thing a session here can now say, which the two above cannot:
// a security key used PASSWORDLESS, at /authn/login with the passwordless box
// ticked. That session has amr ["hwk"] and one factor, so `multipleauthn` would
// be a lie in the direction this profile refuses everywhere else — and
// `PasswordProtectedTransport` would be a lie in the other direction, since no
// password was presented at all.
//
// SAML 1.1's own list has a value for exactly this and it is used as it stands.
// SAML 2.0's authentication context classes do not — SmartcardPKI, X509 and
// TimeSyncToken each name a mechanism this service did not perform — so the
// SAML 2.0 assertion says `unspecified`, which is the one member of that list
// that overstates nothing. A relying party that needs to know what happened
// reads the SAML 1.1 method or the amr in an OIDC token; it does not get a
// guess dressed up as a class reference.
const AM_HARDWARE_SAML11 = WsModel.term('wsfed.wauth', 'hardwareToken');

// What `wauth` may ask for (13.2.1), besides the two EAP class URIs: the
// model's `wsfed.wauth`, each term marked with the demand it is read as. A
// request for anything else is refused rather than quietly answered with a
// password assertion: `wauth` is how a relying party DEMANDS an
// authentication type, and an IdP that ignores it lets the demand appear to
// have been met. A demand that the session does not meet is a STEP-UP since
// 2026-09-17 (#36) — see signIn(). The EAP URIs are not a fourth list: they
// live on common/phishing_resistance.ts and classOfUri() recognises them
// (#737).
const WAUTH_PASSWORD = WsModel.terms('wsfed.wauth', 'wauth', 'password');

const WAUTH_MULTIFACTOR = WsModel.terms('wsfed.wauth', 'wauth', 'multiFactor');

// A demand for a HARDWARE TOKEN, which used to sit in the list above and is a
// different question now that a session can have a key and no password. Asking
// for HardwareToken asks whether a key was used; asking for multipleauthn asks
// whether there were two factors. A passwordless session answers the first and
// not the second, and lumping them together answered the first one wrong —
// refusing a session that had done precisely what was asked for.
const WAUTH_HARDWARE = WsModel.terms('wsfed.wauth', 'wauth', 'hardware');

// The `wa` actions, the model's `wsfed.request`; `answered: false` names a
// service this profile defines and this service does not run.
const WA_SIGN_IN = WsModel.term('wsfed.request', 'signIn');
const WA_SIGN_OUT = WsModel.term('wsfed.request', 'signOut');
const WA_CLEANUP = WsModel.term('wsfed.request', 'signOutCleanup');
const WA_NOT_ANSWERED = WsModel.termsOf('wsfed.request')
  .filter(function (one) {
    return one.answered === false;
  }).map(function (one) {
    return one.value;
  });

const PASSIVE_PATH = '/wsfed';
// THE ONE-TRIP MARKER OF A SIGN-IN MECHANISM RE-PROMPT (#457), on the return
// address the way `step_up.HONOURED` is. A browser that sets it itself only
// turns the re-prompt into the refusal: it can skip the trip, never the rule.
const MECHANISM_MARKER = 'sts_mechanism_retry';

// IDENTITY-PROVIDER-INITIATED SIGN-IN (#426, #712): `/wsfed/initiate/{rp}`,
// or `/wsfed/initiate?wtrealm=` for an identifier a path segment carries
// badly (a URL whose %2F a proxy refuses). WS-Federation 1.2 defines no such
// request — section 13.2.1's wsignin1.0 is the relying party's — so this is
// this service's own link, gated per relying party by wsfed.idpInitiatedSso.
const INITIATE_PATH = '/wsfed/initiate';
// THE ONE-TRIP MARKER OF A STEP-UP ON RISK at that link (#712), as
// `MECHANISM_MARKER` is of a mechanism re-prompt and for the same reason:
// a browser that sets it itself only turns the step-up into the refusal.
const RISK_MARKER = 'sts_risk_retry';
// THE ONE-TRIP MARKER OF A CONDITIONAL-ACCESS STEP-UP (#1396), the same
// shape as the risk marker and for the same reason: a browser that sets
// it itself only turns the step-up into the refusal.
const CA_MARKER = 'sts_ca_retry';
// What the link reads, and nothing else: wctx goes back to the relying party
// byte for byte, and tokenType / trust are the two non-spec switches
// `/wsfed` reads too, with the same meaning. The markers are this service's.
const INITIATE_PARAMETERS = ['wctx', 'tokenType', 'trust', MECHANISM_MARKER,
                             RISK_MARKER, CA_MARKER];

// ONE RELYING PARTY'S OWN METADATA (#494), as `/saml2/metadata/{sp}` is one
// service provider's: `/wsfed/metadata/{rp}`, the segment the application's
// identifier (its wtrealm) or its slug (`saml2_sso.slugOf()`, the one handle
// for an application every per-application path here shares).
const METADATA_PATH = '/wsfed/metadata';

// THIS PROFILE NO LONGER HOLDS AN INTERRUPTED SIGN-IN, and the store that did
// is worth a line rather than a silent deletion. `pendingSignIns` was a
// per-realm map from a sign-in id to the parameters the request arrived with,
// because the screen this module used to draw posted to `/wsfed/login` and that
// handler had to find the request again. There is no such screen and no such
// handler now — see the long note in `signIn()` — and the request travels back
// on the query string of the return address instead, which is byte for byte
// what that handler redirected to once it had a session. One less store, and
// one less thing to make per realm.

// Written with no regular expressions and nothing to escape, for the reason
// oauth2.js's ceremony script records: a backslash in a script that passes
// through a JavaScript string literal on its way out does not survive the trip.
const AUTOPOST_SCRIPT = [
  '(function () {',
  '  var f = document.getElementById("wsfed-form");',
  '  if (f) { f.submit(); }',
  '})();',
  ''
].join('\n');

// What express's app is, to `registerRoutes()`.
type RouteApp = typeof app;

interface WsFederationDeps {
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
  config: typeof config;
  gate: typeof gate;
  buildSamlAssertion: typeof saml2.buildSamlAssertion;
  buildSaml11Assertion: typeof saml11.buildSaml11Assertion;
  buildSamlAssertionAsync: typeof saml2.buildSamlAssertionAsync;
  buildSaml11AssertionAsync: typeof saml11.buildSaml11AssertionAsync;
  sessionOf: typeof authn.sessionOf;
  endSession: typeof authn.endSession;
  beginAuthentication: typeof authn.beginAuthentication;
  notePresented: typeof authn.notePresented;
  noteSessionChanged: typeof authn.noteSessionChanged;
  applications: typeof applications;
  mode: typeof mode;
  authnContext: typeof authnContext;
  documentSettings: typeof documentSettings;
  returnAddress: typeof returnAddress;
  personAttributes: typeof personAttributes;
  errorCodes: typeof errorCodes;
  stepUpMarker: string;
}

/**
 * WS-Federation 1.2's Web (Passive) Requestor Profile (section 13): the passive
 * requestor endpoint at `/wsfed`, the signed federation metadata, and a mock
 * relying party.
 *
 * Signs people in to `authn/`'s session and answers with a signed SAML 1.1 or
 * 2.0 assertion in an RSTR, posted to the relying party.
 */
class WsFederation {
  /**
   * Creates the profile.
   *
   * @param deps - the modules and functions it uses: crypto, the assertion
   * builders, the sign-in service, config, the issuance gate and the rest
   */
  constructor(private readonly deps: WsFederationDeps) {
    deps.log.debug("Entering WsFederation.constructor().");
    deps.log.debug("Leaving WsFederation.constructor().");
  }

  // What the composition root passes: the deps the module built its
  // own instance from before R2, from the same imports.
  /**
   * Returns the dependencies the default instance is built from.
   *
   * @returns the dependencies
   */
  static defaultDeps(): WsFederationDeps {
    helpers.log.debug("Entering WsFederation.defaultDeps().");
    helpers.log.debug("Leaving WsFederation.defaultDeps().");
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
      config: config,
      gate: gate,
      buildSamlAssertion: saml2.buildSamlAssertion,
      buildSaml11Assertion: saml11.buildSaml11Assertion,
      buildSamlAssertionAsync: saml2.buildSamlAssertionAsync,
      buildSaml11AssertionAsync: saml11.buildSaml11AssertionAsync,
      sessionOf: authn.sessionOf,
      endSession: authn.endSession,
      beginAuthentication: authn.beginAuthentication,
      notePresented: authn.notePresented,
      noteSessionChanged: authn.noteSessionChanged,
      applications: applications,
      mode: mode,
      authnContext: authnContext,
      documentSettings: documentSettings,
      returnAddress: returnAddress,
      personAttributes: personAttributes,
      errorCodes: errorCodes,
      stepUpMarker: stepUp.HONOURED
    };
  }

  // The root's hook for this module's load-time work. Since #523 there is
  // none: the startup check of the two issuer names went with the second.
  /**
   * Nothing to do since #523.
   *
   * @param instance - the instance installed
   */
  static wire(instance: WsFederation): void {
    helpers.log.debug("Entering WsFederation.wire(). " + typeof instance);
    helpers.log.debug("Leaving WsFederation.wire().");
  }

  // --- reading the request ---------------------------------------------------
  // 13.2.1 allows the sign-in request as a GET with a query string or as a form
  // POST. Both are read here, with the body winning over the query on a
  // collision (`common/protocol_repeats.ts`'s merge) — in development. In
  // product a parameter given twice, in one place or across both, never gets
  // this far: `refusedRepeat()` answers it first (#3041).
  private paramsOf(req) {
    const { log, parseBody } = this.deps;
    log.debug("Entering WsFederation.paramsOf(). method=" + req.method);
    const out: Record<string, any> = ProtocolRepeats.merged(req.query,
      req.method === 'POST' ? parseBody(req) : null);
    log.debug("Leaving WsFederation.paramsOf(). wa=" + (out.wa || '(none)') +
              ", " +
              Object.keys(out).length + " parameter(s).");
    return out;
  }

  // The parameters, minus the ones that must not survive a round trip through
  // the sign-in screen. `wfresh` is the one that matters: wfresh=0 demands a
  // fresh authentication, and carrying it back after the user has just
  // authenticated would demand another one, forever. It is the same trap
  // `prompt=login` sets at the authorization endpoint, and it is dropped in the
  // same place for the same reason.
  private requeryString(params, omit) {
    const { log } = this.deps;
    log.debug("Entering WsFederation.requeryString().");
    const usp = new URLSearchParams();
    Object.keys(params).forEach((k) => {
      if (omit && omit.indexOf(k) >= 0) return;
      usp.set(k, params[k]);
    });
    log.debug("Leaving WsFederation.requeryString().");
    return usp.toString();
  }

  // --- the pages -------------------------------------------------------------
  // One shell for all of them. The CSS is inline because app.js sets
  // `default-src 'none'` with `style-src 'unsafe-inline'`, so a stylesheet as a
  // separate resource would need its own exception to buy nothing.
  //
  // `t` is the page's translator (#539), for a page a person passes through;
  // without one the page is English, exactly as it always was.
  private page(title, inner, t?) {
    const { log, xmlEscape } = this.deps;
    log.debug("Entering WsFederation.page().");
    log.debug("Leaving WsFederation.page().");
    return '<!DOCTYPE html>\n<html' +
      (t ? PageLocale.htmlAttributes(t) : ' lang="en"') +
      '><head><meta charset="utf-8">' +
      '<meta name="viewport" content="width=device-width, initial-scale=1">' +
      '<title>' + xmlEscape(title) +
      '</title><style>body{font-family:system-ui,-apple-system,"Segoe ' +
      'UI",Arial,sans-serif;background:#f4f4f7;margin:0;padding:2rem;' +
      'color:#222;line-height:1.45}.card{background:#fff;border:1px solid ' +
      '#d5d5dd;border-radius:10px;padding:24px 28px;max-width:52rem;margin:0 ' +
      'auto;box-shadow:0 6px 24px rgba(0,0,0,.08)}h1{font-size:1.3em;' +
      'margin:0 0 4px;color:#12107c}h2{font-size:1em;margin:1.4em 0 .4em}' +
      'p.sub{color:#666;font-size:.85em;margin:0 0 18px}label{display:block;' +
      'font-size:.85em;font-weight:600;margin:12px 0 4px}' +
      'input[type=text],input[type=password]{width:100%;' +
      'box-sizing:border-box;padding:8px 10px;border:1px solid #bbb;' +
      'border-radius:5px;font-size:1em}.row{display:flex;gap:10px;' +
      'margin-top:20px}button{padding:9px 14px;border-radius:5px;border:1px ' +
      'solid #12107c;background:#12107c;color:#fff;font-size:.95em;' +
      'cursor:pointer}button.secondary{background:#fff;color:#12107c}' +
      '.err{background:#fdecea;border:1px solid #f5c6c2;color:#b00020;' +
      'padding:8px 10px;border-radius:5px;font-size:.9em;margin-bottom:12px}' +
      '.ok{background:#e8f5e9;border:1px solid #a5d6a7;padding:8px 10px;' +
      'border-radius:5px;font-size:.9em;margin-bottom:12px}' +
      'table{border-collapse:collapse;width:100%;margin:.5rem 0 1rem;' +
      'font-size:.85em}th,td{border:1px solid #ddd;padding:.35rem .55rem;' +
      'text-align:left;vertical-align:top}th{background:#f0f0f5}' +
      '.pass{color:#0b6b4f;font-weight:600;white-space:nowrap}' +
      '.fail{color:#b00020;font-weight:600;white-space:nowrap}' +
      '.meta{margin-top:18px;padding-top:12px;border-top:1px solid #eee;' +
      'font-size:.78em;color:#666;word-break:break-all}.meta div{margin:3px ' +
      '0}pre{background:#f4f4f8;border:1px solid #e2e2ea;border-radius:5px;' +
      'padding:.6rem;font-size:.75rem;overflow-x:auto;white-space:pre-wrap;' +
      'word-break:break-all}' +
      'code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;' +
      'font-size:.85em;background:#f4f4f8;padding:.1rem .25rem;' +
      'border-radius:3px;word-break:break-all}a{color:#12107c}ul{margin:.3em ' +
      '0;padding-left:1.2em}li{margin:.2em 0}</style></head><body><div ' +
      'class="card">' + inner + '</div></body></html>\n';
  }

  // A sentence naming what was wrong, and a status. WS-Federation defines no
  // error response for this profile — the sign-in request is a browser
  // navigation and there is nowhere to report to except the screen — so the
  // error IS a page.
  //
  // **IT IS `common/error_page.ts`'s PAGE SINCE #1327**, in the page's
  // language: the sentence in the box is chosen by the error code the caller
  // marked (`wsfedErrors.refusal.<code>`, then a general one, so a missing key
  // never draws its name), the profile's background collapsed, the way back,
  // and the diagnostics. The caller's `title` and `detail` are still written
  // in English, and are shown there as data — the Summary and the Detail an
  // operator quotes — so every sentence a refusal has always carried is still
  // on the page; only the prose around them is translated. The request is
  // the one express hangs on the response (`res.req`), so no caller changed.
  //
  // `extra` is drawn below the box, with the page's translator: what the
  // person can do next (another sign-in, the request without wauth) or what
  // the endpoint accepts.
  // error-code: none — the helper's definition (a method now), not a call
  private wsfedError(res, status, title, detail,
                     extra?: (t: any) => string) {
    const { log, errorCodes, sessionOf } = this.deps;
    // error-code: none — the helper's own trace line; every caller marks its own code
    log.debug("Entering WsFederation.wsfedError(). status=" + status +
              ", title=" + title);
    const req: any = res.req || { headers: {}, query: {} };
    let params: Record<string, any> = {};
    try {
      params = this.paramsOf(req);
    } catch (e) {
      // A body that cannot be read again leaves the request's own values out
      // of the diagnostics; the page still says what was wrong.
      log.debug("Caught in WsFederation.wsfedError(): " +
                ((e && e.message) || e));
    }
    const code = String(errorCodes.codeOf(res) || '');
    // `/wsfed/initiate/{rp}` names the relying party in the path.
    const realm = String(params.wtrealm ||
                         (req.params && req.params.rp) || '');
    const session = sessionOf(req);
    const username = String((session && session.user &&
                             session.user.username) || '');
    // WS-Federation carries no language hint of its own, so the order is
    // #539's: the person, the chooser's cookie, the browser, the relying
    // party's locale policy.
    const t = PageLocale.translatorFor(req,
      { application: this.applicationNamed(realm), username: username });
    // A LINK THAT NAMED A wreply IS NOT ECHOED (STS-WSFED-0026): the refusal
    // exists so the address is not used, and the language chooser's return
    // path would otherwise carry it back onto the page; that chooser returns
    // to the realm's front door instead, and the diagnostics leave it out.
    const echoes = code !== 'STS-WSFED-0026';
    const chooser = echoes ? ErrorPage.chooser(t, req)
      : PageLocale.chooser(t, realms.currentPrefix(),
                           realms.currentPrefix() + '/');
    const heading = code === 'STS-WSFED-0007'
      ? t.text('wsfedErrors.title.cancelled')
      : (code === 'STS-WSFED-0012' || code === 'STS-WSFED-0013'
        ? t.text('wsfedErrors.title.request')
        : t.text('wsfedErrors.title.signIn'));
    ErrorPage.send(res, {
      t: t,
      chooser: chooser,
      status: status,
      title: heading,
      message: ErrorPage.sentence(t, [
        code ? 'wsfedErrors.refusal.' + code : '',
        'wsfedErrors.refusal.general'
      ], { realm: realm, wa: String(params.wa || '') }),
      after: extra ? extra(t) : '',
      background: t.html('wsfedErrors.background'),
      diagnostics: [
        { label: t.text('errorPages.wa'), value: params.wa },
        { label: t.text('errorPages.wtrealm'), value: realm },
        { label: t.text('errorPages.wreply'),
          value: echoes ? params.wreply : '' },
        { label: t.text('errorPages.wctx'), value: params.wctx },
        { label: t.text('errorPages.signedInAs'), value: username },
        { label: t.text('errorPages.summary'), value: title },
        { label: t.text('errorPages.detail'), value: detail }
      ]
    });
    // error-code: none — the helper's own trace line; every caller marks its own code
    log.debug("Leaving WsFederation.wsfedError().");
  }

  // THE TWO WAYS FORWARD a refused wauth demand offers (#1327, translated):
  // sign in again as the demand asks, or the same request without wauth —
  // a link, so it is markup, and the sentence and the link's words are two
  // messages joined here.
  private waysForward(t, retry: string, params): string {
    const { log, xmlEscape, stepUpMarker } = this.deps;
    log.debug("Entering WsFederation.waysForward().");
    const out = '<h2>' + t.html('wsfedErrors.forward.heading') +
      '</h2><ul><li>' + retry + '</li><li>' +
      t.html('wsfedErrors.forward.without') + ' <a href="' + PASSIVE_PATH +
      '?' + xmlEscape(this.requeryString(params, ['wauth', stepUpMarker])) +
      '">' + t.html('wsfedErrors.forward.withoutLink') + '</a></li></ul>';
    log.debug("Leaving WsFederation.waysForward().");
    return out;
  }

  // --- what goes in the token ------------------------------------------------
  // The claims, once, in the shape each token type wants. Written from the one
  // user object so the two assertions cannot describe different people — which
  // they did while this was two lists.
  private claimsFor(sessionUser, authnMethod, authnInstant) {
    const { log, personAttributes } = this.deps;
    log.debug("Entering WsFederation.claimsFor(). user=" +
              sessionUser.username);
    // THE PERSON, with absent facts left OUT (2026-09-12). Development is
    // exactly the list it always was — userFor() invents all four persona facts
    // there. In product it invents none, so they come off the directory entry
    // or are omitted rather than signed as empty claims; see
    // saml/person_attributes.ts. The UPN goes with the mail address, for the
    // reason below.
    const user = personAttributes.personFor(sessionUser);
    const claims = personAttributes.withoutAbsent([
      Object.assign(claimOf('nameidentifier'), { value: user.sub }),
      Object.assign(claimOf('name'), { value: user.username }),
      Object.assign(claimOf('givenname'), { value: user.given_name }),
      Object.assign(claimOf('surname'), { value: user.family_name }),
      Object.assign(claimOf('emailaddress'), { value: user.email }),
      // The UPN and the mail address are the same string here because userFor()
      // mints one address, and inventing a second identifier that differed
      // would be a distinction with nothing behind it. A relying party matching
      // on `upn` still gets the shape it expects.
      Object.assign(claimOf('upn'), { value: user.email }),
      Object.assign(claimOf('authenticationmethod'), { value: authnMethod }),
      Object.assign(claimOf('authenticationinstant'), { value: authnInstant })
    ]);
    log.debug("Leaving WsFederation.claimsFor(). " + claims.length +
              " claim(s).");
    return claims;
  }

  // What the session says actually happened, in each token type's vocabulary.
  // Nothing here is configurable by the request, which is the point: `wauth`
  // asks, the session answers.
  //
  // The multi-factor test is `hwk` AND `pwd`, not `hwk` alone. It used to be
  // the latter, which was right while every session carrying a key had been
  // through a password step first and is wrong the moment one has not: a
  // passwordless sign-in would have produced `multipleauthn`, which is the one
  // claim this profile refuses to fake — and it would have satisfied a wauth
  // demanding two factors with a session that had one.
  //
  // **SINCE 2026-09-12 THE READING IS `saml/authn_context.ts`'s**, shared with
  // both SAML profiles, and it fixed a defect all three copies had: the fall
  // through answered `am:password` / PasswordProtectedTransport for a TLS
  // client certificate, a Kerberos ticket, a federated sign-in and the
  // unauthenticated session alike — so a `wauth` demanding a password was
  // honoured by a session in which nobody typed one. Password, security-key and
  // two-factor sessions produce exactly what they always did.
  private authnMethodsFor(session) {
    const { authnContext, log } = this.deps;
    log.debug("Entering WsFederation.authnMethodsFor().");
    const read = authnContext.forSession(session);
    log.debug("Leaving WsFederation.authnMethodsFor(). " + read.kind + ".");
    return { saml11: read.saml11, saml2: read.saml2, kind: read.kind,
             multiFactor: read.multiFactor, hardwareKey: read.hardwareKey };
  }

  // The token type asked for. Three ways, in precedence order, and the first
  // two are the specification's:
  //
  //   * `wreq`, which carries a whole RST — the spec-blessed way to say
  //     anything WS-Trust can express, and TokenType is what a passive client
  //     puts in it
  //   * `tokenType`, a NON-SPEC query parameter, because typing a whole RST
  //     into a URL to see the other token type is not something anybody
  //     should have to do to try this by hand
  //   * the default, SAML 1.1
  //
  // `wreqptr` is refused rather than dereferenced. It names a URL the IdP is
  // meant to fetch the request from, and a mock that fetched an arbitrary URL
  // handed to it in a query parameter would be a server-side request forgery
  // with a specification citation attached.
  private tokenTypeFor(params) {
    const { errorCodes, firstByLocal, log, textByLocal } = this.deps;
    log.debug("Entering WsFederation.tokenTypeFor().");
    let asked = '';
    let from = 'the default';
    if (params.wreq) {
      try {
        const doc = new DOMParser().parseFromString(String(params.wreq),
                                                    'text/xml');
        asked = textByLocal(doc, 'TokenType');
        if (asked) from = 'the wreq RST';
        // AppliesTo in a wreq is read only to be reported: wtrealm is the realm
        // this profile names, and two answers to "who is this token for" must
        // not both be authoritative. A disagreement is logged because it is a
        // client bug worth seeing, not silently resolved.
        const appliesTo = firstByLocal(doc, 'AppliesTo');
        const address = appliesTo ? textByLocal(appliesTo, 'Address') : '';
        if (address && params.wtrealm && address !== String(params.wtrealm)) {
          log.debug('wsfed: the wreq RST names AppliesTo "' + address + '" ' +
              'while wtrealm is "' +
                    params.wtrealm + '"; wtrealm wins in this profile.');
        }
      } catch (e) {
        log.debug("Caught in WsFederation.tokenTypeFor(): " +
                  ((e && e.message) || e));
        // Not XML. Reported and ignored rather than fatal — the request can
        // still be answered with the default token, and the log says the wreq
        // was unreadable.
        log.error(errorCodes.tag('STS-WSFED-0014') +
                  'wsfed: the wreq parameter is not readable XML: ' +
                  e.message);
      }
    }
    if (!asked && params.tokenType) {
      asked = String(params.tokenType);
      from = 'the non-spec tokenType parameter';
    }
    // The short forms, because nobody types the URN by hand twice: each
    // token type's `shortForms` in the model.
    const short = WsModel.termsOf('wsfed.tokenType').find(function (one) {
      return (one.shortForms || []).indexOf(asked) >= 0;
    });
    if (short) {
      asked = short.value;
    }
    if (!asked) {
      log.debug("Leaving WsFederation.tokenTypeFor(). SAML 1.1, from " + from +
                ".");
      return { tokenType: SAML11_TOKEN_TYPE, from: from };
    }
    if (WsModel.terms('wsfed.tokenType').indexOf(asked) < 0) {
      log.debug("Leaving WsFederation.tokenTypeFor(). An unsupported token " +
                "type was asked for: " + asked);
      return { error: asked, from: from };
    }
    log.debug("Leaving WsFederation.tokenTypeFor(). " + asked + ", from " +
              from + ".");
    return { tokenType: asked, from: from };
  }

  // --- the sign-in response (13.2.2) -----------------------------------------
  // The RSTR that goes in `wresult`. Not signed itself — the assertion inside
  // it is, which is what a relying party checks; a signature over the wrapper
  // would be something no RP in this profile looks at.
  private buildRstr(tokenType, assertionXml, realm, lifetimeMin, trustVersion) {
    const { iso, log, logArtifact, xmlEscape } = this.deps;
    log.debug("Entering WsFederation.buildRstr(). tokenType=" + tokenType +
              ", trust=" +
              trustVersion);
    // The model's `trust` parameter: `1.3`, else 2005/02.
    const trust13 = WsModel.param('wsfed.passive', 'trust').accepts
      .indexOf(String(trustVersion)) >= 0;
    const trustNs = trust13 ? TRUST_1_3 : TRUST_2005_02;
    const wsu = WsModel.term('wsse.namespace', 'utility');
    const keyType = trust13
      ? WsModel.relative('wst.keyType', 'bearer', trustNs)
      // 2005/02 has no /Bearer: the value that says "no proof key, this is a
      // bearer token" in that vintage is NoProofKey out of the identity
      // namespace, and it is what AD FS puts here.
      : WsModel.term('wsfed.keyType', 'noProofKey');
    const appliesTo = realm
      ? '<wsp:AppliesTo xmlns:wsp="' + WsModel.term('wsp.namespace', 'policy') +
        '">' + WsModel.children('wsp.AppliesTo', {
          endpointReference: '<wsa:EndpointReference xmlns:wsa="' +
            WsModel.term('wsa.namespace', 'addressing') + '">' +
            WsModel.children('wsa.EndpointReference', {
              address: '<wsa:Address>' + xmlEscape(realm) +
                '</wsa:Address>' }) + '</wsa:EndpointReference>' }) +
        '</wsp:AppliesTo>'
      : '';
    // The element order is AD FS's and is worth keeping: Lifetime, AppliesTo,
    // RequestedSecurityToken, TokenType, RequestType, KeyType — the model's
    // `wsfed.RequestSecurityTokenResponse`. The WS-Trust schema is a
    // sequence, so a relying party built on a generated parser rejects any
    // other order, and the ones that hand-parse were written against this
    // one.
    const inner = WsModel.children('wsfed.RequestSecurityTokenResponse', {
      lifetime: '<t:Lifetime>' + WsModel.children('wst.Lifetime', {
        created: '<wsu:Created xmlns:wsu="' + wsu + '">' + iso(0) +
          '</wsu:Created>',
        expires: '<wsu:Expires xmlns:wsu="' + wsu + '">' + iso(lifetimeMin) +
          '</wsu:Expires>' }) + '</t:Lifetime>',
      appliesTo: appliesTo,
      requestedSecurityToken: '<t:RequestedSecurityToken>' + assertionXml +
        '</t:RequestedSecurityToken>',
      tokenType: '<t:TokenType>' + tokenType + '</t:TokenType>',
      requestType: '<t:RequestType>' +
        WsModel.relative('wst.request', 'issue', trustNs) +
        '</t:RequestType>',
      keyType: '<t:KeyType>' + keyType + '</t:KeyType>' });
    const rstr = '<t:RequestSecurityTokenResponse xmlns:t="' + trustNs + '">' +
                 inner +
                 '</t:RequestSecurityTokenResponse>';
    const wresult = trust13
      ? WsModel.hold('wsfed.RequestSecurityTokenResponseCollection',
        '<t:RequestSecurityTokenResponseCollection xmlns:t="' + trustNs +
        '">' + WsModel.children('wsfed.RequestSecurityTokenResponseCollection',
          { response: rstr }) +
        '</t:RequestSecurityTokenResponseCollection>',
        'WS-Federation sign-in response')
      : WsModel.hold('wsfed.RequestSecurityTokenResponse', rstr,
                     'WS-Federation sign-in response');
    logArtifact('WS-Federation wresult (RSTR)', 'as posted to the relying ' +
                                                'party',
                wresult);
    log.debug("Leaving WsFederation.buildRstr(). " + wresult.length +
              " characters.");
    return wresult;
  }

  // THE APPLICATION A `wtrealm` IS, by the name it is registered under, or the
  // realm itself where there is none. The realm is what goes on the wire —
  // the audience, the page, what a sign-out names — and this is what decides:
  // whether it is registered, the role it requires, the consent it asks for
  // and its own settings. Read by the realm, an application registered under
  // another name had none of them.
  private applicationNamed(realm: string): string {
    const { applications, log } = this.deps;
    log.debug("Entering WsFederation.applicationNamed().");
    const found = realm ? applications.forWsfedRealm(realm) : null;
    log.debug("Leaving WsFederation.applicationNamed().");
    return found ? String(found.identifier) : String(realm || '');
  }

  // ---------------------------------------------------------------------------
  // THE TOKEN, ENCRYPTED TO THE RELYING PARTY (#2981; rcbj: "support it where
  // the spec allows").
  //
  // WHAT THE SPECIFICATIONS ALLOW. WS-Federation 1.2 section 13.2.2 puts
  // whatever token the RSTR carries in `wresult` and says nothing against
  // sealing it; WS-Trust 1.3 section 4.4 leaves what RequestedSecurityToken
  // holds to the token, and WSS SOAP Message Security 1.1 section 9 is how
  // an XML token is sealed — an xenc:EncryptedData in its place. So the
  // token is encrypted in the form its own specification gives it, and
  // nothing else in the RSTR is:
  //
  //   * a SAML 2.0 assertion becomes `<saml:EncryptedAssertion>` (SAML core
  //     2.0 section 2.3.4), the element a SAML 2.0 relying party reads;
  //   * a SAML 1.1 assertion becomes a bare `<xenc:EncryptedData
  //     Type="...#Element">` (XML Encryption section 3.4), because SAML 1.1
  //     defines no encrypted assertion of its own, and an EncryptedData in
  //     place of the token is how WS-Security and WS-Trust seal one.
  //
  // SIGNED FIRST, THEN ENCRYPTED, as `saml/CLAUDE.md` argues for SAML 2.0:
  // the signature is inside the ciphertext, so what the relying party
  // verifies is what it decrypted.
  //
  // WHOSE KEY: `samlEncryptionCertificate` on the wtrealm's application entry
  // — the certificate the SAML 2.0 identity provider encrypts this
  // application's assertions to, set on the console or through
  // `/admin-api`, or written by consuming its SAML metadata. ONE certificate
  // for one application's assertions, whichever profile carried them, as a
  // relying-party trust holds one encryption certificate whatever protocol
  // it speaks. Not a registered or observed SIGNING certificate, which the
  // SAML 2.0 path falls back to: a WS-Federation relying party signs
  // nothing in this profile, and a key it never published for encryption is
  // not one it asked to be encrypted to.
  //
  // WHEN: whenever the certificate is there, in both modes. A passive
  // request carries no recipient certificate and WS-Federation metadata has
  // no "want encrypted" flag; the registered key is the request, as a
  // SAML 2.0 service provider's `use="encryption"` KeyDescriptor is.
  // With none the token goes out in clear, as it always has — that is the
  // profile, not a downgrade, and the relying party's own policy decides
  // whether it takes it (this service's relying party refuses plaintext in
  // product, STS-FED-0140).
  //
  // WHAT HAPPENS WHEN THE KEY CANNOT BE USED is the SAML 2.0 identity
  // provider's rule, `mode.sendsWeakerThanAsked()`:
  //
  //   * a certificate the realm's certificate checks refuse as a recipient
  //     (paranoid PKI mode: expired, may not encipher, revoked) is REFUSED in
  //     both modes (STS-WSFED-0033) — what SAML 2.0 does with one;
  //   * a certificate that cannot be read or encrypted to (a key XML
  //     Encryption has no transport for, a curve it does not know) is
  //     REFUSED in product (STS-WSFED-0034): the relying party registered a
  //     key and plaintext would be a downgrade it never agreed to. In
  //     development the signed assertion goes out IN CLEAR, logged under the
  //     same code every time, because a mock that stopped issuing when a key
  //     was wrong would hide the defect from the person setting it up.
  //
  // THE ALGORITHMS ARE FIXED (`TOKEN_CIPHER`, `TOKEN_KEY_TRANSPORT`) and
  // that is deliberate. The SAML 2.0 settings and their per-application
  // overrides still offer AES-CBC and rsa-1_5 for old service providers;
  // this profile has no such past, so it starts where XML Encryption 1.1
  // ends up, and what it sends is what this service's own WS-Federation
  // relationships accept by default.
  // ---------------------------------------------------------------------------
  /**
   * Finds the certificate a relying party's token is encrypted to.
   *
   * @param realm - the wtrealm
   * @returns `{ pem, source }`, `{ pem: '' }` when none is registered,
   *   `{ refused, code }` when the certificate checks refuse it, or
   *   `{ unusable }` when it cannot be encrypted to
   */
  private tokenRecipientFor(realm: string): any {
    const { applications, errorCodes, log, stsCrypto } = this.deps;
    log.debug("Entering WsFederation.tokenRecipientFor(). realm=" + realm);
    const record = realm ? applications.forWsfedRealm(realm) : null;
    const value = ((record && record.fields) || {}).samlEncryptionCertificate;
    const text = String((Array.isArray(value) ? value[0] : value) ||
                        '').trim();
    if (!text) {
      log.debug("Leaving WsFederation.tokenRecipientFor(). None registered.");
      return { pem: '' };
    }
    const pem = text.indexOf('-----BEGIN') === 0 ? text
      : '-----BEGIN CERTIFICATE-----\n' +
        (text.replace(/\s+/g, '').match(/.{1,64}/g) || []).join('\n') +
        '\n-----END CERTIFICATE-----\n';
    // THE KEY, read before anything is issued: RSA is wrapped to, EC agreed
    // with and ML-KEM encapsulated to (`crypto.encryptElement()`); anything
    // else has no XML Encryption key transport here.
    let type = '';
    try {
      const key: any = stsCrypto.recipientPublicKey(pem);
      type = String((key && key.asymmetricKeyType) || '');
    } catch (e) {
      log.debug("Caught in WsFederation.tokenRecipientFor(): " +
                ((e && e.message) || e));
      log.debug("Leaving WsFederation.tokenRecipientFor(). Unreadable.");
      return { pem: '', unusable: 'samlEncryptionCertificate is not a ' +
               'certificate this service can read (' +
               ((e && e.message) || e) + ')' };
    }
    if (type !== 'rsa' && type !== 'ec' && !/^ml-kem/.test(type)) {
      log.debug("Leaving WsFederation.tokenRecipientFor(). A " +
                (type || 'unknown') + " key.");
      return { pem: '', unusable: 'samlEncryptionCertificate holds a ' +
               (type || 'unknown') + ' key, and XML Encryption here wraps ' +
               'to RSA, agrees with EC or encapsulates to ML-KEM' };
    }
    // Held to its use case under paranoid PKI mode (#1360): in date, may
    // encipher, not revoked. Registered on the application that named it,
    // so it needs no chain — the SAML 2.0 identity provider's reading.
    // Lazily, as `saml2_sso.ts` reaches it: the door reaches the authority.
    const held = require('../common/certificate_trust')
      .pinnedSync('encryption-recipient', pem, { named: true });
    if (!held.ok) {
      log.warn(errorCodes.tag(held.code) + 'wsfed: the encryption ' +
               'certificate of "' + realm + '" is not encrypted to: ' +
               held.why);
      log.debug("Leaving WsFederation.tokenRecipientFor(). Refused.");
      return { pem: '', refused: 'samlEncryptionCertificate is refused as ' +
               'an encryption recipient: ' + held.why, code: held.code };
    }
    log.debug("Leaving WsFederation.tokenRecipientFor(). A " + type +
              " certificate.");
    return { pem: pem, source: 'samlEncryptionCertificate' };
  }

  /**
   * Encrypts a signed assertion to its relying party, or hands it back.
   *
   * @param realm - the wtrealm
   * @param tokenType - the token type URI
   * @param assertionXml - the signed assertion
   * @param recipient - what `tokenRecipientFor()` answered
   * @returns `{ xml, encrypted }`, with `failed` set when it was to be
   *   encrypted and could not be (`xml` is then the plaintext)
   */
  private encryptToken(realm: string, tokenType: string, assertionXml: string,
                       recipient: any): any {
    const { errorCodes, log, logArtifact, stsCrypto } = this.deps;
    log.debug("Entering WsFederation.encryptToken(). realm=" + realm);
    if (recipient && recipient.unusable) {
      // Development only: product refused before the assertion was built.
      log.error(errorCodes.tag('STS-WSFED-0034') + 'wsfed: the token for "' +
                realm + '" is going out IN CLEAR because ' +
                recipient.unusable + '. Product mode refuses the sign-in.');
      log.debug("Leaving WsFederation.encryptToken(). Unusable; plaintext.");
      return { xml: assertionXml, encrypted: false,
               failed: recipient.unusable };
    }
    if (!recipient || !recipient.pem) {
      log.debug("Leaving WsFederation.encryptToken(). No certificate; the " +
                "token goes as it is.");
      return { xml: assertionXml, encrypted: false };
    }
    const saml2Token = tokenType === SAML2_TOKEN_TYPE;
    try {
      const xml = stsCrypto.encryptElement(assertionXml, recipient.pem,
        Object.assign({ algorithm: TOKEN_CIPHER,
                        keyTransport: TOKEN_KEY_TRANSPORT,
                        logArtifact: logArtifact },
                      saml2Token ? { wrapper: 'saml:EncryptedAssertion' }
                                 : { bare: true }));
      log.info('wsfed: the ' + (saml2Token ? 'SAML 2.0' : 'SAML 1.1') +
               ' token for "' + realm + '" is encrypted (' + TOKEN_CIPHER +
               ', to the certificate on ' + recipient.source + ').');
      log.debug("Leaving WsFederation.encryptToken(). Encrypted.");
      return { xml: xml, encrypted: true };
    } catch (e) {
      log.debug("Caught in WsFederation.encryptToken(): " +
                ((e && e.message) || e));
      const why = 'the token could not be encrypted to ' + recipient.source +
        ' (' + ((e && e.message) || e) + ')';
      log.error(errorCodes.tag('STS-WSFED-0034') + 'wsfed: ' + why + ' for "' +
                realm + '"' + (this.deps.mode.sendsWeakerThanAsked()
                  ? ', so it is going out IN CLEAR (development mode).'
                  : '; the sign-in is refused.'));
      log.debug("Leaving WsFederation.encryptToken(). Failed.");
      return { xml: assertionXml, encrypted: false, failed: why };
    }
  }

  // The refusal when a registered certificate cannot be used. A page, for
  // this profile's reason (section 13 has no error response); 500, because
  // nothing about the request or the person is wrong — the relying party's
  // registration is, and an operator fixes it. The CALLER marks the code, on
  // the line before. The reason is logged under that code and not drawn: it
  // can carry a library's message about the key, which is the operator's to
  // read in the log, and the page's sentence already says what happened.
  private refuseUnencrypted(res, realm: string) {
    const { log } = this.deps;
    log.debug("Entering WsFederation.refuseUnencrypted().");
    log.debug("Leaving WsFederation.refuseUnencrypted().");
    // error-code: none — both callers mark STS-WSFED-0033 or 0034 first
    return this.wsfedError(res, HttpStatus.INTERNAL_SERVER_ERROR,
                           'The token cannot be encrypted',
                           'Relying party "' + realm + '" registered an ' +
                           'encryption certificate, and the token cannot be ' +
                           'encrypted to it. Correct ' +
                           'samlEncryptionCertificate on its application ' +
                           'entry.');
  }

  // The auto-submitting form of 13.2.2, and the two policy notes that go with
  // it.
  //
  // **This page runs a script, and it is one of the few responses in this
  // service that relax `script-src`** (the root CLAUDE.md lists all seven) — to
  // `'self'`, naming `/wsfed/autopost.js`, exactly as the WebAuthn page does.
  // An inline script would not run at all under the default policy, silently,
  // leaving a page that looks like it is working and never posts. The submit
  // button is not a fallback nobody sees: with scripting off it is the whole
  // mechanism, so it is labelled for a person rather than hidden.
  //
  // **`form-action` is deliberately absent from the policy, here as
  // everywhere.** app.js records why for the OAuth redirect; this profile is
  // the other half of the same reason and a stronger one: the form posts to
  // `wreply`, which is by definition another origin. `form-action 'self'` would
  // block the sign-in response from ever reaching the relying party, and the
  // symptom is a sign-in that appears to succeed while the RP simply never
  // hears anything.
  //
  // IN THE PERSON'S LANGUAGE (#539), the words only: `t` is the page's
  // translator. No language chooser: the page is drawn mid-flow, and no GET
  // redraws it without issuing a token again — it is on screen for an
  // instant.
  private signInResponsePage(wreply, wresult, wctx, realm, tokenType, t,
                             hold?, req?) {
    const { log, xmlEscape } = this.deps;
    log.debug("Entering WsFederation.signInResponsePage(). wreply=" + wreply);
    // Cancel sits outside the form so it does not post the response
    // (ASVS 5.0.0 3.7.3, #2518). Absent unless the notice holds.
    const inner = '<h1>' + t.html('handoff.wsfed.signingIn.heading') +
      '</h1><p class="sub">' + t.html('handoff.wsfed.signingIn.sub') +
      '</p><form method="post" ' +
      'action="' + xmlEscape(wreply) + '" id="wsfed-form">' +
        '<input type="hidden" name="wa" value="' + WA_SIGN_IN + '">' +
        '<input type="hidden" name="wresult" value="' + xmlEscape(wresult) +
      '">' +
        (wctx !== undefined && wctx !== null && wctx !== ''
          ? '<input type="hidden" name="wctx" value="' + xmlEscape(wctx) +
              '">' :
         '') +
        '<div class="row"><button type="submit">' +
      t.html('handoff.common.continueToRp') +
      '</button></div></form>' +
      (hold ? RedirectNotice.rememberControl(req, t, String(wreply || ''),
                                             'wsfed-form') +
              RedirectNotice.cancelMarkup(t) : '') +
      '<div class="meta"><div>wa: ' +
      '<code>' + WA_SIGN_IN + '</code></div><div>' +
      t.html('handoff.wsfed.postingTo', { destination: wreply }) +
      '</div><div>' + t.html('handoff.wsfed.realm', { realm: realm }) +
      '</div><div>' + t.html('handoff.wsfed.tokenType',
                             { tokenType: tokenType }) + '</div>' +
      '<div>' + (wctx ? t.html('handoff.wsfed.wctxEchoed', { wctx: wctx })
                      : t.html('handoff.wsfed.wctxNone')) +
      '</div><div>' +
      (hold
        ? t.html('handoff.common.leaving.held')
        : t.html('handoff.common.autopost',
                 { script: '/wsfed/autopost.js' })) +
      '</div></div>';
    log.debug("Leaving WsFederation.signInResponsePage().");
    return inner;
  }

  private sendSignInResponse(res, inner, t, hold?) {
    const { app, log } = this.deps;
    log.debug("Entering WsFederation.sendSignInResponse().");
    // The same shape of exception the WebAuthn page takes, and no wider: a
    // named resource, not 'unsafe-inline'.
    // ITS ONE SCRIPT BY ITS HASH AND THIS RESPONSE'S NONCE (ASVS 5.0.0
    // 3.4.3, #2402), drawn here after the page's body and the policy built
    // from what was drawn, never from the page, which carries `wctx`.
    // Not drawn while the notice holds (ASVS 5.0.0 3.7.3, #2518), so no
    // unused nonce is issued. Off, or not a browser, the form still
    // submits itself.
    const scripts = hold ? null : ScriptIntegrity.scripts();
    const tag = scripts
      ? scripts.tag('/wsfed/autopost.js',
                    ScriptIntegrity.of(AUTOPOST_SCRIPT))
      : '';
    if (hold) {
      res.set('Content-Security-Policy', app.contentSecurityPolicy({}));
    } else if (scripts) {
      res.set('Content-Security-Policy',
              app.contentSecurityPolicy({
                'script-src': scripts.sources() }));
    }
    res.status(HttpStatus.OK).type('text/html').set('Cache-Control', 'no-store')
       .send(this.page(t.text('handoff.wsfed.signingIn.title'), inner + tag,
                       t));
    log.debug("Leaving WsFederation.sendSignInResponse().");
  }

  private sendPage(res, status, title, inner) {
    const { log } = this.deps;
    log.debug("Entering WsFederation.sendPage().");
    res.status(status)
       .type('text/html')
       .set('Cache-Control', 'no-store')
       .send(this.page(title, inner));
    log.debug("Leaving WsFederation.sendPage().");
  }

  // --- wfresh (13.2.1) -------------------------------------------------------
  // "wfresh=0" means authenticate now whatever the session says; "wfresh=N"
  // means the authentication must be no older than N MINUTES (not seconds —
  // this is the one place WS-Federation and OIDC's max_age differ in unit, and
  // reading it as seconds makes every request look fresh).
  private freshEnough(session, wfresh) {
    const { log } = this.deps;
    log.debug("Entering WsFederation.freshEnough(). wfresh=" + wfresh);
    if (wfresh === undefined || wfresh === null || wfresh === '') {
      log.debug("Leaving WsFederation.freshEnough(). None was asked for.");
      return { ok: true };
    }
    const minutes = parseInt(String(wfresh), 10);
    if (isNaN(minutes) || minutes < 0) {
      log.debug("Leaving WsFederation.freshEnough(). wfresh is not a number " +
                "of minutes.");
      return { ok: false, invalid: true };
    }
    if (minutes === 0) {
      log.debug("Leaving WsFederation.freshEnough(). wfresh=0 demands a " +
                "fresh authentication.");
      return { ok: false, why: 'wfresh=0: this relying party asked for a ' +
                               'fresh ' +
                               'authentication.' };
    }
    // Read through the `Session` concept (#1579).
    const ageMin = (Date.now() / 1000 -
                    (authn.sessionView(session).authTime || 0)) / 60;
    if (ageMin > minutes) {
      log.debug("Leaving WsFederation.freshEnough(). The session is " +
                Math.round(ageMin) +
          " minutes old.");
      return { ok: false, why: 'wfresh=' + minutes + ': the existing session ' +
                                                     'authenticated ' +
                               Math.round(ageMin) + ' minutes ago.' };
    }
    log.debug("Leaving WsFederation.freshEnough(). The session is fresh " +
              "enough.");
    return { ok: true };
  }

  // The screen's note for a wauth (#36, #737). The hardware and multi-factor
  // sentences are the ones this profile has always shown. An EAP class says
  // a passkey, and the hardware URI says a hardware-protected one.
  private wauthScreenNote(stepUpNow: boolean, demand: string,
                          phishingClass: string): string {
    const { log } = this.deps;
    log.debug("Entering WsFederation.wauthScreenNote().");
    let note = 'the authentication method this relying party asked for.';
    if (demand === 'eap') {
      const key = phishingClass === 'phrh'
        ? 'a hardware-protected passkey' : 'a phishing-resistant passkey';
      note = stepUpNow
        ? 'the authentication method this relying party asked for, ' +
          'which your session has not earned — so ' + key +
          ' is required this time.'
        : 'the authentication method this relying party asked for: ' +
          key + ' is required.';
    } else if (stepUpNow) {
      note = 'the authentication method this relying party asked for, ' +
             'which your session does not have — so ' +
             (demand === 'hardware'
               ? 'a security key is required this time, on its own or ' +
                 'after your password.'
               : 'a second factor is required this time.');
    }
    log.debug("Leaving WsFederation.wauthScreenNote().");
    return note;
  }

  // --- sign-in (13.2.1 -> 13.2.2) -------------------------------------------
  private signIn(req, res, params) {
    const { applications, beginAuthentication, errorCodes, log, mode,
            notePresented, returnAddress, sessionOf, xmlEscape,
            stepUpMarker } = this.deps;
    log.debug("Entering WsFederation.signIn(). wtrealm=" +
              (params.wtrealm || '(none)'));

    if (params.wreqptr) {
      log.debug("Leaving WsFederation.signIn(). wreqptr was used.");
      errorCodes.mark(res, 'STS-WSFED-0001');
      log.debug("Leaving WsFederation.signIn().");
      return this.wsfedError(res, HttpStatus.BAD_REQUEST,
                             'wreqptr is not dereferenced',
        'This request carries wreqptr, which names a URL the identity ' +
        'provider is meant to fetch the request from. This service will not ' +
        'fetch an arbitrary URL handed to it in a query parameter — that is ' +
        'a server-side request forgery with a specification citation ' +
        'attached. Send the request in wreq by value instead.');
    }

    const realm = String(params.wtrealm || '');
    if (!realm) {
      log.debug("Leaving WsFederation.signIn(). No wtrealm.");
      errorCodes.mark(res, 'STS-WSFED-0002');
      log.debug("Leaving WsFederation.signIn().");
      return this.wsfedError(res, HttpStatus.BAD_REQUEST, 'wtrealm is required',
        'A wsignin1.0 request must name the relying party it is for (section ' +
        '13.2.1). The realm becomes the assertion\'s audience restriction, ' +
        'and an assertion with no audience is one any relying party would be ' +
        'entitled to accept.');
    }

    // A RELYING PARTY NOBODY REGISTERED GETS NOTHING IN PRODUCT (#496).
    // rcbj, 2026-10-06: an unregistered application gets a 404 or its
    // protocol's own "unknown application" error, and this profile has no
    // error response of its own (section 13), so the answer is a 404 page —
    // asked HERE, before the wreply is resolved, before the person is sent
    // to the sign-in screen, and before issueSignInResponse()'s `seen()`.
    // "Registered" is #494's: `appRegisteredBy` on the wtrealm's own entry
    // (`IssuerNames.registeredApplication()`), so an entry a development
    // sighting filed is refused like no entry. Development issues under the
    // shared entityID and files the realm, as it always did.
    if (!mode.issuesToUnregisteredApplications() &&
        !IssuerNames.registeredApplication(this.applicationNamed(realm))) {
      log.info('wsfed: refused a wsignin1.0 in product mode — the wtrealm "' +
               realm + '" is not a registered relying party.');
      errorCodes.mark(res, 'STS-WSFED-0021');
      log.debug("Leaving WsFederation.signIn(). The wtrealm is not " +
                "registered.");
      return this.wsfedError(res, HttpStatus.NOT_FOUND,
                             'That relying party is not registered',
        'wtrealm is "' + realm + '", and no relying party is registered ' +
        'under that name in this realm. In product mode this identity ' +
        'provider issues a token only to a relying party registered ahead ' +
        'of time (the console, /admin-api, RFC 7591 or an LDAP add under ' +
        'ou=applications); one that was only seen is not registered.');
    }

    // WHO MAY START A SIGN-IN (#426, #712): a relying party's own wsignin1.0
    // is answered only while wsfed.spInitiatedSso is on for it — the realm
    // setting, or wsfedSpInitiatedSso on its entry. Asked here, beside the
    // registration, before the wreply is resolved or anybody is sent to sign
    // in. A wsignin1.0 is an unsigned URL anybody can build, so turning this
    // off CLOSES THE DOOR (identity-provider-initiated sign-in,
    // /wsfed/initiate, stays the only way in) rather than proving who
    // knocked.
    if (!this.switchOn(realm, 'wsfed.spInitiatedSso')) {
      log.info('wsfed: refused a wsignin1.0 for "' + realm + '" — a sign-in ' +
               'this relying party starts is turned off for it.');
      errorCodes.mark(res, 'STS-WSFED-0028');
      log.debug("Leaving WsFederation.signIn(). wsfed.spInitiatedSso is off.");
      return this.wsfedError(res, HttpStatus.FORBIDDEN,
                             'This relying party may not start a ' +
                                       'sign-in',
        'wtrealm is "' + realm + '". A sign-in this relying party starts ' +
        '(wa=wsignin1.0) is turned off for it — wsfed.spInitiatedSso, or ' +
        'wsfedSpInitiatedSso on its application entry. A sign-in to it can ' +
        'start only at this identity provider, if that is turned on.');
    }

    // wreply is optional (13.2.1). With none, the response goes to the
    // wsfedReplyUrl registered for wtrealm, and with none registered the
    // request is refused: until #592 it went to this service's own mock
    // relying party, and there is nowhere real to post it now.
    //
    // It is NOT validated against anything IN DEVELOPMENT MODE, exactly as
    // post_logout_redirect_uri is not at /oauth2/logout, and for the same
    // stated reason — that mode accepts arbitrary return URLs on purpose.
    //
    // **IN PRODUCT MODE IT IS (2026-09-12).**
    // `mode.acceptsUnregisteredAddresses()` false means the wreply must be one
    // of the `wsfedReplyUrl` values on the wtrealm's own application entry,
    // compared exactly; a request naming none gets the registered one. An
    // identity provider posts to the endpoint registered for the realm, and
    // in that mode there is a registration to consult.
    // `saml/return_address.ts` is the rule, shared with both SAML profiles.
    //
    // Either way it must be an absolute http(s) URL, because a form action that
    // is not one posts back to this origin and the failure reads as the relying
    // party having ignored the response.
    const realmEntry = applications.forWsfedRealm(realm);
    // WHICH OF THE ENTRY'S wreply VALUES COUNT is
    // `applications.returnAddressesOf()`'s to say (2026-09-12): in product one
    // a development-mode request recorded is still marked OBSERVED and is
    // withheld until an operator confirms it.
    const replyKnown = applications.returnAddressesOf(realmEntry || {},
                                                      'wsfedReplyUrl');
    const replyTo = returnAddress.resolve({
      requested: params.wreply ? String(params.wreply) : '',
      // A request with no wreply goes to the entry's registered one in both
      // modes since #592 — development had passed no registration here and
      // sent it to /wsfed/rp instead, which is deleted.
      registered: replyKnown.registered,
      unconfirmed: replyKnown.unconfirmed,
      attribute: 'wsfedReplyUrl',
      parameter: 'wreply',
      application: this.applicationNamed(realm)
    });
    if (!replyTo.ok) {
      log.info('wsfed: refused a wsignin1.0 for "' + realm + '": ' +
               replyTo.why);
      log.debug("Leaving WsFederation.signIn(). The wreply is not registered.");
      errorCodes.mark(res, errorCodes.codeOf(replyTo) || 'STS-WSFED-0003');
      log.debug("Leaving WsFederation.signIn().");
      return this.wsfedError(res, HttpStatus.BAD_REQUEST,
                             'That wreply is not registered',
                             replyTo.why);
    }
    const wreply = String(replyTo.url);
    if (!/^https?:\/\//i.test(wreply)) {
      log.debug("Leaving WsFederation.signIn(). wreply is not an absolute " +
                "http(s) URL.");
      errorCodes.mark(res, 'STS-WSFED-0004');
      log.debug("Leaving WsFederation.signIn().");
      return this.wsfedError(res, HttpStatus.BAD_REQUEST,
                             'wreply must be an absolute URL',
        'wreply is "' + wreply + '". The sign-in response is a form POST to ' +
        'that address, and a relative or non-http(s) value posts back to ' +
        'this service instead — which looks exactly like a relying party ' +
        'that ignored the response.');
    }

    const asked = this.tokenTypeFor(params);
    if (asked.error) {
      log.debug("Leaving WsFederation.signIn(). An unsupported token type " +
                "was asked for.");
      errorCodes.mark(res, 'STS-WSFED-0005');
      log.debug("Leaving WsFederation.signIn().");
      return this.wsfedError(res, HttpStatus.BAD_REQUEST,
                             'That token type is not offered',
        'This request asked for "' + asked.error + '" (from ' + asked.from +
        '). ' +
        'This identity provider issues SAML 1.1 ' +
        '(' + SAML11_TOKEN_TYPE + ') and SAML 2.0 (' + SAML2_TOKEN_TYPE + ') ' +
        'assertions, which are the two token types its federation metadata ' +
        'advertises in fed:TokenTypesOffered.');
    }

    // wauth: what authentication method the relying party is demanding.
    // ONE URI (13.2.1). classOfUri() recognises an EAP class on that whole
    // string (#737). signInFor() splits on whitespace, which would turn two
    // URIs into a list this parameter does not have, so it is not what
    // admits the value: a pair of class URIs stays the refusal below.
    const wauth = params.wauth ? String(params.wauth) : '';
    if (wauth && WAUTH_PASSWORD.indexOf(wauth) < 0 &&
        WAUTH_MULTIFACTOR.indexOf(wauth) < 0 &&
        WAUTH_HARDWARE.indexOf(wauth) < 0 &&
        !PhishingResistance.classOfUri(wauth)) {
      log.debug("Leaving WsFederation.signIn(). wauth named a method this " +
                "service cannot perform.");
      errorCodes.mark(res, 'STS-WSFED-0006');
      log.debug("Leaving WsFederation.signIn().");
      return this.wsfedError(res, HttpStatus.BAD_REQUEST,
                             'That authentication method is not ' +
                                       'available',
        'wauth asked for "' + wauth + '". This identity provider can ' +
        'perform a password sign-in, a sign-in with a security key, a ' +
        'multi-factor one and a phishing-resistant passkey, and asks the ' +
        'person for what a demand needs when the session does not have it.',
        // The URIs are data; the heading and the note are the page's.
        (t) => '<h2>' + t.html('wsfedErrors.accepts.heading') + '</h2><ul>' +
        WAUTH_PASSWORD.concat(WAUTH_MULTIFACTOR, WAUTH_HARDWARE, [
          PhishingResistance.URI_PHR, PhishingResistance.URI_PHRH
        ]).map((v) => {
          return '<li><code>' + xmlEscape(v) + '</code></li>';
        }).join('') + '</ul><p>' + t.html('wsfedErrors.accepts.note') +
        '</p>');
    }

    // ---------------------------------------------------------------------
    // THE PERSON CANCELLED AT THE SCREEN, or it failed. `authn.js` reports back
    // on the query string of the return address and leaves it to the CALLER to
    // decide what its protocol does about it — and this profile's answer is the
    // one it has always given: NOTHING GOES TO THE RELYING PARTY. Section
    // 13.2.2 defines a sign-in RESPONSE and no error response beside it, so an
    // RP learns only that the browser never came back. Saying so on a page here
    // is the honest version, and it is the same page the old `POST
    // /wsfed/login` rendered for its own cancel button.
    //
    // IT MUST BE HANDLED BEFORE THE SESSION CHECK. With no session and no
    // branch here, the request that comes back carrying `authn_error` would be
    // sent straight to the authentication service again, which would report the
    // same failure again, forever.
    // ---------------------------------------------------------------------
    if (params.authn_error) {
      log.debug("Leaving WsFederation.signIn(). The sign-in did not " +
                "complete: " +
                params.authn_error);
      errorCodes.mark(res, 'STS-WSFED-0007');
      log.debug("Leaving WsFederation.signIn().");
      return this.wsfedError(res, HttpStatus.OK, 'Sign-in cancelled',
        // Text, escaped once where it is drawn (as diagnostics, #1327).
        'The sign-in did not complete — the authentication service reported "' +
        String(params.authn_error_description || params.authn_error) +
        '". This profile has no error response to send a relying party — ' +
        'unlike an OAuth authorization request, which would be answered with ' +
        'error=access_denied at its redirect_uri, and unlike SAML 2.0, which ' +
        'has a status for it — ' +
        'so ' + realm + ' is simply never posted to.');
    }

    // Already signed in, and fresh enough? Then this is the second pass — after
    // the screen, or a later request on a session that already exists — and the
    // response goes out now. This is where single sign-on happens.
    const session = sessionOf(req);
    const fresh = session ? this.freshEnough(session,
                                             params.wfresh) : { ok: true };
    if (fresh.invalid) {
      log.debug("Leaving WsFederation.signIn(). wfresh was not a number.");
      errorCodes.mark(res, 'STS-WSFED-0008');
      log.debug("Leaving WsFederation.signIn().");
      return this.wsfedError(res, HttpStatus.BAD_REQUEST,
                             'wfresh must be a number of minutes',
        'wfresh is "' + params.wfresh + '". Section 13.2.1 makes it the ' +
        'maximum age of the authentication in MINUTES, with 0 meaning ' +
        '"authenticate now" — it is not a number of seconds and it is not a ' +
        'boolean.');
    }
    // ---------------------------------------------------------------------
    // `wauth` DEMANDING A FACTOR THE SESSION DOES NOT HAVE IS A STEP-UP, IN
    // EVERY MODE (2026-09-17, #36).
    //
    // It was a refusal until this date, and the argument for that was the
    // SESSION: `wauth` is read on a request that already has one, and
    // re-authenticating somebody who is signed in was said to be `wfresh`'s
    // job. That argument did not survive RFC 9470 arriving one directory over:
    // `acr_values=mfa` on a one-factor session sends the person back through
    // the sign-in with the second factor REQUIRED, and a re-authentication
    // ADDS an event to the same session rather than replacing it
    // (`authn/CLAUDE.md`, *What an authenticated identity is*). So this does
    // what that does, through the same two pieces: `beginAuthentication()`
    // with `forceMfa`, and `step_up.HONOURED` on the return address.
    //
    //   * a HARDWARE TOKEN is met by a key in EITHER role — the second factor
    //     after a password, or the passwordless sign-in — and is checked
    //     first, because a two-factor session with a key satisfies both
    //     demands while a passwordless one satisfies only this;
    //   * MULTI-FACTOR is met only by two factors, so a passwordless key does
    //     not answer it, however phishing-resistant it is.
    //
    // Either unmet: the person is sent to sign in again, and the screen
    // demands what the relying party did — `step_up.screenDemand()`. A
    // MULTI-FACTOR demand is `forceMfa`: a password and a second factor, any
    // second factor. A HARDWARE demand is `forceKey` (2026-09-17): the screen
    // offers a security key ALONE or AFTER A PASSWORD and nothing else — no
    // one-time code, no recovery code, no Kerberos ticket, no wallet — since
    // it used to be `forceMfa`, which could not take a key on its own and
    // let a one-time code through only to be refused here on the way back.
    // Still unmet on the way back — the marker is on the request —
    // and the request is REFUSED, with the two codes this profile always had:
    // ONE sign-in attempt, then a refusal, which is `step_up.ts`'s rule and
    // for its reason (a demand the screen cannot meet would otherwise loop).
    // The marker can be forged onto a first request, and what that buys is a
    // refusal instead of a sign-in — nothing anybody else would want.
    //
    // An EAP class URI (#737) is that same one trip, not a third list. The
    // URIs live on common/phishing_resistance.ts. signInFor() sets forceKey,
    // and phishingClass 'phrh' only for the hardware URI. Still unmet is
    // STS-WSFED-0030, recorded and never sent. assertionUri() puts the
    // earned class on the token; '' leaves the class the token has always
    // carried, byte for byte.
    // ---------------------------------------------------------------------
    const eapSignIn = PhishingResistance.signInFor(wauth ? [wauth] : []);
    const demand = WAUTH_HARDWARE.indexOf(wauth) >= 0 ? 'hardware'
      : WAUTH_MULTIFACTOR.indexOf(wauth) >= 0 ? 'mfa'
      : (eapSignIn.eapOnly ? 'eap' : '');
    const stepUpHonoured = String(params[stepUpMarker] || '') === '1';
    const methods = session ? this.authnMethodsFor(session) : null;
    const unmet = !!(session && demand &&
                     (demand === 'hardware' ? !methods.hardwareKey
                      : demand === 'mfa' ? !methods.multiFactor
                      : !PhishingResistance.eapDemandMet(session, [wauth])));
    if (session && fresh.ok && unmet && stepUpHonoured) {
      if (demand === 'eap') {
        const which = eapSignIn.phishingClass === 'phrh'
          ? 'a hardware-protected passkey' : 'a passkey';
        log.debug("Leaving WsFederation.signIn(). wauth asked for an EAP " +
                  "class and the session had not earned it after the " +
                  "step-up.");
        errorCodes.mark(res, 'STS-WSFED-0030');
        log.debug("Leaving WsFederation.signIn().");
        return this.wsfedError(res, HttpStatus.BAD_REQUEST,
                               'The class was not earned',
          'wauth asked for "' + wauth + '". You were asked to sign in ' +
          'again with ' + which + ', and the session that came back ' +
          'still had not earned that class. This service will not claim ' +
          'a class the session did not earn.',
          (t) => this.waysForward(t, eapSignIn.phishingClass === 'phrh'
            ? t.html('wsfedErrors.forward.retryHardwarePasskey')
            : t.html('wsfedErrors.forward.retryPasskey'), params));
      }
      if (demand === 'hardware') {
        log.debug("Leaving WsFederation.signIn(). wauth asked for a hardware " +
                  "token and the session still has none after the step-up.");
        errorCodes.mark(res, 'STS-WSFED-0009');
        log.debug("Leaving WsFederation.signIn().");
        return this.wsfedError(res, HttpStatus.BAD_REQUEST,
                               'No security key was used',
          'wauth asked for "' + wauth + '". You were asked to sign in again ' +
          'with a security key, and the session that came back still used ' +
          'none. This service will not claim a key that was never ' +
          'presented.',
          (t) => this.waysForward(t, t.html('wsfedErrors.forward.retryKey',
            { multi: AM_MULTIFACTOR, hardware: AM_HARDWARE_SAML11 }),
            params));
      }
      log.debug("Leaving WsFederation.signIn(). wauth asked for " +
                "multi-factor and the session still has one factor after " +
                "the step-up.");
      errorCodes.mark(res, 'STS-WSFED-0010');
      log.debug("Leaving WsFederation.signIn().");
      return this.wsfedError(res, HttpStatus.BAD_REQUEST, 'Still one factor',
        'wauth asked for "' + wauth + '". You were asked to sign in again ' +
        'with a second factor, and the session that came back still has ONE ' +
        'factor. This service will not claim a second factor that did not ' +
        'happen, and a phishing-resistant single factor is still a single ' +
        'one.',
        (t) => this.waysForward(t, t.html('wsfedErrors.forward.retrySecond',
          { multi: AM_MULTIFACTOR }), params));
    }
    const stepUpNow = session && fresh.ok && unmet;
    // A REQUIRED DYNAMIC ROLE THE SESSION CHOSE NOTHING FOR (#1072): single
    // sign-on carries no new choice, so the person signs in again below,
    // where the role step is drawn; the session that comes back holds it.
    const roleOwed = !!session && fresh.ok && !stepUpNow &&
      typeof authn.roleChoiceOwed === 'function' &&
      authn.roleChoiceOwed(session, this.applicationNamed(realm));
    if (session && fresh.ok && !stepUpNow && !roleOwed) {
      // SINGLE SIGN-ON JUST HAPPENED, IF THE SESSION WAS NOT MADE FOR THIS
      // REQUEST. CAEP is a vocabulary about SESSIONS and not about the protocol
      // that minted one, so a `session-presented` is as due here as it is at
      // the authorization endpoint — and until this call existed a receiver
      // watching a stream saw a WS-Federation session start and end while every
      // single sign-on between the two was silent. `authn.notePresented()`
      // drops the FIRST presentation of a brand-new session, because that one
      // is the sign-in's own return trip through this endpoint and not single
      // sign-on; its header argues it, and the flag it spends is set by
      // `startSession()` whichever protocol called it, so a sign-in HERE and a
      // later OIDC authorization request report exactly one presentation
      // between them.
      //
      // Only a session that ANSWERS the request reaches here: one that does
      // not meet `wauth` is sent to sign in again (a re-authentication, which
      // reports itself) or refused after that, above, so a presentation
      // reported for it would name a session this request did not honour. A
      // `wfresh` too old never reaches here at all — `fresh.ok` is false and
      // the request goes to the screen, which is a re-authentication too.
      // CONSENT TO SIGN IN TO THIS RELYING PARTY (ASVS 5.0.0 7.6.2,
      // `common/sso_consent.ts`), once, where `wsfed.ssoConsent` (or the
      // entry's `wsfedSsoConsent`) asks. A wsignin1.0 is a GET, so the
      // return address is the request itself, without `consent_error`. The
      // passive requestor profile has no passive request, and a Deny is
      // this service's page, as every refusal before a token is.
      const consentStep = SsoConsent.check({
        setting: 'wsfed.ssoConsent',
        application: this.applicationNamed(realm),
        username: String((session.user || {}).username || ''),
        passive: false,
        denied: !!String((req.query || {}).consent_error || '') });
      if (consentStep.action === 'ask') {
        const consentBack = this.requeryString(params,
                                               ['wfresh', 'consent_error',
                                                'consent_error_description']);
        const toScreen = SsoConsent.begin({
          returnTo: PASSIVE_PATH + (consentBack ? '?' + consentBack : ''),
          username: String((session.user || {}).username || ''),
          application: this.applicationNamed(realm),
          decision: consentStep.decision,
          protocol: 'WS-Federation',
          details: [{ label: 'wtrealm', value: realm },
                    { label: 'wreply', value: String(wreply || '') }]
        });
        authn.holdPresentation(session);
        log.debug("Leaving WsFederation.signIn(). To the consent screen.");
        return res.set('Cache-Control', 'no-store')
          .redirect(HttpStatus.SEE_OTHER, toScreen);
      }
      if (consentStep.action === 'refuse') {
        errorCodes.mark(res, 'STS-WSFED-0031');
        log.debug("Leaving WsFederation.signIn(). No consent.");
        return this.wsfedError(res, HttpStatus.FORBIDDEN, 'Not signed in',
                               consentStep.why);
      }
      log.debug("The session stands, so the sign-in response goes out now.");
      notePresented(session, 'WS-Federation', req,
                  this.applicationNamed(realm));
      log.debug("Leaving WsFederation.signIn().");
      return this.issueSignInResponse(req, res, params, session, realm, wreply,
                                      asked.tokenType);
    }

    // ---------------------------------------------------------------------
    // Otherwise: AUTHENTICATE FIRST, through authn.js — which is what the other
    // three browser SSO profiles here have always done and what this one did
    // not until 2026-08-26.
    //
    // WHAT IT USED TO DO AND WHY THAT WAS A HOLE. It drew a sign-in screen of
    // its own, on the argument that was recorded above its `signInPage()`
    // (deleted with the screen): the parameters a
    // person needs to see for a wsignin1.0 are wtrealm, wreply, wctx, wauth and
    // whr, and a screen printing `client_id: (none)` would be describing a
    // request that does not exist. That argument was right about the SCREEN and
    // wrong about the FUNNEL — `beginAuthentication()` takes a `details` array
    // for exactly this, and saml2_sso.ts and saml11_sso.ts each pass their own
    // protocol's parameters through it. Owning the screen bought a better
    // caption and cost three things, each of which was a feature that silently
    // did nothing for this profile alone:
    //
    //   * FEDERATION. `appFederationRelationship` on the relying party's entry
    //     is read by `mechanismFor()`, which is reached only from here. So a
    //     wtrealm whose application entry named a federation partner drew a
    //     password box instead, and a federated relying party looked exactly
    //     like a working one — the failure `authn.js` calls out by name as the
    //     one worth being loud about.
    //   * `fedAuthnMechanism` on an identity-provider-side relationship, which
    //     is how a partner asking this service to authenticate somebody says
    //     what it wants done — including `federation`, which is what makes this
    //     service an identity bridge. All four values were inert here.
    //   * The WebAuthn step, in either role. `signInPage()` said so itself:
    //     "a real limitation rather than an omission". It is not a limitation
    //     now, and the note it stood under is gone with the screen.
    //
    // THE RETURN ADDRESS is the request as it arrived, on the query string —
    // byte for byte what `POST /wsfed/login` used to redirect to after calling
    // `startSession()`, so coming back runs this function again from the top
    // with a session in place. `wfresh` is dropped for the reason
    // `requeryString()` gives: it has been honoured by this pass and carrying
    // it back would demand a fresh authentication on every pass, forever.
    //
    // A `wauth` DEMANDING A FACTOR (2026-09-17, #36) makes it REQUIRED on the
    // screen — a second factor for a multi-factor demand, a security key in
    // either role for a hardware one — whether there was a session that
    // lacked it (the step-up above) or no session at all — and puts the
    // step-up marker on
    // the return address, so the pass that comes back refuses a demand still
    // unmet rather than sending the person round again. An EAP class
    // (#737) is that same marker. screenDemand() has no kind for it, so
    // the key and phishingClass come from signInFor(), above.
    // ---------------------------------------------------------------------
    const back = this.requeryString(params, ['wfresh', stepUpMarker]);
    const returnTo = PASSIVE_PATH + '?' + back +
      (demand ? (back ? '&' : '') + encodeURIComponent(stepUpMarker) + '=1'
              : '');
    if (stepUpNow) {
      const asked = demand === 'eap'
        ? (eapSignIn.phishingClass === 'phrh'
          ? 'a hardware-protected passkey' : 'a phishing-resistant passkey')
        : (demand === 'hardware' ? 'a security key' : 'a second factor');
      log.info('wsfed: wauth "' + wauth + '" for "' + realm + '" is not met ' +
               'by the session, so the person is sent to sign in again with ' +
               asked + ' required.');
    }
    // screenDemand('eap') would force neither flag (#737). The key, and
    // phishingClass 'phrh' only for that URI, come from signInFor(). When
    // wauth is not an EAP class those are false and '', so forceKey stays
    // what the hardware demand already set.
    const screen = stepUp.screenDemand(demand === 'hardware' ? 'key'
                                       : demand === 'eap' ? '' : demand);
    const where = beginAuthentication({
      returnTo: returnTo,
      protocol: 'WS-Federation',
      // WHETHER THE ACCOUNT PICKER COMES FIRST (#561), where the browser
      // holds several accounts: never when `wfresh` was given. The return
      // address drops `wfresh` (above), so an account chosen at the picker
      // would be answered on the way back however old its authentication
      // was; a fresh sign-in is what section 13.2.1 asks for, and signing in
      // as an account already in the set re-authenticates its session. Read
      // only with `authn.multipleAccounts` on; this protocol carries no hint
      // about WHICH account (`whr` names a home realm, not a person).
      accountChoice: params.wfresh !== undefined && params.wfresh !== null &&
                     params.wfresh !== '' ? 'never' : '',
      request: req,
      forceMfa: !!screen.forceMfa,
      forceKey: eapSignIn.forceKey || !!screen.forceKey,
      phishingClass: eapSignIn.phishingClass,
      // WHICH RELYING PARTY, so that an entry naming a federation relationship
      // sends the person to that partner instead of to the sign-in screen. It
      // is the raw wtrealm: the registry is keyed by the identifier a protocol
      // presented, and one this service has never heard of simply has no entry,
      // which is not an error.
      application: this.applicationNamed(realm),
      presentsClientId: false,
      details: [
        { label: 'wtrealm', value: realm,
          note: 'the relying party this token is for, and the assertion\'s ' +
                'audience restriction.' },
        { label: 'wreply', value: wreply,
          note: params.wreply
            ? 'where the sign-in response is POSTed' +
              (mode.acceptsUnregisteredAddresses() ? '.' : ', registered on ' +
                  'the realm\'s entry.')
            : 'none was sent, so the response goes to the address ' +
              'registered on the realm\'s entry.' },
        { label: 'wctx', value: String(params.wctx || '(none)'),
          note: 'echoed back byte for byte and never interpreted.' }
      ].concat(wauth
        ? [{ label: 'wauth', value: wauth,
             note: this.wauthScreenNote(!!stepUpNow, demand,
                                        eapSignIn.phishingClass) }]
        : []).concat(params.whr
        ? [{ label: 'whr', value: String(params.whr),
             note: 'a home realm was named. It is recorded rather than ' +
                   'honoured — what decides where this sign-in happens is ' +
                   'the ' +
                   'relying party\'s own entry.' }]
        : []).concat(fresh.ok
        ? []
        : [{ label: 'wfresh', value: String(params.wfresh),
             note: fresh.why }])
    });
    res.set('Cache-Control', 'no-store').redirect(HttpStatus.SEE_OTHER, where);
    log.debug("Leaving WsFederation.signIn(). To the authentication service, " +
              "returning to " +
              returnTo + ".");
  }

  // WHETHER ONE OF THE TWO WHO-MAY-START SWITCHES (#426, #710) IS ON FOR A
  // RELYING PARTY: its entry's override, else the realm's setting —
  // `applications.settingFor()`'s answer. Read as text so a boolean and the
  // directory's TRUE / FALSE agree.
  private switchOn(realm: string, settingKey: string): boolean {
    const { applications, config, log } = this.deps;
    log.debug("Entering WsFederation.switchOn(). " + settingKey + " for " +
              (realm || '(none)'));
    const value = applications.settingFor(this.applicationNamed(realm),
                                          settingKey, config);
    const on = String(value).toLowerCase() === 'true';
    log.debug("Leaving WsFederation.switchOn(). " + on);
    return on;
  }

  // THE ONE ADDRESS AN IDENTITY-PROVIDER-INITIATED RESPONSE GOES TO (#712):
  // the first `wsfedReplyUrl` REGISTERED on the relying party's entry, or ''.
  // Registered means `applications.returnAddressesOf()`'s registered half
  // AND not marked observed — in EVERY mode, where `/wsfed` believes an
  // observed address in development. The difference is the request: a
  // wsignin1.0 names its wreply, which is the relying party asking, while
  // this link is followed by whoever was handed it, so the only address it
  // may post a person's token to is one an operator put there.
  private registeredReplyOf(realm: string): string {
    const { applications, log } = this.deps;
    log.debug("Entering WsFederation.registeredReplyOf(). " + realm);
    const entry = applications.forWsfedRealm(realm) || {};
    const known = applications.returnAddressesOf(entry, 'wsfedReplyUrl');
    const observed = applications.observedReturnAddresses(entry)
      .filter(function (row) {
        return row.attribute === 'wsfedReplyUrl';
      })
      .map(function (row) {
        return row.value;
      });
    const first = (known.registered || []).filter(function (one) {
      return observed.indexOf(one) < 0;
    })[0];
    log.debug("Leaving WsFederation.registeredReplyOf(). " +
              (first || 'None registered.'));
    return first ? String(first) : '';
  }

  // --- identity-provider-initiated sign-in (#426, #712) ----------------------
  // `GET /wsfed/initiate/{rp}[?wctx=…]`, or `GET /wsfed/initiate?wtrealm=…`:
  // this identity provider starts a sign-in to a relying party that did not
  // ask, and posts the section 13.2.2 response to its REGISTERED reply
  // address. WS-Federation 1.2 has no request for it — AD FS's
  // `/adfs/ls/idpinitiatedsignon` is the same idea under its own name — so
  // the link is this service's, and every rule on it is a choice:
  //
  //   * the segment (or wtrealm) names a REGISTERED relying party, by its
  //     identifier or slug, in BOTH modes (STS-WSFED-0024): an entry that
  //     only turned up has no registered reply address to post to;
  //   * wsfed.idpInitiatedSso is on for it — OFF by default (#426's decision
  //     1), wsfedIdpInitiatedSso on the entry overriding (STS-WSFED-0025);
  //   * a `wreply` is REFUSED (STS-WSFED-0026), not ignored: the link is
  //     followed by whoever was handed it, and an address it could name is
  //     an open redirect carrying a signed token. A caller who sent one
  //     learns it was not used;
  //   * the response goes to the first registered `wsfedReplyUrl`, never an
  //     observed one, in every mode (`registeredReplyOf()`); none is
  //     STS-WSFED-0027;
  //   * `wctx` is passed through byte for byte, as at `/wsfed`;
  //   * then it is EXACTLY a wsignin1.0's issuance (#426's decision 4): the
  //     session or the sign-in screen, `notePresented()`, and
  //     `issueSignInResponse()` — the gate, the mechanism re-prompt, the
  //     sighting, `session.wsfedRealms` for `/logout` — with a step-up on risk
  //     that `/wsfed` does not take.
  //
  // Nothing about this proves the person meant to go: a relying party
  // receives a response it did not ask for, which is why it is off until an
  // application opts in.
  private initiate(req, res) {
    // wsfedError() escapes the sentence it is handed, so nothing here does.
    const { beginAuthentication, errorCodes, log, notePresented,
            sessionOf } = this.deps;
    log.debug("Entering WsFederation.initiate().");
    if (this.refusedRepeat(req, res)) {
      log.debug("Leaving WsFederation.initiate(). A repeated parameter.");
      return undefined;
    }
    const query = req.query || {};
    const segment = req.params && req.params.rp !== undefined
      ? String(req.params.rp) : '';
    const named = segment || String(query.wtrealm || '');
    if (!named) {
      errorCodes.mark(res, 'STS-WSFED-0002');
      log.debug("Leaving WsFederation.initiate(). No relying party named.");
      return this.wsfedError(res, HttpStatus.BAD_REQUEST, 'wtrealm is required',
        'An identity-provider-initiated sign-in names the relying party it ' +
        'is for: ' + INITIATE_PATH + '/{rp}, or ' + INITIATE_PATH +
        '?wtrealm=…, with the relying party\'s identifier or slug.');
    }
    const realm = this.relyingPartyOfSegment(named);
    if (!realm) {
      log.info('wsfed: refused an identity-provider-initiated sign-in — "' +
               named + '" is not a registered relying party.');
      errorCodes.mark(res, 'STS-WSFED-0024');
      log.debug("Leaving WsFederation.initiate(). Not registered.");
      return this.wsfedError(res, HttpStatus.NOT_FOUND,
                             'That relying party is not registered',
        '"' + named + '" names no relying party registered in this realm. ' +
        'This identity provider starts a sign-in only to a registered ' +
        'relying party, in every mode, because the response goes only to ' +
        'an address an operator registered for it.');
    }
    if (!this.switchOn(realm, 'wsfed.idpInitiatedSso')) {
      log.info('wsfed: refused an identity-provider-initiated sign-in to "' +
               realm + '" — it is turned off for that relying party.');
      errorCodes.mark(res, 'STS-WSFED-0025');
      log.debug("Leaving WsFederation.initiate(). wsfed.idpInitiatedSso is " +
                "off.");
      return this.wsfedError(res, HttpStatus.FORBIDDEN,
                             'This identity provider may not start ' +
                                       'a sign-in here',
        'A sign-in to "' + realm + '" that starts at this identity provider ' +
        'is turned off — wsfed.idpInitiatedSso, or wsfedIdpInitiatedSso on ' +
        'its application entry. It is off until an application opts in: the ' +
        'relying party would receive a response it did not ask for.');
    }
    if (Object.prototype.hasOwnProperty.call(query, 'wreply')) {
      log.info('wsfed: refused an identity-provider-initiated sign-in to "' +
               realm + '" that named a wreply.');
      errorCodes.mark(res, 'STS-WSFED-0026');
      log.debug("Leaving WsFederation.initiate(). A wreply was sent.");
      return this.wsfedError(res, HttpStatus.BAD_REQUEST,
                             'wreply is not accepted here',
        'An identity-provider-initiated sign-in posts only to the reply ' +
        'address registered for "' + realm + '" (wsfedReplyUrl). It is ' +
        'refused rather than ignored, so that whoever built this link learns ' +
        'the address it named was not used. Remove wreply from the link.');
    }
    const wreply = this.registeredReplyOf(realm);
    if (!/^https?:\/\//i.test(wreply)) {
      log.info('wsfed: refused an identity-provider-initiated sign-in to "' +
               realm + '" — no usable reply address is registered.');
      errorCodes.mark(res, 'STS-WSFED-0027');
      log.debug("Leaving WsFederation.initiate(). No registered reply " +
                "address.");
      return this.wsfedError(res, HttpStatus.BAD_REQUEST,
                             'No reply address is registered',
        (wreply ? 'The first wsfedReplyUrl registered for "' + realm +
                  '" is "' + wreply + '", which is not an absolute http(s) ' +
                  'URL.'
                : 'No wsfedReplyUrl is registered for "' + realm + '" — ' +
                  'one only observed from a request does not count here.') +
        ' An identity-provider-initiated response goes only to a ' +
        'registered reply address, so there is nowhere to send it.');
    }

    // THE PARAMETERS THE LINK CARRIES, and nothing else: a `wreq`, `wauth`,
    // `wfresh` or `whr` is the relying party's vocabulary and this request
    // is not the relying party's. `wtrealm` rides along only in the query
    // form, because there it is how the link names the relying party.
    const params: Record<string, any> = {};
    if (!segment) {
      params.wtrealm = named;
    }
    INITIATE_PARAMETERS.forEach(function (key) {
      if (query[key] !== undefined) {
        params[key] = String(query[key]);
      }
    });
    const linkPath = segment
      ? INITIATE_PATH + '/' + encodeURIComponent(segment) : INITIATE_PATH;
    const asked = this.tokenTypeFor(params);
    if (asked.error) {
      errorCodes.mark(res, 'STS-WSFED-0005');
      log.debug("Leaving WsFederation.initiate(). An unsupported token " +
                "type was asked for.");
      return this.wsfedError(res, HttpStatus.BAD_REQUEST,
                             'That token type is not offered',
        'This link asked for "' + asked.error + '" (from ' + asked.from +
        '). This identity provider issues SAML 1.1 (' + SAML11_TOKEN_TYPE +
        ') and SAML 2.0 (' + SAML2_TOKEN_TYPE + ') assertions.');
    }

    // The sign-in failed or was cancelled: nothing goes to the relying
    // party, for `signIn()`'s reason, and before the session check for its
    // other one — a request back carrying `authn_error` would otherwise go
    // to the screen again, forever.
    if (query.authn_error) {
      errorCodes.mark(res, 'STS-WSFED-0007');
      log.debug("Leaving WsFederation.initiate(). The sign-in did not " +
                "complete: " + query.authn_error);
      return this.wsfedError(res, HttpStatus.OK, 'Sign-in cancelled',
        'The sign-in did not complete — the authentication service ' +
        'reported "' + String(query.authn_error_description ||
                              query.authn_error) +
        '" — so ' + realm + ' is never posted to.');
    }

    const session = sessionOf(req);
    // A LINK THAT ASKS FOR A FRESH SIGN-IN (#1072): `wfresh=0`, WS-Federation
    // 1.2 section 13.2.1's "authenticate now", which the portal's "Sign in
    // again" adds so a person may choose dynamic roles for this relying
    // party. Not carried back (it is not in INITIATE_PARAMETERS), so the
    // return lands here with the new sign-in and goes on.
    const fresh = String(query.wfresh || '') === '0';
    // And a required dynamic role the session chose nothing for (#1072).
    const roleOwed = !!session && !fresh &&
      typeof authn.roleChoiceOwed === 'function' &&
      authn.roleChoiceOwed(session, this.applicationNamed(realm));
    if (!session || fresh || roleOwed) {
      // TO THE SIGN-IN SCREEN AND BACK TO THIS LINK, which runs again from
      // the top with a session — the switch and the reply address are asked
      // again on the way back, so turning either off in between is honoured.
      const back = this.requeryString(params, [MECHANISM_MARKER,
                                               RISK_MARKER]);
      const returnTo = linkPath + (back ? '?' + back : '');
      const where = beginAuthentication({
        returnTo: returnTo,
        protocol: 'WS-Federation',
        // A fresh sign-in asks for one account, not the browser's.
        accountChoice: fresh ? 'never' : '',
        // The relying party, so an entry naming a federation relationship
        // sends the person to that partner, as at `/wsfed`.
        application: this.applicationNamed(realm),
        presentsClientId: false,
        details: [
          { label: 'wtrealm', value: realm,
            note: 'the relying party this identity provider is signing you ' +
                  'in to; it did not ask.' },
          { label: 'wreply', value: wreply,
            note: 'the reply address registered for it, where the sign-in ' +
                  'response is POSTed.' },
          { label: 'wctx', value: String(params.wctx || '(none)'),
            note: 'echoed back byte for byte and never interpreted.' }
        ]
      });
      res.set('Cache-Control', 'no-store').redirect(HttpStatus.SEE_OTHER,
                                                    where);
      log.debug("Leaving WsFederation.initiate(). To the authentication " +
                "service, returning to " + returnTo + ".");
      return;
    }

    // CONSENT, AS AT `/wsfed` (ASVS 5.0.0 7.6.2): this link is the one ANY
    // page can send a browser to, so it asks too. It comes back as itself,
    // without `consent_error`; a Deny is this service's page.
    const consentStep = SsoConsent.check({
      setting: 'wsfed.ssoConsent',
      application: this.applicationNamed(realm),
      username: String((session.user || {}).username || ''),
      passive: false,
      denied: !!String(query.consent_error || '') });
    if (consentStep.action === 'ask') {
      const consentBack = this.requeryString(params,
        ['consent_error', 'consent_error_description']);
      const toScreen = SsoConsent.begin({
        returnTo: linkPath + (consentBack ? '?' + consentBack : ''),
        username: String((session.user || {}).username || ''),
        application: this.applicationNamed(realm),
        decision: consentStep.decision,
        protocol: 'WS-Federation',
        details: [{ label: 'wtrealm', value: realm },
                  { label: 'wreply', value: String(wreply || '') }]
      });
      authn.holdPresentation(session);
      log.debug("Leaving WsFederation.initiate(). To the consent screen.");
      return res.set('Cache-Control', 'no-store').redirect(HttpStatus.SEE_OTHER,
                                                           toScreen);
    }
    if (consentStep.action === 'refuse') {
      errorCodes.mark(res, 'STS-WSFED-0031');
      log.debug("Leaving WsFederation.initiate(). No consent.");
      return this.wsfedError(res, HttpStatus.FORBIDDEN, 'Not signed in',
                             consentStep.why);
    }
    // SINGLE SIGN-ON, for `signIn()`'s reason: CAEP's `session-presented`
    // is about the session, whichever door presented it.
    notePresented(session, 'WS-Federation', req,
                  this.applicationNamed(realm));
    log.debug("Leaving WsFederation.initiate(). Issuing.");
    return this.issueSignInResponse(req, res, params, session, realm, wreply,
                                    asked.tokenType,
                                    { path: linkPath, riskStepUp: true });
  }

  // ONE ISSUING PATH FOR BOTH WAYS IN (#712). `entry` says which door the
  // request came through: `path` is where a sign-in trip returns to — `/wsfed`
  // for a wsignin1.0, the `/wsfed/initiate` link for one this identity
  // provider started — and `riskStepUp` turns a policy denial on risk into a
  // step-up rather than a refusal. Everything else — the gate, the sighting,
  // the assertion, the record of the realm on the session that `/logout`
  // reads — is the same code for both, which is the point of #426's
  // decision 4: an identity-provider-initiated issuance runs what a
  // relying-party-initiated one runs.
  private issueSignInResponse(req, res, params, session, realm, wreply,
                             tokenType,
                             entry?: { path: string; riskStepUp: boolean }) {
    const { applications, buildSaml11AssertionAsync, buildSamlAssertionAsync,
            config, errorCodes, gate, log, mode } = this.deps;
    log.debug("Entering WsFederation.issueSignInResponse(). tokenType=" +
              tokenType);
    const returnPath = (entry && entry.path) || PASSIVE_PATH;
    // The asked EAP class (#737). wauth is one URI; '' when the request
    // did not name one — including the identity-provider-initiated link,
    // which carries no wauth. assertionUri() is '' unless that URI was
    // asked AND the session earned it, so the flags below stay false and
    // '' and the assertion keeps the class it has always carried.
    const wauth = params.wauth ? String(params.wauth) : '';
    const eapSignIn = PhishingResistance.signInFor(wauth ? [wauth] : []);
    const askedClass = PhishingResistance.assertionUri(session, [wauth]);

    // THE ROLE GATE, first thing in the one funnel every sign-in response goes
    // through — before the registry sighting below, because that call records a
    // token having been ISSUED and nothing has been. A refusal is a PAGE, for
    // this profile's usual reason and stated once more because it is the reason
    // this file refuses everything else the same way: section 13 has no error
    // response at all, a sign-in request is a browser navigation, and there is
    // nothing to redirect an error to. 403 rather than 400 — the request was
    // well formed and the answer is about who is asking.
    const roleAnswer = gate.check({
      application: this.applicationNamed(realm),
      presentsClientId: false,
      kind: gate.ISSUANCE.WSFED_TOKEN,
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
      session: session,
      // THIS DOOR CAN ANSWER A CONDITIONAL ACCESS STEP-UP (#1396): one trip
      // to re-authenticate, below, where the relying party allows a step-up
      // at its link and the trip has not been taken. After it — or with no
      // person behind the session — a step-up policy is answered
      // `unsupported-step-up` (STS-CA-0005).
      caStepUp: !!(entry && entry.riskStepUp) &&
        session.authenticated !== false &&
        String(params[CA_MARKER] || '') !== '1'
    });
    // A SESSION ON A SIGN-IN MECHANISM THE RELYING PARTY DOES NOT ALLOW
    // (#457) is sent to sign in again, ONCE — the screen offers only the
    // allowed mechanisms and refuses a sign-in with any other — and a request
    // back from that trip still unmet is the refusal page below.
    if (!roleAnswer.allowed && roleAnswer.mechanism &&
        String(params[MECHANISM_MARKER] || '') !== '1' &&
        session.authenticated !== false) {
      const back = this.requeryString(params, ['wfresh', MECHANISM_MARKER]);
      // A second factor the relying party does not allow (#475) is its
      // own.
      errorCodes.mark(res, roleAnswer.mechanism.secondFactor
        ? 'STS-WSFED-0022' : 'STS-WSFED-0017');
      log.info('wsfed: "' + realm + '" allows signing in with ' +
               roleAnswer.mechanism.allowed.join(', ') + ', and the session ' +
               'of "' + String((session.user || {}).username) + '" used ' +
               'none of them; sent to sign in again.');
      const where = this.deps.beginAuthentication({
        returnTo: returnPath + '?' + back + (back ? '&' : '') +
                  encodeURIComponent(MECHANISM_MARKER) + '=1',
        hint: String((session.user || {}).username || ''),
        // An EAP wauth stays in force across the re-prompt (#737). A
        // password the relying party allows would otherwise replace the
        // class, and the return would refuse it. Both are false and ''
        // when wauth did not name an EAP class, which is what omitting
        // them was.
        forceKey: eapSignIn.forceKey,
        phishingClass: eapSignIn.phishingClass,
        protocol: 'WS-Federation',
        application: this.applicationNamed(realm),
        presentsClientId: false,
        details: [
          { label: 'wtrealm', value: realm,
            note: 'it allows signing in with ' +
                  roleAnswer.mechanism.allowed.join(', ') + ' only.' }
        ]
      });
      log.debug("Leaving WsFederation.issueSignInResponse(). A re-prompt " +
                "for an allowed sign-in mechanism.");
      return res.set('Cache-Control', 'no-store').redirect(HttpStatus.SEE_OTHER,
                                                           where);
    }
    // A STEP-UP ON RISK IS A SIGN-IN, NOT AN ERROR (#62 P3), at the
    // identity-provider-initiated link (#712) — the authorization endpoint's
    // road (`oauth-oidc/oauth2.ts`, `issueAuthorizationResponse()`): the
    // policy denied on the risk of the session and named a factor, the
    // person is here in a browser, so they are sent to re-authenticate with
    // that factor demanded and come back to the same link. ONCE: the return
    // carries `RISK_MARKER`, and a request back from that trip still denied
    // gets the refusal below (STS-WSFED-0029) rather than another trip —
    // a screen that cannot meet the demand would otherwise loop. A forged
    // marker on a first request only makes the person get the refusal
    // sooner; it can skip the trip, never the rule.
    //
    // NOT AT `/wsfed` (`riskStepUp` false there): a wsignin1.0 denied on risk
    // is refused 403 STS-WSFED-0011 as it always was. #712 is the
    // identity-provider-initiated door; the relying party's own is unchanged.
    const riskStepUp = !!(entry && entry.riskStepUp) && !roleAnswer.allowed &&
      !!roleAnswer.risk && roleAnswer.risk.action === 'step-up' &&
      !roleAnswer.risk.observed && session.authenticated !== false;
    const riskRetried = String(params[RISK_MARKER] || '') === '1';
    if (riskStepUp && !riskRetried) {
      const back = this.requeryString(params, ['wfresh', RISK_MARKER]);
      errorCodes.mark(res, 'STS-RISK-0017');
      log.info('wsfed: the issuance policy asks for a ' +
               roleAnswer.risk.factor + ' on the risk of the session of "' +
               String((session.user || {}).username || '') + '" for "' +
               realm + '"; sent to re-authenticate.');
      const where = this.deps.beginAuthentication({
        returnTo: returnPath + '?' + back + (back ? '&' : '') +
                  encodeURIComponent(RISK_MARKER) + '=1',
        hint: String((session.user || {}).username || ''),
        forceMfa: roleAnswer.risk.factor === 'second-factor',
        forceKey: roleAnswer.risk.factor === 'security-key' ||
                  eapSignIn.forceKey,
        phishingClass: eapSignIn.phishingClass,
        protocol: 'WS-Federation',
        application: this.applicationNamed(realm),
        presentsClientId: false,
        details: [
          { label: 'wtrealm', value: realm,
            note: 'signing in to it asks for a ' + roleAnswer.risk.factor +
                  ' this time.' }
        ]
      });
      log.debug("Leaving WsFederation.issueSignInResponse(). A step-up on " +
                "risk.");
      return res.set('Cache-Control', 'no-store').redirect(HttpStatus.SEE_OTHER,
                                                           where);
    }
    // A STEP-UP CONDITIONAL ACCESS ASKED FOR (#1396), the same one trip at
    // the same identity-provider-initiated link. A factor of `mfa` is a
    // second factor; `phr` and `acr` are a key. After the trip the refusal
    // below carries the conditional-access code, not a WS-Federation one.
    // Absent when the feature is off, so a role denial stays STS-WSFED-0011.
    const ca = roleAnswer.conditionalAccess || null;
    const caStepUp = !!(entry && entry.riskStepUp) && !roleAnswer.allowed &&
      !!ca && ca.enforced && ca.action === 'step-up' &&
      session.authenticated !== false;
    const caRetried = String(params[CA_MARKER] || '') === '1';
    if (caStepUp && !caRetried) {
      const back = this.requeryString(params, ['wfresh', CA_MARKER]);
      errorCodes.mark(res, 'STS-CA-0004');
      log.info('wsfed: conditional access asks for a ' +
               (ca.factor || 'mfa') + ' for "' +
               String((session.user || {}).username || '') + '" to "' +
               realm + '"; sent to re-authenticate.');
      const caWhere = this.deps.beginAuthentication({
        returnTo: returnPath + '?' + back + (back ? '&' : '') +
                  encodeURIComponent(CA_MARKER) + '=1',
        hint: String((session.user || {}).username || ''),
        forceMfa: ca.factor === 'mfa' || !ca.factor,
        forceKey: ca.factor === 'phr' || ca.factor === 'acr' ||
                  eapSignIn.forceKey,
        phishingClass: eapSignIn.phishingClass,
        protocol: 'WS-Federation',
        application: this.applicationNamed(realm),
        presentsClientId: false,
        details: [
          { label: 'wtrealm', value: realm,
            note: 'signing in to it asks for a ' + (ca.factor || 'mfa') +
                  ' this time.' }
        ]
      });
      log.debug("Leaving WsFederation.issueSignInResponse(). A step-up on " +
                "conditional access.");
      return res.set('Cache-Control', 'no-store').redirect(
        HttpStatus.SEE_OTHER, caWhere);
    }
    if (!roleAnswer.allowed) {
      log.info('wsfed: the issuance policy refused a token for "' +
               String((session.user || {}).username) + '" to "' + realm +
               '". ' +
               roleAnswer.why);
      log.debug("Leaving WsFederation.issueSignInResponse(). The issuance " +
                "policy refused it.");
      // A realm being removed (#262) is its own code.
      // A sign-in mechanism still not allowed after the one trip (#457) is
      // its own.
      // A step-up on risk still denied after its one trip (#712) is its own.
      // Conditional access (#1396) names its own code. A step-up that
      // came back still unmet is 0004, or 0005 when the factor cannot be
      // asked. A hard denial is the code on the answer. The feature off
      // leaves `conditionalAccess` absent, and the mark stays 0011.
      const caCode = ca && ca.enforced && ca.code &&
        String(ca.code).indexOf('STS-CA-') === 0 ? String(ca.code) : '';
      const caRetryCode = caStepUp
        ? (caCode === 'STS-CA-0005' ? 'STS-CA-0005' : 'STS-CA-0004') : '';
      errorCodes.mark(res, roleAnswer.retiring ? 'STS-CORE-0121'
        : (roleAnswer.mechanism
          ? (roleAnswer.mechanism.secondFactor ? 'STS-WSFED-0023'
                                               : 'STS-WSFED-0018')
          : (caRetryCode || (riskStepUp ? 'STS-WSFED-0029'
            : (caCode || 'STS-WSFED-0011')))));
      log.debug("Leaving WsFederation.issueSignInResponse().");
      return this.wsfedError(res, HttpStatus.FORBIDDEN, 'Refused by policy',
                             roleAnswer.why,
        (t) => '<p>' + t.html('wsfedErrors.policy.note') + '</p>');
    }

    // WHO THE TOKEN IS ENCRYPTED TO (#2981), decided BEFORE the sighting
    // below records a token as issued: a registered certificate this realm
    // will not use is a refusal, and a refusal issues nothing. The sealing
    // itself waits for the signature (`sendSignInResponseFor()`), because
    // the assertion is signed first and encrypted second.
    const recipient = this.tokenRecipientFor(realm);
    if (recipient.refused || (recipient.unusable &&
                              !mode.sendsWeakerThanAsked())) {
      log.debug("Leaving WsFederation.issueSignInResponse(). The " +
                "relying party's encryption certificate cannot be used.");
      if (recipient.refused) {
        errorCodes.mark(res, 'STS-WSFED-0033');
      } else {
        errorCodes.mark(res, 'STS-WSFED-0034');
      }
      return this.refuseUnencrypted(res, realm);
    }

    // THE APPLICATION. wtrealm is WS-Federation's name for the relying party,
    // and this is the point at which this service has decided to issue it a
    // token — every refusal above answered instead. It is recorded here rather
    // than at the authentication funnel for the reason the OAuth client is: the
    // person signed in through authn.js, which knows nothing about this
    // protocol.
    //
    // TWO KINDS, because a wtrealm is two things at once and recording only the
    // second lost the first. It is a WS-FEDERATION APPLICATION — that is what
    // `wtrealm` means, and it is true of every request that reaches here — and
    // it is ALSO the audience of whichever assertion it was handed, which the
    // token type decides: a SAML 2.0 service provider, or a SAML 1.1 relying
    // party on the default. The same realm may be both of those across two
    // requests, and the registry accumulates rather than choosing.
    //
    // This is what made `wsfed-relying-party` a kind nothing produced: the
    // console's filter and the management API's enum both offered it, and no
    // protocol path ever assigned it, so filtering by it always came back
    // empty. A list rather than two calls, because two calls would count two
    // authentications for one sign-in response.
    applications.seen({
      identifier: this.applicationNamed(realm),
      kind: ['wsfed-relying-party',
             tokenType === SAML2_TOKEN_TYPE ? 'saml2-service-provider' :
             'saml11-relying-party'],
      protocol: 'WS-Federation',
      sessionId: session.id || '',
      user: (session.user && session.user.username) || '',
      note: 'issued a wsignin1.0 response',
      fields: {
        wsfedRealm: realm,
        // The realm is ALSO the audience of whichever assertion was just built,
        // which is why it lands on the SAML attribute as well — that is the
        // same reason the kind above is a list of two.
        samlEntityId: realm,
        // `wreply` goes on WS-FEDERATION'S OWN attribute since 2026-08-25, and
        // not on samlAssertionConsumerService as it did before. The two are
        // different facts and that attribute is READ: /admin/saml2 and
        // /admin/saml11 take the last value on it as the assertion consumer
        // service and as the Single Logout fallback, so a wreply arriving in it
        // gave a WS-Federation application a SAML ACS URL it had never named,
        // and could hand a LogoutResponse to a WS-Federation endpoint.
        wsfedReplyUrl: wreply
      }
    });
    const user = session.user;
    const methods = this.authnMethodsFor(session);
    // When they authenticated, read through the `Session` concept (#1579).
    const authnInstant = new Date((authn.sessionView(session).authTime || 0) *
                                  1000).toISOString();
    // THE ISSUER (#523): the realm's one name, its OAuth issuer, for every
    // relying party — the name its metadata publishes, and the one SAML SSO,
    // WS-Trust and every JWT carry (`common/issuer_names.ts`).
    const issuer = IssuerNames.issuer();
    // THE ASSERTION LIFETIME, which was this literal `60` until 2026-08-27 and
    // is now a setting with a per-relying-party override. `realm` is the
    // wtrealm — the string this registry files a WS-Federation application
    // under — so the entry a person edits on /admin/applications is the one
    // read here.
    //
    // It reaches BOTH branches below and the wsu:Lifetime of the RSTR around
    // them, so the envelope and the assertion inside it cannot disagree about
    // when the token dies. That was already true of the literal and is the
    // property worth keeping.
    const lifetimeMin =
      Number(applications.settingFor(this.applicationNamed(realm),
                                     'wsfed.assertionLifetimeMin',
                                     config)) || 60;
    // SIGNED OFF THE EVENT LOOP where the realm's XML key is in the HSM
    // (#1955 P8 follow-up): the builders' async twins, which sign a software
    // key in place exactly as the synchronous ones do. Everything from here
    // on waits for the assertion, so the rest of the response is its
    // continuation, returned for the express guard.
    let built;
    if (tokenType === SAML2_TOKEN_TYPE) {
      built = buildSamlAssertionAsync(user.username, realm, lifetimeMin, {
        // The asked EAP class when the session earned it (#737). '' keeps
        // methods.saml2, so a request that did not name the class is the
        // assertion this profile has always issued, byte for byte.
        authnContextClassRef: askedClass || methods.saml2,
        issuer: issuer,
        // THE SESSION, THE TIME AND THE CONFIRMATION (#1243), as
        // saml2_sso.ts passes them; this call passed none of the three, so
        // the builder's defaults went out.
        //
        // SessionIndex is the SESSION's id, not the default (the assertion's
        // own ID): it is what a CAEP session-revoked names (the complex
        // subject's `session`) and what /logout and Monitoring → Sessions end,
        // so a relying party can match the event to the local session this
        // sign-in started. With the assertion ID, a WS-Federation relying
        // party could match nothing, and only account events reached it.
        sessionIndex: session.id,
        // When the person authenticated, not when this token was built: a
        // relying party that bounds the authentication's age (what wfresh
        // asks for) read every token as fresh. The SAML 1.1 branch below
        // already passed it.
        authnInstant: authnInstant,
        // A SubjectConfirmationData. SAML Core 2.4.1.1 makes it optional and
        // WS-Federation does not use the Web Browser SSO profile that
        // requires it, but relying-party libraries written for SAML 2.0
        // refuse a bare bearer confirmation ("no SubjectConfirmationData").
        // Recipient is the wreply the token is posted to, which binds it to
        // that address. NotOnOrAfter is omitted: the builder stamps the
        // Conditions instant, skew included, so the two expiries are one
        // string. A second iso() here disagreed by a millisecond
        // (2026-11-01). No InResponseTo: a wsignin1.0 is not a SAML request,
        // and there is nothing to answer.
        subjectConfirmation: {
          recipient: wreply
        },
        // The full claim URI in one Name, which is SAML 2.0's shape, with the
        // NameFormat that says so. SAML 1.1 splits the same URI in two.
        attributes: this.claimsFor(user, askedClass || methods.saml2,
                                   authnInstant).map(
            (c) => {
          return { name: c.namespace + '/' + c.name,
                   nameFormat: ATTRNAME_FORMAT_URI, value: c.value };
        })
      });
    } else {
      built = buildSaml11AssertionAsync({
        subject: user.username,
        audience: realm,
        lifetimeMin: lifetimeMin,
        // The same ''-preserving read on the default token (#737). A SAML
        // 1.1 AuthenticationMethod stays methods.saml11 unless the request
        // named a class the session earned — otherwise the class would
        // never appear on the token this profile issues by default, and
        // the claim would disagree with it.
        authnMethod: askedClass || methods.saml11,
        authnInstant: authnInstant,
        attributes: this.claimsFor(user, askedClass || methods.saml11,
                                   authnInstant),
        issuer: issuer
      });
    }
    log.debug("Leaving WsFederation.issueSignInResponse(). The assertion " +
              "is being signed.");
    return built.then((assertion) => {
      this.sendSignInResponseFor(res, params, session, realm, wreply,
                                 tokenType, lifetimeMin, user, assertion,
                                 recipient);
    }, (e) => {
      return this.tokenNotSigned(res, realm, e);
    });
  }

  // A TOKEN THAT COULD NOT BE SIGNED (#1865). The SAML builders sent it
  // unsigned until #1865, and this profile posted it to the wreply inside a
  // wresult; they throw now, in every mode. WS-Federation's passive profile
  // has no error message to post (section 13), so the answer is this
  // profile's page and nothing goes to the relying party — the same answer
  // as a token that cannot be encrypted (`refuseUnencrypted()`). Nothing was
  // recorded on the session: that happens after the token exists. Any other
  // error goes on to the express guard as before.
  private tokenNotSigned(res, realm: string, e: any): void {
    const { errorCodes, log } = this.deps;
    log.debug("Entering WsFederation.tokenNotSigned().");
    const failure = SigningFailure.of(e);
    if (!failure || res.headersSent) {
      log.debug("Leaving WsFederation.tokenNotSigned(). Rethrown.");
      throw e;
    }
    errorCodes.mark(res, failure.errorCode);
    // error-code: none — the failure's own code is marked on the line above
    this.wsfedError(res, HttpStatus.INTERNAL_SERVER_ERROR,
                    'The token could not be signed',
                    'This identity provider could not sign the ' +
                    failure.what + ' for relying party "' + realm +
                    '", so it sent nothing to it. Why is in the log, ' +
                    'under the code the failure was recorded with.');
    log.debug("Leaving WsFederation.tokenNotSigned(). " + failure.errorCode);
  }

  // The rest of `issueSignInResponse()` once its assertion is signed: the
  // RSTR, the session's record of the relying party, and the page.
  private sendSignInResponseFor(res, params, session, realm, wreply,
                                tokenType, lifetimeMin, user, assertion,
                                recipient) {
    const { errorCodes, log, mode, noteSessionChanged } = this.deps;
    log.debug("Entering WsFederation.sendSignInResponseFor().");
    const trustVersion = String(params.trust ||
                                '') === '1.3' ? '1.3' : '2005/02';
    // THE SIGNED ASSERTION, ENCRYPTED where the relying party registered a
    // certificate (#2981). A failure here is after the signature and before
    // anything is recorded on the session: product refuses, development
    // sends the signed assertion in clear and says so (`encryptToken()`).
    const sealed = this.encryptToken(realm, tokenType, assertion, recipient);
    if (sealed.failed && !mode.sendsWeakerThanAsked()) {
      log.debug("Leaving WsFederation.sendSignInResponseFor(). It could " +
                "not be encrypted.");
      errorCodes.mark(res, 'STS-WSFED-0034');
      return this.refuseUnencrypted(res, realm);
    }
    const wresult = this.buildRstr(tokenType, sealed.xml, realm, lifetimeMin,
                                   trustVersion);

    // Remember which relying parties this session has signed into, so
    // wsignout1.0 has somewhere to send its cleanup requests. It lives ON the
    // session rather than in a map of its own because that is exactly the
    // lifetime it should have: when the session goes, so does the list, and
    // nothing has to be swept.
    session.wsfedRealms = session.wsfedRealms || {};
    session.wsfedRealms[realm] = wreply;
    // AND THE STORE IS TOLD (2026-09-14, #46), or the list reaches no other
    // node: `authn.noteSessionChanged()` carries the argument.
    noteSessionChanged(session);

    // THE PAGE'S LANGUAGE (#539): the relying party's — its wtrealm is the
    // application a locale policy names — and the person's.
    const t = PageLocale.forPage({ application: this.applicationNamed(realm),
                                   username: user.username });
    const hold = RedirectNotice.holds(res.req, String(wreply || ''));
    this.sendSignInResponse(res,
                            this.signInResponsePage(wreply, wresult,
                                                    params.wctx, realm,
                                                    tokenType, t, hold,
                                                    res.req),
                            t, hold);
    log.debug("Leaving WsFederation.sendSignInResponseFor(). " +
              user.username +
              " signed in to " + realm + ".");
  }

  // --- sign-out (13.2.4) -----------------------------------------------------
  // The session ends here, and every relying party it signed into is sent a
  // cleanup request. Those are `<img>` loads, which is how front-channel logout
  // is done, and they are the reason this one response relaxes `img-src`:
  // app.js sets `img-src 'self' data:`, and a cleanup ping to a relying party
  // is by definition a third-party origin. It is the feature, not a leak — the
  // URLs are ones the relying parties themselves supplied as wreply.
  //
  // The pings are also listed visibly on the page. A silent `<img>` that failed
  // would leave a person with no way to see that the cleanup did not happen.
  // ---------------------------------------------------------------------------
  // THE CLEANUP REQUESTS ONE SESSION IS OWED, as data rather than as HTML.
  //
  // `session.wsfedRealms` is written when a sign-in response goes out and holds
  // realm -> wreply. This turns it into the list a sign-out has to ping, and it
  // is a function of its own for ONE reason: the protocol-independent `/logout`
  // at the root of this service has to send exactly these, and a second builder
  // over there would be a second answer to "where does a WS-Federation cleanup
  // go" — which is precisely the mistake the one-session-store rule exists to
  // prevent, one layer up.
  //
  // A realm whose wreply is empty is REPORTED with an empty url rather than
  // dropped: "this relying party was signed into and there is nowhere to tell
  // it" is the sentence a reader needs, and a filtered list says nothing at
  // all.
  /**
   * Lists the WS-Federation cleanup requests a session is owed on sign-out, one
   * per relying party it signed in to; `/logout` sends exactly these.
   *
   * A relying party with no `wreply` is reported with an empty URL rather than
   * dropped.
   *
   * @param session - the session
   * @returns one `{ realm, wreply, url }` per relying party
   */
  cleanupTargetsFor(session) {
    const { log } = this.deps;
    log.debug("Entering WsFederation.cleanupTargetsFor().");
    const realms = (session && session.wsfedRealms) || {};
    const { applications } = this.deps;
    const out = [];
    Object.keys(realms).forEach((realm) => {
      // WHAT AN ADMINISTRATOR DECLARED OUTRANKS WHAT WAS OBSERVED (#747): the
      // application's `wsfedSignOutUri`, every value of it, where it has one.
      // A wreply is where the sign-in response went, which need not be where
      // the application wants its cleanup, and it is what a request supplied.
      const entry: any = applications.forWsfedRealm(realm);
      const declared = [].concat((entry && entry.fields &&
                                  entry.fields.wsfedSignOutUri) || [])
        .map(String).filter(Boolean);
      const addresses = declared.length ? declared
                                        : [String(realms[realm] || '')];
      addresses.forEach((address) => {
        out.push({
          realm: realm,
          wreply: address,
          url: address ?
               address + (address.indexOf('?') >= 0 ? '&' : '?') +
               'wa=' + WA_CLEANUP : ''
        });
      });
    });
    log.debug("Leaving WsFederation.cleanupTargetsFor(). " + out.length +
              " relying part" +
              (out.length === 1 ? 'y' : 'ies') + ".");
    return out;
  }

  // ---------------------------------------------------------------------------
  // WHICH ACCOUNT A SIGN-OUT ENDS, IN A BROWSER HOLDING SEVERAL (#561, the
  // plan's section 5). Only with `authn.multipleAccounts` on; off, both
  // messages end the session the cookie names, as they always did.
  //
  //   * `wsignoutcleanup1.0` stays NON-INTERACTIVE, as section 13.2.4 needs
  //     it to be (it arrives as an image): it ends EVERY session of this
  //     browser's set that signed in to `wtrealm`.
  //   * `wsignout1.0` ends the one session of the set that signed in to
  //     `wtrealm`; with more than one, it ASKS which — a page of links, each
  //     this same GET with the account's key (`sts_signout_account`), which
  //     names only this browser's own accounts. A sign-out naming no realm,
  //     or a realm none of them signed in to, ends the default session.
  //
  // Answers the sessions to end ([] for the default, as always), or null
  // where the page that asks was drawn.
  // ---------------------------------------------------------------------------
  private signOutAccounts(req, res, params, cleanupOnly): any[] {
    const { log } = this.deps;
    log.debug("Entering WsFederation.signOutAccounts().");
    if (!authn.multipleAccounts()) {
      log.debug("Leaving WsFederation.signOutAccounts(). Off.");
      return [];
    }
    const realm = String(params.wtrealm || '');
    const there = realm ? authn.accountSessionsOf(req).filter((one) => {
      return !!(one.wsfedRealms &&
                Object.prototype.hasOwnProperty.call(one.wsfedRealms, realm));
    }) : [];
    if (cleanupOnly) {
      log.debug("Leaving WsFederation.signOutAccounts(). Cleanup: " +
                there.length + ".");
      return there.map((one) => { return String(one.id); });
    }
    const picked = String(params.sts_signout_account || '');
    const chosen = picked ? authn.signedInAccounts(req).filter((one) => {
      return one.key === picked;
    })[0] : null;
    if (chosen) {
      log.debug("Leaving WsFederation.signOutAccounts(). The one chosen.");
      return [String(chosen.sid)];
    }
    if (there.length > 1) {
      this.askWhichAccount(req, res, params, there);
      log.debug("Leaving WsFederation.signOutAccounts(). Asked.");
      return null;
    }
    log.debug("Leaving WsFederation.signOutAccounts(). " + there.length);
    return there.map((one) => { return String(one.id); });
  }

  // The page `wsignout1.0` asks with (#561): one link per account that
  // signed in to the relying party, each the same sign-out with the
  // account's key. Links, because the message is a GET that signs out on
  // arrival already; no script.
  private askWhichAccount(req, res, params, sessions): void {
    const { log, xmlEscape } = this.deps;
    log.debug("Entering WsFederation.askWhichAccount().");
    const t = PageLocale.forPage({
      application: params.wtrealm ? String(params.wtrealm) : '' });
    const back = this.requeryString(params, ['sts_signout_account']);
    const accounts = authn.signedInAccounts(req);
    const links = sessions.map((one) => {
      const account = accounts.filter((a) => {
        return a.sid === String(one.id);
      })[0];
      // ROOT-RELATIVE: `app.js` puts the realm's prefix on a page's links as
      // it is sent. Drawn with the prefix it was `/realm/<id>/realm/<id>/
      // wsfed?...` (2026-11-14, found by #444's D12).
      const href = PASSIVE_PATH + '?' + back +
        (back ? '&' : '') + 'sts_signout_account=' +
        encodeURIComponent(account ? account.key : '');
      return '<li><a href="' + xmlEscape(href) + '">' +
        t.html('handoff.wsfed.chooseAccount.signOut',
               { who: String((one.user && one.user.username) || '') }) +
        '</a></li>';
    }).join('');
    const inner = '<h1>' + t.html('handoff.wsfed.chooseAccount.heading') +
      '</h1><p class="sub">' + t.html('handoff.wsfed.signOut.sub') +
      '</p><p>' + t.html('handoff.wsfed.chooseAccount.intro',
                         { realm: String(params.wtrealm || ''),
                           count: sessions.length }) + '</p><ul>' + links +
      '</ul>';
    res.status(HttpStatus.OK).type('text/html').set('Cache-Control', 'no-store')
       .send(this.page(t.text('handoff.wsfed.chooseAccount.title'), inner,
                       t));
    log.debug("Leaving WsFederation.askWhichAccount().");
  }

  // WHERE THE SIGN-OUT PAGE OFFERS TO GO BACK TO (2026-12-22): the request's
  // `wreply` when it is an http(s) address — and, where only a registered
  // address may be used, one an application of this sign-out registered: the
  // `wtrealm` it names, or a relying party the session had signed in to. ''
  // otherwise, and the page offers no link. The page is this service's own,
  // and a link on it to wherever the request said was a way to send a
  // person who has just signed out to somebody else's sign-in form.
  private signOutReturn(params, realms: string[]): string {
    const { applications, errorCodes, log, mode } = this.deps;
    log.debug("Entering WsFederation.signOutReturn().");
    const wreply = params.wreply ? String(params.wreply) : '';
    if (!wreply) {
      log.debug("Leaving WsFederation.signOutReturn(). None asked for.");
      return '';
    }
    let allowed = /^https?:\/\//i.test(wreply);
    if (allowed && !mode.acceptsUnregisteredAddresses()) {
      allowed = [String(params.wtrealm || '')].concat(realms)
        .filter(Boolean).some(function (realm) {
          const entry: any = applications.forWsfedRealm(realm);
          return !!entry && [].concat(
            applications.returnAddressesOf(entry, 'wsfedReplyUrl').registered,
            (entry.fields && entry.fields.wsfedSignOutUri) || [])
            .map(String).indexOf(wreply) >= 0;
        });
    }
    if (!allowed) {
      log.info(errorCodes.tag('STS-WSFED-0043') + 'wsfed: a sign-out named ' +
               'a wreply that is no registered http(s) address of its ' +
               'relying party; the page links nowhere.');
    }
    log.debug("Leaving WsFederation.signOutReturn(). " + allowed);
    return allowed ? wreply : '';
  }

  private signOut(req, res, params, cleanupOnly) {
    const { app, endSession, log, xmlEscape } = this.deps;
    log.debug("Entering WsFederation.signOut(). cleanupOnly=" + !!cleanupOnly);
    const named = this.signOutAccounts(req, res, params, cleanupOnly);
    if (named === null) {
      log.debug("Leaving WsFederation.signOut(). Asked which account.");
      return;
    }
    // Every session the sign-out names (#561), or the cookie's, as always.
    const endedAll = named.length
      ? named.map((sid) => { return endSession(req, res, sid); })
          .filter(Boolean)
      : [endSession(req, res)].filter(Boolean);
    const session = endedAll[0] || null;
    const targets = this.cleanupTargetsFor(session);
    const names = targets.map((one) => { return one.realm; });
    // In the person's language (#539): the relying party's, where the
    // request names one, and the person's. No language chooser: the GET that
    // drew it ENDED the session, and drawing it again would say there was
    // none and send no cleanups — a different page.
    const t = PageLocale.forPage({
      application: params.wtrealm ? String(params.wtrealm) : '',
      username: (session && session.user && session.user.username) || '' });
    const wreply = this.signOutReturn(params, names);
    const cleanupUrl = (url) => {
      log.debug("Entering cleanupUrl().");
      log.debug("Leaving cleanupUrl().");
      return url + (url.indexOf('?') >= 0 ? '&' : '?') +
          'wa=' + WA_CLEANUP;
    };
    let inner = '<h1>' + (cleanupOnly
      ? t.html('handoff.wsfed.signedOutCleanup')
      : t.html('handoff.common.signedOut')) +
      '</h1><p ' +
      'class="sub">' + t.html('handoff.wsfed.signOut.sub') + '</p><div ' +
      'class="ok">' + (session
        ? t.html('handoff.wsfed.sessionEnded',
                 { username: session.user.username })
        : t.html('handoff.common.noSession')) +
      '</div>' +
      // The other sessions a cleanup ended (#561), one sentence each.
      endedAll.slice(1).map((one) => {
        return '<div class="ok">' + t.html('handoff.wsfed.sessionEnded',
          { username: one.user.username }) + '</div>';
      }).join('');
    if (cleanupOnly) {
      // A cleanup request arriving HERE (rather than at a relying party) ends
      // the session and stops. It deliberately does not fan out further
      // cleanups: a federation of two identity providers each cleaning the
      // other up on receipt is a loop, and this service is not a federation
      // gateway.
      inner += '<p>' + t.html('handoff.wsfed.cleanupOnly') + '</p>';
    } else if (names.length) {
      inner += '<h2>' + t.html('handoff.wsfed.cleanupSent',
                               { n: names.length }) + '</h2><ul>' +
        targets.map((one) => {
          return '<li><code>' + xmlEscape(one.realm) + '</code><br>' +
            '<a href="' + xmlEscape(cleanupUrl(one.wreply)) + '" ' +
                'target="_blank" rel="noopener noreferrer">' +
            xmlEscape(cleanupUrl(one.wreply)) + '</a></li>';
        }).join('') + '</ul>' +
        targets.map((one) => {
          return '<img src="' + xmlEscape(cleanupUrl(one.wreply)) +
              '" alt="" width="1" height="1">';
        }).join('') +
        '<p class="sub">' + t.html('handoff.wsfed.pingNote') + '</p>';
    } else {
      inner += '<p>' + t.html('handoff.wsfed.nothingToClean') + '</p>';
    }
    if (wreply) {
      // Not an automatic redirect: the cleanup pings have to load first, and a
      // 302 would abandon them. WS-Federation says the IdP MAY return the
      // browser to wreply, and a link is the version that does not defeat the
      // cleanup.
      inner += '<h2>' + t.html('handoff.wsfed.returnHeading') +
        '</h2><p><a href="' +
        xmlEscape(wreply) + '">' +
        xmlEscape(wreply) + '</a></p><p class="sub">' +
        t.html('handoff.wsfed.returnNote') + '</p>';
    }
    // One of the two responses in this service that widen img-src (the other is
    // /logout's, for the same pings), and only that clause.
    res.set('Content-Security-Policy',
            app.contentSecurityPolicy({ 'img-src': '*' }));
    res.status(HttpStatus.OK).type('text/html').set('Cache-Control', 'no-store')
       .send(this.page(t.text('handoff.wsfed.signedOut.title'), inner, t));
    log.debug("Leaving WsFederation.signOut(). " + names.length + " cleanup " +
                                                     "request(s) on the page.");
  }

  // A PARAMETER GIVEN MORE THAN ONCE (ASVS 5.0.0 15.3.7, #3041): 13.2 defines
  // one value of each, so product refuses a repeat on the error page every
  // malformed request here gets — nothing goes to the relying party.
  // Development keeps the merge. True when it answered.
  private refusedRepeat(req, res): boolean {
    const { errorCodes, log } = this.deps;
    log.debug("Entering WsFederation.refusedRepeat().");
    const name = ProtocolRepeats.refusedOf(req);
    if (!name) {
      log.debug("Leaving WsFederation.refusedRepeat(). No repeat to refuse.");
      return false;
    }
    errorCodes.mark(res, 'STS-CORE-0173');
    this.wsfedError(res, HttpStatus.BAD_REQUEST,
                    'A parameter was given more than once',
                    'The request gives "' + name + '" more than once, in the ' +
                    'query string, in the body, or in both. WS-Federation ' +
                    'defines one value of each parameter.');
    log.debug("Leaving WsFederation.refusedRepeat(). Refused.");
    return true;
  }

  // --- the passive requestor endpoint ---------------------------------------
  private passiveRequestor(req, res) {
    const { baseUrlOf, errorCodes, log } = this.deps;
    log.debug("Entering the WS-Federation passive requestor endpoint. method=" +
              req.method);
    if (this.refusedRepeat(req, res)) {
      log.debug("Leaving the WS-Federation passive requestor endpoint. A " +
                "repeated parameter.");
      return undefined;
    }
    const params = this.paramsOf(req);
    const wa = String(params.wa || '');

    // wct is the request's own timestamp (13.2.1). Recorded, not enforced: this
    // service has a KRB5_CLOCK_OFFSET to make a clock lie deliberately and
    // nothing equivalent here, so rejecting on skew would fail requests for a
    // reason a caller could not investigate.
    if (params.wct) {
      const skewSec = Math.round((Date.now() -
                                  Date.parse(String(params.wct))) / 1000);
      log.debug('wsfed: wct=' + params.wct + (isNaN(skewSec) ? ' (unparseable)'
                                                             : ' (' + skewSec +
                                                          's ' +
                                                          'from this clock)'));
    }
    if (params.wp) {
      log.debug('wsfed: wp=' + params.wp + ' — a policy was named. Recorded; ' +
                                           'no policy is enforced here.');
    }
    if (params.wencoding) {
      log.debug('wsfed: wencoding=' + params.wencoding + ' — recorded. The ' +
                'parameters are read as ordinary form/query values whatever ' +
                'this says.');
    }

    if (!wa) {
      log.debug("Leaving the passive requestor endpoint. Describing itself.");
      return this.sendPage(res, HttpStatus.OK,
                           'WS-Federation passive requestor endpoint',
                           this.descriptionPage(baseUrlOf(req)));
    }
    if (wa === WA_SIGN_IN) {
      // RETURNED (#1955 P8 follow-up): a sign-in response's assertion is
      // signed off the event loop, so this may be a promise, and the
      // express guard answers a rejection (`common/fault_boundary.ts`).
      const answered = this.signIn(req, res, params);
      log.debug("Leaving the passive requestor endpoint. wsignin1.0.");
      return answered;
    }
    if (wa === WA_SIGN_OUT) {
      this.signOut(req, res, params, false);
      log.debug("Leaving the passive requestor endpoint. wsignout1.0.");
      return;
    }
    if (wa === WA_CLEANUP) {
      this.signOut(req, res, params, true);
      log.debug("Leaving the passive requestor endpoint. wsignoutcleanup1.0.");
      return;
    }
    if (WA_NOT_ANSWERED.indexOf(wa) >= 0) {
      log.debug("Leaving the passive requestor endpoint. " + wa + " is not " +
          "implemented.");
      errorCodes.mark(res, 'STS-WSFED-0012');
      log.debug("Leaving WsFederation.passiveRequestor().");
      return this.wsfedError(res, HttpStatus.NOT_IMPLEMENTED,
                             'That service is not implemented',
        wa === WsModel.term('wsfed.request', 'attribute')
          ? 'wattr1.0 is the attribute service (section 3.2/13.3): a relying ' +
            'party asking the identity provider for more claims about a ' +
            'subject it already has a token for. It is not implemented here, ' +
            'and it is named rather than silently rejected because "unknown ' +
            'wa" would send someone looking for a typo. Every claim this ' +
            'service has about a subject is already in the token: the name ' +
            'identifier, name, given name, surname, mail address, UPN, and ' +
            'how ' +
            'and when they authenticated.'
          : 'wpseudo1.0 is the pseudonym service (section 3.3/13.4), which ' +
            'issues a per-relying-party pseudonym for a subject. It is not ' +
            'implemented here. There would be nothing behind it: this ' +
            'service holds no per-relying-party state to map a pseudonym ' +
            'to.');
    }
    log.debug("Leaving the passive requestor endpoint. An unknown wa: " + wa);
    errorCodes.mark(res, 'STS-WSFED-0013');
    log.debug("Leaving WsFederation.passiveRequestor().");
    return this.wsfedError(res, HttpStatus.BAD_REQUEST, 'Unknown wa',
                           'This endpoint does not ' +
                                                   'understand wa="' + wa +
                                                   '".',
      (t) => '<h2>' + t.html('wsfedErrors.understands.heading') +
      '</h2><ul><li>' + t.html('wsfedErrors.understands.signIn') +
      '</li><li>' + t.html('wsfedErrors.understands.signOut') +
      '</li><li>' + t.html('wsfedErrors.understands.cleanup') +
      '</li><li>' + t.html('wsfedErrors.understands.notImplemented') +
      '</li></ul>');
  }

  // What GET /wsfed says when it is followed bare, which is what a reader
  // clicking it from /admin/sts-metadata does. GET /sts answers the same way
  // for the same reason: an endpoint that 400s at a person who wanted to know
  // what it was is a bad first impression of a service whose entire purpose is
  // to be looked at.
  private descriptionPage(base) {
    const { log, mode, xmlEscape } = this.deps;
    log.debug("Entering WsFederation.descriptionPage().");
    const inner = '<h1>WS-Federation 1.2 — passive requestor endpoint</h1>' +
      '<p class="sub">Issuer <code>' + xmlEscape(IssuerNames.issuer()) +
        '</code> at <code>' + xmlEscape(base) +
      PASSIVE_PATH + '</code></p>' +
      '<p>This endpoint takes a <code>wa</code> parameter, by GET or by form ' +
      'POST, and signs a browser in to a relying party by POSTing it a token ' +
      // Per mode (#543 round 2): "It authenticates nobody" read as a claim
      // about the service in product too, where the screen verifies.
      '(section 13.2.2). It authenticates nobody itself: ' +
      (mode.verifiesCredentials()
        ? 'the person signs in at the sign-in screen, and the identity ' +
          'verified there becomes the subject of the assertion.'
        : 'the username typed at the sign-in screen becomes the subject of ' +
          'the assertion, and in development mode no password is checked.') +
      '</p><h2>Try ' +
      'it</h2><ul>' +
      '<li><a ' +
      'href="/FederationMetadata/2007-06/FederationMetadata.xml">' +
      '/FederationMetadata/2007-06/FederationMetadata.xml</a> — the signed ' +
      'federation metadata, which is what a relying party should be ' +
      'configured from.</li><li><code>' + METADATA_PATH + '/{rp}</code> — ' +
      'one registered relying party\'s own metadata (#494), naming the ' +
      'entityID its assertions are issued under: <code>&lt;entityID&gt;:' +
      '&lt;application&gt;</code>, the name SAML 2.0 and WS-Trust give the ' +
      'same application. A wtrealm nobody registered gets the shared one.' +
      '</li></ul><h2>Sign-in request parameters (section ' +
      '13.2.1)</h2><table><thead><tr><th>Parameter</th><th>What this service ' +
      'does with it</th></tr></thead><tbody>' +
      [['wa', 'Required. <code>wsignin1.0</code>, <code>wsignout1.0</code> ' +
              'or <code>wsignoutcleanup1.0</code>.'],
       ['wtrealm', 'Required for sign-in. The relying party\'s identifier, ' +
                   'and the assertion\'s audience restriction.'],
       ['wreply', mode.acceptsUnregisteredAddresses()
         ? 'Where the response is POSTed. Optional — with none it goes to ' +
           'the <code>wsfedReplyUrl</code> registered on the wtrealm\'s ' +
           'application entry, and with none registered the request is ' +
           'refused. In development mode, which this realm is in, it is not ' +
           'validated against any registration, like every other return URL ' +
           'here.'
         : 'Where the response is POSTed. This realm is in PRODUCT mode, so ' +
           'it must be one of the <code>wsfedReplyUrl</code> values on the ' +
           'wtrealm\'s application entry, compared exactly; with none, the ' +
           'registered one is used.'],
       ['wctx', 'Echoed back byte for byte and never interpreted. It is the ' +
                'relying party\'s state.'],
       ['wct', 'The request timestamp. Recorded with its skew from this ' +
               'clock; not enforced.'],
       ['wfresh', 'The maximum age of the authentication, in MINUTES. 0 ' +
                  'forces the screen; N re-shows it when the session ' +
                  'authenticated longer than N minutes ago.'],
       ['wauth', 'The authentication method demanded. A password method is ' +
                 'honoured; a HARDWARE TOKEN one is met by a security key in ' +
                 'either role; a MULTI-FACTOR one only by two real factors, ' +
                 'so a passwordless key does not answer it. A session that ' +
                 'does not meet either is a STEP-UP: the person is sent to ' +
                 'sign in again with a second factor required, and the ' +
                 'assertion reports the method that actually happened. ' +
                 'Still unmet after that one attempt, the request is ' +
                 'refused. <code>' + PhishingResistance.URI_PHR +
                 '</code> and <code>' + PhishingResistance.URI_PHRH +
                 '</code> are a passkey step-up of the same one trip. The ' +
                 'second is met only when the realm records the key as ' +
                 'hardware-protected. The assertion carries the class the ' +
                 'session earned, and otherwise the method it has always ' +
                 'reported. Any other value is refused rather than answered ' +
                 'with a claim that did not happen.'],
       ['whr', 'The home realm. Recorded and shown on the screen; this ' +
               'service is the only identity provider here, so nothing is ' +
               'forwarded.'],
       ['wreq', 'An RST by value. Its <code>TokenType</code> selects the ' +
                'token; an <code>AppliesTo</code> that disagrees with ' +
                'wtrealm is logged, and wtrealm wins.'],
       ['wreqptr', 'Refused. It names a URL for the identity provider to ' +
                   'fetch, and fetching an arbitrary URL from a query ' +
                   'parameter is a server-side request forgery.'],
       ['wp, wencoding', 'Recorded in the log. No policy is enforced.'],
       ['tokenType, trust', 'NON-SPEC: <code>tokenType=saml2</code> asks ' +
        'for a SAML 2.0 assertion instead of the SAML 1.1 default, and ' +
        '<code>trust=1.3</code> wraps it in a ws-sx 200512 RSTR Collection ' +
        'instead of a 2005/02 RequestSecurityTokenResponse.']
      ].map((r) => {
        return '<tr><td><code>' + r[0] + '</code></td><td>' + r[1] +
            '</td></tr>';
      }).join('') + '</tbody></table><h2>Token encryption</h2><p>A ' +
      'relying party whose application entry carries ' +
      '<code>samlEncryptionCertificate</code> receives its token ' +
      'encrypted to that certificate, signed first: a SAML 2.0 token as ' +
      '<code>saml:EncryptedAssertion</code>, a SAML 1.1 token as an ' +
      '<code>xenc:EncryptedData</code> in the RequestedSecurityToken. The ' +
      'content is AES-256-GCM and the key is wrapped with RSA-OAEP ' +
      '(SHA-256, MGF1-SHA-256), agreed by ECDH-ES for an EC certificate. ' +
      'With no certificate registered the token is sent as it is. A ' +
      'registered certificate that cannot be used refuses the sign-in in ' +
      'product mode rather than sending the token in clear.</p>' +
      '<div class="meta"><div>Not implemented, ' +
      'and stated rather than left to be discovered: <code>wresultptr</code> ' +
      '(the response is always by value), the attribute and pseudonym ' +
      'services (<code>wattr1.0</code>, <code>wpseudo1.0</code>, both ' +
      'answered 501), and the WS-Federation metadata exchange over ' +
      'SOAP.</div></div>';
    log.debug("Leaving WsFederation.descriptionPage().");
    return inner;
  }

  // THE REGISTERED RELYING PARTY A METADATA PATH SEGMENT NAMES (#494), or ''.
  // Its identifier, or its slug — `saml2_sso.slugOf()`, reached LAZILY
  // because that module is built after this one, and only at request time,
  // when the composition root has installed it. A segment naming an entry
  // that merely turned up, or nothing, is '': such a wtrealm is issued
  // under the SHARED entityID, which the shared document already publishes,
  // so there is no per-application name for a document to carry.
  private relyingPartyOfSegment(segment): string {
    const { applications, log } = this.deps;
    log.debug("Entering WsFederation.relyingPartyOfSegment().");
    const text = String(segment == null ? '' : segment).trim();
    if (!text) {
      log.debug("Leaving WsFederation.relyingPartyOfSegment(). Empty.");
      return '';
    }
    let identifier = applications.get(text) ? text : '';
    if (!identifier) {
      const slugOf = require('../saml/saml2_sso').slugOf;
      const match = applications.list().filter(function (row) {
        return slugOf(row.identifier) === text;
      })[0];
      identifier = match ? String(match.identifier) : '';
    }
    const out = IssuerNames.registeredApplication(identifier);
    log.debug("Leaving WsFederation.relyingPartyOfSegment(). " +
              (out || 'None registered.'));
    return out;
  }

  // THE METADATA ROUTES' ONE ANSWER (#494): the document — the shared one
  // for no application.
  // Async since #1955 P8 follow-up: the document is signed off the event
  // loop for a realm key in the HSM (`federationMetadataAsync()`).
  private async sendMetadata(req, res, application?) {
    const { baseUrlOf, log } = this.deps;
    log.debug("Entering WsFederation.sendMetadata().");
    let document;
    try {
      document = await this.federationMetadataAsync(baseUrlOf(req),
                                                    application);
    } catch (e) {
      log.debug("Caught in WsFederation.sendMetadata(): " +
                ((e && e.message) || e));
      const failure = SigningFailure.of(e);
      if (!failure) {
        log.debug("Leaving WsFederation.sendMetadata(). Rethrown.");
        throw e;
      }
      // NOT SERVED UNSIGNED (#1865): the one document's answer, a 500 under
      // STS-SAML-0014, from the module that builds it.
      require('../saml/saml2_sso').metadataSigningFailed(res, failure);
      log.debug("Leaving WsFederation.sendMetadata(). Not signed.");
      return;
    }
    // no-store like every other document here that carries the signing key:
    // in development mode the key is regenerated on every start, so a cached
    // copy describes a key that is gone and the failure looks like a broken
    // signature rather than a stale document.
    res.status(HttpStatus.OK).type('application/xml').set('Cache-Control',
                                                          'no-store')
       .send(document);
    log.debug("Leaving WsFederation.sendMetadata().");
  }

  // --- federation metadata (section 3.1) -------------------------------------
  // At AD FS's path, because that is where every relying party in this
  // ecosystem looks and the specification names no path at all.
  //
  // ONE ENTITY, TWO VIEWS (#524, after #523). The entityID is the realm's
  // one issuer — the name SAML 2.0 and SAML 1.1 publish too — and
  // saml-metadata-2.0-os gives one entity one <EntityDescriptor>, so this
  // profile no longer publishes a document of its own: it contributes its
  // role, `roleDescriptor()` below, to the one `saml2_sso.ts`'s
  // `metadataFor()` builds and signs (signature FIRST inside the
  // EntityDescriptor, as the metadata schema requires), and serves THE
  // WS-FEDERATION VIEW of it: that role beside the IDPSSODescriptor and
  // AttributeAuthorityDescriptor. The SAML paths serve the same document
  // without this role, because its `xsi:type` resolves only with the
  // WS-Federation schema and a SAML-only consumer that validates strictly
  // refuses it (SimpleSAMLphp's validator does) — rcbj's "two views, one
  // entity".
  /**
   * The WS-Federation view of the realm's one metadata document (#524):
   * the WS-Federation role, and the SAML roles with their endpoints
   * unscoped, since a `wtrealm` need not be a SAML provider.
   *
   * @param base - the base URL the request reached
   * @param application - a registered relying party's identifier, for
   * `/wsfed/metadata/{rp}`; the document is the same either way
   * @returns the XML document
   */
  federationMetadata(base, application?) {
    const { log } = this.deps;
    log.debug("Entering WsFederation.federationMetadata(). " +
              (application ? 'rp=' + application : '(shared)'));
    // Lazily: `saml2_sso` is built after this module (10, 10a).
    const out = require('../saml/saml2_sso').metadataFor(base, '', true);
    log.debug("Leaving WsFederation.federationMetadata().");
    return out;
  }

  /**
   * `federationMetadata()`, signed off the event loop for a realm key in the
   * HSM (#1955 P8 follow-up): `saml2_sso.metadataForAsync()`. The routes
   * await this one; the synchronous one stays for in-place readers.
   *
   * @param base - the base URL the request reached
   * @param application - as `federationMetadata()`'s
   * @returns a promise of the XML document
   */
  async federationMetadataAsync(base, application?) {
    const { log } = this.deps;
    log.debug("Entering WsFederation.federationMetadataAsync(). " +
              (application ? 'rp=' + application : '(shared)'));
    const out = await require('../saml/saml2_sso').metadataForAsync(base, '',
                                                                    true);
    log.debug("Leaving WsFederation.federationMetadataAsync().");
    return out;
  }

  // THE WS-FEDERATION ROLE (section 3.1): the security token service, its
  // token-signing keys, the token types and claim types it offers, and its
  // two endpoints — the passive requestor endpoint here and the WS-Trust STS
  // at `/sts`. `md:`-prefixed, because the EntityDescriptor around it
  // declares the metadata namespace under that prefix; its own namespaces
  // are declared on the RoleDescriptor itself, so it is whole wherever it
  // is put.
  /**
   * The `fed:SecurityTokenServiceType` RoleDescriptor of the realm's one
   * metadata document (#524).
   *
   * @param base - the base URL the request reached
   * @returns the RoleDescriptor element
   */
  roleDescriptor(base) {
    const { log, mode, xmlEscape } = this.deps;
    log.debug("Entering WsFederation.roleDescriptor().");
    // One offered claim type, from the model's `wsfed.claim`: its URI, its
    // display name, and the description of what THIS REALM'S MODE emits
    // (2026-09-12) — `invented` where development invents the value. A
    // signed document describing fake values a product deployment never
    // issues is a signed falsehood about the deployment.
    const claim = (one) => {
      log.debug("Entering claim().");
      const description = mode.inventsClaimValues() && one.invented
        ? one.invented : one.description;
      log.debug("Leaving claim().");
      return '<auth:ClaimType' + WsModel.attributes('wsfed.ClaimType', {
        uri: one.value }) + '>' + WsModel.children('wsfed.ClaimType', {
          displayName: '<auth:DisplayName>' + xmlEscape(one.display) +
            '</auth:DisplayName>',
          description: '<auth:Description>' + xmlEscape(description) +
            '</auth:Description>' }) + '</auth:ClaimType>';
    };

    const keyDescriptor = (use) => {
      log.debug("Entering keyDescriptor().");
      log.debug("Leaving keyDescriptor().");
      // One per live generation of the XML key (#42): the token-signing
      // certificate a relying party trusts is published ahead of its use.
      return helpers.ownXmlSigningCertificates().map(function (one: any) {
        // The certificate, its chain and the service Root (#1064):
        // helpers.x509DataXml(), the one writer of an X509Data here.
        return '<md:KeyDescriptor use="' + use + '"><ds:KeyInfo ' +
          'xmlns:ds="' + WsModel.term('saml2.namespace', 'xmlSignature') +
          '">' + helpers.x509DataXml(one.certPem, one.chainPem) +
          '</ds:KeyInfo></md:KeyDescriptor>';
      }).join('');
    };

    const endpoint = (id, address) => {
      log.debug("Entering endpoint().");
      const element = WsModel.message(id).element;
      log.debug("Leaving endpoint().");
      return '<fed:' + element + '>' + WsModel.children(id, {
        endpointReference: '<wsa:EndpointReference>' +
          WsModel.children('wsa.EndpointReference', {
            address: '<wsa:Address>' + xmlEscape(address) +
              '</wsa:Address>' }) + '</wsa:EndpointReference>' }) +
        '</fed:' + element + '>';
    };
    const out = WsModel.hold('wsfed.RoleDescriptor',
        '<md:RoleDescriptor ' +
        'xmlns:xsi="' + WsModel.term('wsfed.namespace', 'schemaInstance') +
        '" xmlns:fed="' + WSFED_NS + '"' +
          ' xmlns:auth="' + WSFED_AUTH_NS + '"' +
          ' xmlns:wsa="' + WsModel.term('wsa.namespace', 'addressing') + '"' +
          WsModel.attributes('wsfed.RoleDescriptor', {
            protocolSupportEnumeration: WSFED_NS + ' ' + TRUST_2005_02 }) +
          '>' +
          WsModel.children('wsfed.RoleDescriptor', {
            keyDescriptor: keyDescriptor('signing'),
            tokenTypesOffered: '<fed:TokenTypesOffered>' +
              WsModel.children('wsfed.TokenTypesOffered', {
                tokenType: WsModel.terms('wsfed.tokenType', 'offered')
                  .map(function (uri) {
                    return '<fed:TokenType' +
                      WsModel.attributes('wsfed.TokenType', { uri: uri }) +
                      '/>';
                  }).join('') }) +
              '</fed:TokenTypesOffered>',
            claimTypesOffered: '<fed:ClaimTypesOffered>' +
              WsModel.children('wsfed.ClaimTypesOffered', {
                claimType: WsModel.termsOf('wsfed.claim').map(claim)
                  .join('') }) +
              '</fed:ClaimTypesOffered>',
            securityTokenServiceEndpoint: endpoint(
              'wsfed.SecurityTokenServiceEndpoint',
              helpers.rebaseTo(base, 'ws-trust') + '/sts'),
            passiveRequestorEndpoint: endpoint(
              'wsfed.PassiveRequestorEndpoint', base + PASSIVE_PATH) }) +
        '</md:RoleDescriptor>', 'WS-Federation metadata role',
        // A fragment: the EntityDescriptor around it declares `md:`.
        { md: WsModel.term('saml2.namespace', 'metadata') });
    log.debug("Leaving WsFederation.roleDescriptor().");
    return out;
  }

  // ===========================================================================
  // VERIFYING THIS SERVICE'S OWN SIGNATURE. The mock relying party that used
  // to verify a whole sign-in response here was deleted (#592); what is left
  // is the signature check a test asks of an assertion this service signed.
  // ===========================================================================

  // Whether the assertion's signature is this service's, resolved against the
  // document it arrived in.
  //
  // This took an `idAttribute` argument until 2026-08-27, and that argument was
  // the whole reason this is a function and not three lines at the call site:
  // it had to be passed EXACTLY when it was needed and never otherwise. Both
  // halves of that cost a debugging session:
  //
  //   * xml-crypto resolves a reference URI of "#x" by looking for an attribute
  //     named Id, ID or id, and a SAML 1.1 assertion's is **AssertionID**.
  //     Without being told, the reference resolved to nothing and a perfectly
  //     good signature reported as broken — the shape of failure that makes
  //     people distrust a signature library and hand-roll a worse check.
  //   * but passing `idAttribute: 'ID'` for SAML 2.0, where it is already a
  //     default, **unshifted a DUPLICATE onto that list**. xml-crypto then
  //     counted the one matching element once per name and refused the document
  //     with "multiple elements with the same value for the ID / Id / Id
  //     attributes, in order to prevent signature wrapping attack" — a security
  //     error, about a genuine attack, naming a document that had nothing wrong
  //     with it. Symmetry between the two call sites is what produced it: SAML
  //     1.1 needed the argument, so SAML 2.0 looked like it needed the
  //     equivalent one, and it had to have none.
  /**
   * Checks an assertion's signature is this service's, resolved against the
   * document it arrived in.
   *
   * @param xml - the document
   * @param element - the assertion element
   * @returns `{ ok, why, signatureMethod, canonicalization }`
   */
  verifyAssertionSignature(xml, element) {
    const { log } = this.deps;
    log.debug("Entering WsFederation.verifyAssertionSignature(). element=" +
              element);
    // **THE `idAttribute` ARGUMENT IS GONE, AND THE PARAGRAPHS ABOVE ARE THE
    // RECORD OF WHY IT HAD TO EXIST RATHER THAN INSTRUCTIONS FOR USING IT.**
    //
    // The shared verifier resolves every SAML id spelling natively, so the
    // argument that could be wrong in two directions no longer exists. What it
    // takes instead is the thing this function actually needed to be told:
    // WHICH element's signature to check.
    // Any generation of this realm's XML key (#42): helpers.verifyOwnXml().
    //
    // `nested: true` (2026-11-30): this answers "does this document carry a
    // signature of ours on an <element>", for an RSTR or a wresult as this
    // service wrote it, and its callers READ NOTHING on the strength of it.
    // A caller that goes on to read the element must verify that element
    // itself (`stsCrypto.verifyXmlElementSignature()`), never this.
    const result = helpers.verifyOwnXml(xml, { element: element,
                                               nested: true });
    log.debug("Leaving WsFederation.verifyAssertionSignature(). ok=" +
              result.ok);
    return { ok: result.ok, why: result.why,
             signatureMethod: result.signatureMethod,
             canonicalization: result.canonicalization };
  }

  // THE ROUTES, in the order this module registered them at load
  // (rule 1). Called once, by `common/protocol_stack.ts` through the
  // module's `registerRoutes(app)` (#50, R1).
  /**
   * Registers `/wsfed`, `/wsfed/autopost.js`, `/wsfed/initiate[/{rp}]`
   * (#712), the federation metadata (the
   * shared document and one per registered relying party); called by the
   * composition root at this module's place in the route order.
   *
   * @param app - the express app
   */
  registerRoutes(app: RouteApp): void {
    const { errorCodes, log } = this.deps;
    log.debug("Entering WsFederation.registerRoutes().");
    // EVERY WS-FEDERATION ROUTE IS ITS XML SURFACE (#2696): what it signs —
    // the SAML assertion in a wresult and the metadata — follows wsfed.*.
    // A test's stand-in registrar may have no `use`.
    if (typeof (app as any).use === 'function') {
      (app as any).use([PASSIVE_PATH, '/FederationMetadata'],
        signaturePolicy.xmlSurfaceMiddleware('wsfed'));
    }

    app.get('/wsfed/autopost.js', (req, res) => {
      log.debug("Serving the WS-Federation sign-in response auto-post script.");
      res.set('Content-Security-Policy',
              app.contentSecurityPolicy({ 'style-src': null,
                                                                     'img-src':
                                                                       null }));
      res.type('application/javascript')
         .set('Cache-Control', 'no-store')
         .send(AUTOPOST_SCRIPT);
    });

    // The doors that refuse a repeated parameter in their own shape are
    // declared to `common/protocol_repeats.ts` on the line that registers
    // them; every other path under /wsfed is refused by its prefix-wide
    // check (#3077).
    app.get(ProtocolRepeats.door('GET', PASSIVE_PATH),
            this.passiveRequestor.bind(this));

    // 13.2.1 allows the sign-in request as a form POST as well as a GET, and
    // there is one thing to know about it: the session cookie is SameSite=Lax,
    // so a POST from another origin does not carry it and this endpoint sends
    // the browser to the sign-in screen even though a session exists. The
    // alternative is SameSite=None, which requires Secure, which this service
    // cannot promise (`global.https` can be off). See authn.js's
    // startSession(), which owns the cookie.
    app.post(ProtocolRepeats.door('POST', PASSIVE_PATH),
             this.passiveRequestor.bind(this));

    // IDENTITY-PROVIDER-INITIATED SIGN-IN (#426, #712): the relying party in
    // the path, or as `?wtrealm=` for an identifier a segment carries badly.
    // GET only — it is a link a person follows, and `initiate()` argues the
    // rest.
    app.get(ProtocolRepeats.door('GET', INITIATE_PATH),
            this.initiate.bind(this));
    app.get(ProtocolRepeats.door('GET', INITIATE_PATH + '/:rp'),
            this.initiate.bind(this));

    app.get('/FederationMetadata/2007-06/FederationMetadata.xml',
            (req, res) => {
      log.debug("Entering the WS-Federation metadata endpoint.");
      // Returned for the express guard (#1955 P8 follow-up).
      const sent = this.sendMetadata(req, res);
      log.debug("Leaving the WS-Federation metadata endpoint.");
      return sent;
    });

    // ONE REGISTERED RELYING PARTY'S OWN DOCUMENT (#494). The same
    // document as the shared one — since #523 the entityID is the realm's one
    // issuer for every relying party too. A segment naming no REGISTERED
    // application is a 404 in BOTH modes, where SAML's `/saml2/metadata/{sp}`
    // answers for anything in development. The 404 is sent here, text/plain and no-store, not Express's
    // own body — the path IS routed (the root CLAUDE.md).
    app.get(METADATA_PATH + '/:rp', (req, res) => {
      log.debug("Entering the per-relying-party WS-Federation metadata " +
                "endpoint.");
      const rp = this.relyingPartyOfSegment(req.params.rp);
      if (!rp) {
        errorCodes.mark(res, 'STS-WSFED-0019');
        res.status(HttpStatus.NOT_FOUND).type('text/plain').set('Cache-Control',
          'no-store')
           .send('There is no WS-Federation relying party registered here ' +
                 'as "' + String(req.params.rp) + '", so it has no ' +
                 'metadata of its own: a wtrealm nobody registered is ' +
                 'issued under the shared entityID, published at ' +
                 '/FederationMetadata/2007-06/FederationMetadata.xml.\n');
        log.debug("Leaving the per-relying-party WS-Federation metadata " +
                  "endpoint. 404.");
        return;
      }
      const sent = this.sendMetadata(req, res, rp);
      log.debug("Leaving the per-relying-party WS-Federation metadata " +
                "endpoint.");
      return sent;
    });

    log.debug("Leaving WsFederation.registerRoutes().");
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2). This module builds no
// instance of its own: `common/protocol_stack.ts` builds one and calls
// `installInstance()`. The exports below are FACADES that forward to that
// instance, for the JavaScript that still calls this module through
// `require()`; a process that never runs the root gets a default instance,
// built from `defaultDeps()` when this module loads (see
// `common/instance_slot.ts`).
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<WsFederation>(
  'ws-federation/wsfed',
  () => new WsFederation(WsFederation.defaultDeps()),
  WsFederation.wire,
  helpers.log);

// ROUTES ARE REGISTERED BY THE COMPOSITION ROOT (#50, R1): requiring this
// module no longer registers anything. `common/protocol_stack.ts` calls the
// exported `registerRoutes(app)` at the point in the route order where
// requiring this module used to register them.

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * WS-Federation 1.2's passive requestor profile and a mock relying party.
 *
 * Exports `registerRoutes`, the class, the token types and facades forwarding
 * to the instance the composition root built.
 *
 * @namespace
 */
export = {
  registerRoutes: slot.forward('registerRoutes'),
  WsFederation: WsFederation,
  installInstance: (instance: WsFederation): void => slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  SAML11_TOKEN_TYPE: SAML11_TOKEN_TYPE,
  SAML2_TOKEN_TYPE: SAML2_TOKEN_TYPE,
  federationMetadata: slot.forward('federationMetadata'),
  federationMetadataAsync: slot.forward('federationMetadataAsync'),
  roleDescriptor: slot.forward('roleDescriptor'),
  verifyAssertionSignature: slot.forward('verifyAssertionSignature'),
  // The cleanup requests one session is owed. Read by ../logout/logout.ts so
  // that a global sign-out sends exactly what wsignout1.0 sends — see the block
  // above cleanupTargetsFor(). That module requires this one in the ordinary
  // direction: common/protocol_stack.ts loads this at 10 and that one last but
  // one, so the require moves no route and closes no cycle.
  cleanupTargetsFor: slot.forward('cleanupTargetsFor')
};
