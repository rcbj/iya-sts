// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: wstrust.ts
//
// ---------------------------------------------------------------------------
// WS-Trust 1.4 (and 1.0-1.3, which differ only in the namespace and action
// URIs): the SOAP RequestSecurityToken endpoint and everything that reads or
// writes one.
//
// It accepts an RST and dispatches on wst:RequestType:
//
//   Issue    -> RSTR Collection with a freshly minted, STS-signed SAML 2.0
//               assertion (or a JWT, when TokenType asks for one), a
//               Lifetime, and an attached reference.
//   Renew    -> RSTR with a fresh token for the supplied RenewTarget.
//   Validate -> RSTR with wst:Status/wst:Code valid|invalid.
//   Cancel   -> RSTR with wst:RequestedTokenCancelled.
//
// Authentication: a WS-Security UsernameToken is accepted when username and
// password are both present (and the password is not the literal "invalid",
// which lets a negative test force an auth failure). A SAML assertion in the
// security header is accepted as a credential too, and a request carrying an
// OnBehalfOf/ActAs token (delegation) is accepted on top of either. It does not
// verify request signatures or enforce delegation policy.
//
// **THAT PARAGRAPH IS DEVELOPMENT MODE, AND PRODUCT MODE IS DIFFERENT IN FIVE
// PLACES (2026-09-12)** — every one of them asked through
// `mode.verifiesCredentials()`, because each is the question "is a presented
// credential actually checked":
//
//   * a UsernameToken's password is verified against the stored
//     `userPassword` (`common/credentials.ts`), not only against "invalid";
//   * a request with NO credential is refused, where development issues a token
//     for the literal subject `anonymous` (and a Renew for whoever its
//     RenewTarget names);
//   * a SAML assertion presented AS the credential must carry a signature that
//     verifies against THIS REALM'S OWN signing certificate and be inside its
//     Conditions — the smallest real answer to "which issuer is trusted",
//     because it is the one key this service already holds and publishes at
//     /sts/cert, and it covers the case WS-Trust exists for here: exchanging or
//     renewing a token this STS issued. There is no configured list of foreign
//     issuers yet, and saying so is better than accepting any;
//   * an OnBehalfOf / ActAs is refused without a requester credential of the
//     requester's own, and the token inside it must be such an assertion too;
//   * no subject is invented: `saml-subject` and `delegated-subject` are
//     development's words for an assertion with no NameID, and product refuses.
//
// The token lifetime a request asks for is CLAMPED in both modes
// (`wstrust.maxTokenLifetimeMin`), because an STS that honours any requested
// lifetime is wrong in every mode — see handleRst().
//
// EVERY accepted credential is put through stats.recordAuthentication(), on
// every one of the four operations, and that matters beyond the counter it
// increments: it is this service's single authentication funnel, so it is also
// what writes the audit log's `authentication` row and what makes the embedded
// LDAP directory grow a `uid=<name>,ou=users` entry for the person. Three
// things here used to miss it, and each one produced somebody who had
// authenticated through WS-Trust and had no directory object:
//
//   * Validate and Cancel answered before authenticate() was ever called.
//   * a request with BOTH a UsernameToken and an OnBehalfOf recorded only the
//     delegated subject — the requester, the one party that presented a
//     credential, was dropped.
//   * a Renew with no security header read the assertion out of its own
//     RenewTarget and recorded THAT as the credential; the token was talking,
//     not the requester.
//
// The SAML assertion itself is built and protected by saml2.ts: WS-Trust
// carries tokens, it does not define them.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape: `WsTrust` takes every module of this service it reads — and each
// name it used to destructure from `helpers.js` and `saml/saml2` — through
// its constructor as `WsTrustDeps`, and its three endpoints are registered by
// `registerRoutes(app)`; xmldom is a library and is used directly. The module
// still exports `handleRst()`, `checkedAssertion()`,
// `buildToken()` and `soapFault()`, for the modules and tests that require it
// by them. It registers NOTHING at load (#50, R1): the module exports
// `registerRoutes(app)`, and `common/protocol_stack.ts` calls it at the point
// in the route order where requiring this module always registered them
// (rule 1). Since R2 that root also builds the instance and installs it, and
// the exported functions are FACADES that forward to it. `WsTrust.wire()`
// logs the startup issuer check, as the module did — when the root installs
// the instance, still before the routes are registered rather than after;
// a process without the root builds a default instance and logs it at load.
// ---------------------------------------------------------------------------

// One signer and one verifier for the whole service since 2026-08-27.
import stsCrypto = require('../common/crypto');
import xmldom = require('../common/xml_parser');
// firstByLocal/textByLocal were written here and now live in helpers.js:
// WS-Federation reads the same shapes (a `wreq` RST, and a `wresult` at its
// mock relying party), and a second copy of a reader that has to cope with
// four trust namespaces is a second copy that gets one of them wrong.
import helpers = require('../common/helpers');
import signaturePolicy = require('../common/signature_policy');
import InstanceSlot = require('../common/instance_slot');
// The input validator. A LEAF (rule 3): it registers no route and requires only
// `config`, `error_codes`, bunyan, zod, zlib and @xmldom/xmldom, so it closes
// no cycle.
import validation = require('../common/validation');
import config = require('../common/config');
// #523: the one name this service issues under, in one place (a library).
import IssuerNames = require('../common/issuer_names');
import saml2 = require('../saml/saml2');
// #487: the SAML 1.1 assertion builder SAML 1.1 SSO uses. A library.
import saml11 = require('../saml/saml11');
// What the assertion builders throw when a token cannot be signed (#1865).
import SigningFailure = require('../saml/signing_failure');
import AssertionSubject = require('../saml/assertion_subject');
import stats = require('../common/admin_stats');
// The application registry (ou=applications in the embedded directory). A
// library that registers no route, so it cannot move anything in the require
// order this module sits in.
import applications = require('../common/applications');
// THE ROLE GATE. A LEAF (rule 3) requiring only `helpers`, `config` and
// `error_codes`, so a require from here moves no route and closes no cycle.
// See `common/issuance_gate.js`; an unfilled decider answers "allowed".
import gate = require('../common/issuance_gate');
// #485: the OAuth 2.0 scope policy a WS-Trust JWT's configured scopes are
// judged by. A LIBRARY (rule 3) whose requires are libraries this module
// or the issuance gate already loads, so it closes no cycle.
import scopePolicy = require('../common/scope_policy');
// The delegation register (/admin/delegation). Two of the eight mechanisms that
// page knows are this module's — OnBehalfOf and ActAs — and they are the two
// where nothing is checked at all, which is a fact the page states beside the
// Kerberos rows where something is. A library like the two above: it registers
// no route.
import delegation = require('../common/delegation');
import TokenParty = require('../common/token_party');
// WHO MAY ACT FOR WHOM (#108, 2026-09-23): the policy `OnBehalfOf` and
// `ActAs` are now decided by. A library (rule 3) requiring only libraries.
import delegationPolicy = require('../common/delegation_policy');
// THE AGENT PROJECTION (#3028). ActAs and OnBehalfOf call it. A
// library: it registers no route and does not require this module.
import agentExchange = require('../oauth-oidc/agent_exchange');
// THE SESSION STORE. A plain require in the ordinary direction, and it is why
// this module moved BELOW authn.js in the require order on 2026-09-05 rather
// than keeping its old place — see the note on its line in
// common/protocol_stack.ts. Requiring it from above would have dragged every
// /authn route to the front of the router (rule 1) until #50's R1; since
// then requiring it registers nothing, and `common/protocol_stack.ts`
// registers the /authn routes ahead of this module's in its own order.
// `authn.js` does not require this module, so no cycle closes either way.
import authn = require('../authn/authn');
// The credential verifier and the mode. Libraries that register no route and
// never require this module: `mode.js` is a leaf, and `credentials.js`
// requires only other libraries.
import credentials = require('../common/credentials');
import mode = require('../common/mode');
// The one reading of how a requester authenticated, in SAML 2.0's vocabulary,
// so an assertion this STS issues says what the credential was rather than
// calling everything a password. A leaf in `saml/` that registers nothing.
import authnContext = require('../saml/authn_context');
// The error codes (common/error_codes.js). A LEAF that requires nothing. A
// refusal decided below handleRst() travels out on the result's `errorCode` and
// is marked on the response by the route; it never reaches the SOAP body.
import errorCodes = require('../common/error_codes');
// WHERE A REQUEST IS SERVED IN A SERVICE DEPLOYED AS CELLS (#98 D10): at the
// home of the person it names. Libraries that register no route.
import cells = require('../common/cells');
import cellPlacement = require('../common/cell_placement');
// A DELEGATED SUBJECT'S ATTRIBUTES FROM THEIR HOME (#98 section 5): required
// at load, not lazily, because loading it is what registers the
// `fetch-attributes` operation this cell answers as somebody's home.
import cellAttributes = require('../common/cell_attributes');
// KERBEROS TOKENS (#658): the Kerberos Token Profile 1.1's AP-REQ, accepted
// through the acceptor and issued through the KDC. A library that requires
// only `common/` modules at load and every Kerberos module lazily, so this
// module (7) does not drag the KDC's routes (15) forward.
import krb5Tokens = require('../kerberos/krb5_tokens');
// THE MODEL (#1579): every namespace, request type, action, key type, token
// type, status and fault code below, the RST's children as they are read,
// and the order every RSTR and Fault part is written in are
// `models/ws/*.tsp`'s; every envelope this endpoint sends is held to it. A
// leaf: it requires only `common/xml_model`.
import WsModel = require('./ws_model');
// THE WSDL (#958). It registers nothing itself. It is its own file so the
// URIs a WSDL quotes are not written in this one: tests/model_ws.js fails
// when this file quotes one.
import WsTrustMetadata = require('./wstrust_metadata');
// WS-MetadataExchange at POST /sts/mex (#958), a leaf over the same
// documents.
import WsTrustMex = require('./wstrust_mex');
// XML Encryption of a request and a response (#1668). A library: it
// registers nothing and does not require this module.
import WsEncryption = require('./ws_encryption');
import WsIntegrity = require('./ws_integrity');
// The names a leaf gives its holder, defined once (#1827).
import SubjectUrn = require('../common/subject_urn');
import HttpStatus = require('../common/http_status');
import cellPeople = require('../common/cell_people');

const { XMLSerializer } = xmldom;

type Helpers = typeof helpers;
type Saml2 = typeof saml2;

// Everything this module reads of the rest of the service. The helpers and the
// two SAML 2.0 builders are named one by one, as the module destructured them.
interface WsTrustDeps {
  stsCrypto: typeof stsCrypto;
  config: typeof config;
  validation: typeof validation;
  buildSamlAssertion: Saml2['buildSamlAssertion'];
  buildSaml11Assertion: (opts: any) => string;
  buildSamlAssertionAsync: Saml2['buildSamlAssertionAsync'];
  buildSaml11AssertionAsync: (opts: any) => Promise<string>;
  encryptAssertion: Saml2['encryptAssertion'];
  stats: typeof stats;
  applications: typeof applications;
  gate: typeof gate;
  delegation: typeof delegation;
  delegationPolicy: typeof delegationPolicy;
  authn: typeof authn;
  credentials: typeof credentials;
  mode: typeof mode;
  authnContext: typeof authnContext;
  errorCodes: typeof errorCodes;
  log: Helpers['log'];
  logArtifact: Helpers['logArtifact'];
  STS: Helpers['STS'];
  xmlEscape: Helpers['xmlEscape'];
  iso: Helpers['iso'];
  randomId: Helpers['randomId'];
  signJwtAs: Helpers['signJwtAs'];
  firstByLocal: Helpers['firstByLocal'];
  textByLocal: Helpers['textByLocal'];
  subjectForName: Helpers['subjectForName'];
  hasSubjectResolver: Helpers['hasSubjectResolver'];
  userFor: Helpers['userFor'];
  scopePolicy: typeof scopePolicy;
  // #1046: the one mapping from a verified TLS client certificate to a
  // directory entry, `common/tls_client_certificates.js`. A LOADER, called
  // when a request carries a certificate: that module requires `pki.js`
  // and the revocation walk, which a process that never presents one has
  // no reason to load, and `scim_auth.ts` reaches it the same way.
  // RFC 8705's comparison of a token's certificate with the connection's
  // (`oauth-oidc/mtls.js`), lazily: a leaf this module needs for one check.
  loadMtls: () => {
    checkBinding(claims: any, req: any, verified: boolean,
                 noun: string): { description: string } | null;
  };
  loadTlsClientCertificates: () => {
    checkSocket(socket: any, options?: any): any;
    stillHeld(identity: any): boolean;
    // #521: who a certificate a request was signed with is, and an issued
    // one found by a reference that does not carry it. Optional, so a
    // test's stub of the two above still builds.
    signingIdentityOf?(certificate: any, options?: any): any;
    signingCertificateFor?(realmId: any, reference: any): string;
  };
}

// The express app's registration methods, as `registerRoutes()` uses them.
interface RouteRegistrar {
  get(path: string, ...handlers: any[]): unknown;
  post(path: string, ...handlers: any[]): unknown;
}

// The rights an agent projection issued (#3028). They replace the
// configured scope on a JWT. They are not a proof-key confirmation.
// situation, subject, actor and relationshipId are that projection's
// situation. sessionId is the execution session already placed on
// the input. Each is set only when it is a non-empty string, so
// introspection can tell the situations apart, and sessionId is
// not a browser `sid`. A refusal and a projection that does not
// apply carry none of them.
interface AgentConfirmation {
  scopes: string[];
  audiences: string[];
  resources: string[];
  operations: string[];
  situation?: string;
  subject?: string;
  actor?: string;
  relationshipId?: string;
  sessionId?: string;
  // The agent of a token it asked for as itself.
  stsAgent?: string;
  // The gateways that stood in on the relationship's lineage, as this
  // realm's register recorded them on the token presented (rcbj,
  // 2026-12-29): `agent_act_chain.ts`'s `onRelationship()` names each
  // where it acted. Never read off a presented chain.
  standIns?: { sub: string, relationshipId: string }[];
  // The verified claims of this realm's own token presented on a
  // relationship, read for what came before its first agent (rcbj,
  // 2026-12-30; `agent_act_chain.ts`'s `priorParties()`). Absent where the
  // token is not one this realm verified.
  priorFrom?: any;
}

interface AgentProjectionAnswer {
  ok: boolean;
  applies: boolean;
  errorCode: string;
  why: string;
  confirmation: AgentConfirmation | null;
}

const WST_NS = WsModel.term('wst.namespace', 'trust13');

// THE MAY 2004 MEMBER SUBMISSION'S NAMESPACE (#188, 2026-09-24). The answer
// echoes the request's trust namespace, and three of the elements this
// endpoint answered with are not in that version's schema
// (schemas.xmlsoap.org/ws/2004/04/trust/ws-trust.xsd): its
// RequestSecurityTokenResponseCollection holds AT LEAST TWO responses, so an
// Issue is answered with the RSTR itself; the reference to the issued token
// is `RequestedTokenReference` (2005/02 renamed it
// `RequestedAttachedReference`); and there is no Cancel at all — no
// CancelTarget and no RequestedTokenCancelled — so a Cancel is refused with
// the version's own InvalidRequest fault rather than answered in elements
// the version does not have. tests/protocol/sts_xml_schema_validation.js
// validates each version's answers against its own published schema.
const WST_2004_04_NS = WsModel.term('wst.namespace', 'trust2004');
const WST_2005_02_NS = WsModel.term('wst.namespace', 'trust2005');

const SOAP12_NS = WsModel.term('soap.namespace', 'soap12');

const SOAP11_NS = WsModel.term('soap.namespace', 'soap11');

const SAML2_TOKEN_TYPE = WsModel.term('wst.tokenType', 'saml2');

// The SAML 2.0 assertion namespace, which tells a SAML 2.0 assertion from a
// SAML 1.1 one in assertionStandingProblem().
const SAML2_ASSERTION_NS = WsModel.term('saml2.namespace', 'assertion');

const JWT_TOKEN_TYPE = WsModel.term('wst.tokenType', 'jwt');

// SAML 1.1 (#487): the WS-Security SAML Token Profile 1.1's URI. The
// model's `saml11Namespace` term — the assertion namespace an older client
// names the type by — is its `aliasOf`: it asks for the same token, and the
// answer names this one (tokenTypeAsked()).
const SAML11_TOKEN_TYPE = WsModel.term('wst.tokenType', 'saml11');
// #522: the SAML 1.1 attribute that names the parties that acted, least to
// most recent — SAML 1.1's stand-in for the SAML V2.0 Delegation
// Restriction, which it cannot carry. See buildSaml11Token().
const DELEGATES_ATTRIBUTE = WsModel.term('wst.delegates', 'attributeName');
const DELEGATES_NAMESPACE = WsModel.term('wst.delegates',
                                         'attributeNamespace');
// The SAML Token Profile's reference to a SAML 1.1 assertion by its
// AssertionID (section 3.4.3).
const SAML11_ASSERTION_ID_REF = WsModel.term('wsse.valueType',
                                             'samlAssertionId');

// The WS-Security and WS-Addressing namespaces every RSTR part is written
// in.
const WSSE_NS = WsModel.term('wsse.namespace', 'secext');
const WSU_NS = WsModel.term('wsse.namespace', 'utility');
const WSA_NS = WsModel.term('wsa.namespace', 'addressing');
const WSP_NS = WsModel.term('wsp.namespace', 'policy');

// The elements of a WS-Trust request that hold SOMEBODY ELSE'S token — the
// model's `anotherPartys`. A UsernameToken or an Assertion inside one of
// these is not the requester's credential and must never be read as one.
const NOT_A_CREDENTIAL = WsModel.childNames('wst.RequestSecurityToken',
                                            'anotherPartys');

// #521: the elements handleRst() reads off the WHOLE document — the RST and
// the children the model marks `inSignedBody`, in its order. A signed
// request is answered only when every one of them is inside the Body the
// signature covers — an unsigned RequestSecurityToken in a header would
// otherwise be read first, in document order, beside a genuinely signed
// Body: signature wrapping by another route (messageSignature()).
const RST_PARTS = [WsModel.message('wst.RequestSecurityToken').element]
  .concat(WsModel.childNames('wst.RequestSecurityToken', 'inSignedBody'));

// #2594: the refusals messageSignature() reaches only once the signature
// has verified — its steps 5 to 9. signedReading() answers one of these
// from a later reading in place of an earlier reading's `0045`.
const PAST_THE_DIGESTS = ['STS-WSTRUST-0046', 'STS-WSTRUST-0047',
  'STS-WSTRUST-0048', 'STS-WSTRUST-0049', 'STS-WSTRUST-0050',
  'STS-WSTRUST-0051', 'STS-WSTRUST-0052'];

/**
 * WS-Trust 1.0 to 1.4: the SOAP RequestSecurityToken endpoint at `/sts`,
 * dispatching on the request type (Issue, Renew, Validate, Cancel), and
 * everything that reads or writes an RST.
 */
class WsTrust {
  /**
   * Builds an instance over what it depends on.
   *
   * @param deps - the helpers, settings, crypto, the assertion builders, the
   * registers, the issuance gate and the delegation policy, among others
   */
  constructor(private readonly deps: WsTrustDeps) {
    deps.log.debug("Entering WsTrust.constructor().");
    deps.log.debug("Leaving WsTrust.constructor().");
  }

  // What the composition root passes: the deps the module built its
  // own instance from before R2, from the same imports.
  /**
   * Answers the real modules the composition root passes to the constructor.
   *
   * @returns the dependencies of a default instance
   */
  static defaultDeps(): WsTrustDeps {
    helpers.log.debug("Entering WsTrust.defaultDeps().");
    helpers.log.debug("Leaving WsTrust.defaultDeps().");
    return {
      stsCrypto: stsCrypto,
      config: config,
      validation: validation,
      buildSamlAssertion: saml2.buildSamlAssertion,
      buildSaml11Assertion: saml11.buildSaml11Assertion,
      buildSamlAssertionAsync: saml2.buildSamlAssertionAsync,
      buildSaml11AssertionAsync: saml11.buildSaml11AssertionAsync,
      encryptAssertion: saml2.encryptAssertion,
      stats: stats,
      applications: applications,
      gate: gate,
      delegation: delegation,
      delegationPolicy: delegationPolicy,
      authn: authn,
      credentials: credentials,
      mode: mode,
      authnContext: authnContext,
      errorCodes: errorCodes,
      log: helpers.log,
      logArtifact: helpers.logArtifact,
      STS: helpers.STS,
      xmlEscape: helpers.xmlEscape,
      iso: helpers.iso,
      randomId: helpers.randomId,
      signJwtAs: helpers.signJwtAs,
      firstByLocal: helpers.firstByLocal,
      textByLocal: helpers.textByLocal,
      subjectForName: helpers.subjectForName,
      hasSubjectResolver: helpers.hasSubjectResolver,
      userFor: helpers.userFor,
      scopePolicy: scopePolicy,
      loadMtls: function () {
        return require('../oauth-oidc/mtls');
      },
      loadTlsClientCertificates: function () {
        return require('../common/tls_client_certificates');
      }
    };
  }

  // The root's hook for this module's load-time work. Since #523 there is
  // none: the startup check of two issuer names went with the second.
  /**
   * Nothing to do since #523.
   *
   * @param instance - the instance being installed
   */
  /**
   * Whether a trust namespace is one of the two pre-OASIS versions, May 2004
   * or February 2005, whose answers carry the operation's own action and
   * one RSTR rather than 1.3's "Final" actions and collection.
   *
   * @param trustNs - the request's trust namespace
   * @returns whether it is
   */
  static preOasis(trustNs: string): boolean {
    helpers.log.debug("Entering WsTrust.preOasis().");
    helpers.log.debug("Leaving WsTrust.preOasis().");
    return trustNs === WST_2004_04_NS || trustNs === WST_2005_02_NS;
  }

  /**
   * The wsa:Action of an answer, as the request's version names it: the
   * pre-OASIS versions RSTR/Issue, RSTR/Renew, RSTR/Validate and
   * RSTR/Cancel; 1.3 and 1.4 RSTRC/IssueFinal and RSTR/<Op>Final. Until the
   * WSDL was held to the published specifications (2026-11-13) every
   * version but May 2004's Issue was answered with 1.3's names.
   * `WsTrustMetadata.outputAction()` asks this, so the WSDL says what is sent.
   *
   * @param op - issue, renew, validate or cancel
   * @param trustNs - the request's trust namespace
   * @returns the action
   */
  static answerAction(op: string, trustNs: string): string {
    helpers.log.debug("Entering WsTrust.answerAction(). " + op);
    const term = WsTrust.preOasis(trustNs) ? op
      : (op === 'issue' ? 'issueFinal' : op + 'Final');
    helpers.log.debug("Leaving WsTrust.answerAction().");
    return WsModel.relative('wst.action', term, trustNs);
  }

  static wire(instance: WsTrust): void {
    helpers.log.debug("Entering WsTrust.wire(). " + typeof instance);
    helpers.log.debug("Leaving WsTrust.wire().");
  }

  // -------------------------------------------------------------------------
  // THE ROUTES, in the order this module has always registered them.
  // -------------------------------------------------------------------------
  /**
   * Registers `GET /sts/cert`, `GET /sts/metadata` and its capability
   * document and schema, `POST /sts/mex`, `GET /sts` and `POST /sts`.
   *
   * @param app - the shared express app
   */
  registerRoutes(app: RouteRegistrar): void {
    const { log } = this.deps;
    log.debug("Entering WsTrust.registerRoutes().");
    // EVERY /sts ROUTE IS THE WS-TRUST XML SURFACE (#2696): what it signs,
    // verifies, encrypts and decrypts follows wstrust.* — a SAML assertion
    // in an RSTR included.
    // A test's stand-in registrar may have no `use`.
    if (typeof (app as any).use === 'function') {
      (app as any).use(['/sts'],
        signaturePolicy.xmlSurfaceMiddleware('wstrust'));
    }
    // GET /sts/cert
    app.get('/sts/cert', (req, res) => {
      return this.stsCertEndpoint(req, res);
    });
    // GET /sts/metadata (#958). The WSDL, not a second RST address.
    // Express matches this path exactly, so it does not take GET /sts.
    app.get('/sts/metadata', (req, res) => {
      return WsTrustMetadata.send(req, res);
    });
    // The token capability extension and its schema (#958).
    app.get('/sts/metadata/capabilities', (req, res) => {
      return WsTrustMetadata.sendCapabilities(req, res);
    });
    app.get('/sts/metadata/capabilities.xsd', (req, res) => {
      return WsTrustMetadata.sendCapabilitySchema(req, res);
    });
    // WS-MetadataExchange (#958): an address of its own, so POST /sts
    // answers exactly as it always did.
    app.post('/sts/mex', (req, res) => {
      return WsTrustMex.send(req, res);
    });
    // GET /sts
    app.get('/sts', (req, res) => {
      return this.stsDescriptionEndpoint(req, res);
    });
    // POST /sts
    app.post('/sts', (req, res) => {
      return this.stsEndpoint(req, res);
    });
    log.debug("Leaving WsTrust.registerRoutes().");
  }

  private soapNsFor(version) {
    const { log } = this.deps;
    log.debug("Entering WsTrust.soapNsFor().");
    log.debug("Leaving WsTrust.soapNsFor().");
    return version === '1.1' ? SOAP11_NS : SOAP12_NS;
  }

  // ---------------------------------------------------------------------------
  // THE JWT, and three things changed on 2026-09-12.
  //
  //   * THE ALGORITHM is `wstrust.jwtAlgorithm` rather than the literal RS256,
  //     signed through `helpers.signJwtAs()` with this realm's key for that
  //     algorithm — so the header now carries the `kid` /oauth2/jwks publishes
  //     it under, which the old direct signature over STS.privateKey never did.
  //   * A `jti`. Every other token this service issues carries one and the
  //     token register keys on it; this one had none, which made it the one
  //     token here that could not be named — on /admin/delegation a WS-Trust
  //     JWT's produced identifier was an empty cell explained by a sentence. It
  //     is still not put through helpers.signJwt()'s register: that funnel is
  //     RS256 by construction, and a jti a caller can quote is the half that
  //     was missing.
  //   * THE LIFETIME is whatever handleRst() decided, which is now bounded.
  //
  // `iat`, `exp`, `iss` and `aud` are set explicitly rather than by
  // jsonwebtoken's options, because signJwtAs() takes a payload and nothing
  // else.
  //
  // AND ITS STRUCTURE AND CLAIMS FOLLOW RFC 9068 AND RFC 8693 (#476, rcbj:
  // "follow RFC-9068 and OAuth2 Token Exchange spec for claims in the JWT"
  // — and ONLY for the JWT: the RST, the AppliesTo, the requester's
  // authentication and the RSTR stay WS-Trust's, and a SAML assertion is
  // untouched). What changed, and the reasoned exceptions:
  //
  //   * `typ: "at+jwt"` in the protected header (RFC 9068 section 2.1). The
  //     token is the bearer credential the AppliesTo's service accepts, which
  //     is what an access token is (RFC 6749 section 1.4), and the header is
  //     what keeps it from being mistaken for an ID Token. The RSTR's
  //     wst:TokenType stays `urn:ietf:params:oauth:token-type:jwt`, which is
  //     what the RST asked for and WS-Trust's to answer.
  //   * `client_id` (RFC 9068 section 2.2, RFC 8693 section 4.3): the
  //     APPLICATION the requester authenticated as — the client_id it
  //     registers, else its identifier, as `may_act` names one — found the
  //     way the delegation register finds it (`applications.get()`, then
  //     `forClientId()`). EXCEPTION: a person asking for a token about
  //     themselves with their own UsernameToken has no client, so the claim
  //     is LEFT OUT rather than filled with a name that is not one.
  //   * `act` (RFC 8693 section 4.1): the current actor outermost, prior ones
  //     nested, as before (#186) — and each entry now in the shape this
  //     service's OAuth tokens give it: `iss`, this token's own issuer, in
  //     every entry (#471; the token-chaining profile's "a sub claim ... and
  //     an iss claim identifying the AS"), and an application named by its
  //     client subject in the mode — `urn:sts:client:<client_id>` in RFC
  //     9700 mode, the bare client_id otherwise (#471,
  //     `OAuth2Server.clientActorSubject()`). RFC 8693 permits both and
  //     requires neither. A person who acted (delegation.actorRole) is named
  //     by their `urn:uuid:` subject, as a person is everywhere else. Every
  //     entry is this realm's: each prior delegate came from a token this
  //     STS issued (verified in product), so this issuer is the one vouching
  //     for all of them. #443's ORIGINAL CLIENT needs no rule here: the
  //     first application in a WS-Trust chain is in it because it made the
  //     first ActAs itself.
  //   * EXCEPTIONS with no WS-Trust source: `scope` (an RST asks for none),
  //     and `auth_time` / `acr`, which RFC 9068 section 2.2.1 makes
  //     optional and which a delegated JWT could only copy from a token it
  //     cannot see the authentication of. `amr` is the same for a delegated
  //     token, and is carried since #1046 for a token about the requester,
  //     whose authentication this STS did see (below). `iss` is the
  //     realm's OAuth issuer
  //     (below), which is also every SAML Issuer since #523. `exp` is the lifetime the RSTR's wst:Lifetime states, so the
  //     two cannot disagree.
  // ---------------------------------------------------------------------------
  private buildJwt(subject, audience, lifetimeMin, delegates?, requester?,
                   application?, jwtIssuer?, amr?: string[],
                   confirmation?: AgentConfirmation | null,
                   unverified?: boolean) {
    const { log, logArtifact, signJwtAs } = this.deps;
    log.debug("Entering WsTrust.buildJwt().");
    const draft = this.jwtDraft(subject, audience, lifetimeMin, delegates,
                                requester, application, jwtIssuer, amr,
                                confirmation, unverified);
    // `wstrust.jwtCertificateHeader` decides the `x5c` / `x5u`.
    const signed = signJwtAs(draft.payload, draft.alg, null,
                             { certificateHeader: 'wstrust-jwt',
                               header: draft.header });
    logArtifact('WS-Trust JWT', 'after signing', signed);
    log.debug("Leaving WsTrust.buildJwt(). " + draft.alg + ", jti=" +
              draft.jti + ".");
    return { token: signed, jti: draft.jti };
  }

  // `buildJwt()` with a realm key in the HSM signing off the event loop
  // (#1955 P8 follow-up): `helpers.signJwtAsOffLoop()`.
  private async buildJwtAsync(subject, audience, lifetimeMin, delegates?,
                              requester?, application?, jwtIssuer?,
                              amr?: string[],
                              confirmation?: AgentConfirmation | null,
                              unverified?: boolean) {
    const { log, logArtifact } = this.deps;
    log.debug("Entering WsTrust.buildJwtAsync().");
    const draft = this.jwtDraft(subject, audience, lifetimeMin, delegates,
                                requester, application, jwtIssuer, amr,
                                confirmation, unverified);
    const signed = await helpers.signJwtAsOffLoop(draft.payload, draft.alg,
      null, { certificateHeader: 'wstrust-jwt', header: draft.header });
    logArtifact('WS-Trust JWT', 'after signing', signed);
    log.debug("Leaving WsTrust.buildJwtAsync(). " + draft.alg + ", jti=" +
              draft.jti + ".");
    return { token: signed, jti: draft.jti };
  }

  // Everything `buildJwt()` does but the signature: the claims, the
  // algorithm and the header, logged before signing.
  private jwtDraft(subject, audience, lifetimeMin, delegates?, requester?,
                   application?, jwtIssuer?, amr?: string[],
                   confirmation?: AgentConfirmation | null,
                   unverified?: boolean) {
    const {
      config, log, logArtifact, randomId, subjectForName, delegationPolicy
    } = this.deps;
    const self = this;
    log.debug("Entering WsTrust.jwtDraft().");
    const alg = helpers.usableSigningAlg(
      String(config.value('wstrust.jwtAlgorithm') || 'RS256'));
    const now = Math.floor(Date.now() / 1000);
    // THE REALM'S OAUTH ISSUER (#480, rcbj): the identifier
    // /.well-known/oauth-authorization-server publishes, in every mode, so
    // RFC 9068 section 4's check of `iss` against the authorization server's
    // metadata holds — the key that signs this JWT is that server's, at its
    // `jwks_uri`. It was `wstrust.issuer` until #480, and since #523 a SAML
    // assertion's Issuer is the same string. Every `act` entry below carries
    // the same issuer (#471).
    const issuer = String(jwtIssuer || this.oauthIssuer(''));
    const claims: any = {
      iss: issuer,
      // THE PERSON'S SUBJECT (2026-09-14) — `urn:uuid:<entryUUID>`, as every
      // other token here. The bare name is left only for a process with no
      // directory, where nobody has a subject; with one, a person the directory
      // does not hold is refused before this is reached (`STS-WSTRUST-0017`),
      // because a bare name would be a `sub` a relying party links on and a
      // person created later under that name would inherit.
      // AN APPLICATION'S OWN TOKEN (#519) is about the application, named
      // by its client subject in the mode, as an `act` entry names it.
      sub: subjectForName(subject) ||
        (this.applicationNamedBy(subject)
          ? this.actorSubjectOf(subject, this.clientSubjectsNamespaced())
          : subject),
      name: subject,
      iat: now,
      exp: now +
           (lifetimeMin > 0 ? lifetimeMin :
            Number(config.value('wstrust.tokenLifetimeMin'))) * 60,
      jti: randomId(18)
    };
    // An empty-string audience is not an audience — only set it when present.
    if (audience) claims.aud = audience;
    // NO VERIFIED TOKEN OR CREDENTIAL NAMES THE SUBJECT, which development
    // allows: said as the token endpoint says it, so that no exchange of this
    // token brings an ID Token (`OAuth2Server.aboutPerson()`).
    if (unverified) {
      claims.sts_unverified_subject = true;
    }
    const clientId = this.clientIdOf(requester);
    if (clientId) {
      claims.client_id = clientId;
    }
    // THE APPLICATION'S CONFIGURED SCOPES (#485, `wstrustJwtScope`), in
    // RFC 9068 section 2.2.3's `scope`, judged as an OAuth access token's
    // are — `scopePolicy.narrow()`, the token endpoint's own backstop, with
    // the application as the client: its `oauthAllowedScope`, the protected
    // scopes and the issuance policy's per-scope question, and one audit
    // row (STS-OAUTH-0579) naming what was left off. None configured, or
    // none left: no `scope` at all.
    // AN AGENT PROJECTION (#3028) replaces that list, and the audience,
    // with the intersection. An empty intersection scope is no scope:
    // the configured list is not put back. The situation, the subject,
    // the actor and the relationship id are copied only when each is a
    // non-empty string. The session id is copied the same way, and it
    // is not `sid`. No confirmation, and an empty string, assign
    // nothing: a token no agent was a party to does not gain them.
    // The person's `sub` is not this `subject`.
    let scope = '';
    if (confirmation) {
      scope = (confirmation.scopes || []).join(' ');
      if (confirmation.audiences && confirmation.audiences.length) {
        const audiences = confirmation.audiences;
        if (audiences.length === 1) {
          claims.aud = audiences[0];
        } else {
          claims.aud = audiences.slice();
        }
      }
      if (confirmation.resources && confirmation.resources.length) {
        claims.resource = confirmation.resources.slice();
      }
      if (confirmation.operations && confirmation.operations.length) {
        claims.operation = confirmation.operations.slice();
      }
      const situationText = this.agentClaimText(confirmation.situation);
      if (situationText) {
        claims.situation = situationText;
      }
      const subjectText = this.agentClaimText(confirmation.subject);
      if (subjectText) {
        claims.subject = subjectText;
      }
      const actorText = this.agentClaimText(confirmation.actor);
      if (actorText) {
        claims.actor = actorText;
      }
      const relationshipText = this.agentClaimText(
        confirmation.relationshipId);
      if (relationshipText) {
        claims.relationshipId = relationshipText;
        const above = require('../oauth-oidc/agent_act_chain')
          .ancestors(relationshipText);
        if (above.length) {
          claims.relationshipAncestors = above;
        }
      }
      const sessionText = this.agentClaimText(confirmation.sessionId);
      if (sessionText) {
        claims.sessionId = sessionText;
      }
      if (confirmation.stsAgent) {
        claims.sts_agent = confirmation.stsAgent;
      }
    } else {
      scope = this.configuredScope(application);
    }
    if (scope) {
      claims.scope = scope;
    }
    // #1046: `amr` (RFC 9068 section 2.2.1, RFC 8176) for a token about the
    // requester, from the authentication this STS saw: `swk` for a TLS client
    // certificate, `pwd` for a UsernameToken. A delegated token and one
    // issued on an assertion or a JWT carry none — the first could only copy
    // it from an authentication it never saw, the second is an earlier
    // sign-in's evidence (handleRst() passes nothing for either).
    if (Array.isArray(amr) && amr.length) {
      claims.amr = amr.slice();
    }
    // #186: the parties that acted, as RFC 8693 section 4.1's `act` — the
    // most recent outermost, each earlier one nested beneath it — which is
    // the same chain an assertion carries as Delegation Restriction. #476:
    // each entry named as its party is named here, with this issuer.
    const namespaced = this.clientSubjectsNamespaced();
    let act = null;
    (delegates || []).forEach(function (one) {
      const next: any = { sub: self.actorSubjectOf(String(one.nameId),
                                                   namespaced) };
      if (issuer) {
        next.iss = String(issuer);
      }
      if (act) {
        next.act = act;
      }
      act = next;
    });
    // THE STORED AGENT CHAIN (#3028). issuedAct walks only when the
    // register says this token's subject is an agent. A person's urn,
    // a client id and a username keep this delegates act, the same
    // object. A null walk leaves it in place. The presented act is
    // not copied onto an agent token. SAML asks issuedAct from its
    // own branches and is not this call. This is the JWT act, the
    // claim the exchange writes. The require stays at the call.
    let tokenAct = act;
    const issuedSub = String(claims.sub || '');
    if (issuedSub) {
      try {
        const agentActChain = require('../oauth-oidc/agent_act_chain');
        // An accepted agent's is the chain of the relationship it was
        // accepted on.
        tokenAct = claims.relationshipId
          ? agentActChain.onRelationship(act, issuedSub, issuer,
              String(clientId || ''), String(claims.relationshipId),
              (confirmation && confirmation.standIns) || [])
          : agentActChain.issuedAct(act, issuedSub, issuer,
              String(clientId || ''));
        // And beneath it what came before the first agent, as the token
        // endpoint nests it (rcbj, 2026-12-30): off the verified token this
        // realm issued, presented on the relationship, and never twice.
        if (claims.relationshipId && confirmation &&
            confirmation.priorFrom && agentActChain.forPerson(issuedSub)) {
          tokenAct = agentActChain.withPriorParties(tokenAct,
            agentActChain.priorParties(confirmation.priorFrom, true,
                                       namespaced, String(issuer || '')));
        }
      } catch (e) {
        // The chain could not be asked. The delegates act stays,
        // which is what a token about a person already carries.
        const err = e as { message?: string };
        log.debug("Caught in WsTrust.jwtDraft(): " +
          ((err && err.message) || e));
        tokenAct = act;
      }
    }
    if (tokenAct && typeof tokenAct === 'object') {
      claims.act = tokenAct;
    }
    // And RFC 8693 section 4.4's `may_act`, from the person's own choice
    // (`stsMayAct`) — the same claim an access token about them carries.
    const mayAct = delegationPolicy.mayActClaimFor(claims.sub);
    if (mayAct) {
      claims.may_act = mayAct;
    }
    // THE APPLICATION'S CLAIMS (#483, #484): the groups claim, the roles
    // claim, directory-attribute claims and the custom access-token claims —
    // `stats.jwtClaims('access_token', …)`, the one function an OAuth access
    // token's come from, with the context it is handed there
    // (`OAuth2Server.customClaimContext()`'s members). They describe the
    // SUBJECT, so an OnBehalfOf / ActAs token carries the person's and
    // nothing of the requester's. The settings are the APPLIES-TO's
    // application's (`application`), which is the relying party this token
    // is for, as a SAML assertion's are its service provider's; an OAuth
    // access token's are its client's, which is the same role. The
    // protocol's own claims are assigned OVER them, as at the token
    // endpoint, so none of them can replace `sub`, `act` or `exp`.
    const custom = this.applicationClaims(subject, claims, audience,
                                          application);
    const payload = Object.assign(custom, claims);
    const header = { typ: 'at+jwt' };
    logArtifact('WS-Trust JWT', 'before signing',
                { header: Object.assign({ alg: alg }, header),
                  payload: payload });
    log.debug("Leaving WsTrust.jwtDraft().");
    return { payload: payload, header: header, alg: alg, jti: claims.jti };
  }

  // The access-token claims an application's settings put in a token about
  // `subject` (#483, #484): `stats.jwtClaims()` with the members
  // `OAuth2Server.customClaimContext()` gives it — the person's username and
  // subject, their profile where the mode has one, the token's client_id
  // and audience — and `application`, the entry whose settings govern.
  private applicationClaims(subject, claims, audience, application) {
    const { stats, userFor, log } = this.deps;
    log.debug("Entering WsTrust.applicationClaims().");
    const user: any = subject && subject !== 'anonymous'
      ? (userFor(subject) || {}) : {};
    const out = stats.jwtClaims('access_token', {
      username: subject === 'anonymous' ? '' : String(subject || ''),
      sub: claims.sub || '',
      email: user.email || '',
      name: user.name || '',
      given_name: user.given_name || '',
      family_name: user.family_name || '',
      client_id: claims.client_id || '',
      audience: String(audience || ''),
      application: String(application || '')
    }) || {};
    log.debug("Leaving WsTrust.applicationClaims(). " +
              Object.keys(out).length + " claim(s).");
    return out;
  }

  // `wstrustJwtScope` on the application, narrowed by the scope policy
  // (#485). '' when nothing is configured or nothing survives.
  private configuredScope(application) {
    const { applications, scopePolicy, log } = this.deps;
    log.debug("Entering WsTrust.configuredScope().");
    const app: any = application ? applications.get(application) : null;
    const held = app && app.fields
      ? [].concat(app.fields.wstrustJwtScope || []).map(String)
        .map(function (one) { return one.trim(); })
        .filter(function (one) { return !!one; })
      : [];
    if (!held.length) {
      log.debug("Leaving WsTrust.configuredScope(). None configured.");
      return '';
    }
    const kept = scopePolicy.narrow(held.join(' '),
                                    this.clientIdOf(application),
                                    { grant: 'wstrust' });
    log.debug("Leaving WsTrust.configuredScope(). \"" + kept + "\".");
    return String(kept || '').trim();
  }

  // A success envelope, signed and encrypted where the application's
  // response switches are on (#1668 encrypts, #1917 signs, in the order
  // WsIntegrity.protect() keeps). envelope() has already held the clear
  // text to the model. What is sent is the protected document, and a
  // fault is not this function's to send: the caller returns it in the
  // clear. A realm whose keys are in the HSM signs off the event loop, so
  // the answer is then a Promise of the same shape.
  private sealedBody(clear, doc, audience, version, trustNs): any {
    const { log } = this.deps;
    log.debug("Entering WsTrust.sealedBody().");
    const answer = (sealed: any): any => {
      if (!sealed.ok) {
        return { fault: this.encryptionFault(version, sealed, trustNs) };
      }
      return { xml: sealed.xml };
    };
    const sealing = WsIntegrity.protect(clear, doc,
      this.appliesToApplication(audience));
    if (WsTrust.isPending(sealing)) {
      log.debug("Leaving WsTrust.sealedBody(). Off the event loop.");
      return sealing.then(answer);
    }
    log.debug("Leaving WsTrust.sealedBody(). " + !!sealing.ok);
    return answer(sealing);
  }

  // Whether an answer is a Promise rather than the value itself.
  private static isPending(value: any): boolean {
    return !!value && typeof value.then === 'function';
  }

  // A sealed body's value now, or when it resolves (#1917).
  private static whenSealed(held: any, next: (h: any) => any): any {
    return WsTrust.isPending(held) ? held.then(next) : next(held);
  }

  // Every encryption refusal, as one SOAP Fault. The code that happened
  // is one of the nine literals beside the call.
  private encryptionFault(version, fault, trustNs): any {
    const { log } = this.deps;
    log.debug("Entering WsTrust.encryptionFault().");
    // #1917: a signature the message protection requires, or could not
    // make, is refused through here too.
    log.info('wstrust: message protection refused the exchange — ' +
             String(fault.reason || '') + '.');
    const code = fault.code === 'STS-WSTRUST-0075' ? 'STS-WSTRUST-0075'
      : fault.code === 'STS-WSTRUST-0076' ? 'STS-WSTRUST-0076'
      : fault.code === 'STS-WSTRUST-0078' ? 'STS-WSTRUST-0078'
      : fault.code === 'STS-WSTRUST-0079' ? 'STS-WSTRUST-0079'
      : fault.code === 'STS-WSTRUST-0080' ? 'STS-WSTRUST-0080'
      : fault.code === 'STS-WSTRUST-0081' ? 'STS-WSTRUST-0081'
      : fault.code === 'STS-WSTRUST-0082' ? 'STS-WSTRUST-0082'
      : fault.code === 'STS-WSTRUST-0083' ? 'STS-WSTRUST-0083'
      : fault.code === 'STS-WSTRUST-0084' ? 'STS-WSTRUST-0084'
      : fault.code === 'STS-WSTRUST-0085' ? 'STS-WSTRUST-0085'
      : fault.code === 'STS-WSTRUST-0086' ? 'STS-WSTRUST-0086'
      : fault.code === 'STS-WSTRUST-0087' ? 'STS-WSTRUST-0087'
      : 'STS-WSTRUST-0077';
    log.debug("Leaving WsTrust.encryptionFault().");
    return { status: HttpStatus.INTERNAL_SERVER_ERROR, version: version,
      errorCode: code,
             body: this.soapFault(version, String(fault.reason ||
               'Encryption could not be completed.'),
               fault.trustFault || 'RequestFailed', trustNs) };
  }

  // THE APPLICATION A TOKEN IS FOR (#483): the one registered for the
  // AppliesTo, found the way the register finds it (`forAppliesTo()`,
  // which skips the entry `seen()` files under the address itself), and
  // only then the entry of that very identifier. '' for none.
  private appliesToApplication(audience) {
    const { applications, log } = this.deps;
    log.debug("Entering WsTrust.appliesToApplication().");
    const wanted = String(audience || '').trim();
    const found: any = wanted
      ? (applications.forAppliesTo(wanted) || applications.get(wanted))
      : null;
    log.debug("Leaving WsTrust.appliesToApplication(). " +
              (found ? found.identifier : 'None.'));
    return found ? String(found.identifier) : '';
  }

  // ---------------------------------------------------------------------------
  // THE APPLICATION A TOKEN IS FOR MUST BE A REGISTERED ONE, IN PRODUCT (#496).
  //
  // rcbj, 2026-10-06: in product an application nobody registered gets
  // nothing but its protocol's own "unknown application" error. "Registered"
  // is #494's word, `IssuerNames.registeredApplication()`: `appRegisteredBy`
  // set on the entry the AppliesTo resolves to — found the way the token
  // will be named, appliesToApplication(), so the application this refuses
  // and the one whose entityID an issued assertion would carry are one. An
  // entry `seen()` filed in development is a sighting, not a registration,
  // and is refused like no entry at all; a realm switched from development
  // keeps none of what development learnt.
  //
  // AN RST WITH NO AppliesTo IS REFUSED TOO (rcbj's decision on #496). It
  // names no application, and the token it would be answered with carries
  // no audience restriction — one any relying party would be entitled to
  // accept.
  //
  // THE FAULTS ARE WS-TRUST 1.4 SECTION 11's. An AppliesTo is, in 1.3's
  // section 4.1, "the scope for which this security token is desired", so
  // an AppliesTo this STS serves nobody under is `wst:InvalidScope` ("The
  // request scope is invalid") — the exact sentence, where
  // `wst:InvalidRequest` would also have been true and said less. A request
  // with no AppliesTo LACKS what it needs to be answered, which is the
  // table's InvalidRequest row.
  //
  // Every token type (SAML 2.0, SAML 1.1, JWT) and OnBehalfOf / ActAs alike:
  // the question is asked before the token type or the delegation is read.
  // The delegation policy's own `unregistered-target` / `no-target` refusal
  // (STS-WSTRUST-0024) is therefore not reached for a delegation in product;
  // it still decides the targets a REGISTERED AppliesTo allows, and still
  // writes development's "would have refused" note.
  //
  // Development answers null: the token is issued under the shared name and
  // `seen()` files the application, as it always was.
  // ---------------------------------------------------------------------------
  private unregisteredApplication(op: string, audience: string,
                                  stated: boolean, base?: string,
                                  req?: any) {
    const { mode, log } = this.deps;
    log.debug("Entering WsTrust.unregisteredApplication(). op=" + op);
    if (op === 'validate' || op === 'cancel') {
      log.debug("Leaving WsTrust.unregisteredApplication(). " +
                "Issues nothing.");
      return null;
    }
    if (mode.issuesToUnregisteredApplications()) {
      log.debug("Leaving WsTrust.unregisteredApplication(). Development.");
      return null;
    }
    const wanted = String(audience || '').trim();
    if (!wanted) {
      log.debug("Leaving WsTrust.unregisteredApplication(). No AppliesTo.");
      return {
        errorCode: 'STS-WSTRUST-0031', trustFault: 'InvalidRequest',
        why: 'The request carries ' + (stated ? 'an empty' : 'no') +
             ' <wsp:AppliesTo>, so it names no application a token could ' +
             'be issued for. In product mode a token is issued only for a ' +
             'registered application, and never without an audience.'
      };
    }
    if (IssuerNames.registeredApplication(
      this.appliesToApplication(wanted))) {
      log.debug("Leaving WsTrust.unregisteredApplication(). Registered.");
      return null;
    }
    // THE IdP ITSELF (#519): a token addressed to this service, which a
    // requester then presents back to it as its credential. Not an
    // application, and not unregistered: it is this realm's own name.
    if (this.isIdpAudience(wanted, base, req)) {
      log.debug("Leaving WsTrust.unregisteredApplication(). This IdP.");
      return null;
    }
    log.debug("Leaving WsTrust.unregisteredApplication(). Not registered.");
    return {
      errorCode: 'STS-WSTRUST-0030', trustFault: 'InvalidScope',
      why: 'The AppliesTo "' + wanted + '" is not a registered application ' +
           'in this realm. In product mode a token is issued only for an ' +
           'application registered ahead of time (the console, ' +
           '/admin-api, RFC 7591 or an LDAP add under ou=applications); ' +
           'one that was only seen is not registered.'
    };
  }

  // WHAT THE ISSUED TOKEN SAYS ABOUT WHO ACTED, for the act's note (#478).
  // It said, until #478, that nothing in an ActAs token carried the
  // composite fact, "a gap in the mock" — true until #186 and wrong since:
  // an ActAs assertion names every party that acted in its SAML V2.0
  // Condition for Delegation Restriction, and since #476 a JWT names them in
  // RFC 8693's nested `act`. The note now says what the token issued
  // carries, in the token's own vocabulary.
  private actNote(via, tokenType) {
    const { log } = this.deps;
    log.debug("Entering WsTrust.actNote(). " + via);
    const jwt = tokenType === JWT_TOKEN_TYPE;
    let out;
    if (krb5Tokens.isType(tokenType)) {
      out = (via === 'ActAs'
        ? 'ActAs is COMPOSITE (WS-Trust 1.4 section 9.3): the far end can ' +
          'see that a middle tier is acting, and the token issued says so. ' +
          'The Kerberos ticket names every party that acted in its PAC\'s ' +
          'S4U_DELEGATION_INFO, least to most recent, this requester last, ' +
          'as an S4U2Proxy ticket does.'
        : 'OnBehalfOf is IMPERSONATION (WS-Trust 1.3 section 9.2): the ' +
          'Kerberos ticket names the subject and adds nobody for this ' +
          'requester. A chain the presented token already carried is kept ' +
          'in S4U_DELEGATION_INFO.');
      log.debug("Leaving WsTrust.actNote(). Kerberos.");
      return out;
    }
    if (tokenType === SAML11_TOKEN_TYPE) {
      // #522: SAML 1.1 names who acted in an attribute — see
      // buildSaml11Token().
      out = (via === 'ActAs'
        ? 'ActAs is COMPOSITE (WS-Trust 1.4 section 9.3): the far end can ' +
          'see that a middle tier is acting, and the token issued says so. ' +
          'SAML 1.1 has no Delegation Restriction, so the assertion names ' +
          'every party that acted, least to most recent, in its "delegates" ' +
          'attribute (namespace ' + DELEGATES_NAMESPACE + '), this requester ' +
          'last.'
        : 'OnBehalfOf is IMPERSONATION (WS-Trust 1.3 section 9.2): the SAML ' +
          '1.1 assertion names the subject and adds nobody for this ' +
          'requester, so the relying party sees an ordinary sign-in.');
      log.debug("Leaving WsTrust.actNote(). SAML 1.1.");
      return out;
    }
    if (via === 'ActAs') {
      out = 'ActAs is COMPOSITE (WS-Trust 1.4 section 9.3): the far end ' +
        'can see that a middle tier is acting, and the token issued says ' +
        'so. ' + (jwt
        ? 'The JWT names every party that acted in RFC 8693 section 4.1\'s ' +
          'nested `act` claim, this requester outermost.'
        : 'The assertion names every party that acted in its SAML V2.0 ' +
          'Condition for Delegation Restriction, one <del:Delegate> each, ' +
          'least to most recent, this requester last.');
    } else {
      out = 'OnBehalfOf is IMPERSONATION (WS-Trust 1.3 section 9.2): the ' +
        (jwt ? 'JWT' : 'assertion') + ' names the subject and adds ' +
        'nobody for this requester, so the relying party sees an ordinary ' +
        'sign-in. A chain the presented token already carried is kept as it ' +
        'was (' + (jwt ? 'its `act`' : 'its Delegation Restriction') + ').';
    }
    log.debug("Leaving WsTrust.actNote().");
    return out;
  }

  // WHAT WAS CHECKED OF THE TOKEN A DELEGATION CONSUMED, for the act's row
  // (#479). It said "Its signature and Conditions are not checked" in every
  // mode, which is development's sentence: product verifies an assertion
  // inside OnBehalfOf / ActAs against this realm's own certificate and its
  // Conditions (`checkedAssertion()`), and a JWT against this realm's key,
  // its issuer and its `exp` (#477), and refuses one that fails. The note
  // now follows the mode and the kind of token. The identifier is read in
  // either, so the lineage can be followed back through it.
  private consumedNote(via, tokenKind) {
    const { mode, log } = this.deps;
    log.debug("Entering WsTrust.consumedNote(). " + tokenKind);
    const jwt = tokenKind === 'JWT';
    const lead = 'the token inside <wst:' + via + '>, which is what this ' +
      'request is delegating WITH';
    const lineage = '; its identifier is read so that the lineage of what ' +
      'came out can be followed back through it';
    let out;
    if (tokenKind === 'kerberos') {
      // #658: the acceptor checks a Kerberos ticket in every mode.
      out = lead + ': a Kerberos ticket for this service\'s own SPN, ' +
        'ACCEPTED by its Kerberos acceptor under its own key in every ' +
        'mode, and obtained by Kerberos delegation (S4U2Proxy, or a ' +
        'forwarded TGT)' + lineage;
      log.debug("Leaving WsTrust.consumedNote(). Kerberos.");
      return out;
    }
    if (!mode.verifiesCredentials()) {
      out = lead + '. In development mode it is NOT verified: its ' +
        'signature and ' + (jwt ? 'expiry' : 'Conditions') + ' are not ' +
        'checked' + lineage;
    } else if (jwt) {
      out = lead + ': a JWT, VERIFIED with this realm\'s own key, its ' +
        'issuer this security token service\'s and its exp not passed' +
        lineage;
    } else {
      out = lead + ': a SAML assertion, VERIFIED against this realm\'s ' +
        'own signing certificate, inside its Conditions' + lineage;
    }
    log.debug("Leaving WsTrust.consumedNote().");
    return out;
  }

  // The application a party authenticated as, by the name it presented:
  // the one that answers for it as a client_id, else the entry of that
  // identifier. Null for a person, or a name nothing registers.
  private applicationOf(name) {
    const { applications, log } = this.deps;
    log.debug("Entering WsTrust.applicationOf().");
    const wanted = String(name || '').trim();
    const found = wanted
      ? (applications.forClientId(wanted) || applications.get(wanted) || null)
      : null;
    log.debug("Leaving WsTrust.applicationOf(). " +
              (found ? found.identifier : 'None.'));
    return found;
  }

  // RFC 9068's `client_id` for a token the requester `name` asked for: the
  // client_id its application registers, else the application's
  // identifier (`delegationPolicy.mayActClaimFor()`'s rule). '' when the
  // requester is no application — see buildJwt(), the first exception.
  private clientIdOf(name) {
    const { log } = this.deps;
    log.debug("Entering WsTrust.clientIdOf().");
    const app: any = this.applicationOf(name);
    if (!app) {
      log.debug("Leaving WsTrust.clientIdOf(). Not an application.");
      return '';
    }
    const registered = app.fields && app.fields.oauthClientId;
    const first = Array.isArray(registered) ? registered[0] : registered;
    log.debug("Leaving WsTrust.clientIdOf().");
    return String(first || app.identifier);
  }

  // The `sub` of one `act` entry (#476): an application by its client
  // subject in the mode (#471's one form), a person by their subject, and
  // anything else as it was named.
  private actorSubjectOf(name, namespaced) {
    const { subjectForName, log } = this.deps;
    log.debug("Entering WsTrust.actorSubjectOf().");
    const clientId = this.clientIdOf(name);
    if (clientId) {
      log.debug("Leaving WsTrust.actorSubjectOf(). A client.");
      return namespaced ? 'urn:sts:client:' + clientId : clientId;
    }
    const person = subjectForName(name);
    log.debug("Leaving WsTrust.actorSubjectOf(). " +
              (person ? "A person." : "As named."));
    return person || String(name);
  }

  // The requester as `delegationPolicy.mayActNames()` compares it with a
  // delegated JWT's `may_act` (#747): the identity the token exchange builds
  // for its actor. A client by its subject in the mode (#471), its client_id
  // and `urn:sts:client:` form as aliases; a person by their subject. `iss`
  // is the issuer of the requester's own JWT, '' where it authenticated
  // with anything else — the exchange's client with no actor_token.
  private mayActActor(requester, issuer) {
    const { log } = this.deps;
    log.debug("Entering WsTrust.mayActActor().");
    const clientId = this.clientIdOf(requester);
    const sub = this.actorSubjectOf(requester,
                                    this.clientSubjectsNamespaced());
    const aliases = clientId
      ? [clientId, 'urn:sts:client:' + clientId]
        .filter(function (one) { return one !== sub; })
      : [] as string[];
    log.debug("Leaving WsTrust.mayActActor().");
    return { sub: sub, iss: String(issuer || ''), aliases: aliases };
  }

  // Whether a client's subject is `urn:sts:client:<id>` here: RFC 9700 mode
  // (`oauth2_bcp.enabled()`, which product implies), the predicate the
  // token endpoint asks for the same question (#471). Asked of the module
  // LAZILY, `common/consent.ts`'s arrangement: it is loaded with the
  // authorization server, and a require at load would pull the OAuth
  // modules in ahead of this one.
  private clientSubjectsNamespaced(): boolean {
    const { log } = this.deps;
    log.debug("Entering WsTrust.clientSubjectsNamespaced().");
    let on = false;
    try {
      on = !!require('../oauth-oidc/oauth2_bcp').enabled();
    } catch (e) {
      // A process without the authorization server (a unit test of this
      // module alone) has no RFC 9700 mode to be in.
      log.debug("Caught in WsTrust.clientSubjectsNamespaced(): " +
                ((e && e.message) || e));
      on = false;
    }
    log.debug("Leaving WsTrust.clientSubjectsNamespaced(). " + on);
    return on;
  }

  // Build the token element (what goes inside wst:RequestedSecurityToken).
  // `authnContextClassRef` is how the REQUESTER authenticated — see
  // authnContextOf() — and is written into a SAML assertion's AuthnStatement.
  // It is optional so an existing caller of this export gets `unspecified`,
  // which is the builder's default and overstates nothing.
  /**
   * Builds the token that goes inside `wst:RequestedSecurityToken`: a signed
   * SAML 2.0 assertion, or a JWT in a BinarySecurityToken when the token type
   * asks for one.
   *
   * @param tokenType - the requested token type
   * @param subject - the subject
   * @param audience - the audience
   * @param lifetimeMin - the lifetime in minutes
   * @param authnContextClassRef - how the requester authenticated; unspecified
   * when absent
   * @param delegates - #186: the parties that acted for the subject, least
   * to most recent; none when absent
   * @param requester - #476: the name the requester authenticated as, whose
   * application is a JWT's `client_id`; none when absent
   * @param application - #483: the application the token is for, whose
   * claim settings govern; the AppliesTo's when absent
   * @param jwtIssuer - #480, #523: the realm's one issuer at the request's
   * base — a JWT's `iss` and a SAML assertion's Issuer; the ambient
   * request's or the process's base when absent
   * @param amr - #1046: the RFC 8176 methods of the requester's own
   * authentication, for a JWT about the requester; none when absent
   * @param confirmation - #3028: the agent projection's intersection,
   * for a JWT; absent when today's token is kept
   * @param unverified - true where no verified token or credential names the
   * subject, which the token then says
   * @returns the token's XML, its reference, its token type and its id
   */
  buildToken(tokenType, subject, audience, lifetimeMin,
                      authnContextClassRef, delegates?, requester?,
                      application?, jwtIssuer?, amr?: string[],
                      confirmation?: AgentConfirmation | null,
                      unverified?: boolean) {
    const { buildSamlAssertion, log } = this.deps;
    log.debug("Entering WsTrust.buildToken(). tokenType=" + tokenType + ", " +
        "subject=" +
              subject);
    if (tokenType === JWT_TOKEN_TYPE) {
      const forApp = application || this.appliesToApplication(audience);
      const built = this.buildJwt(subject, audience, lifetimeMin,
                                  delegates, requester, forApp, jwtIssuer,
                                  amr, confirmation, unverified);
      log.debug("Leaving WsTrust.buildToken(). Issued a JWT.");
      return this.jwtTokenFrom(built);
    }
    if (tokenType === SAML11_TOKEN_TYPE) {
      const parties = this.samlDelegates(subject, delegates, requester,
        jwtIssuer, confirmation);
      const built11 = this.buildSaml11Token(subject, audience, lifetimeMin,
                                            authnContextClassRef, application,
                                            parties, jwtIssuer, unverified);
      log.debug("Leaving WsTrust.buildToken(). Issued a SAML 1.1 assertion.");
      return built11;
    }
    // The options, and why, are saml2TokenOptions()'s.
    const parties = this.samlDelegates(subject, delegates, requester,
      jwtIssuer, confirmation);
    const assertion = buildSamlAssertion(subject, audience, lifetimeMin,
      this.saml2TokenOptions(audience, authnContextClassRef, parties,
                             application, jwtIssuer, unverified));
    log.debug("Leaving WsTrust.buildToken(). Issued a SAML 2.0 assertion.");
    return this.saml2TokenFrom(assertion);
  }

  /**
   * `buildToken()`, with a realm key in the HSM signing off the event loop
   * (#1955 P8 follow-up): the same token, built by the builders' async
   * twins. `handleRst()` takes this road only where the realm's keys are in
   * the HSM (`helpers.keysInHsm()`), so a software realm's RSTR is built as
   * it always was.
   *
   * @param tokenType - as `buildToken()`'s
   * @param subject - as `buildToken()`'s
   * @param audience - as `buildToken()`'s
   * @param lifetimeMin - as `buildToken()`'s
   * @param authnContextClassRef - as `buildToken()`'s
   * @param delegates - as `buildToken()`'s
   * @param requester - as `buildToken()`'s
   * @param application - as `buildToken()`'s
   * @param jwtIssuer - as `buildToken()`'s
   * @param amr - as `buildToken()`'s
   * @param confirmation - as `buildToken()`'s
   * @param unverified - as `buildToken()`'s
   * @returns a promise of what `buildToken()` answers
   */
  async buildTokenAsync(tokenType, subject, audience, lifetimeMin,
                        authnContextClassRef, delegates?, requester?,
                        application?, jwtIssuer?, amr?: string[],
                        confirmation?: AgentConfirmation | null,
                        unverified?: boolean) {
    const { buildSamlAssertionAsync, log } = this.deps;
    log.debug("Entering WsTrust.buildTokenAsync(). tokenType=" + tokenType);
    if (tokenType === JWT_TOKEN_TYPE) {
      const forApp = application || this.appliesToApplication(audience);
      const built = await this.buildJwtAsync(subject, audience, lifetimeMin,
                                             delegates, requester, forApp,
                                             jwtIssuer, amr, confirmation,
                                             unverified);
      log.debug("Leaving WsTrust.buildTokenAsync(). Issued a JWT.");
      return this.jwtTokenFrom(built);
    }
    if (tokenType === SAML11_TOKEN_TYPE) {
      const parties = this.samlDelegates(subject, delegates, requester,
        jwtIssuer, confirmation);
      const assertion11 = await this.deps.buildSaml11AssertionAsync(
        this.saml11TokenOptions(subject, audience, lifetimeMin,
                                authnContextClassRef, application, parties,
                                jwtIssuer, unverified));
      log.debug("Leaving WsTrust.buildTokenAsync(). Issued a SAML 1.1 " +
                "assertion.");
      return this.saml11TokenFrom(assertion11);
    }
    const parties = this.samlDelegates(subject, delegates, requester,
      jwtIssuer, confirmation);
    const assertion = await buildSamlAssertionAsync(subject, audience,
      lifetimeMin, this.saml2TokenOptions(audience, authnContextClassRef,
                                          parties, application, jwtIssuer,
                                          unverified));
    log.debug("Leaving WsTrust.buildTokenAsync(). Issued a SAML 2.0 " +
              "assertion.");
    return this.saml2TokenFrom(assertion);
  }

  // The gateways the register recorded as standing in on the lineage of a
  // token this realm issued (rcbj, 2026-12-29), by its jti, of those in the
  // relationship's lineage. None where the token is not in the register or
  // the register cannot be read: the chain is not authority, so that
  // refuses nothing, and a presented `act` is never read in its place.
  private recordedStandIns(jti: string, relationshipId: string):
      { sub: string, relationshipId: string }[] {
    const { log } = this.deps;
    log.debug("Entering WsTrust.recordedStandIns().");
    let out: { sub: string, relationshipId: string }[] = [];
    try {
      const held = jti ? stats.restsOnOrThrow(jti) : null;
      out = held ? require('../oauth-oidc/agent_act_chain')
        .standInsFor(relationshipId, held.standIns) : [];
    } catch (e) {
      log.debug("Caught in WsTrust.recordedStandIns(): " +
        ((e && (e as Error).message) || e));
      out = [];
    }
    log.debug("Leaving WsTrust.recordedStandIns(). " + out.length);
    return out;
  }

  // The delegates a SAML assertion names (#3028). SAML lists parties
  // least to most recent, the reverse of the JWT `act` nest. The
  // RST's delegates are nested the way `jwtDraft()` nests them and
  // handed to `issuedAct` as the existing act. The walk runs only
  // inside `issuedAct`, and only when that subject is an agent. The
  // same object back is this array, the same reference: a person, a
  // client id, a `urn:sts:client:`, a username, an empty subject,
  // and a null walk. A different object is the stored chain,
  // flattened innermost first into `{ nameId: sub }` entries, with
  // no `iss`. The builders keep their own naming; nothing here is
  // rewritten to `urn:sts:client:`. An empty flatten, and a throw,
  // keep this array. The chain is not authority, so a missing chain
  // does not refuse the token. The require stays at this call.
  // `jwtDraft()` is not asked again.
  private samlDelegates(subject, delegates, requester, jwtIssuer,
                        confirmation) {
    const { log } = this.deps;
    log.debug("Entering WsTrust.samlDelegates().");
    const issuedSub = String(subject || '');
    let chosen = delegates;
    if (issuedSub) {
      const issuer = String(jwtIssuer || this.oauthIssuer(''));
      const clientId = this.clientIdOf(requester);
      const act = this.rstAct(delegates, issuer);
      try {
        const agentActChain = require('../oauth-oidc/agent_act_chain');
        const relationshipId = this.agentClaimText(
          confirmation && confirmation.relationshipId);
        let tokenAct = relationshipId
          ? agentActChain.onRelationship(act, issuedSub, issuer,
              String(clientId || ''), relationshipId,
              (confirmation && confirmation.standIns) || [])
          : agentActChain.issuedAct(act, issuedSub, issuer,
              String(clientId || ''));
        // What came before the first agent, as `jwtDraft()` nests it.
        if (relationshipId && confirmation && confirmation.priorFrom &&
            agentActChain.forPerson(issuedSub)) {
          tokenAct = agentActChain.withPriorParties(tokenAct,
            agentActChain.priorParties(confirmation.priorFrom, true,
              this.clientSubjectsNamespaced(), issuer));
        }
        if (tokenAct !== act) {
          const flat = this.flattenIssuedAct(tokenAct);
          if (flat.length) {
            chosen = flat;
          }
        }
      } catch (e) {
        // The chain could not be asked. The RST delegates stay,
        // which is what a token about a person already carries.
        // Issuance is not refused: the chain is not authority.
        const err = e as { message?: string };
        log.debug("Caught in WsTrust.samlDelegates(): " +
          ((err && err.message) || e));
        chosen = delegates;
      }
    }
    log.debug("Leaving WsTrust.samlDelegates().");
    return chosen;
  }

  // The RST delegates nested as `jwtDraft()` nests them: each entry
  // `{ sub, iss }`, the most recent outside. `sub` is
  // `actorSubjectOf`, the name a JWT `act` would carry. SAML does
  // not write this object. It is the existing act `issuedAct` keeps
  // or replaces. An empty list is null, which is what no delegates
  // are there too.
  private rstAct(delegates, issuer) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering WsTrust.rstAct().");
    const namespaced = this.clientSubjectsNamespaced();
    let act = null;
    (delegates || []).forEach(function (one) {
      const next: any = { sub: self.actorSubjectOf(String(one.nameId),
                                                   namespaced) };
      if (issuer) {
        next.iss = String(issuer);
      }
      if (act) {
        next.act = act;
      }
      act = next;
    });
    log.debug("Leaving WsTrust.rstAct().");
    return act;
  }

  // The stored `act`, innermost first, as SAML names parties: least
  // to most recent. The outside entry was recorded first, so the
  // walk collects it first and the result is reversed. Each entry is
  // `{ nameId: sub }`. `iss` is not copied, and the subject of the
  // token is not an entry. A cycle stops the walk. Anything that is
  // not that chain contributes no name.
  private flattenIssuedAct(node) {
    const { log } = this.deps;
    log.debug("Entering WsTrust.flattenIssuedAct().");
    const chain = [];
    const seen = new Set();
    let cursor = node;
    while (cursor && typeof cursor === 'object' && !seen.has(cursor)) {
      seen.add(cursor);
      chain.push(cursor);
      cursor = cursor.act;
    }
    const out = [];
    for (let i = chain.length - 1; i >= 0; i--) {
      const sub = chain[i].sub;
      if (typeof sub === 'string' && sub) {
        out.push({ nameId: sub });
      }
    }
    log.debug("Leaving WsTrust.flattenIssuedAct(). " + out.length);
    return out;
  }

  // A JWT's token element, around the signed JWT.
  private jwtTokenFrom(built) {
    const { log } = this.deps;
    log.debug("Entering WsTrust.jwtTokenFrom().");
    log.debug("Leaving WsTrust.jwtTokenFrom().");
    return { xml: '<wsse:BinarySecurityToken xmlns:wsse="' +
      WSSE_NS + '"' + WsModel.attributes('wsse.BinarySecurityToken', {
        valueType: WsModel.term('wsse.valueType', 'jwt') }) + '>' +
      built.token + '</wsse:BinarySecurityToken>',
      ref: '', tokenType: JWT_TOKEN_TYPE, id: built.jti };
  }

  // What the SAML 2.0 builder is asked for a WS-Trust token.
  private saml2TokenOptions(audience, authnContextClassRef, delegates,
                            application, jwtIssuer, unverified?: boolean) {
    const { authnContext, log } = this.deps;
    log.debug("Entering WsTrust.saml2TokenOptions().");
    // #186: an ActAs token NAMES the parties that acted — the SAML V2.0
    // Condition for Delegation Restriction, least to most recent.
    // #483: the AppliesTo's application, so its own claim settings (the
    // groups claim's, its custom attributes) govern the assertion as a
    // service provider's govern a SAML SSO one.
    const samlApp = application || this.appliesToApplication(audience);
    log.debug("Leaving WsTrust.saml2TokenOptions().");
    // #523: the Issuer is the realm's one name, its OAuth issuer — the `iss`
    // a JWT from this same request carries, and the entityID SAML SSO and
    // WS-Federation publish (`common/issuer_names.ts`). Not the AppliesTo's:
    // the Issuer names who issued, and the delegates who asked.
    return { authnContextClassRef: authnContextClassRef ||
                                   authnContext.AC_UNSPECIFIED,
             delegates: delegates || [],
             application: samlApp,
             unverifiedSubject: !!unverified,
             issuer: String(jwtIssuer || this.oauthIssuer('')) };
  }

  // A SAML 2.0 assertion's token element and its reference.
  private saml2TokenFrom(assertion) {
    const { log } = this.deps;
    log.debug("Entering WsTrust.saml2TokenFrom().");
    const idm = assertion.match(/\bID="([^"]+)"/);
    const id = idm ? idm[1] : '';
    const ref = this.requestedReference('attached', this.tokenReference(
      WsModel.term('wsse.valueType', 'samlId'), '', id));
    log.debug("Leaving WsTrust.saml2TokenFrom(). ID " + id + ".");
    // `id` is carried out because /admin/delegation quotes the identifier of
    // what a delegated request PRODUCED: the AssertionID for this branch and,
    // since 2026-09-12, the `jti` for the JWT branch above, which had no
    // identifier at all until then. The JWT is still not in the tokens register
    // — what puts a token there is helpers.signJwt(), and this one is signed
    // through signJwtAs() for its configurable algorithm.
    return { xml: assertion, ref: ref, tokenType: SAML2_TOKEN_TYPE, id: id };
  }

  // ---------------------------------------------------------------------------
  // A SAML 1.1 ASSERTION (#487), built by `saml/saml11.ts`'s builder — the
  // one SAML 1.1 SSO and WS-Federation use — so the application's SAML 1.1
  // settings govern it as they govern those: its groups and roles claims,
  // `saml11CustomAttributes` and directory-sourced attributes, through the
  // `application` member #483 added (`stats.samlAttributes('saml11', …)`).
  // The subject, the AudienceRestrictionCondition for the AppliesTo, and an
  // AuthenticationStatement whose method is the SAML 1.1 reading of how the
  // requester authenticated (`authnContextOf()`'s class, mapped).
  //
  // **THE DELEGATES ARE AN ATTRIBUTE (#522, rcbj 2026-10-08).** SAML 1.1 has
  // no Delegation Restriction: the SAML V2.0 Condition for Delegation
  // Restriction (sstc-saml-delegation-cs-01) is a SAML 2.0 condition type,
  // derived from SAML 2.0's ConditionAbstractType, and does not validate in
  // a SAML 1.1 <saml:Conditions>. A condition of this service's own was the
  // other way, and was not chosen: a SAML 1.1 relying party that does not
  // understand a condition treats the assertion as Indeterminate. So the
  // parties that acted — the same ones, in the same order (least to most
  // recent), as the SAML 2.0 Delegation Restriction and the JWT's `act` for
  // the same request — are a SAML 1.1 Attribute, AttributeName `delegates`
  // in the `urn:iya:sts:delegation` namespace, one AttributeValue each: signed
  // with the assertion, information for the relying party and not a
  // condition, ignored by one that does not know it. An assertion with no
  // delegates (an OnBehalfOf of a token that named none, a token about the
  // requester itself) carries no such attribute. delegatedDelegates() reads
  // it back, so a chain of SAML 1.1 tokens keeps it.
  // ---------------------------------------------------------------------------
  private buildSaml11Token(subject, audience, lifetimeMin,
                           authnContextClassRef, application, delegates?,
                           issuer?, unverified?: boolean) {
    const { buildSaml11Assertion, log } = this.deps;
    log.debug("Entering WsTrust.buildSaml11Token().");
    const assertion = buildSaml11Assertion(this.saml11TokenOptions(subject,
      audience, lifetimeMin, authnContextClassRef, application, delegates,
      issuer, unverified));
    log.debug("Leaving WsTrust.buildSaml11Token().");
    return this.saml11TokenFrom(assertion);
  }

  // What the SAML 1.1 builder is asked for a WS-Trust token.
  private saml11TokenOptions(subject, audience, lifetimeMin,
                             authnContextClassRef, application, delegates?,
                             issuer?, unverified?: boolean) {
    const { authnContext, log } = this.deps;
    log.debug("Entering WsTrust.saml11TokenOptions().");
    const samlApp = application || this.appliesToApplication(audience);
    // #1046: a TLS client certificate is SAML 1.1 section 7.1's
    // `urn:ietf:rfc:2246`, "SSL/TLS Certificate Based Client
    // Authentication".
    // #521: a message signature is SAML 1.1's X509-PKI, the method the
    // SAML 2.0 X509 class maps to here (`saml/authn_context.ts`).
    const method = authnContextClassRef === authnContext.AC_PASSWORD_PROTECTED
      ? authnContext.AM_PASSWORD
      : (authnContextClassRef === authnContext.AC_TLS_CLIENT
        ? authnContext.AM_TLS_CLIENT
        : (authnContextClassRef === authnContext.AC_X509
          ? authnContext.AM_X509 : authnContext.AM_UNSPECIFIED));
    log.debug("Leaving WsTrust.saml11TokenOptions().");
    return {
      subject: subject, audience: audience, lifetimeMin: lifetimeMin,
      authnMethod: method, application: samlApp,
      attributes: ((delegates || []).length
        ? [{ name: DELEGATES_ATTRIBUTE, namespace: DELEGATES_NAMESPACE,
             values: delegates.map(function (one) {
               return String(one.nameId);
             }) }]
        : []).concat(unverified
        ? [{ name: AssertionSubject.UNVERIFIED, values: ['true'],
             namespace: AssertionSubject.UNVERIFIED_NAMESPACE }] : []),
      // #523: the same Issuer a SAML 2.0 WS-Trust assertion carries, the
      // realm's one name.
      issuer: String(issuer || this.oauthIssuer('')) };
  }

  // A SAML 1.1 assertion's token element and its reference.
  private saml11TokenFrom(assertion) {
    const { log } = this.deps;
    log.debug("Entering WsTrust.saml11TokenFrom().");
    const idm = assertion.match(/\bAssertionID="([^"]+)"/);
    const id = idm ? idm[1] : '';
    const ref = this.requestedReference('attached', this.tokenReference(
      SAML11_ASSERTION_ID_REF, '', id));
    log.debug("Leaving WsTrust.saml11TokenFrom(). AssertionID " + id + ".");
    return { xml: assertion, ref: ref, tokenType: SAML11_TOKEN_TYPE, id: id };
  }

  // A reference to the issued token from outside it (WSS 1.0 section 7):
  // a SecurityTokenReference holding one KeyIdentifier.
  private tokenReference(valueType: string, encodingType: string,
                         keyIdentifier: string): string {
    const { log, xmlEscape } = this.deps;
    log.debug("Entering WsTrust.tokenReference().");
    const out = '<wsse:SecurityTokenReference xmlns:wsse="' + WSSE_NS +
      '">' + WsModel.children('wsse.SecurityTokenReference', {
        keyIdentifier: '<wsse:KeyIdentifier' +
          WsModel.attributes('wsse.KeyIdentifier', {
            valueType: valueType, encodingType: encodingType }) + '>' +
          xmlEscape(keyIdentifier) + '</wsse:KeyIdentifier>' }) +
      '</wsse:SecurityTokenReference>';
    log.debug("Leaving WsTrust.tokenReference().");
    return out;
  }

  // The RSTR's RequestedAttachedReference or RequestedUnattachedReference
  // around a SecurityTokenReference.
  private requestedReference(which: string, reference: string): string {
    const { log } = this.deps;
    log.debug("Entering WsTrust.requestedReference(). " + which);
    const id = which === 'attached' ? 'wst.RequestedAttachedReference'
                                    : 'wst.RequestedUnattachedReference';
    const element = WsModel.message(id).element;
    log.debug("Leaving WsTrust.requestedReference().");
    return '<wst:' + element + '>' + WsModel.children(id, {
      securityTokenReference: reference }) + '</wst:' + element + '>';
  }

  // #487: THE TOKEN TYPE ISSUED FOR THE ONE ASKED FOR: a JWT, SAML 1.1 by
  // either of its names (a term's `aliasOf` asks for the token another term
  // names), and anything else — SAML 2.0, nothing, an unknown URI — SAML
  // 2.0, as it always was. The Kerberos types are asked first, elsewhere.
  private tokenTypeAsked(asked): string {
    const { log } = this.deps;
    log.debug("Entering WsTrust.tokenTypeAsked().");
    const term = WsModel.termsOf('wst.tokenType').find(function (one) {
      return one.value === asked;
    });
    const name = term ? String(term.aliasOf || term.name) : '';
    const out = name === 'jwt' || name === 'saml11'
      ? WsModel.term('wst.tokenType', name) : SAML2_TOKEN_TYPE;
    log.debug("Leaving WsTrust.tokenTypeAsked(). " + out);
    return out;
  }

  // One RSTR in the request's trust namespace, its children in the model's
  // order.
  private response(trustNs: string, parts: Record<string, string>): string {
    const { log } = this.deps;
    log.debug("Entering WsTrust.response().");
    log.debug("Leaving WsTrust.response().");
    return '<wst:RequestSecurityTokenResponse xmlns:wst="' + trustNs + '">' +
      WsModel.children('wst.RequestSecurityTokenResponse', parts) +
      '</wst:RequestSecurityTokenResponse>';
  }

  // The SOAP version's ids in the model: `soap11` or `soap12`.
  private soapIdFor(version): string {
    const { log } = this.deps;
    log.debug("Entering WsTrust.soapIdFor().");
    log.debug("Leaving WsTrust.soapIdFor().");
    return version === '1.1' ? 'soap11' : 'soap12';
  }

  // THE ONE WRITER OF AN ENVELOPE: the model's Header (its wsa:Action) and
  // Body, in the request's SOAP version, held to the model as it goes out.
  private envelope(version, action, bodyInner) {
    const { log } = this.deps;
    log.debug("Entering WsTrust.envelope(). version=" + version +
              ", action=" + action);
    const soapNs = this.soapNsFor(version);
    const soap = this.soapIdFor(version);
    const header = action
      ? '<soap:Header>' + WsModel.children(soap + '.Header', {
        action: '<wsa:Action xmlns:wsa="' + WSA_NS + '">' + action +
          '</wsa:Action>' }) + '</soap:Header>'
      : '';
    const xml = '<?xml version="1.0" encoding="UTF-8"?>' +
      '<soap:Envelope xmlns:soap="' + soapNs + '">' +
      WsModel.children(soap + '.Envelope', {
        header: header,
        body: '<soap:Body>' + bodyInner + '</soap:Body>' }) +
      '</soap:Envelope>';
    log.debug("Leaving WsTrust.envelope().");
    return WsModel.hold(soap + '.Envelope', xml, 'WS-Trust answer');
  }

  // `trustFault` (#108, every refusal since #183): one of WS-Trust 1.4
  // section 11's fault codes, and `trustNs` the trust namespace to qualify it
  // with, which is the request's own. Section 11: "The tables below are
  // defined in terms of SOAP 1.1. For SOAP 1.2, the Fault/Code/Value is
  // env:Sender ... and the Fault/Code/Subcode/Value is the faultcode below."
  // So on 1.1 it REPLACES `soap:Client` as the faultcode, and on 1.2 it is
  // the Subcode under `soap:Sender`. Every refusal here names one at the
  // place it refuses — `ws-trust/CLAUDE.md` has the table, and why each —
  // and a call without one is the generic Client/Sender fault no refusal
  // sends any more.
  /**
   * Builds a SOAP Fault for the request's SOAP version, qualified with a
   * WS-Trust 1.4 section 11 fault code when one is given.
   *
   * @param version - the SOAP version, `1.1` or `1.2`
   * @param reason - the fault's reason
   * @param trustFault - a WS-Trust fault code, such as `RequestFailed`
   * @param trustNs - the trust namespace to qualify it with, the request's own
   * @returns the SOAP envelope
   */
  // error-code: none — the definition of the helper, not a call to it
  soapFault(version, reason, trustFault?, trustNs?) {
    const { log, xmlEscape } = this.deps;
    log.debug("Entering WsTrust.soapFault(). version=" + version + ", " +
        "reason=" + reason);
    // WS-Security's FailedCheck (#1668) is `wsse:`, not section 11's: a
    // decryption, or a map an encrypted request does not match.
    // `wst:FailedCheck` is no code, and asking the model for it threw, so
    // every such refusal became STS-WSTRUST-0015 (#1908's review).
    const security = trustFault === 'FailedCheck';
    const prefix = security ? 'wsse' : 'wst';
    const wstDecl = trustFault
      ? ' xmlns:' + prefix + '="' + xmlEscape(security ? WSSE_NS
          : (trustNs || WST_NS)) + '"' : '';
    // Section 11's code, a term of the model's `wst.fault`.
    const code = trustFault ? prefix + ':' + WsModel.term(security
      ? 'wsse.fault' : 'wst.fault', trustFault) : '';
    const body = version === '1.1'
      ? '<soap:Fault>' + WsModel.children('soap11.Fault', {
        faultcode: '<faultcode' + wstDecl + '>' +
          (code || WsModel.term('soap11.faultCode', 'client')) +
          '</faultcode>',
        faultstring: '<faultstring>' + xmlEscape(reason) +
          '</faultstring>' }) + '</soap:Fault>'
      : this.fault12(WsModel.term('soap12.faultCode', 'sender'),
                     code
                       ? '<soap:Subcode>' + WsModel.children('soap12.Subcode',
                         { value: '<soap:Value' + wstDecl + '>' + code +
                                  '</soap:Value>' }) + '</soap:Subcode>'
                       : '', reason);
    log.debug("Leaving WsTrust.soapFault().");
    return this.envelope(version, '', body);
  }

  // SOAP 1.2's Fault: a Code (its Value, then the Subcode given) and a
  // Reason in English.
  private fault12(value: string, subcode: string, reason: string): string {
    const { log, xmlEscape } = this.deps;
    log.debug("Entering WsTrust.fault12().");
    const out = '<soap:Fault>' + WsModel.children('soap12.Fault', {
      code: '<soap:Code>' + WsModel.children('soap12.Code', {
        value: '<soap:Value>' + value + '</soap:Value>',
        subcode: subcode }) + '</soap:Code>',
      reason: '<soap:Reason>' + WsModel.children('soap12.Reason', {
        text: '<soap:Text' + WsModel.attributes('soap12.Text', {}) + '>' +
          xmlEscape(reason) + '</soap:Text>' }) + '</soap:Reason>' }) +
      '</soap:Fault>';
    log.debug("Leaving WsTrust.fault12().");
    return out;
  }

  // THE ONE FAULT THAT IS NOT A REFUSAL (#183): this service failing, which
  // section 11 has no code for — every one of its codes is a Sender fault,
  // something wrong with the REQUEST. SOAP 1.1 section 4.4.1 calls this
  // `Server` and SOAP 1.2 Part 1 section 5.4.6 `Receiver`, "the message
  // could not be processed for reasons attributable to the processing of the
  // message rather than to the contents of the message itself".
  /**
   * Builds the SOAP Fault for a failure of this service rather than of the
   * request: `soap:Server` on SOAP 1.1, `soap:Receiver` on SOAP 1.2.
   *
   * @param version - the SOAP version, `1.1` or `1.2`
   * @param reason - the fault's reason
   * @returns the SOAP envelope
   */
  // error-code: none — the definition of the helper, not a call to it
  receiverFault(version, reason) {
    const { log, xmlEscape } = this.deps;
    log.debug("Entering WsTrust.receiverFault(). version=" + version);
    const body = version === '1.1'
      ? '<soap:Fault>' + WsModel.children('soap11.Fault', {
        faultcode: '<faultcode>' + WsModel.term('soap11.faultCode', 'server') +
          '</faultcode>',
        faultstring: '<faultstring>' + xmlEscape(reason) +
          '</faultstring>' }) + '</soap:Fault>'
      : this.fault12(WsModel.term('soap12.faultCode', 'receiver'), '',
                     reason);
    log.debug("Leaving WsTrust.receiverFault().");
    return this.envelope(version, '', body);
  }

  // --- request handling ------------------------------------------------------
  private detectSoapVersion(doc, contentType) {
    const { log } = this.deps;
    log.debug("Entering WsTrust.detectSoapVersion().");
    const root = doc && doc.documentElement;
    log.debug("Leaving WsTrust.detectSoapVersion().");
    if (root && root.namespaceURI === SOAP11_NS) {
      log.debug("Leaving WsTrust.detectSoapVersion().");
      return '1.1';
    }
    if (root && root.namespaceURI === SOAP12_NS) {
      log.debug("Leaving WsTrust.detectSoapVersion().");
      return '1.2';
    }
    log.debug("Leaving WsTrust.detectSoapVersion().");
    return /text\/xml/i.test(contentType || '') ? '1.1' : '1.2';
  }

  // The trust namespace an answer is written in: the request element's own
  // where it is a version this service speaks, else 1.3's. The value goes
  // into the answer's markup, so it is one of the model's own and never the
  // request's text (2026-12-22).
  private trustNsFor(element): string {
    const { log } = this.deps;
    log.debug("Entering WsTrust.trustNsFor().");
    const named = String((element && element.namespaceURI) || '');
    const known = WsModel.termsOf('wst.namespace').some(function (one) {
      return one.value === named;
    });
    log.debug("Leaving WsTrust.trustNsFor(). " + known);
    return known ? named : WST_NS;
  }

  // The request's own trust namespace, for a fault raised before
  // handleRst() has read it (#183); 1.3's when there is none.
  private trustNsOf(doc): string {
    const { log, firstByLocal } = this.deps;
    log.debug("Entering WsTrust.trustNsOf().");
    const rst = doc ? firstByLocal(doc, 'RequestSecurityToken') : null;
    log.debug("Leaving WsTrust.trustNsOf().");
    return this.trustNsFor(rst);
  }

  // Is `node` inside one of them?
  private insideAnotherPartysToken(node) {
    const { log } = this.deps;
    log.debug("Entering WsTrust.insideAnotherPartysToken().");
    let current = node && node.parentNode;
    while (current) {
      const name = current.localName || current.nodeName || '';
      if (NOT_A_CREDENTIAL.indexOf(String(name).split(':').pop()) >= 0) {
        log.debug("Leaving WsTrust.insideAnotherPartysToken(). It is inside " +
                  name + ".");
        return true;
      }
      current = current.parentNode;
    }
    log.debug("Leaving WsTrust.insideAnotherPartysToken(). It is not.");
    return false;
  }

  // The first element of that local name under `root` that is the REQUESTER'S
  // own, skipping any that belongs to somebody else.
  //
  // This exists because a WS-Trust request routinely carries several
  // identities: the requester's UsernameToken in the security header, the
  // subject named in `wst:OnBehalfOf` or `wst:ActAs`, and the token being
  // renewed, validated or cancelled in `wst:RenewTarget` /
  // `wst:ValidateTarget`. All of them are `wsse:UsernameToken` or
  // `saml:Assertion` elements, so a plain search over the document answers
  // "which comes first in DOCUMENT ORDER", which is not the question being
  // asked.
  //
  // That is not hypothetical: a Renew whose RenewTarget held the expiring
  // assertion, sent with no security header at all, used to authenticate as
  // that assertion's NameID. It was the TOKEN talking, not the requester.
  private firstOwnedByRequester(root, name) {
    const { log } = this.deps;
    log.debug("Entering WsTrust.firstOwnedByRequester(). name=" + name);
    const found = root.getElementsByTagNameNS('*', name);
    for (let i = 0; found && i < found.length; i++) {
      if (!this.insideAnotherPartysToken(found[i])) {
        log.debug("Leaving WsTrust.firstOwnedByRequester(). Found one at " +
                  "index " + i +
                  ".");
        return found[i];
      }
    }
    log.debug("Leaving WsTrust.firstOwnedByRequester(). There is none.");
    return null;
  }

  // The element a REQUESTER's own credential may be read from: `wsse:Security`
  // when the request has one, and the whole document when it has none. The
  // fallback is deliberately lenient — a UsernameToken put somewhere other than
  // the security header is still read — and it is safe because
  // firstOwnedByRequester() below is what does the looking.
  private credentialScope(doc) {
    const { log, firstByLocal } = this.deps;
    log.debug("Entering WsTrust.credentialScope().");
    const security = firstByLocal(doc, 'Security');
    if (security) {
      log.debug("Leaving WsTrust.credentialScope(). The security header is " +
                "the scope.");
      return security;
    }
    log.debug("Leaving WsTrust.credentialScope(). There is no security " +
              "header, so the whole document is the scope.");
    return doc;
  }

  // ---------------------------------------------------------------------------
  // A SAML ASSERTION SOMEBODY PRESENTED, CHECKED THE WAY PRODUCT MODE CHECKS
  // ONE (2026-09-12).
  //
  // Development reads the NameID off an assertion and believes it — the posture
  // the credential note below has always stated. In product that is a
  // credential anybody can type, so this is the check that replaces believing
  // it, used for the requester's own assertion AND for the token inside an
  // OnBehalfOf/ActAs:
  //
  //   1. THE SIGNATURE, over THIS assertion element and no other, against THIS
  //      REALM'S OWN signing certificate. The element is serialised on its own
  //      first, because the SOAP document can hold several assertions — the
  //      requester's and the delegated one — and a verifier asked about "the
  //      assertion in this document" would be answered about whichever came
  //      first. Exclusive canonicalization is what makes a standalone
  //      serialisation of an embedded element verify, and it is the only one
  //      this service signs with.
  //   2. THE CONDITIONS, NotBefore and NotOnOrAfter, with `oauth2.clockSkewS`
  //      of tolerance — the reading tolerance `federation_sp.ts` applies to an
  //      inbound assertion, for the reason it gives: a deployment decides once
  //      how far out the clocks it reads may be.
  //   3. A SUBJECT. An assertion naming nobody names nobody; development's
  //      `saml-subject` fallback is not a person.
  //
  // WHY THIS REALM'S CERTIFICATE AND NOTHING ELSE: it is the smallest real
  // answer. It is the key this STS already holds and publishes at /sts/cert,
  // and it covers what an assertion is presented here FOR — renewing,
  // validating or exchanging a token this STS issued. Trusting a foreign issuer
  // needs a register of which certificate may assert which subjects, and
  // accepting any certificate in the document's own KeyInfo would be accepting
  // any assertion at all.
  // ---------------------------------------------------------------------------
  /**
   * Checks a SAML assertion presented to this STS, as a credential or inside
   * OnBehalfOf or ActAs: its signature against this realm's own signing
   * certificate, its conditions within `oauth2.clockSkewS`, and a subject.
   *
   * @param assertion - the assertion element
   * @param what - what it was presented as, for the refusal
   * @returns `{ ok, subject }`, or `{ ok: false, errorCode, … }` — with
   * `trustFault: 'ExpiredData'` on an expired one, the one refusal here whose
   * section 11 code does not depend on the seat it was presented in
   */
  checkedAssertion(assertion, what) {
    const { config, log, firstByLocal } = this.deps;
    log.debug("Entering WsTrust.checkedAssertion(). what=" + what);
    const nameId = firstByLocal(assertion, 'NameID') ||
                   firstByLocal(assertion, 'NameIdentifier');
    const named = nameId ? (nameId.textContent || '').trim() : '';
    const xml = new XMLSerializer().serializeToString(assertion);
    // Any generation of this realm's XML key (#42): helpers.verifyOwnXml().
    const signature = helpers.verifyOwnXml(xml, { element: 'Assertion' });
    if (!signature.ok) {
      log.debug("Leaving WsTrust.checkedAssertion(). The signature did not " +
                "verify.");
      return { ok: false, errorCode: 'STS-WSTRUST-0004',
               reason: 'The ' + what + ' is a SAML assertion whose signature ' +
                       'does not verify against this security token ' +
                       'service\'s ' +
                       'own certificate (' +
                       (signature.why || 'unsigned') + '). In product mode ' +
                       'an assertion is accepted only if this STS issued it.' };
    }
    const conditions = firstByLocal(assertion, 'Conditions');
    const skewMs =
      Math.max(0, Number(config.value('oauth2.clockSkewS'))) * 1000;
    const now = Date.now();
    const notBefore = conditions ?
                      Date.parse(conditions.getAttribute('NotBefore') || '') :
                      NaN;
    const notOnOrAfter = conditions ?
                         Date.parse(conditions.getAttribute('NotOnOrAfter') ||
                                    '') : NaN;
    if (!isNaN(notBefore) && notBefore - skewMs > now) {
      log.debug("Leaving WsTrust.checkedAssertion(). Not yet valid.");
      return { ok: false, errorCode: 'STS-WSTRUST-0005',
               reason: 'The ' + what + ' is not valid until ' +
                 conditions.getAttribute('NotBefore') + '.' };
    }
    if (!isNaN(notOnOrAfter) && notOnOrAfter + skewMs <= now) {
      log.debug("Leaving WsTrust.checkedAssertion(). Expired.");
      return { ok: false, errorCode: 'STS-WSTRUST-0006',
               trustFault: 'ExpiredData',
               reason: 'The ' + what + ' expired at ' +
                 conditions.getAttribute('NotOnOrAfter') + '.' };
    }
    if (!named) {
      log.debug("Leaving WsTrust.checkedAssertion(). It names nobody.");
      return { ok: false, errorCode: 'STS-WSTRUST-0007',
               reason: 'The ' + what + ' carries no NameID, so it names ' +
                                  'nobody. Product mode does not invent a ' +
                                  'subject for it.' };
    }
    log.debug("Leaving WsTrust.checkedAssertion(). Verified, for " + named +
              ".");
    return { ok: true, subject: named };
  }

  // The requester's own credential, read from that scope. It returns null when
  // nothing was presented, which is a different answer from a credential that
  // was presented and refused.
  //
  // EVERY REFUSAL HERE IS `wst:FailedAuthentication` (#183) — section 11's
  // "Authentication failed", which is what each of them is: the requester's
  // credential was incomplete, wrong, or an assertion that did not verify —
  // except an EXPIRED assertion, which is `wst:ExpiredData`, "The request
  // data is out-of-date", the more exact of the two. The same fault for a
  // wrong password and an unknown user is the enumeration rule below.
  //
  // THE CONNECTION'S TLS CLIENT CERTIFICATE IS THE FOURTH CREDENTIAL (#1046),
  // and the LAST asked: a UsernameToken, an assertion or a JWT in the
  // message names the requester explicitly, and the main port asks every
  // connection for a certificate without requiring one, so a client that
  // happens to hold one is still the party its message says it is. See
  // connectionCertificate().
  private requesterCredential(doc, jwtIssuer?, base?, connection?): any {
    const { log } = this.deps;
    log.debug("Entering WsTrust.requesterCredential().");
    // #521: a WS-Security signature over the request is asked FIRST — it is
    // the one credential that covers the request itself — and a message
    // credential beside it must name the same entry (requesterSigned()).
    const signed = this.messageSignature(doc, connection);
    // The one place besides handleRst() where a signature's refusal is
    // final (#2594): handleRst() answers a refused reading before it gets
    // here, so this notes only one found once the request was opened.
    this.noteSignatureRefusal(signed);
    const message = this.messageCredential(doc, jwtIssuer, base,
                                           connection);
    if (signed) {
      log.debug("Leaving WsTrust.requesterCredential(). A signed request.");
      return this.requesterSigned(signed, message);
    }
    if (message) {
      log.debug("Leaving WsTrust.requesterCredential(). A message " +
                "credential" + (message.ok ? ", for " + message.subject : '') +
                ".");
      return message;
    }
    const certificate = this.connectionCertificate(connection);
    if (certificate) {
      log.debug("Leaving WsTrust.requesterCredential(). The connection's " +
                "client certificate" +
                (certificate.ok ? ", for " + certificate.subject : '') + ".");
      return certificate;
    }
    log.debug("Leaving WsTrust.requesterCredential(). Nothing was presented.");
    return null;
  }

  // The requester's credential IN THE MESSAGE — a UsernameToken, an
  // assertion or a JWT in `wsse:Security` — or null; requesterCredential()
  // above decides what it means beside a signature or a certificate.
  private messageCredential(doc, jwtIssuer?, base?, connection?): any {
    const { credentials, mode, log, firstByLocal, textByLocal } = this.deps;
    log.debug("Entering WsTrust.messageCredential().");
    const scope = this.credentialScope(doc);
    const ut = this.firstOwnedByRequester(scope, 'UsernameToken');
    if (ut) {
      let user = textByLocal(ut, 'Username');
      // VERBATIM (#1466, ASVS 5.0.0 6.2.8): `textByLocal()` trims, and a
      // password is what the person typed, spaces included.
      const passwordElement = helpers.firstByLocal(ut, 'Password');
      const pass = passwordElement ? (passwordElement.textContent || '') : '';
      if (!user || !pass) {
        log.debug("Leaving WsTrust.messageCredential(). Incomplete " +
                  "UsernameToken.");
        return { ok: false, errorCode: 'STS-WSTRUST-0002',
                 trustFault: 'FailedAuthentication',
                 reason: 'UsernameToken requires a username and password.' };
      }
      // AN APPLICATION, BY ITS OWN CLIENT SECRETS (#519, rcbj 2026-10-08:
      // "I don't really want to use a user object service account along
      // side the application object"). A Username that names no person
      // and names an application — its identifier or its client_id — is
      // that application, and the password is checked against its client
      // secrets, which already rotate, expire, overlap and are revoked one
      // at a time. A person of the name (a service account, #221) is asked
      // first, so every existing service account authenticates as before.
      const app = this.applicationCredentialFor(user);
      if (app) {
        return this.applicationSecretCredential(app, user, pass);
      }
      // The person the typed name is, resolved once and before anything is
      // checked (#3215).
      user = helpers.signInNameOf(user);
      // THE CREDENTIAL (2026-09-06). One call, both modes — `credentials.js`
      // still refuses the reserved string `invalid` in development, which is
      // what this branch used to do on its own, and verifies against the hashed
      // `userPassword` in product mode.
      //
      // **THE FAULT SAYS THE SAME THING WHATEVER FAILED.** A SOAP Fault that
      // distinguished "no such user" from "wrong password" would be the account
      // enumeration answer over a protocol whose whole audience is machines;
      // the reason goes to the log instead.
      // `door: 'wstrust'` (#101): a password-only door, so in product a
      // person with a second factor is refused their password here — with
      // this same fault — and an app password scoped to `wstrust` is
      // accepted instead.
      const websecurity = require('../common/websecurity');
      if (websecurity.doorBlocked('wstrust', null, user)) {
        log.debug("Leaving WsTrust.messageCredential(). Too many failures.");
        return { ok: false, errorCode: 'STS-WSTRUST-0070',
                 trustFault: 'FailedAuthentication',
                 reason: 'Authentication failed for user ' + user + '.' };
      }
      const checked = credentials.verify(user, pass, {
        via: 'a WS-Security UsernameToken', door: 'wstrust'
      });
      if (!checked.ok) {
        websecurity.doorFailed('wstrust', null, user);
        log.info('wstrust: the UsernameToken for "' + user + '" was refused (' +
                 checked.reason + '): ' + checked.detail);
        log.debug("Leaving WsTrust.messageCredential(). The credential was " +
                  "refused.");
        // A RIGHT PASSWORD REFUSED FOR WANT OF A SECOND FACTOR is recorded
        // as the verifier's STS-AUTHN-0213, as LDAP and SCIM record it, so
        // the audit log tells it from a wrong password; the fault the
        // requester sees is the same (2026-11-14, found by #444's D12).
        return { ok: false,
                 errorCode: checked.reason === 'second-factor-required'
                   ? 'STS-AUTHN-0213' : 'STS-WSTRUST-0003',
                 trustFault: 'FailedAuthentication',
                 reason: 'Authentication failed for user ' + user + '.' };
      }
      websecurity.doorSucceeded('wstrust', null, user);
      log.debug("Leaving WsTrust.messageCredential(). A UsernameToken " +
                "for " + user + ".");
      // AN APP PASSWORD IS SAID SO (#101): one factor, and the row names it.
      const viaApp = checked.reason === 'app-password' && checked.appPassword;
      return { ok: true, subject: user,
               method: viaApp ? 'WS-Security UsernameToken (app password)'
                 : 'WS-Security UsernameToken',
               kind: 'password',
               note: viaApp
                 ? 'An app password scoped to WS-Trust ("' +
                   checked.appPassword.name + '") was verified.'
                 : mode.verifiesCredentials()
                 ? 'The password was verified against the stored userPassword.'
                 : 'The password is not checked in development mode, except ' +
                   'for the reserved string "invalid".' };
    }
    // A SAML assertion presented directly as the credential.
    const assertion = this.firstOwnedByRequester(scope, 'Assertion');
    if (assertion) {
      // PRODUCT: verified, or refused. See checkedAssertion(). AND STILL
      // STANDING, in both modes, for one that verifies: development believes
      // an unverified assertion's NameID whole, as it believes an unverified
      // JWT, and asks of one that verifies what product asks. See
      // assertionStandingProblem().
      const checked = this.checkedAssertion(assertion, 'requester\'s ' +
          'credential');
      const standing = checked.ok ? this.assertionStandingProblem(assertion,
        String(checked.subject || ''), jwtIssuer) : null;
      if (standing) {
        log.info('wstrust: a SAML assertion presented as a credential was ' +
                 'refused: ' + standing.reason);
        log.debug("Leaving WsTrust.messageCredential(). The assertion no " +
                  "longer stands.");
        return { ok: false, reason: standing.reason,
                 errorCode: standing.errorCode,
                 trustFault: 'FailedAuthentication' };
      }
      if (mode.verifiesCredentials()) {
        if (!checked.ok) {
          log.info('wstrust: a SAML assertion presented as a credential was ' +
                   'refused: ' +
                   checked.reason);
          log.debug("Leaving WsTrust.messageCredential(). The assertion " +
                    "was refused.");
          return { ok: false, reason: checked.reason,
                   errorCode: checked.errorCode,
                   trustFault: checked.trustFault || 'FailedAuthentication' };
        }
        const misaddressed = this.credentialAudienceProblem(
          this.delegatedAudiences(assertion), checked.subject, base,
          connection && connection.request);
        if (misaddressed) {
          log.info('wstrust: a SAML assertion presented as a credential was ' +
                   'refused: ' + misaddressed);
          log.debug("Leaving WsTrust.messageCredential(). The assertion " +
                    "is not addressed to its holder.");
          return { ok: false, reason: misaddressed,
                   errorCode: 'STS-WSTRUST-0032',
                   trustFault: 'FailedAuthentication' };
        }
        log.debug("Leaving WsTrust.messageCredential(). A verified SAML " +
                  "assertion for " +
                  checked.subject + ".");
        return { ok: true, subject: checked.subject, kind: 'assertion',
                 isClient: !!this.applicationNamedBy(checked.subject),
                 tokenId: this.assertionIdOf(assertion),
                 unverified: AssertionSubject.unverified(assertion),
                 method: 'a SAML assertion as the credential',
                 note: 'The assertion\'s signature was verified against this ' +
                       'STS\'s own certificate and its Conditions were ' +
                       'checked.' };
      }
      const nameId = firstByLocal(assertion, 'NameID') ||
        firstByLocal(assertion, 'NameIdentifier');
      const named = (nameId && (nameId.textContent || '').trim()) ||
        'saml-subject';
      log.debug("Leaving WsTrust.messageCredential(). A SAML assertion " +
                "for " + named +
                ".");
      return { ok: true, subject: named, kind: 'assertion',
               isClient: !!this.applicationNamedBy(named),
               tokenId: this.assertionIdOf(assertion),
               unverified: !checked.ok || checked.subject !== named ||
                 AssertionSubject.unverified(assertion),
               method: 'a SAML assertion as the credential',
               note: 'The assertion\'s signature and Conditions are not ' +
                     'checked in development mode; the NameID is read and ' +
                     'believed.' };
    }
    // A JWT THIS STS ISSUED, presented as the credential (#519). WS-Security
    // carries any token in the security header, and the JWT is in the
    // `wsse:BinarySecurityToken` this STS's own RSTR hands one back in, so
    // a tier that asked for its own JWT can present it on its next request
    // as it can present its own assertion. It is checked as a delegated
    // JWT is (readOwnJwt(), #477); a refusal is the requester's, so it is
    // FailedAuthentication (ExpiredData when it has expired), and an
    // accepted one is a credential issued earlier: kind `assertion`, which
    // is what gives the SAML token PreviousSession.
    const jwtEl = this.requesterJwtElement(scope);
    if (jwtEl) {
      const read = this.readOwnJwt(String(jwtEl.textContent || '').trim(),
                                   'JWT presented as the requester\'s ' +
                                   'credential', jwtIssuer);
      if (!read.ok) {
        log.info('wstrust: a JWT presented as a credential was refused: ' +
                 read.reason);
        log.debug("Leaving WsTrust.messageCredential(). The JWT was " +
                  "refused.");
        return { ok: false, reason: read.reason, errorCode: read.errorCode,
                 trustFault: read.expired ? 'ExpiredData'
                   : 'FailedAuthentication' };
      }
      if (mode.verifiesCredentials()) {
        const aud = read.claims ? read.claims.aud : undefined;
        const misaddressed = this.credentialAudienceProblem(
          [].concat(aud === undefined ? [] : aud).map(String),
          read.subject, base, connection && connection.request);
        if (misaddressed) {
          log.info('wstrust: a JWT presented as a credential was refused: ' +
                   misaddressed);
          log.debug("Leaving WsTrust.messageCredential(). The JWT is not " +
                    "addressed to its holder.");
          return { ok: false, reason: misaddressed,
                   errorCode: 'STS-WSTRUST-0032',
                   trustFault: 'FailedAuthentication' };
        }
        const unproved = this.unprovedConfirmation(read.claims, connection);
        if (unproved) {
          log.info(this.deps.errorCodes.tag('STS-WSTRUST-0088') +
                   'wstrust: a JWT presented as a credential was refused: ' +
                   unproved);
          log.debug("Leaving WsTrust.messageCredential(). The JWT's key " +
                    "was not proved.");
          return { ok: false, reason: unproved,
                   errorCode: 'STS-WSTRUST-0088',
                   trustFault: 'FailedAuthentication' };
        }
      }
      log.debug("Leaving WsTrust.messageCredential(). A JWT for " +
                read.subject + ".");
      return { ok: true, subject: read.subject || 'jwt-subject',
               isClient: !!read.isClient, unverified: !!read.unverified,
               // #747: the actor's issuer, for a may_act naming one.
               issuer: String((read.claims && read.claims.iss) || ''),
               kind: 'assertion', method: 'a JWT as the credential',
               tokenId: String((read.claims && read.claims.jti) || ''),
               note: mode.verifiesCredentials()
                 ? 'The JWT was verified with this security token service\'s ' +
                   'own key, and its issuer, exp and subject were checked.'
                 : 'The JWT is not verified in development mode; its sub is ' +
                   'read and believed.' };
    }
    // A KERBEROS TOKEN (#658): an AP-REQ for this service's own SPN in a
    // BinarySecurityToken of one of the Kerberos Token Profile 1.1's six
    // ValueTypes, accepted before this was reached. See kerberosCredential().
    const kerberosEl = this.requesterKerberosElement(scope);
    if (kerberosEl) {
      log.debug("Leaving WsTrust.messageCredential(). A Kerberos token.");
      return this.kerberosCredential(kerberosEl, connection);
    }
    log.debug("Leaving WsTrust.messageCredential(). None in the message.");
    return null;
  }

  // ---------------------------------------------------------------------------
  // THE REQUESTER AUTHENTICATED BY A WS-SECURITY SIGNATURE ON THE MESSAGE
  // (#521, rcbj 2026-10-08 and 2026-10-28): "allow a WS-Trust call to
  // authenticate a caller with a digital signature on the message body. The
  // digital signature certificate would be mapped to a user or application
  // object as digital signature."
  //
  // An XML Signature in `wsse:Security` (WS-Security 1.1, X.509 Token
  // Profile 1.1) whose references cover THE SOAP Body and THE `wsu:Timestamp`,
  // made with the key of a certificate the header names. What is checked, in
  // product (`mode.verifiesCredentials()`), each refusal with its own code:
  //
  //   1. THE READING (`crypto.readWsSecuritySignature()`): one signature,
  //      unique ids, exclusive c14n, the Body and the Timestamp covered by
  //      position, section 1a's algorithms (SHA-1 only under
  //      `saml.allowSha1Signatures`), a key named in one of the four forms —
  //      `0040` (`wst:AuthenticationBadElements` when a part is not covered);
  //   2. THE CERTIFICATE: carried in a BinarySecurityToken, or found among
  //      this realm's issued message-signing certificates by thumbprint,
  //      issuer and serial, or Subject Key Identifier — `0041`;
  //   3. WHO IT IS — `tls_client_certificates.signingIdentityOf()`, #520's one
  //      mapping with the `message-signing` purpose: a leaf of this realm's
  //      message-signing Issuing CA naming the entry, or a leaf stored in
  //      `userCertificate` on exactly one entry with digitalSignature in its
  //      keyUsage (rcbj's decisions 1 and 2) — `0042`, `0043` nobody stores
  //      it, `0044` two do;
  //   4. THE SIGNATURE, with that certificate and no other — `0045`;
  //   5. WHAT handleRst() READS IS WHAT WAS SIGNED: every RST_PARTS element
  //      inside the signed Body — `0046`;
  //   6. FRESHNESS: the Timestamp's Created not ahead of now and its Expires
  //      not behind it, each by `oauth2.clockSkewS` — `0047`, `0048`
  //      (`wst:ExpiredData`);
  //   7. REVOCATION, as every presented certificate: the register for an
  //      issued leaf, the leaf's own OCSP and CRL for a stored one
  //      (`registeredVerdictFor()`, whose dialling argument is the
  //      registered certificate's) — `0049`;
  //   8. REPLAY: the SignatureValue spent once in the used-assertion history
  //      (`wss-message`, `wstrust-requester`) until the Timestamp expires —
  //      `0050`; a history that could not be asked fails closed, `0051`;
  //   9. a disabled person — `0052`.
  //
  // Steps 7 and 8 are asynchronous, so the endpoint takes them first
  // (prepareMessageSignature()) and hands their answers in on the
  // connection; a caller that reaches handleRst() without them is refused
  // `0051` in product rather than accepted unchecked.
  //
  // DEVELOPMENT reads the certificate and believes it, as it believes a
  // UsernameToken: the reading (1) and the certificate (2) are still asked —
  // without them there is nothing to believe — and the holder is whoever the
  // mapping says, else the certificate's urn:sts: name, else its CN. Nothing
  // else is checked, and the act's note says so.
  // ---------------------------------------------------------------------------
  private messageSignature(doc, connection?, prepare?: boolean): any {
    const { stsCrypto, credentials, mode, errorCodes, log,
            loadTlsClientCertificates } = this.deps;
    log.debug("Entering WsTrust.messageSignature().");
    if (!doc) {
      log.debug("Leaving WsTrust.messageSignature(). No document.");
      return null;
    }
    // Already accepted on this connection, on the message as it arrived
    // (#1668). The prepare reading is the first and must still run.
    if (connection && connection.acceptedSignature && prepare !== true) {
      log.debug("Leaving WsTrust.messageSignature(). Already accepted.");
      return connection.acceptedSignature;
    }
    const xml = new XMLSerializer().serializeToString(doc);
    const reading = stsCrypto.readWsSecuritySignature(xml);
    if (!reading.present) {
      log.debug("Leaving WsTrust.messageSignature(). Not signed.");
      return null;
    }
    // A REFUSAL IS ANSWERED HERE AND LOGGED BY WHOEVER ACTS ON IT (#2594):
    // this reading is one of several a request takes — prepared and then
    // answered, over the ciphertext and over the opened copy — and a
    // reading a later one supersedes is no refusal at all. The line rides
    // on the answer, and noteSignatureRefusal() writes it once, where the
    // request is refused.
    const refused = function (code: string, reason: string,
                              fault?: string): any {
      log.debug("Entering refused(). " + code);
      log.debug("Leaving refused().");
      return { ok: false, errorCode: code,
               trustFault: fault || 'FailedAuthentication',
               reason: 'The WS-Security signature on this request was ' +
                       'refused: ' + reason + '.',
               logLine: errorCodes.tag(code) + 'wstrust: the WS-Security ' +
                        'signature on this request was refused as the ' +
                        'requester\'s credential: ' + reason };
    };
    if (!reading.ok) {
      log.debug("Leaving WsTrust.messageSignature(). The reading.");
      return refused('STS-WSTRUST-0040', String(reading.why),
                     errorCodes.codeOf(reading) === 'STS-KEYS-0163'
                       ? 'AuthenticationBadElements' : undefined);
    }
    // A SIGNATURE MADE WITH A KERBEROS TOKEN'S KEY (#658, rcbj's D7): its
    // KeyInfo names a Kerberos token in this header, and nothing about it is
    // X.509 — see kerberosSignature(). Nothing to prepare: the token was
    // accepted (and spent) by prepareKerberosAt(), which is its replay check.
    const named = reading.keyReference || {};
    if (named.kind === 'kerberos' || named.kind === 'kerberos-id') {
      log.debug("Leaving WsTrust.messageSignature(). A Kerberos key.");
      return prepare ? null
        : this.kerberosSignature(doc, xml, reading, connection, refused);
    }
    let gates: any = null;
    try {
      gates = loadTlsClientCertificates();
    } catch (e) {
      log.debug("Caught in WsTrust.messageSignature(): " +
                ((e && e.message) || e));
      // No certificate authority in this process: nothing could say who a
      // certificate is, and step 2 refuses below.
      gates = null;
    }
    const reference = reading.keyReference || {};
    let certificate = '';
    if (reference.kind === 'token') {
      certificate = String(reference.certB64 || '');
    } else if (gates && typeof gates.signingCertificateFor === 'function') {
      certificate = gates.signingCertificateFor(undefined, reference);
    }
    if (!certificate || !gates ||
        typeof gates.signingIdentityOf !== 'function') {
      log.debug("Leaving WsTrust.messageSignature(). No certificate.");
      return refused('STS-WSTRUST-0041', 'its SecurityTokenReference (' +
                     String(reference.kind || 'none') + ') names no ' +
                     'certificate this realm\'s message-signing Issuing CA ' +
                     'issued; a certificate stored on an entry is carried ' +
                     'in a wsse:BinarySecurityToken');
    }
    // Under paranoid PKI mode (#1360) a certificate stored on exactly one entry
    // was named by whoever provisioned that entry, so it needs no path; its
    // fields and revocation still count. One this realm issued is answered by
    // the gate below, and in product one stored nowhere or twice is refused
    // there by its own code. Development believes a name, so the door holds it.
    const trust = require('../common/certificate_trust');
    if (trust.applies('wss-x509-token')) {
      const issuedHere = gates.signingIdentityOf(certificate,
                                                 { anyHolderForm: true });
      const stored = !!(issuedHere && issuedHere.ok);
      if (!(issuedHere && issuedHere.issuedHere) &&
          (stored || !mode.verifiesCredentials())) {
        const held = trust.pinnedSync('wss-x509-token',
          Buffer.from(String(certificate).replace(/-----[^-]+-----/g, '')
            .replace(/\s+/g, ''), 'base64'), { named: stored });
        if (!held.ok) {
          log.debug("Leaving WsTrust.messageSignature(). Paranoid: " +
                    held.code);
          return refused(held.code, held.why);
        }
      }
    }
    // ANY HOLDER FORM (#1827, rcbj 2026-11-16: "any user with valid
    // credentials should be able to authenticate through WS-Trust"): a
    // valid signer's leaf naming an existing entry authenticates it whether
    // it spells the holder `urn:sts:person:` or `urn:sts:sa:`. The other
    // doors keep the gate's form check (STS-TLS-0063).
    const identity = gates.signingIdentityOf(certificate,
                                             { anyHolderForm: true });
    const verifies = mode.verifiesCredentials();
    if (!verifies) {
      let name = identity.ok ? String(identity.username) : '';
      let isClient = identity.ok && identity.kind === 'application';
      if (!name) {
        try {
          const x509 = stsCrypto.parseCertificate(identity.leaf ||
            Buffer.from(certificate, 'base64'));
          // A person in either spelling (#1827) or an application.
          const urn = SubjectUrn.namesIn(String(x509.subjectAltName || ''),
                                         ['person', 'sa', 'application'])[0];
          isClient = !!urn && urn.kind === 'application';
          name = urn ? urn.name
            : ((/(?:^|\n)CN=([^\n]*)/.exec(String(x509.subject || '')) ||
                [])[1] || '');
        } catch (e) {
          log.debug("Caught in WsTrust.messageSignature(): " +
                    ((e && e.message) || e));
          name = '';
        }
      }
      log.debug("Leaving WsTrust.messageSignature(). Development: " +
                (name || 'nobody') + ".");
      return name
        ? { ok: true, subject: name, kind: 'signature', isClient: isClient,
            method: 'a WS-Security message signature',
            note: 'The WS-Security signature is not verified in ' +
                  'development mode, nor its Timestamp, replay or ' +
                  'revocation; the certificate it names is read and its ' +
                  'holder (' + (identity.ok ? 'mapped' : 'its name') +
                  ') believed.' }
        : refused('STS-WSTRUST-0042', 'the certificate names nobody');
    }
    if (!identity.ok) {
      const code = identity.error === 'NOT_STORED' ? 'STS-WSTRUST-0043'
        : (identity.error === 'STORED_TWICE' ? 'STS-WSTRUST-0044'
                                             : 'STS-WSTRUST-0042');
      log.debug("Leaving WsTrust.messageSignature(). " + identity.error);
      return refused(code, String(identity.why || identity.error));
    }
    const leafPem = '-----BEGIN CERTIFICATE-----\n' +
      Buffer.from(identity.leaf).toString('base64') +
      '\n-----END CERTIFICATE-----\n';
    const verified = stsCrypto.verifyWsSecuritySignature(xml,
                                                         { certPem: leafPem });
    if (!verified.ok) {
      log.debug("Leaving WsTrust.messageSignature(). It does not verify.");
      return refused('STS-WSTRUST-0045', String(verified.why));
    }
    const parts = this.signedPartsProblem(doc, reading, refused);
    if (parts.refusal) {
      log.debug("Leaving WsTrust.messageSignature(). The signed parts.");
      return parts.refusal;
    }
    const skewMs = parts.skewMs;
    const expires = parts.expires;
    const name = String(identity.username);
    const isClient = identity.kind === 'application';
    const fingerprint = stsCrypto.digest('sha256', identity.leaf, 'hex');
    if (prepare) {
      log.debug("Leaving WsTrust.messageSignature(). Prepared.");
      return { ok: true, prepared: true, subject: name, identity: identity,
               fingerprint: fingerprint, expiresAt: expires + skewMs,
               signatureValue: String(reading.signatureValue) };
    }
    const checks = connection && connection.signature &&
      connection.signature.fingerprint === fingerprint
      ? connection.signature : null;
    const revocation = checks && checks.revocation ? checks.revocation
      : this.localSigningRevocation(identity.leaf);
    if (revocation && revocation.refused) {
      log.debug("Leaving WsTrust.messageSignature(). Revoked.");
      return refused('STS-WSTRUST-0049', 'its certificate was refused on ' +
                     'revocation (' + String(revocation.why || 'revoked') +
                     ')');
    }
    const replay = checks ? checks.replay : null;
    if (!replay || (!replay.ok && replay.reason !== 'replay')) {
      log.debug("Leaving WsTrust.messageSignature(). Replay not checked.");
      return refused('STS-WSTRUST-0051', replay
        ? 'the used-assertion history could not record it (' +
          String(replay.reason) + '), so it cannot be shown to be new'
        : 'it was not checked against the used-assertion history, so it ' +
          'cannot be shown to be new', 'RequestFailed');
    }
    if (!replay.ok) {
      log.debug("Leaving WsTrust.messageSignature(). A replay.");
      return refused('STS-WSTRUST-0050', 'a request with this signature ' +
                     'was already accepted; a signed request is accepted ' +
                     'once');
    }
    if (!isClient && credentials.accountDisabled(name)) {
      log.debug("Leaving WsTrust.messageSignature(). Disabled.");
      return refused('STS-WSTRUST-0052', 'it names "' + name + '", whose ' +
                     'account is disabled');
    }
    log.debug("Leaving WsTrust.messageSignature(). The " + identity.kind +
              " " + name + ".");
    return { ok: true, subject: name, kind: 'signature', isClient: isClient,
             method: 'a WS-Security message signature',
             certificateSerial: String(identity.serialHex || ''),
             note: 'The WS-Security signature over the SOAP Body and ' +
                   'Timestamp verified with ' + (identity.stored === true
                     ? 'an outside certificate stored in userCertificate on ' +
                       'the ' + identity.kind + ' "' + name + '" (' +
                       String(identity.dn || '') + ')'
                     : 'a certificate this realm\'s message-signing Issuing ' +
                       'CA issued to the ' + identity.kind + ' "' + name +
                       '"') +
                   '; its Timestamp was fresh, it was not refused on ' +
                   'revocation, and it had not been used before.' };
  }

  // THE Body: the direct child of the Envelope, which is the element the
  // signature reading checked by position.
  // ---------------------------------------------------------------------------
  // WHAT A SIGNED REQUEST MUST HAVE SIGNED, for both kinds of key (#521;
  // shared since #658): every RST_PARTS element inside the signed Body
  // (`0046`) and a Timestamp that is fresh (`0047`, `0048`). Answers
  // `{ refusal }` or `{ skewMs, expires }`.
  // ---------------------------------------------------------------------------
  // The RST_PARTS a document carries outside its SOAP Body, by name.
  private partsOutsideSignedBody(doc): string[] {
    const { log } = this.deps;
    log.debug("Entering WsTrust.partsOutsideSignedBody().");
    const body = this.signedBodyOf(doc);
    const outside = RST_PARTS.filter((name: string): boolean => {
      const all = doc.getElementsByTagNameNS('*', name);
      for (let i = 0; i < all.length; i++) {
        if (!body || !this.isWithin(all[i], body)) {
          return true;
        }
      }
      return false;
    });
    log.debug("Leaving WsTrust.partsOutsideSignedBody(). " + outside.length);
    return outside;
  }

  // ---------------------------------------------------------------------------
  // THE SIGNATURE, READ IN WS-SECURITY'S ORDER (#1668, on #1908's review).
  // WS-SecurityPolicy's default protection order is SignBeforeEncrypting,
  // which WCF and Apache WSS4J both send: the signature's digests are of
  // the plaintext, so read over the ciphertext it does not verify. The
  // reading the header's order names is taken first
  // (WsEncryption.decryptsBeforeVerifying()), and the other only when the
  // first is not a signature that verifies and there is ciphertext to open.
  // `prepare` is prepareMessageSignature()'s reading, which has to find the
  // same signature the request is answered on.
  // ---------------------------------------------------------------------------
  //
  // WHICH REFUSAL IS ANSWERED (#2594). When neither reading verifies, the
  // first is answered — unless the first failed only at its digests
  // (`0045`) and a later one got past them (PAST_THE_DIGESTS: `0046` to
  // `0052`, the steps after the signature verified): the later reading
  // verified the signature over the opened copy, so the ciphertext is what
  // was not signed, and the later reading's own refusal (a revoked
  // certificate, a replay, a Timestamp) is the true one. Only the reason
  // changes; every reading still has to verify, in the same order, for one
  // to be accepted. Nothing here is logged: the answer carries its line
  // (noteSignatureRefusal()).
  // ---------------------------------------------------------------------------
  private signedReading(doc, connection, prepare: boolean): any {
    const { log } = this.deps;
    log.debug("Entering WsTrust.signedReading().");
    if (!doc || !WsEncryption.hasCiphertext(doc)) {
      log.debug("Leaving WsTrust.signedReading(). In the clear.");
      return this.messageSignature(doc, connection, prepare);
    }
    const tried = WsEncryption.openedCopyOrWhy(doc);
    const opened = tried.copy;
    const order = WsEncryption.decryptsBeforeVerifying(doc) && opened
      ? [opened, doc] : (opened ? [doc, opened] : [doc]);
    let first: any = undefined;
    for (let i = 0; i < order.length; i++) {
      const reading = this.messageSignature(order[i], connection, prepare);
      if (reading && reading.ok) {
        // Which document the signature verified over (#2007's review):
        // what it covers is resolved against that one (markSigned()).
        reading.overOpened = order[i] === opened;
        log.debug("Leaving WsTrust.signedReading(). Reading " + i + ".");
        return reading;
      }
      if (first === undefined || (first === null && reading)) {
        first = reading;
      } else if (first && first.ok === false &&
                 first.errorCode === 'STS-WSTRUST-0045' &&
                 reading && reading.ok === false &&
                 PAST_THE_DIGESTS.indexOf(String(reading.errorCode)) >= 0) {
        first = reading;
      }
    }
    // A SIGNATURE THAT COULD NOT BE CHECKED BECAUSE ITS CIPHERTEXT WOULD NOT
    // OPEN is refused for that (#2046, rcbj 2026-11-24). Read over the
    // ciphertext alone, a signature made before the encryption — an
    // encrypted Body, signed first, as WSS4J and WCF send it — fails its
    // digests, and was refused as a part altered after it was signed
    // (STS-WSTRUST-0045) when nothing had been altered: the realm had
    // refused to open the ciphertext. The opening's own fault is the
    // reason, the one an encrypted header that does not open is given.
    if (first && first.ok === false && tried.refused) {
      log.debug("Leaving WsTrust.signedReading(). The ciphertext.");
      return { ok: false, errorCode: tried.refused.code,
               trustFault: tried.refused.trustFault,
               reason: tried.refused.reason,
               logLine: errorCodes.tag(String(tried.refused.code || '')) +
                        'wstrust: the request\'s signature could not be ' +
                        'checked: its ciphertext would not open — ' +
                        tried.refused.reason + '.' };
    }
    log.debug("Leaving WsTrust.signedReading(). Neither verified.");
    return first === undefined ? null : first;
  }

  // ---------------------------------------------------------------------------
  // A SIGNATURE'S REFUSAL, LOGGED ONCE, WHERE IT IS FINAL (#2594). Until
  // then every reading logged its own refusal: an accepted request signed
  // before its Body was encrypted logged `0045` ("altered after it was
  // signed") for its reading over the ciphertext, twice, and one refused
  // request logged the same line once per reading — the prepare step's two
  // and the answer's two. The answer is the request's own object, so the
  // `logged` mark is no state shared between requests.
  // ---------------------------------------------------------------------------
  private noteSignatureRefusal(result): void {
    const { log } = this.deps;
    log.debug("Entering WsTrust.noteSignatureRefusal().");
    if (result && result.ok === false && result.logLine && !result.logged) {
      log.info(String(result.logLine));
      result.logged = true;
    }
    log.debug("Leaving WsTrust.noteSignatureRefusal().");
  }

  private signedPartsProblem(doc, reading, refused): any {
    const { config, log } = this.deps;
    log.debug("Entering WsTrust.signedPartsProblem().");
    const outside = this.partsOutsideSignedBody(doc);
    if (outside.length) {
      log.debug("Leaving WsTrust.signedPartsProblem(). Outside the Body.");
      return { refusal: refused('STS-WSTRUST-0046', 'the request carries ' +
                     outside.join(', ') + ' outside the signed SOAP Body, ' +
                     'and this service reads the request from the whole ' +
                     'document') };
    }
    const skewMs =
      Math.max(0, Number(config.value('oauth2.clockSkewS')) || 0) * 1000;
    const now = Date.now();
    const created = Date.parse(String(reading.timestamp.created || ''));
    const expires = Date.parse(String(reading.timestamp.expires || ''));
    if (isNaN(created) || isNaN(expires) || created - skewMs > now) {
      log.debug("Leaving WsTrust.signedPartsProblem(). The Timestamp.");
      return { refusal: refused('STS-WSTRUST-0047',
        isNaN(created) || isNaN(expires)
          ? 'its wsu:Timestamp does not carry a readable Created and Expires'
          : 'its wsu:Timestamp was Created at ' + reading.timestamp.created +
            ', ahead of this service\'s clock by more than ' +
            'oauth2.clockSkewS') };
    }
    if (expires + skewMs <= now) {
      log.debug("Leaving WsTrust.signedPartsProblem(). Expired.");
      return { refusal: refused('STS-WSTRUST-0048', 'its wsu:Timestamp ' +
                                'expired at ' + reading.timestamp.expires,
                                'ExpiredData') };
    }
    log.debug("Leaving WsTrust.signedPartsProblem().");
    return { skewMs: skewMs, expires: expires };
  }

  // ---------------------------------------------------------------------------
  // THE REQUESTER AUTHENTICATED BY A SIGNATURE WITH A KERBEROS TOKEN'S
  // SESSION KEY (#658, rcbj's decision D7). The Kerberos Token Profile 1.1
  // section 3.2: the signature's KeyInfo names a Kerberos token in this
  // header — by a Reference to its BinarySecurityToken, or by its
  // `#Kerberosv5APREQSHA1` key identifier — and it is an HMAC keyed with the
  // token's session key (the Authenticator's subkey where it carries one),
  // which the acceptor established when it accepted the token. So:
  //
  //   * the token is the requester's credential first (kerberosCredential():
  //     accepted, not disabled, its codes `0054`–`0057`);
  //   * the HMAC verifies with its key (`crypto.verifyWsSecurityHmac()`,
  //     every guard readWsSecuritySignature() applies, no truncated HMAC) —
  //     `0045` otherwise, the code a signature that does not verify has;
  //   * the signed parts and the Timestamp, as for an X.509 signature
  //     (`0046`–`0048`);
  //   * a signature naming a Kerberos token the header does not carry is
  //     `0069`.
  //
  // REPLAY needs nothing of its own: the token inside was accepted once and
  // spent, so the same signed request presented again is refused at the
  // token (`0056`). Both modes check all of it: nothing here is a credential
  // development believes, because the key is the acceptor's to establish.
  // ---------------------------------------------------------------------------
  private kerberosSignature(doc, xml, reading, connection, refused): any {
    const { stsCrypto, log } = this.deps;
    log.debug("Entering WsTrust.kerberosSignature().");
    const ref = reading.keyReference || {};
    const tokens = this.kerberosElementsIn(this.credentialScope(doc))
      .filter((one) => !this.insideAnotherPartysToken(one));
    const el = tokens.filter((one) => {
      const text = this.kerberosTextOf(one);
      return ref.kind === 'kerberos'
        ? text === String(ref.tokenB64 || '')
        : krb5Tokens.keyIdentifierOf(Buffer.from(text, 'base64')) ===
          String(ref.keyIdentifier || '');
    })[0] || null;
    if (!el) {
      log.debug("Leaving WsTrust.kerberosSignature(). No such token.");
      return refused('STS-WSTRUST-0069', 'its KeyInfo names a Kerberos ' +
                     'token this security header does not carry');
    }
    const credential = this.kerberosCredential(el, connection);
    if (!credential.ok) {
      log.debug("Leaving WsTrust.kerberosSignature(). The token.");
      return credential;
    }
    const verdict = credential.kerberos;
    const key = verdict.subkey && verdict.subkey.key ? verdict.subkey.key
      : (verdict.sessionKey ? verdict.sessionKey.key : null);
    const verified = stsCrypto.verifyWsSecurityHmac(xml, { key: key });
    if (!verified.ok) {
      log.debug("Leaving WsTrust.kerberosSignature(). It does not verify.");
      return refused('STS-WSTRUST-0045', String(verified.why));
    }
    const parts = this.signedPartsProblem(doc, reading, refused);
    if (parts.refusal) {
      log.debug("Leaving WsTrust.kerberosSignature(). The signed parts.");
      return parts.refusal;
    }
    log.debug("Leaving WsTrust.kerberosSignature(). " + credential.subject);
    return Object.assign({}, credential, {
      method: 'a WS-Security signature with a Kerberos token\'s session key',
      note: credential.note + ' The signature over the SOAP Body and ' +
            'Timestamp verified with the token\'s session key.' });
  }

  private signedBodyOf(doc): any {
    const { log } = this.deps;
    log.debug("Entering WsTrust.signedBodyOf().");
    const envelope = doc ? doc.documentElement : null;
    for (let child = envelope ? envelope.firstChild : null; child;
         child = child.nextSibling) {
      if (child.nodeType === 1 && child.localName === 'Body') {
        log.debug("Leaving WsTrust.signedBodyOf().");
        return child;
      }
    }
    log.debug("Leaving WsTrust.signedBodyOf(). None.");
    return null;
  }

  // Whether `node` is `root` or inside it.
  private isWithin(node, root): boolean {
    const { log } = this.deps;
    log.debug("Entering WsTrust.isWithin().");
    for (let at = node; at; at = at.parentNode) {
      if (at === root) {
        log.debug("Leaving WsTrust.isWithin(). Yes.");
        return true;
      }
    }
    log.debug("Leaving WsTrust.isWithin(). No.");
    return false;
  }

  // The register-only revocation answer for a signing leaf, when the
  // endpoint's asynchronous one is not to hand: what an issued leaf needs
  // (its authority is held here), and a stored leaf's foreign status
  // reported as not consulted, which the policy does not refuse.
  private localSigningRevocation(leaf): any {
    const { log } = this.deps;
    log.debug("Entering WsTrust.localSigningRevocation().");
    try {
      const verdict = require('../common/revocation_status').localVerdictFor(
        { leaf: leaf, chain: [], verified: true });
      log.debug("Leaving WsTrust.localSigningRevocation().");
      return verdict;
    } catch (e) {
      log.debug("Caught in WsTrust.localSigningRevocation(): " +
                ((e && e.message) || e));
      // No revocation walk in this process: nothing holds a list to read.
      log.debug("Leaving WsTrust.localSigningRevocation(). None.");
      return null;
    }
  }

  // ---------------------------------------------------------------------------
  // A SIGNATURE BESIDE ANOTHER CREDENTIAL (#521, rcbj's decision 3): "the
  // signature authenticates; a UsernameToken, assertion or JWT in the same
  // wsse:Security must name the same entry". The common client shape is a
  // UsernameToken and a signature over the Body together; the other
  // credential is still checked as it is alone (a password verified in
  // product), its refusal is the request's, and a different name is
  // `STS-WSTRUST-0053`, `wst:FailedAuthentication`.
  // ---------------------------------------------------------------------------
  private requesterSigned(signed, message): any {
    const { log } = this.deps;
    log.debug("Entering WsTrust.requesterSigned().");
    if (!signed.ok || !message) {
      log.debug("Leaving WsTrust.requesterSigned(). The signature alone.");
      return signed;
    }
    if (!message.ok) {
      log.debug("Leaving WsTrust.requesterSigned(). The other credential " +
                "was refused.");
      return message;
    }
    const same = String(message.subject).toLowerCase() ===
                 String(signed.subject).toLowerCase() &&
                 !!message.isClient === !!signed.isClient;
    if (!same) {
      log.info(this.deps.errorCodes.tag('STS-WSTRUST-0053') + 'wstrust: a ' +
               'signed request also carried ' + message.method + ' naming "' +
               message.subject + '", not the signer "' + signed.subject +
               '".');
      log.debug("Leaving WsTrust.requesterSigned(). Two names.");
      return { ok: false, errorCode: 'STS-WSTRUST-0053',
               trustFault: 'FailedAuthentication',
               reason: 'The request is signed by "' + signed.subject + '" ' +
                       'and also carries ' + message.method + ' naming "' +
                       message.subject + '"; both must name the same ' +
                       'requester.' };
    }
    log.debug("Leaving WsTrust.requesterSigned(). Both name " +
              signed.subject + ".");
    return Object.assign({}, signed, {
      method: 'a WS-Security message signature, with ' + message.method,
      tokenId: String(message.tokenId || ''),
      issuer: String(message.issuer || ''),
      note: signed.note + ' The request also carried ' + message.method +
            ', naming the same ' + (signed.isClient ? 'application' : 'person') +
            ': ' + message.note });
  }

  // ---------------------------------------------------------------------------
  // STEPS 7 AND 8 OF messageSignature(), WHICH WAIT (#521): the revocation
  // answer for a stored leaf may need its issuer's OCSP responder or CRL,
  // and spending the signature in the used-assertion history is a claim on
  // the store. Taken here, before the door's assessment authenticates, and
  // handed in on the connection (connectionOf()). Product only: development
  // checks neither. Never rejects; a failure leaves the answer out and
  // messageSignature() refuses for want of it.
  //
  // The claim is BOUND TO THE RESPONSE (`used_assertions.claim()`'s
  // `request`): a 2xx spends it, a Fault releases it, so a request refused
  // for something else may be sent again — the rule every assertion here
  // has.
  // ---------------------------------------------------------------------------
  private async prepareMessageSignature(req, doc): Promise<void> {
    const { mode, log } = this.deps;
    log.debug("Entering WsTrust.prepareMessageSignature().");
    if (!doc || !mode.verifiesCredentials() || !req) {
      log.debug("Leaving WsTrust.prepareMessageSignature(). Nothing to do.");
      return;
    }
    const first = this.signedReading(doc, null, true);
    if (!first || !first.ok || !first.prepared) {
      log.debug("Leaving WsTrust.prepareMessageSignature(). Not to be " +
                "prepared.");
      return;
    }
    const prepared: any = { fingerprint: first.fingerprint };
    try {
      const status = require('../common/revocation_status');
      prepared.revocation = first.identity.stored === true
        ? await status.registeredVerdictFor({
          certificate: first.identity.leaf,
          source: 'the message-signing certificate stored on "' +
                  first.subject + '"' })
        : status.localVerdictFor({ leaf: first.identity.leaf, chain: [],
                                   verified: true });
    } catch (e) {
      log.debug("Caught in WsTrust.prepareMessageSignature(): " +
                ((e && e.message) || e));
      // No revocation walk in this process: the register-only answer is
      // asked again where it is read.
      prepared.revocation = null;
    }
    try {
      prepared.replay = await require('../common/used_assertions').claim({
        format: 'wss-message', use: 'wstrust-requester',
        issuer: 'sha256:' + first.fingerprint,
        identifier: first.signatureValue, expiresAt: first.expiresAt,
        subject: first.subject, request: req });
    } catch (e) {
      log.debug("Caught in WsTrust.prepareMessageSignature(): " +
                ((e && e.message) || e));
      // claim() resolves rather than rejects; this is the history missing
      // from the process, and the credential is refused for want of it.
      prepared.replay = { ok: false, reason: 'store' };
    }
    req.stsMessageSignature = prepared;
    log.debug("Leaving WsTrust.prepareMessageSignature().");
  }

  // ---------------------------------------------------------------------------
  // THE REQUESTER AUTHENTICATED BY ITS TLS CLIENT CERTIFICATE (#1046, from
  // #520; rcbj 2026-10-27).
  //
  // `connection` is `{ socket, revocation }`: the request's socket (a request
  // worker's shim for a dispatched one, which `revocation_status.fromSocket()`
  // reads the same way) and `req.certificateRevocation`, the verdict
  // `common/app.js` computed before any route. null answers "no certificate
  // credential here", which is a different answer from a refusal.
  //
  // ONE MAPPING, NOT A SECOND (#520's rule): the certificate is a requester
  // only where `common/tls_client_certificates.js`'s `checkSocket()` says
  // it is an identity in THIS realm — issued by a realm's TLS client or
  // enrollment Issuing CA, with clientAuth, naming exactly one
  // `urn:sts:person:` or `urn:sts:application:` — and `stillHeld()` says
  // the holder's record still lists it, which is RFC 8705's implicit
  // mapping's rule at the token endpoint. Nothing is read off a CN, so:
  //
  //   * a chain to an anchor somebody installed (/admin-api/tls/trust) — an
  //     OUTSIDE authority — is, since #1061 (rcbj 2026-10-27), the one entry
  //     of this realm storing it byte for byte in `userCertificate`, and
  //     then exactly what a certificate issued here to that entry is; stored
  //     on no entry it is a fault (`STS-WSTRUST-0038`), and on more than one
  //     (`0039`). Until #1061 it was not this credential;
  //   * an unverified certificate is not this credential either — the port
  //     asks without requiring, and the request may carry no other.
  //
  // A CERTIFICATE THAT VERIFIED AND IS REFUSED IS A FAULT, IN EVERY MODE,
  // rather than "nothing presented": revoked (`STS-WSTRUST-0034`), issued
  // here and not an identity in this realm (`0035` — another realm's
  // authority, a key pair that is not a TLS client certificate, a holder
  // gone), no longer on its holder's record (`0036`), or a disabled person
  // (`0037`). Development checks nothing it could believe instead — the
  // handshake verified the chain, and every other door that reads this gate
  // (SCIM, XACML, `/tls/sign-in`, RFC 8705) holds the same answers in both
  // modes — so there is no `mode.js` question here. Answering `anonymous`
  // for a credential this service has just refused would be the outcome
  // the reserved password `invalid` exists to prevent.
  //
  // `wstrust.acceptClientCertificate` (on by default, as
  // `scim.authClientCert` is) turns the whole credential off; the console's
  // WS-Trust page and `GET /admin-api/wstrust` show it, as settings.
  // ---------------------------------------------------------------------------
  private connectionCertificate(connection?): any {
    const { config, credentials, errorCodes, loadTlsClientCertificates,
            log } = this.deps;
    log.debug("Entering WsTrust.connectionCertificate().");
    const socket = connection ? connection.socket : null;
    if (!socket || typeof socket.getPeerCertificate !== 'function' ||
        socket.authorized !== true) {
      log.debug("Leaving WsTrust.connectionCertificate(). No verified " +
                "certificate on this connection.");
      return null;
    }
    if (config.value('wstrust.acceptClientCertificate') === false) {
      log.debug("Leaving WsTrust.connectionCertificate(). " +
                "wstrust.acceptClientCertificate is off.");
      return null;
    }
    const refused = function (code: string, reason: string): any {
      log.debug("Entering refused(). " + code);
      log.info(errorCodes.tag(code) + 'wstrust: the TLS client certificate ' +
               'on this connection was refused as the requester\'s ' +
               'credential: ' + reason);
      log.debug("Leaving refused().");
      return { ok: false, errorCode: code,
               trustFault: 'FailedAuthentication',
               reason: 'The TLS client certificate presented on this ' +
                       'connection was refused: ' + reason };
    };
    const revocation = connection.revocation || null;
    if (revocation && revocation.refused) {
      log.debug("Leaving WsTrust.connectionCertificate(). Refused on " +
                "revocation.");
      return refused('STS-WSTRUST-0034', 'it was refused on revocation (' +
                     String(revocation.why || 'revoked') + ').');
    }
    let gate: any = null;
    let gates: any = null;
    try {
      gates = loadTlsClientCertificates();
      // Any holder form, as for a signer (#1827, above).
      gate = gates.checkSocket(socket, { stored: true,
                                         anyHolderForm: true });
    } catch (e) {
      log.debug("Caught in WsTrust.connectionCertificate(): " +
                ((e && e.message) || e));
      // No certificate authority in this process, so nothing on this socket
      // was issued by one and there is no identity to map it to.
      gate = null;
    }
    if (!gate) {
      log.debug("Leaving WsTrust.connectionCertificate(). No gate.");
      return null;
    }
    const identity = gate.identity || {};
    if (!gate.ok && (gate.error === 'NOT_STORED' ||
                     gate.error === 'STORED_TWICE')) {
      log.debug("Leaving WsTrust.connectionCertificate(). An outside " +
                "certificate, not stored on one entry.");
      return refused(gate.error === 'STORED_TWICE' ? 'STS-WSTRUST-0039'
                                                   : 'STS-WSTRUST-0038',
                     String(gate.why || gate.error) + '.');
    }
    if (gate.ok && !identity.issuedHere && !identity.accepted) {
      log.info('wstrust: a verified TLS client certificate from an anchor ' +
               'this service did not issue is not a WS-Trust credential; ' +
               'only one a realm\'s TLS client or enrollment Issuing CA ' +
               'issued maps to a directory entry.');
      log.debug("Leaving WsTrust.connectionCertificate(). Not ours.");
      return null;
    }
    if (!gate.ok) {
      log.debug("Leaving WsTrust.connectionCertificate(). Not an identity " +
                "here.");
      return refused('STS-WSTRUST-0035', String(gate.why || gate.error) +
                     '.');
    }
    if (!gates.stillHeld(identity)) {
      log.debug("Leaving WsTrust.connectionCertificate(). No longer held.");
      return refused('STS-WSTRUST-0036', 'it was issued to the ' +
                     identity.kind + ' "' + identity.username + '", whose ' +
                     'record no longer lists it.');
    }
    const name = String(identity.username);
    const isClient = identity.kind === 'application';
    if (!isClient && credentials.accountDisabled(name)) {
      log.debug("Leaving WsTrust.connectionCertificate(). Disabled.");
      return refused('STS-WSTRUST-0037', 'it names "' + name + '", whose ' +
                     'account is disabled.');
    }
    log.debug("Leaving WsTrust.connectionCertificate(). The " +
              identity.kind + " " + name + ".");
    return { ok: true, subject: name, kind: 'certificate',
             isClient: isClient,
             method: 'a TLS client certificate',
             certificateSerial: String(identity.serialHex || ''),
             note: identity.stored === true
               ? 'The TLS client certificate on the connection verified, ' +
                 'was not refused on revocation, and is from an outside ' +
                 'certificate authority, stored in userCertificate on the ' +
                 identity.kind + ' "' + name + '" (' +
                 String(identity.dn || '') + ').'
               : 'The TLS client certificate on the connection verified, ' +
                 'was not refused on revocation, and was issued to the ' +
                 identity.kind + ' "' + name + '" by the "' +
                 String((identity.authority && identity.authority.ca) ||
                        '') + '" Issuing CA of this realm.' };
  }

  // The identifier of an assertion presented as the requester's credential
  // (#519): SAML 2.0's `ID`, SAML 1.1's `AssertionID`. The act records it
  // as consumed, so /admin/tokens/credential can join the token this
  // requester was issued for itself to the act it was spent on.
  private assertionIdOf(assertion) {
    const { log } = this.deps;
    log.debug("Entering WsTrust.assertionIdOf().");
    const id = String(assertion.getAttribute('ID') ||
                      assertion.getAttribute('AssertionID') || '');
    log.debug("Leaving WsTrust.assertionIdOf().");
    return id;
  }

  // ---------------------------------------------------------------------------
  // WHO A TOKEN PRESENTED AS THE REQUESTER'S CREDENTIAL MAY BE ADDRESSED TO
  // (#519, rcbj 2026-10-08): "A caller's credential AppliesTo element can
  // either be the audience registered in the application object or a
  // generic audience that references the IdP."
  //
  // A token is about its subject and FOR its audience. Presented as a
  // credential it says "I am the subject", and it may say so only to a party
  // it was addressed to: the subject's own application — a
  // `wstrustAppliesTo` value, the `samlEntityId` or the identifier of that
  // application, and no other audience registered on it: the token a tier
  // was issued for itself — or this IdP. Anything else is a token issued to somebody else: a tier holding a
  // token about a person, addressed to the tier, would otherwise be
  // authenticated AS that person by presenting it in wsse:Security. Product
  // mode, where a credential token is verified at all; '' when it may be
  // used, else the refusal.
  // ---------------------------------------------------------------------------
  private credentialAudienceProblem(audiences: string[], subject, base?,
      req?: any): string {
    const { log } = this.deps;
    log.debug("Entering WsTrust.credentialAudienceProblem(). " + subject);
    const list = (audiences || []).map(function (one) {
      return String(one || '').trim();
    }).filter(function (one) { return !!one; });
    if (list.some((one) => this.isIdpAudience(one, base, req))) {
      log.debug("Leaving WsTrust.credentialAudienceProblem(). This IdP.");
      return '';
    }
    const app: any = this.applicationOf(subject);
    if (app && list.some((one) => {
      return this.appliesToApplication(one) === String(app.identifier);
    })) {
      log.debug("Leaving WsTrust.credentialAudienceProblem(). The " +
                "holder's own application.");
      return '';
    }
    log.debug("Leaving WsTrust.credentialAudienceProblem(). Refused.");
    return 'The token presented as the requester\'s credential is about "' +
      String(subject) + '" and addressed to ' +
      (list.length ? JSON.stringify(list) : 'nobody') + '. In product mode a ' +
      'token is accepted as a credential only when it is addressed to its ' +
      'holder — a wstrustAppliesTo value, the samlEntityId or the ' +
      'identifier of the holder\'s application — or to ' +
      'this identity provider (' +
      JSON.stringify(this.idpAudiences(base, req)) +
      ').';
  }

  // THE NAMES THIS IdP ANSWERS TO AS AN AUDIENCE (#519): the realm's one
  // issuer (#523 — what GET /sts reports, every SAML Issuer and every JWT's
  // `iss`), and the WS-Trust endpoint, `<base>/sts`.
  //
  // WHERE THE BASE WAS READ OFF A REQUEST (the request is on the
  // connection the route hands over), each that is a URL is kept only where
  // it is one of this service's own names (`helpers.ownAudiences()`,
  // 2026-12-30): a pinned base always, development whatever the host, and
  // product only a host this service names itself by, on one of its ports.
  // The endpoint is kept only at its own path, so a base that carried a path
  // of its own names nothing here. A configured name (no base, or an issuer
  // that is not a URL) is kept, and so is a base a caller with no request
  // handed over, which is that caller's own.
  private idpAudiences(base?: string, req?: any): string[] {
    const { log } = this.deps;
    log.debug("Entering WsTrust.idpAudiences().");
    const prefix = String(require('../common/realms').currentPrefix() || '');
    let at = String(base || '');
    if (!at) {
      at = String(config.managementApiBaseUrl() || '')
        .replace(/\/admin-api$/, '') + prefix;
    }
    const issuer = String(this.oauthIssuer(String(base || '')) || '').trim();
    const endpoint = (at.replace(/\/+$/, '') + '/sts').trim();
    const listed = [issuer, endpoint].filter(function (one, i, all) {
      return !!one && all.indexOf(one) === i;
    });
    let out = listed;
    if (base && req) {
      const own = helpers.ownAudiences(req, listed);
      const kept = own.ok ? own.audiences : [];
      out = listed.filter(function (one) {
        let url: URL | null = null;
        try {
          url = new URL(one);
        } catch (e) {
          // Not a URL, so not built from a Host: a configured name.
          log.debug("Caught in WsTrust.idpAudiences(): " +
                    ((e && (e as Error).message) || e));
          url = null;
        }
        if (!url) {
          return true;
        }
        if (kept.indexOf(one) < 0) {
          return false;
        }
        return one !== endpoint || one === issuer ||
          url.pathname === prefix + '/sts';
      });
    }
    log.debug("Leaving WsTrust.idpAudiences(). " + out.length);
    return out;
  }

  private isIdpAudience(value, base?: string, req?: any): boolean {
    const { log } = this.deps;
    log.debug("Entering WsTrust.isIdpAudience().");
    const wanted = String(value || '').trim();
    const yes = !!wanted && this.idpAudiences(base, req).indexOf(wanted) >= 0;
    log.debug("Leaving WsTrust.isIdpAudience(). " + yes);
    return yes;
  }

  // The application a UsernameToken's Username names (#519), when it names
  // no person: by identifier, else by client_id. null for a person's name —
  // a service account of an application's name included — and with no
  // directory to ask, so a process without one reads every name as before.
  private applicationCredentialFor(user) {
    const { log, subjectForName, hasSubjectResolver } = this.deps;
    log.debug("Entering WsTrust.applicationCredentialFor().");
    if (!hasSubjectResolver() || subjectForName(user)) {
      log.debug("Leaving WsTrust.applicationCredentialFor(). A person, or " +
                "no directory to ask.");
      return null;
    }
    const app = this.applicationOf(user);
    log.debug("Leaving WsTrust.applicationCredentialFor(). " +
              (app ? app.identifier : 'Nobody.'));
    return app;
  }

  // An application's UsernameToken (#519): the password against every
  // unexpired client secret the application holds, constant time, in
  // product. Development believes it, as it believes a person's password,
  // except the reserved string `invalid`. The refusal is the one fault a
  // person's wrong password gets (`STS-WSTRUST-0003`), for
  // requesterCredential()'s enumeration rule.
  private applicationSecretCredential(app, user, pass): any {
    const { applications, mode, log, stsCrypto } = this.deps;
    log.debug("Entering WsTrust.applicationSecretCredential(). " +
              app.identifier);
    const refused = {
      ok: false, errorCode: 'STS-WSTRUST-0003',
      trustFault: 'FailedAuthentication',
      reason: 'Authentication failed for user ' + user + '.' };
    if (pass === 'invalid') {
      log.debug("Leaving WsTrust.applicationSecretCredential(). The " +
                "reserved password.");
      return refused;
    }
    // THE SAME LIMIT ON GUESSES AS A PERSON'S PASSWORD HAS, by the same door:
    // a client secret an administrator typed can be as weak as one.
    const websecurity = require('../common/websecurity');
    if (websecurity.doorBlocked('wstrust', null, user)) {
      log.debug("Leaving WsTrust.applicationSecretCredential(). Too many " +
                "failures.");
      return Object.assign({}, refused, { errorCode: 'STS-WSTRUST-0070' });
    }
    if (mode.verifiesCredentials()) {
      const config: any = applications.clientConfigOf(
        this.clientIdOf(app.identifier)) || {};
      const nowS = Math.floor(Date.now() / 1000);
      const live = (Array.isArray(config.client_secrets)
        ? config.client_secrets : []).filter(function (one) {
        return one && one.secret &&
          (!Number(one.expiresAt) || Number(one.expiresAt) > nowS);
      });
      const matched = live.some(function (one) {
        return stsCrypto.constantTimeEquals(String(pass),
                                            String(one.secret));
      });
      if (!matched) {
        log.info('wstrust: the UsernameToken for the application "' +
                 app.identifier + '" matched none of its ' + live.length +
                 ' unexpired client secret(s).');
        websecurity.doorFailed('wstrust', null, user);
        log.debug("Leaving WsTrust.applicationSecretCredential(). " +
                  "Refused.");
        return refused;
      }
      websecurity.doorSucceeded('wstrust', null, user);
    }
    log.debug("Leaving WsTrust.applicationSecretCredential(). The " +
              "application " + app.identifier + ".");
    return { ok: true, subject: String(app.identifier), kind: 'password',
             isClient: true,
             method: 'WS-Security UsernameToken (client secret)',
             note: mode.verifiesCredentials()
               ? 'The password was verified against the application\'s ' +
                 'client secrets.'
               : 'The password is not checked in development mode, except ' +
                 'for the reserved string "invalid".' };
  }

  // The application a token's subject names (#519), for a token presented
  // as the requester's credential: a client subject
  // (`urn:sts:client:<client_id>`) or a bare identifier or client_id, when
  // no person has that name. '' otherwise.
  private applicationNamedBy(sub) {
    const { log, subjectForName, hasSubjectResolver } = this.deps;
    log.debug("Entering WsTrust.applicationNamedBy().");
    const raw = String(sub || '');
    const id = /^urn:sts:client:./.test(raw)
      ? raw.slice('urn:sts:client:'.length) : raw;
    if (!id || (hasSubjectResolver() && subjectForName(id))) {
      log.debug("Leaving WsTrust.applicationNamedBy(). Not an application.");
      return '';
    }
    const app: any = this.applicationOf(id);
    log.debug("Leaving WsTrust.applicationNamedBy(). " +
              (app ? app.identifier : 'None.'));
    return app ? String(app.identifier) : '';
  }

  // The requester's own JWT (#519): a `wsse:BinarySecurityToken` of the JWT
  // value type in the credential's scope and not inside OnBehalfOf / ActAs,
  // which hold somebody else's token.
  private requesterJwtElement(scope) {
    const { log } = this.deps;
    log.debug("Entering WsTrust.requesterJwtElement().");
    const all = scope && scope.getElementsByTagNameNS
      ? scope.getElementsByTagNameNS('*', 'BinarySecurityToken') : [];
    for (let i = 0; i < all.length; i += 1) {
      if (String(all[i].getAttribute('ValueType') || '') === JWT_TOKEN_TYPE &&
          !this.insideAnotherPartysToken(all[i])) {
        log.debug("Leaving WsTrust.requesterJwtElement(). Found.");
        return all[i];
      }
    }
    log.debug("Leaving WsTrust.requesterJwtElement(). None.");
    return null;
  }

  // The subject named in `wst:OnBehalfOf` or `wst:ActAs`, and WHICH OF THE TWO
  // it was. `{ subject: '', element: '' }` when the request delegates nothing.
  //
  // The two used to be collapsed with a `||`, which was right for everything
  // that reads this — the token issued is identical either way, because this
  // service polices nothing — and wrong for /admin/delegation, which is where
  // the difference is the whole point. They are not two spellings of one thing:
  //
  //   * `wst:OnBehalfOf` (1.3 §9.2) asks for a token ABOUT somebody. The
  //     relying party is handed an ordinary sign-in and cannot tell a middle
  //     tier was involved. IMPERSONATION.
  //   * `wst14:ActAs` (1.4 §9.3) is composite by definition: the token is about
  //     the named subject AND says the requester is acting. DELEGATION, and the
  //     element to reach for when the far end must be able to tell.
  //
  // A request carrying BOTH takes OnBehalfOf, which is the order the `||`
  // always had; the row says which one it attributed the act to, so the choice
  // is visible rather than silently made.
  //
  // AND THE IDENTIFIER OF THE TOKEN THAT WAS HANDED IN, which is the one thing
  // here that /admin/tokens/credential cannot do without. That page walks a
  // lineage by joining what an act PRODUCED to what the next act CONSUMED, on
  // the identifier and on nothing else (see credential_graph.js). A chain of
  // OnBehalfOf hops — the assertion one call issues is the assertion the next
  // call delegates with — is exactly the shape it exists to draw, and it was
  // invisible to it until this was read: the act's `consumed` named the
  // requester's WS-Security credential, which this service never issued and
  // cannot name, so every trail stopped one generation in at a wall.
  //
  // Three spellings, because three things can legitimately be inside one of
  // these elements: a SAML 2.0 assertion (`ID`), a SAML 1.1 one
  // (`AssertionID`), and a <wsse:SecurityTokenReference> naming a token by
  // KeyIdentifier rather than carrying it. An element holding none of them
  // yields '', which is not an error — it is the honest "this act consumed
  // something this register cannot name", and the lineage page prints that as a
  // reason rather than as an origin.
  // ---------------------------------------------------------------------------
  // A KERBEROS TOKEN IN ANY SEAT (#658, 2026-11-02).
  //
  // The Web Services Security Kerberos Token Profile 1.1's AP-REQ, in a
  // `wsse:BinarySecurityToken` of one of its six ValueTypes
  // (`kerberos/krb5_tokens.ts`), as the requester's credential, inside
  // OnBehalfOf / ActAs, and in a ValidateTarget. Accepting one is
  // ASYNCHRONOUS — the acceptor decrypts under this service's key and spends
  // the Authenticator across the cluster — so every Kerberos token in the
  // document is accepted FIRST, before anything is read, recorded or
  // decided: by the endpoint (prepareKerberosAt(), beside #521's
  // prepareMessageSignature()), or by handleRst() itself for a caller that
  // reached it without the endpoint, which then answers a Promise for that
  // one request. The verdicts ride in on the connection (`kerberos`), keyed
  // by the token's text, and every seat reads its token's verdict
  // synchronously, as #521's revocation and replay answers are read.
  //
  // ACCEPTING A TOKEN SPENDS IT (the acceptor's replay claim), whatever is
  // decided after. An AP-REQ is good once at any service; a client refused
  // for another reason makes a new Authenticator, as it would anywhere.
  //
  // THE ACCEPTOR'S RULE HOLDS: the ticket must be for THIS service's own SPN
  // (`krb5.servicePrincipal`), so a delegated ticket is one obtained FOR
  // this service by Kerberos delegation, never the user's ticket to the
  // middle tier — see delegatedKerberos() and `ws-trust/CLAUDE.md`.
  // ---------------------------------------------------------------------------
  private kerberosElementsIn(root): any[] {
    const { log } = this.deps;
    log.debug("Entering WsTrust.kerberosElementsIn().");
    const all = root && root.getElementsByTagNameNS
      ? root.getElementsByTagNameNS('*', 'BinarySecurityToken') : [];
    const out = [];
    for (let i = 0; i < all.length; i += 1) {
      if (krb5Tokens.isType(String(all[i].getAttribute('ValueType') || ''))) {
        out.push(all[i]);
      }
    }
    log.debug("Leaving WsTrust.kerberosElementsIn(). " + out.length);
    return out;
  }

  private kerberosTextOf(el): string {
    const { log } = this.deps;
    log.debug("Entering WsTrust.kerberosTextOf().");
    log.debug("Leaving WsTrust.kerberosTextOf().");
    return String((el && el.textContent) || '').replace(/\s+/g, '');
  }

  /**
   * Accepts every Kerberos token in a request, before the request is read.
   *
   * @param doc - the parsed request
   * @returns the verdicts, keyed by each token's text; empty when
   *   `wstrust.acceptKerberos` is off, so every seat refuses
   */
  async prepareKerberosTokens(doc): Promise<any> {
    const { log } = this.deps;
    log.debug("Entering WsTrust.prepareKerberosTokens().");
    const verdicts: any = {};
    if (!krb5Tokens.settingOn('wstrust.acceptKerberos')) {
      log.debug("Leaving WsTrust.prepareKerberosTokens(). " +
                "wstrust.acceptKerberos is off.");
      return verdicts;
    }
    for (const el of this.kerberosElementsIn(doc)) {
      const text = this.kerberosTextOf(el);
      if (!text || verdicts[text]) {
        continue;
      }
      const inside = this.insideAnotherPartysToken(el);
      verdicts[text] = await krb5Tokens.accept(text,
        String(el.getAttribute('ValueType') || ''),
        { via: inside ? 'a Kerberos token inside a WS-Trust request'
                      : 'a WS-Trust requester\'s Kerberos token' });
    }
    log.debug("Leaving WsTrust.prepareKerberosTokens(). " +
              Object.keys(verdicts).length + " token(s).");
    return verdicts;
  }

  // The endpoint's half: the verdicts on the request, for connectionOf().
  private async prepareKerberosAt(req, doc): Promise<void> {
    const { log } = this.deps;
    log.debug("Entering WsTrust.prepareKerberosAt().");
    if (!doc || !this.kerberosElementsIn(doc).length) {
      log.debug("Leaving WsTrust.prepareKerberosAt(). None.");
      return;
    }
    try {
      req.stsKerberosTokens = await this.prepareKerberosTokens(doc);
    } catch (e) {
      // An acceptor that threw accepted nothing: every seat then finds no
      // verdict and refuses (`STS-WSTRUST-0055`), which is the fail-closed
      // answer.
      log.debug("Caught in WsTrust.prepareKerberosAt(): " +
                ((e && e.message) || e));
      req.stsKerberosTokens = {};
    }
    log.debug("Leaving WsTrust.prepareKerberosAt().");
  }

  private kerberosVerdictFor(el, connection): any {
    const { log } = this.deps;
    log.debug("Entering WsTrust.kerberosVerdictFor().");
    const map = connection && connection.kerberos;
    const out = map ? map[this.kerberosTextOf(el)] || null : null;
    log.debug("Leaving WsTrust.kerberosVerdictFor(). " +
              (out ? (out.ok ? 'accepted' : 'refused') : 'none'));
    return out;
  }

  private requesterKerberosElement(scope) {
    const { log } = this.deps;
    log.debug("Entering WsTrust.requesterKerberosElement().");
    const found = this.kerberosElementsIn(scope).filter((el) => {
      return !this.insideAnotherPartysToken(el);
    });
    log.debug("Leaving WsTrust.requesterKerberosElement(). " +
              (found.length ? 'Found.' : 'None.'));
    return found[0] || null;
  }

  private delegatedKerberosElement(element) {
    const { log } = this.deps;
    log.debug("Entering WsTrust.delegatedKerberosElement().");
    const found = this.kerberosElementsIn(element);
    log.debug("Leaving WsTrust.delegatedKerberosElement(). " +
              (found.length ? 'Found.' : 'None.'));
    return found[0] || null;
  }

  // ---------------------------------------------------------------------------
  // THE REQUESTER'S KERBEROS TOKEN (#658), a sixth credential. The ticket's
  // client is the requester: a person by their name (the local realm
  // stripped, as the SPNEGO sign-in strips it), a SERVICE principal as the
  // application whose identifier is its `SPN@REALM` — recorded as a client,
  // with its own token, as #519 records an application — and anybody of
  // another realm whole (`bob@PARTNER.TEST`), holding only the roles granted
  // to that name (#430). Its refusals are `wst:FailedAuthentication`.
  // ---------------------------------------------------------------------------
  private kerberosCredential(el, connection): any {
    const { credentials, log } = this.deps;
    log.debug("Entering WsTrust.kerberosCredential().");
    if (!krb5Tokens.settingOn('wstrust.acceptKerberos')) {
      log.debug("Leaving WsTrust.kerberosCredential(). Off.");
      return { ok: false, errorCode: 'STS-WSTRUST-0054',
               trustFault: 'FailedAuthentication',
               reason: 'A Kerberos token is not accepted here: ' +
                       'wstrust.acceptKerberos is off.' };
    }
    const verdict = this.kerberosVerdictFor(el, connection);
    if (!verdict) {
      log.debug("Leaving WsTrust.kerberosCredential(). Not accepted first.");
      return { ok: false, errorCode: 'STS-WSTRUST-0055',
               trustFault: 'FailedAuthentication',
               reason: 'The Kerberos token was not checked before the ' +
                       'request was read, so it is not believed.' };
    }
    if (!verdict.ok) {
      log.info('wstrust: the requester\'s Kerberos token was refused (' +
               verdict.errorCode + '): ' + verdict.reason);
      log.debug("Leaving WsTrust.kerberosCredential(). Refused.");
      return { ok: false, errorCode: 'STS-WSTRUST-0056',
               trustFault: 'FailedAuthentication', reason: verdict.reason };
    }
    const app = verdict.isService ? this.applicationOf(verdict.name) : null;
    const subject = app ? String(app.identifier) : String(verdict.name);
    if (!verdict.isService && verdict.ownRealm &&
        credentials.accountDisabled(subject)) {
      log.debug("Leaving WsTrust.kerberosCredential(). Disabled.");
      return { ok: false, errorCode: 'STS-WSTRUST-0057',
               trustFault: 'FailedAuthentication',
               reason: 'Authentication failed for ' + subject + '.' };
    }
    log.debug("Leaving WsTrust.kerberosCredential(). " + subject);
    return { ok: true, subject: subject, isClient: !!verdict.isService,
             kind: 'kerberos',
             method: 'a Kerberos token (WS-Security Kerberos Token Profile ' +
                     '1.1)',
             tokenId: String(verdict.keyIdentifier || ''),
             amr: verdict.amr || [], kerberos: verdict,
             note: 'The ticket was accepted by this service\'s Kerberos ' +
                   'acceptor under its own key, in every mode: ' +
                   verdict.method + '.' };
  }

  // ---------------------------------------------------------------------------
  // A KERBEROS TICKET INSIDE OnBehalfOf / ActAs (#658), in Kerberos's own
  // delegation syntax. The ticket is for THIS service's SPN and its client
  // is the subject; HOW the requester came to hold it is the ticket's own
  // record:
  //
  //   * S4U2Proxy (classic or resource-based, after S4U2Self or after a
  //     real sign-in): the PAC's S4U_DELEGATION_INFO, its transited services
  //     in the order they acted, the LAST the party that asked the KDC —
  //     which must be the requester (kerberosChainProblem()). The ones
  //     before it are the prior chain, `delegates` here as everywhere.
  //   * a TGT the subject forwarded: the FORWARDED flag, unconstrained
  //     delegation, which the ticket cannot attribute; the requester must be
  //     trusted for it (`krb5TrustedForDelegation`).
  //   * neither: a ticket the subject made for this service and handed
  //     over. REFUSED IN EVERY MODE (rcbj's decision D2): Kerberos has a
  //     delegation syntax, and a bearer AP-REQ passed along is not it.
  //
  // Whether the protocol transition before an S4U2Proxy hop happened cannot
  // be read off the ticket — this KDC writes no asserted-identity SID — and
  // is on the KDC's own row on /admin/delegation, where S4U2Self is recorded.
  // ---------------------------------------------------------------------------
  private delegatedKerberos(el, element, connection): any {
    const { log } = this.deps;
    log.debug("Entering WsTrust.delegatedKerberos(). " + element);
    const refuse = (code: string, reason: string): any => {
      log.debug("Entering refuse().");
      log.debug("Leaving refuse().");
      return { subject: '', element: element, tokenId: '',
               errorCode: code, trustFault: 'InvalidRequest',
               refused: reason };
    };
    if (!krb5Tokens.settingOn('wstrust.acceptKerberos')) {
      log.debug("Leaving WsTrust.delegatedKerberos(). Off.");
      return refuse('STS-WSTRUST-0054', 'A Kerberos token is not accepted ' +
                    'here: wstrust.acceptKerberos is off.');
    }
    const verdict = this.kerberosVerdictFor(el, connection);
    if (!verdict) {
      log.debug("Leaving WsTrust.delegatedKerberos(). Not accepted first.");
      return refuse('STS-WSTRUST-0055', 'The Kerberos token inside <wst:' +
                    element + '> was not checked before the request was ' +
                    'read, so it is not believed.');
    }
    if (!verdict.ok) {
      log.info('wstrust: the Kerberos token inside <wst:' + element +
               '> was refused (' + verdict.errorCode + '): ' + verdict.reason);
      log.debug("Leaving WsTrust.delegatedKerberos(). Refused.");
      return refuse('STS-WSTRUST-0058', verdict.reason);
    }
    if (verdict.shape === 'none') {
      log.debug("Leaving WsTrust.delegatedKerberos(). Not delegated.");
      return refuse('STS-WSTRUST-0059', 'The Kerberos ticket inside <wst:' +
        element + '> was not obtained by Kerberos delegation: its PAC ' +
        'carries no S4U_DELEGATION_INFO and it is not FORWARDED. A ticket ' +
        'the subject made for this service and handed over is not evidence ' +
        'that anybody may act for them; obtain one by S4U2Proxy to ' +
        'this service, or with a TGT the subject forwarded.');
    }
    const transited = (verdict.transited || []).map(String);
    const prior = verdict.shape === 's4u2proxy' ? transited.slice(0, -1)
                                                 : [];
    const app = verdict.isService ? this.applicationOf(verdict.name) : null;
    const subject = app ? String(app.identifier) : String(verdict.name);
    const now = new Date().toISOString();
    log.debug("Leaving WsTrust.delegatedKerberos(). " + subject + ", " +
              verdict.shape);
    return {
      subject: subject, element: element,
      tokenId: String(verdict.keyIdentifier || ''), tokenKind: 'kerberos',
      // S is the requester's application (D3), set once the requester is
      // known — authenticate().
      audiences: [],
      delegates: prior.map(function (one: string): any {
        return { nameId: krb5Tokens.applicationOfTransited(one),
                 instant: now };
      }),
      kerberos: { shape: verdict.shape,
                  last: transited.length ? transited[transited.length - 1]
                                         : '',
                  verdict: verdict }
    };
  }

  // The chain a delegated Kerberos ticket names must end at the requester
  // (#658), in every mode: the KDC let the LAST transited service obtain it,
  // and a requester presenting a ticket another service obtained is
  // presenting somebody else's delegation. A forwarded ticket names no
  // forwarder, so the requester must be trusted for unconstrained
  // delegation, as the KDC requires of a service a TGT may be forwarded to.
  // Answers `{ requester }` (its application's identifier) or a refusal.
  private kerberosChainProblem(delegatedBy, credential): any {
    const { log } = this.deps;
    log.debug("Entering WsTrust.kerberosChainProblem().");
    const k = delegatedBy.kerberos;
    if (!credential) {
      log.debug("Leaving WsTrust.kerberosChainProblem(). No requester.");
      return { errorCode: 'STS-WSTRUST-0060', trustFault: 'InvalidRequest',
               reason: 'The request delegates with a Kerberos ticket and ' +
                       'presents no credential of its own. A delegated ' +
                       'ticket is evidence only beside the party it was ' +
                       'delegated to.' };
    }
    const requesterApp = this.applicationOf(credential.subject);
    const requesterId = requesterApp ? String(requesterApp.identifier)
                                     : String(credential.subject);
    if (k.shape === 's4u2proxy') {
      const lastId = krb5Tokens.applicationOfTransited(k.last);
      if (!k.last || (lastId !== requesterId &&
                      k.last !== String(credential.subject))) {
        log.debug("Leaving WsTrust.kerberosChainProblem(). Another's.");
        return { errorCode: 'STS-WSTRUST-0060', trustFault: 'InvalidRequest',
                 reason: 'The Kerberos ticket\'s S4U_DELEGATION_INFO names ' +
                         (k.last || 'nobody') + ' as the service that ' +
                         'obtained it, and the requester is ' + requesterId +
                         '. Only the party a ticket was delegated to may ' +
                         'present it.' };
      }
    } else if (k.shape === 'forwarded' &&
               !krb5Tokens.trustedForDelegation(requesterApp)) {
      log.debug("Leaving WsTrust.kerberosChainProblem(). Not trusted.");
      return { errorCode: 'STS-WSTRUST-0061', trustFault: 'RequestFailed',
               reason: 'The Kerberos ticket was bought with a forwarded TGT, ' +
                       'and the requester ' + requesterId + ' is not trusted ' +
                       'for unconstrained delegation ' +
                       '(krb5TrustedForDelegation).' };
    }
    log.debug("Leaving WsTrust.kerberosChainProblem(). " + requesterId);
    return { requester: requesterId };
  }

  // Whether the request arrived over TLS: the socket, or — behind a proxy
  // that terminates it — the base the request was answered at.
  private overTls(options): boolean {
    const { log } = this.deps;
    log.debug("Entering WsTrust.overTls().");
    const socket = options && options.connection
      ? options.connection.socket : null;
    const out = !!(socket && socket.encrypted) ||
      /^https:/i.test(String((options && options.base) || ''));
    log.debug("Leaving WsTrust.overTls(). " + out);
    return out;
  }

  // ---------------------------------------------------------------------------
  // A KERBEROS TOKEN ISSUED (#658): `wst:TokenType` naming one of the six
  // ValueTypes. The ticket is this realm's KDC's (`krb5Tokens.issue()`, over
  // `krb5_kdc.js`'s `mintTicket()`), for the subject, to the Kerberos service
  // the AppliesTo's application is; the Authenticator's subkey is the proof
  // token, `wst:BinarySecret` inside `wst:RequestedProofToken`, sent only
  // over TLS (rcbj's decision D5). What it says of delegation:
  //
  //   * the parties that acted (`delegates`, least to most recent, the
  //     requester last for an ActAs) as S4U_DELEGATION_INFO's transited
  //     services — a Kerberos service by `SPN@REALM`, an application with
  //     no SPN by its identifier (D4) — and the AppliesTo's SPN as its
  //     target; an OnBehalfOf keeps whatever chain the presented token
  //     carried and adds nobody;
  //   * FORWARDABLE as `wst:Forwardable` asks (WS-Trust 1.3 section 9.3; it
  //     defaults to true), never for a protected subject — the KDC's rule —
  //     and evidence for the target's own S4U2Proxy, whose rights the KDC
  //     decides there;
  //   * a forwarded TGT in the Authenticator (GSS_C_DELEG_FLAG and a
  //     KRB-CRED, rcbj's decision D7) when `wst:Delegatable` is true — "the
  //     requested token MAY be delegated" — only to a target trusted for
  //     unconstrained delegation and only for a subject who is not protected.
  //
  // A target in another Kerberos realm is reached through the trusts (D8).
  // Answers the token as buildToken() answers one, or `{ fault }`.
  // ---------------------------------------------------------------------------
  private async issueKerberos(c): Promise<any> {
    const { log, textByLocal } = this.deps;
    log.debug("Entering WsTrust.issueKerberos(). " + c.tokenType);
    const fault = (code: string, trustFault: string, why: string): any => {
      log.debug("Entering fault().");
      log.info('wstrust: refused a Kerberos token — ' + why);
      log.debug("Leaving fault().");
      return { fault: { status: HttpStatus.INTERNAL_SERVER_ERROR, version: c
        .version, errorCode: code,
        // error-code: none — the caller's code rides out on the fault
                        body: this.soapFault(c.version, why, trustFault,
                                             c.trustNs) } };
    };
    if (!krb5Tokens.settingOn('wstrust.issueKerberos')) {
      log.debug("Leaving WsTrust.issueKerberos(). Off.");
      return fault('STS-WSTRUST-0062', 'BadRequest', 'Kerberos tokens are ' +
                   'not issued here: wstrust.issueKerberos is off.');
    }
    if (!this.overTls(c.options)) {
      log.debug("Leaving WsTrust.issueKerberos(). Not over TLS.");
      return fault('STS-WSTRUST-0063', 'InvalidRequest', 'A Kerberos token ' +
                   'is answered with its session key as the proof token, ' +
                   'which is sent only over TLS; this request arrived ' +
                   'without it.');
    }
    // A ticket has nowhere to say that its subject was not verified, and
    // this service accepts one for its own SPN as that person's sign-in.
    if (c.unverified) {
      log.debug("Leaving WsTrust.issueKerberos(). Not a verified subject.");
      return fault('STS-WSTRUST-0095', 'InvalidRequest', 'A Kerberos token ' +
                   'is issued only about somebody a verified token or ' +
                   'credential names.');
    }
    // appliesToApplication() answers the identifier; the entry is read for
    // its SPN and its krb5TrustedForDelegation.
    const appliedTo = c.audience ? this.appliesToApplication(c.audience) : '';
    const application = appliedTo
      ? this.deps.applications.get(appliedTo) : null;
    const target = krb5Tokens.servicePrincipalOf(application) ||
      krb5Tokens.servicePrincipalOf({ identifier: c.audience });
    if (!target) {
      log.debug("Leaving WsTrust.issueKerberos(). No Kerberos target.");
      return fault('STS-WSTRUST-0064', 'BadRequest', 'The AppliesTo "' +
                   String(c.audience || '') + '" is not a Kerberos service: ' +
                   'no application registered for it has an SPN@REALM ' +
                   'identifier or a krb5ServicePrincipalName.');
    }
    // WHO THE TICKET IS FOR. A subject that arrived in a Kerberos ticket of
    // another realm keeps that realm and the PAC its own KDC wrote (SID-
    // filtered on the way in); an application is its own SPN; anybody else
    // is a person of this realm.
    const verdict = c.auth.kerberos ||
      (c.auth.delegation && c.auth.delegation.kerberos) || null;
    let subjectName = String(c.subject || '');
    let subjectRealm = '';
    let carriedPac = null;
    const subjectApp = this.applicationOf(subjectName);
    const subjectSpn = subjectApp ? krb5Tokens.servicePrincipalOf(subjectApp)
                                  : null;
    if (verdict && verdict.ok && !verdict.ownRealm) {
      subjectName = (verdict.components || []).join('/');
      subjectRealm = String(verdict.realm || '');
      carriedPac = verdict.pac || null;
    } else if (subjectSpn) {
      subjectName = subjectSpn.spn;
      subjectRealm = subjectSpn.realm;
    }
    const transitedServices = (c.delegates || []).map((one: any): string => {
      // An agent is named by its own client, as any other party is (#3028).
      const app = this.applicationOf((/^urn:uuid:/i.test(one.nameId) &&
        require('../common/agents').clientOf(one.nameId)) || one.nameId);
      const sp = app ? krb5Tokens.servicePrincipalOf(app) : null;
      return sp ? sp.spn + '@' + sp.realm
                : String(app ? app.identifier : one.nameId);
    });
    // Both are xs:boolean (WS-Trust 1.3 sections 9.3 and 9.4), whose
    // lexical space has `1` and `0` beside `true` and `false` (rcbj on
    // #1579, 2026-11-11: until then `<wst:Delegatable>1` read as false and
    // `<wst:Forwardable>0` as true). Forwardable defaults to true.
    const forwardableText = String(textByLocal(c.doc, 'Forwardable') || '')
      .trim().toLowerCase();
    const forwardable = forwardableText !== 'false' &&
      forwardableText !== '0';
    const delegatableText = String(textByLocal(c.doc, 'Delegatable') || '')
      .trim().toLowerCase();
    const delegatable = delegatableText === 'true' ||
      delegatableText === '1';
    if (delegatable) {
      const realm = subjectRealm || '';
      if (!krb5Tokens.trustedForDelegation(application) ||
          krb5Tokens.isProtected(subjectName.split('/'), realm ||
                                 target.realm)) {
        log.debug("Leaving WsTrust.issueKerberos(). Not delegatable.");
        return fault('STS-WSTRUST-0065', 'RequestFailed', 'wst:Delegatable ' +
                     'asked for a forwarded TGT inside the token, and ' +
                     (krb5Tokens.trustedForDelegation(application)
                       ? String(c.subject) + ' may not be delegated'
                       : 'the AppliesTo\'s application is not trusted for ' +
                         'unconstrained delegation ' +
                         '(krb5TrustedForDelegation)') +
                     '.');
      }
    }
    const minted = await krb5Tokens.issue({
      valueType: c.tokenType,
      subject: { name: subjectName, realm: subjectRealm || undefined },
      target: target,
      delegationInfo: transitedServices.length
        ? { s4u2proxyTarget: target.spn,
            transitedServices: transitedServices }
        : null,
      forwardable: forwardable,
      forwardTgt: delegatable,
      carriedPac: carriedPac,
      lifetimeSeconds: Number(c.lifetimeMin) * 60
    });
    if (!minted.ok) {
      log.info('wstrust: the KDC did not issue a Kerberos ticket (' +
               minted.errorCode + '): ' + minted.reason);
      log.debug("Leaving WsTrust.issueKerberos(). The KDC refused.");
      return fault('STS-WSTRUST-0066', 'RequestFailed', 'The Kerberos ticket ' +
                   'could not be issued: ' + minted.reason + '.');
    }
    const id = 'krb5-' + this.deps.randomId().replace(/[^A-Za-z0-9_-]/g, '');
    const reference = this.tokenReference(krb5Tokens.KEY_IDENTIFIER,
                                          krb5Tokens.BASE64_ENCODING,
                                          minted.keyIdentifier);
    log.debug("Leaving WsTrust.issueKerberos(). " + minted.servicePrincipal);
    return {
      xml: '<wsse:BinarySecurityToken xmlns:wsse="' + WSSE_NS + '" ' +
           'xmlns:wsu="' + WSU_NS + '"' +
           WsModel.attributes('wsse.BinarySecurityToken', {
             id: id, valueType: c.tokenType,
             encodingType: krb5Tokens.BASE64_ENCODING }) + '>' +
           minted.token + '</wsse:BinarySecurityToken>',
      ref: this.requestedReference('attached', reference),
      unattached: this.requestedReference('unattached', reference),
      proof: '<wst:RequestedProofToken>' +
             WsModel.children('wst.RequestedProofToken', {
               binarySecret: '<wst:BinarySecret' +
                 WsModel.attributes('wst.BinarySecret', {
                   type: WsModel.relative('wst.keyType', 'symmetricKey',
                                          c.trustNs) }) + '>' +
                 Buffer.from(minted.sessionKey.key).toString('base64') +
                 '</wst:BinarySecret>' }) + '</wst:RequestedProofToken>',
      tokenType: c.tokenType,
      id: minted.keyIdentifier,
      created: minted.created.toISOString(),
      expires: minted.expires.toISOString(),
      kerberos: minted
    };
  }

  private delegatedTokenId(element) {
    const { log, firstByLocal } = this.deps;
    log.debug("Entering WsTrust.delegatedTokenId().");
    const assertion = firstByLocal(element, 'Assertion');
    if (assertion) {
      const id = assertion.getAttribute('ID') ||
        assertion.getAttribute('AssertionID') || '';
      if (String(id).trim()) {
        log.debug("Leaving WsTrust.delegatedTokenId(). An assertion, " + id +
                  ".");
        return String(id).trim();
      }
    }
    const keyIdentifier = firstByLocal(element, 'KeyIdentifier');
    if (keyIdentifier) {
      const named = (keyIdentifier.textContent || '').trim();
      if (named) {
        log.debug("Leaving WsTrust.delegatedTokenId(). A reference to " +
                  named + ".");
        return named;
      }
    }
    log.debug("Leaving WsTrust.delegatedTokenId(). Nothing here carries an " +
              "identifier.");
    return '';
  }

  private delegatedSubject(doc, jwtIssuer?, connection?): any {
    const { mode, log, firstByLocal } = this.deps;
    log.debug("Entering WsTrust.delegatedSubject().");
    const oboEl = firstByLocal(doc, 'OnBehalfOf');
    const actAsEl = firstByLocal(doc, 'ActAs');
    const obo = oboEl || actAsEl;
    if (!obo) {
      log.debug("Leaving WsTrust.delegatedSubject(). Nothing is delegated.");
      return { subject: '', element: '', tokenId: '' };
    }
    const element = oboEl ? 'OnBehalfOf' : 'ActAs';
    // A KERBEROS TICKET IN KERBEROS'S OWN DELEGATION SYNTAX (#658), read
    // before the other kinds: see delegatedKerberos(). An assertion inside
    // still wins, as it does over a JWT.
    const kerberosEl = firstByLocal(obo, 'Assertion') ? null
      : this.delegatedKerberosElement(obo);
    if (kerberosEl) {
      const fromKerberos = this.delegatedKerberos(kerberosEl, element,
                                                  connection);
      fromKerberos.both = !!(oboEl && actAsEl);
      log.debug("Leaving WsTrust.delegatedSubject(). A Kerberos ticket via " +
                element + ".");
      return fromKerberos;
    }
    // A JWT THIS STS ISSUED, in the BinarySecurityToken its own RSTR carries
    // it in (#477). WS-Trust 1.3 section 9.2 and 1.4 section 9.3 put a
    // security token in either element and name no kind, so a JWT is read
    // the way an assertion is — see delegatedJwt(). An assertion inside
    // wins where an element somehow carries both, as it always did.
    const jwtEl = firstByLocal(obo, 'Assertion') ? null
      : this.delegatedJwtElement(obo);
    if (jwtEl) {
      const fromJwt = this.delegatedJwt(jwtEl, element, jwtIssuer);
      fromJwt.both = !!(oboEl && actAsEl);
      log.debug("Leaving WsTrust.delegatedSubject(). A JWT via " + element +
                ".");
      return fromJwt;
    }
    // PRODUCT: the token being delegated WITH must be an assertion this STS
    // issued and that is still valid — a bare UsernameToken or an unsigned
    // assertion inside <wst:OnBehalfOf> is a name anybody can type, and the
    // token this request asks for would be ABOUT that name. See
    // checkedAssertion().
    if (mode.verifiesCredentials()) {
      const inner = firstByLocal(obo, 'Assertion');
      if (!inner) {
        log.debug("Leaving WsTrust.delegatedSubject(). Product: no assertion " +
                  "to delegate with.");
        return { subject: '', element: element, tokenId: '',
                 errorCode: 'STS-WSTRUST-0008',
                 trustFault: 'InvalidRequest',
                 refused: 'The <wst:' + element + '> carries no SAML ' +
                          'assertion. In product mode a delegated subject ' +
                          'must be carried in an assertion this security ' +
                          'token service issued, because a name alone is not ' +
                          'evidence of anybody.' };
      }
      const checked = this.checkedAssertion(inner,
                                       'token inside <wst:' + element + '>');
      const standing = checked.ok ? this.assertionStandingProblem(inner,
        String(checked.subject || ''), jwtIssuer) : null;
      if (standing) {
        log.debug("Leaving WsTrust.delegatedSubject(). Product: the " +
                  "delegated assertion no longer stands.");
        return { subject: '', element: element, tokenId: '',
                 refused: standing.reason, errorCode: standing.errorCode,
                 trustFault: 'InvalidRequest' };
      }
      if (!checked.ok) {
        log.debug("Leaving WsTrust.delegatedSubject(). Product: the " +
                  "delegated token was refused.");
        // The requester authenticated; what is wrong is a token the
        // REQUEST carries, so `wst:InvalidRequest` rather than
        // FailedAuthentication — and `wst:ExpiredData` for an expired one
        // (#183).
        return { subject: '', element: element, tokenId: '',
                 refused: checked.reason,
                 errorCode: checked.errorCode,
                 trustFault: checked.trustFault || 'InvalidRequest' };
      }
      log.debug("Leaving WsTrust.delegatedSubject(). Product: " +
                checked.subject + " via " + element + ".");
      // READ FROM THE ASSERTION THAT VERIFIED (2026-12-22), never from the
      // element around it: an Audience or a Delegate beside the assertion is
      // the requester's own word, and it reached the delegation policy as
      // the application the assertion was issued for.
      return { subject: checked.subject, element: element,
               unverified: AssertionSubject.unverified(inner),
               both: !!(oboEl && actAsEl),
               tokenId: String(inner.getAttribute('ID') ||
                               inner.getAttribute('AssertionID') || '').trim(),
               tokenKind: 'assertion',
               audiences: this.delegatedAudiences(inner),
               delegates: this.delegatedDelegates(inner) };
    }
    // DEVELOPMENT believes the NameID of an assertion that does not verify,
    // and asks of one that does what product asks: see
    // assertionStandingProblem().
    const devInner = firstByLocal(obo, 'Assertion');
    const devChecked = devInner ? this.checkedAssertion(devInner,
      'token inside <wst:' + element + '>') : null;
    const devStanding = devChecked && devChecked.ok
      ? this.assertionStandingProblem(devInner,
          String(devChecked.subject || ''), jwtIssuer) : null;
    if (devStanding) {
      log.debug("Leaving WsTrust.delegatedSubject(). The delegated " +
                "assertion no longer stands.");
      return { subject: '', element: element, tokenId: '',
               refused: devStanding.reason, errorCode: devStanding.errorCode,
               trustFault: 'InvalidRequest' };
    }
    const nameId = firstByLocal(obo, 'NameID') ||
      firstByLocal(obo, 'NameIdentifier');
    const named = (nameId && (nameId.textContent || '').trim()) ||
      'delegated-subject';
    const tokenId = this.delegatedTokenId(obo);
    log.debug("Leaving WsTrust.delegatedSubject(). " + named + " via " +
              element + ".");
    return { subject: named, element: element, both: !!(oboEl && actAsEl),
             unverified: !devChecked || !devChecked.ok ||
               devChecked.subject !== named ||
               AssertionSubject.unverified(devInner),
             tokenId: tokenId, tokenKind: 'assertion',
             audiences: this.delegatedAudiences(obo),
             delegates: this.delegatedDelegates(obo) };
  }

  // ---------------------------------------------------------------------------
  // A JWT INSIDE OnBehalfOf OR ActAs (#477, 2026-10-06).
  //
  // WS-Trust names no kind of token for either element: 1.3 section 9.2's
  // OnBehalfOf and 1.4 section 9.3's ActAs each hold "a security token or
  // wsse:SecurityTokenReference". Until #477 only a SAML assertion was read
  // there, so a chain whose response tokens were JWTs stopped at its first
  // hop: product refused the JWT (`STS-WSTRUST-0008`, "no SAML assertion"),
  // and development read no NameID and delegated for `delegated-subject`.
  //
  // THE SAME FOOTING AS AN ASSERTION (`checkedAssertion()`), for the same
  // reason: the smallest real answer to "which issuer is trusted" is this
  // STS. So the token is the `wsse:BinarySecurityToken` this STS's own RSTR
  // carries a JWT in (ValueType `urn:ietf:params:oauth:token-type:jwt`),
  // and in PRODUCT it must verify with this realm's own key, be inside its
  // own `exp` / `nbf` (`oauth2.clockSkewS`, via `verifyJws()`), carry this
  // realm's issuer (its OAuth issuer, #480, #523) — and
  // name a person this directory holds by its `urn:uuid:` subject.
  // Development reads it unverified and believes it, as it believes a
  // NameID. What the rest of the request needs is read off it as an
  // assertion's is: the subject, S (its `aud`), the prior delegates (its
  // `act`, innermost first: least to most recent) and the identifier the
  // act consumed (its `jti`). Nothing about the decision or the token issued
  // changes; WS-Trust's processing reads one more kind of token.
  // ---------------------------------------------------------------------------
  private delegatedJwtElement(element) {
    const { log } = this.deps;
    log.debug("Entering WsTrust.delegatedJwtElement().");
    const all = element && element.getElementsByTagNameNS
      ? element.getElementsByTagNameNS('*', 'BinarySecurityToken') : [];
    for (let i = 0; i < all.length; i += 1) {
      if (String(all[i].getAttribute('ValueType') || '') === JWT_TOKEN_TYPE) {
        log.debug("Leaving WsTrust.delegatedJwtElement(). Found.");
        return all[i];
      }
    }
    log.debug("Leaving WsTrust.delegatedJwtElement(). None.");
    return null;
  }

  private delegatedJwt(jwtEl, element, jwtIssuer?): any {
    const { log } = this.deps;
    log.debug("Entering WsTrust.delegatedJwt(). " + element);
    const read = this.readOwnJwt(String(jwtEl.textContent || '').trim(),
                                 'JWT inside <wst:' + element + '>',
                                 jwtIssuer);
    if (!read.ok) {
      log.debug("Leaving WsTrust.delegatedJwt(). Refused.");
      return { subject: '', element: element, tokenId: '',
               errorCode: read.errorCode,
               trustFault: read.expired ? 'ExpiredData' : 'InvalidRequest',
               refused: read.reason };
    }
    const claims = read.claims;
    if (claims.sts_origin) {
      // An RSTR has nowhere to say where the work began (#3028).
      log.debug("Leaving WsTrust.delegatedJwt(). It began elsewhere.");
      return { subject: '', element: element, tokenId: '',
               errorCode: 'STS-AGENT-0632', trustFault: 'InvalidRequest',
               refused: 'The JWT is of work that began at another issuer, ' +
                 'which only the token endpoint exchanges.' };
    }
    const audiences = [].concat(claims.aud === undefined ? [] : claims.aud)
      .map(String).filter(function (one) { return !!one; });
    log.debug("Leaving WsTrust.delegatedJwt(). " + (read.subject ||
              'delegated-subject') + ".");
    return { subject: read.subject || 'delegated-subject', element: element,
             tokenKind: 'JWT', unverified: !!read.unverified,
             subjectKind: !read.subject ? ''
               : (read.isClient ? 'application' : 'person'),
             tokenId: String(claims.jti || ''), audiences: audiences,
             delegates: this.delegatesInAct(claims.act),
             mayAct: this.verifiedMayAct(String(jwtEl.textContent || '')
               .trim(), claims),
             agentToken: this.verifiedClaims(String(jwtEl.textContent || '')
               .trim(), claims) };
  }

  // ---------------------------------------------------------------------------
  // RFC 8693 SECTION 4.4's `may_act` ON THE DELEGATED JWT (#747).
  //
  // The claim is the SUBJECT's statement of who may act for them, and the
  // token exchange refuses, in every mode, a subject token whose `may_act`
  // names somebody other than the actor (the policy's `may-act` rule).
  // Until #747 WS-Trust read a JWT inside OnBehalfOf / ActAs (#477) and put
  // neither fact to the policy, so the token's own "no" was not heard here.
  // Read on the exchange's terms: ONLY off a token that VERIFIES with this
  // realm's own key — a claim in a token nobody verified is not the
  // subject's word. Product verified it in readOwnJwt(); development reads
  // the JWT unverified for its subject, so it is verified here for this
  // claim alone, as the token endpoint verifies a subject_token in either
  // mode and believes `may_act` only when that succeeded. A SAML assertion
  // carries no such claim and is decided as before. Null for none.
  // ---------------------------------------------------------------------------
  private verifiedMayAct(token, claims): any {
    const { log } = this.deps;
    log.debug("Entering WsTrust.verifiedMayAct().");
    const verified = this.verifiedClaims(token, claims);
    const mayAct = verified && verified.may_act &&
      typeof verified.may_act === 'object' ? verified.may_act : null;
    log.debug("Leaving WsTrust.verifiedMayAct(). " +
              (mayAct ? 'A claim.' : 'None.'));
    return mayAct;
  }

  // The claims of a delegated JWT this realm's own key signed, or null: what
  // `may_act` and an agent's relationship (#3028) are read off. Development
  // reads the rest of a JWT unverified, and neither of those from one.
  private verifiedClaims(token, claims): any {
    const { mode, log } = this.deps;
    log.debug("Entering WsTrust.verifiedClaims().");
    let verified: any = mode.verifiesCredentials() ? claims : null;
    if (!verified) {
      try {
        verified = helpers.verifyOwnJws(token);
      } catch (e) {
        log.debug("Caught in WsTrust.verifiedClaims(): " +
                  ((e && e.message) || e));
        verified = null;
      }
    }
    log.debug("Leaving WsTrust.verifiedClaims(). " + !!verified);
    return verified;
  }

  // A JWT presented to this STS, in either seat — the requester's credential
  // (#519) or the token inside OnBehalfOf / ActAs (#477) — read as
  // delegatedJwt()'s header above describes: in PRODUCT verified with this
  // realm's own key, within its exp / nbf, carrying the realm's OAuth issuer
  // and naming a person this directory holds; in development decoded and
  // believed. `what` names the seat for the refusal; `expired` lets the seat
  // answer `wst:ExpiredData`. The subject is the username, '' when the
  // token names nobody this directory holds (development only).
  private readOwnJwt(token, what, jwtIssuer?): any {
    const { mode, log } = this.deps;
    log.debug("Entering WsTrust.readOwnJwt(). " + what);
    let claims: any = null;
    // In every mode: development would read it for its name (#3028).
    if (helpers.isTransactionToken(token)) {
      log.debug("Leaving WsTrust.readOwnJwt(). A Transaction Token.");
      return { ok: false, errorCode: 'STS-AGENT-0657',
               reason: 'The ' + what + ' is a Transaction Token, which is ' +
                       'no credential.' };
    }
    if (mode.verifiesCredentials()) {
      try {
        claims = helpers.verifyOwnJws(token);
      } catch (e) {
        log.debug("Caught in WsTrust.readOwnJwt(): " +
                  ((e && e.message) || e));
        const message = String((e && e.message) || e);
        if (/expired/i.test(message)) {
          log.debug("Leaving WsTrust.readOwnJwt(). Product: expired.");
          return { ok: false, expired: true, errorCode: 'STS-WSTRUST-0027',
                   reason: 'The ' + what + ' has expired (' +
                           message + ').' };
        }
        log.debug("Leaving WsTrust.readOwnJwt(). Product: it did not " +
                  "verify.");
        return { ok: false, errorCode: 'STS-WSTRUST-0026',
                 reason: 'The ' + what + ' does not verify with this ' +
                         'security token service\'s own key (' + message +
                         '). In product mode a JWT is accepted only if this ' +
                         'STS issued it.' };
      }
      // The issuer this STS's JWTs carry since #480: the realm's OAuth
      // issuer. An access token the authorization server issued carries it
      // too, under the same key — the realm is one issuer.
      const issuer = String(jwtIssuer || this.oauthIssuer(''));
      if (!claims || String(claims.iss || '') !== issuer) {
        log.debug("Leaving WsTrust.readOwnJwt(). Product: another issuer.");
        return { ok: false, errorCode: 'STS-WSTRUST-0026',
                 reason: 'The ' + what + ' was issued by "' +
                         String(claims && claims.iss) + '", not by this ' +
                         'security token service ("' + issuer + '").' };
      }
      // A DOCUMENT OF ANOTHER KIND, signed by this service, is no credential
      // here (#1559, ASVS 5.0.0 9.2.2), whoever it names: isOwnToken() is
      // the one answer, Validate's too.
      if (!this.isOwnToken(token, claims)) {
        log.debug("Leaving WsTrust.readOwnJwt(). Another kind of token.");
        return { ok: false, errorCode: 'STS-WSTRUST-0026',
                 reason: 'The ' + what + ' is a kind of token this service ' +
                         'does not accept as a credential.' };
      }
    } else {
      try {
        claims = JSON.parse(Buffer.from(token.split('.')[1] || '',
                                        'base64url').toString('utf8'));
      } catch (e) {
        log.debug("Caught in WsTrust.readOwnJwt(): " +
                  ((e && e.message) || e));
        // Development reads what it can; a JWT it cannot read names nobody.
        claims = {};
      }
    }
    // AN AGENT'S TOKEN IS READ AGAIN AT EVERY USE (#3028): one whose
    // delegation, agent or execution session has ended is no credential.
    const agentCode = require('../oauth-oidc/agent_renewal').ended(claims);
    if (agentCode) {
      log.debug("Leaving WsTrust.readOwnJwt(). Its delegation or session " +
                "has ended.");
      return { ok: false, errorCode: agentCode,
               reason: 'The ' + what + ' was issued on a delegation or an ' +
                       'execution session that has ended.' };
    }
    const standing = this.standingProblem(token, claims, what);
    if (standing) {
      log.debug("Leaving WsTrust.readOwnJwt(). It no longer stands.");
      return standing;
    }
    // A person by their `urn:uuid:` subject; else (#519) an application by
    // its client subject, which is what an application's own JWT carries.
    const person = this.nameOfSubject(String(claims.sub || ''));
    const application = person ? ''
      : this.applicationNamedBy(String(claims.sub || ''));
    const subject = person || application ||
      (mode.verifiesCredentials() ? '' : String(claims.name || ''));
    if (!subject && mode.verifiesCredentials()) {
      log.debug("Leaving WsTrust.readOwnJwt(). It names nobody.");
      return { ok: false, errorCode: 'STS-WSTRUST-0028',
               reason: 'The ' + what + '\'s sub "' +
                       String(claims.sub || '') + '" names nobody this ' +
                       'directory holds.' };
    }
    log.debug("Leaving WsTrust.readOwnJwt(). " + (subject || 'nobody') + ".");
    return { ok: true, claims: claims, subject: subject,
             unverified: !(person || application) ||
               claims.sts_unverified_subject === true ||
               (!mode.verifiesCredentials() &&
                !this.verifiesHere(token, claims)),
             isClient: !!application };
  }

  // Whether a JWT development read verifies with this realm's own key and is
  // a token: what product asks before it reads one.
  private verifiesHere(token, claims): boolean {
    const { log } = this.deps;
    log.debug("Entering WsTrust.verifiesHere().");
    let out = false;
    try {
      out = !!helpers.verifyOwnJws(token) && this.isOwnToken(token, claims);
    } catch (e) {
      log.debug("Caught in WsTrust.verifiesHere(): " +
                ((e && e.message) || e));
      out = false;
    }
    log.debug("Leaving WsTrust.verifiesHere(). " + out);
    return out;
  }

  // WHETHER A JWT THIS REALM SIGNED IS A TOKEN, and not another signed
  // document. The realm's key signs more than tokens: a Logout Token, a
  // Command Token, a signed introspection or UserInfo response, a software
  // statement, a JARM response, a request object, a client assertion for a
  // partner, a transaction token. Each verifies, and none is a token anybody
  // is asked to accept as one. A token's header `typ` is an access token's
  // (RFC 9068's `at+jwt`), a plain `JWT` (an ID Token, and an access token
  // from before RFC 9068) or `dpop+id_token` (an ID Token bound to a DPoP
  // key); it has a subject (a JARM response and a software statement name
  // none), no `events` (a Logout Token or a SET) and no `vc` or `vct` (a
  // verifiable credential, which is the holder's to present). With a plain
  // header it says `Bearer`, or it is an ID Token, which always has a `jti`
  // and names its client in `azp`. A GNAP access token is not one of these:
  // its `iss` is its grant endpoint and its `typ` `gnap-at+jwt`, and
  // WS-Trust has never taken one; a token encrypted to a resource server
  // does not verify here at all.
  private isOwnToken(token, claims): boolean {
    const { log } = this.deps;
    log.debug("Entering WsTrust.isOwnToken().");
    let typ = '';
    try {
      typ = String(JSON.parse(Buffer.from(token.split('.')[0] || '',
        'base64url').toString('utf8')).typ || '');
    } catch (e) {
      log.debug("Caught in WsTrust.isOwnToken(): " +
                ((e && e.message) || e));
      typ = '?';
    }
    const kind = typ.trim().toLowerCase().replace(/^application\//, '');
    const idToken = claims.typ === undefined && !!claims.azp && !!claims.jti;
    const named = kind === 'at+jwt' ||
      (['', 'jwt'].indexOf(kind) >= 0 &&
       (claims.typ === 'Bearer' || idToken)) ||
      (kind === 'dpop+id_token' && idToken);
    const answer = named && claims.events === undefined &&
      claims.vc === undefined && claims.vct === undefined &&
      !!String(claims.sub || '');
    log.debug("Leaving WsTrust.isOwnToken(). " + answer);
    return answer;
  }

  // A JWT THIS REALM SIGNED IS A CREDENTIAL ONLY WHILE IT STILL STANDS. A
  // signature says who issued it and nothing about now: the token may have
  // been revoked, its person disabled or their registration blocked, or the
  // sign-on session it was issued on ended. Asked as every other door that
  // takes this realm's access token asks (`common/token_standing.ts`), in
  // the realm that signed it, which is this one. Of a token that VERIFIES:
  // product verified it above; development believes an unverified one
  // whole, and asks of one that verifies, as the token exchange asks of a
  // subject_token it verified. What cannot be read is not assumed to stand.
  // Null where nothing is wrong, else the refusal readOwnJwt() answers.
  private standingProblem(token, claims, what): any {
    const { mode, log } = this.deps;
    log.debug("Entering WsTrust.standingProblem().");
    const verified = mode.verifiesCredentials() ? claims
      : this.verifiedClaims(token, null);
    if (!verified) {
      log.debug("Leaving WsTrust.standingProblem(). Not verified.");
      return null;
    }
    const TokenStanding = require('../common/token_standing');
    const reason = TokenStanding.refusal(verified,
      String(require('../common/realms').currentId()));
    if (reason === 'unreadable') {
      log.debug("Leaving WsTrust.standingProblem(). Unreadable.");
      return { ok: false, errorCode: 'STS-WSTRUST-0090',
               reason: 'Whether the ' + what + ' still stands could not ' +
                       'be read.' };
    }
    if (reason) {
      log.debug("Leaving WsTrust.standingProblem(). " + reason + ".");
      return { ok: false, errorCode: 'STS-WSTRUST-0089',
               reason: 'The ' + what + ' no longer stands: it was ' +
                       'revoked, its account is disabled or may not sign ' +
                       'in, or the session it was issued on has ended.' };
    }
    log.debug("Leaving WsTrust.standingProblem(). It stands.");
    return null;
  }

  // ---------------------------------------------------------------------------
  // IN A CELLS DEPLOYMENT, WHAT CANNOT BE ASKED HERE IS NOT ASSUMED (#98).
  // A Validate is served where it arrived, or at its requester's home
  // (homeNameOf()), and neither is the home of the person the token in the
  // ValidateTarget is about: a person is RESIDENT in one cell, and the token
  // register and the sign-on sessions are each cell's own
  // (`persistence/tiers.js`). Asked of a cell that does not hold them,
  // "disabled?" answers no and "the session?" has nothing to look up, so
  // the token would be answered valid on facts nobody read. True where the
  // token's subject (`sub`, or the assertion's `name`) is neither held here
  // nor an application: the caller refuses it as unreadable (`0090`), never
  // as valid. The token register is not asked: this service's own WS-Trust
  // JWTs are signed without a record there, and a record may have been
  // evicted, so a missing one would refuse a good token in its own cell.
  // Always false in a single-cell deployment.
  // ---------------------------------------------------------------------------
  private standingElsewhere(sub, name): boolean {
    const { log } = this.deps;
    log.debug("Entering WsTrust.standingElsewhere().");
    if (!cells.isMulti()) {
      log.debug("Leaving WsTrust.standingElsewhere(). One cell.");
      return false;
    }
    const subject = String(sub || '');
    const named = String(name || '');
    const held = (subject && helpers.nameForSubject(subject)) ||
      (named && helpers.subjectForName(named)) ||
      this.applicationNamedBy(subject || named);
    const out = !held;
    log.debug("Leaving WsTrust.standingElsewhere(). " + out + ".");
    return out;
  }

  // THE REALM'S NAME AT THE CONFIGURED BASE, where one is pinned: a custom
  // listener's advertised management base or `global.publicBaseUrl`, with
  // the realm's prefix, as IssuerNames.issuer() names it. An assertion this
  // realm issued carries the name of the base it was issued at; with a
  // pinned base that is one name whatever host a request used, and without
  // one an assertion issued under one host name and presented under
  // another is refused (`0094`). '' where nothing is pinned. With
  // `global.publicBaseUrl` set, the name at the request's own base is this
  // one already (`helpers.baseUrlOf()` pins every base to it), so this adds
  // a name only where the management API is advertised on a listener of
  // its own (`wstrust_jwt_standing.js` R4 holds either way).
  private pinnedIssuer(): string {
    const { config, log } = this.deps;
    log.debug("Entering WsTrust.pinnedIssuer().");
    let pinned = '';
    try {
      pinned = String(require('../common/listener_map')
        .advertisedBase('management-api') || '');
    } catch (e) {
      log.debug("Caught in WsTrust.pinnedIssuer(): " +
                ((e && e.message) || e));
      pinned = '';
    }
    pinned = (pinned || String(config.value('global.publicBaseUrl') || ''))
      .trim().replace(/\/+$/, '');
    const out = pinned ? String(IssuerNames.issuer(pinned + String(
      require('../common/realms').currentPrefix() || '')) || '') : '';
    log.debug("Leaving WsTrust.pinnedIssuer(). " + (out || 'None.'));
    return out;
  }

  // Whether a ValidateTarget holds more than one token: more than one
  // element in it, or more than one assertion or BinarySecurityToken
  // anywhere inside it (an assertion in another's Advice is a second one).
  private severalTokens(target): boolean {
    const { log } = this.deps;
    log.debug("Entering WsTrust.severalTokens().");
    let elements = 0;
    const children = target.childNodes || [];
    for (let i = 0; i < children.length; i++) {
      if (children[i] && children[i].nodeType === 1) {
        elements += 1;
      }
    }
    const out = elements > 1 ||
      target.getElementsByTagNameNS('*', 'Assertion').length > 1 ||
      target.getElementsByTagNameNS('*', 'BinarySecurityToken').length > 1;
    log.debug("Leaving WsTrust.severalTokens(). " + out + ".");
    return out;
  }

  // A SAML ASSERTION IN A ValidateTarget IS VALID ONLY WHERE THIS REALM
  // ISSUED IT AND IT STILL STANDS, in every mode: a Validate that answers
  // valid for what it did not check misleads a client in development too.
  //
  //   1. checkedAssertion(): the signature, over this element, under any
  //      generation of this realm's XML key; the Conditions within
  //      `oauth2.clockSkewS`; and a subject (`0093`).
  //   2. assertionStandingProblem(), as in the other two seats, and with
  //      the subject's entry asked as well: the Issuer (`0094`), not
  //      revoked, a SessionIndex session still live, the person not
  //      disabled and still in the directory (`0089`); unreadable, or in a
  //      deployment of several cells held in another, `0090`.
  //
  // Null where it is valid.
  private validatedAssertionProblem(assertion, issuer):
      { errorCode: string, reason: string, unreadable?: boolean } | null {
    const { log } = this.deps;
    log.debug("Entering WsTrust.validatedAssertionProblem().");
    const checked = this.checkedAssertion(assertion,
                                          'assertion in the ValidateTarget');
    if (!checked.ok) {
      log.debug("Leaving WsTrust.validatedAssertionProblem(). Unverified.");
      return { errorCode: 'STS-WSTRUST-0093', reason: checked.reason };
    }
    const standing = this.assertionStandingProblem(assertion,
      String(checked.subject || ''), issuer, true);
    log.debug("Leaving WsTrust.validatedAssertionProblem(). " +
              (standing ? standing.errorCode : 'It stands.'));
    return standing;
  }

  // ---------------------------------------------------------------------------
  // WHAT A VERIFIED ASSERTION OF THIS REALM IS ASKED BEFORE ANYTHING IS DONE
  // WITH IT, in every seat it can be presented in: the requester's
  // credential (messageCredential()), the subject of OnBehalfOf or ActAs
  // (delegatedSubject()), and a ValidateTarget (validatedAssertionProblem()).
  // One method, so a seat cannot ask less than another: a signature says
  // who issued an assertion and nothing about now.
  //
  //   1. The Issuer is this realm's one name (#523), at the request's base or
  //      at the realm's own, which is what every assertion this service
  //      issues carries — WS-Trust's, SAML SSO's and WS-Federation's (`0094`).
  //   2. Not revoked: `admin_stats.isAssertionRevoked()`, one read of the
  //      register of revocations by assertion ID, which every process and
  //      node shares (`0089`).
  //   3. A SessionIndex that names a sign-on session, rather than the
  //      assertion's own ID (WS-Trust's own), still live (`0089`).
  //   4. With `entry`, the subject still has an entry — a person or an
  //      application (`0089`): Validate's question is whether the
  //      assertion is still good, and one about a deleted person is not.
  //   5. `common/token_standing.ts`'s facts of the person: not disabled,
  //      a registration that signs in (`0089`).
  //
  // What cannot be read is `0090`, `unreadable`, and never assumed to stand.
  // `issuer` is the name at the request's base; the realm's own is added.
  // Null where it stands.
  // ---------------------------------------------------------------------------
  private assertionStandingProblem(assertion, subject, issuer, entry?):
      { errorCode: string, reason: string, unreadable?: boolean } | null {
    const { firstByLocal, log } = this.deps;
    log.debug("Entering WsTrust.assertionStandingProblem().");
    const saml2 = String(assertion.namespaceURI || '') === SAML2_ASSERTION_NS;
    const issuerEl = saml2 ? firstByLocal(assertion, 'Issuer') : null;
    const said = String(saml2 ? (issuerEl && issuerEl.textContent) || ''
      : assertion.getAttribute('Issuer') || '').trim();
    const ended = { errorCode: 'STS-WSTRUST-0089',
                    reason: 'The assertion no longer stands: it was ' +
                            'revoked, its person is disabled, deleted or ' +
                            'may not sign in, or the session it was issued ' +
                            'on has ended.' };
    const unreadable = { errorCode: 'STS-WSTRUST-0090', unreadable: true,
                         reason: 'Whether the assertion still stands could ' +
                                 'not be read.' };
    let gone = false;
    let sub = '';
    try {
      const names = [String(issuer || ''),
                     String(IssuerNames.issuer('') || ''),
                     this.pinnedIssuer()].filter(function (one) {
        return !!one;
      });
      if (!said || names.indexOf(said) < 0) {
        log.debug("Leaving WsTrust.assertionStandingProblem(). Another " +
                  "issuer.");
        return { errorCode: 'STS-WSTRUST-0094',
                 reason: 'The assertion was issued by "' + said + '", not ' +
                         'by this security token service ("' + issuer +
                         '").' };
      }
      const id = this.assertionIdOf(assertion);
      gone = !!id && !!stats.isAssertionRevoked(saml2 ? 'SAML 2.0'
        : 'SAML 1.1', id);
      const statement = saml2 ? firstByLocal(assertion, 'AuthnStatement')
        : null;
      const index = statement
        ? String(statement.getAttribute('SessionIndex') || '').trim() : '';
      gone = gone || (!!index && index !== id &&
        !require('../oauth-oidc/oauth2').sessionIsLive(index, subject));
      sub = String(helpers.subjectForNameOrThrow(subject) || '');
      if (entry && this.standingElsewhere('', subject)) {
        log.debug("Leaving WsTrust.assertionStandingProblem(). Held in " +
                  "another cell.");
        return unreadable;
      }
      gone = gone || (!!entry && !sub && !this.applicationNamedBy(subject));
      // Issued about somebody else than whoever has the name now.
      const about = require('../saml/assertion_subject').isAbout(id, sub);
      gone = gone || about === false ||
        // Nor does it stand where neither it nor a session says whose it is.
        (about === null && !!sub && (!index || index === id));
    } catch (e) {
      log.debug("Caught in WsTrust.assertionStandingProblem(): " +
                ((e && e.message) || e));
      log.debug("Leaving WsTrust.assertionStandingProblem(). Unreadable.");
      return unreadable;
    }
    if (gone) {
      log.debug("Leaving WsTrust.assertionStandingProblem(). Ended.");
      return ended;
    }
    const TokenStanding = require('../common/token_standing');
    const reason = TokenStanding.refusal({ sub: sub, username: subject },
      String(require('../common/realms').currentId()));
    if (reason === 'unreadable') {
      log.debug("Leaving WsTrust.assertionStandingProblem(). Unreadable.");
      return unreadable;
    }
    log.debug("Leaving WsTrust.assertionStandingProblem(). " +
              (reason || 'It stands.'));
    return reason ? ended : null;
  }

  // A JWT OF THIS SERVICE IN A ValidateTarget IS VALID ONLY WHILE IT STILL
  // STANDS. It verifies under this realm's own key and is within its exp,
  // in every mode — Validate is the question whether it does — and then
  // `common/token_standing.ts` is asked what the other doors ask of it
  // (as standingProblem() does). The answer to a token that fails is a
  // wst:Status of invalid; `unreadable` is not an answer about the token,
  // so the request is refused instead of saying either. Null where it is
  // valid.
  private validatedJwtProblem(token, issuer?):
      { errorCode: string, reason: string, unreadable?: boolean } | null {
    const { log } = this.deps;
    log.debug("Entering WsTrust.validatedJwtProblem().");
    let claims: any = null;
    try {
      claims = helpers.verifyOwnJws(token);
    } catch (e) {
      log.debug("Caught in WsTrust.validatedJwtProblem(): " +
                ((e && e.message) || e));
      claims = null;
    }
    if (!claims) {
      log.debug("Leaving WsTrust.validatedJwtProblem(). Not verified.");
      return { errorCode: 'STS-WSTRUST-0091',
               reason: 'The token does not verify with this security token ' +
                       'service\'s own key, or it has expired.' };
    }
    // OF THIS REALM'S ISSUER, AND A TOKEN, NOT ANOTHER SIGNED DOCUMENT
    // (isOwnToken()). The `iss` is what readOwnJwt() asks in product (#480).
    const names = [String(issuer || ''), String(this.oauthIssuer('') || '')];
    const ofThisIssuer = !!claims.iss &&
      names.indexOf(String(claims.iss)) >= 0;
    const aToken = this.isOwnToken(token, claims);
    if (!ofThisIssuer || !aToken) {
      log.debug("Leaving WsTrust.validatedJwtProblem(). " +
                (ofThisIssuer ? "Not a token." : "Another issuer."));
      return { errorCode: 'STS-WSTRUST-0091',
               reason: ofThisIssuer
                 ? 'The JWT is not a token: it is another kind of document ' +
                   'this security token service signs.'
                 : 'The token was issued by "' + String(claims.iss || '') +
                   '", not by this security token service.' };
    }
    let elsewhere = true;
    try {
      elsewhere = this.standingElsewhere(claims.sub, '');
    } catch (e) {
      log.debug("Caught in WsTrust.validatedJwtProblem(): " +
                ((e && e.message) || e));
      elsewhere = true;
    }
    const TokenStanding = require('../common/token_standing');
    const reason = elsewhere ? 'unreadable' : TokenStanding.refusal(claims,
      String(require('../common/realms').currentId()));
    if (reason === 'unreadable') {
      log.debug("Leaving WsTrust.validatedJwtProblem(). Unreadable.");
      return { errorCode: 'STS-WSTRUST-0090', unreadable: true,
               reason: 'Whether the token still stands could not be read.' };
    }
    if (reason) {
      log.debug("Leaving WsTrust.validatedJwtProblem(). " + reason + ".");
      return { errorCode: 'STS-WSTRUST-0089',
               reason: 'The token no longer stands: it was revoked, its ' +
                       'account is disabled or may not sign in, or the ' +
                       'session it was issued on has ended.' };
    }
    log.debug("Leaving WsTrust.validatedJwtProblem(). It stands.");
    return null;
  }

  // What is wrong with an agent's JWT inside a ValidateTarget (#3028), or null
  // for one that stands and for a token that is no agent's.
  private agentTokenProblem(token):
      { errorCode: string, reason: string } | null {
    const { log } = this.deps;
    log.debug("Entering WsTrust.agentTokenProblem().");
    let claims: any = null;
    try {
      claims = JSON.parse(Buffer.from(token.split('.')[1] || '',
                                      'base64url').toString('utf8'));
    } catch (e) {
      log.debug("Caught in WsTrust.agentTokenProblem(): " +
                ((e && e.message) || e));
    }
    if (!claims || (!claims.relationshipId && !claims.sessionId &&
        !claims.sts_agent &&
        !require('../oauth-oidc/agent_renewal').former(claims))) {
      log.debug("Leaving WsTrust.agentTokenProblem(). No agent's.");
      return null;
    }
    const verified = this.verifiedClaims(token, null);
    if (!verified) {
      log.debug("Leaving WsTrust.agentTokenProblem(). Not verified.");
      return { errorCode: 'STS-WSTRUST-0026',
               reason: 'The token does not verify with this security token ' +
                       'service\'s own key, or it has expired.' };
    }
    const code = require('../oauth-oidc/agent_renewal').ended(verified);
    log.debug("Leaving WsTrust.agentTokenProblem(). " + (code || 'Stands.'));
    return code ? { errorCode: code,
                    reason: 'The delegation or the execution session the ' +
                            'token was issued on has ended.' } : null;
  }

  // ---------------------------------------------------------------------------
  // THE KEY A REQUESTER'S JWT NAMES (RFC 7800 `cnf`).
  //
  // A JWT that names a key is a credential only together with proof of that
  // key, here as at every other door of this realm. One bound to a client
  // certificate (`x5t#S256`, RFC 8705 section 3) is proved by the connection
  // being made with it; the thumbprint is compared, and whether the chain
  // verifies is not asked, as `mtls.checkBinding()` does not. Every other
  // member (`jkt`, `jwk`, `kid`) needs a proof a SOAP request has no place
  // for, so it is refused rather than passed over. Product only, on claims
  // readOwnJwt() verified: development believes the token whole.
  //
  // Answers '' where nothing is owed or it was proved, else the sentence.
  // ---------------------------------------------------------------------------
  private unprovedConfirmation(claims, connection?): string {
    const { loadMtls, log } = this.deps;
    log.debug("Entering WsTrust.unprovedConfirmation().");
    const cnf = claims ? claims.cnf : undefined;
    if (cnf === undefined || cnf === null) {
      log.debug("Leaving WsTrust.unprovedConfirmation(). Not bound.");
      return '';
    }
    const members = typeof cnf === 'object' ? Object.keys(cnf) : [];
    if (members.length !== 1 || members[0] !== 'x5t#S256') {
      log.debug("Leaving WsTrust.unprovedConfirmation(). Another key.");
      return 'The JWT presented as the requester\'s credential is bound to ' +
             'a key (cnf) that a WS-Trust request cannot prove. Present a ' +
             'token that is not bound, or one bound to the client ' +
             'certificate of this connection.';
    }
    const socket = connection ? connection.socket : null;
    const problem = loadMtls().checkBinding(claims, { socket: socket }, true,
                                            'JWT');
    log.debug("Leaving WsTrust.unprovedConfirmation(). " +
              (problem ? 'Not proved.' : 'Proved.'));
    return problem ? String(problem.description) : '';
  }

  // A person's username from the `urn:uuid:` subject this service gave them.
  private nameOfSubject(sub) {
    const { log } = this.deps;
    log.debug("Entering WsTrust.nameOfSubject().");
    const name = helpers.nameForSubject(sub);
    log.debug("Leaving WsTrust.nameOfSubject().");
    return name;
  }

  // An RFC 8693 `act` chain as the delegates list an assertion's Delegation
  // Restriction gives (least to most recent): innermost first, each `sub`
  // read back to the name the rest of this module uses — an application's
  // identifier for a client subject (`urn:sts:client:<client_id>` or the
  // bare client_id, #476), a person's username for a `urn:uuid:` one.
  private delegatesInAct(act) {
    const { applications, log } = this.deps;
    log.debug("Entering WsTrust.delegatesInAct().");
    const chain = [];
    let level = act;
    // Bounded, as `OAuth2Server.priorActChain()` is: RFC 8693 bounds the
    // nesting by nothing.
    for (let depth = 0; level && typeof level === 'object' && depth < 64;
         depth += 1) {
      chain.unshift(String(level.sub || ''));
      level = level.act;
    }
    const out = chain.filter(function (one) { return !!one; })
      .map((sub) => {
        const clientId = /^urn:sts:client:./.test(sub)
          ? sub.slice('urn:sts:client:'.length) : sub;
        const app: any = applications.forClientId(clientId) ||
          applications.get(clientId);
        if (app) {
          return { nameId: String(app.identifier), format: '', instant: '' };
        }
        const person = this.nameOfSubject(sub);
        return { nameId: person || sub,
                 format: person ? WsModel.term('saml2.nameIdFormat',
                                               'unspecified') : '',
                 instant: '' };
      });
    log.debug("Leaving WsTrust.delegatesInAct(). " + out.length);
    return out;
  }

  // #186: the parties the delegated assertion already says ACTED — its SAML
  // V2.0 Delegation Restriction's <del:Delegate> NameIDs, least to most
  // recent, as that profile orders them — so an ActAs of an ActAs token
  // keeps the chain, as RFC 8693's `act` nests.
  private delegatedDelegates(element) {
    const { log } = this.deps;
    log.debug("Entering WsTrust.delegatedDelegates().");
    const out = [];
    const all = element && element.getElementsByTagNameNS
      ? element.getElementsByTagNameNS(
        WsModel.term('saml2.condition', 'delegationNamespace'), 'Delegate')
      : [];
    for (let i = 0; i < all.length; i += 1) {
      const nameIds = all[i].getElementsByTagNameNS('*', 'NameID');
      const nameId = nameIds.length
        ? String(nameIds[0].textContent || '').trim() : '';
      if (nameId) {
        out.push({ nameId: nameId,
                   format: String(nameIds[0].getAttribute('Format') || ''),
                   instant: String(all[i].getAttribute('DelegationInstant') ||
                                   '') });
      }
    }
    // #522: a SAML 1.1 assertion names them in its `delegates` attribute,
    // which carries no instant — the parties, in order, and nothing more.
    const attrs = !out.length && element && element.getElementsByTagNameNS
      ? element.getElementsByTagNameNS('*', 'Attribute') : [];
    for (let i = 0; i < attrs.length; i += 1) {
      if (attrs[i].getAttribute('AttributeName') === DELEGATES_ATTRIBUTE &&
          attrs[i].getAttribute('AttributeNamespace') ===
            DELEGATES_NAMESPACE) {
        const values = attrs[i].getElementsByTagNameNS('*', 'AttributeValue');
        for (let j = 0; j < values.length; j += 1) {
          const nameId = String(values[j].textContent || '').trim();
          if (nameId) {
            out.push({ nameId: nameId, format: '', instant: '' });
          }
        }
      }
    }
    log.debug("Leaving WsTrust.delegatedDelegates(). " + out.length);
    return out;
  }

  // #186: the audiences the delegated assertion is restricted to — SAML 2.0's
  // <saml:Audience> and SAML 1.1's <saml:Audience> under
  // AudienceRestrictionCondition alike — which is S, the application the
  // assertion was issued for. Empty when it names none.
  private delegatedAudiences(element) {
    const { log } = this.deps;
    log.debug("Entering WsTrust.delegatedAudiences().");
    const out = [];
    const all = element && element.getElementsByTagNameNS
      ? element.getElementsByTagNameNS('*', 'Audience') : [];
    for (let i = 0; i < all.length; i += 1) {
      const text = String(all[i].textContent || '').trim();
      if (text && out.indexOf(text) < 0) {
        out.push(text);
      }
    }
    log.debug("Leaving WsTrust.delegatedAudiences(). " + out.length);
    return out;
  }

  // Who this request is from, who the token it asks for is about, and whether
  // the credential presented was accepted.
  //
  // TWO identities can be in one request and BOTH are recorded, which is the
  // part that used to be wrong: a request carrying a UsernameToken AND an
  // OnBehalfOf returned at the delegation branch before it had looked at the
  // UsernameToken, so the requester — the one party here that actually
  // presented a credential — was recorded nowhere and grew no directory entry.
  // The delegated subject is still what the token is ABOUT, and is still what
  // this returns as the subject.
  //
  // Every accepted credential goes through stats.recordAuthentication(), which
  // is this service's single authentication funnel: it is what the admin
  // console's users page counts, what the audit log writes an `authentication`
  // row from, and what the embedded LDAP directory grows a
  // `uid=<name>,ou=users` entry from. A path that accepts a credential without
  // calling it is a person who authenticated here and is in none of the three.
  // `connection` (#1046) is the request's `{ socket, revocation }`, for the
  // TLS client certificate — the fourth credential; absent, as from an
  // in-process caller of handleRst(), there is none.
  private authenticate(doc, jwtIssuer?, base?, audience?, connection?) {
    const { stats, mode, log } = this.deps;
    log.debug("Entering WsTrust.authenticate().");
    const credential = this.requesterCredential(doc, jwtIssuer, base,
                                                connection);
    if (credential && !credential.ok) {
      // THE REFUSED ATTEMPT ON THE PERSON'S PAGE (rcbj, 2026-11-16): the
      // name the credential gave — a UsernameToken's Username, or the
      // subject a refusal names — with the refusal's code; nothing is
      // counted and nobody is created. A credential that named nobody is
      // nobody's attempt.
      this.recordRefusedRequester(doc, credential, audience);
      log.debug("Leaving WsTrust.authenticate(). The credential was refused.");
      return { ok: false, reason: credential.reason,
               errorCode: credential.errorCode,
               trustFault: credential.trustFault };
    }
    if (credential) {
      // An application (#519) is recorded as a client, which is what keeps
      // the directory from growing a person of its name.
      // The AppliesTo is WS-Trust's name for the application. The
      // attempts tab matches wstrustAppliesTo. Not client_id: seen()
      // records the sighting where the token is issued, and the funnel
      // would count it again.
      stats.recordAuthentication(Object.assign({
        presented: credential.subject, protocol: 'WS-Trust',
        method: credential.method, note: credential.note,
        application: String(audience || '')
      }, credential.isClient ? { isClient: true } : {}));
    }
    const delegatedBy = this.delegatedSubject(doc, jwtIssuer, connection);
    if (delegatedBy.refused) {
      log.debug("Leaving WsTrust.authenticate(). The delegated token was " +
                "refused.");
      return { ok: false, reason: delegatedBy.refused,
               errorCode: delegatedBy.errorCode,
               trustFault: delegatedBy.trustFault };
    }
    const delegated = delegatedBy.subject;
    // A DELEGATED KERBEROS TICKET NAMES WHO DELEGATED (#658), and in every
    // mode that party must be the requester: see kerberosChainProblem(). S
    // is the requester's own application (rcbj's decision D3), so the
    // WS-Trust hop continues the Kerberos chain rather than restarting it.
    if (delegated && delegatedBy.kerberos) {
      const chain = this.kerberosChainProblem(delegatedBy, credential);
      if (chain.errorCode) {
        log.debug("Leaving WsTrust.authenticate(). The Kerberos chain does " +
                  "not end at the requester.");
        return { ok: false, reason: chain.reason, errorCode: chain.errorCode,
                 trustFault: chain.trustFault };
      }
      delegatedBy.audiences = [chain.requester];
    }
    // PRODUCT: A DELEGATION NEEDS A REQUESTER. Development issues a token about
    // somebody for a request that presented no credential of its own — the gap
    // the delegation register draws on purpose. In product the requester is the
    // one party a delegation must be attributable to, so a request with nobody
    // in that seat is refused before anything is recorded.
    if (delegated && !credential && mode.verifiesCredentials()) {
      log.debug("Leaving WsTrust.authenticate(). Product: a delegation with " +
                "no requester credential.");
      return { ok: false, errorCode: 'STS-WSTRUST-0009',
               trustFault: 'FailedAuthentication',
               reason: 'This request delegates (<wst:' + delegatedBy.element +
                       '>) and presents no credential of its own. In product ' +
                       'mode the requester must authenticate — a WS-Security ' +
                       'UsernameToken, a SAML assertion or JWT this ' +
                       'security token service issued, a WS-Security ' +
                       'signature over the request, or a TLS client ' +
                       'certificate this realm issued — before a token ' +
                       'about somebody else is issued to it.' };
    }
    if (delegated) {
      // THE DELEGATED SUBJECT IS NOT RECORDED HERE (#183). It used to be,
      // on this line, which is above the delegation policy — so a refused
      // OnBehalfOf or ActAs still put its subject on /admin/users as
      // somebody seen, for an act the policy had said no to.
      // handleRst() records them once the policy has allowed the act (see
      // recordDelegatedSubject()); the requester's own row, above, stays
      // here, because the requester DID authenticate whatever is decided
      // after.
      log.debug("Leaving WsTrust.authenticate(). Delegated request " +
                "(OnBehalfOf/ActAs).");
      // `delegation` carries what /admin/delegation needs and nothing else
      // reads: WHICH element it was, and WHO presented a credential of their
      // own — the requester, who is the intermediary of the chain and is the
      // one party this function's `subject` deliberately does not name.
      // handleRst() records the act once the token exists; recording it here
      // would claim a credential that a later failure would have meant nobody
      // held.
      return {
        ok: true, subject: delegated, kind: 'delegated',
        unverified: !!delegatedBy.unverified,
        delegation: {
          element: delegatedBy.element,
          both: !!delegatedBy.both,
          requester: credential ? credential.subject : '',
          requesterMethod: credential ? credential.method : '',
          // #3028: a person or an application, where the token said which.
          requesterKind: credential && credential.isClient &&
            credential.kind !== 'assertion' ? 'application' : '',
          subjectKind: delegatedBy.subjectKind || '',
          // #519: the identifier of the requester's own token, where its
          // credential was one this STS issued (an assertion or a JWT).
          requesterTokenId: credential ? String(credential.tokenId || '') :
            '',
          // The identifier of the token that was delegated WITH, where it
          // carried one. handleRst() records it as what the act consumed, which
          // is what lets /admin/tokens/credential walk a chain of these hops
          // back to the sign-in that started it. See delegatedTokenId().
          tokenId: delegatedBy.tokenId || '',
          // #479: an assertion or a JWT, for the act's consumed-token note.
          tokenKind: delegatedBy.tokenKind || '',
          // #186: S — the audiences the delegated assertion is restricted
          // to, the application it was issued for.
          audiences: delegatedBy.audiences || [],
          // #186: the parties the delegated assertion says already acted.
          delegates: delegatedBy.delegates || [],
          // #747: the verified delegated JWT's may_act, null for none; and
          // the issuer of the requester's own JWT credential, '' for any
          // other credential, which mayActNames() compares a claim's `iss`
          // with.
          mayAct: delegatedBy.mayAct || null,
          requesterIssuer: credential ? String(credential.issuer || '') : '',
          // #3028: the verified delegated JWT's own claims, which say what
          // relationship and session an agent's token was issued on.
          agentToken: delegatedBy.agentToken || null,
          // The execution session the RST named, or ''.
          agentSession: (this.deps.textByLocal(doc, 'AgentSession') || '')
            .trim(),
          // #658: the accepted Kerberos ticket the subject was delegated
          // with, null for any other token — its PAC is what a Kerberos
          // token issued for a subject of another realm carries.
          kerberos: delegatedBy.kerberos ? delegatedBy.kerberos.verdict : null
        }
      };
    }
    if (credential) {
      log.debug("Leaving WsTrust.authenticate(). Accepted for " +
                credential.subject + ".");
      // #1046: `isClient` so an application's certificate signs nobody in
      // (handleRst()'s `signIn`), as `/tls/sign-in` starts no session for
      // one.
      return { ok: true, subject: credential.subject, kind: credential.kind,
               unverified: !!credential.unverified,
               isClient: !!credential.isClient,
               // #658: what a Kerberos ticket said of the authentication,
               // and the accepted ticket itself.
               amr: credential.amr || null,
               kerberos: credential.kerberos || null };
    }
    // PRODUCT: NO CREDENTIAL, NO TOKEN (2026-09-12). Everything below this line
    // is development's — and it is also what made a Renew with no credential
    // issue a token for whoever its RenewTarget named, because that branch in
    // handleRst() starts from the `anonymous` this returns. Refusing here
    // closes both, and Validate and Cancel with them: every operation
    // authenticates above the branch on the operation, which is this file's
    // rule.
    if (mode.verifiesCredentials()) {
      log.debug("Leaving WsTrust.authenticate(). Product: no credential was " +
                "presented.");
      return { ok: false, errorCode: 'STS-WSTRUST-0010',
               trustFault: 'FailedAuthentication',
               reason: 'No credential was presented. In product mode every ' +
                       'WS-Trust operation requires one in the wsse:Security ' +
                       'header — a WS-Security UsernameToken verified ' +
                       'against the directory, a SAML assertion or JWT ' +
                       'this security token service issued, or a ' +
                       'WS-Security signature over the request — or a TLS ' +
                       'client certificate this realm issued on the ' +
                       'connection.' };
    }
    // No credential — lenient (anonymous), so a "None" credential still issues.
    //
    // Deliberately NOT recorded as an authentication: no userid was presented,
    // so there is nothing to record. The assertion this issues names
    // `anonymous`, and the users page picks that up from the assertion instead
    // — as a subject something was issued to and who never authenticated, which
    // is exactly what happened.
    log.debug("Leaving WsTrust.authenticate(). No credential was presented; " +
              "treating as anonymous.");
    return { ok: true, subject: 'anonymous', kind: 'none', unverified: true };
  }

  // ---------------------------------------------------------------------------
  // HOW THE REQUESTER AUTHENTICATED, AS THE SAML 2.0 CLASS THE ASSERTION STATES
  // (2026-09-12).
  //
  // The assertion this STS issued used to carry PasswordProtectedTransport for
  // every request — the builder's default, and nobody passed anything else — so
  // an ANONYMOUS request, a delegation and an exchanged assertion were all
  // signed as a password sign-in. That is wrong in every mode. Now:
  //
  //   UsernameToken    PasswordProtectedTransport, exactly as before
  //   SAML assertion   PreviousSession — "authenticated to an authentication
  //                    authority at some point in the past", which is precisely
  //                    what an assertion presented as a credential proves
  //   TLS client cert  TLSClient (#1046) — the HANDSHAKE's certificate, which
  //                    is what that class names; X509 is a signature at the
  //                    message level, which is not what was verified
  //   signed message   X509 (#521) — "the principal authenticated by means
  //                    of a digital signature where the key was validated as
  //                    part of an X.509 Public Key Infrastructure", which is
  //                    the message-level signature exactly
  //   OnBehalfOf/ActAs unspecified: the subject presented nothing here
  //   nothing          unspecified
  // ---------------------------------------------------------------------------
  private authnContextOf(auth) {
    const { authnContext, log } = this.deps;
    log.debug("Entering WsTrust.authnContextOf().");
    if (auth && auth.kind === 'certificate') {
      log.debug("Leaving WsTrust.authnContextOf(). TLSClient.");
      return authnContext.AC_TLS_CLIENT;
    }
    if (auth && auth.kind === 'signature') {
      log.debug("Leaving WsTrust.authnContextOf(). X509.");
      return authnContext.AC_X509;
    }
    // #658: a Kerberos ticket — SAML 2.0's Kerberos class, SAML 1.1's
    // urn:ietf:rfc:1510 through the builder's mapping.
    if (auth && auth.kind === 'kerberos') {
      log.debug("Leaving WsTrust.authnContextOf(). Kerberos.");
      return authnContext.AC_KERBEROS;
    }
    if (auth && auth.kind === 'password') {
      log.debug("Leaving WsTrust.authnContextOf().");
      return authnContext.AC_PASSWORD_PROTECTED;
    }
    if (auth && auth.kind === 'assertion') {
      log.debug("Leaving WsTrust.authnContextOf().");
      return WsModel.term('saml2.authnContext', 'previousSession');
    }
    log.debug("Leaving WsTrust.authnContextOf().");
    return authnContext.AC_UNSPECIFIED;
  }

  // THE RFC 8176 METHODS OF THE REQUESTER'S OWN AUTHENTICATION (#1046), in
  // the one place the session, the door's risk facts and a JWT about the
  // requester read them: `pwd` for a UsernameToken, `swk` for a TLS client
  // certificate — RFC 8176's software-secured key, which is what
  // `/tls/sign-in` says, since this service cannot know the key is in
  // hardware — and none for an assertion or a JWT, which is evidence of an
  // earlier sign-in rather than of a credential presented now.
  private amrOf(auth): string[] {
    const { log } = this.deps;
    log.debug("Entering WsTrust.amrOf().");
    const kind = auth ? String(auth.kind || '') : '';
    // #658: a Kerberos ticket says what the KDC checked, in its own flags
    // and indicators (krb5Tokens.factorsFor(), the SPNEGO sign-in's rule).
    if (kind === 'kerberos') {
      const said = (auth.amr || []).map(String);
      log.debug("Leaving WsTrust.amrOf(). " + said.join(','));
      return said;
    }
    // #521: a signed message is a proof of possession of a key, as the
    // handshake's is — `swk` too.
    const out = kind === 'certificate' || kind === 'signature' ? ['swk']
      : (kind === 'assertion' || kind === 'none' || kind === 'delegated'
        ? [] : ['pwd']);
    log.debug("Leaving WsTrust.amrOf(). " + out.join(','));
    return out;
  }

  // A REFUSED REQUESTER'S ATTEMPT (rcbj, 2026-11-16), for authenticate().
  // Never throws: the fault is the answer whatever this does.
  private recordRefusedRequester(doc, credential, audience?): void {
    const { stats, log, textByLocal } = this.deps;
    log.debug("Entering WsTrust.recordRefusedRequester().");
    try {
      // The requester's own, never one inside an OnBehalfOf or a target:
      // the refusal would be recorded against somebody who sent nothing.
      const ut = doc
        ? this.firstOwnedByRequester(this.credentialScope(doc),
                                     'UsernameToken') : null;
      const presented = String(credential.presented || credential.subject ||
                               (ut ? textByLocal(ut, 'Username') : '') || '');
      if (presented) {
        stats.recordRefusedAuthentication({ presented: presented,
          protocol: 'WS-Trust',
          method: credential.method ||
                  (ut ? 'WS-Security UsernameToken' : 'WS-Security token'),
          errorCode: credential.errorCode || '',
          codedElsewhere: true,
          application: String(audience || ''),
          note: String(credential.trustFault || 'refused') });
      }
    } catch (e) {
      log.debug("Caught in WsTrust.recordRefusedRequester(): " +
                ((e && e.message) || e));
      // The refusal stands whether or not its row could be written.
    }
    log.debug("Leaving WsTrust.recordRefusedRequester().");
  }

  // THE DELEGATED SUBJECT ON /admin/users (#183), once the delegation policy
  // has allowed the act — or, in development, said only that it WOULD have
  // refused it. With what it is said plainly: the subject named in an
  // OnBehalfOf presented no credential of their own here; something else
  // asked for a token about them. The users page prints the method, so the
  // row is not mistaken for a sign-in.
  //
  // It still goes ahead of the role gate and the JWT-subject check, because
  // in development this funnel is what grows their directory entry
  // (`ldap.autocreateUsers`) and both of those read it. Product creates
  // nobody here, so in product the order only decides whether a refusal
  // leaves a row — and the delegation policy's, the one this was about,
  // no longer does.
  private recordDelegatedSubject(subject: string, audience?: string): void {
    const { stats, log } = this.deps;
    log.debug("Entering WsTrust.recordDelegatedSubject().");
    stats.recordAuthentication({
      presented: subject, protocol: 'WS-Trust',
      method: 'OnBehalfOf / ActAs (delegated)',
      application: String(audience || ''),
      note: 'The requester named this subject; the subject presented ' +
            'nothing. The delegation policy allowed the requester to act ' +
            'for them, or — in development — said it would have refused ' +
            'and was not enforced (#108, #186).'
    });
    log.debug("Leaving WsTrust.recordDelegatedSubject().");
  }

  /**
   * The agent projection of an OnBehalfOf or ActAs request (#3028).
   *
   * `protocol` is `wstrust` and `element` is the element the request
   * carried. A client id is not an agent id. A person's `urn:uuid:` is
   * handed over as a directory DN, so the exchange's form check does
   * not treat every person as an agent. A requester that is already an
   * agent DN or urn stays that agent, and the register is not asked.
   * Otherwise the client id `clientIdOf` already returned — not a
   * value read from SOAP, the RST or the AppliesTo — is asked of the
   * register. One agent holding that OAuth credential is the
   * delegate and the person is the delegator. The client id stays
   * the credential. No holder is today's issuance. Two holders, or a
   * lookup that cannot be read, refuse before `evaluate`, because
   * falling through would issue as though no agent had authenticated.
   * When an agent was named, that same client id is asked of the
   * host index. One host is `evaluate`'s second argument. None, or
   * two, is today's call with no host. A SOAP element is not a host.
   * The execution session is the projection's, as at every door: the
   * one `<wst:AgentSession>` named, or the one it settled.
   * Read `ok` before `applies`: a
   * refusal has `applies` true and is not issued. `applies === false`
   * keeps today's token. The confirmation is the intersection. The
   * situation, the subject, the actor and the relationship id are
   * copied onto it only when each is a non-empty string. An object,
   * a blank and a missing field are left off. A refusal and a
   * projection that does not apply do not carry them. An RST has no
   * transaction to approve, so the policy refuses a delegation that asks
   * for an approval.
   *
   * @param auth - `authenticate()`'s answer
   * @param audience - the AppliesTo
   * @param tokenTypeReq - the requested token type
   * @returns whether to keep today's token, fault, or issue the
   *   intersection
   */
  private projectDelegation(auth, audience: string,
      tokenTypeReq): AgentProjectionAnswer {
    const { log, errorCodes } = this.deps;
    log.debug("Entering WsTrust.projectDelegation().");
    const held = auth.delegation || {};
    const element = held.element === 'OnBehalfOf' ? 'OnBehalfOf' : 'ActAs';
    const jwt = !krb5Tokens.isType(tokenTypeReq) &&
      this.tokenTypeAsked(tokenTypeReq) === JWT_TOKEN_TYPE;
    const scope = jwt ?
      this.configuredScope(this.appliesToApplication(audience)) : '';
    const subject = String(auth.subject || '').trim();
    const requester = String(held.requester || '').trim();
    const clientId = this.clientIdOf(requester);
    const requesterAgent = this.agentParty(requester) &&
      requester !== clientId;
    const subjectAgent = this.agentParty(subject) && subject !== clientId;
    // The requester's OAuth client id is a credential, not an agent.
    // It is the id clientIdOf already took from the registered
    // application, not a value read from SOAP, the RST or the
    // AppliesTo. An agent DN or urn already named stays that agent,
    // so this lookup does not run. One holder is the delegate and
    // the person is the delegator. None leaves today's issuance.
    // Two holders, or a lookup that throws, refuse before evaluate.
    // Falling through would issue as though no agent had
    // authenticated.
    let oauthAgent = '';
    let ownerRefused = false;
    if (!requesterAgent && clientId) {
      try {
        const agents = require('../common/agents');
        const owner = agents.agentForOauthClient(clientId);
        if (!owner || owner.ok !== true) {
          ownerRefused = true;
        } else if (typeof owner.agentId === 'string') {
          const named = owner.agentId.trim();
          if (named) {
            oauthAgent = named;
          }
        }
      } catch (e) {
        // The register could not say whether this client is an
        // agent's credential. That is not an ordinary requester.
        log.debug("Caught in WsTrust.projectDelegation(): " +
          ((e && e.message) || e));
        ownerRefused = true;
      }
    }
    if (ownerRefused) {
      const refused: AgentProjectionAnswer = {
        ok: false, applies: true, errorCode: 'STS-AGENT-0105',
        why: 'The agent projection refused this request.',
        confirmation: null
      };
      log.debug("Leaving WsTrust.projectDelegation(). Refused.");
      return refused;
    }
    const agentId = requesterAgent ? requester
      : (oauthAgent ? oauthAgent
        : (subjectAgent ? subject : ''));
    let delegator = '';
    let delegate = '';
    if (agentId && agentId === subject) {
      delegator = this.partyName(requester, requesterAgent,
                                 held.requesterKind);
      delegate = subject;
    } else if (agentId) {
      delegator = this.partyName(subject, subjectAgent, held.subjectKind);
      delegate = agentId;
    }
    const input: Record<string, unknown> = {
      protocol: 'wstrust',
      element: element,
      sessionId: String(held.agentSession || ''),
      exchangeId: String(held.tokenId || ''),
      expiresAt: Number(held.agentToken && held.agentToken.exp) || undefined
    };
    const namedSubject = subjectAgent ? subject
      : this.partyName(subject, false, held.subjectKind) || subject;
    if (namedSubject && !/^urn:uuid:/i.test(namedSubject)) {
      input[element] = namedSubject;
    }
    if (clientId) {
      input.requester = clientId;
    } else if (requester && !requesterAgent) {
      input.requester = requester;
    }
    if (agentId && agentId !== clientId && agentId !== input.requester) {
      input.agentId = agentId;
    }
    if (requesterAgent) {
      input.actor = requester;
    }
    if (audience) {
      input.appliesTo = audience;
    }
    if (agentId && jwt && scope) {
      input.scope = scope;
    }
    if (delegate && delegator) {
      try {
        const delegations = require('../common/agent_delegations');
        // Live, not only stored: its instants, and every hop above it.
        const hop = delegations.live(delegator, delegate);
        const token = held.agentToken || {};
        const row = hop && hop.ok && hop.relationship
          ? agentExchange.arrivedWith(hop.relationship, token)
          : agentExchange.onward(token, delegate);
        if (row) {
          input.relationship = row;
          if (token.relationshipId === row.id) {
            input.priorSessionId = token.sessionId;
          }
        }
      } catch (e) {
        // No row to hand over. An agent party is then the projection's
        // missing-relationship refusal, and the other direction is not
        // a second try.
        log.debug("Caught in WsTrust.projectDelegation(): " +
          ((e && e.message) || e));
      }
    }
    if (!agentId && held.agentSession) {
      const unowned: AgentProjectionAnswer = {
        ok: false, applies: true, errorCode: 'STS-AGENT-0396',
        why: 'An execution session is an agent\'s, and no agent is a ' +
          'party to this request.',
        confirmation: null
      };
      log.debug("Leaving WsTrust.projectDelegation(). No agent's session.");
      return unowned;
    }
    // The host is the one already bound to the authenticated client,
    // and only when this request named an agent. None, or two hosts
    // for that client, is the call with no host, so an agent party
    // stays the missing-host refusal. A SOAP element is not a host,
    // and the host id is not written onto the input.
    let projected: any = null;
    try {
      if (agentId) {
        const hosts = require('../common/agent_hosts');
        const hostId = hosts.hostForClient(clientId);
        require('../common/agent_metrics').asked({ agentId: agentId });
        if (hostId) {
          // Only a requester whose credential this mode checks: elsewhere
          // the name in it is only a name.
          require('../common/agent_host_sessions').acting(clientId,
            !!held.requesterMethod && this.deps.mode.verifiesCredentials(),
            'wstrust');
          projected = agentExchange.evaluate(input, hostId);
        } else {
          projected = agentExchange.evaluate(input);
        }
      } else {
        projected = agentExchange.evaluate(input);
      }
    } catch (e) {
      log.debug("Caught in WsTrust.projectDelegation(): " +
        ((e && e.message) || e));
      projected = null;
    }
    let answer: AgentProjectionAnswer;
    // A throw, or a refusal that does not apply, must not change a
    // request that named no agent. An agent party fails closed.
    if (!projected && !agentId) {
      answer = {
        ok: true, applies: false, errorCode: '', why: '',
        confirmation: null
      };
      log.debug("Leaving WsTrust.projectDelegation(). No agent.");
      return answer;
    }
    if (!projected || projected.ok !== true) {
      if (projected && projected.applies !== true && !agentId) {
        answer = {
          ok: true, applies: false, errorCode: '', why: '',
          confirmation: null
        };
        log.debug("Leaving WsTrust.projectDelegation(). Unchanged.");
        return answer;
      }
      let code = '';
      if (projected) {
        code = String(errorCodes.codeOf(projected) || '');
      }
      if (!code) {
        code = 'STS-AGENT-0105';
      }
      let why = 'The agent projection refused this request.';
      const errors = projected && projected.errors;
      if (errors && errors.length) {
        why = String(errors[0]);
      }
      answer = {
        ok: false, applies: true, errorCode: code, why: why,
        confirmation: null
      };
      log.debug("Leaving WsTrust.projectDelegation(). Refused.");
      return answer;
    }
    if (projected.applies !== true) {
      answer = {
        ok: true, applies: false, errorCode: '', why: '',
        confirmation: null
      };
      log.debug("Leaving WsTrust.projectDelegation(). Unchanged.");
      return answer;
    }
    const sessionText = this.agentClaimText(projected.sessionId);
    // The situation fields (#3028). Only a non-empty string is
    // copied, and it is not trimmed. An object, a blank and a
    // missing field are omitted. A refusal and a skip returned
    // above, with no confirmation, so they do not gain the four.
    // The session id is the one the projection settled.
    const confirmation: AgentConfirmation = {
      scopes: this.textList(projected.scopes),
      audiences: this.textList(projected.audiences),
      resources: this.textList(projected.resources),
      operations: this.textList(projected.operations)
    };
    const situationText = this.agentClaimText(projected.situation);
    if (situationText) {
      confirmation.situation = situationText;
    }
    const subjectText = this.agentClaimText(projected.subject);
    if (subjectText) {
      confirmation.subject = subjectText;
    }
    const actorText = this.agentClaimText(projected.actor &&
      typeof projected.actor === 'object' ? projected.actor.sub
      : projected.actor);
    if (actorText) {
      confirmation.actor = actorText;
    }
    const relationshipText = this.agentClaimText(
      projected.relationshipId);
    if (relationshipText) {
      confirmation.relationshipId = relationshipText;
    }
    if (sessionText) {
      confirmation.sessionId = sessionText;
    }
    const recorded = relationshipText && held.agentToken
      ? this.recordedStandIns(String(held.tokenId || ''),
        relationshipText) : [];
    if (recorded.length) {
      confirmation.standIns = recorded;
    }
    if (relationshipText && held.agentToken &&
        typeof held.agentToken === 'object') {
      confirmation.priorFrom = held.agentToken;
    }
    answer = {
      ok: true, applies: true, errorCode: '', why: '',
      confirmation: confirmation
    };
    log.debug("Leaving WsTrust.projectDelegation(). Intersection.");
    return answer;
  }

  /**
   * What an agent, or an agent's OAuth client, that is a party to an Issue or
   * a Renew may be issued (#3028). A delegation was decided by the
   * projection, and then only the client's own credential is asked about.
   * With none the agent acts for itself, and the policies say whether it may.
   *
   * @param parties - who asked, and whom the token is about
   * @param audience - the AppliesTo
   * @param tokenTypeReq - the requested token type
   * @param delegated - what the projection issued, or null
   * @returns `{ errorCode, why }`, the rights an agent's own token has, or
   *   null for a request that names no agent
   */
  private agentItself(parties: string[], audience: string, tokenTypeReq,
      delegated: AgentConfirmation | null):
      { errorCode: string, why: string, own: AgentConfirmation | null } |
      null {
    const { log, errorCodes } = this.deps;
    log.debug("Entering WsTrust.agentItself().");
    const agents = require('../common/agents');
    let refused: any = null;
    let own: AgentConfirmation | null = null;
    const names = parties.map((one) => String(one || '').trim())
      .filter((one, i, all) => !!one && one !== 'anonymous' &&
        all.indexOf(one) === i);
    for (const text of names) {
      const clientId = this.clientIdOf(text);
      refused = clientId ? agents.oauthClientBlock(clientId) : null;
      const owner = !refused && clientId && !delegated
        ? agents.agentForOauthClient(clientId) : null;
      if (owner && owner.ok !== true) {
        refused = owner;
      }
      const agentId = owner && owner.ok === true ? String(owner.agentId || '')
        : (!clientId && !delegated && this.agentParty(text) ? text : '');
      if (!refused && agentId) {
        const scope = !krb5Tokens.isType(tokenTypeReq) &&
          this.tokenTypeAsked(tokenTypeReq) === JWT_TOKEN_TYPE
          ? this.configuredScope(this.appliesToApplication(audience)) : '';
        // No transaction can be named here, so what needs a person's approval
        // is refused, and so is an agent with several delegations to choose
        // from.
        const granted = require('../common/agent_issuance').issueAlone({
          agentId: agentId, clientIds: clientId ? [clientId] : [],
          door: 'ws-trust', grant: 'client_credentials',
          scopes: scope.split(/\s+/).filter(Boolean),
          audiences: audience ? [audience] : [] });
        refused = granted.ok === true ? null : granted;
        own = granted.ok === true ? { scopes: granted.scopes,
          audiences: granted.audiences, resources: [],
          operations: granted.operations || [], stsAgent: agentId } : null;
        if (own && granted.relationshipId) {
          Object.assign(own, { situation: granted.situation,
            subject: granted.subject, relationshipId: granted.relationshipId,
            sessionId: granted.sessionId });
        }
      }
      if (refused) {
        break;
      }
    }
    const out = !refused && !own ? null : { own: refused ? null : own,
      errorCode: refused ? String(errorCodes.codeOf(refused) ||
                                  'STS-AGENT-0105') : '',
      why: refused ? String((refused.errors && refused.errors[0]) ||
                            'The agent may not do this now.') : '' };
    log.debug("Leaving WsTrust.agentItself(). " + !!refused);
    return out;
  }

  /**
   * Whether this text is an agent of the register.
   *
   * A client id, a username and a bare UUID are not. A DN is an agent
   * only when its immediate parent RDN is exactly `ou=agents`. A
   * `urn:uuid:` is an agent only when the register holds that id. A
   * null entry is not an agent, which is how a person's subject stays
   * a person. A missing register, or a throw, fails closed for a urn.
   *
   * @param text - the subject or the requester
   * @returns true when that party is an agent
   */
  private agentParty(text: string): boolean {
    const { log } = this.deps;
    log.debug("Entering WsTrust.agentParty().");
    const raw = String(text || '').trim();
    if (!raw) {
      log.debug("Leaving WsTrust.agentParty(). Empty.");
      return false;
    }
    const lower = raw.toLowerCase();
    if (lower.indexOf('urn:uuid:') !== 0 && raw.indexOf('=') < 0) {
      log.debug("Leaving WsTrust.agentParty(). Not a name.");
      return false;
    }
    const delegations = require('../common/agent_delegations');
    let party: any = null;
    try {
      party = delegations.AgentDelegations.party(raw);
    } catch (e) {
      // The classifier threw. A urn and a DN directly under ou=agents
      // are still checked, rather than skipped as non-agents.
      log.debug("Caught in WsTrust.agentParty(): " +
        ((e && e.message) || e));
      if (lower.indexOf('urn:uuid:') === 0) {
        log.debug("Leaving WsTrust.agentParty(). Closed.");
        return true;
      }
      const parent = this.agentsParent(raw);
      log.debug("Leaving WsTrust.agentParty(). " + parent);
      return parent;
    }
    if (!party || party.kind !== 'agent') {
      log.debug("Leaving WsTrust.agentParty(). Not an agent.");
      return false;
    }
    if (lower.indexOf('urn:uuid:') !== 0) {
      log.debug("Leaving WsTrust.agentParty(). A DN.");
      return true;
    }
    const id = lower.slice('urn:uuid:'.length);
    const registered = this.agentRegistered(id);
    log.debug("Leaving WsTrust.agentParty(). " + registered);
    return registered;
  }

  /**
   * Whether the register holds this agent id.
   *
   * No `agentStore` function, or a throw, fails closed. A null entry
   * is not an agent.
   *
   * @param id - the UUID from a `urn:uuid:`
   * @returns true when the id is an agent, or when the lookup cannot
   *   be trusted
   */
  private agentRegistered(id: string): boolean {
    const { log, credentials } = this.deps;
    log.debug("Entering WsTrust.agentRegistered().");
    const store = credentials && credentials.agentStore;
    if (typeof store !== 'function') {
      log.debug("Leaving WsTrust.agentRegistered(). Closed.");
      return true;
    }
    try {
      const entry = store.call(credentials, 'readAgentEntry', [id]);
      const yes = !!(entry && entry.dn);
      log.debug("Leaving WsTrust.agentRegistered(). " + yes);
      return yes;
    } catch (e) {
      // The register could not be read. Treat the urn as an agent so
      // the act is not issued for want of a lookup.
      log.debug("Caught in WsTrust.agentRegistered(): " +
        ((e && e.message) || e));
      log.debug("Leaving WsTrust.agentRegistered(). Closed.");
      return true;
    }
  }

  /**
   * Whether the second RDN is exactly `ou=agents`.
   *
   * Used only when the party classifier throws. `ou=agentsmith` and a
   * later `ou=agents` are not that RDN.
   *
   * @param text - a distinguished name
   * @returns true when the immediate parent RDN is `ou=agents`
   */
  private agentsParent(text: string): boolean {
    const { log } = this.deps;
    log.debug("Entering WsTrust.agentsParent().");
    const parts = String(text || '').split(',');
    if (parts.length < 2) {
      log.debug("Leaving WsTrust.agentsParent(). Short.");
      return false;
    }
    const rdn = parts[1].trim().toLowerCase();
    const eq = rdn.indexOf('=');
    const key = eq < 0 ? ''
      : (rdn.slice(0, eq).trim() + '=' + rdn.slice(eq + 1).trim());
    const yes = key === 'ou=agents';
    log.debug("Leaving WsTrust.agentsParent(). " + yes);
    return yes;
  }

  /**
   * The name the projection may be shown for a party that is not an
   * agent.
   *
   * An agent is passed as given, and anybody else is their directory DN. A
   * person and an application may have one name: the token says which it is
   * about, and a name with no kind is a party only when one has it. Nobody
   * is '', and a `urn:uuid:` is never shown: the exchange treats every such
   * urn as an agent, and a person's subject must not become one.
   *
   * @param text - the subject or the requester
   * @param agent - whether `agentParty` said this text is an agent
   * @param kind - `person`, `application`, or nothing where the token did
   *   not say
   * @returns the name to hand to the projection, or ''
   */
  private partyName(text: string, agent: boolean, kind?: string): string {
    const { log } = this.deps;
    log.debug("Entering WsTrust.partyName().");
    const raw = String(text || '').trim();
    if (!raw || agent) {
      log.debug("Leaving WsTrust.partyName(). As given.");
      return raw;
    }
    let out = '';
    try {
      if (/^urn:uuid:/i.test(raw)) {
        out = TokenParty.dnOf(TokenParty.of({ sub: raw }));
      } else {
        out = kind ? TokenParty.dnOf({ kind: kind, name: raw })
          : TokenParty.named(raw);
      }
    } catch (e) {
      // Nobody, and so no relationship: an agent party is refused.
      log.debug("Caught in WsTrust.partyName(): " +
        ((e && e.message) || e));
      out = '';
    }
    log.debug("Leaving WsTrust.partyName().");
    return out;
  }

  /**
   * A situation field the projection already returned, or ''.
   *
   * Only a non-empty string is carried. An object, a blank and a
   * missing field are not turned into a claim. The text is not
   * trimmed: a string of spaces stays that string, and a string
   * that is empty under `typeof value === 'string' && value` is
   * absent.
   *
   * @param value - the field
   * @returns the text, or ''
   */
  private agentClaimText(value: unknown): string {
    const { log } = this.deps;
    log.debug("Entering WsTrust.agentClaimText().");
    const text = typeof value === 'string' && value ? value : '';
    log.debug("Leaving WsTrust.agentClaimText().");
    return text;
  }

  /**
   * Copies one issued list. A value that is not a list is none.
   *
   * @param value - the projection's list
   * @returns the strings, without blanks
   */
  private textList(value: unknown): string[] {
    const { log } = this.deps;
    log.debug("Entering WsTrust.textList().");
    const out: string[] = [];
    if (Array.isArray(value)) {
      let i = 0;
      while (i < value.length) {
        const raw = value[i];
        const item = raw === undefined || raw === null ? ''
          : String(raw).trim();
        if (item) {
          out.push(item);
        }
        i += 1;
      }
    }
    log.debug("Leaving WsTrust.textList(). " + out.length);
    return out;
  }

  /**
   * Handles one RequestSecurityToken: parses the SOAP body, authenticates the
   * requester, decides delegation and issuance, and answers the RSTR or a SOAP
   * Fault. Never throws on a malformed body.
   *
   * @param rawBody - the request body
   * @param contentType - the request's content type
   * @param options - `connection` (#1046), the request's
   * `{ socket, revocation }`, whose verified TLS client certificate is
   * the requester's fourth credential, and `base`, this request's base
   * @returns the HTTP status, the SOAP version, the envelope body and, where
   * issued, the sign-in to record
   */
  handleRst(rawBody, contentType, options): any {
    const {
      config, validation, gate, delegation,
      mode, errorCodes, log, xmlEscape, firstByLocal, textByLocal,
      subjectForName, hasSubjectResolver, delegationPolicy
    } = this.deps;
    log.debug("Entering WsTrust.handleRst().");
    options = options || {};
    // ---------------------------------------------------------------------
    // **THIS PARSE ANSWERED 500 UNTIL 2026-09-06, TO AN EMPTY BODY AMONG OTHER
    // THINGS**, and the reason is a library change rather than carelessness.
    // `@xmldom/xmldom` used to report a malformed document by calling a handler
    // whose default wrote to the console and carried on, so a bare parse
    // returned a partial tree; in 0.9.10 the default handler THROWS a
    // ParseError. The bare parse here was outside any try/catch, so
    // `POST /sts` with `<a><b></a>` — or with nothing at all — took the request
    // down with an uncaught exception rather than answering a Fault.
    //
    // `validation.parseXml()` never throws; it answers a refusal, and this
    // endpoint renders it as the SOAP Fault it should always have been. The
    // version is detected from the CONTENT TYPE alone here, because there is no
    // document to read a namespace off.
    // ---------------------------------------------------------------------
    const read = validation.parseXml(rawBody, 'request');
    if (!read.ok) {
      log.debug("Leaving WsTrust.handleRst(). The request is not well-formed " +
                "XML.");
      // `wst:InvalidRequest`, "The request was invalid or malformed" (#183),
      // qualified with 1.3's namespace: there is no document to read the
      // request's own off.
      return { status: HttpStatus.BAD_REQUEST, errorCode: 'STS-WSTRUST-0001',
               version: this.detectSoapVersion(null, contentType),
               body: this.soapFault(this.detectSoapVersion(null, contentType),
                               read.detail, 'InvalidRequest', WST_NS) };
    }
    const doc = read.value;
    // EVERY KERBEROS TOKEN IS ACCEPTED FIRST (#658), before anything is read,
    // recorded or decided — the endpoint does it (prepareKerberosAt()); a
    // caller that reached this without the endpoint gets the same, and a
    // Promise of this request's answer. Nothing has happened yet, so running
    // the whole of this again with the verdicts in hand repeats nothing.
    const arrivedOn = options.connection || {};
    if (!arrivedOn.kerberos && this.kerberosElementsIn(doc).length) {
      log.debug("Leaving WsTrust.handleRst(). Its Kerberos tokens are " +
                "accepted first.");
      return this.prepareKerberosTokens(doc).then((kerberos) => {
        return this.handleRst(rawBody, contentType, Object.assign({}, options,
          { connection: Object.assign({}, arrivedOn,
                                      { kerberos: kerberos }) }));
      });
    }
    // A REALM KEY IN THE HSM OPENS THE CIPHERTEXT OFF THE EVENT LOOP
    // (#1955 P8 follow-up), and FIRST, for the Kerberos tokens' reason: the
    // decryption alone is run over an opened copy, in passes, with each
    // RSA-OAEP or ECDH answer fetched from the token asynchronously, and
    // this request then runs once with the answers in hand, so the
    // decryptions below are answered rather than made. Nothing has happened
    // yet, so nothing is repeated. A software realm never comes here.
    if (!options.hsmAnswers && WsEncryption.hasCiphertext(doc) &&
        helpers.keysInHsm()) {
      log.debug("Leaving WsTrust.handleRst(). Its ciphertext is opened " +
                "off the event loop first.");
      return stsCrypto.hsmAnswersFor(function () {
        return WsEncryption.openedCopy(doc);
      }).then((answers) => {
        return this.handleRst(rawBody, contentType,
                              Object.assign({}, options,
                                            { hsmAnswers: answers }));
      });
    }
    if (options.hsmAnswers && !options.hsmAnswersHeld) {
      const held = Object.assign({}, options, { hsmAnswersHeld: true });
      log.debug("Leaving WsTrust.handleRst(). With the HSM's answers.");
      return stsCrypto.withHsmAnswers(options.hsmAnswers, () => {
        return this.handleRst(rawBody, contentType, held);
      });
    }
    // THE SIGNATURE, AND THEN THE REQUEST'S ENCRYPTED ELEMENTS (#1668). A
    // Kerberos token stays in the header and is accepted above, before
    // either. The signature is read in the order WS-Security processes the
    // header (signedReading()): over the message as it arrived when it was
    // made after the encryption, over an opened copy when it was made
    // before it or is itself encrypted. A success is kept on the
    // connection, so it is not read again off a document whose digests are
    // the other reading's.
    if (!options.connection) {
      options.connection = {};
    }
    const signed = this.signedReading(doc, options.connection, false);
    const earlyVersion = this.detectSoapVersion(doc, contentType);
    const earlyRst = firstByLocal(doc, 'RequestSecurityToken');
    const earlyNs = this.trustNsFor(earlyRst);
    if (signed && signed.ok === false) {
      this.noteSignatureRefusal(signed);
      log.debug("Leaving WsTrust.handleRst(). The signature was refused.");
      return { status: HttpStatus.INTERNAL_SERVER_ERROR, version: earlyVersion,
               errorCode: signed.errorCode,
               // error-code: none — messageSignature() decided it
               body: this.soapFault(earlyVersion,
                 signed.reason || 'Authentication failed.',
                 signed.trustFault || 'FailedAuthentication', earlyNs) };
    }
    if (signed && signed.ok === true && !signed.prepared) {
      options.connection.acceptedSignature = signed;
      // The recipient expression may select only what this signature
      // covers (WsEncryption.coveredBySignature()).
      WsEncryption.markSigned(doc, !!signed.overOpened);
    }
    // WHAT WAS OPENED IS HELD TO THE SIGNED BODY TOO (#521's step 5, on
    // #1908's review), before any encryption setting is read. A signature
    // over ciphertext covers only where the ciphertext stood: anybody can
    // encrypt to this realm's certificate, so an unsigned header that opens
    // to a RequestSecurityToken or an AppliesTo would be read first in
    // document order, beside a genuinely signed Body — and would choose
    // whose settings apply. Product checks the parts once more on the
    // opened document; development believes the signature and never
    // checked them.
    const outsideBody = (): any => {
      if (!options.connection.acceptedSignature ||
          !mode.verifiesCredentials()) {
        return null;
      }
      const outside = this.partsOutsideSignedBody(doc);
      if (!outside.length) {
        return null;
      }
      log.info(errorCodes.tag('STS-WSTRUST-0046') + 'wstrust: the request ' +
               'opened to ' + outside.join(', ') + ' outside the signed ' +
               'SOAP Body.');
      return { ok: false, code: 'STS-WSTRUST-0046',
               trustFault: 'FailedAuthentication',
               reason: 'The WS-Security signature on this request was ' +
                 'refused: the request carries ' + outside.join(', ') +
                 ' outside the signed SOAP Body once it is decrypted.' };
    };
    const opened = WsEncryption.openRequest(doc, outsideBody);
    if (!opened.ok && opened.code === 'STS-WSTRUST-0046') {
      log.debug("Leaving WsTrust.handleRst(). Opened outside the Body.");
      return { status: HttpStatus.INTERNAL_SERVER_ERROR, version: earlyVersion,
               errorCode: 'STS-WSTRUST-0046',
               body: this.soapFault(earlyVersion, opened.reason,
                                    opened.trustFault, earlyNs) };
    }
    if (!opened.ok) {
      const openedRst = firstByLocal(doc, 'RequestSecurityToken');
      const openedNs = openedRst ? this.trustNsFor(openedRst) : earlyNs;
      log.debug("Leaving WsTrust.handleRst(). The request would not open.");
      return this.encryptionFault(earlyVersion, opened, openedNs);
    }
    // WHAT THE APPLICATION REQUIRES SIGNED (#1917), held to the signature
    // accepted above, on the opened request — its AppliesTo names the
    // application only now, and a signature made before the encryption
    // references the elements as they are once opened.
    const signedFor = WsIntegrity.holdRequest(doc,
      !!options.connection.acceptedSignature);
    if (!signedFor.ok) {
      log.debug("Leaving WsTrust.handleRst(). Not signed as required.");
      return this.encryptionFault(earlyVersion, signedFor, earlyNs);
    }
    const version = this.detectSoapVersion(doc, contentType);
    const requestType = textByLocal(doc, 'RequestType');
    // Operation from the LAST path segment of RequestType, so any WS-Trust
    // version's namespace works (2004/04, 2005/02, or ws-sx 200512).
    const op = requestType.split('/').pop().toLowerCase();
    // Echo the request's trust namespace in the response, where it is a
    // version this service speaks; fall back to 200512.
    const rstEl = firstByLocal(doc, 'RequestSecurityToken');
    const trustNs = this.trustNsFor(rstEl);
    const statusTokenType = WsModel.relative('wst.status', 'tokenType',
                                             trustNs);
    const statusValid = WsModel.relative('wst.status', 'valid', trustNs);
    const statusInvalid = WsModel.relative('wst.status', 'invalid', trustNs);
    // THE RSTR STATES WHAT WAS ISSUED (#747), not what was asked: every token
    // here is a bearer token with no proof key, so echoing a requested
    // PublicKey or SymmetricKey told the client it held a key it did not.
    const keyTypeIssued = WsModel.relative('wst.keyType', 'bearer', trustNs);

    const tokenTypeReq = textByLocal(doc, 'TokenType');
    const appliesToEl = firstByLocal(doc, 'AppliesTo');
    const audience = appliesToEl ?
                     (textByLocal(appliesToEl, 'Address') ||
                      (appliesToEl.textContent || '').trim()) : '';
    // wst:EncryptionAlgorithm and wst:EncryptWith name a cipher only when
    // response encryption is on, and only the cipher this application
    // configures (#1668). Before a token is built, so Validate and Cancel
    // are held to it too.
    const algorithm = WsEncryption.beyondPolicy(doc,
      this.appliesToApplication(audience));
    if (!algorithm.ok) {
      log.debug("Leaving WsTrust.handleRst(). The encryption algorithm.");
      return this.encryptionFault(version, algorithm, trustNs);
    }
    // THE LIFETIME (2026-09-12). The default was the literal 60 and is
    // `wstrust.tokenLifetimeMin`. A requested wst:Lifetime REPLACED it with no
    // bound at all, so a caller could ask for a token valid for a year and get
    // one — and WS-Trust 1.4 section 4.1 is explicit that the requestor's
    // Lifetime is a REQUEST and the issued one is the STS's decision, returned
    // in the RSTR. That makes an unbounded honour a defect in every mode rather
    // than a mock's leniency, so the clamp to `wstrust.maxTokenLifetimeMin`
    // applies in development too. What went out is what the RSTR's own
    // wst:Lifetime says below, so a client can see it was shortened.
    const lifetimeEl = firstByLocal(doc, 'Lifetime');
    const maxLifetimeMin = Number(config.value('wstrust.maxTokenLifetimeMin'));
    let lifetimeMin = Math.min(Number(config.value('wstrust.tokenLifetimeMin')),
                               maxLifetimeMin);
    if (lifetimeEl) {
      const created = textByLocal(lifetimeEl, 'Created');
      const expires = textByLocal(lifetimeEl, 'Expires');
      if (created && expires) {
        const diff = (Date.parse(expires) - Date.parse(created)) / 60000;
        if (diff > 0) {
          lifetimeMin = Math.max(1, Math.round(diff));
          if (lifetimeMin > maxLifetimeMin) {
            log.info('wstrust: the request asked for a ' + lifetimeMin +
                     '-minute ' +
                     'token; it is issued for ' +
                     'wstrust.maxTokenLifetimeMin, ' + maxLifetimeMin + ' ' +
                         'minutes.');
            lifetimeMin = maxLifetimeMin;
          }
        }
      }
    }

    // AN APPLICATION NOBODY REGISTERED GETS NOTHING IN PRODUCT (#496). Asked
    // ABOVE authenticate(), because that is where the requester's
    // `recordAuthentication()` row is written, and rcbj's rule is that a
    // refused request leaves no trace of the caller: no /admin/users row, no
    // `seen()` sighting, nothing issued. Validate and Cancel issue nothing
    // and are not asked. See unregisteredApplication().
    const unregistered = this.unregisteredApplication(op, audience,
                                                      !!appliesToEl,
                                                      String(options.base ||
                                                             ''),
      options.connection && options.connection.request);
    if (unregistered) {
      log.info('wstrust: refused an RST in product mode — ' +
               unregistered.why);
      log.debug("Leaving WsTrust.handleRst(). No registered application.");
      return { status: HttpStatus.INTERNAL_SERVER_ERROR, version: version,
               errorCode: unregistered.errorCode,
               // error-code: none — decided in unregisteredApplication(), carried on errorCode above
               body: this.soapFault(version, unregistered.why,
                                    unregistered.trustFault, trustNs) };
    }

    // EVERY operation authenticates, and it happens here — above the four
    // branches rather than inside two of them.
    //
    // Validate and Cancel used to return before this line was reached, so a
    // UsernameToken presented to either was accepted (the operation answered
    // 200) and recorded nowhere: the requester appeared in neither the admin
    // console's users page, nor the audit log, nor the embedded LDAP directory,
    // which grows its `uid=<name>,ou=users` entry off the same funnel. Half of
    // this endpoint's operations authenticated nobody.
    //
    // It also means the reserved password "invalid" now refuses a Validate and
    // a Cancel the way it already refused an Issue and a Renew, which is the
    // answer a client should get: a credential this service rejects does not
    // become acceptable because of what was asked with it.
    // #480: the realm's OAuth issuer at this request's base, which a JWT
    // this STS issues carries and a JWT presented to it must carry.
    const jwtIssuer = this.oauthIssuer(String(options.base || ''));
    // AUTHENTICATED AT THE DOOR ALREADY (#499): the route authenticates an
    // Issue or a Renew that delegates nothing before calling this, so that
    // the sign-in can be assessed for risk between the credential and the
    // decision (doorAssessment()). It hands the answer in rather than have
    // the credential verified twice — a second verification would count a
    // refused password twice and spend a nonce twice.
    const auth: any = options.preAuthenticated ||
      this.authenticate(doc, jwtIssuer, String(options.base || ''),
                        audience, options.connection);
    if (!auth.ok) {
      log.debug("Leaving WsTrust.handleRst(). Authentication failed, " +
                "answering with a SOAP Fault.");
      return { status: HttpStatus.INTERNAL_SERVER_ERROR, version: version,
        errorCode: auth.errorCode,
        // error-code: none — authenticate() already recorded the code
               body: this.soapFault(version,
                               auth.reason || 'Authentication failed.',
                               auth.trustFault || 'FailedAuthentication',
                               trustNs) };
    }

    // A KERBEROS TOKEN IS RENEWED AT THE KDC (#658), with the ticket's own
    // RENEW option, and a token that was one AP-REQ cannot be renewed or
    // cancelled as a token: it was good once, and the ticket inside it is
    // the KDC's to end.
    if ((op === 'renew' || op === 'cancel') &&
        this.kerberosElementsIn(firstByLocal(doc, op === 'renew'
          ? 'RenewTarget' : 'CancelTarget')).length) {
      log.debug("Leaving WsTrust.handleRst(). A Kerberos token is not " +
                "renewed or cancelled here.");
      return { status: HttpStatus.INTERNAL_SERVER_ERROR, version: version,
        errorCode: 'STS-WSTRUST-0067',
               body: this.soapFault(version, 'A Kerberos token is not ' +
                                    (op === 'renew' ? 'renewed' : 'cancelled') +
                                    ' by WS-Trust: its ticket is renewed at ' +
                                    'the KDC, and the AP-REQ around it was ' +
                                    'good once.', 'InvalidRequest', trustNs) };
    }

    if (op === 'validate') {
      const target = firstByLocal(doc, 'ValidateTarget');
      const hasToken = target &&
                       (firstByLocal(target, 'Assertion') ||
                        firstByLocal(target, 'BinarySecurityToken') ||
                        (target.textContent || '').trim());
      // ONE TOKEN, OR NONE IS VALIDATED: a ValidateTarget is "the token
      // to be validated" (WS-Trust 1.4 section 7), and one that holds two
      // would be answered about whichever was read first — the shape of a
      // signature-wrapping attack, an assertion beside or inside another.
      // Asked before anything in it is read.
      const several = !!target && this.severalTokens(target);
      // #658: a Kerberos token is valid when the acceptor accepted it — which
      // also spent it, as any acceptance does.
      const kerberosTarget = target && !several
        ? this.kerberosElementsIn(target)[0] : null;
      const kerberosVerdict = kerberosTarget
        ? this.kerberosVerdictFor(kerberosTarget, options.connection) : null;
      // An agent's JWT (#3028) is valid only while its delegation, its agent
      // and its execution session are, and only where this realm signed it.
      const jwtTarget = target && !several && !kerberosTarget
        ? this.delegatedJwtElement(target) : null;
      const agentToken = jwtTarget ? this.agentTokenProblem(
        String(jwtTarget.textContent || '').trim()) : null;
      // Any JWT there is valid only while it verifies and stands.
      const ownJwt = jwtTarget && !agentToken ? this.validatedJwtProblem(
        String(jwtTarget.textContent || '').trim(), jwtIssuer) : null;
      // A SAML assertion there is valid only where this realm issued it and
      // it stands; anything else there is nothing this service verified.
      const assertionTarget = target && !several && !kerberosTarget &&
        !jwtTarget ? firstByLocal(target, 'Assertion') : null;
      const ownAssertion = assertionTarget
        ? this.validatedAssertionProblem(assertionTarget, jwtIssuer) : null;
      const problem:
        { errorCode: string, reason: string, unreadable?: boolean } | null =
        (several ? { errorCode: 'STS-WSTRUST-0092', unreadable: false,
                     reason: 'The ValidateTarget holds more than one ' +
                             'token.' } : null) ||
        agentToken || ownJwt || ownAssertion ||
        (hasToken && !kerberosTarget && !jwtTarget && !assertionTarget
          ? { errorCode: 'STS-WSTRUST-0092', unreadable: false,
              reason: 'The ValidateTarget holds nothing this security ' +
                      'token service can verify: no SAML assertion, JWT ' +
                      'or Kerberos token it issued.' }
          : null);
      if (problem && problem.unreadable) {
        log.debug("Leaving WsTrust.handleRst(). Validate could not read " +
                  "whether the token stands.");
        return { status: HttpStatus.INTERNAL_SERVER_ERROR, version: version,
                 errorCode: problem.errorCode,
                 // error-code: none — carried above: 0090.
                 body: this.soapFault(version, problem.reason,
                                      'RequestFailed', trustNs) };
      }
      const valid = kerberosTarget ? !!(kerberosVerdict && kerberosVerdict.ok)
                                   : !!hasToken && !problem;
      const code = valid ? statusValid : statusInvalid;
      // A wst:Status of invalid is this operation's refusal, delivered in a
      // 200.
      const invalidCode = valid ? ''
        : (kerberosTarget ? 'STS-WSTRUST-0068'
          : (problem ? problem.errorCode : 'STS-WSTRUST-0014'));
      const reason = kerberosTarget
        ? (valid ? 'The Kerberos token is valid: its ticket was accepted ' +
                   'under this service\'s key.'
                 : (kerberosVerdict ? kerberosVerdict.reason
                     : 'The Kerberos token was not checked: ' +
                       'wstrust.acceptKerberos is off.'))
        : (problem ? problem.reason
          : (hasToken ? 'The token is valid.' : 'No token to validate.'));
      const rstr = this.response(trustNs, {
        tokenType: '<wst:TokenType>' + statusTokenType + '</wst:TokenType>',
        status: '<wst:Status>' + WsModel.children('wst.Status', {
          code: '<wst:Code>' + code + '</wst:Code>',
          reason: '<wst:Reason>' + xmlEscape(reason) + '</wst:Reason>' }) +
          '</wst:Status>' });
      log.debug("Leaving WsTrust.handleRst(). Validate answers with " +
                "wst:Status, once sealed.");
      return WsTrust.whenSealed(this.sealedBody(this.envelope(version,
        WsTrust.answerAction('validate', trustNs), rstr), doc, audience,
        version, trustNs), (held: any): any => {
        return held.fault ? held.fault
          : { status: HttpStatus.OK, version: version, errorCode: invalidCode,
              body: held.xml };
      });
    }

    if (op === 'cancel' && trustNs === WST_2004_04_NS) {
      log.debug("Leaving WsTrust.handleRst(). Cancel is not in WS-Trust " +
                "2004/04.");
      return { status: HttpStatus.INTERNAL_SERVER_ERROR, version: version,
        errorCode: 'STS-WSTRUST-0021',
               body: this.soapFault(version, 'WS-Trust 2004/04 defines no ' +
                                    'Cancel binding (no CancelTarget and no ' +
                                    'RequestedTokenCancelled); it was ' +
                                    'added in the 2005/02 version.',
                                    'InvalidRequest', trustNs) };
    }

    if (op === 'cancel') {
      const rstr = this.response(trustNs, {
        requestedTokenCancelled: '<wst:RequestedTokenCancelled/>' });
      log.debug("Leaving WsTrust.handleRst(). Cancel answers with " +
                "wst:RequestedTokenCancelled, once sealed.");
      return WsTrust.whenSealed(this.sealedBody(this.envelope(version,
        WsTrust.answerAction('cancel', trustNs), rstr), doc, audience,
        version, trustNs), (held: any): any => {
        return held.fault ? held.fault
          : { status: HttpStatus.OK, version: version, body: held.xml };
      });
    }

    // -------------------------------------------------------------------------
    // WHO MAY ACT FOR WHOM, AND AS WHAT (#186). WS-Trust puts no authorization
    // on `OnBehalfOf` (1.3 section 9.2) or `ActAs` (1.4 section 9.3) — "a real
    // STS decides this from policy that has no place in the message" — and
    // the issuance policy is that policy, the same rules the RFC 8693 token
    // exchange and Kerberos S4U are decided by, through
    // `common/delegation_policy.ts`. The ELEMENT is the request's choice of
    // semantics: OnBehalfOf asks for IMPERSONATION, ActAs for DELEGATION, and
    // the entries' allowed semantics still decide. The actor is the
    // REQUESTER; S is the delegated assertion's audience; R the AppliesTo.
    // A person may be the requester when they hold delegation.actorRole.
    //
    // A REQUEST CARRYING BOTH ELEMENTS asks for two contradictory things and is
    // refused in every mode (wst:InvalidRequest).
    //
    // ENFORCED IN PRODUCT — the policy's answer says whether a refusal is
    // enforced — as a SOAP Fault with WS-Trust 1.4 section 11's
    // `wst:RequestFailed`; development issues and writes "would have been
    // refused" on the act's row. Here rather than in authenticate(), because
    // this is the only place that knows the AppliesTo, which is the TARGET.
    //
    // AND AHEAD OF THE ROLE GATE AND THE JWT-SUBJECT CHECK SINCE #183, so
    // that the delegated subject is recorded on /admin/users only once it
    // has been allowed (recordDelegatedSubject()), and still before those two
    // read the entry that record may create. Validate and Cancel have
    // returned above: neither issues anything about anybody, so neither asks.
    // -------------------------------------------------------------------------
    // WHOM THE TOKEN IS ABOUT: whoever authenticate() says the request is
    // about. The one thing that answer does not cover is a Renew sent with NO
    // credential at all: the requester is anonymous, but the token being
    // renewed names somebody, and a renewal that came back about `anonymous`
    // would have thrown away the only subject in the exchange. So the
    // RenewTarget's own NameID is read for the SUBJECT — and only for the
    // subject. It is not an authentication and is not recorded as one: the
    // token said it, nobody presented it. A Renew that DID authenticate keeps
    // its own subject, which is what a service renewing a token in its own name
    // should get.
    let subject = auth.subject;
    // NOBODY ASKED is the KIND of credential, never the name (2026-12-22): a
    // person whose name really is `anonymous` is a person, and a Renew with
    // no credential is asked by nobody whoever its RenewTarget names.
    const nobody = auth.kind === 'none';
    // Whether no verified token or credential names the subject, which only
    // development issues about. A UsernameToken is a credential, whatever
    // password development took with it.
    let unverified = !!auth.unverified;
    if (op === 'renew' && nobody) {
      const renewNamed = this.renewedNameOf(doc);
      if (renewNamed) {
        log.debug("An unauthenticated Renew; the subject is the one the " +
                  "RenewTarget names, " + renewNamed + ".");
        // An assertion of this service is asked whether it still stands, as in
        // every other seat. One that does not verify is a name.
        const renewed = firstByLocal(firstByLocal(doc, 'RenewTarget'),
                                     'Assertion');
        const checked = renewed ? this.checkedAssertion(renewed,
          'assertion in the RenewTarget') : null;
        const standing = checked && checked.ok
          ? this.assertionStandingProblem(renewed,
              String(checked.subject || ''), jwtIssuer) : null;
        if (standing) {
          log.debug("Leaving WsTrust.handleRst(). The assertion to renew no " +
                    "longer stands.");
          return { status: HttpStatus.INTERNAL_SERVER_ERROR, version: version,
                   errorCode: standing.errorCode,
                   // error-code: none — assertionStandingProblem()'s, above
                   body: this.soapFault(version, standing.reason,
                                        'InvalidRequest', trustNs) };
        }
        subject = renewNamed;
        unverified = !checked || !checked.ok ||
          checked.subject !== renewNamed ||
          AssertionSubject.unverified(renewed);
      }
    }
    if (this.unasked([String(subject || ''), auth.delegation
      ? String(auth.delegation.requester || '') : ''], options.connection)) {
      log.debug("Leaving WsTrust.handleRst(). Somebody's home was not asked.");
      return { status: HttpStatus.SERVICE_UNAVAILABLE, version: version,
               errorCode: 'STS-CELL-0125',
               body: this.soapFault(version, 'Somebody this request is made ' +
                 'by or about is held in another part of this service, ' +
                 'which was not asked about them, so no token is issued.',
                 'RequestFailed', trustNs) };
    }
    let delegationDecision = null;
    if (auth.delegation && auth.delegation.both) {
      const why = 'The request carries both <wst:OnBehalfOf> (impersonation) ' +
        'and <wst14:ActAs> (delegation); send one.';
      log.info('wstrust: refused a request carrying both OnBehalfOf and ' +
               'ActAs.');
      log.debug("Leaving the RST handler. Both delegation elements.");
      return { status: HttpStatus.INTERNAL_SERVER_ERROR, version: version,
        errorCode: 'STS-WSTRUST-0025',
               body: this.soapFault(version, why, 'InvalidRequest',
                                    trustNs) };
    }
    if (auth.delegation) {
      const via = auth.delegation.element;
      const requester = String(auth.delegation.requester || '');
      // RFC 8693 SECTION 4.4's `may_act` on a delegated JWT (#747), the two
      // facts the token exchange gives the same rule, the REQUESTER in the
      // actor's seat — see verifiedMayAct(). Named as the exchange names
      // its actor: a client by its subject in the mode, with its client_id
      // and `urn:sts:client:` form as aliases (`mayActNames()` accepts
      // either spelling), a person by their `urn:uuid:` subject.
      const mayAct = auth.delegation.mayAct || null;
      const mayActNamesActor = !!mayAct &&
        delegationPolicy.mayActNames(mayAct, this.mayActActor(requester,
          String(auth.delegation.requesterIssuer || '')));
      delegationDecision = delegationPolicy.decide({
        protocol: 'WS-Trust',
        requested: via === 'ActAs' ? 'delegation' : 'impersonation',
        actor: requester,
        subject: String(auth.subject || ''),
        source: auth.delegation.audiences || [],
        targets: audience ? [audience] : [],
        targetKind: 'appliesTo',
        mayActPresent: !!mayAct, mayActNamesActor: mayActNamesActor
      });
      if (!delegationDecision.allowed && delegationDecision.enforced) {
        const CODES = {
          'may-act': 'STS-WSTRUST-0033',
          'intermediary': 'STS-WSTRUST-0019',
          'policy': 'STS-WSTRUST-0020',
          'semantics': 'STS-WSTRUST-0022',
          'authority': 'STS-WSTRUST-0023',
          'no-target': 'STS-WSTRUST-0024',
          'unregistered-target': 'STS-WSTRUST-0024',
          'targets': 'STS-WSTRUST-0024'
        };
        const code = CODES[delegationDecision.refusal] || 'STS-WSTRUST-0018';
        const why = delegationDecision.why;
        const refusedTarget = delegationDecision.targets[0] ||
          { asked: '', application: '' };
        delegation.record({
          protocol: 'WS-Trust',
          type: via === 'ActAs' ? 'wstrust-actas' : 'wstrust-onbehalfof',
          outcome: 'refused',
          initial: { presented: auth.subject,
                     what: 'the subject named in <wst:' + via + '>' },
          intermediary: { presented: requester,
                          application: delegationDecision.intermediary,
                          what: 'the requester, authenticated by ' +
                                String(auth.delegation.requesterMethod ||
                                       'nothing') },
          target: { application: refusedTarget.application ||
                                 refusedTarget.asked,
                    what: audience
                      ? 'the AppliesTo "' + audience + '"'
                      : 'unstated — the RST carried no AppliesTo' },
          authorizedBy: 'refused by the issuance policy: ' + why,
          reason: why,
          consumed: auth.delegation.tokenId
            ? [{ kind: 'delegated token',
                 identifier: auth.delegation.tokenId,
                 note: 'the token inside <wst:' + via + '>' }]
            : [],
          produced: []
        });
        log.info('wstrust: the issuance policy refused <wst:' + via +
                 '> by "' + requester + '" for "' + String(auth.subject) +
                 '" to "' + audience + '": ' + why);
        log.debug("Leaving the RST handler. The issuance policy refused " +
                  "it.");
        return { status: HttpStatus.INTERNAL_SERVER_ERROR, version: version,
          errorCode: code,
          // error-code: none — `code` rides out on the answer
                 body: this.soapFault(version, why, 'RequestFailed',
                                      trustNs) };
      }
    }

    // AN AGENT PARTY IS THE PROJECTION (#3028), after the issuance
    // policy and before the subject is recorded. No agent party keeps
    // today's token. A refusal is not issued. What an agent is issued
    // is the intersection, not the request.
    let confirmation: AgentConfirmation | null = null;
    if (auth.delegation) {
      const projected = this.projectDelegation(auth,
        String(audience || ''), tokenTypeReq);
      if (!projected.ok) {
        require('../common/agent_metrics').answered(false, false);
        log.info('wstrust: the agent projection refused <wst:' +
          auth.delegation.element + '> by "' +
          String(auth.delegation.requester || '') + '" for "' +
          String(auth.subject || '') + '" to "' + audience + '": ' +
          projected.why);
        log.debug("Leaving the RST handler. The agent projection " +
          "refused it.");
        return { status: HttpStatus.INTERNAL_SERVER_ERROR,
          version: version,
          errorCode: projected.errorCode,
          // error-code: none — the projection's code rides out
          body: this.soapFault(version, projected.why, 'RequestFailed',
                               trustNs) };
      }
      if (projected.applies) {
        confirmation = projected.confirmation;
      }
    }

    if (auth.delegation) {
      this.recordDelegatedSubject(String(auth.subject || ''), audience);
    }

    // Issue / Renew both mint (or re-mint) a token, for whoever authenticate()
    // above says this request is about.
    //
    // `subject` was settled above.
    const stopped = this.agentItself([auth.delegation
      ? String(auth.delegation.requester || '') : String(auth.subject || ''),
      String(subject || '')], String(audience || ''), tokenTypeReq,
    confirmation);
    if (stopped && stopped.own) {
      confirmation = stopped.own;
    } else if (stopped) {
      log.info('wstrust: refused a token for "' + String(subject) + '" to "' +
               audience + '": ' + stopped.why);
      log.debug("Leaving the RST handler. An agent that may not be issued " +
                "one.");
      return { status: HttpStatus.FORBIDDEN, version: version,
               errorCode: stopped.errorCode,
               // error-code: none — decided in agentItself(), carried above
               body: this.soapFault(version, stopped.why, 'RequestFailed',
                                    trustNs) };
    }
    // THE ROLE GATE, and this is the one issuance site here where the
    // application may be ABSENT and that is not an error. AppliesTo is optional
    // in an RST, and a token with no audience restriction is a state this
    // service deliberately allows IN DEVELOPMENT (product refused it above,
    // #496, with an AppliesTo nobody registered) — so there is no
    // application to have a requirement, and `issuance_gate.check()` answers
    // "allowed" for a call that names none. Its header says why that is the
    // honest answer rather than a hole: this service issues nothing to
    // nobody, so a call with no application is a caller that does not know
    // who it is serving.
    //
    // THE SUBJECT MAY BE `anonymous`, which is this protocol's own word and not
    // a missing value — a Renew with no credential is renewing somebody else's
    // token. `authenticated` follows the credential and not the name, so an
    // anonymous Renew is decided as an unauthenticated subject and can be
    // refused by ALL_UNAUTHENTICATED_USERS, which is the one place in this
    // service besides the sign-in screen where that role means anything.
    //
    // A REFUSAL IS A SOAP FAULT, because that is the only answer this protocol
    // has: an RST is answered with an RSTR or with a Fault, and an RSTR
    // carrying no token would be a success that issued nothing.
    // THE SIGN-IN'S OWN RISK (#499): where the route assessed this very
    // sign-in at the door, the policy decides on that assessment — not on
    // the person's standing from an earlier one, which is what a request
    // that delegates, or one handed in with no door, is still decided on
    // (the gate finds it: `riskFactsOf()`).
    const doorRisk = options.doorRisk &&
      String(options.doorRisk.username) === String(subject || '')
      ? { risk: options.doorRisk.facts } : {};
    const roleAnswer = gate.check(Object.assign({
      application: audience,
      presentsClientId: false,
      kind: gate.ISSUANCE.WSTRUST_TOKEN,
      subject: { kind: 'user', name: String(subject || ''),
                 authenticated: !nobody },
      claims: null,
      // THE REQUESTER OF A VERIFIED OnBehalfOf OR ActAs (#1396):
      // conditional access's delegation signal. None on a token a party
      // asked about itself.
      actor: auth.delegation
        ? String(auth.delegation.requester || '') || undefined : undefined
    }, doorRisk));
    if (typeof options.onIssuanceAnswer === 'function') {
      options.onIssuanceAnswer(roleAnswer);
    }
    if (!roleAnswer.allowed) {
      log.info('wstrust: the issuance policy refused a token for "' +
               String(subject) + '" to "' + audience + '". ' + roleAnswer.why);
      log.debug("Leaving the RST handler. The issuance policy refused it.");
      // A realm being removed (#262) is its own code. Both are
      // `wst:RequestFailed` (#183): the request was understood and the
      // requester authenticated, and the policy said no.
      return { status: HttpStatus.FORBIDDEN, version: version,
               errorCode: roleAnswer.retiring ? 'STS-CORE-0121'
                                              : 'STS-WSTRUST-0011',
               body: this.soapFault(version, roleAnswer.why, 'RequestFailed',
                                    trustNs) };
    }
    // A REQUIRED DYNAMIC ROLE (#1072, rcbj's decision 5): an RST has no
    // sign-in screen to choose one on, so the token is refused rather than
    // issued without it. `wst:RequestFailed`, as the policy's own refusal.
    const roleRefusal = subject && !(nobody && subject === 'anonymous')
      ? require('../authn/role_selection').noBrowserRefusal({
        username: String(subject), application: String(audience || ''),
        protocol: 'WS-Trust' })
      : null;
    if (roleRefusal) {
      log.debug("Leaving the RST handler. A required dynamic role.");
      return { status: HttpStatus.FORBIDDEN, version: version, errorCode:
        'STS-XACML-0332',
               body: this.soapFault(version, roleRefusal.why, 'RequestFailed',
                                    trustNs) };
    }

    // #487: SAML 1.1 by either of its two names; anything else that is not
    // the JWT's is answered with SAML 2.0, as it always was.
    // #658: a Kerberos token by any of the profile's six ValueTypes, issued
    // in the form asked for.
    const kerberosOut = krb5Tokens.isType(tokenTypeReq);
    const tokenType = kerberosOut ? String(tokenTypeReq).trim()
                                  : this.tokenTypeAsked(tokenTypeReq);
    // A JWT'S `sub` IS A SUBJECT, AND THERE IS NONE WITHOUT AN ENTRY — the rule
    // the OAuth 2.0 grants follow (`STS-OAUTH-0510`). An `anonymous` Renew
    // names nobody by design and is left to the paragraph above.
    if (tokenType === JWT_TOKEN_TYPE &&
        !(nobody && subject === 'anonymous') &&
        hasSubjectResolver() && !subjectForName(subject) &&
        !this.applicationNamedBy(subject)) {
      log.info('wstrust: refused a JWT for "' + String(subject) + '": the ' +
               'directory holds no entry for them, so there is no subject to ' +
               'issue it about.');
      log.debug("Leaving the RST handler. No subject for the JWT.");
      return { status: HttpStatus.BAD_REQUEST, version: version, errorCode:
        'STS-WSTRUST-0017',
               body: this.soapFault(version, 'There is no directory entry ' +
                                             'for "' +
                               String(subject) + '", so no JWT can be issued ' +
                               'about them.', 'RequestFailed', trustNs) };
    }
    // #186: WHO ACTED, carried into the token. A delegation (ActAs) adds the
    // requester after whoever the delegated assertion already named; an
    // impersonation keeps that chain and adds nobody — a prior delegation is
    // never laundered into an ordinary token; a self act adds nobody.
    const priorDelegates = (auth.delegation && auth.delegation.delegates) ||
      [];
    const delegates = delegationDecision &&
      delegationDecision.semantics === 'delegation'
      ? priorDelegates.concat([{
        nameId: String(delegationDecision.intermediary ||
                       auth.delegation.requester || ''),
        instant: new Date().toISOString() }])
      : priorDelegates;
    // #476: who ASKED, for a JWT's `client_id` — the requester of a
    // delegation, or whoever authenticated for a token about themselves.
    // An anonymous request (development) asked as nobody.
    const requester = auth.delegation
      ? String(auth.delegation.requester || '')
      : (auth.kind === 'none' ? '' : String(auth.subject || ''));
    const issuing = { options: options, doc: doc, version: version,
                      trustNs: trustNs, audience: audience, subject: subject,
                      auth: auth, delegationDecision: delegationDecision,
                      lifetimeMin: lifetimeMin, keyTypeIssued: keyTypeIssued,
                      op: op, tokenType: tokenType, delegates: delegates,
                      requester: requester, confirmation: confirmation,
                      unverified: unverified };
    // #658: A KERBEROS TOKEN IS MINTED ASYNCHRONOUSLY (the KDC encrypts), so
    // this request's answer is a Promise; every other token is built here.
    if (kerberosOut) {
      log.debug("Leaving WsTrust.handleRst(). A Kerberos token is minted.");
      return this.issueKerberos(issuing).then((minted) => {
        return minted.fault ? minted.fault
                            : this.finishIssue(issuing, minted);
      });
    }
    // A REALM WHOSE KEYS ARE IN THE HSM (#1955 P8 follow-up) has its token
    // signed off the event loop, so this answer is a Promise, as a Kerberos
    // token's is; a software realm's is built here, as it always was.
    if (helpers.keysInHsm()) {
      log.debug("Leaving WsTrust.handleRst(). Signed off the event loop.");
      return this.buildTokenAsync(tokenType, subject, audience, lifetimeMin,
        this.authnContextOf(auth), delegates, requester, undefined,
        jwtIssuer, auth.kind === 'delegated' ? [] : this.amrOf(auth),
        confirmation, unverified)
        .then((built) => {
          return this.finishIssue(issuing, built);
        });
    }
    const tok = this.buildToken(tokenType, subject, audience, lifetimeMin,
                           this.authnContextOf(auth), delegates, requester,
                           undefined, jwtIssuer,
                           auth.kind === 'delegated' ? [] : this.amrOf(auth),
                           confirmation, unverified);
    log.debug("Leaving WsTrust.handleRst(). The token is built.");
    return this.finishIssue(issuing, tok);
  }

  // ---------------------------------------------------------------------------
  // WHAT FOLLOWS AN ISSUED TOKEN (#658: moved out of handleRst() unchanged, so
  // a token minted asynchronously — a Kerberos ticket — reaches it as one
  // built in place does): the RSTR, then its encryption where the
  // application asks for it, and — only once that answer exists — the
  // relying party's sighting, the delegation act and the session.
  // ---------------------------------------------------------------------------
  private finishIssue(issuing: any, tok: any): any {
    const { log, xmlEscape, iso } = this.deps;
    log.debug("Entering WsTrust.finishIssue().");
    if (issuing.confirmation && issuing.confirmation.sessionId) {
      // A SAML assertion and a Kerberos ticket carry no session claim, so
      // their issuance is known by this row alone (#3028).
      require('../common/agent_correlation').append(
        issuing.confirmation.sessionId, 'issuance', tok.id);
    }
    const { doc, version, trustNs, audience, auth, lifetimeMin,
            keyTypeIssued, op } = issuing;

    const appliesToOut = audience
      ? '<wsp:AppliesTo xmlns:wsp="' + WSP_NS + '" xmlns:wsa="' + WSA_NS +
        '">' + WsModel.children('wsp.AppliesTo', {
          endpointReference: '<wsa:EndpointReference>' +
            WsModel.children('wsa.EndpointReference', {
              address: '<wsa:Address>' + xmlEscape(audience) +
                '</wsa:Address>' }) + '</wsa:EndpointReference>' }) +
        '</wsp:AppliesTo>'
      : '';
    // The RSTR's children, in the order the model says `/sts` writes them.
    const rstrParts = {
      tokenType: '<wst:TokenType>' + tok.tokenType + '</wst:TokenType>',
      requestedSecurityToken: '<wst:RequestedSecurityToken>' + tok.xml +
        '</wst:RequestedSecurityToken>',
      // #658: a Kerberos token's session key, which the holder needs to use
      // it (WS-Trust 1.4 section 4.4.2), over TLS only.
      requestedProofToken: tok.proof || '',
      appliesTo: appliesToOut,
      // A Kerberos token's Lifetime is its Authenticator's window: it is
      // good once, within the clock skew of when it was made.
      lifetime: '<wst:Lifetime xmlns:wsu="' + WSU_NS + '">' +
        WsModel.children('wst.Lifetime', {
          created: '<wsu:Created>' + (tok.created || iso(0)) +
            '</wsu:Created>',
          expires: '<wsu:Expires>' + (tok.expires || iso(lifetimeMin)) +
            '</wsu:Expires>' }) + '</wst:Lifetime>',
      keyType: '<wst:KeyType>' + keyTypeIssued + '</wst:KeyType>',
      // 2004/04 spells the reference RequestedTokenReference (#188), the
      // model's `or`.
      requestedAttachedReference: trustNs === WST_2004_04_NS
        ? tok.ref.split('wst:' + WsModel.message(
          'wst.RequestedAttachedReference').element)
          .join('wst:RequestedTokenReference')
        : tok.ref,
      requestedUnattachedReference: tok.unattached || ''
    };

    // ---------------------------------------------------------------------
    // WHAT THIS EXCHANGE SIGNED IN, for the caller to act on (2026-09-05).
    //
    // **AN ISSUED CREDENTIAL IMPLIES A SESSION THIS SERVICE TRACKS**, and until
    // this day WS-Trust was the one family here that issued one and tracked
    // nothing: `startSession()` was called zero times in this file. What that
    // cost was not visible from inside this endpoint — it answered correctly
    // and always had — but from `/admin/sessions` and from a global sign-out,
    // where an assertion this service had minted for somebody five minutes ago
    // belonged to nobody who was signed in. An identity provider that cannot
    // say "this is live" cannot say "I have ended it" either, which is the
    // whole of what a sign-out is.
    //
    // IT IS RETURNED RATHER THAN DONE HERE, and that is deliberate: this
    // function has no `res` and must not acquire one. It is called by the route
    // below AND directly by callers that hand it a body and read a body back,
    // so a cookie written from inside it would be a side effect on an object
    // half its callers do not have. The route starts the session; this says
    // who.
    //
    // ONLY ON AN ISSUE THAT AUTHENTICATED. A Renew whose requester was
    // anonymous is signing nobody in — its subject came off the RenewTarget,
    // which the token said and nobody presented — and Validate and Cancel issue
    // nothing at all. Each of those returns above this line.
    //
    // AND NEVER ON A DELEGATION (2026-09-12). `auth.subject` on an OnBehalfOf /
    // ActAs request is the DELEGATED subject — the person who presented nothing
    // — so this used to start a browser session in the name of somebody who was
    // not there, with amr ["pwd"], on the response to whoever asked. That is
    // wrong in every mode: the requester authenticated and the subject did not,
    // and a session is a statement that its subject signed in. The requester is
    // not signed in either — the token is about somebody else — so nothing is.
    //
    // THE AMR SAYS WHICH CREDENTIAL IT WAS. `pwd` for a UsernameToken, as
    // before; nothing for a SAML assertion, which is evidence of an earlier
    // sign-in elsewhere rather than of a password presented now.
    //
    // #1046: `swk` for a TLS client certificate (amrOf()), and no session for
    // an APPLICATION, whatever it presented — a client credential is not a
    // sign-in, `/tls/sign-in`'s rule for a certificate. Its client secret,
    // assertion and JWT started one until 2026-12-22.
    //
    // NOR FROM A TOKEN NOBODY VERIFIED, which shows no sign-in at all.
    const signIn = auth.subject && auth.kind !== 'none' &&
                   auth.kind !== 'delegated' && !auth.isClient &&
                   !auth.unverified
      ? { username: auth.subject, method: auth.method || 'WS-Trust',
          via: 'WS-Trust ' + op,
          amr: this.amrOf(auth) }
      : null;

    const inner = op === 'renew' || WsTrust.preOasis(trustNs)
      ? this.response(trustNs, rstrParts)
      : ('<wst:RequestSecurityTokenResponseCollection xmlns:wst="' +
        trustNs + '">' + WsModel.children(
        'wst.RequestSecurityTokenResponseCollection', {
          response: '<wst:RequestSecurityTokenResponse>' +
            WsModel.children('wst.RequestSecurityTokenResponse',
                             rstrParts) +
            '</wst:RequestSecurityTokenResponse>' }) +
        '</wst:RequestSecurityTokenResponseCollection>');
    const action = WsTrust.answerAction(op === 'renew' ? 'renew' : 'issue',
                                        trustNs);
    const sealing = this.sealedBody(this.envelope(version, action, inner),
                                    doc, audience, version, trustNs);
    // A RESPONSE SIGNED IN THE HSM (#1917) is sealed off the event loop, so
    // what follows the seal runs when it resolves, as an HSM token's issue
    // already does (handleRst()); every other seal is in place.
    if (WsTrust.isPending(sealing)) {
      log.debug("Leaving WsTrust.finishIssue(). Sealed off the event loop.");
      return sealing.then((held: any): any => {
        return this.issueSealed(issuing, tok, signIn, held);
      });
    }
    log.debug("Leaving WsTrust.finishIssue(). Sealed.");
    return this.issueSealed(issuing, tok, signIn, sealing);
  }

  // ---------------------------------------------------------------------------
  // WHAT FOLLOWS A SEALED ISSUE (#1917: moved out of finishIssue() unchanged,
  // so a response signed off the event loop reaches it as one sealed in place
  // does): the sighting and the delegation act, which follow a response that
  // will be sent. A seal that failed issued nothing.
  // ---------------------------------------------------------------------------
  private issueSealed(issuing: any, tok: any, signIn: any, held: any): any {
    const { applications, delegation, log, delegationPolicy } = this.deps;
    log.debug("Entering WsTrust.issueSealed().");
    const { version, trustNs, audience, subject, auth,
            delegationDecision, op } = issuing;
    if (held.fault) {
      log.debug("Leaving WsTrust.issueSealed(). The response was not " +
                "sealed.");
      return held.fault;
    }

    // THE RELYING PARTY. AppliesTo is WS-Trust's name for the service a token
    // is being issued FOR, and this is where one is about to be. It is optional
    // in an RST — a token with no AppliesTo has no audience restriction, which
    // is a state this service deliberately allows in development — so an
    // absent one records nothing rather than an empty application. In product
    // only a REGISTERED AppliesTo reaches here (#496), and a sighting of an
    // entry that does not exist creates nothing there anyway.
    //
    // The SECOND kind is the mirror of wsfed.ts's: where the token issued is a
    // SAML 2.0 assertion, this AppliesTo is also its audience, which is exactly
    // what `saml2-service-provider` is defined as in KINDS. Recording only the
    // WS-Trust kind left that one reachable through WS-Federation alone, so the
    // console's filter answered "no SAML 2.0 service providers" for a service
    // that had just issued one. A JWT gets no second kind — there is no row for
    // it, and inventing a spelling here is how one application comes to be
    // listed under two.
    if (audience) {
      applications.seen({
        identifier: audience,
        kind: tok.tokenType === SAML2_TOKEN_TYPE
          ? ['wstrust-relying-party', 'saml2-service-provider']
          : 'wstrust-relying-party',
        protocol: 'WS-Trust',
        user: subject || '',
        note: 'a token was issued for this AppliesTo',
        fields: { wstrustAppliesTo: audience, samlEntityId: audience }
      });
    }

    // -------------------------------------------------------------------------
    // THE DELEGATION ACT, for /admin/delegation.
    //
    // Recorded here rather than in authenticate() for the reason the KDC
    // records its own at the bottom of handleTgsReq(): the token exists and
    // the response that carries it has been sealed. An act recorded where
    // the decision was made would name a credential nobody ever held, and
    // one recorded before the seal would name one that was not sent. It is
    // also the only place that knows the AppliesTo, which is the TARGET —
    // authenticate() reads the security header and never sees it.
    //
    // Nothing about this is a check. This service accepts any delegation from
    // anybody about anybody, and the row says so in the column where a Kerberos
    // row names an attribute. That asymmetry is the most useful thing on the
    // page: the same picture, policed at one end and not at the other.
    // -------------------------------------------------------------------------
    if (auth.delegation) {
      const via = auth.delegation.element;
      // -----------------------------------------------------------------------
      // WHICH APPLICATION THE AppliesTo IS, when one has registered it.
      //
      // The same resolution the token endpoint performs for an RFC 8693
      // `audience`, arriving through a different protocol, and it is here for
      // the same reason: this string names a SERVICE —
      // `https://esb.example.com` — and the register is keyed by the identifier
      // an application PRESENTS. An act filed under the URI draws a box on
      // /admin/delegation/map that nothing else in the picture mentions, so a
      // two-hop chain through a middle tier comes out as two unconnected
      // halves: the AppliesTo the first hop asked for and the name the second
      // hop authenticated AS are one application under two names.
      //
      // NOTHING IS REFUSED. An AppliesTo nobody registered resolves to null and
      // is recorded verbatim, exactly as it was before this existed — and the
      // raw string stays in the sentence beside the target either way, because
      // what was asked for is a fact about the request and must not be lost to
      // a resolution. See applications.forAppliesTo().
      // -----------------------------------------------------------------------
      const targetApplication = audience ? applications.forAppliesTo(audience)
                                         : null;
      if (targetApplication) {
        log.debug('the AppliesTo "' + audience + '" is registered to ' +
                  'application "' + targetApplication.identifier + '" on ' +
                  targetApplication.matchedAttribute + ', so the delegation ' +
                  'is recorded against that application rather than against ' +
                  'the URI.');
      }
      // AND WHETHER THE REQUESTER IS ONE TOO. The middle tier of a WS-Trust
      // chain authenticates with a credential rather than by naming an
      // application, so `presented` is where it belongs and is what the picture
      // keys the box on. But an ESB asking for a token to reach a back end IS
      // an application, and where this registry already holds an entry under
      // that name the act says so: the box then links to the entry and is drawn
      // as a service rather than as a person. A LOOKUP and not a claim — an
      // unknown name leaves the slot empty, exactly as before.
      const requesterApplication = auth.delegation.requester
        ? applications.get(auth.delegation.requester) : null;
      require('../common/agent_metrics').answered(true, false);
      delegation.record({
        protocol: 'WS-Trust',
        type: via === 'ActAs' ? 'wstrust-actas' : 'wstrust-onbehalfof',
        outcome: 'issued',
        initial: {
          presented: subject,
          what: 'the subject named in <wst:' + via + '>, who presented ' +
                                                     'nothing here'
        },
        intermediary: {
          // Empty where the request presented no credential of its own, which
          // is allowed here and is worth seeing: an ANONYMOUS requester asked
          // for a token about somebody else and got one. The page draws that as
          // a gap in the chain rather than as a missing value.
          presented: auth.delegation.requester,
          application: requesterApplication ? requesterApplication.identifier :
                       '',
          what: auth.delegation.requester
            ? 'the requester, authenticated by ' +
              auth.delegation.requesterMethod +
              (requesterApplication
                ? ', and an application in this registry'
                : '')
            : 'nobody — the request presented no credential of its own, and ' +
              'this service issued the token anyway'
        },
        target: {
          application: targetApplication ? targetApplication.identifier :
                       audience,
          what: audience
            ? (targetApplication
                ? 'the application registered for the AppliesTo "' + audience +
                  '" on ' + targetApplication.matchedAttribute + ', which is ' +
                  'also the assertion\'s audience. The request named the ' +
                  'service; this registry named the application'
                : 'the AppliesTo, which is also the assertion\'s audience. ' +
                  'No application here has registered it, so it is recorded ' +
                  'exactly as it was asked for')
            : 'unstated — the RST carried no AppliesTo, so the token issued ' +
              'has no audience restriction at all'
        },
        // WHAT ALLOWED IT (#108), the way a Kerberos row names an attribute
        // — or, in development, what WOULD have refused it.
        authorizedBy: delegationDecision
          ? delegationPolicy.rowText(delegationDecision)
          : 'nothing: no delegation was decided',
        consumed: (auth.delegation.requester
          ? [Object.assign({ kind: 'WS-Security credential',
                             note: auth.delegation.requesterMethod },
                           auth.delegation.requesterTokenId
                             ? { identifier:
                                   auth.delegation.requesterTokenId }
                             : {})]
          : [] as any[]).concat(auth.delegation.tokenId
          ? [{ kind: 'delegated token',
               identifier: auth.delegation.tokenId,
               note: this.consumedNote(via, auth.delegation.tokenKind) }]
          : []),
        produced: [{
          kind: tok.kerberos ? 'Kerberos AP-REQ'
            : tok.tokenType === SAML11_TOKEN_TYPE ? 'SAML 1.1 assertion'
            : tok.tokenType === SAML2_TOKEN_TYPE ? 'SAML 2.0 assertion'
                                                   : 'JWT',
          identifier: tok.id || '',
          note: tok.kerberos
            ? 'its Kerberosv5APREQSHA1 key identifier; the ticket inside is ' +
              'for ' + tok.kerberos.servicePrincipal
            : tok.id
            ? (tok.tokenType === JWT_TOKEN_TYPE ? 'jti' : 'AssertionID')
            : 'this token carries no identifier'
        }],
        note: auth.delegation.both
          ? 'The request carried BOTH <wst:OnBehalfOf> and <wst14:ActAs>. ' +
            'OnBehalfOf is what this act is attributed to, which is the ' +
            'order this service has always read them in.'
          : this.actNote(via, tok.tokenType)
      });
    }

    const leaving = op === 'renew'
      ? 'Renew answered with a fresh token.'
      : (WsTrust.preOasis(trustNs)
        ? 'Issue answered with an RSTR (a pre-OASIS version).'
        : 'Issue answered with an RSTR Collection.');
    log.debug("Leaving WsTrust.issueSealed(). " + leaving);
    return { status: HttpStatus.OK, version: version, signIn: signIn,
             body: held.xml };
  }

  // **`no-store`, LIKE EVERY OTHER DOCUMENT HERE THAT DESCRIBES A KEY.** In
  // development mode this certificate is made when the process starts and is
  // thrown away when it stops — the root CLAUDE.md's *Signing keys, and any
  // document that publishes one* — so a cached copy outlives the key it names,
  // and a client that re-read it from a proxy would be checking this service's
  // signatures against the certificate of a service that is no longer running.
  // It was the ONE metadata document in this service served without the header,
  // which tests/protocol/sts_metadata_anonymous.js found by asking the same
  // question of all nineteen of them at once.
  private stsCertEndpoint(req, res) {
    const { log, STS } = this.deps;
    log.debug("Entering the STS certificate endpoint.");
    // The XML signing key's certificate (#42, D2): what signs the SAML
    // assertions this STS issues — a PINNED key's where the realm signs with
    // one (#263).
    const signer = STS.xmlSigner;
    res.type('text/plain').set('Cache-Control', 'no-store')
       .send(signer && signer.pinned ? signer.certPem : STS.xml.certPem);
    log.debug("Leaving the STS certificate endpoint.");
  }

  // THE REALM'S ONE ISSUER at a base URL (#480, #523): what
  // /.well-known/oauth-authorization-server publishes for the realm's
  // authorization server there — a JWT's `iss` and a SAML assertion's Issuer
  // alike. `common/issuer_names.ts` decides it for every protocol; with no
  // base it reads the ambient request's, else the process's own with the
  // realm's prefix.
  private oauthIssuer(base: string): string {
    const { log } = this.deps;
    log.debug("Entering WsTrust.oauthIssuer().");
    const out = IssuerNames.issuer(base);
    log.debug("Leaving WsTrust.oauthIssuer(). " + out);
    return out;
  }

  private stsDescriptionEndpoint(req, res) {
    const { log } = this.deps;
    log.debug("Entering the STS description endpoint.");
    // #523: one name, the realm's OAuth issuer, for every token this STS
    // issues — a SAML assertion's Issuer and a JWT's `iss`.
    res.type('text/plain').send('WS-Trust STS. POST a SOAP ' +
                                'RequestSecurityToken here.\nIssuer: ' +
                                this.oauthIssuer(helpers.baseUrlOf(req)) +
                                '\n');
    log.debug("Leaving the STS description endpoint.");
  }

  // -------------------------------------------------------------------------
  // THE PERSON'S RISK STANDING, READ BEFORE THE EXCHANGE (#62 P3). An RST
  // rests on no session, so the issuance policy's risk facts are the
  // person's standing — and `handleRst()` asks the gate synchronously, so the
  // standing is read from the store HERE, first, for the name the request
  // CLAIMS (a UsernameToken's Username). Nothing is authenticated by it and
  // nothing is decided: a name that turns out not to authenticate simply
  // left a standing in this process's cache. Never rejects; a store that
  // cannot answer leaves the decision to roles alone.
  // -------------------------------------------------------------------------
  private stsEndpoint(req, res) {
    const { log, validation, textByLocal } = this.deps;
    log.debug("Entering WsTrust.stsEndpoint().");
    const self = this;
    let claimed = '';
    const read = validation.parseXml(req.body || '', 'request');
    // WHAT THE DOOR READS IS THE OPENED REQUEST (#1668, on #1908's review).
    // The WSDL lets a client encrypt any header or the Body, so a
    // UsernameToken, an OnBehalfOf or an AppliesTo may arrive as
    // ciphertext. The home cell, the claimed name and the door's
    // assessment are read from an opened copy, or a request that encrypted
    // its UsernameToken would be assessed as nobody's. The signature and
    // the Kerberos tokens are read from the request as it arrived
    // (signedReading() takes both orders).
    const view = read.ok && WsEncryption.hasCiphertext(read.value)
      ? (WsEncryption.openedCopy(read.value) || read.value)
      : (read.ok ? read.value : null);
    if (read.ok) {
      claimed = textByLocal(view, 'Username');
    }
    // THE PERSON'S HOME CELL (#98 D10), before anything is read, verified,
    // recorded or spent: see homeNameOf(). Single-cell mode goes straight
    // on, as it always did.
    // #1046: a request whose only requester credential is the connection's
    // TLS client certificate is served where it arrived — the certificate
    // is the SOCKET's, and a relayed request carries no socket to present
    // it on — so homeNameOf() is told not to fall back to the delegated
    // subject's home.
    const home = read.ok && cells.isMulti() && !req.stsCellRelay
      ? this.homeNameOf(view, this.verifiedOnConnection(req)) : '';
    // THE DELEGATED SUBJECT, when it is somebody other than the person the
    // request is served for: see delegatedHere().
    const delegated = read.ok && cells.isMulti()
      ? this.delegatedNameOf(view, home) : '';
    if (home) {
      log.debug("Leaving WsTrust.stsEndpoint(). Finding the home cell.");
      return cellPlacement.relayToHome(req, res,
        require('../common/realms').currentId(), 'name', home,
        'a WS-Trust request').then(function (relayed: boolean): unknown {
          return relayed ? undefined
            : self.stsEndpointHere(req, res, claimed, delegated,
                                   read.value, view);
        });
    }
    log.debug("Leaving WsTrust.stsEndpoint().");
    return this.stsEndpointHere(req, res, claimed, delegated,
                                read.ok ? read.value : null, view);
  }

  // Whom a delegated JWT names, unverified: only to find who has to confirm
  // them. The exchange verifies it.
  private claimedByJwt(jwtEl): string {
    const { log } = this.deps;
    log.debug("Entering WsTrust.claimedByJwt().");
    let claims: any = null;
    try {
      claims = JSON.parse(Buffer.from(String(jwtEl.textContent || '').trim()
        .split('.')[1] || '', 'base64url').toString('utf8'));
    } catch (e) {
      log.debug("Caught in WsTrust.claimedByJwt(): " +
                ((e && e.message) || e));
      claims = null;
    }
    const sub = String((claims && claims.sub) || '');
    log.debug("Leaving WsTrust.claimedByJwt().");
    return /^urn:uuid:/i.test(sub) ? sub
      : String((claims && claims.name) || '').trim();
  }

  // The subject of an OnBehalfOf / ActAs, when the request is served for
  // somebody ELSE — its requester, whose home this is (homeNameOf()). ''
  // when nothing is delegated, or the delegated subject is the one the
  // request was placed by.
  private delegatedNameOf(doc, placedBy: string): string {
    const { firstByLocal, log } = this.deps;
    log.debug("Entering WsTrust.delegatedNameOf().");
    const obo = firstByLocal(doc, 'OnBehalfOf') || firstByLocal(doc, 'ActAs');
    // The assertion's own NameID, where there is one: what delegatedSubject()
    // verifies.
    const inner = obo ? firstByLocal(obo, 'Assertion') : null;
    const said = inner || obo;
    const named = said ? firstByLocal(said, 'NameID') ||
                         firstByLocal(said, 'NameIdentifier') : null;
    const jwt = !obo || inner ? null : this.delegatedJwtElement(obo);
    const name = jwt ? this.claimedByJwt(jwt)
      : named ? String(named.textContent || '').trim() : '';
    log.debug("Leaving WsTrust.delegatedNameOf().");
    return name && name.toLowerCase() !== String(placedBy || '').toLowerCase()
      ? name : '';
  }

  // ---------------------------------------------------------------------------
  // A DELEGATED SUBJECT HOMED IN ANOTHER CELL (#98 section 5,
  // `fetch-attributes`). The request is served at its REQUESTER's home, whose
  // directory does not hold the person the token is about — so the token's
  // subject, its configured attributes, the delegation policy's flags on
  // their entry and the issuance policy's roles would be made from nothing.
  // Their home is asked for their credential-free attributes
  // (`common/cell_attributes.ts`), which it releases only where the transfer
  // policy says, and the exchange runs with them held in this process's
  // directory for exactly its own synchronous duration.
  //
  // FAIL-CLOSED (D6): home refusing to release them, or not reachable, is a
  // refused issuance — a Fault naming which, never a token about somebody
  // this cell cannot describe. A person already held here as a projection is
  // read as they are; one unknown to every cell is served as a name nobody
  // knows always was.
  // ---------------------------------------------------------------------------
  private async delegatedHere(req, res, delegated: string,
                              doc): Promise<unknown> {
    const { log } = this.deps;
    log.debug("Entering WsTrust.delegatedHere().");
    const cellSessions = require('../common/cell_sessions');
    const realmId = require('../common/realms').currentId();
    const unreachable = 'STS-CELL-0125';
    // A JWT says a subject, and one of somebody not held here does not stand
    // (standingProblem()).
    if (/^urn:uuid:/i.test(delegated) ||
        cellSessions.isProjected(realmId, 'name', delegated) ||
        // Or by another name of theirs, such as a pseudonym.
        cellSessions.isProjected(realmId, 'uuid',
          String(helpers.subjectForName(delegated) || ''))) {
      // Held here, and issued about only once their home confirms them.
      const said = await cellSessions.confirmSubject(realmId, delegated, true);
      log.debug("Leaving WsTrust.delegatedHere(). Held here already. " +
                said.ok);
      if (said.ok) {
        this.confirmedFor(req, delegated);
      }
      return said.ok ? this.stsEndpointNow(req, res)
        : this.delegatedRefused(req, res, doc,
            said.unanswered ? unreachable : 'STS-CELL-0056');
    }
    let home = '';
    try {
      home = await require('../common/cell_routing').homeOf(realmId, 'name',
                                                            delegated, true);
    } catch (e) {
      log.debug("Caught in WsTrust.delegatedHere(): " +
                ((e && e.message) || e));
      log.debug("Leaving WsTrust.delegatedHere(). No index.");
      return this.delegatedRefused(req, res, doc, unreachable);
    }
    if (!home || home === cells.id() || !cells.get(home)) {
      // Not known elsewhere is not homed here: an entry copied from another
      // cell says whose it is.
      const said = await cellSessions.confirmSubject(realmId, delegated, true);
      if (!said.ok) {
        log.debug("Leaving WsTrust.delegatedHere(). Not homed here.");
        return this.delegatedRefused(req, res, doc,
          said.unanswered ? unreachable : 'STS-CELL-0056');
      }
      this.confirmedFor(req, delegated);
      log.debug("Leaving WsTrust.delegatedHere(). Served here.");
      return this.stsEndpointNow(req, res);
    }
    const got: any = await cellAttributes.fetch(realmId, delegated, home);
    if (!got.ok) {
      log.debug("Leaving WsTrust.delegatedHere(). Not released.");
      return this.delegatedRefused(req, res, doc, got.code);
    }
    log.debug("Leaving WsTrust.delegatedHere(). Released.");
    return cellAttributes.withPerson(realmId, got.projection, () => {
      // Releasing them is home's word for them.
      this.confirmedFor(req, delegated);
      return this.stsEndpointNow(req, res);
    });
  }

  // Whom home confirmed for this request, as unasked() reads them.
  private confirmedFor(req, who: string): void {
    const { log } = this.deps;
    log.debug("Entering WsTrust.confirmedFor().");
    const sub = /^urn:uuid:/i.test(who) ? who
      : String(helpers.subjectForName(who) || '');
    req.stsHomesConfirmed = (req.stsHomesConfirmed || [])
      .concat([who.toLowerCase(), sub.toLowerCase()].filter(Boolean));
    log.debug("Leaving WsTrust.confirmedFor().");
  }

  // THE REQUESTER, CONFIRMED BY THEIR HOME (#98 D6) before the exchange: who
  // the door authenticated or, where it did not (a delegation), whom each
  // credential of the request says. One homed elsewhere is served here where
  // the credential cannot travel (the connection's certificate, a Kerberos
  // token). Answers the code to refuse with, or ''.
  private async requesterRefusal(req, view, door: any): Promise<string> {
    const { log } = this.deps;
    log.debug("Entering WsTrust.requesterRefusal().");
    if (!cells.isMulti() || !view) {
      log.debug("Leaving WsTrust.requesterRefusal(). Nothing to ask.");
      return '';
    }
    const connection = this.connectionOf(req);
    const names: string[] = [this.homeNameOf(view,
      this.verifiedOnConnection(req))];
    if (door && door.auth) {
      names.push(String((door.auth.ok && door.auth.subject) || ''));
      if (door.auth.ok && door.auth.kind === 'none') {
        // Asked by nobody: a Renew is about whom its RenewTarget names.
        names.push(this.renewedNameOf(view));
      }
    } else {
      const held = this.connectionCertificate(connection);
      names.push(String((held && held.ok && held.subject) || ''));
    }
    const tickets = connection.kerberos || {};
    Object.keys(tickets).forEach(function (key) {
      const one = tickets[key];
      names.push(String((one && one.ok && !one.isService && one.name) || ''));
    });
    const realmId = require('../common/realms').currentId();
    for (const name of new Set(names.filter(Boolean))) {
      const said = await require('../common/cell_sessions')
        .confirmSubject(realmId, name, true);
      if (!said.ok) {
        log.debug("Leaving WsTrust.requesterRefusal(). Refused.");
        return said.unanswered ? 'STS-CELL-0125' : 'STS-CELL-0056';
      }
      this.confirmedFor(req, name);
    }
    log.debug("Leaving WsTrust.requesterRefusal(). Confirmed.");
    return '';
  }

  // Whom the assertion in a RenewTarget names, or ''.
  private renewedNameOf(doc): string {
    const { firstByLocal, log } = this.deps;
    log.debug("Entering WsTrust.renewedNameOf().");
    const target = firstByLocal(doc, 'RenewTarget');
    const named = target ? firstByLocal(target, 'NameID') ||
                           firstByLocal(target, 'NameIdentifier') : null;
    log.debug("Leaving WsTrust.renewedNameOf().");
    return named ? String(named.textContent || '').trim() : '';
  }

  // WHETHER A TOKEN WOULD BE ISSUED TO OR ABOUT SOMEBODY HOME WAS NOT ASKED
  // ABOUT. What is asked before the exchange is what the request says; this is
  // asked of the people it verified, so the two cannot differ.
  private unasked(names: string[], connection): boolean {
    const { log } = this.deps;
    log.debug("Entering WsTrust.unasked().");
    if (!cells.isMulti()) {
      log.debug("Leaving WsTrust.unasked(). Single-cell.");
      return false;
    }
    const asked: string[] = (connection && connection.homes) || [];
    const realmId = require('../common/realms').currentId();
    const cellSessions = require('../common/cell_sessions');
    const out = names.some(function (name) {
      if (!name || asked.indexOf(name.toLowerCase()) >= 0) {
        return false;
      }
      let sub = '';
      try {
        sub = String(helpers.subjectForNameOrThrow(name) || '');
      } catch (e) {
        log.debug("Caught in WsTrust.unasked(): " +
                  ((e && e.message) || e));
        return true;
      }
      return (cellSessions.isProjected(realmId, 'name', name) ||
              cellSessions.isProjected(realmId, 'uuid', sub)) &&
        asked.indexOf(sub.toLowerCase()) < 0;
    });
    log.debug("Leaving WsTrust.unasked(). " + out);
    return out;
  }

  // The Fault for somebody whose home did not answer, or said no: the
  // delegated subject, or the requester.
  private delegatedRefused(req, res, doc, code: string,
                           requester?: boolean): undefined {
    const { errorCodes, log } = this.deps;
    log.debug("Entering WsTrust.delegatedRefused(). " + code);
    const version = this.detectSoapVersion(doc,
      req.headers['content-type'] || '');
    const silent = code === 'STS-CELL-0125';
    errorCodes.mark(res, code);
    res.status(silent ? HttpStatus.SERVICE_UNAVAILABLE : HttpStatus.FORBIDDEN)
       .type(version === '1.1' ? 'text/xml; charset=utf-8'
                               : 'application/soap+xml; charset=utf-8')
       // error-code: none — marked above: 0125, 0056 or what
       // `cell_attributes.ts` named.
       .send(this.soapFault(version, (requester
         ? 'The requester is' : 'The subject of this request\'s ' +
         'delegation is') + ' held in another part of this service, which ' +
         (silent ? 'could not be reached'
           : 'did not release what a token about them needs') +
         ', so no token is issued about them.', 'RequestFailed',
         this.trustNsOf(doc)));
    log.debug("Leaving WsTrust.delegatedRefused().");
    return undefined;
  }

  // ---------------------------------------------------------------------------
  // WHICH PERSON'S HOME SERVES AN RST (#98 D10). A request is served where the
  // person whose CREDENTIAL it presents is homed, because that is the one
  // cell that can verify it — a UsernameToken's password is checked against
  // a `userPassword` only the home cell holds, and a person's second factor,
  // lockout and app passwords are there too. In order:
  //
  //   1. the requester's UsernameToken, by its Username;
  //   2. the requester's own SAML assertion, by its NameID. **An assertion
  //      this realm signed would VERIFY in any cell** — the signing keys are
  //      the global tier's (D8) — and it is relayed anyway, because what
  //      follows the verification is the person's: the authentication is
  //      recorded against their entry, the issuance policy and the risk
  //      standing read it, the token's attributes are its attributes, and a
  //      browser session may be started for them. None of that exists
  //      outside their home;
  //   3. with no requester credential (development's delegation with nobody
  //      in the requester's seat), the subject of the OnBehalfOf / ActAs.
  //
  // **A DELEGATION ACROSS CELLS IS SERVED AT THE REQUESTER'S HOME**, which
  // does not hold the delegated subject's entry when that person is homed
  // elsewhere; the token about them then carries what that cell knows of
  // them, which is nothing beyond the name. Fetching a subject's attributes
  // from its home is the design's `fetch-attributes` operation (#98 section
  // 5), not built yet — recorded in `ws-trust/CLAUDE.md`.
  //
  // A NameID that is not a login name (an email address, a pairwise value)
  // is unknown to the routing index, and the request is served where it
  // arrived — the answer it always had.
  // ---------------------------------------------------------------------------
  private homeNameOf(doc, certificateOnConnection?: boolean): string {
    const { firstByLocal, log, textByLocal } = this.deps;
    log.debug("Entering WsTrust.homeNameOf().");
    const nameOf = function (el): string {
      log.debug("Entering nameOf().");
      const named = el ? firstByLocal(el, 'NameID') ||
                         firstByLocal(el, 'NameIdentifier') : null;
      log.debug("Leaving nameOf().");
      return named ? String(named.textContent || '').trim() : '';
    };
    const scope = this.credentialScope(doc);
    // #521: a signed request is placed by its signer — the urn:sts: name a
    // BinarySecurityToken's certificate carries, read and not verified (the
    // home cell verifies it). A signer named any other way, or by an
    // outside certificate, is served where it arrived.
    const reading = this.deps.stsCrypto.readWsSecuritySignature(
      new XMLSerializer().serializeToString(doc));
    if (reading.present) {
      let signer = '';
      try {
        const ref = reading.keyReference || {};
        const x509 = ref.kind === 'token'
          ? this.deps.stsCrypto.parseCertificate(
            Buffer.from(String(ref.certB64), 'base64')) : null;
        // A person in either spelling (#1827): a service account is homed
        // like anybody else, and the home cell checks the claim.
        const urn = x509 ? SubjectUrn.namesIn(
          String(x509.subjectAltName || ''), SubjectUrn.PERSON_FORMS)[0]
          : null;
        signer = urn ? urn.name : '';
      } catch (e) {
        log.debug("Caught in WsTrust.homeNameOf(): " +
                  ((e && e.message) || e));
        // Unreadable: no name, served where it arrived.
        signer = '';
      }
      log.debug("Leaving WsTrust.homeNameOf(). The signer.");
      return signer;
    }
    const ut = this.firstOwnedByRequester(scope, 'UsernameToken');
    if (ut) {
      log.debug("Leaving WsTrust.homeNameOf(). A UsernameToken.");
      return String(textByLocal(ut, 'Username') || '').trim();
    }
    const assertion = this.firstOwnedByRequester(scope, 'Assertion');
    if (assertion) {
      log.debug("Leaving WsTrust.homeNameOf(). The requester's assertion.");
      return nameOf(assertion);
    }
    // The requester's own JWT (#519): its sub, read and not verified — the
    // home cell verifies it — to the username this directory knows.
    const jwtEl = this.requesterJwtElement(scope);
    if (jwtEl) {
      let sub = '';
      try {
        const token = String(jwtEl.textContent || '').trim();
        sub = String(JSON.parse(Buffer.from(token.split('.')[1] || '',
          'base64url').toString('utf8')).sub || '');
      } catch (e) {
        log.debug("Caught in WsTrust.homeNameOf(): " +
                  ((e && e.message) || e));
        // Unreadable: no name, served where it arrived.
        sub = '';
      }
      log.debug("Leaving WsTrust.homeNameOf(). The requester's JWT.");
      return this.nameOfSubject(sub) || '';
    }
    // A KERBEROS TOKEN NAMES ITS CLIENT ONLY INSIDE WHAT IS ENCRYPTED
    // (#658): the ticket's enc-part and the Authenticator, under keys only
    // the acceptor holds — so there is no name to read unverified, as there
    // is in a UsernameToken. And accepting it here, to read one, would SPEND
    // it (the acceptor's replay claim), so the home cell would refuse the
    // relayed request as a replay. It is served where it arrived.
    if (this.requesterKerberosElement(scope) ||
        this.kerberosElementsIn(firstByLocal(doc, 'OnBehalfOf') ||
                                firstByLocal(doc, 'ActAs')).length) {
      log.debug("Leaving WsTrust.homeNameOf(). A Kerberos token: served " +
                "here.");
      return '';
    }
    if (certificateOnConnection) {
      log.debug("Leaving WsTrust.homeNameOf(). The connection's " +
                "certificate: served here.");
      return '';
    }
    log.debug("Leaving WsTrust.homeNameOf(). The delegated subject.");
    return nameOf(firstByLocal(doc, 'OnBehalfOf') ||
                  firstByLocal(doc, 'ActAs'));
  }

  // Whether this request's connection carries a VERIFIED TLS client
  // certificate (#1046), for homeNameOf(): the cheap half of
  // connectionCertificate()'s question, and enough to keep the request
  // where its socket is.
  private verifiedOnConnection(req): boolean {
    const { config, log } = this.deps;
    log.debug("Entering WsTrust.verifiedOnConnection().");
    const socket = req ? (req.socket || req.connection || null) : null;
    const yes = !!socket && socket.authorized === true &&
      config.value('wstrust.acceptClientCertificate') !== false;
    log.debug("Leaving WsTrust.verifiedOnConnection(). " + yes);
    return yes;
  }

  // ---------------------------------------------------------------------------
  // The endpoint, once the request is known to be served HERE.
  //
  // THE STANDINGS, READ FIRST (#62 P3): the requester's, and — new with
  // #499 — the subject of an OnBehalfOf / ActAs, whose standing is what a
  // delegated hop is decided on and which a node that did not see their
  // sign-in holds only from the store. Then THE SIGN-IN ITSELF IS ASSESSED
  // AT THE DOOR (doorAssessment(), #499), and the exchange is decided on
  // that assessment rather than on the standing an earlier one left —
  // which is what risk/CLAUDE.md's door table always said WS-Trust did.
  // ---------------------------------------------------------------------------
  // THE PEOPLE BEHIND AN AGENT, HOMED IN OTHER CELLS (#3259): their homes are
  // asked whether they stand before the exchange, which reads them
  // synchronously. Who is an agent is what the request says, read and not
  // verified: it only chooses whom to ask about. A requester known by the
  // connection's certificate is the one the door authenticated.
  private async askHomes(doc, door: any): Promise<void> {
    const { log } = this.deps;
    log.debug("Entering WsTrust.askHomes().");
    if (!doc || !cellPeople.asking()) {
      log.debug("Leaving WsTrust.askHomes(). Nothing to ask.");
      return;
    }
    const names: string[] = [String((door && door.auth &&
      door.auth.subject) || '')];
    const claims: any[] = [];
    const all = doc.getElementsByTagName('*');
    for (let i = 0; i < all.length; i++) {
      const local = String(all[i].localName || '');
      const text = ['Username', 'NameID', 'NameIdentifier',
                    'BinarySecurityToken', 'JWT'].indexOf(local) >= 0
        ? String(all[i].textContent || '').trim() : '';
      const said = text ? cellPeople.claimsOf(text) : null;
      if (said) {
        claims.push(said);
        names.push(String(said.sub || ''));
      } else if (text) {
        names.push(text);
      }
    }
    await cellPeople.prepare({ agents: names, claims: claims,
      clients: names.map((one) => this.clientIdOf(one)) });
    log.debug("Leaving WsTrust.askHomes().");
  }

  private stsEndpointHere(req, res, claimed, delegated?: string, doc?,
                          opened?) {
    const { log, subjectForName, firstByLocal } = this.deps;
    log.debug("Entering WsTrust.stsEndpointHere().");
    const self = this;
    // The opened request, for everything but the signature and the
    // Kerberos tokens (stsEndpoint()).
    const view = opened || doc;
    const names: string[] = [];
    if (claimed) {
      names.push(String(claimed));
    }
    const obo = view ? firstByLocal(view, 'OnBehalfOf') ||
                       firstByLocal(view, 'ActAs') : null;
    const oboNamed = obo ? firstByLocal(obo, 'NameID') ||
                           firstByLocal(obo, 'NameIdentifier') : null;
    const oboName = oboNamed ? String(oboNamed.textContent || '').trim() : '';
    if (oboName && names.indexOf(oboName) < 0) {
      names.push(oboName);
    }
    const preloads = names.map(function (name: string): Promise<unknown> {
      try {
        const sub = String(subjectForName(name) || '');
        return sub ? require('../risk/risk_engine').loadStanding(
          require('../common/realms').currentId(), name, sub)
          : Promise.resolve(null);
      } catch (e) {
        log.debug("Caught in WsTrust.stsEndpointHere(): " +
                  ((e && e.message) || e));
        // No risk engine in this process: nothing to read, and the roles
        // decide.
        return Promise.resolve(null);
      }
    });
    const serve = async function (door: any): Promise<unknown> {
      log.debug("Entering serve().");
      const code = await self.requesterRefusal(req, view, door);
      if (code) {
        log.debug("Leaving serve(). The requester's home.");
        return self.delegatedRefused(req, res, view, code, true);
      }
      log.debug("Leaving serve().");
      return delegated ? self.delegatedHere(req, res, delegated, view)
                       : self.stsEndpointNow(req, res, door);
    };
    log.debug("Leaving WsTrust.stsEndpointHere().");
    return Promise.all(preloads).then(function (): Promise<unknown> {
      // #521: a signed request's revocation and replay answers first, so
      // every authentication below reads them.
      return self.prepareMessageSignature(req, doc);
    }).then(function (): Promise<unknown> {
      // #658: every Kerberos token accepted, so every seat reads a verdict.
      return self.prepareKerberosAt(req, doc);
    }).then(function (): Promise<unknown> {
      return delegated ? Promise.resolve(null)
                       : self.doorAssessment(req, view);
    }).then(async function (door: any): Promise<unknown> {
      await self.askHomes(view, door);
      return door;
    }).then(serve, function (e: any): unknown {
      log.debug("Caught in WsTrust.stsEndpointHere(): " +
                ((e && e.message) || e));
      // loadStanding() and doorAssessment() never reject; this is their
      // belt and braces. Served as before #499: authenticated inside the
      // exchange and decided on the standing.
      return serve(null);
    });
  }

  // ---------------------------------------------------------------------------
  // THE SIGN-IN, ASSESSED AT THE DOOR (#499; rcbj's decision 2 on the
  // ticket). An Issue or a Renew that delegates nothing signs its requester
  // in, so it is authenticated HERE, before the exchange, and — when it
  // authenticated a person — assessed with `authn.assessSignIn()`, the same
  // call every other door makes between the credential and the decision.
  // The assessment is RECORDED (it moves the person's history and standing,
  // as every sign-in's does) and the exchange is decided on it, so a person
  // held at MEDIUM by an earlier sign-in is let through the moment this one
  // scores lower, and refused the moment it scores higher. The TLS stack is
  // the exception (#1389): it is counted when the exchange succeeds, from
  // `settle()`, and a refused attempt leaves it unseen.
  //
  // Answers `{ auth, username, assessment, facts }`, `{ auth }` for a
  // credential that did not authenticate a person (handleRst() answers its
  // Fault without verifying it again), or null for a request this does not
  // apply to: no document, a delegation, an operation that signs nobody in.
  // Never rejects: an engine that failed answers `{ auth }`, and the
  // standing decides, as it did.
  // ---------------------------------------------------------------------------
  private async doorAssessment(req, doc): Promise<any> {
    const { authn, firstByLocal, log, textByLocal } = this.deps;
    log.debug("Entering WsTrust.doorAssessment().");
    if (!doc || firstByLocal(doc, 'OnBehalfOf') ||
        firstByLocal(doc, 'ActAs')) {
      log.debug("Leaving WsTrust.doorAssessment(). Not a sign-in here.");
      return null;
    }
    const op = String(textByLocal(doc, 'RequestType') || '').split('/')
      .pop().toLowerCase();
    if (op !== 'issue' && op !== 'renew') {
      log.debug("Leaving WsTrust.doorAssessment(). " + (op || 'No') +
                " operation signs nobody in.");
      return null;
    }
    const appliesToEl = firstByLocal(doc, 'AppliesTo');
    const audience = appliesToEl
      ? (textByLocal(appliesToEl, 'Address') ||
         String(appliesToEl.textContent || '').trim()) : '';
    const auth: any = this.authenticate(doc,
      this.oauthIssuer(helpers.baseUrlOf(req)), helpers.baseUrlOf(req),
      audience, this.connectionOf(req));
    if (!auth.ok || !auth.subject || auth.kind === 'none' ||
        auth.kind === 'delegated') {
      log.debug("Leaving WsTrust.doorAssessment(). Nobody signed in.");
      return { auth: auth };
    }
    const username = String(auth.subject);
    try {
      const assessment = await authn.assessSignIn(req, username,
                                                  'WS-Trust ' + op, {});
      const engine = assessment ? require('../risk/risk_engine') : null;
      if (!engine) {
        log.debug("Leaving WsTrust.doorAssessment(). Not assessed.");
        return { auth: auth };
      }
      const facts = engine.factsOf(engine.riskOf(assessment),
        this.amrOf(auth), '1');
      log.debug("Leaving WsTrust.doorAssessment(). " + assessment.level);
      return { auth: auth, username: username, assessment: assessment,
               facts: facts };
    } catch (e) {
      log.debug("Caught in WsTrust.doorAssessment(): " +
                ((e && e.message) || e));
      // assessSignIn() never rejects; a risk module missing from this
      // process is no facts, and the standing decides, as before #499.
      log.debug("Leaving WsTrust.doorAssessment(). Failed.");
      return { auth: auth };
    }
  }

  // THE CONNECTION A REQUEST ARRIVED ON (#1046), as the requester's fourth
  // credential reads it: the socket — a request worker's shim for a
  // dispatched request, read the same way — and the revocation verdict
  // `common/app.js` computed for its certificate before any route.
  private connectionOf(req): any {
    const { log } = this.deps;
    log.debug("Entering WsTrust.connectionOf().");
    const socket = req ? (req.socket || req.connection || null) : null;
    log.debug("Leaving WsTrust.connectionOf().");
    return { socket: socket,
             revocation: req ? (req.certificateRevocation || null) : null,
             // #521: the asynchronous half of a signed request's checks.
             signature: req ? (req.stsMessageSignature || null) : null,
             // #658: every Kerberos token's verdict, accepted first.
             kerberos: req ? (req.stsKerberosTokens || null) : null,
             // Whom their home confirmed for this request (unasked()).
             homes: req ? (req.stsHomesConfirmed || null) : null,
             // The request the base was read off, for the names this IdP
             // answers to (idpAudiences()).
             request: req || null };
  }

  private stsEndpointNow(req, res, door?: any, settled?: any) {
    const { authn, errorCodes, log } = this.deps;
    log.debug("Entering the WS-Trust STS endpoint.");
    const contentType = req.headers['content-type'] || '';
    try {
      if (settled && settled.error) {
        throw settled.error;
      }
      let issuanceAnswer: any = settled ? settled.issuanceAnswer : null;
      const answered = settled ? settled.result :
        this.handleRst(req.body || '', contentType,
        { base: helpers.baseUrlOf(req),
          connection: this.connectionOf(req),
          preAuthenticated: door ? door.auth : null,
          doorRisk: door && door.facts
            ? { username: door.username, facts: door.facts } : null,
          onIssuanceAnswer: function (answer: any): void {
            issuanceAnswer = answer;
          } });
      // #658: AN ANSWER MINTED ASYNCHRONOUSLY (a Kerberos token) is served
      // when it is ready, by this same function with it in hand.
      if (answered && typeof answered.then === 'function') {
        log.debug("Leaving the WS-Trust STS endpoint. The answer is " +
                  "asynchronous.");
        return answered.then((result: any) => {
          return this.stsEndpointNow(req, res, door,
            { result: result, issuanceAnswer: issuanceAnswer });
        }, (e: any) => {
          return this.stsEndpointNow(req, res, door, { error: e });
        });
      }
      const result = answered;
      // WHAT THE POLICY DECIDED ON THE DOOR'S ASSESSMENT, written back onto
      // it (#499), as the sign-in screen writes its own (`settle()`).
      const doorDecision = door && door.assessment
        ? this.settleDoorRisk(door, issuanceAnswer) : '';
      // THE SESSION, IF THE EXCHANGE MADE ONE. See handleRst()'s note on
      // `signIn` for why the decision is made there and the act is performed
      // here.
      //
      // The cookie goes out on a SOAP response and almost no WS-Trust client
      // will keep it, which is fine and is not what it is for: what matters is
      // the session RECORD, so that `/admin/sessions` can show that this person
      // is signed in and a global sign-out can end it. A browser-based client
      // that does keep the cookie gets single sign-on across to every other
      // protocol here, which is the same thing every other family already gives
      // it.
      if (result.signIn) {
        try {
          // `request` so a UsernameToken exchange from a BROWSER replaces
          // whatever session it was on. A SOAP client sends no cookie, so this
          // ends nothing for the ordinary caller — which is right.
          //
          // A NULL MEANS THE ISSUANCE POLICY REFUSED THE SESSION (2026-09-06),
          // and it is deliberately NOT a refusal of the exchange. The token was
          // already built and the caller is entitled to it — handleRst() asked
          // the gate in its own right, with `gate.ISSUANCE.WSTRUST_TOKEN`, and
          // that is the decision about what this endpoint
          // issues. This one is about the browser SESSION a UsernameToken
          // exchange also starts, which is a side effect of the exchange rather
          // than its product. Refusing the RSTR here would refuse a credential
          // the policy had already permitted.
          // THE DOOR'S ASSESSMENT RIDES IN (#499), so the session is
          // decided on it and carries it, and is not assessed a second time.
          const doorAssessed = door && door.assessment &&
            door.username === result.signIn.username ? door.assessment
            : undefined;
          const signedIn = authn.startSession(res, result.signIn.username,
                                              result.signIn.amr || ['pwd'], '1',
                                              result.signIn.via,
                                              // `recorded`: authenticate()
                                              // wrote this sign-in's row,
                                              // as WS-Trust and its method.
                                              doorAssessed
                                                ? { request: req,
                                                    recorded: true,
                                                    risk: doorAssessed,
                                                    riskDecision:
                                                      doorDecision }
                                                : { request: req,
                                                    recorded: true });
          if (!signedIn) {
            log.info('ws-trust: the token was issued and the issuance policy ' +
                     'refused the browser SESSION for ' +
                     result.signIn.username + '. The RSTR is unaffected: the ' +
                     'token was permitted in its own right.');
          }
        } catch (e) {
          // Bookkeeping must never break an exchange that has already succeeded
          // — the token is built, the caller is entitled to it, and a session
          // this service failed to record is a gap in a console page rather
          // than a reason to answer a SOAP Fault.
          log.error(errorCodes.tag('STS-WSTRUST-0016') +
                    'wstrust: starting a session for ' +
                    result.signIn.username +
                    ' failed and was ignored; the token is unaffected: ' +
                    e.message);
        }
      }
      const ct = result.version === '1.1' ? 'text/xml; charset=utf-8' :
                 'application/soap+xml; ' +
          'charset=utf-8';
      if (result.errorCode) {
        errorCodes.mark(res, result.errorCode);
      }
      if (result.status >= HttpStatus.INTERNAL_SERVER_ERROR) {
        // A SOAP FAULT IS A REFUSAL HERE (#1590 P1): WS-Trust answers every
        // refusal 500, and what was written about it (the delegation act a
        // product refusal records) commits as a 4xx's would. A failure of
        // this service is the catch below, which stays a failure.
        require('../cluster/cluster_barrier').noteRefusal(res,
          result.errorCode || 'a SOAP fault');
      }
      // It may carry a token (ASVS 5.0.0 14.3.2).
      res.status(result.status).set('Cache-Control', 'no-store').type(ct)
         .send(result.body);
      log.debug("Leaving the WS-Trust STS endpoint. HTTP " + result.status +
                ".");
    } catch (e) {
      // A TOKEN THAT COULD NOT BE SIGNED (#1865) arrives here too: the SAML
      // builders sent it unsigned inside the RSTR until #1865 and throw now,
      // in every mode. It is the same soap:Receiver fault, under the code
      // the builder logged and audited it with (STS-SAML-0023 or 0024)
      // rather than this endpoint's catch-all.
      const notSigned = SigningFailure.of(e);
      if (!notSigned) {
        log.error(errorCodes.tag('STS-WSTRUST-0015') + 'STS error: ' +
                  (e && e.stack ? e.stack : e));
      }
      // A failure of this service, not a refusal: soap:Receiver (soap:Server
      // on 1.1), in the version the request was sent in — it was always
      // SOAP 1.2 until #183. See receiverFault().
      const failedVersion = this.detectSoapVersion(null, contentType);
      errorCodes.mark(res, notSigned ? notSigned.errorCode
                                     : 'STS-WSTRUST-0015');
      res.status(HttpStatus.INTERNAL_SERVER_ERROR)
         .type(failedVersion === '1.1' ? 'text/xml; charset=utf-8'
                                       : 'application/soap+xml; charset=utf-8')
         .send(this.receiverFault(failedVersion,
                         require('../common/mode').hidesFailureDetail()
                           ? 'The service could not process this request.'
                           : 'STS error: ' +
                             (e && e.message ? e.message : String(e))));
      log.debug("Leaving the WS-Trust STS endpoint. It failed.");
    }
  }

  // ---------------------------------------------------------------------------
  // THE DECISION ON THE DOOR'S ASSESSMENT, written back onto it (#499):
  // `permit`, `step-up` or `refuse`, `observe:` before it where development
  // set a risk Deny aside, and the code a refusal was recorded under. The
  // sign-in screen does the same through `authn`'s settleRisk(). Answers the
  // decision, which the session started on it records again with its id.
  // ---------------------------------------------------------------------------
  private settleDoorRisk(door: any, answer: any): string {
    const { log } = this.deps;
    log.debug("Entering WsTrust.settleDoorRisk().");
    const risk = answer && answer.risk ? answer.risk : null;
    const decision = risk
      ? (risk.observed ? 'observe:' : '') + String(risk.action)
      : (answer && !answer.allowed ? 'refuse' : 'permit');
    try {
      const engine = require('../risk/risk_engine');
      const refused = !!(answer && !answer.allowed && risk && !risk.observed);
      engine.settle(require('../common/realms').currentId(),
        String(door.assessment.id || ''), Object.assign(
          { decision: decision, policy: (answer && answer.policy) || '' },
          refused ? { errorCode: risk.action === 'step-up' ? 'STS-RISK-0017'
                                                           : 'STS-RISK-0016' }
            : {}));
    } catch (e) {
      log.debug("Caught in WsTrust.settleDoorRisk(): " +
                ((e && e.message) || e));
      // The record of the decision is bookkeeping: the exchange was decided
      // and answered whatever this could write.
    }
    log.debug("Leaving WsTrust.settleDoorRisk(). " + decision);
    return decision;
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
const slot = new InstanceSlot<WsTrust>(
  'ws-trust/wstrust',
  () => new WsTrust(WsTrust.defaultDeps()),
  WsTrust.wire,
  helpers.log);

// ROUTES ARE REGISTERED BY THE COMPOSITION ROOT (#50, R1): requiring this
// module no longer registers anything. `common/protocol_stack.ts` calls the
// exported `registerRoutes(app)` at the point in the route order where
// requiring this module used to register them.

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * WS-Trust 1.0 to 1.4: the RequestSecurityToken endpoint, and the functions
 * that build and check what goes in and out of it.
 * @namespace
 */
export = {
  registerRoutes: slot.forward('registerRoutes'),
  WsTrust: WsTrust,
  /**
   * Installs the instance the composition root built and runs its
   * wire step; a second install is refused.
   */
  installInstance: (instance: WsTrust): void => slot.install(instance),
  /**
   * Says where the instance in use came from: `root`, `default` or
   * `none`.
   */
  instanceOrigin: (): string => slot.origin(),
  handleRst: slot.forward('handleRst'),
  checkedAssertion: slot.forward('checkedAssertion'),
  buildToken: slot.forward('buildToken'),
  buildTokenAsync: slot.forward('buildTokenAsync'),
  soapFault: slot.forward('soapFault')
};
