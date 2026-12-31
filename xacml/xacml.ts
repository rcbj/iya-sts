// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: xacml.ts
//
// ---------------------------------------------------------------------------
// THE XACML SURFACE: A DECISION ENDPOINT, THE REPOSITORY, AND THE DOORS A
// REMOTE PEP USES.
//
// The engine modules in this directory are libraries with no DOM, no HTTP and
// no store. This file is the only one that registers a PROTOCOL route
// (`xacml_admin.ts` registers the console pages), and it is deliberately thin
// — it reads a request, hands it to `xacml_pdp.js`, and writes what comes
// back. No decision logic lives here, and none should: the
// whole point of the conformance suite driving the engine in process is that
// the thing that decides is reachable without a port.
//
//   GET  /xacml            what this surface is, and what it decides against
//   POST /xacml/pdp        a decision. JSON Profile in, JSON Profile out.
//   GET  /xacml/policies   the repository, as the PDP sees it
//
// and, in the PHASE FIVE section further down, the three `/xacml/pep/*`
// endpoints a remote PEP uses and `POST /xacml/pip`.
//
// ---------------------------------------------------------------------------
// THE DEMONSTRATION PEP IS THE REMOTE ONE'S `GET /protected` (#596).
//
// `GET /xacml/protected` stood here until #596 (2026-10-12; #591 P5): a
// resource this service guarded with its own PDP, building a request out of
// `?subject=`, `?resource=` and `?action=`, enforcing the answer under
// `xacml.pepBias` and refusing a Permit whose obligation it could not
// discharge (section 7.2). The runtime ships no demonstration code, and the
// `xacml-pep` container (`rust/bins/xacml-pep`, `xacml-pep/CLAUDE.md`) already
// was that PEP — the same builder, the same three parameters, the same bias
// as a PEP-side option (`PEP_BIAS`) and the same obligation rule — in the
// place a PEP actually lives: another process, holding pulled policy. Both
// went, and `xacml.pepBias` with them. `enforce()` below stays, for the
// console's what-if on `/admin/xacml/decide`, and takes the bias as an
// argument; `tests/xacml_pep.js` holds it and the remote PEP's
// `enforce.rs` to one table.
//
// ---------------------------------------------------------------------------
// ALL THREE REQUIRE A CLIENT CERTIFICATE NOW, AND THIS BLOCK USED TO SAY THE
// OPPOSITE.
//
// What stood here was an argument for authenticating nobody, and half of it is
// still true: **a PDP is not an authorization boundary.** It is a function that
// answers a question about somebody ELSE'S boundary, the caller of `POST
// /xacml/pdp` is an enforcement point asking on behalf of a subject it NAMES IN
// THE REQUEST, and the identity on the connection is therefore not the identity
// the decision is about. That distinction is unchanged and is load-bearing:
// `xacmlAccess()` below decides who may ASK, and nothing it learns is allowed
// to reach `decide()`. A PDP that decided about whoever holds the client
// certificate would be a different and much worse component.
//
// **WHAT CHANGED IS THAT "NOT A BOUNDARY" WAS BEING READ AS "NOT WORTH
// GUARDING", AND THOSE ARE DIFFERENT SENTENCES.** Three of these four endpoints
// did something an anonymous caller should not get for free (the third,
// `GET /xacml/protected`, is the remote PEP's since #596):
//
//   * `GET /xacml/policies` publishes the repository, and since the access and
//     issuance PEPs were embedded, the documents in it are the ones this
//     service decides its OWN admissions with. Publishing a demonstration
//     policy and publishing the exact conditions under which a service lets
//     people in are not the same act. `GET /xacml/pep/policies` reached this
//     conclusion first and its comment carries the long form.
//   * `GET /xacml/protected` ENFORCED, and it named its own subject from a
//     query parameter — so unguarded it was an oracle anybody could drive to
//     map the policy by asking about one subject at a time.
//   * `POST /xacml/pdp` evaluates an arbitrary document against the repository
//     on this service's thread, which is the ordinary reason a decision
//     endpoint asks who is calling.
//
// `GET /xacml` is here because it describes the other two, and because a
// surface with one door left open is a surface whose gate somebody will read as
// advisory. Its refusal names the group and the setting, so the page's job —
// telling a caller how this works — survives being refused.
//
// **THE MECHANISM IS THE ONE `/xacml/pep/*` ALREADY USES**, four steps deep,
// and it is described where it is implemented rather than twice: see MAY THIS
// CALLER REACH THE XACML SURFACE below. What differs is the ROLE —
// `XACML_USER` here, `REMOTE_PEPS` there — and `common/roles.js` argues at
// length why those must not be one role.

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape, for a module that registers routes (rule 1):
//
//   * **`XacmlSurface` TAKES EVERY MODULE IT USES THROUGH ITS CONSTRUCTOR**
//     (`XacmlSurfaceDeps`): the helpers it reads, the settings, the audit log,
//     the error-code registry, the engine, the store, the PIP, the register
//     of remote PEPs and its nudge, the monitor, the role register and the
//     access gate. `cluster/cluster_barrier` and `persistence/persistence`
//     arrive as LOADERS, because this file always required them lazily,
//     inside the one function that needs them.
//   * **`registerRoutes(app)` HOLDS EVERY ROUTE, IN THE ORIGINAL ORDER**, and
//     installs the repository's change observer at the point the original
//     did — after `POST /xacml/pip` and before `GET /xacml`. Since #50's R1
//     that happens when `common/protocol_stack.ts` calls it, not at load.
//   * **THE THREE REQUIRES THAT ARM THIS FAMILY STAY AT THE TOP**, as plain
//     `require()` calls in their old order and before any route: the console
//     pages, then the role PEP (which fills `common/issuance_gate.js`'s
//     decider), then the access PEP (which fills `common/access_gate.ts`'s).
//   * **THE MODULE STILL EXPORTS `decide`, `enforce`, `description`,
//     `enabled`, `pipMaxDesignators` AND `nudgeRegisteredPeps`**, as FACADES
//     forwarding to the instance the composition root builds and installs
//     (#50, R2); a process without the root builds a default when this
//     module loads. The module exports that instance's `registerRoutes(app)`,
//     which `common/protocol_stack.ts` calls (#50, R1) — right after
//     `xacml_admin.ts`'s, which is where requiring this module used to
//     register them; requiring it registers nothing. `xacml_admin.ts`
//     requires this module lazily and the tests require it by name.
//     `XacmlSurface` is exported for the root. As before, the exports are
//     assigned last.
// ---------------------------------------------------------------------------

import HttpStatus = require('../common/http_status');

// THE DOOR A TRUST ANCHOR GOES IN BY, as this surface's prose names it: the
// management API's gated operation, in every mode since #597 deleted the
// open `POST /tls/trust` (#585 had made it a development demonstration).
/**
 * Names the door a client certificate's issuing CA is added by.
 *
 * @returns the management API operation
 */
function trustAnchorDoor(): string {
  helpers.log.debug("Entering trustAnchorDoor().");
  helpers.log.debug("Leaving trustAnchorDoor().");
  return 'POST /admin-api/tls/trust/add';
}
import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');

// The input validator. A LEAF (rule 3): registers no route, closes no cycle.
// **What it adds here is narrow, and deliberately so.** The XACML request
// documents this family reads are validated by `xacml_xml.js`'s own parser and
// the JSON Profile reader, both held to 454 of 455 mandatory OASIS conformance
// cases — a schema over those would be a second, worse reading of a
// specification this directory already implements. What is left is the two
// scalar parameters those readers never see.
import validation = require('../common/validation');
// THE RATE LIMITER AND THE CSRF TOKENS. A LEAF (rule 3) — it registers no
// route and requires only `config` and `helpers` — so it can be required from
// anywhere. Only the limiter is used here: this family has no browser form, so
// there is nothing for a CSRF token to protect.
import websecurity = require('../common/websecurity');
import config = require('../common/config');
import audit = require('../common/audit');
// The error-code registry (a leaf). A code is marked on the RESPONSE and never
// written into it — every refusal below keeps the body it always had.
import errorCodes = require('../common/error_codes');
import model = require('./xacml_model');
import json = require('./xacml_json');
import pdp = require('./xacml_pdp');
import store = require('./xacml_store');
import agentToolPolicy = require('./agent_tool_policy');
import transactionTokenPolicy = require('./transaction_token_policy');
import pip = require('./xacml_pip');
// The datatype table, for `POST /xacml/pip` alone: a resolver answers with
// PARSED values and a caller's engine wants the LEXICAL form its own parser
// reads. A LEAF (rule 3) that registers nothing and requires nothing that
// requires it back, so its position here is not a position.
import datatypes = require('./xacml_datatypes');
// The XML reader and writer, for `POST /xacml/pip` — which speaks XACML's own
// XML in both directions rather than a vocabulary of this service's own. A
// LEAF (rule 3) like every other module in this directory bar two.
import xml = require('./xacml_xml');
import validate = require('./xacml_validate');
import mtls = require('../oauth-oidc/mtls');
import peps = require('./xacml_pep_registry');
// An embedded PEP's binding to its application (#2025), which a
// registration as an embedded PEP is checked against (#2026). A LIBRARY
// requiring only leaves, so it can neither move a route nor close a cycle.
import PepBinding = require('./xacml_pep_binding');
// THIS SERVICE'S OWN SIGNALS (#2028): a LIBRARY that finds `ssf.ts` in the
// require cache when an event is due, so this require neither moves a
// route nor closes a cycle.
import serviceSignals = require('../ssf/service_signals');
// Remote PEP clusters (#1760): a member's pulls are answered from its
// EFFECTIVE row, the cluster's documents with its own addresses.
import pepClusters = require('./xacml_pep_clusters');
import pepHttp = require('./xacml_pep_http');
// The remote PEP's reverse proxy (#1760): its configuration grammar, the
// pull's body and the four validation doors. A LIBRARY: it registers no
// route, and what it asks of `oauth2`, `authn` and the registry it requires
// lazily, so its position here is not a position.
import pepProxy = require('./xacml_pep_proxy');
// A remote PEP's managed settings (#1760): the pull's body.
import pepSettings = require('./xacml_pep_settings');
// A remote PEP's listener certificates (#1760): a defined HTTPS listener's,
// issued over the key the PEP generated. A LIBRARY over `common/pki.js`.
import pepTls = require('./xacml_pep_tls');
// The decision counters behind /admin/xacml/monitor. A LEAF (rule 3): it
// registers no route, so its position here is not a position, and it requires
// nothing that requires it back.
import monitor = require('./xacml_monitor');
// THE ROLE REGISTER AND THE ACCESS GATE, for the three /xacml/pep endpoints.
// Both are LEAVES that register nothing (rule 3), so neither can move a route
// or join a cycle: `roles.js` requires config and its directory arrives across
// a slot `ldap_server.js` fills, and `access_gate.js` requires config and holds
// a decider this family itself installs at 23c.
import roles = require('../common/roles');
import accessGate = require('../common/access_gate');
// WHICH CELL ANSWERS A PIP QUERY (#98): the cell map, the placement helper
// and the ambient realm. Libraries that register nothing; the placement's
// own requires are lazy.
import cells = require('../common/cells');
import cellPlacement = require('../common/cell_placement');
import realms = require('../common/realms');

// WHAT EACH BOUND PEP WAS LAST SENT OR CHECKED AGAINST (#2028): its scope's
// token and the catalogue's, per realm at the declaration.
//
// PERSISTED, SO EVERY PROCESS READS THE SAME ROW (GitHub run 45732176952).
// It was held in each process alone, and with request workers that is a
// coin toss: `/xacml` and `/admin-api` are fanned out rather than held to
// one worker, so the PEP's pull primed the row in one worker and the
// administrator's change was decided in another, which knew nothing of the
// PEP, found no token on its row (a PEP need not report one) and sent
// nothing — `sts_pep_policies_changed` failed in the `mariadb` and
// `cluster` modes and passed only where one process answers. Declared
// here, a pull's row is written once per token it moves to and the
// deciding worker reads it after the read barrier, whichever worker or
// node served the pull. Written only when a member changes (a PEP polling
// an unchanged scope writes nothing) and pruned to the realm's bound PEPs
// at every check.
const pepTokens: any = realms.map({ persist: 'xacml.pepTokens' });

// The description page's shell and script (#584).
import DescriptionPages = require('../common/description_pages');
// THE CONSOLE PAGES. Required from here rather than from
// `common/protocol_stack.ts` so that the require order has ONE line for this
// family: this module is 23c and the pages are part of it. Requiring them
// registers nothing (#50, R1); the stack registers their routes and then this
// module's, in two `register()` calls, the order in which this require and
// the routes below used to register them. `xacml_admin.ts` requires
// `admin-ui/admin` (18) for the shell, which is already loaded by the time
// anything here runs — and it requires THIS module lazily, inside the one
// function that needs it, because a require at its top would close a cycle
// and node answers a cycle with a half-initialised module rather than with an
// error.
require('./xacml_admin');

// THE EMBEDDED PEP FOR THIS SERVICE'S OWN ISSUANCE, required from here for the
// same reason and with one extra consequence: requiring it is what FILLS
// `common/issuance_gate.js`'s decider slot, so from this line onward every
// issuance site's `gate.check()` reaches the engine. Before it — and in any
// process that never loads this family, which is `npm test`, the parent
// project's in-process Kerberos jobs and the remote PEP container — the gate
// answers "allowed" and this service is exactly what it was.
//
// It registers NO ROUTE and is therefore a library (rule 3): it is here rather
// than in `common/protocol_stack.ts` so that the require order keeps its one
// line for this family, and its position within that line does not matter. It
// must come after `xacml_admin.ts` for no technical reason at all, and does,
// because the pages are what an administrator fixes a refusal with.
require('./xacml_role_pep');
// THE ACCESS PEP. Requiring it ARMS `common/access_gate.ts` — the admin
// console, the User Portal, SCIM, the SPIRE Server API, the embedded debugger
// and this file's own two gates all ask it, and the management API does in
// PRODUCT MODE (it is open in development by design, so there is no subject
// to decide about). Each asks AFTER its own check rather than instead of it.
// Before this line every one of them is allowed, which is what a process
// without the XACML family does. Same arrangement as the role PEP one line
// up, for the same reason.
require('./xacml_access_pep');

const { log, xmlEscape, baseUrlOf, parseBody } = helpers;

type Req = import('express').Request;
type Res = import('express').Response;
type Handler = (req: Req, res: Res) => unknown;

// The routes' own table of what an express app offers.
interface RouteTable {
  get(path: string, ...handlers: Handler[]): unknown;
  post(path: string, ...handlers: Handler[]): unknown;
}

// What `callerIdentity()` answers: what the connection carried, never a
// verdict.
interface CallerIdentity {
  authenticated: boolean;
  verified: boolean;
  subject: string;
  thumbprint: string;
  dn: string;
  commonName: string;
  why: string;
  revocationRefused?: boolean;
  revocation?: any;
  // An outside authority's certificate stored on no entry ('NOT_STORED') or
  // on several ('STORED_TWICE'), so its `dn` is empty (#1061); one this
  // service issued whose holder has no entry ('HOLDER_GONE') or no longer
  // lists it ('NOT_HELD'); or either kind, of an account that may not sign in
  // ('ACCOUNT_BLOCKED').
  unmapped?: string;
  // What the caller proved itself with at the PEP door (#1827's follow-up):
  // 'certificate', 'token' (a DPoP-bound access token from sts-remote-pep,
  // `pep_token.ts`), or '' for nothing.
  credential?: string;
  // A refusal the PEP door made before any policy was asked — a token that
  // did not hold, or a credential `xacml.pepAuthentication` does not
  // accept. `pepAccess()` answers it with a 401 and this code.
  refusal?: { code: string; error: string; description: string;
              needNonce?: boolean };
}

// What `xacmlAccess()` and `pepAccess()` answer.
interface AccessResult {
  allowed: boolean;
  identity?: CallerIdentity;
  roles?: string[];
}

// What `enforce()` answers.
interface Enforcement {
  allowed: boolean;
  bias: string;
  why: string;
  discharged: string[];
  undischargeable: string[];
}

// One resolved designator in a PIP response, values in lexical form.
interface PipAnswer {
  category: string;
  attributeId: string;
  dataType: string;
  values: string[];
}

// One designator a PIP query could not resolve, and why.
interface PipUnresolved {
  category: string;
  attributeId: string;
  dataType: string;
  mustBePresent: boolean;
  why: string;
}

// The two cluster modules, required only when a nudge is due.
interface Barrier {
  isActive(): boolean;
}
interface CommitWaiter {
  writeGeneration(): unknown;
  commitThrough(target: unknown): Promise<Array<{ error?: unknown }> | null>;
}

interface XacmlSurfaceDeps {
  log: typeof log;
  xmlEscape: typeof xmlEscape;
  baseUrlOf: typeof baseUrlOf;
  parseBody: typeof parseBody;
  validation: typeof validation;
  websecurity: typeof websecurity;
  config: typeof config;
  audit: typeof audit;
  errorCodes: typeof errorCodes;
  model: typeof model;
  json: typeof json;
  pdp: typeof pdp;
  store: typeof store;
  pip: typeof pip;
  datatypes: typeof datatypes;
  xml: typeof xml;
  validate: typeof validate;
  mtls: typeof mtls;
  peps: typeof peps;
  pepHttp: typeof pepHttp;
  pepProxy: typeof pepProxy;
  pepSettings: typeof pepSettings;
  pepTls: typeof pepTls;
  monitor: typeof monitor;
  roles: typeof roles;
  accessGate: typeof accessGate;
  // `common/tls_client_certificates.js`, the one mapping from a verified
  // certificate to an entry (#1061), required when a certificate is read.
  loadTlsClientCertificates(): { checkSocket(socket: any,
                                             options?: any): any;
                                 checkCertificate(input: any,
                                                  options?: any): any;
                                 stillHeld(identity: any): boolean };
  // Whether the person a certificate names may use any credential: a
  // disabled account (`common/credentials.ts`) or a registration status that
  // blocks sign-in (`common/registration_gate.ts`), required when asked.
  accountBlocked(username: string): boolean;
  // `common/revocation_status.js`'s register-only verdict, for a
  // certificate read without a handshake (#1189), required when asked.
  loadRevocationStatus(): { localVerdictFor(input: any): any };
  // `authzen/authzen_caller.ts`, required when a remote PEP pulls the edge
  // caller list (#1189): the caller checks the list is the outcome of.
  loadAuthzenCaller(): any;
  // The certificate a DER is, in the shape `getPeerCertificate()` hands
  // back (`X509Certificate.toLegacyObject()`), so the door names it from
  // exactly the object a handshake would have given it.
  legacyCertificateOf(der: Buffer): any;
  // Required at the moment a nudge is due, never at load.
  loadBarrier(): Barrier;
  loadPersistence(): CommitWaiter;
  // Required when a remote PEP pulls the AuthZEN catalogue (#1179), never at
  // load: the application registry the catalogue lives on, and the grammar
  // `authzen/authzen.ts` reads it with — so the edge PDP is sent exactly the
  // rows the service maps a request with.
  loadApplications(): { get(identifier: string): any;
                        applicationsEnforcingFga(): string[] };
  loadAuthzenCatalogue(): { rowsOf(values: unknown):
                              { rows: any[]; problems: string[] };
                            valueOf(row: any): string };
  // Required when a remote PEP pulls the AuthZEN catalogue (#1205): the
  // token-exchange binding's token-type registry, and the
  // `authorization_details` types the realm declares, which together with
  // `authzen.tokenExchange` decide which tuples the service answers by the
  // binding's fixed rules.
  loadAuthzenExchange(): { TOKEN_TYPES: Record<string, string> };
  loadAgentDecision(): { forEdge(): { held: boolean,
                                      personTypes: string[] } };
  loadAuthorizationDetails(): { declaredTypes(): Record<string, unknown> |
                                                 null };
  sha256Base64(text: string): string;
  // `xacml/pep_token.ts`, the one reading of a remote PEP's access token
  // (#1827's follow-up), built when a token first arrives.
  loadPepToken(): { verify(req: Req, want: { path: string; scope: string }):
                      any };
  // A fresh DPoP server nonce (`dpop.issueNonce()`), for a proof refused
  // for want of one.
  loadPepTokenNonce(): string;
}

// The role those four endpoints require. Named once here rather than written
// at four call sites, for the reason `REMOTE_PEP_ROLE` below is: a rename in
// `roles.js` is one line to follow here.
const XACML_USER_ROLE = 'XACML_USER';

// The role those endpoints require. Named once here rather than written at
// each call site, so that a rename in `roles.js`'s catalogue (where the name
// is defined) is one line to follow here rather than several to hunt for.
const REMOTE_PEP_ROLE = 'REMOTE_PEPS';

// A REMOTE PEP'S ACCESS TOKEN (#1827's follow-up): the path its audience
// names and the scope it carries, at every `/xacml/pep/*` call and `POST
// /xacml/pip`. `pep_token.ts` reads it.
// THE HEADER THAT CARRIES THE REPOSITORY'S REVISION ON A PULL (#2352), on
// the 304 as on the 200: a 304 has no body, and a PEP whose set did not move
// while the repository did — another application's policy, a withheld one —
// learns the revision it now holds from here, or a PEP that reports
// `policyRevision` would never be current again until its own set changed.
const REVISION_HEADER = 'Policy-Revision';

const PEP_TOKEN_PATH = '/xacml/pep';
const PEP_TOKEN_SCOPE = 'xacml:pep';

// The three answers `xacml.pepAuthentication` may give.
const PEP_CREDENTIALS = Object.freeze(['certificate', 'token', 'either']);

// Where a request's PEP identity is kept once read, so the DPoP proof — good
// for one request — is verified once whichever door reads it first.
const PEP_IDENTITY = Symbol('sts.xacmlPepIdentity');

// The code each `pep_token.ts` refusal is marked with at this door.
const PEP_TOKEN_CODES: Record<string, string> = Object.freeze({
  invalid: 'STS-XACML-0291',
  'not-dpop': 'STS-XACML-0292',
  audience: 'STS-XACML-0293',
  client: 'STS-XACML-0294',
  scope: 'STS-XACML-0295',
  proof: 'STS-XACML-0296',
  subject: 'STS-XACML-0297'
});

// ---------------------------------------------------------------------------
// The scalar parameters the XACML readers never see.
//
// `format` is CASE-INSENSITIVE because the call site compares after
// `.toLowerCase()`; `bias` is CASE-SENSITIVE because nothing lower-cases it.
// Getting either backwards would make this refuse a value the handler accepts,
// which is a validator changing what an endpoint does rather than checking it.
//
// **The two biases are the PEP's, and they are the one pair that must disagree
// somewhere** — a NotApplicable decision is enforced differently by each, which
// is the property `tests/xacml_pep.js` asserts over seven probes.
// ---------------------------------------------------------------------------
const XACML_QUERY = validation.z.looseObject({
  format: validation.types.opt(validation.z.string().regex(/^(json|xml|html)$/i,
    'must be "json", "xml" or "html"')),
  bias: validation.types.opt(validation.types.oneOf(
      ['deny-biased', 'permit-biased']))
});

// The obligations `enforce()` can discharge; the argument is above that
// method.
const DISCHARGEABLE = ['urn:sts:xacml:obligation:log'];

// This service's own namespace, for the two elements XACML does not define. It
// is NOT the core namespace, and that separation is the `<Unresolved>` argument
// (at `POST /xacml/pip`, in the class) made mechanical: everything a caller is
// invited to splice is in OASIS's namespace and everything invented here is in
// this one, so the two can never be confused by a parser or by a reader.
const PIP_NS = 'urn:sts:xacml:pip:1.0';

// The designators a caller may ask about, per call. A cap for the reason every
// other container here has one: this endpoint walks a list a caller supplies,
// and an unbounded list on a surface reachable over the network is a way to
// spend this service's single thread. It is generous — no real policy
// designates fifty attributes about one subject — so reaching it is a sign of
// something else.
//
// **`xacml.pipMaxDesignators` SINCE 2026-09-12**, beside
// `xacml.pipMaxPerWindow` — that one bounds how many queries and this bounds
// one query, so they are the two halves of what one enforcement point may cost.
// This constant is the default, read per query so a change reaches the next
// one.
import XacmlProperties = require('./properties');
import writeScope = require('../persistence/write_scope');
const PIP_MAX_DESIGNATORS = XacmlProperties.PIP_MAX_DESIGNATORS;

/**
 * The XACML protocol surface: the decision endpoint, the policy
 * repository as the PDP sees it, the remote PEP endpoints and
 * `POST /xacml/pip`.
 *
 * No decision logic lives here; it reads a request, hands it to
 * `xacml_pdp.js` and writes what comes back.
 */
class XacmlSurface {
  /**
   * Builds the surface over its dependencies.
   *
   * @param deps - the logger, helpers, configuration, audit log, error
   *   codes, the engine modules, the store, the PIP, the PEP register and
   *   its HTTP client, the monitor, the role register, the access gate, and
   *   lazy loaders for the cluster barrier and persistence
   */
  // The realms `warnCertificateRefused()` has spoken for in this process.
  private readonly certificateRefusedIn: Set<string> = new Set();

  constructor(private readonly deps: XacmlSurfaceDeps) {
    deps.log.debug("Entering XacmlSurface.constructor().");
    deps.log.debug("Leaving XacmlSurface.constructor().");
  }

  // What the composition root passes, from the real modules.
  /**
   * Returns the dependencies built from the real modules, as the
   * composition root passes them.
   *
   * @returns the dependencies
   */
  static defaultDeps(): XacmlSurfaceDeps {
    helpers.log.debug("Entering XacmlSurface.defaultDeps().");
    helpers.log.debug("Leaving XacmlSurface.defaultDeps().");
    return {
      log: log,
      xmlEscape: xmlEscape,
      baseUrlOf: baseUrlOf,
      parseBody: parseBody,
      validation: validation,
      websecurity: websecurity,
      config: config,
      audit: audit,
      errorCodes: errorCodes,
      model: model,
      json: json,
      pdp: pdp,
      store: store,
      pip: pip,
      datatypes: datatypes,
      xml: xml,
      validate: validate,
      mtls: mtls,
      peps: peps,
      pepHttp: pepHttp,
      pepProxy: pepProxy,
      pepSettings: pepSettings,
      pepTls: pepTls,
      monitor: monitor,
      roles: roles,
      accessGate: accessGate,
      loadTlsClientCertificates: function () {
        return require('../common/tls_client_certificates');
      },
      accountBlocked: function (username: string): boolean {
        helpers.log.debug("Entering accountBlocked().");
        const blocked =
          require('../common/credentials').accountDisabled(username) ||
          require('../common/registration_gate').blocks(username);
        helpers.log.debug("Leaving accountBlocked(). " + blocked);
        return !!blocked;
      },
      loadRevocationStatus: function (): any {
        helpers.log.debug("Entering loadRevocationStatus().");
        helpers.log.debug("Leaving loadRevocationStatus().");
        return require('../common/revocation_status');
      },
      loadAuthzenCaller: function (): any {
        helpers.log.debug("Entering loadAuthzenCaller().");
        const callers = require('../authzen/authzen_caller');
        helpers.log.debug("Leaving loadAuthzenCaller().");
        return new callers.AuthzenCaller(callers.AuthzenCaller.defaultDeps());
      },
      legacyCertificateOf: function (der: Buffer): any {
        helpers.log.debug("Entering legacyCertificateOf().");
        helpers.log.debug("Leaving legacyCertificateOf().");
        return require('../common/crypto').parseCertificate(der)
          .toLegacyObject();
      },
      loadBarrier: function (): Barrier {
        return require('../cluster/cluster_barrier');
      },
      loadPersistence: function (): CommitWaiter {
        return require('../persistence/persistence');
      },
      loadApplications: function (): any {
        helpers.log.debug("Entering loadApplications().");
        helpers.log.debug("Leaving loadApplications().");
        return require('../common/applications');
      },
      loadAuthzenCatalogue: function (): any {
        helpers.log.debug("Entering loadAuthzenCatalogue().");
        helpers.log.debug("Leaving loadAuthzenCatalogue().");
        return require('../authzen/authzen_catalogue');
      },
      loadAgentDecision: function (): any {
        helpers.log.debug("Entering loadAgentDecision().");
        helpers.log.debug("Leaving loadAgentDecision().");
        return require('../authzen/agent_decision');
      },
      loadAuthzenExchange: function (): any {
        helpers.log.debug("Entering loadAuthzenExchange().");
        helpers.log.debug("Leaving loadAuthzenExchange().");
        return require('../authzen/authzen_exchange');
      },
      loadAuthorizationDetails: function (): any {
        helpers.log.debug("Entering loadAuthorizationDetails().");
        helpers.log.debug("Leaving loadAuthorizationDetails().");
        return require('../oauth-oidc/authorization_details');
      },
      sha256Base64: function (text: string): string {
        helpers.log.debug("Entering sha256Base64().");
        helpers.log.debug("Leaving sha256Base64().");
        return require('../common/crypto').digest('sha256', text, 'base64');
      },
      loadPepToken: function (): any {
        helpers.log.debug("Entering loadPepToken().");
        const PepToken = require('./pep_token');
        helpers.log.debug("Leaving loadPepToken().");
        return new PepToken(PepToken.defaultDeps());
      },
      loadPepTokenNonce: function (): string {
        helpers.log.debug("Entering loadPepTokenNonce().");
        helpers.log.debug("Leaving loadPepTokenNonce().");
        return String(require('../oauth-oidc/dpop').issueNonce());
      }
    };
  }

  /**
   * Reports whether the XACML family is on (`xacml.enabled` is not false).
   *
   * @returns true unless switched off
   */
  enabled(): boolean {
    const { log, config } = this.deps;
    log.debug("Entering XacmlSurface.enabled().");
    log.debug("Leaving XacmlSurface.enabled().");
    return config.value('xacml.enabled') !== false;
  }

  // The same shape `ssf.ts`'s `offCheck()` has, and the same argument: the
  // routes stay REGISTERED and answer 501, because the feature being off and
  // the URL being wrong are different sentences to a client. `xml` answers
  // it as `POST /xacml/pip`'s `<PIPError>` (#1830), for that door alone.
  private offCheck(res: Res, xml?: boolean): boolean {
    const self = this;
    const { log, errorCodes } = this.deps;
    log.debug('Entering XacmlSurface.offCheck().');
    if (self.enabled()) {
      log.debug('Leaving XacmlSurface.offCheck(). On.');
      return false;
    }
    errorCodes.mark(res, 'STS-XACML-0001');
    self.refuse(res, !!xml, 501, 'not_implemented',
      'XACML is turned off on this service (xacml.enabled). The routes ' +
      'stay registered and answer 501 rather than 404, because the ' +
      'feature being off and the URL being wrong are different ' +
      'sentences to a client. The policy repository in ou=policies is ' +
      'untouched.');
    log.debug('Leaving XacmlSurface.offCheck(). Off.');
    return true;
  }

  // error-code: none — the helper's definition, not a call to it.
  private fail(res: Res, status: number, code: string,
               description: string): void {
    const { log } = this.deps;
    log.debug("Entering XacmlSurface.fail().");
    res.status(status).type('application/json').set('Cache-Control', 'no-store')
       .send(JSON.stringify({ error: code, error_description: description },
                            null, 2));
    log.debug("Leaving XacmlSurface.fail().");
  }

  // -------------------------------------------------------------------------
  // AN ANSWER THAT REPORTS A REVISION WAITS FOR THE REVISIONS (#2352). The
  // pull in every scope and `GET /xacml/policies` settle the realm's
  // revisions before they read: a change through any door, and an entry from
  // before revisions, is numbered before anybody is told a number
  // (`XacmlStore.settleRevisions()`, which never rejects and is a resolved
  // promise when nothing needs numbering — a PEP's 304 costs no round trip).
  // The handler runs after the turn, so a throw in it is answered here, 500
  // STS-XACML-0351, rather than lost as an unhandled rejection.
  // -------------------------------------------------------------------------
  /**
   * Runs `answer` once the realm's policy revisions are settled, or answers
   * 503 with Retry-After (STS-XACML-0352) when they could not be: a
   * revision is never answered with content it does not describe.
   *
   * @param res - the response, answered 500 if `answer` throws
   * @param what - the route, for the log
   * @param answer - the handler's body
   */
  afterRevisions(res: Res, what: string, answer: () => void): void {
    const self = this;
    const { log, store } = this.deps;
    log.debug('Entering XacmlSurface.afterRevisions(). ' + what);
    store.settleForAnswer().then(function (settled: any) {
      if (!settled || !settled.settled) {
        // NO NUMBER RATHER THAN THE OLD ONE (#2352): the change this
        // content carries is being numbered elsewhere and did not land
        // within the answer's bound (#2376: three seconds, the flight goes
        // on in the background), or the counter could not be asked while a
        // change is pending. A PEP treats a 503 as a failed pull and polls
        // again.
        log.info('xacml: ' + what + ' answered 503: the policy ' +
                 'repository\'s revision is not settled yet.');
        errorCodes.mark(res, 'STS-XACML-0352');
        res.set('Retry-After', '5');
        self.fail(res, 503, 'temporarily_unavailable', 'The policy ' +
                  'repository changed and its revision is still being ' +
                  'assigned. Retry shortly.');
        return;
      }
      answer();
    }).then(null, function (e) {
      log.debug('Caught in XacmlSurface.afterRevisions(): ' +
                ((e && e.message) || e));
      log.error(errorCodes.tag('STS-XACML-0351') + 'xacml: ' + what +
                ' failed after the policy revisions were settled: ' +
                ((e && e.message) || e));
      if (!res.headersSent) {
        errorCodes.mark(res, 'STS-XACML-0351');
        self.fail(res, 500, 'server_error', 'The policy repository could ' +
                  'not be read.');
      }
    });
    log.debug('Leaving XacmlSurface.afterRevisions().');
  }

  // `fail()`, or `pipFail()` for `POST /xacml/pip` (#1830): the off switches
  // and the gate are shared with the JSON endpoints, and the PIP answers
  // every refusal in its own XML whoever made it.
  // error-code: none — the helper's definition, not a call to it.
  private refuse(res: Res, xml: boolean, status: number, code: string,
                 description: string): void {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering XacmlSurface.refuse().");
    if (xml) {
      // error-code: none — the helper's body; its callers mark the code.
      self.pipFail(res, status, code, description);
    } else {
      // error-code: none — the helper's body; its callers mark the code.
      self.fail(res, status, code, description);
    }
    log.debug("Leaving XacmlSurface.refuse().");
  }

  // ===========================================================================
  // MAY THIS CALLER REACH THE XACML SURFACE AT ALL?
  //
  // The three endpoints above this file's own PHASE FIVE section — `GET
  // /xacml`, `POST /xacml/pdp` and `GET /xacml/policies` — go through here
  // (`GET /xacml/protected` did until #596). It is `pepAccess()`'s sibling
  // and rests on the SAME four-step chain, which is described once, below,
  // at MAY THIS CALLER REACH THE REMOTE-PEP ENDPOINTS AT ALL: a chain built to
  // an anchor in this service's truststore, a DN resolved to a directory
  // entry, the roles that entry holds, and a policy decision. Every link is
  // a real check and none of them is permissive.
  //
  // **THE ROLE AND THE RESOURCE ARE BOTH DIFFERENT, AND NEITHER IS AN
  // ACCIDENT.** `XACML_USER` rather than `REMOTE_PEPS`, because admitting
  // somebody to a decision endpoint must not silently admit them to the
  // documents this service enforces its own access with — `common/roles.js`
  // argues that at the role. `XACML_API` rather than `XACML_PEP_API`, because
  // an operator narrowing one surface and not the other needs two names to
  // target, and a policy layer that cannot express the distinction its own
  // register makes is one somebody will work around.
  //
  // WHAT IT DOES NOT DO, and it is the same list its sibling has. It does not
  // require a certificate as a step of its own: a caller that presents none has
  // no verified DN, holds only `EVERYBODY`, and is refused ON THE POLICY —
  // which is the correct and visible outcome rather than a second refusal spelt
  // differently, and it is what makes `/admin/xacml/decide` able to reproduce
  // this answer. And it does not tell `decide()` anything: the identity on the
  // CONNECTION is not the identity a XACML request is ABOUT, and a PDP that
  // conflated them would decide about whoever holds the client certificate.
  // ===========================================================================
  private xacmlAccess(req: Req, res: Res, action: string,
                      what: string): AccessResult {
    const self = this;
    const { log, config, errorCodes, roles, accessGate } = this.deps;
    log.debug('Entering XacmlSurface.xacmlAccess(). action=' + action);
    const identity = self.callerIdentity(req);
    // THE NAME IS THE VERIFIED DN OR NOTHING AT ALL, for `pepAccess()`'s
    // reason: an unverified certificate's DN is a name the caller chose for
    // itself, and handing one to `rolesOf()` would be an unauthenticated caller
    // naming itself into a group.
    const name = identity.verified ? identity.dn : '';
    // The groups are left UNRESOLVED deliberately — passing no `groups` is what
    // makes `roles.js` read them out of the directory, and passing `[]` would
    // mean "in no group" and quietly answer no to every group-derived role,
    // XACML_USER among them.
    const held = name
      ? roles.rolesOf({ kind: 'user', name: name, authenticated: true })
      : [];
    const policy = accessGate.check({
      resource: accessGate.RESOURCE.XACML_API,
      action: action,
      requiredRoles: [XACML_USER_ROLE],
      subject: { name: name, authenticated: !!identity.verified, roles: held },
      context: { method: req.method, path: req.originalUrl || req.url }
    });
    if (policy.allowed) {
      log.debug('Leaving XacmlSurface.xacmlAccess(). Allowed.');
      return { allowed: true, identity: identity, roles: held };
    }
    log.info('xacml: the access policy refused ' + what + ' for ' +
             (name || 'an unidentified caller') + '. ' + policy.why);
    // THE REFUSAL IS THE ONLY THING AN UNADMITTED CALLER CAN READ ON THIS
    // SURFACE, so it carries what `GET /xacml` would have told them about the
    // gate: what to present, where the trust anchor goes, which group grants,
    // and which setting names that group. A 403 saying "access_denied" and
    // nothing else would make the one endpoint that documents this family
    // unreachable by exactly the people who need it.
    if (!identity.authenticated) {
      errorCodes.mark(res, 'STS-XACML-0003');
    } else if (identity.revocationRefused) {
      errorCodes.mark(res,
                      errorCodes.codeOf(identity.revocation) || 'STS-PKI-0118');
    } else if (!identity.verified) {
      errorCodes.mark(res, 'STS-XACML-0004');
    } else if (identity.unmapped) {
      errorCodes.mark(res, XacmlSurface.unmappedCode(identity.unmapped,
        { twice: 'STS-XACML-0178', none: 'STS-XACML-0177' }));
    } else if (held.indexOf(XACML_USER_ROLE) < 0) {
      errorCodes.mark(res, 'STS-XACML-0005');
    } else {
      errorCodes.mark(res, 'STS-XACML-0006');
    }
    self.fail(res, 403, 'access_denied',
      'The access policy refused this request. ' + policy.why +
      ' The XACML endpoints are reached by presenting a client certificate ' +
      'this service VERIFIES — the issuing CA goes in with ' +
      trustAnchorDoor() + ' — ' +
      'and that is STORED, byte for byte, in userCertificate on the ' +
      'caller\'s directory entry (one this service issued names its ' +
      'person instead), an entry that is a member of the ' +
      'group named by roles.xacmlUserGroup ("' +
      String(config.value('roles.xacmlUserGroup') || '') +
      '"), which is what ' +
      'grants the built-in ' + XACML_USER_ROLE + ' role. That is a DIFFERENT ' +
      'group from the one /xacml/pep/* requires (roles.remotePepGroup), on ' +
      'purpose: those endpoints hand out the documents this service enforces ' +
      'its own access with. This caller ' +
      (identity.verified && identity.unmapped
        ? 'presented a certificate that VERIFIED and resolved to no ' +
          'entry: ' + identity.why + '.'
        : identity.verified
        ? 'presented a certificate that VERIFIED, resolved to "' + name +
          '", and holds ' + (held.length ? held.join(', ') : 'no role') + '.'
        : (identity.authenticated
            ? 'presented a certificate that did NOT verify: ' + identity.why
            : 'presented no client certificate at all.')) +
      ' xacml.enforceAccess turns this layer off.');
    log.debug('Leaving XacmlSurface.xacmlAccess(). Refused.');
    return { allowed: false };
  }

  // ---------------------------------------------------------------------------
  // A DECISION, FROM A PARSED REQUEST.
  //
  // The one place the engine, the store and the PIP are put together, so that
  // the endpoint and the embedded PEP cannot decide against different policies
  // or with different attribute sources — which is exactly the drift that makes
  // a PEP and a PDP disagree in a real deployment and is the hardest kind to
  // find.
  // ---------------------------------------------------------------------------
  /**
   * Decides a parsed request against the realm's root policy, with the
   * repository and the PIP; the one place the engine, store and PIP are put
   * together.
   *
   * With no root policy the answer is NotApplicable with a note; a root
   * policy that does not load is an Indeterminate marked STS-XACML-0012.
   * @param request - the request, in the shapes of `xacml_model.js`
   * @param options - optional; `resolve: false` decides on the request's own
   *   attributes alone, with no PIP (#563: an AuthZEN subject of a type this
   *   realm does not resolve is not a directory person)
   * @returns the PDP's response
   */
  decide(request: any, options?: { resolve?: boolean }): any {
    const { log, errorCodes, model, store } = this.deps;
    log.debug('Entering XacmlSurface.decide().');
    const root = store.root();
    if (!root) {
      // NOT an error, and not a Permit. A repository with no root has nothing
      // to say about this request, which is precisely `NotApplicable` — and
      // what the PEP then does with it is the PEP's bias, which is where that
      // decision belongs.
      log.debug('Leaving XacmlSurface.decide(). No root policy.');
      return { decision: model.DECISION.NOT_APPLICABLE,
               status: { code: model.STATUS.OK },
               obligations: [], advice: [], policyIdentifiers: [],
               note: 'This repository has no root policy, so there is ' +
                     'nothing to evaluate. Mark one policy as the root.' };
    }
    let policy;
    try {
      policy = store.parseDocument(root.document);
    } catch (error) {
      log.debug("Caught in XacmlSurface.decide(): " +
                ((error && error.message) || error));
      log.debug('Leaving XacmlSurface.decide(). The root policy will not ' +
                'load.');
      // MARKED ON THE ANSWER, NOT IN IT: a non-enumerable property that neither
      // `json.writeResponse()` nor anything else serialises, so a handler that
      // sends this answer can mark its response with the condition behind it.
      return errorCodes.mark({ decision: model.DECISION.INDETERMINATE,
               status: { code: error.xacmlStatus || model.STATUS.SYNTAX_ERROR,
                         message: 'The root policy "' + root.name + '" does ' +
                                  'not load: ' + error.message },
               obligations: [], advice: [], policyIdentifiers: [] },
               'STS-XACML-0012');
    }
    const answer = this.decidePolicy(policy, request, {
      repository: store.repository(),
      resolve: !(options && options.resolve === false)
    });
    log.debug('Leaving XacmlSurface.decide(). ' + answer.decision);
    return answer;
  }

  // ---------------------------------------------------------------------------
  // A DECISION AGAINST A GIVEN, PARSED POLICY (#564). `decide()` above is
  // this with the realm's root and the root's PolicyIdReference map; an
  // application's fine-grained policy is decided with THAT policy alone
  // (`xacml/fga_pep.ts`, and AuthZEN in P4), never the root and never the
  // map — its PolicyId is chosen by whoever named the application, and the
  // store leaves owned policies out of the map for that reason
  // (`xacml_store.ts`'s `repository()`). One function, so the two cannot
  // come to differ about `returnPolicyIdList`, the PIP or what an
  // Indeterminate through a fault is marked with.
  // ---------------------------------------------------------------------------
  /**
   * Decides a parsed request against a given parsed policy.
   *
   * @param policy - the policy or policy set, as `parseDocument()` answers it
   * @param request - the request, in the shapes of `xacml_model.js`
   * @param options - `repository` (the PolicyIdReference map, or null for
   *   none) and `resolve` (false decides on the request's own attributes,
   *   with no PIP)
   * @returns the PDP's response; an Indeterminate reached through a
   *   processing or syntax error is marked STS-XACML-0013
   */
  decidePolicy(policy: any, request: any,
               options?: { repository?: any; resolve?: boolean }): any {
    const { log, config, errorCodes, model, pdp, pip } = this.deps;
    log.debug('Entering XacmlSurface.decidePolicy().');
    const opts = options || {};
    if (config.value('xacml.returnPolicyIdList') === true) {
      request.returnPolicyIdList = true;
    }
    const answer = pdp.evaluate(policy, request, {
      repository: opts.repository || null,
      resolver: opts.resolve === false ? null : pip.resolverFor(request)
    });
    // AN INDETERMINATE THE ENGINE REACHED THROUGH A PROCESSING OR SYNTAX ERROR
    // is a fault somebody has to fix, where a missing attribute is an answer
    // about the request; only the first two carry a code.
    if (answer && answer.decision === model.DECISION.INDETERMINATE &&
        answer.status &&
        (answer.status.code === model.STATUS.PROCESSING_ERROR ||
         answer.status.code === model.STATUS.SYNTAX_ERROR)) {
      errorCodes.mark(answer, 'STS-XACML-0013');
    }
    log.debug('Leaving XacmlSurface.decidePolicy(). ' + answer.decision);
    return answer;
  }

  // ---------------------------------------------------------------------------
  // WHAT A PEP DOES WITH A DECISION. Section 7.2, and the obligation rule.
  //
  // TWO THINGS, and the second is the one implementations skip:
  //
  //   1. The BIAS decides what a non-Permit means. Deny-biased: only Permit
  //      allows. Permit-biased: only Deny refuses. They agree on Permit and on
  //      Deny and differ on Indeterminate and NotApplicable — which is to say
  //      they differ on exactly the cases nobody writes a test for.
  //   2. AN OBLIGATION THAT CANNOT BE DISCHARGED TURNS A PERMIT INTO A REFUSAL.
  //      That is not a nicety: an obligation is the half of a decision that
  //      says "yes, AND you must also do this", and a PEP that allows the
  //      access while dropping the obligation has enforced half a policy and
  //      reported success. This PEP can discharge exactly one obligation — the
  //      one it knows about, below — and refuses on any other, loudly.
  // ---------------------------------------------------------------------------
  /**
   * Applies a PEP bias and the obligation rule to a decision (section 7.2).
   *
   * `bias` chooses deny-biased (the default, and every embedded PEP's) or
   * permit-biased — an ARGUMENT since #596, when `xacml.pepBias` went with
   * the demonstration PEP it governed; the remote PEP's is `PEP_BIAS`. An
   * obligation this PEP cannot discharge turns an allowed access into a
   * refusal; only `urn:sts:xacml:obligation:log` is dischargeable.
   * @param answer - the PDP's response
   * @param asked - `permit-biased`, or anything else for deny-biased
   * @returns whether access is allowed, the bias, why, and the obligations
   *   discharged and not dischargeable
   */
  enforce(answer: any, asked?: string): Enforcement {
    const { log, model } = this.deps;
    log.debug('Entering XacmlSurface.enforce(). decision=' + answer.decision);
    const bias = asked === 'permit-biased' ? 'permit-biased' : 'deny-biased';
    const discharged = [];
    const undischargeable = [];
    (answer.obligations || []).forEach(function (obligation) {
      if (DISCHARGEABLE.indexOf(obligation.id) >= 0) {
        log.info('xacml: discharging obligation ' + obligation.id + ' with ' +
                 (obligation.assignments || []).length + ' assignment(s).');
        discharged.push(obligation.id);
        return;
      }
      undischargeable.push(obligation.id);
    });
    const permitted = answer.decision === model.DECISION.PERMIT;
    const denied = answer.decision === model.DECISION.DENY;
    let allowed = bias === 'deny-biased' ? permitted : !denied;
    let why;
    if (bias === 'deny-biased') {
      why = permitted ? 'The PDP said Permit.'
        : 'The PDP said ' + answer.decision + ', and this PEP is ' +
          'deny-biased, so anything that is not Permit is a refusal.';
    } else {
      why = denied ? 'The PDP said Deny.'
        : 'The PDP said ' + answer.decision + ', and this PEP is ' +
          'permit-biased, so anything that is not Deny is allowed.';
    }
    if (allowed && undischargeable.length) {
      allowed = false;
      why = 'The PDP said ' + answer.decision + ', but the decision carries ' +
            (undischargeable.length === 1 ? 'an obligation' : 'obligations') +
            ' this PEP cannot discharge (' + undischargeable.join(', ') +
            '). Section 7.2: a PEP that cannot fulfil an obligation MUST NOT ' +
            'grant the access. Allowing it and dropping the obligation would ' +
            'enforce half a policy and report success.';
    }
    log.debug('Leaving XacmlSurface.enforce(). ' +
              (allowed ? 'Allowed.' : 'Refused.'));
    return { allowed: allowed, bias: bias, why: why, discharged: discharged,
             undischargeable: undischargeable };
  }

  // ===========================================================================
  // THE AUTHZEN CATALOGUE A REMOTE PEP PULLS (#1179).
  //
  // The `xacml-pep` container answers AuthZEN Access Evaluation itself, as an
  // edge PDP over the policy it pulled — and a request is mapped onto XACML
  // by the realm's ATTRIBUTE CATALOGUE (`authzen/authzen_catalogue.ts`). Two
  // places mapping one request differently is the drift the pull exists to
  // prevent, so the catalogue travels with the policies: what is sent is
  // exactly what `authzen/authzen.ts`'s `rows()` maps with, read through the
  // same `rowsOf()` off the same `sts-authzen-api` object, and the realm's
  // settings that change the MAPPING or the answer (`authzen.enabled` with
  // `xacml.enabled`, `authzen.resolveSubjectTypes`, `authzen.batchEnabled`,
  // `authzen.maxEvaluations`, `authzen.maxBodyBytes`,
  // `authzen.returnReasons`, `authzen.obligationsProfile`) beside them, so
  // the container's answer follows the realm's switches rather than a
  // second copy of them.
  //
  // **AND WHAT CLASSIFIES A TOKEN-EXCHANGE TUPLE (#1205).** The service
  // answers the binding's gate, scope and detail tuples by its fixed rules
  // while `authzen.tokenExchange` is on, and evaluates them as any other
  // while it is off (`authzen_exchange.ts`'s `plan()`). The edge answers
  // the first 501 and must evaluate the second, so it is sent the switch,
  // the token types a token-exchange gate may name, and the
  // `authorization_details` types the realm declares. An edge reads each
  // ABSENT one in the closed direction (the binding on; every type beside
  // a gate a detail), so a list that cannot be read is sent as null
  // (STS-AUTHZEN-0145) rather than as an empty list, which would be the
  // open one.
  //
  // **ITS OWN SYNC TOKEN, NOT THE POLICIES'.** A digest of exactly what is
  // sent, so a catalogue change and a policy change are two different
  // events, and `/xacml/pep/policies`' token — which heartbeats compare — is
  // untouched (rcbj on #1179: that endpoint stays as it is).
  //
  // **A VALUE THAT IS NOT A ROW IS LEFT OUT AND COUNTED**, never sent: the
  // service leaves it out of the mapping too, so the edge maps that property
  // as undeclared exactly as the service does. Its text is not sent.
  //
  // **AND THE APPLICATIONS THAT ENFORCE FINE-GRAINED AUTHORIZATION (#564,
  // P7; rcbj's decision of 2026-10-30, extending decision 4).** An
  // evaluation about one of them is decided HERE, against the application's
  // own policy, which `/xacml/pep/policies` withholds — so the edge cannot
  // decide it, and forwards it to this realm's `/access/v1/evaluation`.
  // `fgaApplications` is how it tells which: an additive member, inside the
  // digest, so switching `appFgaEnforced` moves the token and the edge pulls
  // again on its next poll. Only the identifiers travel, never a policy. A
  // registry that cannot be read is NOT an empty list (that would send every
  // enforcing application to the root): the whole catalogue is refused with
  // a 500 (`STS-FGA-0108`), and the edge keeps the one it holds.
  //
  // **AND WHETHER THE REALM HAS AN AI AGENT (#3028).** What an agent may do is
  // decided from registers an edge does not hold, so `agentSubjects` tells it
  // which subjects to forward: while `held`, all but a plain id of one of
  // `personTypes`. Never a list of agents, which could be long, and which
  // would be stale for the agent registered since. It is in the digest too.
  // ===========================================================================
  /**
   * The `authorization_details` types this realm's applications declare,
   * sorted, for the catalogue a remote PEP pulls (#1205) — or null when
   * they cannot be read, which the edge reads closed.
   *
   * @returns the type names, or null
   */
  declaredDetailTypes(): string[] | null {
    const { log, errorCodes } = this.deps;
    log.debug('Entering XacmlSurface.declaredDetailTypes().');
    try {
      const types = this.deps.loadAuthorizationDetails().declaredTypes() ||
        {};
      log.debug('Leaving XacmlSurface.declaredDetailTypes().');
      return Object.keys(types).sort();
    } catch (e) {
      log.debug('Caught in XacmlSurface.declaredDetailTypes(): ' +
                ((e && e.message) || e));
      log.error(errorCodes.tag('STS-AUTHZEN-0145') + 'xacml: the ' +
                'authorization-detail types could not be read for the ' +
                'AuthZEN catalogue a remote PEP pulled, so it is sent ' +
                'none (null), and the edge treats every other resource ' +
                'type beside a token-exchange gate as a detail tuple: ' +
                ((e && e.message) || e));
      log.debug('Leaving XacmlSurface.declaredDetailTypes(). Unreadable.');
      return null;
    }
  }

  /**
   * The AuthZEN catalogue a remote PEP pulls, and its sync token, for the
   * realm the request is answered in.
   *
   * @returns `{ token, body }`, or `{ token: '', body: null, unreadable }`
   *   when which applications enforce fine-grained authorization cannot be
   *   read
   */
  authzenCatalogue(): { token: string; body: any; unreadable?: string } {
    const { log, config, errorCodes } = this.deps;
    log.debug('Entering XacmlSurface.authzenCatalogue().');
    const grammar = this.deps.loadAuthzenCatalogue();
    let object: any = null;
    try {
      object = this.deps.loadApplications().get('sts-authzen-api');
    } catch (e) {
      log.debug('Caught in XacmlSurface.authzenCatalogue(): ' +
                ((e && e.message) || e));
      object = null;
    }
    const values = object && object.fields
      ? object.fields.authzenAttribute : null;
    const read = grammar.rowsOf(values);
    if (read.problems.length) {
      log.warn(errorCodes.tag('STS-AUTHZEN-0060') + 'xacml: the AuthZEN ' +
               'catalogue a remote PEP pulled left out ' +
               read.problems.length + ' value(s) of authzenAttribute that ' +
               'are not rows; the edge maps those properties as undeclared, ' +
               'as this service does.');
    }
    const rows = read.rows.map(function (row: any) {
      return JSON.parse(grammar.valueOf(row));
    });
    const types = config.value('authzen.resolveSubjectTypes');
    const settings = {
      enabled: config.value('authzen.enabled') !== false &&
               config.value('xacml.enabled') !== false && !!object,
      resolveSubjectTypes: (Array.isArray(types) ? types
        : String(types || '').split(','))
        .map(function (one: unknown) {
          return String(one).trim();
        }).filter(Boolean),
      batchEnabled: config.value('authzen.batchEnabled') !== false,
      maxEvaluations: Number(config.value('authzen.maxEvaluations')),
      maxBodyBytes: Number(config.value('authzen.maxBodyBytes')),
      returnReasons: config.value('authzen.returnReasons') === true,
      // Always sent. An edge reads it ABSENT as OFF (#1205), although the
      // setting's own default is on: a catalogue that does not say cannot
      // tell the edge to hand obligations, and handing them while the
      // realm had turned the profile off would be wider than this service.
      obligationsProfile:
        config.value('authzen.obligationsProfile') === true,
      // An edge reads it absent as ON: a 501 decides nothing, while an
      // ordinary evaluation of a tuple this service keeps could widen.
      tokenExchange: config.value('authzen.tokenExchange') === true,
      tokenExchangeDetailTypes: this.declaredDetailTypes(),
      tokenExchangeTokenTypes: Object.keys(
        this.deps.loadAuthzenExchange().TOKEN_TYPES).sort()
    };
    let fgaApplications: string[] = [];
    try {
      fgaApplications = this.deps.loadApplications()
        .applicationsEnforcingFga();
    } catch (e) {
      log.debug('Caught in XacmlSurface.authzenCatalogue(): ' +
                ((e && e.message) || e));
      log.error(errorCodes.tag('STS-FGA-0108') + 'xacml: which ' +
                'applications enforce fine-grained authorization could not ' +
                'be read, so the AuthZEN catalogue is not sent: ' +
                ((e && e.message) || e));
      log.debug('Leaving XacmlSurface.authzenCatalogue(). Unreadable.');
      return { token: '', body: null,
               unreadable: String((e && e.message) || e) };
    }
    const agentSubjects = this.deps.loadAgentDecision().forEdge();
    const realm = String(realms.currentId() || '');
    const token = this.deps.sha256Base64(JSON.stringify({
      realm: realm, apiObject: !!object, rows: rows, settings: settings,
      fgaApplications: fgaApplications, agentSubjects: agentSubjects }))
      .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    const body = {
      syncToken: token,
      realm: realm,
      apiObject: object ? 'sts-authzen-api' : null,
      rows: rows,
      leftOut: read.problems.length,
      settings: settings,
      fgaApplications: fgaApplications,
      agentSubjects: agentSubjects,
      note: 'The AuthZEN attribute catalogue of this realm: the rows of ' +
            'authzenAttribute on sts-authzen-api, read as this service ' +
            'reads them for POST /access/v1/evaluation, and the settings ' +
            'that change the mapping or the answer, including which ' +
            'tuples the token-exchange binding answers. An edge PDP maps a ' +
            'request with exactly these, or not at all. fgaApplications ' +
            'names the applications that enforce fine-grained ' +
            'authorization: an evaluation about one of them is decided by ' +
            'this service alone, so an edge PDP forwards it here. So is ' +
            'an evaluation about an AI agent: while agentSubjects.held, an ' +
            'edge PDP forwards every subject but a plain id of one of ' +
            'agentSubjects.personTypes.'
    };
    log.debug('Leaving XacmlSurface.authzenCatalogue(). ' + rows.length +
              ' row(s).');
    return { token: token, body: body };
  }

  // ===========================================================================
  // THE AUTHZEN CALLERS A REMOTE PEP PULLS (#1189).
  //
  // The edge PDP admitted callers off a list its operator wrote
  // (`PEP_AUTHZEN_CALLERS`) until rcbj's decision on #1189: it admits by the
  // service's own answer, pulled. What is sent is `authzen_caller.ts`'s
  // `edgeCallers()` — for every caller the access-control policy admits to
  // `/access/v1/*` NOW, the name a policy sees as
  // `urn:sts:xacml:authzen:caller`, the SHA-256 of the DER of each
  // certificate this service's door would resolve to that name, its
  // application scope and the endpoints it is admitted to. That function
  // argues what is a candidate and what is left out.
  //
  // **THE ACCEPTED COST, rcbj's words on #1189: anybody holding REMOTE_PEPS
  // can read who may ask the PDP.** The gate is the pull's own
  // (`pepAccess()`), and nothing but the names, the digests and the scopes
  // is sent: no certificate, no attribute, no group.
  //
  // **ITS OWN SYNC TOKEN, A DIGEST OF EXACTLY WHAT IS SENT**, beside the
  // catalogue's and apart from the policies' (which heartbeats compare), so
  // it MOVES WITH: a member added to or taken out of `roles.authzenPepGroup`;
  // a certificate stored on or taken off an entry, issued, expired or
  // revoked in the register; a scope (`stsAuthzenApplication`) set; the
  // realm's `authzen.callerAuthentication`; and any change to the
  // access-control policy that changes its answer about a caller. Nothing
  // is pushed: it CONVERGES ON THE EDGE'S POLL, and a caller removed here is
  // admitted there until the next one.
  // ===========================================================================
  /**
   * The AuthZEN callers a remote PEP's edge PDP admits, and their sync
   * token, for the realm the request is answered in.
   *
   * @returns `{ token, body }`
   */
  authzenCallers(): { token: string; body: any } {
    const { log } = this.deps;
    log.debug('Entering XacmlSurface.authzenCallers().');
    const read = this.deps.loadAuthzenCaller().edgeCallers();
    const realm = String(realms.currentId() || '');
    const sent = {
      realm: realm,
      door: read.door,
      role: 'AUTHZEN_PEPS',
      group: read.group,
      callers: read.callers,
      truncated: !!read.truncated,
      counts: { members: read.members, read: read.candidates,
                unlocated: read.unlocated, unnamed: read.unnamed,
                notAdmitted: read.notAdmitted, unreadable: read.unreadable }
    };
    const token = this.deps.sha256Base64(JSON.stringify(sent))
      .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    const body = Object.assign({ syncToken: token }, sent, {
      note: read.door === 'mtls'
        ? 'The callers this realm admits to its AuthZEN API now: each the ' +
          'name a policy sees as urn:sts:xacml:authzen:caller, the SHA-256 ' +
          'of the DER of every certificate this service would resolve to ' +
          'it, its application scope, and the endpoints the access-control ' +
          'policy admits it to. An edge PDP admits by exactly these.'
        : 'This realm\'s callers authenticate by ' + read.door + ' ' +
          '(authzen.callerAuthentication), which a certificate alone does ' +
          'not meet, so no caller is listed and an edge PDP admits nobody.'
    });
    log.debug('Leaving XacmlSurface.authzenCallers(). ' +
              read.callers.length + ' caller(s).');
    return { token: token, body: body };
  }

  // ===========================================================================
  // PHASE FIVE: THE REMOTE PEP. THREE ENDPOINTS, AND THE PULL IS THE CONTRACT.
  //
  //   POST /xacml/pep/register   a PEP says it exists, over mutual TLS
  //   GET  /xacml/pep/policies   the repository, for a PEP to LOAD and
  //                              evaluate
  //   POST /xacml/pep/heartbeat  what it has enforced, and what it holds
  //
  // and, beside the policies since #1179, `GET /xacml/pep/authzen-catalogue`,
  // the AuthZEN attribute catalogue the container's edge PDP maps with —
  // additive, behind the same gate, with a sync token of its own.
  //
  // ---------------------------------------------------------------------------
  // WHY THE PEP PULLS AND THIS SERVICE DOES NOT PUSH.
  //
  // A remote PEP holds its own copy of the engine and evaluates locally — which
  // is the whole point of having one, because a PEP that asked this service per
  // request would be `POST /xacml/pdp` with extra steps and would put a network
  // hop in front of every access decision. So something has to move POLICY from
  // here to there, and it could have moved either way.
  //
  // It moves by PULL, for three reasons and the first is this repository's own:
  //
  //   1. **A PUSH WOULD BE AN OUTBOUND REQUEST CARRYING CONTENT.** Outbound
  //      requests are deliberately rare here — federation's and SSF's headers
  //      each argue their own — and a push would make policy DISTRIBUTION
  //      depend on this service being able to dial every PEP. The nudge below
  //      is an outbound request too, and it is affordable precisely because it
  //      carries nothing.
  //   2. **A PEP KNOWS WHEN IT IS BEHIND AND THIS SERVICE DOES NOT.** Under
  //      push, a PEP that was down for a minute has a stale copy and no way to
  //      discover it; under pull, being current is the PEP's own responsibility
  //      and it is checked on every poll. That inverts the failure: a network
  //      partition leaves a pulling PEP knowingly stale rather than unknowingly
  //      wrong.
  //   3. **IT WORKS WHERE A PEP CANNOT BE DIALLED.** Behind NAT, in another
  //      cluster, on a laptop. A PDP that could only serve PEPs it could reach
  //      would be a PDP for one deployment topology.
  //
  // **AND THE NUDGE DOES NOT CHANGE ANY OF THAT.** When the repository changes,
  // this service POSTs a few bytes to each registered PEP that gave a URL,
  // saying "pull now". It is an optimisation over the polling interval and
  // never the mechanism — `xacml_pep_http.ts` makes that argument at length,
  // because it is what makes a third outbound requester affordable in this
  // repository.
  //
  // ---------------------------------------------------------------------------
  // WHAT IS AUTHENTICATED HERE.
  //
  // **EVERY ENDPOINT IN THIS FAMILY, AND THIS BLOCK USED TO SAY OTHERWISE.** It
  // read that `POST /xacml/pdp` and `GET /xacml/pep/policies` needed no
  // credential — and the second of those had already stopped being true when
  // `pepAccess()` went in front of that endpoint, in this same file, on the
  // same day. Both go through the four-step chain below now, and the four
  // endpoints at the top of this file go through `xacmlAccess()`, which is the
  // same chain with `XACML_USER` on the end.
  //
  // **WHAT DID NOT CHANGE IS THE ARGUMENT.** A PDP is still not an
  // authorization boundary and the identity that matters is still IN the
  // request — the gate decides who may ASK and nothing it learns reaches
  // `decide()`. A policy is still a rule, and a rule nobody can read is a rule
  // nobody can check; the documents are still served in full to anybody the
  // policy admits. What changed is that *who may read it* turned out to be a
  // different question from *is it redacted*, once these became the documents
  // this service decides its own admissions with.
  //
  // **REGISTERING ASKS A SECOND QUESTION ON TOP**, and it is a different one:
  // not who the decision is about, but WHICH PEP IS THIS. That question has an
  // answer worth having, because a registration writes a directory entry, puts
  // a row on the console, and supplies an address this service will later dial.
  // So `xacml.pepRequireCertificate` is on by default and a registration with
  // no client certificate is refused.
  //
  // It is a TURNSTILE like every other gate here. The certificate need not
  // chain to anything — RFC 8705 section 3's argument applies unchanged, that
  // what is proved is that the same key completed the handshake — and the main
  // listener already asks for one (`server.js`: `requestCert: true,
  // rejectUnauthorized: false`), so phase five needed no new socket and no new
  // TLS configuration at all.
  //
  // **AND THE REGISTRATION IS NOT A PERMISSION.** An unregistered PEP can pull
  // and enforce perfectly. What registration buys is visibility and a nudge,
  // and `xacml_pep_registry.ts` says so where the register is defined, because
  // the shape looks like an access-control list and is not one.
  // ===========================================================================

  private remotePepsEnabled(): boolean {
    const { log, config } = this.deps;
    log.debug("Entering XacmlSurface.remotePepsEnabled().");
    log.debug("Leaving XacmlSurface.remotePepsEnabled().");
    return config.value('xacml.remotePeps') !== false;
  }

  // The same shape `offCheck()` has one screen up, and a second function rather
  // than a parameter because the two answer different sentences: one says XACML
  // is off here, the other says XACML is on and remote enforcement points are
  // not. A caller told the first when the second was true would go looking in
  // the wrong place. `xml` is `offCheck()`'s.
  private remotePepOffCheck(res: Res, xml?: boolean): boolean {
    const self = this;
    const { log, errorCodes } = this.deps;
    log.debug('Entering XacmlSurface.remotePepOffCheck().');
    if (self.offCheck(res, xml)) {
      log.debug('Leaving XacmlSurface.remotePepOffCheck(). XACML is off.');
      return true;
    }
    if (self.remotePepsEnabled()) {
      log.debug('Leaving XacmlSurface.remotePepOffCheck(). On.');
      return false;
    }
    errorCodes.mark(res, 'STS-XACML-0002');
    self.refuse(res, !!xml, 501, 'not_implemented',
      'XACML is on, but remote Policy Enforcement Points are turned off ' +
      'on this service (xacml.remotePeps). The register in ou=peps is ' +
      'untouched, so a PEP that was registered is still listed and ' +
      'comes back the moment this is turned on again.');
    log.debug('Leaving XacmlSurface.remotePepOffCheck(). Off.');
    return true;
  }

  // ---------------------------------------------------------------------------
  // WHAT A PEP IS TOLD ITS IDENTITY IS.
  //
  // One function, so that the registration and the refusal cannot disagree
  // about what the connection carried. It returns what was presented rather
  // than a verdict — the caller decides what to do about `authenticated:
  // false`, because that is `xacml.pepRequireCertificate`'s decision and not
  // this function's.
  // ---------------------------------------------------------------------------
  // PUBLIC SINCE #563: the AuthZEN door (`authzen/authzen_caller.ts`) asks
  // the same question of the same connection, and a second reading of a
  // certificate there would be how one certificate came to name two
  // entries on two surfaces.
  /**
   * Reads what a connection's client certificate says about its caller:
   * whether one arrived, whether it verified, and the entry it names.
   *
   * @param req - the request
   * @returns the caller's identity, never a verdict
   */
  callerIdentity(req: Req): CallerIdentity {
    const { log, mtls } = this.deps;
    log.debug('Entering XacmlSurface.callerIdentity().');
    const certificate = mtls.peerCertificate(req);
    if (!certificate) {
      log.debug('Leaving XacmlSurface.callerIdentity(). No client ' +
                'certificate.');
      return { authenticated: false, verified: false, subject: '',
               thumbprint: '', dn: '', commonName: '',
               why: 'No client certificate was presented.' };
    }
    // PRESENTED AND VERIFIED, KEPT APART (2026-09-06). `authenticated` has
    // always meant "a certificate arrived" on this door, and it still does —
    // RFC 8705 binding rests on the certificate rather than on anybody's
    // opinion of it, and `xacml.pepRequireCertificate` was written against that
    // meaning. `verified` is the new, stronger question: did the chain build to
    // an anchor in this service's truststore. **THE DIFFERENCE IS WHAT MAKES A
    // DN WORTH READING**: a name off an unverified certificate is a name the
    // caller chose for itself, and the identity resolution below must not rest
    // on one.
    const verdict = mtls.peerVerified(req);
    let gate: any = null;
    if (verdict.verified) {
      try {
        gate = this.deps.loadTlsClientCertificates()
          .checkSocket(req.socket, { stored: true });
      } catch (e) {
        log.debug('Caught in XacmlSurface.callerIdentity(): ' +
                  ((e && e.message) || e));
        gate = null;
      }
    }
    const { named, unmapped } = this.namedBy(certificate, verdict.verified,
                                             gate && gate.identity);
    const identity = {
      authenticated: true,
      verified: verdict.verified,
      // A chain that built and was REFUSED ON REVOCATION (2026-09-12) is
      // `verified: false` — `mtls.peerVerified()` decides that — and carries
      // the verdict so the two refusals below can mark the revocation code
      // rather than the "did not verify" one, which would send an operator
      // looking at the truststore for a certificate that is in it.
      revocationRefused: !!(verdict.revocation && verdict.revocation.refused),
      revocation: verdict.revocation || null,
      why: verdict.why,
      subject: named.subject,
      // RFC 8705 x5t#S256, through the same function the token endpoint binds a
      // certificate-bound token with, so the two spellings cannot drift.
      thumbprint: mtls.presentedThumbprint(req),
      dn: named.dn,
      commonName: named.commonName,
      unmapped: unmapped || undefined
    };
    if (unmapped) {
      identity.why = XacmlSurface.unmappedWhy(unmapped);
    }
    log.debug('Leaving XacmlSurface.callerIdentity(). dn=' + identity.dn);
    return identity;
  }

  // ===========================================================================
  // THE PEP DOOR'S IDENTITY: A CERTIFICATE OR A TOKEN (#1827's follow-up,
  // rcbj-approved plan, 2026-11-16, phase 1).
  //
  // A remote PEP proves who it is on every `/xacml/pep/*` call and `POST
  // /xacml/pip` by its client certificate (`callerIdentity()` above) or, in
  // its place, by a DPoP-bound access token from `sts-remote-pep`
  // (`pep_token.ts`, links 1 and 2 for a token). `xacml.pepAuthentication`
  // says which this realm accepts: `certificate`, `token` — the default
  // since phase 4 of the plan — or `either`, the default through phase 3.
  //
  // **A TOKEN, WHERE ONE IS PRESENTED AND ACCEPTED, DECIDES.** A PEP in the
  // middle of the move may present both — its certificate still at the
  // handshake, its token in the header — and the token is the credential it
  // chose to send. A token that does not hold is REFUSED rather than passed
  // over for the certificate underneath: a credential that fails is an
  // answer, and quietly trying the other would hide which one is wrong.
  // Under `certificate` the header is not read at all and the certificate
  // decides, as before this plan.
  //
  // **WHAT A TOKEN NAMES IS WHAT A CERTIFICATE THIS SERVICE ISSUED NAMED**:
  // `dn` the PEP's entry, `commonName` its username, so the `ou=peps` row,
  // the heartbeat's row and a cluster's membership are the ones the PEP had.
  // The row's `thumbprint` is the DPoP key's JWK thumbprint (RFC 7638), the
  // key the token is bound to, where a certificate's was its x5t#S256.
  // Links 3 and 4 — REMOTE_PEPS and the policy — are `pepAccess()`'s,
  // unchanged.
  //
  // ONLY THE PEP DOOR READS A TOKEN. `xacmlAccess()` (`XACML_USER`, a
  // person at `GET /xacml` and the PDP) and the AuthZEN certificate door
  // read `callerIdentity()`, which reads the handshake alone.
  // ===========================================================================
  /**
   * The realm's answer to which credential a remote PEP may present
   * (`xacml.pepAuthentication`): `certificate`, `token` or `either`.
   *
   * @returns the credential kind, `token` (the default) for anything else
   */
  pepAuthentication(): string {
    const { log, config } = this.deps;
    log.debug('Entering XacmlSurface.pepAuthentication().');
    const asked = String(config.value('xacml.pepAuthentication') || '');
    log.debug('Leaving XacmlSurface.pepAuthentication(). ' + asked);
    // Anything else falls to the default, the strictest answer (phase 4).
    return PEP_CREDENTIALS.indexOf(asked) >= 0 ? asked : 'token';
  }

  /**
   * What a remote PEP proved itself with at the PEP door: its client
   * certificate or its access token, as `xacml.pepAuthentication` allows.
   * Read once per request.
   *
   * @param req - the request
   * @returns the caller's identity, never a verdict; `refusal` set when the
   *   credential presented is one this door refuses before any policy
   */
  pepIdentity(req: Req): CallerIdentity {
    const self = this;
    const { log } = this.deps;
    log.debug('Entering XacmlSurface.pepIdentity().');
    const held = (req as any)[PEP_IDENTITY];
    if (held) {
      log.debug('Leaving XacmlSurface.pepIdentity(). Read already.');
      return held;
    }
    const accepts = self.pepAuthentication();
    const header = String(req.headers.authorization || '');
    const token = /^(Bearer|DPoP)\s+\S/i.test(header);
    const nobody = function (code: string, description: string,
                             extra?: any): CallerIdentity {
      log.debug('Entering nobody().');
      log.debug('Leaving nobody(). ' + code);
      return { authenticated: false, verified: false, subject: '',
               thumbprint: '', dn: '', commonName: '', why: description,
               credential: '', refusal: Object.assign({ code: code,
                 error: 'invalid_token', description: description },
               extra || {}) };
    };
    let identity: CallerIdentity;
    if (token && accepts !== 'certificate') {
      identity = self.tokenIdentity(req);
    } else if (!token && accepts === 'token') {
      // PHASE 4 MADE `token` THE DEFAULT (rcbj, 2026-11-16), so a PEP that
      // still authenticates by its certificate after an upgrade meets this
      // refusal. When the certificate WOULD have been accepted under
      // `either`, the description and a warning once per realm and process
      // say so and name the setting, rather than leaving an operator to
      // work out that a default moved (backwards compatibility from 1.0.0:
      // a default does not change silently).
      const certified = self.callerIdentity(req).verified;
      if (certified) {
        self.warnCertificateRefused();
      }
      identity = nobody('STS-XACML-0289', 'This realm accepts a remote ' +
        'PEP only on a DPoP-bound access token from sts-remote-pep ' +
        '(xacml.pepAuthentication is token, the default since 1.1.0), and ' +
        'this request carried none. A client certificate alone is not ' +
        'accepted here.' + (certified
          ? ' This PEP presented a client certificate that verifies, which ' +
            'the realm accepts under either: set xacml.pepAuthentication to ' +
            'either ' +
            'while it moves to its assertion key (PEP_ASSERTION_KEY, ' +
            'issued by issue-pep-credential).'
          : ''),
        { error: 'invalid_request' });
    } else {
      identity = self.callerIdentity(req);
      identity.credential = identity.authenticated ? 'certificate' : '';
      if (token && !identity.authenticated) {
        identity.refusal = { code: 'STS-XACML-0290', error: 'invalid_token',
          description: 'This realm accepts a remote PEP only by its client ' +
            'certificate (xacml.pepAuthentication is certificate), and this ' +
            'request carried an access token and no certificate.' };
      }
    }
    (req as any)[PEP_IDENTITY] = identity;
    log.debug('Leaving XacmlSurface.pepIdentity(). ' +
              (identity.credential || 'none') + ' ' + identity.dn);
    return identity;
  }

  // ONCE PER REALM AND PROCESS, a remote PEP refused at the PEP door for
  // presenting only a client certificate that verifies, while the realm
  // asks for a token (STS-XACML-0289). Phase 4 of #1827's follow-up made
  // `token` the default, so this is what an upgraded deployment whose PEPs
  // have not moved to their assertion key sees first; logged once rather
  // than per call, because a PEP retries every few seconds.
  private warnCertificateRefused(): void {
    const { log, errorCodes } = this.deps;
    log.debug('Entering XacmlSurface.warnCertificateRefused().');
    const realm = String(realms.currentId() || '');
    if (this.certificateRefusedIn.has(realm)) {
      log.debug('Leaving XacmlSurface.warnCertificateRefused(). Said.');
      return;
    }
    this.certificateRefusedIn.add(realm);
    log.warn(errorCodes.tag('STS-XACML-0289') + 'xacml: a remote PEP ' +
             'presented only a client certificate in realm "' +
             (realm || 'default') + '", and xacml.pepAuthentication is ' +
             'token there (the default since 1.1.0), so it was refused. ' +
             'Set xacml.pepAuthentication to either while the realm\'s ' +
             'PEPs move to their assertion key (PEP_ASSERTION_KEY, issued ' +
             'by issue-pep-credential); docs/v1.3.x/remote-pep.md says how.');
    log.debug('Leaving XacmlSurface.warnCertificateRefused().');
  }

  // The token half of `pepIdentity()`: `pep_token.ts`'s reading, as the
  // identity a certificate this service issued would have given.
  private tokenIdentity(req: Req): CallerIdentity {
    const { log } = this.deps;
    log.debug('Entering XacmlSurface.tokenIdentity().');
    const read = this.deps.loadPepToken().verify(req,
      { path: PEP_TOKEN_PATH, scope: PEP_TOKEN_SCOPE });
    if (!read.ok) {
      const code = PEP_TOKEN_CODES[read.reason] || 'STS-XACML-0291';
      log.info('xacml: a remote PEP\'s access token was refused (' +
               read.reason + (read.proofCode ? ', ' + read.proofCode : '') +
               '): ' + read.description);
      log.debug('Leaving XacmlSurface.tokenIdentity(). Refused.');
      return { authenticated: false, verified: false, subject: '',
               thumbprint: '', dn: '', commonName: '',
               why: String(read.description || ''), credential: 'token',
               refusal: { code: code,
                          error: read.needNonce ? 'use_dpop_nonce'
                            : read.reason === 'scope' ? 'insufficient_scope'
                            : 'invalid_token',
                          description: String(read.description || ''),
                          needNonce: !!read.needNonce } };
    }
    log.debug('Leaving XacmlSurface.tokenIdentity(). ' + read.dn);
    return { authenticated: true, verified: true, subject: '',
             thumbprint: String(read.jkt || ''), dn: String(read.dn),
             commonName: String(read.username || ''),
             why: 'a DPoP-bound access token from sts-remote-pep',
             credential: 'token' };
  }

  // THE NAMING HALF OF THE DOOR, shared by `callerIdentity()` (a handshake)
  // and `certificateCaller()` (a certificate in hand, #1189), so the two
  // cannot name one certificate differently.
  //
  // A CERTIFICATE THIS SERVICE ISSUED IS ITS HOLDER'S, NOT ITS NAME'S
  // (2026-12-23). The common name is what the holder was called when it was
  // issued. Read as the identity, a certificate presented after a rename was
  // whoever had the old name since, and an application's was the person whose
  // name its identifier spells. `identityOf()` already says who holds it now
  // and of which kind, as the main port and LDAP's EXTERNAL bind ask, so the
  // entry is found by that; a holder whose record no longer lists the
  // certificate is nobody (`stillHeld()`, RFC 8705's rule at the token
  // endpoint).
  //
  // AN OUTSIDE AUTHORITY'S CERTIFICATE IS THE ENTRY IT IS STORED ON (#1061,
  // rcbj 2026-10-27): byte for byte, the one entry of this realm storing it
  // in `userCertificate`, through the one mapping every door asks; stored on
  // no entry or on several, it resolves to NO name, and the policy below
  // refuses a caller with none.
  //
  // AND AN ACCOUNT THAT MAY NOT SIGN IN IS NOBODY HERE, whichever of the two
  // its certificate is (2026-12-23). Every sign-in and token refuses a
  // disabled account; its certificate kept opening these doors. An account
  // whose state cannot be read is refused too.
  private namedBy(certificate: any, verified: boolean, found: any):
      { named: { dn: string; commonName: string; subject: string };
        unmapped: string } {
    const { log, peps } = this.deps;
    log.debug('Entering XacmlSurface.namedBy().');
    const issued = verified && found && found.issuedHere === true;
    let named = peps.certificateIdentity(certificate, issued
      ? { kind: String(found.kind || ''),
          username: String(found.username || '') } : undefined);
    let unmapped = '';
    if (issued) {
      if (!found.accepted || !found.username || !named.dn) {
        unmapped = String(found.error || 'HOLDER_GONE');
      } else if (!this.deps.loadTlsClientCertificates().stillHeld(found)) {
        unmapped = 'NOT_HELD';
      }
    } else if (verified && found && found.outside === true) {
      if (found.accepted && found.dn) {
        named = { dn: String(found.dn),
                  commonName: String(found.username || ''),
                  subject: named.subject };
      } else {
        unmapped = String(found.error || 'NOT_STORED');
      }
    }
    if (!unmapped && verified && found && found.accepted &&
        found.kind === 'person' &&
        this.deps.accountBlocked(String(found.username))) {
      unmapped = 'ACCOUNT_BLOCKED';
    }
    if (unmapped) {
      named = { dn: '', commonName: '', subject: named.subject };
    }
    log.debug('Leaving XacmlSurface.namedBy(). dn=' + named.dn);
    return { named: named, unmapped: unmapped };
  }

  // Why a certificate that verified names nobody, for the caller it was
  // presented by. A blocked account is told no more than that.
  private static unmappedWhy(unmapped: string): string {
    helpers.log.debug('Entering XacmlSurface.unmappedWhy(). ' + unmapped);
    const here = 'this service issued the certificate, and ';
    const outside = 'the certificate is from an outside certificate ' +
                    'authority and is ';
    const why = unmapped === 'ACCOUNT_BLOCKED'
      ? 'the account the certificate belongs to may not sign in'
      : unmapped === 'STORED_TWICE'
      ? outside + 'stored on more than one entry here, so it names nobody'
      : unmapped === 'NOT_HELD'
      ? here + 'its holder\'s record no longer lists it'
      : unmapped === 'NOT_STORED'
      ? outside + 'not stored in userCertificate on any entry here (an ' +
        'outside certificate names only the entry it is stored on; a ' +
        'renewed one is stored again)'
      : here + 'its holder has no entry here';
    helpers.log.debug('Leaving XacmlSurface.unmappedWhy().');
    return why;
  }

  // The code of the same, `doors` being the calling door's two of #1061.
  private static unmappedCode(unmapped: string,
                              doors: { twice: string; none: string }):
      string {
    helpers.log.debug('Entering XacmlSurface.unmappedCode(). ' + unmapped);
    const code = unmapped === 'ACCOUNT_BLOCKED' ? 'STS-XACML-0359'
      : unmapped === 'STORED_TWICE' ? doors.twice
      : unmapped === 'NOT_STORED' ? doors.none : 'STS-XACML-0360';
    helpers.log.debug('Leaving XacmlSurface.unmappedCode(). ' + code);
    return code;
  }

  // ---------------------------------------------------------------------------
  // THE DOOR, FOR A CERTIFICATE IN HAND (#1189).
  //
  // `callerIdentity()` reads a handshake; the AuthZEN callers a remote PEP
  // pulls are worked out from the certificates a caller HOLDS, before any
  // handshake, and must be named exactly as that door would name them. So
  // this is the same three steps over the leaf's DER: the chain is taken
  // as verified (that is the edge's own question, against
  // `PEP_AUTHZEN_CLIENT_CA`), then the gate `mtls.peerVerified()` applies
  // to a certificate this service issued (`checkCertificate()`, the one
  // `checkSocket()` asks) and the register's revocation verdict, then the
  // naming above with the stored lookup. A certificate the door would
  // refuse comes back `verified: false`, and one it would resolve to
  // nobody with no `dn`.
  // ---------------------------------------------------------------------------
  /**
   * Reads a certificate's DER as the certificate door would read it on a
   * handshake that verified: whether it is accepted, and the entry it names.
   *
   * @param der - the leaf certificate's DER
   * @returns the caller's identity, never a verdict
   */
  certificateCaller(der: Buffer): CallerIdentity {
    const self = this;
    const { log } = this.deps;
    log.debug('Entering XacmlSurface.certificateCaller().');
    const input = { leaf: der, chain: [], verified: true };
    const refused = function (why: string): CallerIdentity {
      log.debug('Entering refused().');
      log.debug('Leaving refused().');
      return { authenticated: true, verified: false, subject: '',
               thumbprint: '', dn: '', commonName: '', why: why };
    };
    let certificate: any = null;
    try {
      certificate = self.deps.legacyCertificateOf(der);
    } catch (e) {
      log.debug('Caught in XacmlSurface.certificateCaller(): ' +
                ((e && e.message) || e));
      certificate = null;
    }
    if (!certificate) {
      log.debug('Leaving XacmlSurface.certificateCaller(). Unreadable.');
      return refused('the certificate could not be read');
    }
    const certificates = self.deps.loadTlsClientCertificates();
    const issued = certificates.checkCertificate(input, {});
    if (!issued.ok) {
      log.debug('Leaving XacmlSurface.certificateCaller(). The gate ' +
                'refused it.');
      return refused(String(issued.why || issued.error || 'refused'));
    }
    const verdict = self.deps.loadRevocationStatus().localVerdictFor(input);
    if (verdict && verdict.refused) {
      log.debug('Leaving XacmlSurface.certificateCaller(). Revoked.');
      return Object.assign(refused(String(verdict.why || 'revoked')),
                           { revocationRefused: true, revocation: verdict });
    }
    const stored = certificates.checkCertificate(input, { stored: true });
    const { named, unmapped } = self.namedBy(certificate, true,
                                             stored && stored.identity);
    const identity: CallerIdentity = {
      authenticated: true, verified: true, subject: named.subject,
      thumbprint: '', dn: named.dn, commonName: named.commonName,
      why: unmapped ? XacmlSurface.unmappedWhy(unmapped)
        : 'named as a verified handshake would name it',
      unmapped: unmapped || undefined
    };
    log.debug('Leaving XacmlSurface.certificateCaller(). dn=' + identity.dn);
    return identity;
  }

  // ===========================================================================
  // MAY THIS CALLER REACH THE REMOTE-PEP ENDPOINTS AT ALL? (2026-09-06)
  //
  // **THIS IS THE ONE PLACE THE CERTIFICATE STOPS BEING A HANDSHAKE AND BECOMES
  // AN IDENTITY.** Four steps, and each is a different question that a
  // different part of this service answers:
  //
  //   1. WAS A CHAIN BUILT? `mtls.peerVerified()` — did what arrived verify
  //      against an anchor in the truststore `/admin-api/tls/trust` fills. A
  //      certificate that verified against nothing is a name the caller chose
  //      for itself, and everything below would be reading it.
  //   2. WHICH ENTRY IS THAT? `peps.certificateIdentity()` across the
  //      registry's slot, which is the same lookup a certificate arriving on
  //      the main port or 636 gets — so one certificate is one person here
  //      however it turns up.
  //   3. WHAT DO THEY HOLD? `roles.rolesOf()` with the groups LEFT UNRESOLVED,
  //      deliberately: passing no `groups` is what makes that module read them
  //      out of the directory, and passing `[]` would mean "in no group" and
  //      quietly answer no to every group-derived role — REMOTE_PEPS among
  //      them.
  //   4. DOES THE POLICY ALLOW IT? `accessGate.check()`, which is the SAME
  //      embedded PEP and the SAME access-control document that decide the
  //      console, the management API and the portal. The requirement travels in
  //      the request rather than being tested here, so an operator who edits
  //      that policy changes this answer too.
  //
  // **WHY THE GATE RATHER THAN AN `if` ON THE ROLE.** Because the whole design
  // of this family is that access decisions are POLICY decisions, and a
  // hard-coded role test on three endpoints would be the one surface in this
  // service whose answer no document explains and no `/admin/xacml/decide`
  // reproduces.
  //
  // WHAT IT DOES NOT DO: it does not require a certificate. That is
  // `xacml.pepRequireCertificate`'s decision, it is made at the registration,
  // and it can be turned off — a deployment that has turned it off has said it
  // wants unauthenticated PEPs, and this gate then sees an anonymous subject
  // holding only EVERYBODY and refuses it on the policy, which is the correct
  // and visible outcome rather than a second refusal spelt differently.
  // ===========================================================================
  private pepAccess(req: Req, res: Res, action: string,
                    what: string,
                    known?: CallerIdentity, xml?: boolean): AccessResult {
    const self = this;
    const { log, config, errorCodes, roles, accessGate } = this.deps;
    log.debug('Entering XacmlSurface.pepAccess(). action=' + action);
    // `known` IS AN OPTIONAL PRE-RESOLVED IDENTITY, and it exists for exactly
    // one caller: `POST /xacml/pip` rate-limits on the DN, so it has to know
    // who is asking BEFORE it asks whether they may. Reading the certificate
    // twice would be a second `getPeerCertificate()` and a second DN parse per
    // request — and, worse, two places that could come to disagree about who
    // the caller is. Omitting it is what the other three doors do and is
    // unchanged.
    const identity = known || self.pepIdentity(req);
    // A CREDENTIAL THE DOOR REFUSED BEFORE ANY POLICY (#1827's follow-up): a
    // token that did not hold, or a kind `xacml.pepAuthentication` does not
    // take. A 401 with RFC 9449's challenge, so a PEP can tell "get a new
    // token" (invalid_token) and "prove with this nonce" (use_dpop_nonce)
    // from a policy's 403.
    if (identity.refusal) {
      self.pepCredentialRefused(res, identity, !!xml);
      log.debug('Leaving XacmlSurface.pepAccess(). The credential was ' +
                'refused.');
      return { allowed: false };
    }
    // THE NAME IS THE VERIFIED DN OR NOTHING AT ALL. An unverified
    // certificate's DN must never reach `rolesOf()`: it would be an
    // unauthenticated caller naming itself into a group, which is the one thing
    // this whole chain exists to prevent.
    const name = identity.verified ? identity.dn : '';
    const held = name
      ? roles.rolesOf({ kind: 'user', name: name, authenticated: true })
      : [];
    const policy = accessGate.check({
      resource: accessGate.RESOURCE.XACML_PEP_API,
      action: action,
      requiredRoles: [REMOTE_PEP_ROLE],
      subject: { name: name, authenticated: !!identity.verified, roles: held },
      context: { method: req.method, path: req.originalUrl || req.url }
    });
    if (policy.allowed) {
      log.debug('Leaving XacmlSurface.pepAccess(). Allowed.');
      return { allowed: true, identity: identity, roles: held };
    }
    log.info('xacml: the access policy refused ' + what + ' for ' +
             (name || 'an unidentified caller') + '. ' + policy.why);
    if (!identity.authenticated) {
      errorCodes.mark(res, 'STS-XACML-0007');
    } else if (identity.revocationRefused) {
      errorCodes.mark(res,
                      errorCodes.codeOf(identity.revocation) || 'STS-PKI-0118');
    } else if (!identity.verified) {
      errorCodes.mark(res, 'STS-XACML-0008');
    } else if (identity.unmapped) {
      errorCodes.mark(res, XacmlSurface.unmappedCode(identity.unmapped,
        { twice: 'STS-XACML-0180', none: 'STS-XACML-0179' }));
    } else if (held.indexOf(REMOTE_PEP_ROLE) < 0) {
      errorCodes.mark(res, 'STS-XACML-0009');
    } else {
      errorCodes.mark(res, 'STS-XACML-0010');
    }
    // `xml` (#1830) is `POST /xacml/pip`'s: its refusal is a `<PIPError>`,
    // as the door's own are.
    self.refuse(res, !!xml, 403, 'access_denied',
      'The access policy refused this request. ' + policy.why +
      ' A remote Policy Enforcement Point reaches these endpoints by ' +
      'presenting a DPoP-bound access token from sts-remote-pep (where ' +
      'xacml.pepAuthentication allows one) or a client certificate this ' +
      'service VERIFIES — the issuing ' +
      'CA goes in with ' + trustAnchorDoor() + ' — and that is STORED, ' +
      'byte for byte, in userCertificate on the PEP\'s directory entry, ' +
      'an entry that is a member of the group named by ' +
      'roles.remotePepGroup ("' +
      String(config.value('roles.remotePepGroup') || '') +
      '"), which is what ' +
      'grants the built-in ' + REMOTE_PEP_ROLE + ' role. This caller ' +
      (identity.verified && identity.unmapped
        ? 'presented a certificate that VERIFIED and resolved to no ' +
          'entry: ' + identity.why + '.'
        : identity.verified && identity.credential === 'token'
        ? 'presented a DPoP-bound access token that VERIFIED, naming "' +
          name + '", which holds ' +
          (held.length ? held.join(', ') : 'no role') + '.'
        : identity.verified
        ? 'presented a certificate that VERIFIED, resolved to "' + name +
          '", and holds ' + (held.length ? held.join(', ') : 'no role') + '.'
        : (identity.authenticated
            ? 'presented a certificate that did NOT verify: ' + identity.why
            : 'presented no client certificate at all.')) +
      ' xacml.enforceAccess turns this layer off.');
    log.debug('Leaving XacmlSurface.pepAccess(). Refused.');
    return { allowed: false };
  }

  // The 401 for a credential the PEP door refused (#1827's follow-up), with
  // a DPoP challenge (RFC 9449 section 7.1) and, where the proof wanted one,
  // a fresh server nonce. At `POST /xacml/pip` the body is a `<PIPError>`
  // like every other refusal there (#1830); the challenge is the same.
  // error-code: none — marked below with the identity's own code.
  private pepCredentialRefused(res: Res, identity: CallerIdentity,
                               xml: boolean): void {
    const self = this;
    const { log, errorCodes } = this.deps;
    log.debug('Entering XacmlSurface.pepCredentialRefused().');
    const refusal = identity.refusal || { code: 'STS-XACML-0291',
      error: 'invalid_token', description: '' };
    if (refusal.needNonce) {
      res.set('DPoP-Nonce', self.deps.loadPepTokenNonce());
    }
    res.set('WWW-Authenticate', 'DPoP error="' + refusal.error + '"' +
            (refusal.error === 'insufficient_scope'
              ? ', scope="' + PEP_TOKEN_SCOPE + '"' : '') +
            ', algs="ES256 RS256"');
    errorCodes.mark(res, refusal.code);
    // error-code: none — marked on the line above with the identity's code.
    self.refuse(res, xml, 401, refusal.error, refusal.description);
    log.debug('Leaving XacmlSurface.pepCredentialRefused(). ' + refusal.code);
  }

  // ===========================================================================
  // THE REVERSE PROXY'S DOORS (#1760). The PEP is named the registration's
  // way: by the certificate where there is one, by the caller's own `name`
  // only where there is none (`xacml.pepRequireCertificate` off).
  // ===========================================================================
  /**
   * The register name of the PEP a request comes from.
   *
   * @param identity - what the connection carried
   * @param given - the name the caller sent, read only with no certificate
   * @returns the folded name, '' when none is usable
   */
  // -------------------------------------------------------------------------
  // THE PULL SCOPED TO THE BOUND APPLICATION (#2027, part of #1206; rcbj's
  // D3 (b)): `GET /xacml/pep/policies?scope=bound-application`.
  //
  // ANSWERED ONLY TO A REGISTERED, BOUND, EMBEDDED PEP IN `local` MODE —
  // the caller's own row (`pepNameOf()`: the token's or certificate's name,
  // never `?pep=` with one) says kind embedded and mode local, and the
  // application it registered for is the one its entry is bound to NOW
  // (`xacml_pep_binding.ts`). Anybody else is 403 STS-XACML-0345: this
  // answer carries an application's own policy, which every other pull
  // withholds, so it goes to that application's PEP and nobody else — not a
  // container, not a central PEP (which holds no policy), not a PEP whose
  // binding was moved since it registered.
  //
  // WHAT IT SENDS is `PepRegistry.boundPull()`'s: the application's own
  // policy when it enforces fine-grained authorization, else the realm
  // root, and the reference closure; never another application's policy
  // nor the access or issuance policies. Its token is the scope's own, with
  // the same ETag, `?since=` and `If-None-Match` 304 as the repository
  // pull, so a change elsewhere in the realm does not move it.
  // -------------------------------------------------------------------------
  /**
   * Answers a local embedded PEP's pull scoped to its bound application.
   *
   * @param req - the request
   * @param res - the response
   * @param identity - the caller the gate admitted
   */
  scopedPull(req: Req, res: Res, identity: CallerIdentity): void {
    const self = this;
    const { log } = this.deps;
    log.debug('Entering XacmlSurface.scopedPull().');
    const name = self.pepNameOf(identity, String(req.query.pep || ''));
    const row = name ? peps.read(name) : null;
    const bound = row && row.kind === 'embedded'
      ? PepBinding.shared().of(name) : '';
    if (!row || row.kind !== 'embedded' || row.mode !== 'local' || !bound ||
        bound !== row.registeredApplication) {
      const why = !row
        ? 'No remote PEP is registered as "' + String(name).slice(0, 120) +
          '". The pull scoped to an application is a registered local ' +
          'embedded PEP\'s; register first.'
        : row.kind !== 'embedded'
        ? '"' + name + '" registered as a container, which pulls the ' +
          'repository (no scope).'
        : row.mode !== 'local'
        ? '"' + name + '" registered in ' + (row.mode || 'no') + ' mode, ' +
          'which asks this service for every decision and holds no policy.'
        : '"' + name + '" registered for "' + row.registeredApplication +
          '" and its entry is bound to ' + (bound ? '"' + bound + '"'
                                                  : 'no application') +
          '; it registers again for the application it is bound to.';
      log.info('xacml: a scoped policy pull was refused: ' + why);
      errorCodes.mark(res, 'STS-XACML-0345');
      self.fail(res, 403, 'access_denied', why);
      log.debug('Leaving XacmlSurface.scopedPull(). Refused.');
      return;
    }
    self.notePull(name, 'bound-application');
    const pulled = peps.boundPull(bound);
    self.notePepPulled(name, 'policies', pulled.token, bound);
    const revision = this.deps.store.revision();
    if (self.unchanged(req, pulled.token)) {
      res.status(HttpStatus.NOT_MODIFIED)
         .set('Cache-Control', 'no-store')
         .set('ETag', '"' + pulled.token + '"')
         .set(REVISION_HEADER, String(revision))
         .end();
      log.debug('Leaving XacmlSurface.scopedPull(). Unchanged.');
      return;
    }
    res.status(HttpStatus.OK).type('application/json').set('Cache-Control',
                                                           'no-store')
       .set('ETag', '"' + pulled.token + '"')
       .set(REVISION_HEADER, String(revision))
       .send(JSON.stringify({
         syncToken: pulled.token,
         // #2352: the REPOSITORY's revision, in this scope as in every
         // other: what a PEP's reported revision is compared with.
         revision: revision,
         scope: 'bound-application',
         application: bound,
         source: pulled.source,
         root: pulled.root,
         rootNote: pulled.root ? undefined
           : 'The application decides with no policy of its own and this ' +
             'realm has no root policy, so a PEP loading this decides ' +
             'NotApplicable to everything, which its bias turns into a ' +
             'refusal.',
         policies: pulled.policies,
         withheld: pulled.withheld,
         note: (pulled.source === 'application'
           ? 'The application\'s own policy, as the root, and every ' +
             'policy it references, transitively.'
           : 'The application enforces no fine-grained authorization of ' +
             'its own, so this is the realm root and every policy it ' +
             'references, transitively.') +
           ' Never another application\'s policy, and never the access ' +
           'or issuance policy.'
       }, null, 2));
    log.debug('Leaving XacmlSurface.scopedPull(). ' +
              pulled.policies.length + ' policy(ies) for ' + bound);
  }

  // A PULL TOUCHES ITS PEP'S ROW, as it always did, and now says WHAT IT
  // PULLED (#2027): the scope is written on the row when it changes, with
  // one `xacml.pep.scope` audit row, so a PEP polling every few seconds is
  // one row on the log and not one a poll.
  notePull(name: string, scope: string): void {
    const { log } = this.deps;
    log.debug('Entering XacmlSurface.notePull(). ' + name + ' ' + scope);
    const before = peps.read(name);
    const was = before ? String(before.pullScope || '') : '';
    peps.heartbeat(name, was === scope ? {} : { pullScope: scope });
    if (before && was !== scope) {
      audit.audit({ action: 'xacml.pep.scope', actor: name,
                    target: name, protocol: 'XACML',
                    detail: 'Remote PEP "' + name + '" pulls the ' + scope +
                            ' policy scope' + (was ? ' (it pulled ' + was +
                            ')' : '') + '.' });
    }
    log.debug('Leaving XacmlSurface.notePull().');
  }

  /**
   * Reads what a registration or heartbeat says the PEP is (#2026), against
   * the application its entry is bound to, and answers the refusal when it
   * may not be that.
   *
   * @param res - the response, written on a refusal
   * @param body - the request body
   * @param kept - the PEP's row on a heartbeat, null on a registration
   * @param name - the PEP's name, its entry's username
   * @returns the identity, or null when a refusal was written
   */
  embeddedIdentity(res: Res, body: any, kept: any, name: string): any {
    const { log } = this.deps;
    log.debug('Entering XacmlSurface.embeddedIdentity(). ' + name);
    // THE BINDING IS READ ONLY FOR A PEP THAT SAYS, OR WAS, EMBEDDED: a
    // container's registration costs no directory read it did not before.
    const kind = body && body.kind !== undefined ? body.kind
      : (kept ? kept.kind : 'container');
    const boundTo = kind === 'embedded' ? PepBinding.shared().of(name) : '';
    const said = peps.identityOf(body, kept, boundTo);
    if (!said.ok) {
      log.info('xacml: remote PEP "' + name + '" refused: ' + said.why);
      // AUDITED WITH ITS CODE, under the registration's action for both
      // doors: a PEP refused for its binding is somebody presenting a PEP
      // key for an application it was not provisioned for, which an
      // administrator wants to find on the audit log, not only in a log.
      audit.audit({ action: 'xacml.pep.register', actor: name,
                    protocol: 'XACML', errorCode: said.code,
                    detail: 'Remote PEP "' + name + '" was refused (' +
                            (kept ? 'a heartbeat' : 'a registration') +
                            '): ' + said.why });
      errorCodes.mark(res, said.code);
      // error-code: none — marked on the line above: identityOf()'s code.
      this.fail(res, said.status, said.error, said.why);
      log.debug('Leaving XacmlSurface.embeddedIdentity(). Refused.');
      return null;
    }
    log.debug('Leaving XacmlSurface.embeddedIdentity(). ' + said.kind);
    return said;
  }

  pepNameOf(identity: CallerIdentity | undefined, given: string): string {
    const { log, peps } = this.deps;
    log.debug('Entering XacmlSurface.pepNameOf().');
    const raw = identity && identity.authenticated
      ? (identity.commonName || identity.dn) : given;
    const out = peps.nameFrom(raw);
    log.debug('Leaving XacmlSurface.pepNameOf(). ' + out);
    return out;
  }

  // ===========================================================================
  // WHETHER A PULL IS ANSWERED 304 (#1830): `?since=<token>`, as it always
  // was, OR an `If-None-Match` that matches the ETag the pull would send.
  //
  // Every pull sent `ETag: "<token>"` and read only `?since=`, so the header
  // the PEP sends on the settings and proxy pulls — and that any ordinary
  // HTTP client or cache sends back on its own — was answered 200 with the
  // whole document every time. RFC 9110 section 13.1.2 is the rule: the
  // field is `*` or a LIST of entity tags, compared WEAKLY (section 8.8.3.2:
  // `W/"x"` and `"x"` match), and `*` matches whenever there is a current
  // representation, which every one of these pulls always has. A field
  // that matches nothing is not an error; the pull answers 200 as it would
  // without it. `?since=` stays: a deployed PEP sends it on every pull and
  // must keep being answered 304 by it.
  // ===========================================================================
  /**
   * Whether an `If-None-Match` field value matches a sync token under RFC
   * 9110's weak comparison: `*`, or any entity tag in the list whose opaque
   * part is the token, with or without `W/`.
   *
   * @param field - the field value as received ('' when absent)
   * @param token - the token the pull's ETag carries, unquoted
   * @returns true when it matches
   */
  static etagMatches(field: unknown, token: string): boolean {
    log.debug('Entering XacmlSurface.etagMatches().');
    const value = String(Array.isArray(field) ? field.join(',')
                                              : (field || '')).trim();
    if (!value || !token) {
      log.debug('Leaving XacmlSurface.etagMatches(). Nothing to compare.');
      return false;
    }
    if (value === '*') {
      log.debug('Leaving XacmlSurface.etagMatches(). Any.');
      return true;
    }
    // An entity tag is `[W/] DQUOTE *etagc DQUOTE`, and etagc holds no
    // double quote, so a quoted run is one tag wherever the commas are.
    const tags = /(?:W\/)?"([^"]*)"/g;
    let found = tags.exec(value);
    while (found) {
      if (found[1] === token) {
        log.debug('Leaving XacmlSurface.etagMatches(). Matched.');
        return true;
      }
      found = tags.exec(value);
    }
    log.debug('Leaving XacmlSurface.etagMatches(). No match.');
    return false;
  }

  /**
   * Whether a pull is unchanged for this caller: `?since=` equal to the
   * token, or an `If-None-Match` that matches it (`etagMatches()`).
   *
   * @param req - the request
   * @param token - the pull's current sync token
   * @returns true when the pull answers 304
   */
  unchanged(req: Req, token: string): boolean {
    const { log } = this.deps;
    log.debug('Entering XacmlSurface.unchanged().');
    const since = String((req.query && req.query.since) || '');
    const out = (!!since && since === token) ||
      XacmlSurface.etagMatches(req.headers['if-none-match'], token);
    log.debug('Leaving XacmlSurface.unchanged(). ' + out);
    return out;
  }

  /**
   * Answers one of the four validation doors: the rate limit, the gate, the
   * question, the audit row and the closed answer.
   *
   * @param req - the request
   * @param res - the response
   * @param what - `introspect`, `basic`, `saml` or `session`
   * @param ask - the question, answered by `xacml_pep_proxy.ts`
   * @returns a promise settled once the answer is sent
   */
  async validationDoor(req: Req, res: Res, what: string,
                       ask: (body: any, pep: string) => any): Promise<void> {
    const self = this;
    const { log, config, errorCodes, websecurity, audit, parseBody,
            accessGate } = this.deps;
    log.debug('Entering XacmlSurface.validationDoor(). ' + what);
    try {
      if (self.remotePepOffCheck(res)) {
        log.debug('Leaving XacmlSurface.validationDoor(). Off.');
        return;
      }
      const identity = self.pepIdentity(req);
      const within = await websecurity.attemptShared('xacml-pep-validate',
        req, identity.verified ? identity.dn : '',
        config.value('xacml.pipMaxPerWindow'));
      if (!within.ok) {
        // ONE 429 SHAPE ON EVERY DOOR (#1830): the Error members and
        // `retryAfterS`, as `basic`'s own lockout answers, so a PEP reads the
        // wait from the body whichever refused it.
        const retryAfterS = Number(within.retryAfterS) || 1;
        res.set('Retry-After', String(retryAfterS));
        errorCodes.mark(res, 'STS-XACML-0215');
        res.status(HttpStatus.TOO_MANY_REQUESTS).type('application/json')
           .set('Cache-Control', 'no-store')
           .send(JSON.stringify({ error: 'too_many_requests',
             error_description: 'Too many validation calls from this ' +
               'remote PEP. ' + within.detail + ' The limit is ' +
               'xacml.pipMaxPerWindow per security.rateLimitWindowS, the ' +
               'PIP\'s.',
             retryAfterS: retryAfterS }, null, 2));
        log.debug('Leaving XacmlSurface.validationDoor(). Rate limited.');
        return;
      }
      const access = self.pepAccess(req, res, accessGate.ACTION.READ,
                                    'a remote PEP ' + what + ' validation',
                                    identity);
      if (!access.allowed) {
        log.debug('Leaving XacmlSurface.validationDoor(). The access ' +
                  'policy refused.');
        return;
      }
      const body = parseBody(req);
      // The PEP is named before it is asked: a Basic ticket is bound to it,
      // and an identity request may name only its own routes (D11).
      const pep = self.pepNameOf(identity, String((body || {}).name || ''));
      const answer = await Promise.resolve(ask(body, pep));
      audit.audit({
        action: 'xacml.pep.validate',
        actor: identity.dn || pep,
        protocol: 'XACML',
        errorCode: answer.code || undefined,
        detail: 'Remote PEP "' + pep + '" asked ' + what + ' about ' +
                (answer.actor ? '"' + answer.actor + '"' : 'a credential') +
                ': ' + (answer.reason || ('HTTP ' + answer.status)) + '.'
      });
      if (answer.code) {
        errorCodes.mark(res, answer.code);
      }
      if (answer.status === HttpStatus.TOO_MANY_REQUESTS && answer.body &&
          answer.body.retryAfterS) {
        res.set('Retry-After', String(answer.body.retryAfterS));
      }
      res.status(answer.status).type('application/json')
         .set('Cache-Control', 'no-store')
         .send(JSON.stringify(answer.body, null, 2));
      log.debug('Leaving XacmlSurface.validationDoor(). ' + answer.status);
    } catch (e) {
      log.error(errorCodes.tag('STS-XACML-0216') + 'xacml: the remote PEP ' +
                what + ' validation failed: ' + ((e && e.stack) || e));
      if (!res.headersSent) {
        errorCodes.mark(res, 'STS-XACML-0216');
        self.fail(res, 500, 'server_error', 'The validation failed.');
      }
      log.debug('Leaving XacmlSurface.validationDoor(). It threw.');
    }
  }

  // ===========================================================================
  // POST /xacml/pip — THE POLICY INFORMATION POINT, OVER HTTP. XML IN, XML OUT.
  //
  // ---------------------------------------------------------------------------
  // THE GAP IT CLOSES, WHICH IS A REAL ONE AND NOT A CONVENIENCE.
  //
  // A remote PEP holds its own copy of the engine and evaluates locally — that
  // is the whole point of having one. What it does NOT hold is the PIP: this
  // service's PIP *is* the embedded directory (`xacml_pip.ts`'s first
  // sentence), and a process in another container has no access to it. So a
  // policy with an attribute designator the request did not carry resolves to
  // an EMPTY BAG out there and to a real value in here, and **the same policy
  // decides two different ways in two enforcement points** — which is the drift
  // a shared repository exists to prevent, reappearing one layer down.
  //
  // The remote PEP could not have fixed this for itself: the attributes are on
  // directory entries this service owns, and handing a PEP an LDAP connection
  // would be a much larger grant than handing it an answer to one question.
  //
  // ---------------------------------------------------------------------------
  // **XACML DEFINES NO PIP PROTOCOL, SO THIS INVENTS AS LITTLE AS POSSIBLE.**
  //
  // The specification describes the PIP as an architectural component and says
  // nothing about how a PDP reaches one — there is no request document, no
  // response document and no binding. So the temptation is to design a JSON
  // envelope of this service's own, and the first draft of this endpoint did
  // exactly that. It was wrong, and the reason is worth keeping: an invented
  // vocabulary means the remote PEP has to TRANSLATE, and every translation is
  // somewhere the two engines can come to disagree about a datatype, a category
  // or what an absent value means. That is the drift this endpoint exists to
  // remove, moved into the transport.
  //
  // So both directions are **XACML's own XML**, and the envelope is two
  // elements thick:
  //
  //   REQUEST   `<PIPRequest>` carrying the XACML `<Request>` the PDP is
  //             deciding — which is what names the subject — and one
  //             `<AttributeDesignator>` per attribute wanted. Both are exactly
  //             the elements the core schema already defines, read by
  //             `xacml_xml.js`'s own `readRequest()` and `readExpression()`
  //             rather than by anything written here.
  //
  //   RESPONSE  `<PIPResponse>` carrying `<Attributes>` elements **in the XACML
  //             core namespace, in the shape a `<Request>` carries them**.
  //
  // ---------------------------------------------------------------------------
  // THAT RESPONSE SHAPE IS THE WHOLE DESIGN, AND IT IS WHAT MAKES THE REMOTE
  // PEP BEHAVE LIKE THE EMBEDDED ONE.
  //
  // A PIP's answer is a bag of attribute values for a designator. The XACML XML
  // rendering of exactly that already exists: it is the `<Attributes>` /
  // `<Attribute>` / `<AttributeValue>` tree a `<Request>` is made of. So what
  // comes back here is a REQUEST FRAGMENT, and a remote PEP has two ways to use
  // it and neither needs a translator:
  //
  //   * splice the `<Attributes>` into its own request and evaluate — after
  //     which its engine finds the values where a designator looks for them,
  //     which is precisely what happens in this process when the embedded PDP
  //     asks the embedded PIP; or
  //   * read them with its own copy of `xacml_xml.js`'s request reader, which
  //     is the same code that read them out here.
  //
  // **AN EMPTY BAG IS AN ABSENT `<Attribute>` AND NOT AN EMPTY ONE.** Two
  // reasons and they point the same way. The schema requires at least one
  // `<AttributeValue>` inside an `<Attribute>`, so an empty one is not a legal
  // request fragment and a PEP splicing it would produce a request its own
  // parser refuses. And *the request did not carry it* is what an unresolved
  // designator ALREADY looks like to every engine — so a remote PEP that
  // receives nothing behaves exactly as the embedded PDP behaves when the PIP
  // answers nothing, with no branch of its own.
  //
  // **`MustBePresent` IS READ AND DELIBERATELY NOT APPLIED.** It is carried on
  // the designator, this endpoint parses it, and it changes nothing here:
  // whether an empty bag ends a decision is settled by the designator and by
  // the function the bag is handed to, and both of those are in the CALLER's
  // engine. Applying it here would move a decision across a network boundary
  // and answer a question nobody asked — and it would make an absent attribute
  // an ERROR on the wire, which is the classic PIP defect in its most damaging
  // form.
  //
  // ---------------------------------------------------------------------------
  // `<Unresolved>` IS THE ONE THING HERE THAT IS NOT XACML, AND IT IS OUT OF
  // THE WAY ON PURPOSE.
  //
  // A bag can be empty for five reasons that need five different fixes, and to
  // a PDP they are one empty bag and must be. That is correct for deciding and
  // useless for debugging — `xacml_pip.ts` logs the difference at debug level,
  // in a log that is in another container as far as the caller is concerned.
  //
  // So the reasons come back in a `<Unresolved>` element in **this service's
  // own namespace**, a sibling of the `<Attributes>` rather than inside them. A
  // PEP that reads only the XACML core namespace — which is every PEP — never
  // sees it, so the payload stays a clean request fragment; a person or a PEP
  // that wants to know why finds it named. Adding a diagnostic INSIDE the core
  // namespace would have been the mistake: it would put an element the OASIS
  // schema does not define into a document a caller is invited to splice.
  //
  // ---------------------------------------------------------------------------
  // IT REQUIRES `REMOTE_PEPS` AND NOT `XACML_USER`, AND THAT IS THE ONE PLACE
  // THE ROLE DOES NOT FOLLOW THE PATH.
  //
  // Every other endpoint under `/xacml/*` that is not under `/xacml/pep/*`
  // requires `XACML_USER`. This one does not, and the exception is deliberate —
  // the `Requires` column on `GET /xacml` exists precisely so that a role never
  // has to be inferred from a path.
  //
  // **WHAT COMES BACK IS SOMEBODY'S PERSONAL DATA**, off their own directory
  // entry, named by whoever asked. That is a strictly stronger thing to hand
  // out than a policy document: a policy is a rule anybody may check, and
  // `mail`, `employeeType` and `departmentNumber` are facts about a person. The
  // narrower role is the right one, and the caller this was built for — a
  // remote enforcement point resolving a designator mid-evaluation — holds it
  // already.
  //
  // **THE PATH IS `/xacml/pip` AND NOT `/xacml/pep/attributes`** because this
  // repository names an endpoint for the COMPONENT it is, the way `/xacml/pdp`
  // is named for the PDP. A reader looking for the Policy Information Point
  // finds it where its name says it is; who may call it is a fact about the
  // policy, which changes, and putting that in the path would freeze it there.
  //
  // **AND `xacml.remotePeps` TURNS IT OFF WITH THEM**, which is the same
  // decision read from the other side: the switch follows the CALLER rather
  // than the name, so a deployment that has said it wants no enforcement point
  // outside this process does not keep an endpoint handing out directory
  // attributes to one. The handler carries the argument.
  //
  // **IT IS NOT COUNTED ON `/admin/xacml/monitor`.** That page keeps decisions
  // and enforcements apart and reconciles a total; a PIP query is neither, and
  // recording it as either would make a number that means two things. It IS
  // audited — `xacml.pip.query`, one row per call rather than per designator —
  // because a read of a named person's directory attributes by another process
  // is exactly what an audit log is for.
  // ===========================================================================

  /**
   * How the routing index keys the subject a PIP query names (#98): a
   * `urn:uuid:` subject by its entryUUID, a DN by its RDN value, anything
   * else as a login name. Read leniently — any failure is null, and the query
   * is then served where it arrived and refused there in its own words.
   *
   * @param req - the request, its body read as text
   * @returns `{ kind, value }`, or null when no subject can be read
   */
  pipSubjectKey(req: any): { kind: string; value: string } | null {
    const { log } = this.deps;
    log.debug('Entering XacmlSurface.pipSubjectKey().');
    const raw = typeof req.body === 'string' ? req.body
      : (Buffer.isBuffer(req.body) ? req.body.toString('utf8') : '');
    let subject = '';
    try {
      const parsed = validation.parseXml(raw, 'PIP query',
                                         { max: validation.CAP.LARGE });
      const root = parsed.ok ? parsed.value.documentElement : null;
      const node = root && xml.localName(root) === 'PIPRequest'
        ? xml.firstNamed(root, 'Request') : null;
      subject = node ? String(pip.subjectOf(xml.readRequest(node)) || '') : '';
    } catch (e) {
      log.debug('Caught in XacmlSurface.pipSubjectKey(): ' +
                ((e && e.message) || e));
      subject = '';
    }
    subject = subject.trim();
    if (!subject || subject.length > validation.CAP.NAME) {
      log.debug('Leaving XacmlSurface.pipSubjectKey(). No subject.');
      return null;
    }
    const uuid = /^urn:uuid:([0-9a-f-]{36})$/i.exec(subject);
    if (uuid) {
      log.debug('Leaving XacmlSurface.pipSubjectKey(). A UUID.');
      return { kind: 'uuid', value: uuid[1].toLowerCase() };
    }
    const rdn = /^[A-Za-z][A-Za-z0-9-]*=([^,+]+)[,+]/.exec(subject);
    log.debug('Leaving XacmlSurface.pipSubjectKey().');
    return { kind: 'name',
             value: rdn ? rdn[1].replace(/\\(.)/g, '$1').trim() : subject };
  }

  /**
   * Returns the most designators one `POST /xacml/pip` query may carry,
   * from `xacml.pipMaxDesignators` (50 when unset or not positive).
   *
   * @returns the cap
   */
  pipMaxDesignators(): number {
    const { log, config } = this.deps;
    log.debug("Entering XacmlSurface.pipMaxDesignators().");
    const n = Number(config.value('xacml.pipMaxDesignators'));
    log.debug("Leaving XacmlSurface.pipMaxDesignators().");
    return isFinite(n) && n > 0 ? Math.floor(n) : PIP_MAX_DESIGNATORS;
  }

  // ---------------------------------------------------------------------------
  // WHY A BAG IS EMPTY. Five reasons, five different fixes, and the resolver
  // cannot tell them apart — deliberately, because a PDP must see one empty bag
  // whichever it was. This is the only place the difference is visible to a
  // caller, and it is why `<Unresolved>` exists.
  // ---------------------------------------------------------------------------
  private pipWhy(designator: any, subject: string, stored: any,
                 mapped: string | null, subjectKind?: string): string {
    const { log, model, pip } = this.deps;
    log.debug("Entering XacmlSurface.pipWhy().");
    if (designator.category !== model.CATEGORY.ACCESS_SUBJECT) {
      log.debug("Leaving XacmlSurface.pipWhy().");
      return 'Only the access-subject category is resolved by this PIP: a ' +
             'resource or environment designator has no directory entry to ' +
             'be looked up on.';
    }
    if (designator.attributeId === pip.ROLE_ATTRIBUTE) {
      log.debug("Leaving XacmlSurface.pipWhy().");
      return subject
        ? '"' + subject + '" holds no configured role in this realm (as a ' +
          (subjectKind === 'application' ? 'an application' : 'a person') +
          '). Only configured ' +
          'roles are resolved here; the built-in ones describe the request ' +
          'and are the PEP\'s to assert.'
        : 'The request names no ' + model.ATTRIBUTE.SUBJECT_ID + ', so ' +
          'there is nobody whose roles could be resolved.';
    }
    if (!mapped) {
      log.debug("Leaving XacmlSurface.pipWhy().");
      return 'That AttributeId is not a directory attribute name. This PIP ' +
             'accepts a bare LDAP name (mail, employeeType) or the prefix ' +
             pip.ATTRIBUTE_PREFIX + '<name>; a standard XACML URI is ' +
             'deliberately never mapped to an entry, because a policy could ' +
             'then silently read a different subject-id from the one being ' +
             'decided about. A credential attribute is never answered.';
    }
    if (!subject) {
      log.debug("Leaving XacmlSurface.pipWhy().");
      return 'The request names no ' + model.ATTRIBUTE.SUBJECT_ID +
             ', so there is no entry to read. That is an ordinary request ' +
             'rather than an error.';
    }
    if (!stored) {
      log.debug("Leaving XacmlSurface.pipWhy().");
      return 'No directory entry resolves from the subject "' + subject + '".';
    }
    // THE LAST TWO ARE THE ONES WORTH SEPARATING. An entry that does not hold
    // the attribute is a policy designating something nobody has set; an entry
    // that holds it in a form the declared datatype cannot read is a DATA
    // problem, and it is the one a caller would otherwise chase in the wrong
    // place — this service drops such a value with a warning in a log the
    // caller cannot see.
    const raw = pip.rawAttribute(stored.attributes, mapped);
    if (raw === undefined || raw === null) {
      log.debug("Leaving XacmlSurface.pipWhy().");
      return 'The entry for "' + subject + '" does not hold "' + mapped + '".';
    }
    const count = Array.isArray(raw) ? raw.length : 1;
    log.debug("Leaving XacmlSurface.pipWhy().");
    return 'The entry for "' + subject + '" holds ' + count +
           ' value(s) for "' + mapped + '", and none of them parses as ' +
           designator.dataType +
           '. Each was dropped with a warning rather than making the ' +
           'decision Indeterminate: one bad value among five must not take ' +
           'the other four with it.';
  }

  // ---------------------------------------------------------------------------
  // THE RESPONSE DOCUMENT.
  //
  // Grouped into ONE `<Attributes>` per category, in the order the designators
  // were asked in, because that is what a `<Request>` looks like and a caller
  // is invited to splice this straight into one. Several `<Attributes>` of the
  // same category IS legal — it is how the Multiple Decision Profile's scheme
  // 2.3 works — but a fragment that used it here would be a request fragment
  // shaped unlike any request, for no gain.
  // ---------------------------------------------------------------------------
  private writePipResponse(answers: PipAnswer[],
                           unresolved: PipUnresolved[]): string {
    const { log, xmlEscape, model } = this.deps;
    log.debug("Entering XacmlSurface.writePipResponse().");
    const byCategory = [];
    answers.forEach(function (answer) {
      let group = byCategory.filter(function (one) {
        return one.category === answer.category;
      })[0];
      if (!group) {
        group = { category: answer.category, attributes: [] };
        byCategory.push(group);
      }
      group.attributes.push(answer);
    });
    const parts = ['<?xml version="1.0" encoding="UTF-8"?>',
                   '<PIPResponse xmlns="' + PIP_NS + '">'];
    byCategory.forEach(function (group) {
      parts.push('  <Attributes xmlns="' + model.NS_XACML + '" Category="' +
                 xmlEscape(group.category) + '">');
      group.attributes.forEach(function (answer) {
        // `IncludeInResult="false"` explicitly rather than by omission. It is
        // what the resolver's values would have carried had they been resolved
        // in process, and a PEP splicing this into a request it then echoes
        // must not start reporting this service's directory contents back to
        // its own callers.
        parts.push('    <Attribute AttributeId="' +
                   xmlEscape(answer.attributeId) +
                   '" IncludeInResult="false">');
        answer.values.forEach(function (lexical) {
          parts.push('      <AttributeValue DataType="' +
                     xmlEscape(answer.dataType) + '">' + xmlEscape(lexical) +
                     '</AttributeValue>');
        });
        parts.push('    </Attribute>');
      });
      parts.push('  </Attributes>');
    });
    if (unresolved.length) {
      parts.push('  <Unresolved>');
      unresolved.forEach(function (one) {
        parts.push('    <Designator Category="' + xmlEscape(one.category) +
                   '" AttributeId="' + xmlEscape(one.attributeId) +
                   '" DataType="' + xmlEscape(one.dataType) +
                   '" MustBePresent="' +
                   (one.mustBePresent ? 'true' : 'false') +
                   '">');
        parts.push('      <Reason>' + xmlEscape(one.why) + '</Reason>');
        parts.push('    </Designator>');
      });
      parts.push('  </Unresolved>');
    }
    parts.push('</PIPResponse>');
    log.debug("Leaving XacmlSurface.writePipResponse().");
    return parts.join('\n') + '\n';
  }

  // A refusal, in XML, because a caller that POSTed XML and asked for nothing
  // else should not have to parse two content types to find out what went
  // wrong. It carries the same two members `fail()` does so that a reader
  // moving between this endpoint and the seven beside it meets one vocabulary.
  // error-code: none — the helper's definition, not a call to it.
  private pipFail(res: Res, status: number, code: string,
                  description: string): void {
    const { log, xmlEscape } = this.deps;
    log.debug("Entering XacmlSurface.pipFail().");
    res.status(status).type('application/xml').set('Cache-Control', 'no-store')
       .send('<?xml version="1.0" encoding="UTF-8"?>\n' +
             '<PIPError xmlns="' + PIP_NS + '" error="' + xmlEscape(code) +
             '">\n  <Description>' + xmlEscape(description) +
             '</Description>\n</PIPError>\n');
    log.debug("Leaving XacmlSurface.pipFail().");
  }

  // ---------------------------------------------------------------------------
  // THE SCALARS A CALLER CHOOSES, AND WHY THE XML READERS DO NOT COVER THEM.
  //
  // `xacml_xml.js` reads a `<Request>` and an `<AttributeDesignator>` and is
  // held to 454 of 455 OASIS conformance cases, so what a DESIGNATOR is is not
  // this file's to re-check — a schema over it would be a second, worse reading
  // of a specification this directory implements. What those readers do NOT do
  // is bound a string: `requiredAttribute()` returns whatever the attribute
  // holds, and a conformance suite has no opinion about an AttributeId a
  // megabyte long.
  //
  // **THREE OF THESE COME BACK OUT AGAIN**, which is what makes the bound
  // matter rather than being tidiness. An unresolved designator is echoed into
  // `<Unresolved>`, every one of them is named in the `xacml.pip.query` audit
  // row, and the subject goes into that row and into `locateEntry()`. So a
  // caller choosing the length chooses how much of somebody else's audit log
  // and this process's memory it spends.
  //
  // The caps are `validation.js`'s own: an AttributeId and a category are
  // IDENTIFIERs (they are URIs in practice, but a URI cap of 2048 on a name
  // this service only ever compares and echoes buys nothing), and a subject is
  // a NAME — the same cap `userFor()` and every other door in this service puts
  // on one.
  // ---------------------------------------------------------------------------
  private pipScalarProblem(what: string, value: unknown,
                           cap: number): string {
    const { log } = this.deps;
    log.debug("Entering XacmlSurface.pipScalarProblem().");
    const text = String(value === undefined || value === null ? '' : value);
    if (text.length > cap) {
      log.debug("Leaving XacmlSurface.pipScalarProblem().");
      return 'the ' + what + ' is ' + text.length + ' characters and the ' +
             'limit is ' + cap + '. It is echoed back in <Unresolved>, ' +
             'written into this service\'s audit log, and held in memory ' +
             'while the ' +
             'query is answered, so its length is not the caller\'s to choose.';
    }
    // CONTROL CHARACTERS, on the STRICT reading. These end up in an XML
    // attribute value in the reply and in a log line; a NUL or an escape
    // sequence in either is a caller writing something other than what it
    // appears to be writing. `xmlEscape()` handles `<`, `>`, `&` and quotes and
    // has nothing to say about C0.
    if (/[\u0000-\u001F\u007F]/.test(text)) {
      log.debug("Leaving XacmlSurface.pipScalarProblem().");
      return 'the ' + what + ' carries a control character. It is written ' +
             'into ' +
             'an XML attribute value and into a log line, and neither is a ' +
             'place for one.';
    }
    log.debug("Leaving XacmlSurface.pipScalarProblem().");
    return '';
  }

  // ---------------------------------------------------------------------------
  // THE NUDGE, FIRED WHEN THE REPOSITORY CHANGES.
  //
  // Installed as `xacml_store.ts`'s change observer, which is an inverted hook
  // for a mechanical reason that file states: the register requires the store
  // for the sync token, so a require in the obvious direction closes a cycle.
  //
  // **NOTHING WAITS ON THIS.** The promise is deliberately not returned and not
  // awaited: the console form that saved a policy has finished its work whether
  // or not four PEPs answered, and a save that blocked on somebody else's web
  // server would be exactly the mistake `saml/CLAUDE.md` records about not
  // dialling a service provider's metadata URL while issuing. What each PEP
  // answered is recorded on its own row and read on /admin/xacml/peps.
  //
  // ON AN ACTIVE-ACTIVE NODE THE NUDGE WAITS FOR THE COMMIT (2026-09-15, #46).
  //
  // The observer runs inside `xacml_store.write()`, so the nudge left while the
  // policy was in this node's memory and not yet in the store. The PEP answers
  // 204 and pulls at once — through the load balancer, on whatever node its
  // connection lands — and a node that is not this one serves from what has
  // COMMITTED: it answered the old sync token (304), and the PEP converged on
  // its next heartbeat or poll instead. The suite's `cluster` mode measured
  // 2018ms and 916ms for a nudge that takes tens of milliseconds on one node.
  //
  // So a clustered node dispatches it once `persistence.commitThrough()` says
  // the write has reached the store: after `setImmediate`, so the request that
  // made the change has usually answered and its barrier's commit is the flush
  // in flight this shares, rather than a second transaction started
  // mid-request. A commit that fails still nudges — the nudge is an
  // optimisation, and the PEP's pull then converges as it would have.
  // A dispatched pool's worker waits the same way (below). Everywhere else
  // (one process, the cluster off) the nudge goes at once.
  // ---------------------------------------------------------------------------
  private afterOperation(dispatch: () => void): void {
    const { log } = this.deps;
    log.debug("Entering XacmlSurface.afterOperation().");
    // AND NEVER FOR AN OPERATION THAT IS ROLLED BACK (#1590): the unit the
    // change was made in commits first, then the wait below.
    writeScope.afterCommit(() => {
      this.afterCommit(dispatch);
    });
    log.debug("Leaving XacmlSurface.afterOperation().");
  }

  private afterCommit(dispatch: () => void): void {
    const { log, errorCodes, loadBarrier, loadPersistence } = this.deps;
    log.debug("Entering XacmlSurface.afterCommit().");
    const barrier = loadBarrier();
    // A REQUEST WORKER WAITS TOO (2026-09-30). In the single-node mode the
    // PEP's pull is dispatched to whichever worker the front process picks,
    // and the nudge left from this worker before its write was committed —
    // before the request that made the change had even answered, so the
    // front process's read barrier held no ticket for it. The other worker
    // answered the old sync token and the PEP converged on its next
    // heartbeat (sts_xacml_remote_pep, 1959ms). After the commit the
    // barrier makes that worker catch up before it answers.
    if (!barrier.isActive() && !process.env.STS_REQUEST_WORKER) {
      log.debug("Leaving XacmlSurface.afterCommit(). One process, not " +
                "active-active; at once.");
      dispatch();
      return;
    }
    setImmediate(function () {
      const persistence = loadPersistence();
      Promise.resolve().then(function () {
        return persistence.commitThrough(persistence.writeGeneration());
      }).then(function (results) {
        const failed = (results || []).filter(function (one) {
          return one && one.error;
        });
        if (failed.length) {
          log.debug('xacml: the policy change did not commit before the ' +
                    'nudge (' + failed.map(function (one) {
                      return one.error;
                    }).join('; ') + '); nudging anyway.');
        }
      }, function (e) {
        log.debug("Caught in XacmlSurface.afterCommit(): " +
                  ((e && e.message) || e));
      }).then(dispatch).catch(function (error) {
        // What `changed()` in xacml_store.ts catches when the nudge goes at
        // once, caught here because a deferred dispatch has left that frame.
        log.warn(errorCodes.tag('STS-XACML-0060') +
                 'xacml: the repository change observer threw and the change ' +
                 'itself was fine: ' + ((error && error.message) || error));
      });
    });
    log.debug("Leaving XacmlSurface.afterCommit(). Deferred until the commit.");
  }

  /**
   * Tells every registered remote PEP with a notify URL that the repository
   * changed, once the change has committed.
   *
   * Does nothing when notification or remote PEPs are switched off. The
   * nudge is an optimisation; a PEP converges on its next poll without it.
   * @param what - a description of the change, for the log
   */
  nudgeRegisteredPeps(what: string): void {
    const self = this;
    const { log, pepHttp } = this.deps;
    log.debug('Entering XacmlSurface.nudgeRegisteredPeps(). what=' + what);
    if (!pepHttp.notifyAllowed() || !self.remotePepsEnabled()) {
      log.debug('Leaving XacmlSurface.nudgeRegisteredPeps(). Turned off.');
      return;
    }
    self.afterOperation(function () {
      self.dispatchNudge(what);
    });
    log.debug('Leaving XacmlSurface.nudgeRegisteredPeps().');
  }

  // -------------------------------------------------------------------------
  // AN EMBEDDED PEP IS TOLD OVER SHARED SIGNALS (#2028, part of #1206;
  // rcbj's D4): `pep-policies-changed`, on its application's own stream,
  // because an embedded PEP has no listener for the nudge.
  //
  // CALLED AFTER ANY CHANGE THAT CAN MOVE WHAT AN EMBEDDED PEP PULLS: the
  // policy repository's (the store's change observer, every door), the
  // AuthZEN catalogue's rows (`authzen_admin.ts`) and an application's
  // fine-grained enforcement (`fga_policies.ts`, which moves both the
  // catalogue's `fgaApplications` and which policy a local PEP is sent).
  // After the commit (`afterCommit()`, the nudge's reason). For each PEP
  // bound to an application in the ambient realm it works out the token of
  // the PEP's bound-application scope (`boundPull()`) and the catalogue's,
  // and sends the event when either MOVED, naming which:
  //
  //   * MOVED is against what the PEP was last sent or checked against
  //     (`pepTokens`, persisted so every worker and node reads one row,
  //     primed by the PEP's own scoped and catalogue pulls and by each
  //     check), and, with nothing known yet, against the scope token a
  //     local PEP's row says it holds. A PEP nothing is known of yet is
  //     told nothing about the catalogue: its next pull
  //     takes the catalogue anyway, and a burst on every restart would
  //     make the event mean nothing;
  //   * a `central` PEP holds no policy and is told too — the event clears
  //     its cached Permits (D4);
  //   * a change to another application's policy moves no token of this
  //     PEP's, so it sends nothing.
  //
  // A HINT: the worker or node that made the change decides, against the
  // shared row, and a PEP that misses the event converges on its fallback
  // poll. NOTHING HERE THROWS: a failure is logged under STS-XACML-0348.
  // -------------------------------------------------------------------------
  /**
   * Checks, after the change commits, whether what each embedded PEP pulls
   * moved, and sends `pep-policies-changed` for each one that did (#2028).
   *
   * @param what - a description of the change, for the log
   */
  notePepPolicies(what: string): void {
    const self = this;
    const { log } = this.deps;
    log.debug('Entering XacmlSurface.notePepPolicies(). what=' + what);
    if (!self.remotePepsEnabled()) {
      log.debug('Leaving XacmlSurface.notePepPolicies(). Remote PEPs off.');
      return;
    }
    self.afterOperation(function () {
      log.debug('Entering notePepPoliciesNow().');
      try {
        self.checkPepPolicies(what);
      } catch (e) {
        log.debug('Caught in notePepPoliciesNow(): ' +
                  ((e && e.message) || e));
        log.warn(errorCodes.tag('STS-XACML-0348') + 'xacml: after ' + what +
                 ', whether an embedded PEP\'s policies moved could not be ' +
                 'decided: ' + ((e && e.message) || e));
      }
      log.debug('Leaving notePepPoliciesNow().');
    });
    log.debug('Leaving XacmlSurface.notePepPolicies().');
  }

  /**
   * The check `notePepPolicies()` makes, synchronously, in the ambient
   * realm: which bound PEPs' scope or catalogue tokens moved, each sent its
   * event. Throws only what its caller catches.
   *
   * @param what - a description of the change, for the log
   * @returns the PEPs told, by name
   */
  checkPepPolicies(what: string): string[] {
    const { log } = this.deps;
    log.debug('Entering XacmlSurface.checkPepPolicies(). what=' + what);
    const bound = PepBinding.shared().all();
    // A PEP no longer bound keeps no row: the store holds the realm's bound
    // PEPs and nobody else, whatever was unbound or deleted since.
    const names = bound.map(function (one) {
      return one.name;
    });
    Array.from(pepTokens.keys()).forEach(function (name) {
      if (names.indexOf(String(name)) < 0) {
        pepTokens.delete(name);
      }
    });
    if (!bound.length) {
      log.debug('Leaving XacmlSurface.checkPepPolicies(). Nobody bound.');
      return [];
    }
    const catalogue = this.authzenCatalogue();
    const catalogueToken = catalogue.unreadable ? '' : catalogue.token;
    const scopes: Record<string, string> = {};
    const told: string[] = [];
    bound.forEach(function (one) {
      if (!Object.prototype.hasOwnProperty.call(scopes, one.application)) {
        scopes[one.application] = peps.boundPull(one.application).token;
      }
      const scopeToken = scopes[one.application];
      const known = pepTokens.get(one.name);
      const row = known && known.application === one.application ? null
        : peps.read(one.name);
      const policiesMoved = known && known.application === one.application
        ? known.policies !== scopeToken
        : !!row && row.kind === 'embedded' && row.mode === 'local' &&
          !!row.syncToken && row.syncToken !== scopeToken;
      const catalogueMoved = !!known && !!catalogueToken &&
        !!known.catalogue && known.catalogue !== catalogueToken;
      const next = { application: one.application, policies: scopeToken,
                     catalogue: catalogueToken ||
                       (known ? known.catalogue : '') };
      if (!known || known.application !== next.application ||
          known.policies !== next.policies ||
          known.catalogue !== next.catalogue) {
        pepTokens.set(one.name, next);
      }
      if (!policiesMoved && !catalogueMoved) {
        return;
      }
      const changed = (policiesMoved ? ['policies'] : [])
        .concat(catalogueMoved ? ['catalogue'] : []);
      told.push(one.name);
      serviceSignals.pepPoliciesChanged({
        application: one.application, pep: one.name, changed: changed,
        syncToken: policiesMoved ? scopeToken : catalogueToken });
    });
    log.debug('Leaving XacmlSurface.checkPepPolicies(). ' + told.length +
              ' told.');
    return told;
  }

  // What a bound PEP was just SENT, so a later check compares with it
  // (#2028): its scoped pull's token, or the catalogue's.
  private notePepPulled(name: string, kind: 'policies' | 'catalogue',
                        token: string, application?: string): void {
    const { log } = this.deps;
    log.debug('Entering XacmlSurface.notePepPulled(). ' + name + ' ' + kind);
    const bound = application || PepBinding.shared().of(name);
    if (!bound) {
      log.debug('Leaving XacmlSurface.notePepPulled(). Not bound.');
      return;
    }
    const known = pepTokens.get(name);
    if (known && known.application === bound && known[kind] === token) {
      // NOTHING MOVED: a PEP polling an unchanged scope writes no row.
      log.debug('Leaving XacmlSurface.notePepPulled(). Unchanged.');
      return;
    }
    const kept = known && known.application === bound ? known
      : { application: bound, policies: '', catalogue: '' };
    pepTokens.set(name, Object.assign({}, kept, { [kind]: token }));
    log.debug('Leaving XacmlSurface.notePepPulled().');
  }

  /**
   * Tells the named remote PEPs that their configuration changed, once the
   * change has committed (#1760, Remote PEP clusters): a cluster's write is
   * a change to every member's pulls at once, so every member is nudged,
   * where a PEP's own configuration is left to its poll. Filtered through
   * `notifiable()`, so a disabled PEP or one with no notify URL is not
   * dialled. Off with notification or remote PEPs.
   * @param names - the PEPs' names
   * @param what - a description of the change, for the log
   */
  nudgePeps(names: string[], what: string): void {
    const self = this;
    const { log, pepHttp } = this.deps;
    log.debug('Entering XacmlSurface.nudgePeps(). what=' + what);
    const wanted = (names || []).map(String);
    if (!wanted.length || !pepHttp.notifyAllowed() ||
        !self.remotePepsEnabled()) {
      log.debug('Leaving XacmlSurface.nudgePeps(). Nobody, or off.');
      return;
    }
    self.afterOperation(function () {
      self.dispatchNudge(what, wanted);
    });
    log.debug('Leaving XacmlSurface.nudgePeps(). ' + wanted.length);
  }

  private dispatchNudge(what: string, only?: string[]): void {
    const { log, errorCodes, peps, pepHttp } = this.deps;
    log.debug('Entering XacmlSurface.dispatchNudge(). what=' + what);
    const rows = peps.notifiable().filter(function (row: any) {
      return !only || only.indexOf(row.name) >= 0;
    });
    if (!rows.length) {
      log.debug('Leaving XacmlSurface.dispatchNudge(). Nobody to nudge.');
      return;
    }
    log.info('xacml: ' + what + '; nudging ' + rows.length +
             ' registered PEP(s) to pull. The nudge is an optimisation — ' +
             'every one of them would converge on its next poll without it.');
    pepHttp.nudgeAll(rows, '', peps.recordNotify).then(function (results) {
      const failed = results.filter(function (one) {
        return !one.ok;
      });
      if (failed.length) {
        log.warn('xacml: ' + failed.length + ' of ' + results.length +
                 ' nudge(s) were not delivered. Each is recorded on that ' +
                 'PEP\'s row at /admin/xacml/peps. No policy change is lost ' +
                 'by this: those PEPs converge on their next poll.');
      }
    }).catch(function (error) {
      // `nudgeAll()` resolves rather than rejects for every ordinary failure,
      // so reaching here means a defect in this file rather than an unreachable
      // PEP. Logged and swallowed regardless: a policy that was written stays
      // written.
      log.warn(errorCodes.tag('STS-XACML-0065') +
               'xacml: the nudge dispatcher threw, which is a bug here ' +
               'rather than a PEP being unreachable: ' + error.message);
    });
    log.debug('Leaving XacmlSurface.dispatchNudge(). Dispatched.');
  }

  // Installs `nudgeRegisteredPeps()` as the repository's change observer.
  /**
   * Installs `nudgeRegisteredPeps()` as the policy store's change observer.
   */
  installChangeObserver(): void {
    const { log, store } = this.deps;
    log.debug("Entering XacmlSurface.installChangeObserver().");
    // THE NUDGE, AND AN EMBEDDED PEP'S EVENT (#2028): a repository change
    // reaches both, each after the commit and each unable to throw into
    // the write that made it.
    store.setChangeObserver((what: string): void => {
      log.debug("Entering changeObserver().");
      this.nudgeRegisteredPeps(what);
      this.notePepPolicies(what);
      log.debug("Leaving changeObserver().");
    });
    log.debug("Leaving XacmlSurface.installChangeObserver().");
  }

  // ---------------------------------------------------------------------------
  // WHAT A REMOTE PEP IS SENT: the body of `GET /xacml/pep/policies`, as a
  // method so the filter is one piece of code a test can hold (#564) rather
  // than an expression inside a handler behind mutual TLS. The route's own
  // comment argues each exclusion.
  // ---------------------------------------------------------------------------
  /**
   * Returns what `GET /xacml/pep/policies` sends: every enabled policy
   * except this service's own five (by setting: access, issuance, risk
   * response and signal response; by name: agent authorization) and every
   * policy an application owns (`xacmlApplication`), and the names of those withheld.
   *
   * @returns `{ root, policies, withheld }`
   */
  pepPull(): { root: string | null; policies: any[]; withheld: string[] } {
    const { log, config, store } = this.deps;
    log.debug("Entering XacmlSurface.pepPull().");
    const root = store.root();
    // The four lists of this service's own policies — here, the bound pull
    // (`xacml_pep_registry.ts`), a route's choice
    // (`xacml_pep_route_policies.ts`) and AuthZEN's repository
    // (`fga_pep.ts`) — name the same four settings (#2662)
    // and the agent authorization policy (#3028).
    const internal = [config.value('xacml.accessPolicy') || 'access-control',
                      config.value('xacml.issuancePolicy') || 'role-issuance',
                      config.value('xacml.riskResponsePolicy') ||
                        'risk-response',
                      config.value('xacml.signalResponsePolicy') ||
                        'signal-response',
                      agentToolPolicy.POLICY_NAME,
                      transactionTokenPolicy.POLICY_NAME]
      .map(function (one) { return String(one).toLowerCase(); });
    const withheld = [];
    const policies = store.all().filter(function (row) {
      if (internal.indexOf(String(row.name).toLowerCase()) >= 0 ||
          store.owned(row)) {
        withheld.push(row.name);
        return false;
      }
      return row.enabled;
    }).map(function (row) {
      return { name: row.name, policyId: row.id, kind: row.kind,
               version: row.version, combiningAlgId: row.combiningAlgId,
               isRoot: !!(root && root.name === row.name),
               description: row.description, document: row.document,
               // #2352: absent only for a change another process is still
               // numbering (`XacmlStore.settleRevisions()`).
               revision: row.revision || undefined };
    });
    log.debug("Leaving XacmlSurface.pepPull(). " + policies.length +
              " sent, " + withheld.length + " withheld.");
    return { root: root ? root.name : null, policies: policies,
             withheld: withheld };
  }

  // ---------------------------------------------------------------------------
  // GET /xacml — what this surface is.
  // ---------------------------------------------------------------------------
  /**
   * Describes this surface for `GET /xacml`: whether it is on, the
   * specification, the PDP endpoint, the repository and what is not
   * supported.
   *
   * @param req - the request, for the base URL
   * @returns the description
   */
  description(req: Req): any {
    const self = this;
    const { log, baseUrlOf, config, store, pip, peps, pepHttp } = this.deps;
    log.debug("Entering XacmlSurface.description().");
    const root = store.root();
    const policies = store.all();
    log.debug("Leaving XacmlSurface.description().");
    return {
      enabled: self.enabled(),
      specification: 'OASIS XACML 3.0 (core), JSON Profile 1.1',
      pdpEndpoint: baseUrlOf(req) + '/xacml/pdp',
      repository: {
        container: 'ou=policies in the embedded directory',
        policies: policies.length,
        enabledPolicies: policies.filter(function (one) {
          return one.enabled;
        }).length,
        root: root ? root.name : null
      },
      // NO PEP'S BIAS IS REPORTED HERE (#596: the demonstration PEP and its
      // `xacml.pepBias` moved to the remote PEP). A remote PEP is a separate
      // process with its own configuration and reports the bias it is
      // actually running with on every heartbeat, which is what
      // /admin/xacml/peps shows.
      remotePeps: {
        enabled: self.remotePepsEnabled(),
        registerAt: baseUrlOf(req) + '/xacml/pep/register',
        policiesAt: baseUrlOf(req) + '/xacml/pep/policies',
        heartbeatAt: baseUrlOf(req) + '/xacml/pep/heartbeat',
        requiresCertificate:
          config.value('xacml.pepRequireCertificate') !== false,
        syncToken: peps.syncToken(),
        registered: peps.all().length,
        notify: pepHttp.notifyAllowed(),
        contract: 'THE PULL IS THE CONTRACT. A PEP polls the policies ' +
                  'endpoint on its own interval with ?since=<syncToken>; an ' +
                  'unchanged repository answers 304. The nudge this service ' +
                  'sends on a change is an optimisation over that interval ' +
                  'and never a replacement for it.'
      },
      pip: { source: 'the embedded directory, access-subject category only',
             attributePrefix: pip.ATTRIBUTE_PREFIX,
             available: pip.available() },
      conformance: '454 of the 455 mandatory OASIS conformance cases; see ' +
                   'xacml/conformance/ and xacml/CLAUDE.md.',
      // EVERY ROW SAYS WHAT IT REQUIRES, and the two answers are the point of
      // the column rather than decoration: the four endpoints proper require
      // XACML_USER and the four a remote enforcement point uses (the three
      // under /xacml/pep and POST /xacml/pip) require REMOTE_PEPS, so a reader
      // can see that being admitted to one surface is not being admitted to the
      // other. The role names are read from this file's own two constants
      // rather than spelt again, so a rename cannot leave this document
      // describing a gate that no longer exists.
      endpoints: [
        { method: 'GET', path: '/xacml', what: 'this document',
          requires: XACML_USER_ROLE },
        { method: 'POST', path: '/xacml/pdp',
          what: 'a decision — JSON Profile request in, response out',
          requires: XACML_USER_ROLE },
        { method: 'GET', path: '/xacml/policies',
          what: 'the repository as the PDP sees it, documents included',
          requires: XACML_USER_ROLE },
        { method: 'POST', path: '/xacml/pep/register',
          what: 'a remote PEP registers, over mutual TLS',
          requires: REMOTE_PEP_ROLE },
        { method: 'GET', path: '/xacml/pep/policies',
          what: 'the enabled policies for a remote PEP to LOAD and evaluate; ' +
                '?since=<syncToken> answers 304 when nothing changed',
          requires: REMOTE_PEP_ROLE },
        { method: 'POST', path: '/xacml/pep/heartbeat',
          what: 'what a remote PEP has enforced, and which repository it holds',
          requires: REMOTE_PEP_ROLE },
        { method: 'POST', path: '/xacml/pip',
          what: 'the Policy Information Point, in XACML\'s own XML: POST a ' +
                '<PIPRequest> carrying the <Request> you are deciding and ' +
                'one <AttributeDesignator> per attribute, get <Attributes> ' +
                'back in the shape a <Request> carries them. For a remote ' +
                'PEP, whose engine has no directory of its own',
          requires: REMOTE_PEP_ROLE }
      ],
      // WHAT A CALLER HAS TO PRESENT, said in the document a caller reads
      // rather than only in the refusal they get for not having it.
      access: {
        mechanism: 'a client certificate this service verifies against an ' +
                   'anchor in its own truststore (' + trustAnchorDoor() +
                   '), whose subject DN resolves to a directory entry',
        xacmlUserGroup: String(config.value('roles.xacmlUserGroup') || ''),
        remotePepGroup: String(config.value('roles.remotePepGroup') || ''),
        enforced: config.value('xacml.enforceAccess') !== false,
        note: 'The group is the GRANT and the certificate is only the ' +
              'IDENTITY: a valid certificate for a common name that is in ' +
              'neither group is fully authenticated and still refused. ' +
              'xacml.enforceAccess turns the whole layer off.'
      },
      notYetHere: [
        'AttributeSelector and the XPath functions — a policy using one is ' +
          'Indeterminate rather than silently empty'
      ]
    };
  }

  // Every route, in the order this file has always registered them — with
  // the change observer installed where it always was, between the PIP
  // and `GET /xacml`.
  /**
   * Registers the surface's routes on the shared app, in their fixed order,
   * and installs the repository change observer between the PIP and
   * `GET /xacml`.
   *
   * @param app - the express app
   */
  registerRoutes(app: RouteTable): void {
    const self = this;
    const { log, baseUrlOf, parseBody, validation, websecurity,
            config, audit, errorCodes, model, json, store, pip, datatypes,
            xml, validate, peps, pepHttp, monitor, accessGate } = this.deps;
    log.debug("Entering XacmlSurface.registerRoutes().");

    // -------------------------------------------------------------------------
    // POST /xacml/pdp — the decision endpoint.
    // -------------------------------------------------------------------------
    app.post('/xacml/pdp', function (req, res) {
      log.debug('Entering POST /xacml/pdp.');
      if (self.offCheck(res)) {
        log.debug('Leaving POST /xacml/pdp. Off.');
        return;
      }
      // WRITE AND NOT READ, which is the one action choice in this family that
      // is arguable. Nothing in the repository changes here — but a decision
      // request is a document this service PARSES and EVALUATES on its own
      // thread against every policy in the repository, which is work a caller
      // directs rather than a page a caller reads. Filing it as `read` would
      // put it in the same bucket as fetching the policy list, and an operator
      // writing "readers may look, nobody may drive the engine" would have no
      // way to say it.
      if (!self.xacmlAccess(req, res, accessGate.ACTION.WRITE,
                            'a decision request').allowed) {
        log.debug('Leaving POST /xacml/pdp. The access policy refused.');
        return;
      }
      // `app.js` parses every body as TEXT, which is what this endpoint wants
      // rather than a parsed object: the JSON Profile's integer/double
      // inference reads the raw source (see `xacml_json.js`, trap 1), and an
      // already-parsed body has thrown that away.
      const raw = typeof req.body === 'string' ? req.body
        : (Buffer.isBuffer(req.body) ? req.body.toString('utf8') : '');
      let request;
      try {
        request = json.parseRequest(raw);
      } catch (error) {
        log.debug("Caught in POST /xacml/pdp: " +
                  ((error && error.message) || error));
        // A MALFORMED REQUEST IS A 400, NOT AN INDETERMINATE, and the
        // distinction is the one a PEP most needs: an Indeterminate is an
        // answer ABOUT the request and a 400 says there was no request to
        // answer about. Collapsing them would have a PEP enforce its bias over
        // somebody's typo.
        log.debug('Leaving POST /xacml/pdp. The request would not parse.');
        errorCodes.mark(res, 'STS-XACML-0011');
        self.fail(res, 400, 'invalid_request', error.message);
        return;
      }
      const answer = self.decide(request);
      // A Permit, a Deny or a NotApplicable is the ANSWER and carries no code;
      // an Indeterminate this service reached through a fault does.
      if (errorCodes.codeOf(answer)) {
        errorCodes.mark(res, errorCodes.codeOf(answer));
      }
      // COUNTED AS A DECISION AND NOT AS AN ENFORCEMENT, which is the
      // distinction `/admin/xacml/monitor` is built around. Somebody else's PEP
      // asked; this service produced the decision and never saw what was done
      // with it, so the `pdp` row on that page carries the four decision counts
      // and an EMPTY allowed/refused cell rather than a zero. A zero there
      // would read as "it refused nothing", which is a claim about an
      // enforcement this service was not present for.
      monitor.record('pdp', { decision: answer.decision });
      audit.audit({
        action: 'xacml.decision',
        actor: pip.subjectOf(request) || '',
        protocol: 'XACML',
        detail: 'POST /xacml/pdp decided ' + answer.decision + '.'
      });
      res.status(HttpStatus.OK).type('application/json').set('Cache-Control',
        'no-store')
         .send(JSON.stringify(json.writeResponse(answer), null, 2));
      log.debug('Leaving POST /xacml/pdp. ' + answer.decision);
    });

    // -------------------------------------------------------------------------
    // GET /xacml/policies — the repository as the PDP sees it.
    //
    // The DOCUMENT is included, because this is a debugger and the policy is
    // the thing somebody is trying to understand. That is a deliberate
    // departure from how `/admin/ldap/*` treats the directory — those pages
    // hide `oauthClientSecret` — and the argument for it is that a policy is
    // not a credential: it is a rule, and a rule nobody can read is a rule
    // nobody can check. Anything secret that ends up inside a policy document
    // is in the wrong place, and hiding the document would conceal that rather
    // than fix it.
    // -------------------------------------------------------------------------
    app.get('/xacml/policies', function (req, res) {
      log.debug('Entering GET /xacml/policies.');
      if (self.offCheck(res)) {
        log.debug('Leaving GET /xacml/policies. Off.');
        return;
      }
      if (!self.xacmlAccess(req, res, accessGate.ACTION.READ,
                            'a policy listing').allowed) {
        log.debug('Leaving GET /xacml/policies. The access policy refused.');
        return;
      }
      self.afterRevisions(res, 'GET /xacml/policies', function () {
      const root = store.root();
      const rows = store.all().map(function (row) {
        const view: Record<string, unknown> = {
          name: row.name, policyId: row.id, kind: row.kind,
          version: row.version,
          // #2352: the server-assigned revision of its last change, null
          // until numbered.
          revision: row.revision,
          combiningAlgId: row.combiningAlgId,
          enabled: row.enabled,
          isRoot: !!(root && root.name === row.name),
          description: row.description,
          // #564: the application that owns it, and since when it has been
          // orphaned; null for an ordinary policy.
          application: row.application || null,
          orphanedAt: row.orphanedAt || null,
          document: row.document };
        // A policy that does not load is reported HERE rather than only when a
        // decision meets it, because the moment somebody is looking at the list
        // is the moment they can fix it.
        try {
          const parsed = store.parseDocument(row.document);
          view.problems = validate.problemsIn(parsed);
        } catch (error) {
          log.debug("Caught in GET /xacml/policies: " +
                    ((error && error.message) || error));
          view.problems = [error.message];
        }
        return view;
      });
      res.status(HttpStatus.OK).type('application/json').set('Cache-Control',
        'no-store')
         .send(JSON.stringify({
           root: root ? root.name : null,
           rootNote: root ? undefined
             : 'No policy is marked as the root, so every decision is ' +
               'NotApplicable. A PDP evaluates one document and reaches the ' +
               'rest through PolicyIdReference.',
           // #2352: the repository's revision.
           revision: store.revision(),
           policies: rows
         }, null, 2));
      log.debug('Leaving GET /xacml/policies. ' + rows.length +
                ' policy(ies).');
      });
    });

    // -------------------------------------------------------------------------
    // POST /xacml/pep/register
    // -------------------------------------------------------------------------
    app.post('/xacml/pep/register', function (req, res) {
      log.debug('Entering POST /xacml/pep/register.');
      if (self.remotePepOffCheck(res)) {
        log.debug('Leaving POST /xacml/pep/register. Off.');
        return;
      }
      // THE POLICY BEFORE THE CERTIFICATE REQUIREMENT, and the order is worth
      // stating: this asks whether the caller may be here at all, and the check
      // below asks whether this deployment accepts a PEP that proved nothing. A
      // caller refused by both should hear about the policy, because that is
      // the one an operator changes.
      const access = self.pepAccess(req, res, accessGate.ACTION.WRITE,
                                    'a remote PEP registration');
      if (!access.allowed) {
        log.debug('Leaving POST /xacml/pep/register. The access policy ' +
                  'refused.');
        return;
      }
      const body = parseBody(req);
      const identity = access.identity;
      const required = config.value('xacml.pepRequireCertificate') !== false;
      if (required && !identity.authenticated) {
        // THE REFUSAL NAMES THE CAUSE AND THE WAY OUT, and it distinguishes the
        // two ways to arrive here — because they need opposite fixes and a
        // single sentence covering both would send half the readers the wrong
        // way. A plain-HTTP listener cannot carry a certificate at all, however
        // good the client's; an https one can, and a client that sent none
        // simply did not.
        // A TLS socket has the method and a plain one does not: the question
        // asked of the socket is which of the two it is.
        const plain = !(req.socket &&
                        typeof (req.socket as import('tls').TLSSocket)
                          .getPeerCertificate === 'function');
        log.debug('Leaving POST /xacml/pep/register. No client certificate.');
        errorCodes.mark(res, plain ? 'STS-XACML-0017' : 'STS-XACML-0018');
        self.fail(res, 401, 'invalid_client', plain
          ? 'This registration arrived on a PLAIN HTTP connection, which ' +
            'cannot carry a client certificate at all — so there is nothing ' +
            'a better client could have sent. Either turn on global.https ' +
            '(STS_HTTPS) so the main listener asks for one, or turn off ' +
            'xacml.pepRequireCertificate, in which case the registration is ' +
            'accepted and marked UNAUTHENTICATED on its own row rather than ' +
            'being quietly indistinguishable from one that proved something. ' +
            'Note that registering is not what lets a PEP ENFORCE — an ' +
            'unregistered PEP that can pull still decides — but the PULL ' +
            'itself needs a verified certificate holding REMOTE_PEPS, so a ' +
            'plain-HTTP deployment needs xacml.enforceAccess off as well.'
          : 'A remote Policy Enforcement Point registers over mutual TLS and ' +
            'this connection carried no client certificate ' +
            '(xacml.pepRequireCertificate). The certificate does not have to ' +
            'chain to anything — what is proved is that the same key ' +
            'completed the handshake, which is RFC 8705 section 3\'s ' +
            'argument and it holds ' +
            // THIS CLAUSE CONTRADICTED ITSELF UNTIL IT WAS FIXED, and it is
            // worth knowing why rather than just that. It said "GET
            // /xacml/pep/policies requires no credential" and then, eleven
            // words later, "GET /xacml/pep/policies requires REMOTE_PEPS" — the
            // first half left over from before 2026-09-06 and the second added
            // on the day that stopped being true. A refusal is the one message
            // that has to be right, and this one is quoted VERBATIM into the
            // PEP container's own `registration.why`, so both halves were read
            // together by exactly the person trying to work out what to fix.
            'here unchanged. Note that registering is not what lets a PEP ' +
            'enforce: what a registration buys is a row on /admin/xacml/peps ' +
            'and an address for the change nudge. You will need a ' +
            'certificate for the PULL regardless, since GET ' +
            '/xacml/pep/policies requires the REMOTE_PEPS role.');
        return;
      }
      // THE NAME COMES FROM THE CERTIFICATE WHEN THERE IS ONE, and from the
      // body only when there is not. A PEP that could name itself while holding
      // a certificate could register as somebody else's PEP and take over their
      // row — which is the one thing in this whole family that would be a
      // security bug rather than a fidelity one.
      const name = identity.authenticated
        ? (identity.commonName || identity.dn)
        : String(body.name || '');
      // AN EMBEDDED PEP (#2026, part of #1206): its kind, application,
      // mode and protocol version, refused here before anything is
      // written — an embedded registration only for the application its
      // entry is bound to (`identityOf()` argues each refusal).
      const said = self.embeddedIdentity(res, body, null, name);
      if (!said) {
        log.debug('Leaving POST /xacml/pep/register. The identity.');
        return;
      }
      const result = peps.register({
        kind: said.kind,
        application: said.application,
        mode: said.mode,
        protocolVersion: said.protocolVersion,
        name: name,
        identity: identity.dn,
        certificateSubject: identity.subject,
        thumbprint: identity.thumbprint,
        authenticated: identity.authenticated,
        notifyUrl: String(body.notifyUrl || body.notify_url || ''),
        bias: String(body.bias || ''),
        resource: String(body.resource || ''),
        version: String(body.version || ''),
        // The PEP's hostname (#1760), which the realm's default listener
        // certificate names. Absent from an older PEP; validated by the
        // registry (STS-XACML-0261), so it is passed as it arrived.
        hostname: body.hostname,
        description: String(body.description || '')
      });
      if (!result.ok) {
        log.debug('Leaving POST /xacml/pep/register. Refused.');
        // THE REGISTRY'S STATUS (#1830), which names whose fault the refusal
        // is: every one was 400 until then, so a service with no directory
        // or a full ou=peps told the PEP its request was malformed. The
        // statuses are argued at `PepResult` in `xacml_pep_registry.ts`.
        const status = result.status || HttpStatus.BAD_REQUEST;
        errorCodes.mark(res, errorCodes.codeOf(result) || 'STS-XACML-0019');
        self.fail(res, status, status >= HttpStatus.INTERNAL_SERVER_ERROR ?
                  'server_error'
                                             : 'invalid_request', result.why);
        return;
      }
      audit.audit({
        action: 'xacml.pep.register',
        actor: identity.dn || result.name,
        protocol: 'XACML',
        detail: 'Remote PEP "' + result.name + '" ' +
                (result.created ? 'registered' : 're-registered') +
                (said.kind === 'embedded'
                  ? ' as embedded in "' + said.application + '" (' +
                    said.mode + ', protocol ' + said.protocolVersion + ')'
                  : '') +
                (identity.credential === 'token'
                  ? ' on a DPoP-bound access token.'
                  : identity.authenticated ? ' over mutual TLS.'
                                           : ' with no client certificate.')
      });
      const notifyProblem = pepHttp.urlProblem(String(body.notifyUrl ||
                                                      body.notify_url || ''));
      res.status(result.created ? HttpStatus.CREATED : HttpStatus.OK)
        .type('application/json')
         .set('Cache-Control', 'no-store')
         .send(JSON.stringify({
           registered: true,
           name: result.name,
           created: result.created,
           authenticated: identity.authenticated,
           // PRESENTED AND VERIFIED, ANSWERED SEPARATELY (2026-09-06). A PEP
           // that reads only `authenticated` learns that its certificate
           // arrived; this is the one that says the chain built to an anchor
           // this service holds, which is what everything downstream of the DN
           // rests on. Said back in the reply rather than left to be
           // discovered, for the same reason the notify verdict is: a PEP whose
           // certificate this service will never recognise should find out
           // while somebody is still looking at the deployment.
           verified: identity.verified,
           verifiedWhy: identity.why,
           identity: identity.dn,
           syncToken: peps.syncToken(),
           policiesUrl: baseUrlOf(req) + '/xacml/pep/policies',
           heartbeatUrl: baseUrlOf(req) + '/xacml/pep/heartbeat',
           // SAID BACK IMMEDIATELY, rather than being discovered the first time
           // a nudge is not delivered. A PEP whose notify URL this service will
           // never dial should find that out while somebody is still looking at
           // the deployment, and it costs nothing to answer because the check
           // is a string test rather than a request.
           notify: { url: String(body.notifyUrl || body.notify_url || '') ||
                          null,
                     usable: !notifyProblem,
                     why: notifyProblem || 'This URL will be nudged when the ' +
                                           'repository changes.' },
           note: 'THE PULL IS THE CONTRACT. Poll ' + baseUrlOf(req) +
                 '/xacml/pep/policies on your own interval and pass the ' +
                 'syncToken you hold as ?since= — an unchanged repository ' +
                 'answers 304. The nudge is an optimisation over that ' +
                 'interval and never a replacement for it, so a PEP that is ' +
                 'never nudged still converges.'
         }, null, 2));
      log.debug('Leaving POST /xacml/pep/register. ' + result.name);
    });

    // -------------------------------------------------------------------------
    // GET /xacml/pep/policies — WHAT A REMOTE PEP LOADS.
    //
    // The ENABLED policies and which one is the root, plus the sync token over
    // exactly those bytes. Three differences from `GET /xacml/policies`, and
    // each is because this answer is for a MACHINE that is about to evaluate it
    // rather than for a person reading:
    //
    //   * DISABLED POLICIES ARE NOT HERE. That page shows them because somebody
    //     wants to see what is in the repository; a PEP that loaded one would
    //     enforce a policy this service does not.
    //   * THE STATIC PROBLEMS ARE NOT HERE either — a document that does not
    //     typecheck cannot be written through the store in the first place, and
    //     a PEP has its own validator and will refuse it again.
    //   * IT CARRIES A SYNC TOKEN AND HONOURS `?since=` — and, since #1830,
    //     an `If-None-Match` matching its ETag (`unchanged()`) — which is
    //     what makes polling cheap enough to be the contract.
    //
    // **IT REQUIRES `REMOTE_PEPS`**, and the comment inside the handler carries
    // the argument: this header said "no credential is required" for one day
    // after that stopped being true, which is exactly the drift the endpoint
    // list on `GET /xacml` now makes machine-readable.
    // -------------------------------------------------------------------------
    app.get('/xacml/pep/policies', function (req, res) {
      log.debug('Entering GET /xacml/pep/policies.');
      if (self.remotePepOffCheck(res)) {
        log.debug('Leaving GET /xacml/pep/policies. Off.');
        return;
      }
      // **THIS ENDPOINT USED TO NEED NO CREDENTIAL AT ALL AND THE OLD ARGUMENT
      // FOR THAT IS STILL SOUND** — a policy is a rule, and a rule nobody can
      // read is a rule nobody can check. What changed is not the value of
      // publishing policy; it is that these documents are now the ones this
      // service ENFORCES ITS OWN ACCESS WITH, and handing an unauthenticated
      // caller the exact conditions under which it lets people in is a
      // different act from publishing a demonstration policy. The repository is
      // still readable at `GET /xacml/policies` (behind `XACML_USER`, since the
      // same day), which is where a person reads it; this endpoint is for a
      // machine that is about to enforce it.
      const access = self.pepAccess(req, res, accessGate.ACTION.READ,
                                    'a remote PEP policy pull');
      if (!access.allowed) {
        log.debug('Leaving GET /xacml/pep/policies. The access policy ' +
                  'refused.');
        return;
      }
      // THE REVISIONS FIRST (#2352): every change numbered before a PEP is
      // told a number, the 304 included — `afterRevisions()`.
      self.afterRevisions(res, 'GET /xacml/pep/policies', function () {
      // THE SCOPE (#2027): none, or `repository`, is the pull below as it
      // always was; `bound-application` is a local embedded PEP's, answered
      // by `scopedPull()`; anything else is refused.
      const scope = String(req.query.scope || '');
      if (scope === 'bound-application') {
        self.scopedPull(req, res, access.identity);
        log.debug('Leaving GET /xacml/pep/policies. Scoped.');
        return;
      }
      if (scope && scope !== 'repository') {
        log.debug('Leaving GET /xacml/pep/policies. An unknown scope.');
        errorCodes.mark(res, 'STS-XACML-0346');
        self.fail(res, 400, 'invalid_request', 'scope is repository (or ' +
                  'absent), every enabled policy but those withheld, or ' +
                  'bound-application, a local embedded PEP\'s own ' +
                  'application\'s policies.');
        return;
      }
      const token = peps.syncToken();
      // A PEP that reports the name it registered under gets its `lastSeen`
      // moved by a PULL as well as by a heartbeat, because a PEP that is
      // polling is plainly alive and a register that called it stale would be
      // reporting on its own heartbeat interval rather than on the PEP.
      //
      // **THE NAME IS THE CERTIFICATE'S WHEN THERE IS ONE (#1830)**, as on
      // every other door here (`pepNameOf()`): `?pep=` is read only when no
      // certificate was presented, which with the gate on cannot happen.
      // Until then it was read whatever the certificate said, so any caller
      // holding REMOTE_PEPS could keep ANOTHER PEP's row looking alive after
      // that PEP had gone — and the row on /admin/xacml/peps is what an
      // operator watches for a dead enforcement point. A PEP sends `?pep=`
      // with its own name, which is its certificate's, so a deployed one is
      // touched exactly as before; one that sends none is touched too, by
      // the certificate that proves which it is.
      const asName = self.pepNameOf(access.identity,
                                    String(req.query.pep || ''));
      if (asName && peps.read(asName)) {
        self.notePull(asName, 'repository');
      }
      if (self.unchanged(req, token)) {
        // 304 AND NOT 200 WITH A FLAG, because a PEP polling every few seconds
        // is the ordinary case and this is the answer it gets almost every
        // time. The token goes in an ETag as well so that an ordinary HTTP
        // cache — or a client library that already speaks conditional requests
        // — behaves correctly without knowing anything about XACML.
        res.status(HttpStatus.NOT_MODIFIED)
           .set('Cache-Control', 'no-store')
           .set('ETag', '"' + token + '"')
           .set(REVISION_HEADER, String(store.revision()))
           .end();
        log.debug('Leaving GET /xacml/pep/policies. Unchanged.');
        return;
      }
      const root = store.root();
      // =======================================================================
      // THIS SERVICE'S OWN POLICIES ARE NOT PUSHED (2026-09-06), AND THEY ARE
      // THE ONLY THINGS EVER WITHHELD FROM A PEP.
      //
      // Five documents in this repository are not about somebody else's
      // boundary at all — they are how THIS SERVICE decides its own questions:
      //
      //   * `xacml.accessPolicy` (`access-control`) decides who reaches the
      //     admin console, the management API, the User Portal, SCIM, the SPIRE
      //     Server API, the embedded debugger and the rest of `/xacml` — and,
      //     since 2026-09-06, these very endpoints;
      //   * `xacml.issuancePolicy` (`role-issuance`) decides whether this
      //     service issues a token, an assertion or a ticket at its nine
      //     issuance sites;
      //   * `xacml.riskResponsePolicy` (`risk-response`, #62) decides how
      //     this service reacts when a person's risk level changes
      //     (`xacml_risk_pep.ts`);
      //   * `xacml.signalResponsePolicy` (`signal-response`, #62) decides
      //     whether this service's own console or portal ends its sessions on
      //     a received CAEP or RISC event (`xacml_signal_pep.ts`);
      //   * `agent-authorization` (#3028) decides what an AI agent may do
      //     with a delegation, from registers only this service holds
      //     (`agent_tool_policy.ts`);
      //   * `transaction-token-issuance` (#3028) decides who is issued a
      //     Transaction Token (`transaction_token_policy.ts`).
      //
      // The two before it are built in and never seeded, so only a realm's
      // OVERRIDE is a repository entry — and until #2662 an override was
      // sent to every remote PEP, because this filter named only the first
      // two.
      //
      // **A REMOTE PEP MUST NOT ENFORCE ANY OF THEM, AND THE REASON IS NOT
      // SECRECY.** A PEP evaluates what it pulls against ITS OWN requests, and
      // those documents are written against attributes only this process
      // can supply — `urn:sts:xacml:attribute:required-role` off an application
      // entry, the resource owner off a portal session, a change of risk, a
      // received event. Enforced out there they
      // would answer NotApplicable to everything a remote PEP ever asks, and a
      // deny-biased PEP turns NotApplicable into a refusal: shipping them would
      // silently make every remote decision a Deny, which is the exact shape of
      // the defect `xacml-pep/CLAUDE.md` records having cost a run already.
      //
      // The second reason is the ordinary one and it is worth saying too: these
      // documents state the conditions under which this service lets people in,
      // and handing them to every registered enforcement point publishes that.
      // They remain readable at `GET /xacml/policies`, which is where a PERSON
      // reads the repository and where "a rule nobody can check is a rule
      // nobody can trust" still applies.
      //
      // FILTERED BY NAME AND NOT BY A FLAG ON THE ENTRY, because the four
      // names are SETTINGS: an operator who points `xacml.accessPolicy` at a
      // document of their own has made THAT one internal, and a stored flag
      // would still be on the old one. Reading the settings is reading the
      // same answer `xacml_access_pep.ts`, `xacml_role_pep.ts`,
      // `xacml_risk_pep.ts` and `xacml_signal_pep.ts` read.
      //
      // **AND EVERY POLICY AN APPLICATION OWNS (#564), BY ITS FLAG**, which
      // is the opposite choice for the opposite reason: ownership is not a
      // setting that can be pointed elsewhere, it is a fact the entry
      // carries (`xacmlApplication`), written with the policy. Such a policy
      // decides the authorization details of its application's types, which
      // only this service is asked about (rcbj's decision 4: fine-grained
      // authorization is decided here, at the AuthZEN endpoint); a remote PEP
      // that loaded it beside the root would hold a document it is never
      // asked to evaluate, and a PolicySet root there could reference it by
      // a PolicyId an application's administrator chose. Named, as the four
      // above are. An embedded FGA PDP in the remote PEP is future work and
      // would be a pull of its own, not this one.
      // =======================================================================
      const pulled = self.pepPull();
      const rows = pulled.policies;
      const withheld = pulled.withheld;
      const revision = store.revision();
      res.status(HttpStatus.OK).type('application/json').set('Cache-Control',
        'no-store')
         .set('ETag', '"' + token + '"')
         .set(REVISION_HEADER, String(revision))
         .send(JSON.stringify({
           syncToken: token,
           // #2352: the repository's revision as this set was read. A PEP
           // never installs a set whose revision is below the one it holds.
           revision: revision,
           root: root ? root.name : null,
           rootNote: root ? undefined
             : 'No policy is marked as the root, so a PEP loading this ' +
               'decides NotApplicable to everything — which its bias then ' +
               'turns into a refusal or an allowance. That is a real state ' +
               'and not an error, and it is reported rather than hidden.',
           policies: rows,
           // NAMED RATHER THAN SILENTLY ABSENT. A PEP whose policy count
           // disagrees with the console's is exactly what that column exists to
           // show, and a reader comparing the two needs to know the difference
           // is deliberate. The names are all that is published — never the
           // documents.
           withheld: withheld,
           note: 'Every ENABLED policy EXCEPT this service\'s own. A ' +
                 'disabled policy is left out rather than sent with a flag, ' +
                 'because a PEP that loaded one would enforce a policy this ' +
                 'service does not — and the access-control, ' +
                 'role-issuance, risk-response and signal-response ' +
                 'documents (by their settings) are left out because they ' +
                 'decide THIS service\'s questions against attributes only ' +
                 'this process can supply. Enforced elsewhere they would ' +
                 'answer ' +
                 'NotApplicable to everything, which a deny-biased PEP turns ' +
                 'into a refusal of everything. They are readable at GET ' +
                 '/xacml/policies. So is every policy an application owns ' +
                 '(xacmlApplication): it decides that application\'s ' +
                 'authorization details, which only this service is asked ' +
                 'about.' +
                 (withheld.length
                   ? ' Withheld here: ' + withheld.join(', ') + '.'
                   : '')
         }, null, 2));
      log.debug('Leaving GET /xacml/pep/policies. ' + rows.length +
                ' policy(ies).');
      });
    });

    // -------------------------------------------------------------------------
    // GET /xacml/pep/authzen-catalogue — THE AUTHZEN CATALOGUE, FOR A REMOTE
    // PEP'S EDGE PDP (#1179).
    //
    // ADDITIVE: `/xacml/pep/policies` above is unchanged and so is every
    // other endpoint here (rcbj on #1179). The same gate as the pull —
    // `pepAccess()`, `REMOTE_PEPS` on resource `xacml-pep-api` — because it
    // is the pull's other half: what the pulled policies are asked in terms
    // of. The same `?since=` and ETag, over a token of its own
    // (`authzenCatalogue()` argues both).
    // -------------------------------------------------------------------------
    app.get('/xacml/pep/authzen-catalogue', function (req, res) {
      log.debug('Entering GET /xacml/pep/authzen-catalogue.');
      if (self.remotePepOffCheck(res)) {
        log.debug('Leaving GET /xacml/pep/authzen-catalogue. Off.');
        return;
      }
      const access = self.pepAccess(req, res, accessGate.ACTION.READ,
                                    'a remote PEP AuthZEN catalogue pull');
      if (!access.allowed) {
        log.debug('Leaving GET /xacml/pep/authzen-catalogue. The access ' +
                  'policy refused.');
        return;
      }
      const catalogue = self.authzenCatalogue();
      // WHAT A BOUND PEP HOLDS NOW (#2028), so a later change is told.
      if (!catalogue.unreadable) {
        const puller = self.pepNameOf(access.identity,
                                      String(req.query.pep || ''));
        if (puller) {
          self.notePepPulled(puller, 'catalogue', catalogue.token);
        }
      }
      if (!catalogue.body) {
        // NOT SENT RATHER THAN SENT WITHOUT THE FGA LIST (#564, P7): a
        // catalogue naming no enforcing application would have the edge
        // decide those from the root. A 500 keeps the edge on what it holds.
        errorCodes.mark(res, 'STS-FGA-0108');
        res.status(HttpStatus.INTERNAL_SERVER_ERROR).type('application/json')
           .set('Cache-Control', 'no-store')
           .send(JSON.stringify({
             error: 'server_error',
             error_description: 'Which applications enforce fine-grained ' +
               'authorization could not be read, so the AuthZEN catalogue ' +
               'is not sent; keep the one held.'
           }, null, 2));
        log.debug('Leaving GET /xacml/pep/authzen-catalogue. The FGA ' +
                  'applications could not be read.');
        return;
      }
      if (self.unchanged(req, catalogue.token)) {
        res.status(HttpStatus.NOT_MODIFIED)
           .set('Cache-Control', 'no-store')
           .set('ETag', '"' + catalogue.token + '"')
           .end();
        log.debug('Leaving GET /xacml/pep/authzen-catalogue. Unchanged.');
        return;
      }
      res.status(HttpStatus.OK).type('application/json').set('Cache-Control',
        'no-store')
         .set('ETag', '"' + catalogue.token + '"')
         .send(JSON.stringify(catalogue.body, null, 2));
      log.debug('Leaving GET /xacml/pep/authzen-catalogue. ' +
                catalogue.body.rows.length + ' row(s).');
    });

    // -------------------------------------------------------------------------
    // GET /xacml/pep/authzen-callers — WHO MAY ASK A REMOTE PEP'S EDGE PDP
    // (#1189).
    //
    // ADDITIVE, as the catalogue was: `/xacml/pep/policies` and
    // `/xacml/pep/authzen-catalogue` are unchanged. The same gate —
    // `pepAccess()`, REMOTE_PEPS on resource `xacml-pep-api` — the same
    // `?since=` and ETag over a token of its own, and `no-store`
    // (`authzenCallers()` argues what is sent and when the token moves).
    // -------------------------------------------------------------------------
    app.get('/xacml/pep/authzen-callers', function (req, res) {
      log.debug('Entering GET /xacml/pep/authzen-callers.');
      if (self.remotePepOffCheck(res)) {
        log.debug('Leaving GET /xacml/pep/authzen-callers. Off.');
        return;
      }
      const access = self.pepAccess(req, res, accessGate.ACTION.READ,
                                    'a remote PEP AuthZEN caller pull');
      if (!access.allowed) {
        log.debug('Leaving GET /xacml/pep/authzen-callers. The access ' +
                  'policy refused.');
        return;
      }
      const callers = self.authzenCallers();
      if (self.unchanged(req, callers.token)) {
        res.status(HttpStatus.NOT_MODIFIED)
           .set('Cache-Control', 'no-store')
           .set('ETag', '"' + callers.token + '"')
           .end();
        log.debug('Leaving GET /xacml/pep/authzen-callers. Unchanged.');
        return;
      }
      res.status(HttpStatus.OK).type('application/json').set('Cache-Control',
        'no-store')
         .set('ETag', '"' + callers.token + '"')
         .send(JSON.stringify(callers.body, null, 2));
      log.debug('Leaving GET /xacml/pep/authzen-callers. ' +
                callers.body.callers.length + ' caller(s).');
    });

    // -------------------------------------------------------------------------
    // GET /xacml/pep/proxy — THE REVERSE PROXY'S CONFIGURATION (#1760).
    //
    // ADDITIVE, as the two AuthZEN pulls were: the same gate (`pepAccess()`,
    // REMOTE_PEPS on `xacml-pep-api`), its own sync token with an ETag and
    // `?since=` 304, `no-store`, and NO NUDGE — the proxy converges on its
    // poll. The PEP is found by the name its certificate gives it, the
    // registration's own rule; `xacml_pep_proxy.ts` builds the body.
    // -------------------------------------------------------------------------
    app.get('/xacml/pep/proxy', function (req, res) {
      log.debug('Entering GET /xacml/pep/proxy.');
      if (self.remotePepOffCheck(res)) {
        log.debug('Leaving GET /xacml/pep/proxy. Off.');
        return;
      }
      const access = self.pepAccess(req, res, accessGate.ACTION.READ,
                                    'a remote PEP proxy configuration pull');
      if (!access.allowed) {
        log.debug('Leaving GET /xacml/pep/proxy. The access policy refused.');
        return;
      }
      const name = self.pepNameOf(access.identity,
                                  String(req.query.name || ''));
      const row = name ? pepClusters.effectiveRow(peps.read(name)) : null;
      const pulled = self.deps.pepProxy.pull(baseUrlOf(req), row, name);
      if (self.unchanged(req, pulled.token)) {
        res.status(HttpStatus.NOT_MODIFIED)
           .set('Cache-Control', 'no-store')
           .set('ETag', '"' + pulled.token + '"')
           .end();
        log.debug('Leaving GET /xacml/pep/proxy. Unchanged.');
        return;
      }
      res.status(HttpStatus.OK).type('application/json').set('Cache-Control',
        'no-store')
         .set('ETag', '"' + pulled.token + '"')
         .send(JSON.stringify(pulled.body, null, 2));
      log.debug('Leaving GET /xacml/pep/proxy. configured=' +
                pulled.body.configured);
    });

    // -------------------------------------------------------------------------
    // GET /xacml/pep/settings — A REMOTE PEP'S MANAGED SETTINGS (#1760).
    //
    // What an administrator set on the PEP's console page, for the PEP to
    // apply over its environment: the proxy pull's shape exactly — the same
    // gate, its own sync token with an ETag and `?since=` 304, `no-store`,
    // no nudge (the PEP converges on its poll), the PEP named by its
    // certificate. ADDITIVE: an older PEP never asks, and a newer PEP's 404
    // from an older service is its environment in force.
    // -------------------------------------------------------------------------
    app.get('/xacml/pep/settings', function (req, res) {
      log.debug('Entering GET /xacml/pep/settings.');
      if (self.remotePepOffCheck(res)) {
        log.debug('Leaving GET /xacml/pep/settings. Off.');
        return;
      }
      const access = self.pepAccess(req, res, accessGate.ACTION.READ,
                                    'a remote PEP settings pull');
      if (!access.allowed) {
        log.debug('Leaving GET /xacml/pep/settings. The access policy ' +
                  'refused.');
        return;
      }
      const name = self.pepNameOf(access.identity,
                                  String(req.query.name || ''));
      const row = name ? pepClusters.effectiveRow(peps.read(name)) : null;
      const pulled = self.deps.pepSettings.pull(row, name);
      if (self.unchanged(req, pulled.token)) {
        res.status(HttpStatus.NOT_MODIFIED)
           .set('Cache-Control', 'no-store')
           .set('ETag', '"' + pulled.token + '"')
           .end();
        log.debug('Leaving GET /xacml/pep/settings. Unchanged.');
        return;
      }
      res.status(HttpStatus.OK).type('application/json').set('Cache-Control',
        'no-store')
         .set('ETag', '"' + pulled.token + '"')
         .send(JSON.stringify(pulled.body, null, 2));
      log.debug('Leaving GET /xacml/pep/settings. configured=' +
                pulled.body.configured);
    });

    // -------------------------------------------------------------------------
    // POST /xacml/pep/listener-certificate — A DEFINED HTTPS LISTENER'S
    // CERTIFICATE (#1760).
    //
    // The PEP generated the key; it sends `{ listener, csr }` and is answered
    // the certificate and its chain, `no-store`, and NO KEY, because there is
    // none here to send. `pepAccess()` WRITE, the heartbeat's gate, since
    // this one makes the certificate authority sign; the PEP is named by its
    // certificate, so it can ask only for a listener defined for ITSELF.
    // `xacml_pep_tls.ts` decides the names and whether a held certificate
    // still answers, and audits what it issues.
    // -------------------------------------------------------------------------
    app.post('/xacml/pep/listener-certificate', function (req, res) {
      log.debug('Entering POST /xacml/pep/listener-certificate.');
      if (self.remotePepOffCheck(res)) {
        log.debug('Leaving POST /xacml/pep/listener-certificate. Off.');
        return;
      }
      const access = self.pepAccess(req, res, accessGate.ACTION.WRITE,
                                    'a remote PEP listener certificate');
      if (!access.allowed) {
        log.debug('Leaving POST /xacml/pep/listener-certificate. The ' +
                  'access policy refused.');
        return;
      }
      const body = parseBody(req);
      const name = self.pepNameOf(access.identity, String(body.name || ''));
      Promise.resolve(self.deps.pepTls.issueForListener(name, body))
        .then(function (result: any) {
          if (!result.ok) {
            errorCodes.mark(res, errorCodes.codeOf(result) ||
                                 'STS-XACML-0253');
            self.fail(res, result.status || 400,
                      result.status === HttpStatus.INTERNAL_SERVER_ERROR ?
                        'server_error'
                                            : 'invalid_request',
                      result.why);
            log.debug('Leaving POST /xacml/pep/listener-certificate. ' +
                      'Refused.');
            return;
          }
          // WITHOUT `ok` (#1830): it is `issueForListener()`'s own flag,
          // and the status already says it; it reached the PEP as an
          // undocumented member until the model named it. The PEP reads
          // only `fullChainPem`.
          const answer = Object.assign({}, result);
          delete answer.ok;
          res.status(HttpStatus.OK).type('application/json')
             .set('Cache-Control', 'no-store')
             .send(JSON.stringify(answer, null, 2));
          log.debug('Leaving POST /xacml/pep/listener-certificate. ' +
                    result.serialHex);
        }, function (e: any) {
          log.error(errorCodes.tag('STS-XACML-0255') + 'xacml: a listener ' +
                    'certificate could not be issued: ' +
                    ((e && e.stack) || e));
          errorCodes.mark(res, 'STS-XACML-0255');
          self.fail(res, 500, 'server_error',
                    'The certificate could not be issued.');
          log.debug('Leaving POST /xacml/pep/listener-certificate. Threw.');
        });
    });

    // -------------------------------------------------------------------------
    // THE FOUR VALIDATION DOORS (#1760, D4): what the proxy cannot establish
    // itself, asked back over the PEP's mutual TLS. Each is `pepAccess()`'s
    // READ, rate limited per PEP BEFORE the access check (`/xacml/pip`'s
    // ordering and its ceiling, `xacml.pipMaxPerWindow`, because a busy
    // proxy asks per request), `no-store`, audited as `xacml.pep.validate`
    // naming the PEP, the mechanism and the outcome — never the credential.
    // -------------------------------------------------------------------------
    app.post('/xacml/pep/introspect', function (req, res) {
      log.debug('Entering POST /xacml/pep/introspect.');
      self.validationDoor(req, res, 'introspect', function (body) {
        return self.deps.pepProxy.introspect(body);
      });
      log.debug('Leaving POST /xacml/pep/introspect.');
    });

    app.post('/xacml/pep/basic', function (req, res) {
      log.debug('Entering POST /xacml/pep/basic.');
      self.validationDoor(req, res, 'basic', function (body, pep) {
        return self.deps.pepProxy.basic(req, body, pep);
      });
      log.debug('Leaving POST /xacml/pep/basic.');
    });

    app.post('/xacml/pep/saml', function (req, res) {
      log.debug('Entering POST /xacml/pep/saml.');
      self.validationDoor(req, res, 'saml', function (body) {
        return self.deps.pepProxy.saml(body, baseUrlOf(req));
      });
      log.debug('Leaving POST /xacml/pep/saml.');
    });

    app.post('/xacml/pep/session', function (req, res) {
      log.debug('Entering POST /xacml/pep/session.');
      self.validationDoor(req, res, 'session', function (body) {
        return self.deps.pepProxy.session(body);
      });
      log.debug('Leaving POST /xacml/pep/session.');
    });

    // -------------------------------------------------------------------------
    // POST /xacml/pep/identity (#1760, D11): what a route forwards to its
    // application about the caller the proxy established — claims for its
    // headers, an access token, or a signed SAML Response. The fifth door,
    // through the same `validationDoor()`; the evidence is validated again
    // here, and the route must be one of this PEP's own.
    // -------------------------------------------------------------------------
    app.post('/xacml/pep/identity', function (req, res) {
      log.debug('Entering POST /xacml/pep/identity.');
      self.validationDoor(req, res, 'identity', function (body, pep) {
        return self.deps.pepProxy.identity(body, pep,
          pep ? pepClusters.effectiveRow(peps.read(pep)) : null,
          baseUrlOf(req));
      });
      log.debug('Leaving POST /xacml/pep/identity.');
    });

    // -------------------------------------------------------------------------
    // POST /xacml/pep/heartbeat — WHAT A REMOTE PEP REPORTS.
    //
    // Its counters, and the sync token it is holding. The second is what makes
    // "current" a comparison this service can perform rather than a claim the
    // PEP makes about itself, and the first is the only way the enforcement a
    // remote PEP does is visible here at all — those decisions happened in
    // another process and this service did not see one of them, which is the
    // entire point of a remote PEP.
    //
    // IT DOES NOT CREATE A ROW. A heartbeat from something that never
    // registered is refused naming the registration endpoint, because a row
    // created here would carry no certificate, no notify URL and no
    // registration date.
    // -------------------------------------------------------------------------
    app.post('/xacml/pep/heartbeat', function (req, res) {
      log.debug('Entering POST /xacml/pep/heartbeat.');
      if (self.remotePepOffCheck(res)) {
        log.debug('Leaving POST /xacml/pep/heartbeat. Off.');
        return;
      }
      const access = self.pepAccess(req, res, accessGate.ACTION.WRITE,
                                    'a remote PEP heartbeat');
      if (!access.allowed) {
        log.debug('Leaving POST /xacml/pep/heartbeat. The access policy ' +
                  'refused.');
        return;
      }
      const body = parseBody(req);
      const identity = access.identity;
      // A CERTIFICATE, WHERE THERE IS ONE, OVERRIDES THE NAME IN THE BODY —
      // the same rule the registration follows and for the same reason: a PEP
      // holding a certificate must not be able to file its counters against
      // somebody else's row.
      const name = peps.nameFrom(identity.authenticated
        ? (identity.commonName || identity.dn)
        : String(body.name || ''));
      if (!name) {
        log.debug('Leaving POST /xacml/pep/heartbeat. Nameless.');
        errorCodes.mark(res, 'STS-XACML-0020');
        self.fail(res, 400, 'invalid_request',
                  'A heartbeat says which PEP it is from — by the client ' +
                  'certificate it arrives with, or by `name` when it carries ' +
                  'none.');
        return;
      }
      // AN EMBEDDED PEP'S IDENTITY (#2026), asked again on every heartbeat
      // with the row's values for what it leaves out, so a binding an
      // administrator removed or moved refuses the next one.
      const said = self.embeddedIdentity(res, body, peps.read(name), name);
      if (!said) {
        log.debug('Leaving POST /xacml/pep/heartbeat. The identity.');
        return;
      }
      const result = peps.heartbeat(name, {
        kind: said.kind,
        application: said.application,
        mode: said.mode,
        protocolVersion: said.protocolVersion,
        policyEvents: said.policyEvents,
        syncToken: body.syncToken === undefined ? undefined : body.syncToken,
        policyCount: body.policyCount,
        // The repository revision the PEP holds (#2352). Absent from an
        // older PEP, which keeps the row's and is current by token alone.
        policyRevision: body.policyRevision,
        decisions: body.decisions,
        allowed: body.allowed,
        refused: body.refused,
        undischargeable: body.undischargeable,
        bias: body.bias,
        resource: body.resource,
        version: body.version,
        // The PEP's hostname (#1760): absent keeps the registered one.
        hostname: body.hostname,
        notifyUrl: body.notifyUrl === undefined ? body.notify_url
                                                : body.notifyUrl,
        // The reverse proxy's CAEP/RISC stream health (#1760). Absent from
        // an older PEP, which keeps the row's "not reported"; the registry
        // keeps only its counts and ages, whatever arrives.
        signals: body.signals,
        // Every managed setting in force at the PEP and where it came from
        // (#1760). Absent from an older PEP; held to its members.
        settings: body.settings,
        // Every listener the PEP has and what it is doing (#1760). Absent
        // from an older PEP, whose page says it does not report them.
        listeners: body.listeners
      });
      if (!result.ok) {
        log.debug('Leaving POST /xacml/pep/heartbeat. Refused.');
        // THE REGISTRY'S STATUS (#1830): 404 for a PEP that never
        // registered, 400 for a bad `hostname` (#1760), 503 with no
        // directory and 507 when the directory refused the write — the
        // last two were 404 until then, telling a PEP it was not registered
        // when the fault was this service's. Argued at `PepResult`.
        const status = result.status || HttpStatus.NOT_FOUND;
        errorCodes.mark(res, errorCodes.codeOf(result) || 'STS-XACML-0021');
        self.fail(res, status, status >= HttpStatus.INTERNAL_SERVER_ERROR ?
                  'server_error'
                                             : 'invalid_request', result.why);
        return;
      }
      const row = peps.read(name);
      res.status(HttpStatus.OK).type('application/json').set('Cache-Control',
        'no-store')
         .send(JSON.stringify({
           acknowledged: true,
           name: name,
           syncToken: result.current,
           // #2352: the repository's revision, which a PEP that reports
           // `policyRevision` must hold to be current.
           revision: store.revision(),
           // TOLD RATHER THAN LEFT TO BE COMPARED. A PEP that has to diff two
           // strings to find out it is behind is a PEP that will get it wrong
           // once; this service has both values in front of it here.
           current: !!row && row.current,
           action: row && row.current ? 'nothing — your copy is the current one'
             : 'pull GET /xacml/pep/policies; your copy is not the current one'
         }, null, 2));
      log.debug('Leaving POST /xacml/pep/heartbeat. ' + name);
    });

    // ASYNCHRONOUS SINCE 2026-09-14 (#46): the rate limit below counts in the
    // cluster's shared window, which is a round trip. Everything else is as it
    // was.
    app.post('/xacml/pip', async function (req, res) {
      log.debug('Entering POST /xacml/pip.');
      // ---------------------------------------------------------------------
      // `remotePepOffCheck()` AND NOT `offCheck()`, WHICH IS A DECISION AND WAS
      // MADE THE OTHER WAY FIRST.
      //
      // This endpoint is NAMED for the component it is — the PIP, the way
      // `/xacml/pdp` is named for the PDP — and the first draft therefore put
      // it behind `xacml.enabled` alone, on the reasoning that a PIP is not
      // part of the registration feature.
      //
      // **THE OFF-SWITCH FOLLOWS THE CALLER RATHER THAN THE NAME.** An operator
      // who sets `xacml.remotePeps` false has said they want no enforcement
      // point outside this process; leaving an endpoint that hands a named
      // person's directory attributes to anything holding `REMOTE_PEPS` still
      // answering would be that switch not doing what its own description says.
      // The only caller this exists for is a remote PEP, and a remote PEP with
      // no way to pull policy has nothing to resolve designators FOR.
      //
      // So the role does not follow the path here and neither does the switch,
      // and both point the same way — which is why this is one decision rather
      // than two exceptions.
      // ---------------------------------------------------------------------
      // IN XML (#1830): the 501 is a `<PIPError>`, as the 400 and 429 below
      // are, so a caller parses one content type whatever went wrong. It
      // was JSON until then — the shared check's.
      if (self.remotePepOffCheck(res, true)) {
        log.debug('Leaving POST /xacml/pip. Off.');
        return;
      }
      // ---------------------------------------------------------------------
      // WHICH CELL ANSWERS (#98 D10), BEFORE THE IDENTITY, THE RATE LIMIT
      // AND THE ACCESS CHECK. What comes back is a person's directory
      // attributes, and a person's entry exists only in the cell they are
      // homed in — so a query about somebody homed elsewhere is sent there
      // WHOLE, and that cell counts it, checks the PEP's certificate (the
      // channel carries it, `cell_channel.ts`) and audits the read. Read
      // leniently here: a query that does not parse is refused where it is
      // served, in its own words. Single-cell mode does not ask.
      // ---------------------------------------------------------------------
      if (cells.isMulti() && !req.stsCellRelay) {
        const key = self.pipSubjectKey(req);
        if (key) {
          let relayed = false;
          try {
            relayed = await cellPlacement.relayToHome(req, res,
              realms.currentId(), key.kind, key.value, 'xacml-pip');
          } catch (e) {
            // A lookup that failed is served here, as an unknown subject is.
            log.debug('Caught in POST /xacml/pip: ' +
                      ((e && e.message) || e));
            relayed = false;
          }
          if (relayed) {
            log.debug('Leaving POST /xacml/pip. Relayed to the home cell.');
            return;
          }
        }
      }
      // ---------------------------------------------------------------------
      // THE IDENTITY IS READ ONCE, HERE, BEFORE ANYTHING ELSE.
      //
      // The rate limiter below needs to know WHO is asking and the access check
      // needs to know whether they may — two questions about one certificate,
      // and reading it twice would be two places that could come to disagree
      // about the answer. `pepAccess()` takes it as an argument for exactly
      // this door.
      // ---------------------------------------------------------------------
      const identity = self.pepIdentity(req);

      // ---------------------------------------------------------------------
      // THE RATE LIMIT, AND IT IS BEFORE THE ACCESS CHECK ON PURPOSE.
      //
      // Put after it, an unadmitted caller could ask this service to build a
      // certificate chain, resolve a DN and evaluate an access policy as fast
      // as it could send — refused every time and never counted. Put here, the
      // ADDRESS bucket bounds that, and the IDENTITY bucket bounds the case
      // that actually costs something: a caller this service ADMITTED reading
      // directory attributes in a loop.
      //
      // **IT NAMES ITS OWN CEILING AND THAT IS THE WHOLE POINT.**
      // `security.rateLimitPerIdentity` is FIVE, because it guards a sign-in. A
      // PIP query is one per access decision, so a busy enforcement point makes
      // several a second and every one is legitimate — sharing the sign-in
      // number would have switched this endpoint off for its only caller, and
      // it would have done it SILENTLY, because `xacml-pep/pip.js` treats a
      // refused query as an empty bag and goes on deciding.
      // `xacml.pipMaxPerWindow` is that number and `websecurity.js` argues the
      // argument that carries it.
      //
      // The identity is the VERIFIED DN or nothing, for `pepAccess()`'s reason:
      // an unverified certificate's DN is a name the caller chose for itself,
      // and a limiter keyed on one would let an attacker mint a fresh bucket
      // per request by changing a string.
      // ---------------------------------------------------------------------
      const within = await websecurity.attemptShared('xacml-pip', req,
        identity.verified ? identity.dn : '',
        config.value('xacml.pipMaxPerWindow'));
      if (!within.ok) {
        log.debug('Leaving POST /xacml/pip. Rate limited.');
        res.set('Retry-After', String(within.retryAfterS));
        errorCodes.mark(res, 'STS-XACML-0022');
        self.pipFail(res, 429, 'too_many_requests',
          'Too many PIP queries. ' + within.detail + ' The limit is ' +
          within.limit + ' per ' + config.value('security.rateLimitWindowS') +
          's on the ' + within.kind + ' bucket (xacml.pipMaxPerWindow, over ' +
          'security.rateLimitWindowS). A remote PEP that meets this is ' +
          'querying per decision with no caching — and note that it treats a ' +
          'refusal as an empty bag and goes on deciding on less information, ' +
          'so raising the limit is a real change rather than a cosmetic one.');
        return;
      }

      // READ AND NOT WRITE: nothing changes here, and it is the one endpoint in
      // this family whose whole answer is somebody else's stored data.
      // The gate's 403 in XML too (#1830), the 501's reason.
      const access = self.pepAccess(req, res, accessGate.ACTION.READ,
                                    'a PIP attribute query', identity, true);
      if (!access.allowed) {
        log.debug('Leaving POST /xacml/pip. The access policy refused.');
        return;
      }
      // `app.js` parses every body as TEXT, which is exactly what an XML
      // endpoint wants — the same reason `/xacml/pdp` reads the raw source.
      const raw = typeof req.body === 'string' ? req.body
        : (Buffer.isBuffer(req.body) ? req.body.toString('utf8') : '');
      let request;
      let designators;
      try {
        // ---------------------------------------------------------------------
        // `validation.parseXml()` AND NOT `xml.parseDocument()`, WHICH IS WHAT
        // THIS REACHED FOR FIRST.
        //
        // The engine's own parser is right for a POLICY — it is the one held to
        // the conformance suite — and it is the wrong one for a body a stranger
        // POSTs, for two reasons that are both about the door rather than about
        // XML. It has NO SIZE CEILING, so a caller chooses how much of this
        // process's memory one request costs; and it THROWS, which is fine
        // inside a policy load and is one more thing to catch on a request
        // path. `validation.js`'s wrapper caps at `CAP.LARGE` and answers a
        // refusal, and it is the same function every other XML door in this
        // service reads a body with — so the ceiling is one number in one
        // place.
        //
        // **ENTITY EXPANSION IS NOT A HAZARD HERE.** `common/xml_parser.js`,
        // which `validation.parseXml()` parses with, refuses a document that
        // carries a `<!DOCTYPE>` or an `<!ENTITY>` before the parser sees it
        // (ASVS 5.0.0 1.5.2), so a billion-laughs document and an `<!ENTITY
        // xxe SYSTEM "file:///etc/passwd">` are both refused, and there is no
        // expansion limit to set and no external resolver to disable.
        // ---------------------------------------------------------------------
        const parsed = validation.parseXml(raw, 'PIP query',
                                           { max: validation.CAP.LARGE });
        if (!parsed.ok) {
          throw model.syntaxError(parsed.detail);
        }
        const root = parsed.value.documentElement;
        if (xml.localName(root) !== 'PIPRequest') {
          throw model.syntaxError(
            'A PIP query\'s root element must be <PIPRequest> in the ' +
            'namespace ' + PIP_NS + '; this one is <' +
            xml.localName(root) + '>. It carries ' +
            'the XACML <Request> you are deciding — which is what names the ' +
            'subject — and one <AttributeDesignator> per attribute wanted.');
        }
        const requestNode = xml.firstNamed(root, 'Request');
        if (!requestNode) {
          throw model.syntaxError(
            'A PIP query must carry the XACML <Request> being decided. The ' +
            'subject is read out of it exactly as the embedded PDP reads it, ' +
            'which is what makes this endpoint answer what the embedded PIP ' +
            'would have answered.');
        }
        request = xml.readRequest(requestNode);
        const nodes = xml.childrenNamed(root, 'AttributeDesignator');
        if (!nodes.length) {
          throw model.syntaxError(
            'A PIP query must carry at least one <AttributeDesignator>. This ' +
            'endpoint resolves the designators you name and never dumps an ' +
            'entry — a PIP resolves designators, and a directory dump is a ' +
            'different and much larger thing.');
        }
        const most = self.pipMaxDesignators();
        if (nodes.length > most) {
          errorCodes.mark(res, 'STS-XACML-0024');
          throw model.syntaxError('A PIP query may name at most ' +
            most + ' designators (xacml.pipMaxDesignators); this one named ' +
            nodes.length + '.');
        }
        // `readExpression()` AND NOT A READER WRITTEN HERE. It is the function
        // that reads an <AttributeDesignator> out of a POLICY, so a designator
        // means the same thing on this wire as it does in the document the PEP
        // is evaluating — including the reading of MustBePresent, where absent
        // and false are recorded as different things.
        designators = nodes.map(function (node) {
          const read = xml.readExpression(node);
          if (read.kind !== 'designator') {
            throw model.syntaxError('Expected an <AttributeDesignator>.');
          }
          // ---------------------------------------------------------------
          // AND THE SCALARS ARE BOUNDED, WHICH THAT READER DOES NOT DO.
          //
          // `readExpression()` is held to 454 of 455 OASIS conformance cases,
          // so what a designator IS is not this file's to re-check — a schema
          // over it would be a second, worse reading of a specification this
          // directory implements. What a conformance suite has no opinion about
          // is an AttributeId a megabyte long.
          //
          // **THESE THREE COME BACK OUT AGAIN**, which is what makes the bound
          // matter rather than being tidiness: an unresolved designator is
          // echoed into `<Unresolved>`, every one of them is named in the
          // `xacml.pip.query` audit row, and both are places a caller does not
          // get to choose the size of.
          // ---------------------------------------------------------------
          ['category', 'attributeId', 'dataType'].forEach(function (field) {
            const problem = self.pipScalarProblem(field, read[field],
                                                  validation.CAP.IDENTIFIER);
            if (problem) {
              errorCodes.mark(res, 'STS-XACML-0025');
              throw model.syntaxError(problem);
            }
          });
          return read;
        });
      } catch (error) {
        log.debug("Caught in POST /xacml/pip: " +
                  ((error && error.message) || error));
        // A MALFORMED QUERY IS A 400 AND NEVER AN EMPTY ANSWER, which is this
        // endpoint's version of `/xacml/pdp`'s 400-not-Indeterminate rule and
        // matters more here: an unresolved designator is a legitimate ANSWER,
        // so a reader that answered one for a typo would be indistinguishable
        // from the attribute being absent, and the caller's PDP would go on to
        // decide on it.
        log.debug('Leaving POST /xacml/pip. The query would not parse.');
        // The two bounds above marked their own condition before throwing; any
        // other throw here is a query that is not a well-formed <PIPRequest>.
        errorCodes.mark(res, errorCodes.codeOf(res) || 'STS-XACML-0023');
        self.pipFail(res, 400, 'invalid_request', error.message);
        return;
      }
      // THE SUBJECT IS BOUNDED TOO, and it is the one scalar that goes
      // somewhere other than a log: `locateSubject()` hands it to the
      // directory's `locateEntry()`, which walks the tree comparing it against
      // every DN, every uid and every certificate subject. It is a NAME by this
      // service's own reckoning — the same cap `userFor()` puts on one — and
      // refusing a longer one here is refusing it at the only door that takes
      // it from a stranger.
      const subjectProblem = self.pipScalarProblem('subject-id',
                                                   pip.subjectOf(request) || '',
                                                   validation.CAP.NAME);
      if (subjectProblem) {
        log.debug('Leaving POST /xacml/pip. The subject is not a name.');
        errorCodes.mark(res, 'STS-XACML-0025');
        self.pipFail(res, 400, 'invalid_request', subjectProblem);
        return;
      }
      const resolve = pip.resolverFor(request);
      const subject = pip.subjectOf(request) || '';
      // RESOLVED ONCE, HERE, for the reason `resolverFor()` resolves its own
      // copy once per decision rather than once per designator: a caller asking
      // about six attributes of one person must not be able to see six
      // different people because somebody wrote to the directory in between.
      // This is the same lookup through the same function, and it exists only
      // so `<Unresolved>` can say which of the five reasons applied.
      const stored = subject ? pip.locateSubject(subject) : null;
      const answers = [];
      const unresolved = [];
      designators.forEach(function (designator) {
        const values = resolve(designator);
        if (values.length) {
          answers.push({
            category: designator.category,
            attributeId: designator.attributeId,
            dataType: designator.dataType,
            // THE LEXICAL FORM. `writeValue()` is `parseValue()`'s exact
            // inverse and is the one function that knows how each datatype is
            // written; anything else here would be a second, worse spelling of
            // a dateTime.
            values: values.map(function (one) {
              return datatypes.writeValue(designator.dataType, one);
            })
          });
          return;
        }
        const mapped = designator.category === model.CATEGORY.ACCESS_SUBJECT
          ? pip.directoryAttributeFor(designator.attributeId) : null;
        unresolved.push({
          category: designator.category,
          attributeId: designator.attributeId,
          dataType: designator.dataType,
          mustBePresent: designator.mustBePresent,
          why: self.pipWhy(designator, subject, stored, mapped,
                           pip.subjectKindOf(request))
        });
      });
      audit.audit({
        action: 'xacml.pip.query',
        // THE PEP THAT ASKED, not the subject it asked about. Two identities
        // are in this request and the audit row is about who reached the
        // endpoint — the subject is in the detail, which is where a reader
        // looking for "who has been asking about alice" will search.
        actor: access.identity.dn || '',
        protocol: 'XACML',
        detail: 'A remote PEP resolved ' + designators.length +
                ' designator(s) about "' + (subject || '(no subject named)') +
                '"; ' + answers.length + ' answered with values. Attributes: ' +
                designators.map(function (one) {
                  return one.attributeId;
                }).join(', ') + '.'
      });
      res.status(HttpStatus.OK).type('application/xml').set('Cache-Control',
        'no-store')
         .send(self.writePipResponse(answers, unresolved));
      log.debug('Leaving POST /xacml/pip. ' + answers.length + ' resolved, ' +
                unresolved.length + ' not.');
    });

    self.installChangeObserver();

    app.get('/xacml', function (req, res) {
      log.debug('Entering GET /xacml.');
      // BEFORE THE QUERY IS EVEN LOOKED AT, deliberately. A caller this policy
      // will not admit must not be able to tell a well-formed `?format=` from a
      // malformed one on this surface — and more simply, the answer to "may you
      // read this page" does not depend on how they asked for it.
      if (!self.xacmlAccess(req, res, accessGate.ACTION.READ,
                            'the XACML surface description').allowed) {
        log.debug('Leaving GET /xacml. The access policy refused.');
        return;
      }
      const info = self.description(req);
      const askedFormat = validation.check(req, 'query', XACML_QUERY);
      if (!askedFormat.ok) {
        log.debug('Leaving the XACML page. ' + askedFormat.detail);
        errorCodes.mark(res, 'STS-XACML-0016');
        return res.status(HttpStatus.BAD_REQUEST).type('text/plain')
                  .send(askedFormat.detail + '\n');
      }
      // THE JSON FORM, to the byte as before — `?format=json` — or by an
      // Accept preferring JSON where the query names no format (#584).
      if (DescriptionPages.asksForJson(req,
            String(req.query.format || '').toLowerCase() === 'json')) {
        res.status(HttpStatus.OK).set('Cache-Control', 'no-store').json(info);
        log.debug('Leaving GET /xacml. JSON.');
        return;
      }
      // THE PAGE IS A STATIC SURFACE'S SHELL SINCE #584, drawn in the
      // browser (`web_xacml_description.ts`) from the document above and
      // the truststore door — behind the gate above, as its script is
      // below. `/xacml/pdp`, `/xacml/policies`, `/xacml/pep/*` and
      // `/xacml/pip` are unchanged.
      DescriptionPages.send(req, res, { base: '/xacml', title: 'XACML 3.0',
        view: { kind: 'xacml', document: info,
                trustAnchorDoor: trustAnchorDoor() } });
      log.debug('Leaving GET /xacml. The shell.');
    });

    // THE PAGE'S SCRIPT (#584), on this application's own path (#472) and
    // BEHIND THE SAME GATE AS THE PAGE: the description pages' bundle is no
    // secret, but a part of this surface answered to a caller the page
    // refuses is a part outside the gate, and the gate is what this family
    // is held to (`xacml/CLAUDE.md`). Its refusal is the page's.
    app.get(DescriptionPages.scriptPath('/xacml'), function (req, res) {
      log.debug('Entering GET /xacml/description.js.');
      if (!self.xacmlAccess(req, res, accessGate.ACTION.READ,
                            'the XACML surface description').allowed) {
        log.debug('Leaving GET /xacml/description.js. The access policy ' +
                  'refused.');
        return;
      }
      DescriptionPages.script(req, res);
      log.debug('Leaving GET /xacml/description.js.');
    });

    log.debug("Leaving XacmlSurface.registerRoutes().");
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
const slot = new InstanceSlot<XacmlSurface>(
  'xacml/xacml',
  () => new XacmlSurface(XacmlSurface.defaultDeps()),
  null,
  helpers.log);

// ROUTES ARE REGISTERED BY THE COMPOSITION ROOT (#50, R1): requiring this
// module no longer registers anything. `common/protocol_stack.ts` calls the
// exported `registerRoutes(app)` at the point in the route order where
// requiring this module used to register them.

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * The XACML protocol surface, registered by `common/protocol_stack.ts`.
 *
 * The functions forward to the `XacmlSurface` instance the composition
 * root installs; requiring the module registers no route.
 * @namespace
 */
export = {
  registerRoutes: (target: any): void => slot.get().registerRoutes(target),
  XacmlSurface: XacmlSurface,
  installInstance: (instance: XacmlSurface): void => slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  decide: slot.forward('decide'),
  enforce: slot.forward('enforce'),
  // The connection's client certificate, read once for every surface that
  // admits a caller by one (#563, `authzen/authzen_caller.ts`).
  callerIdentity: slot.forward('callerIdentity'),
  // The same door for a certificate in hand, for the edge caller list a
  // remote PEP pulls (#1189, `authzen_caller.ts`'s `edgeCallers()`).
  certificateCaller: slot.forward('certificateCaller'),
  // A decision against a given policy alone (#564): an application's
  // fine-grained policy is never the root.
  decidePolicy: slot.forward('decidePolicy'),
  description: slot.forward('description'),
  // What a remote PEP's pull is sent, and what it is not (#564).
  pepPull: slot.forward('pepPull'),
  enabled: slot.forward('enabled'),
  // The designator cap a PIP query is held to, for
  // `tests/scan_and_rate_limits.js` (2026-09-12).
  pipMaxDesignators: slot.forward('pipMaxDesignators'),
  // The repository change observer, for
  // `tests/cluster_observation_counters.js` (2026-09-15):
  // a clustered node nudges only after the commit.
  nudgeRegisteredPeps: slot.forward('nudgeRegisteredPeps'),
  nudgePeps: slot.forward('nudgePeps'),
  // An embedded PEP told over Shared Signals (#2028): after a catalogue or
  // enforcement change, by `authzen_admin.ts` and `fga_policies.ts`.
  notePepPolicies: slot.forward('notePepPolicies'),
  checkPepPolicies: slot.forward('checkPepPolicies')
};
