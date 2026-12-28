// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: scim.ts
//
// ---------------------------------------------------------------------------
// SCIM 2.0 — SYSTEM FOR CROSS-DOMAIN IDENTITY MANAGEMENT (RFC 7642, 7643,
// 7644).
//
// The fifteenth protocol family here, and the first one whose whole purpose is
// to WRITE. Every other family in this service answers a question about
// somebody who is already there — issue this person a token, tell me who signed
// in, seal this ticket. SCIM is how an identity provider PUTS somebody there in
// the first place, and what it provisions into is the embedded LDAP directory,
// entry for entry, with no store of its own.
//
// That is the whole design and it is worth stating before anything else:
//
//     POST /scim/v2/Users            ->  uid=alice,ou=users,dc=example,dc=com
//     ldapsearch -b ou=users         ->  the same entry
//     GET /admin/users?user=alice    ->  the same entry
//     an access token for alice      ->  carries that entry's attributes
//
// One store, reached four ways. A SCIM server with a Map of its own beside the
// directory would have been half the code and would have taught a provisioning
// client nothing: the interesting thing about SCIM is that what it writes is
// what everything else then reads.
//
// ---------------------------------------------------------------------------
// IT IS BUILT ON SCIMMY, WHICH IS THE SECOND npm DEPENDENCY THIS SERVICE HAS
// TAKEN ON FOR A PROTOCOL, AND THE REASONING IS THE SAME ONE THAT REFUSED
// swagger-ui-dist.
//
// What was weighed. `scimmy` 1.3.5 is 735 KB unpacked with NO runtime
// dependencies and an MIT licence, and it brings the three things that are
// genuinely hard about SCIM and boring to get right: the RFC 7643 schema
// definitions with their attribute characteristics (required, canonical values,
// mutability, returned, uniqueness) and the coercion that enforces them; the
// section 3.4.2.2 filter grammar; and the section 3.5.2 PATCH path grammar,
// which is where every hand-rolled SCIM server is subtly wrong — `emails[type
// eq "work"].value` is a path, and treating it as a property name is the defect
// that makes a provisioning client's updates land in the wrong place.
//
// Writing those by hand would have been the larger part of two thousand lines
// for a mock, and would have been wrong in exactly the places a client is
// trying to test. This is the opposite case from Swagger UI, where 11.7 MB and
// a telemetry dependency bought a familiar look for an API with no
// authentication.
//
// **THE ROUTES ARE THIS FILE'S AND NOT `scimmy-routers`'.** That package exists
// and would have registered the endpoints in a line, and it was not used, for
// two specific reasons rather than taste. It mounts an express Router, and
// `registeredRoutes()` in sts_metadata.js walks `app._router.stack` skipping
// any layer with no `.route` — so every SCIM endpoint would have been INVISIBLE
// to the drift check, silently, which is the one thing that page exists to
// prevent. And its constructor REQUIRES an authentication scheme and a handler
// — ONE of each, where RFC 7644 section 2 names six schemes and this service
// now offers all of them, and where the handler it wanted would have had to be
// a single function answering for a bearer token, a Digest nonce exchange and a
// HOBA signature at once. When that argument was first written the objection
// was simpler (there was no authentication at all here, so what it would have
// installed was a handler that accepted everything, dressed as a check) and the
// conclusion has only got stronger since. Registering the routes here costs
// about two hundred lines and keeps both of those honest.
//
// ---------------------------------------------------------------------------
// WHERE IT SITS IN THE REQUIRE ORDER, WHICH IS A DEPENDENCY AND NOT A
// PREFERENCE.
//
// **It must come AFTER `ldap_server.js`.** It requires that module directly,
// for the twelve functions that make ou=users and ou=groups a store, and
// requiring it from anywhere EARLIER would pull every /admin/ldap route into
// the express router at that point — the same reason the require order
// (`common/protocol_stack.ts`) puts ./tls_server before ./ldap_server. Note
// what this is NOT: it is not one of the inverted hooks that file fills. Rule
// 3e says a slot is what you reach for when a require would close a cycle or
// move a route, and to test a new proposal both ways round. This one fails that
// test both ways: there is no cycle (ldap_server.js knows nothing about SCIM)
// and no route moves (the /admin/ldap routes are already registered by the time
// this file is read). So it is a plain require.
//
// It must still come BEFORE `sts_metadata.js`, which is last for everybody.
//
// ---------------------------------------------------------------------------
// WHAT IT DOES NOT DO, AND WHY EACH ONE IS DELIBERATE.
//
// **IT AUTHENTICATES.** This said "and it is the only surface here that does";
// the SPIRE Server API, the console, `/admin-api`, the XACML gates and the
// debugger listener do too now (the root CLAUDE.md lists them). That is a
// reversal of what this file used to say and the reason for it is the sentence
// that was already here: a SCIM endpoint is the most dangerous URL an identity
// provider exposes, because it creates and DELETES accounts. So `scim_auth.ts`
// offers all six schemes RFC 7644 section 2 names — OAuth 2.0 bearer and DPoP
// tokens, HTTP Basic, HTTP Digest, HOBA, the session cookie and a TLS client
// certificate — a credential is REQUIRED, unconditionally and in both modes
// (`mode.gatesScim()`; this was `scim.authRequired` until 2026-09-06), and
// the OAuth ones must carry `scim:read` or `scim:write` for what they are
// about to do. That is the first scope requirement anywhere in this service.
//
// **IN DEVELOPMENT MODE IT IS STILL PERMISSIVE, WHICH IS A DIFFERENT SENTENCE**
// — in product mode passwords are verified, Digest is not offered and HOBA
// registration is confined (scim/CLAUDE.md). Anybody can get a token with
// either scope from this service's own token endpoint, with any grant. Any
// username with any password but `invalid` passes Basic. Any username passes
// Digest with the one shared password. Anybody can register a HOBA key for any
// name. It is a turnstile rather than a lock, and what it makes possible is a
// client's 401, 403, challenge-response and scope-handling paths — none of
// which an unauthenticated endpoint can exercise at all. Do not put this port
// on a public address on the strength of it.
//
// The whole of that lives in `scim_auth.ts`; what is in THIS file is one call
// in `handle()` and a `need` on each route.
//
// **`active: false` DISABLES THE ACCOUNT (2026-09-17, #36 follow-up).** It
// read "deactivates nobody" until then — stored as an invented `scimActive`
// that nothing read. It is now draft-behera-ldap-password-policy's
// `pwdAccountLockedTime` (`scim_map.ts` argues the mapping), and a disable
// through SCIM is the disable an administrator makes: every door refuses the
// person from then on, and everything they hold is ended
// (`common/account_state.ts`), with RISC `account-disabled` to the receivers.
// `active: true` enables them again. Deprovisioning is the single most common
// thing a SCIM client is built to do, which is why a mock that only RECORDED it
// was the defect it was.
//
// **THERE IS NO ETag AND NO `changePassword`.** Both are advertised as
// unsupported rather than half-implemented. An ETag over an entry whose
// modifyTimestamp has one-second resolution would produce a version that two
// different states share, which is worse than no concurrency control because a
// client would trust it. `changePassword` had nothing to change when this was
// written: no password in this service was checked, so there was none to set.
// Product mode verifies passwords now, and a password is still not something
// SCIM sets here — the ServiceProviderConfig says `supported: false`.
//
// **`/Me` IS AN ALIAS NOW, AND ITS 501 IS STILL REACHABLE.** It answered 501
// for one reason — there was never an authenticated subject — and that stopped
// being true when these endpoints started requiring a credential. So it
// resolves the caller to a directory entry and delegates to the same User
// handlers /Users/{id} uses. The 501 remains the right answer in two cases and
// is kept for both: an ANONYMOUS caller has no subject to alias (unreachable
// since 2026-09-06, when authentication stopped being something that could be
// turned off, and kept as the guard), and POST /Me would create a subject that
// by definition already exists. A credential naming somebody with no entry — a
// client_credentials token, a client certificate — gets a 404 instead, which is
// the alias resolving to nothing rather than the alias being unavailable.
//
// **THE DISCOVERY ENDPOINTS ARE OPEN.** /ServiceProviderConfig, /ResourceTypes
// and /Schemas answer without a credential unless `scim.authDiscovery` says
// otherwise, which is the bootstrapping argument the open POST /tls/trust made
// until #597 deleted it:
// the ServiceProviderConfig is where a client READS which schemes exist, so
// demanding a credential to fetch it means a client must already know the
// answer to the question it is asking. RFC 7644 section 4 says nothing either
// way, so both are conforming and the other one is a setting away.
//
// **ONE userName IS REFUSED.** `invalid`, exactly as one password is refused on
// the password grant, on WS-Trust, at the WS-Federation sign-in screen and at
// every LDAP bind. A SCIM client's error handling is built around `scimType`
// codes it can be hard to provoke from a permissive server, so creating a user
// with that name answers 400 `invalidValue` and creating a second user with a
// userName somebody already has answers 409 `uniqueness`. Those two, plus the
// 404 a missing id gives and the 400 `invalidFilter` a bad filter gives, are
// most of what a client's error paths need.
//
// ---------------------------------------------------------------------------
// A CREATE IS THE DIRECTORY'S DOOR, NOT THIS MODULE'S.
//
// SCIM is the FOURTH way a person can be put in `ou=users` — after an
// `ldapadd`, the console's form and `POST /admin-api/users/create` — and the
// last two already share `createUser()` in `ldap_server.js` so that "creating a
// user" cannot come to mean two things. This module calls the SAME function,
// and what it keeps for itself is only the translation: that function returns
// errors for a person to read on a web page, and a SCIM client needs a status
// and a `scimType`. Same split `oauth2_bcp.js` has with `oauth2.js` — one
// decides, the other says it in its own protocol.
//
// What comes with that door and did not come with the one this module used to
// have: `namePlan()`'s FOLD (a name lands on the entry that is already this
// person's under a different naming attribute, rather than beside it),
// `existingUserEntry()`'s uniqueness (which matches the RDN value as well as
// `uid`, so somebody whose entry a client certificate named is not created
// twice), and the refusals of a DN-shaped name, a DID-shaped name and RFC
// 4514's reserved characters. Each of those was a rule this module had a weaker
// version of, and the weakest was the uniqueness scan: it compared `uid` only,
// so the one case the fold exists for was invisible to it.
//
// A GROUP has no such door — nothing but an `ldapadd` and this creates one — so
// `writeGroupEntry()` is called directly. The name CHECK is still shared
// (`nameUsableInDn()`), because three copies of that regex would be three doors
// that eventually disagree about whether `a+b` is a name.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape: `Scim` takes scimmy, the logger, the settings, the directory,
// `scim_auth` and the other modules it reads through its constructor as
// `ScimDeps`. Its seventeen SCIM routes, the HOBA registration pair and
// `GET /scim` are registered by `registerRoutes(app)`; the two scimmy
// resource declarations are `declareResources()`; and the capability
// document's first application, the console's reader slot and the start-up
// line are methods too.
//
// **THE INSTANCE IS BUILT BY THE COMPOSITION ROOT** (#50, R2), which installs
// it here; `Scim.wire()` then calls those methods, in the order the
// statements used to run at load — capabilities, User, Group, the slot, the
// log line. A process without the root builds and wires a default when this
// module loads. The routes are not among them: since #50's R1 the module
// exports `registerRoutes(app)` and
// `common/protocol_stack.ts` calls it at the point in the route order where
// requiring this module used to register them, so requiring it registers
// nothing. The route order (rule 1) and what scimmy holds when the first
// request arrives are unchanged. It exports `BASE`, `REFUSED_USERNAME`, and
// `enabled` and `description` as FACADES forwarding to the instance, and
// `Scim` for the composition root.
// ---------------------------------------------------------------------------

// `any` for the type checker (#50): scimmy's declared types are stricter than
// the loose shapes its own documentation passes, which is what this file does.
import scimmyModule = require('scimmy');
import HttpStatus = require('../common/http_status');
const SCIMMY: any = scimmyModule;

import helpers = require('../common/helpers');
import Classes = require('../common/domain_classes');
import InstanceSlot = require('../common/instance_slot');

// The input validator. A LEAF (rule 3): it registers no route and closes no
// cycle. What it adds HERE is narrow on purpose — scimmy already enforces RFC
// 7643 over a resource body on the way in AND out, so a second schema over the
// same document would be the "one copy of each fact" rule broken in the one
// place the fact is already checked. What scimmy does NOT do is bound a query
// parameter before its own filter parser sees it, or refuse a `__proto__` in a
// document it is about to coerce.
import validation = require('../common/validation');
import config = require('../common/config');
import stats = require('../common/admin_stats');
import audit = require('../common/audit');
import directory = require('../ldap/ldap_server');
// The sentence a create refused by a concurrent one carries (#46 section 3).
// A LIBRARY that registers nothing.
import createClaims = require('../ldap/directory_create_claims');
// WHO IS ASKING. A library like scim_map.ts — it registers nothing and never
// touches `res`; it decides and this module answers, which is the same split
// oauth2_bcp.js has with oauth2.js. Everything about the six schemes RFC 7644
// section 2 names lives there, including the table that builds the
// WWW-Authenticate challenge and this document's authenticationSchemes.
import scimAuth = require('./scim_auth');
// The console, for its reader slot only — see the bottom of this file.
// Requiring it moves nothing: the require order (`common/protocol_stack.ts`)
// loads ./admin long before ./scim, so node already has it in hand.
import adminConsole = require('../admin-ui/admin');
import scimMap = require('./scim_map');
// A person's federation links (#109), carried in this service's own User
// extension: the register says whether each names a relationship this realm
// holds, and the link's format is `federation_links.ts`'s. Two libraries that
// register nothing; the second is a static utility class.
import federation = require('../federation/federation');
import fedLinks = require('../federation/federation_links');
// Every SCIM error this module sends carries an STS-SCIM-* code on the
// response — see common/error_codes.js. A leaf.
import errorCodes = require('../common/error_codes');
// The unit a refused create is rolled back by (#1590 P8).
import writeScope = require('../persistence/write_scope');
// The mode (common/mode.js): which of the two warnings `GET /scim` draws is
// true in this realm (#543 round 2).
import mode = require('../common/mode');
// What every person in the realm must hold (#396): a create is held to it
// before the entry exists, and an update may not take one of them away.
import attributePolicy = require('../common/attribute_policy');
// THE REALM'S HALF OF THE SCHEMAS (#699): its custom attributes as an
// extension whose members are the ambient realm's, and the policy's
// required attributes on the documents /Schemas and /ResourceTypes answer.
// A library that registers nothing; its header argues the design.
import ScimRealmSchema = require('./scim_realm_schema');
// WHICH CELL ANSWERS (#98): asked by handle() before the caller is
// authenticated, and by the User ingress before a person is written. A
// library that registers nothing; `scim_cells.ts` argues every operation.
import scimCells = require('./scim_cells');
// The Agent resource over the agent register (#3028).
import ScimAgents = require('./scim_agents');
import realms = require('../common/realms');
// THE SECURITY ADMINISTRATOR'S ROLE (#645): who holds it, a person on the
// roster or an application that is a member of SECURITY_ADMIN.
import adminRbac = require('../admin-ui/admin_rbac');
import roles = require('../common/roles');
import ProtectedFields = require('../common/protected_fields');
// The last Security Administrator's claim across nodes (#3072). A leaf.
import SecurityRoster = require('../common/security_roster');
import SecurityOperations = require('../common/security_operations');
import cells = require('../common/cells');
// THE CONSOLE PROSE IN THE READER'S LANGUAGE (#543): `fill()` makes the
// templated sentences of `description()`, and `harvest()` collects this
// module's tables for the scim namespace. Safe at the top: it requires only
// libraries that never require this module back.
import serverProse = require('../common/server_prose');
// The description page's shell and script (#584).
import DescriptionPages = require('../common/description_pages');

// A function the directory, `scim_auth`, `scim_map` and the others offer, as
// this module calls it. Their own modules are the authority on the shapes.
type Fn = (...args: any[]) => any;

interface ScimDeps {
  SCIMMY: any;
  log: {
    debug(message: string): void;
    info(message: string): void;
    warn(message: string): void;
    error(message: string): void;
  };
  xmlEscape(text: unknown): string;
  baseUrlOf(req: ScimRequest, app?: string): string;
  validation: { checkDocument: Fn };
  config: { value(key: string): any };
  stats: { recordScim: Fn; personKeyOf: Fn; scimSnapshot: Fn };
  audit: { audit: Fn };
  directory: Record<'groupsOfUser' | 'resourceIdOfDn' | 'usernameOfEntry' |
                    'claimCreate' | 'readPerson' | 'usersDn' | 'allPersons' |
                    'principalNamesake' | 'namesakeSentence' |
                    'directoryIsWindowed' |
                    'existingUserEntry' | 'normalizeDn' | 'createUser' |
                    'writePerson' | 'maxEntries' | 'dnForResourceId' |
                    'populateVcAttributesAt' | 'deletePerson' |
                    'readGroupEntry' | 'allGroupEntries' | 'nameUsableInDn' |
                    'groupDnFor' | 'writeGroupEntry' | 'deleteGroupEntry' |
                    'objectFor' | 'groupsDn' | 'baseDn' | 'personCount' |
                    'entryCount' | 'inPersonBatch' | 'personBatchStep', Fn>;
  createClaims: { refusalMessage: Fn };
  scimAuth: Record<'schemesForConfig' | 'authenticateSpent' |
                   'schemesBeyondTheCanonicalList' | 'primarySchemeId' |
                   'describe' | 'registerHobaKey' | 'authRequired' |
                   'scopeWrite' | 'scopeRead' | 'permissive', Fn> &
            { REFUSED_PASSWORD: string };
  scimMap: Record<'toScimUser' | 'prune' | 'fromScimUser' | 'toScimGroup' |
                  'fromScimGroup' | 'describeMapping', Fn> &
           { USER_SCHEMA: string; ENTERPRISE_SCHEMA: string;
             IYA_STS_USER_SCHEMA: string; SCHEMAS: any[]; COMMON: any[] };
  federation: { peopleLinkedBy: Fn };
  fedLinks: { resolveRequest: Fn; parse: Fn };
  parseBody: Fn;
  errorCodes: {
    mark: Fn;
    tag(code: string): string;
    codeOf(value: unknown): string | null | undefined;
  };
  // The console, for its reader slot only.
  adminConsole: { setScimReader?: Fn };
  // The realm's custom attributes and required attributes (#699).
  realmSchema: ScimRealmSchema;
  // The Agent resource (#3028).
  agentResource: ScimAgents;
}

// An express request as this module reads it, with the two members the gate
// stashes on it.
interface ScimRequest {
  method?: string;
  path?: string;
  body?: unknown;
  headers?: Record<string, any>;
  query?: Record<string, any>;
  params?: Record<string, any>;
  scimStartedAt?: number;
  scimAuth?: any;
  __scimCreateClaimed?: boolean;
  [member: string]: any;
}

// What a sender is told about the call it answers.
interface CallInfo {
  operation: string;
  resourceType: string;
  need?: string;
}

// A route handler, as `handle()` wraps one.
type ScimHandler = (req: ScimRequest, res: any) => any;

// The base path. NOT a setting: it is baked into every `meta.location` and
// every Location header, a client stores those, and a base path that could move
// at runtime would leave a provisioning client holding URLs that stopped
// resolving with nothing to point at. `/scim/v2` is what every implementation
// uses.
const BASE = '/scim/v2';

// The one refused name, beside the one refused password. See the header.
const REFUSED_USERNAME = 'invalid';

// The register's own sentence (#3028). An agent caller is refused with
// it, and the code stays off the JSON. See agentRegisterRefusal().
const NOT_ADMIN = 'An agent does not administer the register.';

// RFC 7644 section 3.4.2.2 sets no length on a filter, so this is this
// service's own bound. A real filter over a dozen attributes is a few hundred
// characters; 4096 leaves room for one nobody would write by hand.
import ScimProperties = require('./properties');
import ScimFilter = require('./scim_filter');
const SCIM_QUERY_MAX = ScimProperties.SCIM_QUERY_MAX;

// THE MOST ESCAPE CHARACTERS ONE TEXT scimmy TOKENISES MAY HOLD (#2916;
// 1.1.x #2915): backslashes and line feeds together. scimmy 1.3.5's filter
// tokeniser is slow on them, and a crafted text could hold a request for
// seconds. A real filter holds none.
const SCIM_FILTER_ESCAPES_MAX = ScimProperties.SCIM_FILTER_ESCAPES_MAX;

// The URN a SearchRequest body must carry (section 3.4.3), written once.
const SEARCH_REQUEST_URN =
    'urn:ietf:params:scim:api:messages:2.0:SearchRequest';

// ---------------------------------------------------------------------------
// REGISTERING A HOBA PUBLIC KEY — RFC 7486 section 7.
//
// The one endpoint in this feature that is NOT under /scim/v2 and NOT behind
// the authentication gate, and both of those are deliberate:
//
//   * The PATH is the specification's. RFC 7486 puts client public key
//     registration at /.well-known/hoba/register, and a client that speaks HOBA
//     looks there. Inventing /scim/v2/hoba-keys would have been tidier and
//     would have been a path nothing knows about.
//   * It is UNAUTHENTICATED for the reason the open POST /tls/trust was
//     until #597: it is how a
//     caller GETS a credential, so requiring one to reach it would make the
//     scheme unusable by anybody who did not already have another. In
//     development mode anybody may register any key for any name, which is the
//     same statement as "every LDAP bind succeeds"; outside it a key may be
//     added only to the existing account the caller's own session is
//     (2026-09-12, `registerHobaKey()` in scim_auth.ts). Either way the
//     signature is then really verified, which is the half that makes the
//     scheme worth implementing at all.
//
// GET describes it, because a well-known path that answers 404 to a browser is
// indistinguishable from one nobody implemented.
// ---------------------------------------------------------------------------
const HOBA_REGISTER_PATH = '/.well-known/hoba/register';

// ---------------------------------------------------------------------------
// WHAT `description()` SAYS, as tables and templates (#543 phase 2b). One
// copy: `description()` reads and fills them, and `common/server_prose.ts`
// matches an answer to `GET /admin-api/scim` and `/scim/monitor` against
// them to refill it in a console reader's language. Each is the sentence
// `description()` made inline until #543, byte for byte; a template's
// parameters are data (a scope, a reserved value, a number) and are carried
// over untranslated.
// ---------------------------------------------------------------------------
// The one part of the first "does not do" sentence that varies with whether a
// credential is required at all. A template could not carry it: an EMPTY
// parameter matches nothing, so each of the four is a sentence of its own.
const NOT_REQUIRED = ' — except that it is currently turned off here, so it ' +
  'is not';
const PERMISSIVE_HEAD = 'IT AUTHENTICATES, AND IT CHECKS ALMOST NOTHING. A ' +
  'credential is required';
const PERMISSIVE_TAIL = ', and every scheme behind that requirement is ' +
  'permissive: any caller can get an access token with either scope from ' +
  'this service\'s own token endpoint with any grant, any username with any ' +
  'password but "invalid" passes Basic, any username passes Digest with the ' +
  'one shared password, and anybody can register a HOBA key for any name. ' +
  'It is a turnstile, not a lock. What it buys is that a client\'s 401, ' +
  '403, challenge-response and scope handling can be exercised at all — ' +
  'none of which an open endpoint can produce. Do not put this port on a ' +
  'public address on the strength of it.';
const PRODUCT_HEAD = 'IT AUTHENTICATES, AND IN PRODUCT MODE IT CHECKS. A ' +
  'credential is required';
const PRODUCT_TAIL = ', and each scheme behind that requirement is ' +
  'verified: an access token must come from this service\'s own token ' +
  'endpoint with the scope, a Basic password is checked against the hashed ' +
  'userPassword on the person\'s entry, a HOBA key must have been ' +
  'registered by its signed-in owner, and Digest is not offered.';

// The sentences that matter most, in the order somebody is likely to be
// surprised by them. The first is one of four, by mode (#70) and by
// `scim.authRequired`; `description()` picks it.
const DOES_NOT_DO = Object.freeze({
  permissive: PERMISSIVE_HEAD + PERMISSIVE_TAIL,
  permissiveOff: PERMISSIVE_HEAD + NOT_REQUIRED + PERMISSIVE_TAIL,
  product: PRODUCT_HEAD + PRODUCT_TAIL,
  productOff: PRODUCT_HEAD + NOT_REQUIRED + PRODUCT_TAIL,
  scope: 'A SCOPE GRANTS AND NOTHING ELSE READS ONE. scim:read and ' +
    'scim:write are the first scope requirement anywhere in this service, ' +
    'and they apply at these endpoints only — no other surface here reads a ' +
    'scope, and holding one confers nothing beyond /scim/v2. Note also that ' +
    'only the OAuth schemes carry scopes at all: Basic, Digest, HOBA, a ' +
    'cookie and a client certificate authenticate a caller who may then do ' +
    'both, so a caller who cannot get a scope can simply use another ' +
    'scheme. Each scheme has a switch of its own for exactly that reason.',
  active: 'active: false DISABLES THE ACCOUNT (since 2026-09-17). It is the ' +
    'password-policy lock pwdAccountLockedTime on the entry, and every door ' +
    'refuses the person while it is set — a password, a session, a token ' +
    'grant, a Kerberos AS-REQ — and everything they held is ended when it ' +
    'is written. active: true enables them again; a resource that leaves ' +
    'active out leaves the account as it was.',
  etag: 'NO ETag AND NO changePassword, both advertised as unsupported ' +
    'rather than half-implemented. A version built over a timestamp with ' +
    'one-second resolution would be a concurrency control a client trusts ' +
    'and that is wrong; and no password in this service is checked, so ' +
    'there is none to change.',
  member: 'A MEMBER THAT NAMES NOTHING IS REFUSED (400 invalidValue). A ' +
    'group lists only people, groups and applications that are there, and ' +
    'deleting one takes it out of every group that listed it.'
});

// What each endpoint is, keyed by a name of this table's own (the methods
// repeat, so a method cannot key it). `bulk` is a template: its limit is
// the setting's.
const ENDPOINT_WHAT = Object.freeze({
  serviceProviderConfig: 'What this server supports. Read it first.',
  resourceTypes: 'User and Group.',
  schemas: 'The core User and Group schemas, and the enterprise User ' +
    'extension.',
  usersList: 'The list, with ?filter, ?sortBy, ?startIndex, ?count, ' +
    '?attributes.',
  usersCreate: 'Create.',
  usersSearch: 'The same query as a POST body, for a filter too long for a ' +
    'URL.',
  userRead: 'One user.',
  userReplace: 'Replace.',
  userModify: 'Modify (section 3.5.2), path grammar and all.',
  userDelete: 'Delete.',
  agents: 'Agents (scim.agents, off by default): the agent register, ' +
    'through the acts of /admin-api/agents and for whoever may make them.',
  groups: 'Groups, whose members are resolved from member, uniqueMember and ' +
    'memberUid alike.',
  search: 'A query across BOTH resource types at once.',
  bulk: 'Up to {{n}} operations in one request.',
  me: 'The subject this request authenticated as (section 3.11), delegated ' +
    'to the same User handlers. 501 when nothing authenticated, and on ' +
    'POST; 404 when the credential names somebody with no entry here.',
  hoba: 'Register a HOBA public key (RFC 7486 section 7). Unauthenticated ' +
    'on purpose — it is how a caller gets a credential. GET describes it.'
});

// The refusals a client can provoke, each a `what` and an `answer`. `key`
// names a row for the prose catalog and is not sent. The four templates'
// parameters are the scopes (`read`, `write`) and the two reserved values
// (`password`, `username`); `description()` fills every member, and a
// member with no placeholder comes back as written.
const REACHABLE_NEGATIVES = Object.freeze([
  { key: 'noCredential',
    what: 'A request with no credential',
    answer: '401, with a WWW-Authenticate header per offered scheme — RFC ' +
      '7644 section 2 makes that header a SHALL. The discovery endpoints are ' +
      'exempt unless scim.authDiscovery is on.' },
  { key: 'wrongScope',
    what: 'An access token with the wrong scope for the operation',
    answer: '403 with WWW-Authenticate: Bearer error="insufficient_scope", ' +
      'scope="{{write}}". Reads need "{{read}}" and writes need ' +
      '"{{write}}"; neither implies the other.' },
  { key: 'foreignToken',
    what: 'An access token this service did not issue, or one that was ' +
      'revoked',
    answer: '401. These endpoints verify the signature, unlike the OID4VCI ' +
      'credential endpoints, which accept a foreign token: a scope on a ' +
      'token nobody verified is a permission its holder wrote for ' +
      'themselves.' },
  { key: 'refusedPassword',
    what: 'Basic with the password "{{password}}"',
    answer: '401 — the same reserved value every other family here ' +
      'refuses.' },
  { key: 'digest',
    what: 'Digest with a wrong password, a stale nonce, or a repeated nc',
    answer: '401 three ways: the password really is checked here, a stale ' +
      'nonce carries stale=true (which a conforming client retries ' +
      'silently), and a replayed nonce count does NOT — it was a valid ' +
      'credential and has been seen before, which is a different ' +
      'sentence.' },
  { key: 'hoba',
    what: 'A HOBA signature that does not verify, or a reused (kid, ' +
      'challenge, nonce)',
    answer: '401. The signature is really verified — RSA-SHA256 over RFC ' +
      '7486 section 5\'s length-prefixed blob — and the challenge may be ' +
      'REUSED until its max-age, so what is refused as a replay is the ' +
      'triple and not the challenge.' },
  { key: 'otherScheme',
    what: 'A credential in a scheme this service does not offer',
    answer: '401 naming the ones it does. An access token in the query ' +
      'string is refused separately, by the same check /oauth2/userinfo ' +
      'uses.' },
  { key: 'meAlias',
    what: 'GET /Me with no credential, or POST /Me',
    answer: '501 — the alias is unavailable rather than the resource ' +
      'missing. A credential naming somebody with no entry gets 404.' },
  { key: 'refusedUsername',
    what: 'A userName of "{{username}}"',
    answer: '400 invalidValue — the same reserved value the password grant, ' +
      'WS-Trust, the WS-Federation sign-in screen and every LDAP bind here ' +
      'refuse.' },
  { key: 'duplicate',
    what: 'A second user with a userName somebody already has',
    answer: '409 uniqueness.' },
  { key: 'specialCharacter',
    what: 'A userName or displayName carrying an RFC 4514 special character ' +
      '(a comma, a quote, a plus, a hash, a semicolon, an equals, an angle ' +
      'bracket or a backslash)',
    answer: '400 invalidValue — the entry\'s DN is built from the name, so ' +
      'a name carrying one would produce an entry the other doors cannot ' +
      'name. It is the SAME refusal the console and the management API ' +
      'give, from the same rule; an ldapadd can still create such an entry ' +
      'with the escaping written out.' },
  { key: 'dnShaped',
    what: 'A userName that is DN-shaped or DID-shaped',
    answer: '400 invalidValue — an entry named by a distinguished name gets ' +
      'here by presenting a client certificate and one named by a ' +
      'decentralized identifier by presenting that, so there is nothing to ' +
      'create one from by hand. Also the console\'s and the management ' +
      'API\'s answer, from the same function.' },
  { key: 'unknownId', what: 'An id that names nothing', answer: '404.' },
  { key: 'badFilter',
    what: 'A filter this server cannot evaluate',
    answer: '400 invalidFilter — refused rather than answered with an empty ' +
      'list, because "no results" and "I could not read your filter" are ' +
      'different answers.' },
  { key: 'meMethod', what: 'Any method on /Me', answer: '501.' }
].map(function (row) {
  return Object.freeze(row);
}));

// The three sentences besides: the store, the identifier, the mapping.
const DESCRIPTION_PROSE = Object.freeze({
  store: 'The embedded LDAP directory in this process. There is no second ' +
    'store and no cache: a SCIM POST and an ldapadd write the same entry, ' +
    'and a person provisioned here appears on /admin/users, in an ' +
    'ldapsearch, and in the attributes their access token carries.',
  identifiersWhy: 'RFC 7643 section 3.1 asks for an opaque, ' +
    'server-assigned, unique identifier that is never reassigned. It was ' +
    'the entry\'s DN until 2026-09-14, and a rename reassigned it. The ' +
    'entryUUID is assigned when the entry is created, survives a rename, ' +
    'and is the same value a person\'s token carries in `sub` as ' +
    'urn:uuid:<value>. A DN presented as an id still resolves, for a client ' +
    'that stored one before the change. Member and manager values are ids ' +
    'too, and are stored as the DNs LDAP holds.',
  mapping: 'Which LDAP attribute each SCIM member is. The whole table, with ' +
    'the schema document that defines each attribute, is on /admin/scim.'
});

// The routes whose answers carry the scim namespace's prose (#543).
const PROSE_ROUTES = ['/admin-api/scim', '/admin-api/scim/monitor'];

/**
 * SCIM 2.0 (RFC 7642, 7643, 7644) at `/scim/v2`, on scimmy, provisioning into
 * the embedded LDAP directory with no store of its own.
 */
class Scim {
  /**
   * The base path, `/scim/v2`. Not a setting: it is baked into every
   * `meta.location` a client stores.
   */
  static readonly BASE = BASE;
  /**
   * The one user name SCIM refuses, `invalid`, beside the one refused password.
   */
  static readonly REFUSED_USERNAME = REFUSED_USERNAME;
  /**
   * The routes whose answers carry this module's prose (#543).
   */
  static readonly PROSE_ROUTES = PROSE_ROUTES;

  /**
   * Extracts this module's part of the scim namespace (#543 phase 2b): the
   * sentences `description()` reads out of its tables, and its templates.
   * Static, so that extracting the namespace builds no instance.
   *
   * @returns key → English
   */
  static prose(): Record<string, string> {
    helpers.log.debug("Entering Scim.prose().");
    const harvest = serverProse.harvest;
    const out: Record<string, string> = Object.assign({},
      harvest('scim.doesNotDo', DOES_NOT_DO, Object.keys(DOES_NOT_DO)),
      harvest('scim.endpoints', ENDPOINT_WHAT, Object.keys(ENDPOINT_WHAT)),
      harvest('scim.negatives', REACHABLE_NEGATIVES, ['what', 'answer']),
      harvest('scim.description', DESCRIPTION_PROSE,
              Object.keys(DESCRIPTION_PROSE)));
    helpers.log.debug("Leaving Scim.prose(). " + Object.keys(out).length);
    return out;
  }

  /**
   * Builds the SCIM surface from the modules it reads.
   *
   * @param deps - the modules the composition root passes
   */
  constructor(private readonly deps: ScimDeps) {
    deps.log.debug("Entering Scim.constructor().");
    deps.log.debug("Leaving Scim.constructor().");
  }

  // What the composition root passes, from the real modules.
  /**
   * Returns the dependencies built from the real modules.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): ScimDeps {
    helpers.log.debug("Entering Scim.defaultDeps().");
    helpers.log.debug("Leaving Scim.defaultDeps().");
    return {
      SCIMMY: SCIMMY,
      log: helpers.log,
      xmlEscape: helpers.xmlEscape,
      baseUrlOf: helpers.baseUrlOf,
      validation: validation,
      config: config,
      stats: stats,
      audit: audit,
      directory: directory,
      createClaims: createClaims,
      scimAuth: scimAuth,
      scimMap: scimMap,
      federation: federation,
      fedLinks: fedLinks,
      parseBody: helpers.parseBody,
      errorCodes: errorCodes,
      adminConsole: adminConsole,
      realmSchema: new ScimRealmSchema(ScimRealmSchema.defaultDeps(SCIMMY)),
      agentResource: new ScimAgents(ScimAgents.defaultDeps(SCIMMY))
    };
  }

  /**
   * Says whether SCIM is on (`scim.enabled`).
   *
   * @returns true unless it is turned off
   */
  enabled(): boolean {
    const { log, config } = this.deps;
    log.debug("Entering Scim.enabled().");
    log.debug("Leaving Scim.enabled().");
    return config.value('scim.enabled') !== false;
  }

  // Whether a SCIM create fills in what the client did not send
  // (`scim.inventOnCreate`, #206). Development mode only: createUser() and
  // the credential-claim fill both stop at mode.inventsClaimValues() in
  // product, whatever this answers.
  private inventOnCreate(): boolean {
    const { log, config } = this.deps;
    log.debug("Entering Scim.inventOnCreate().");
    log.debug("Leaving Scim.inventOnCreate().");
    return config.value('scim.inventOnCreate') !== false;
  }

  private maxResults(): number {
    const { log, config } = this.deps;
    log.debug("Entering Scim.maxResults().");
    log.debug("Leaving Scim.maxResults().");
    return config.value('scim.maxResults');
  }

  private bulkMaxOperations(): number {
    const { log, config } = this.deps;
    log.debug("Entering Scim.bulkMaxOperations().");
    log.debug("Leaving Scim.bulkMaxOperations().");
    return config.value('scim.bulkMaxOperations');
  }

  private bulkMaxPayloadSize(): number {
    const { log, config } = this.deps;
    log.debug("Entering Scim.bulkMaxPayloadSize().");
    log.debug("Leaving Scim.bulkMaxPayloadSize().");
    return config.value('scim.bulkMaxPayloadSize');
  }

  // ---------------------------------------------------------------------------
  // WHAT THIS SERVER SAYS IT CAN DO.
  //
  // SCIMMY.Config is what builds the ServiceProviderConfig document, and it is
  // the ONE place those capabilities are stated — the handlers below carry no
  // second opinion about whether filtering works. Same arrangement
  // `authorization_servers.js` has for the OAuth metadata and there for the
  // same reason: a document that IS the server cannot drift from it.
  //
  // **IT IS APPLIED TWICE AND THAT IS WHAT KEEPS THREE SETTINGS RUNTIME.** Once
  // here, so the capabilities are right before the first request arrives, and
  // again at the top of the ServiceProviderConfig handler, so that a change
  // made at /admin/config reaches the published document. Without the second
  // call `scim.maxResults` would be enforced live (queryParams() reads it per
  // request, which is the rule for a runtime setting) while the document went
  // on advertising the number this process started with — a captured `const` in
  // disguise, and the exact silent disagreement config.js's header warns about.
  //
  // It is one FUNCTION called twice rather than two `set()` calls, because two
  // would be two doors to one set of capabilities, which is the mistake rule 5
  // exists for in miniature.
  // ---------------------------------------------------------------------------
  /**
   * States this server's capabilities to scimmy, which builds the
   * ServiceProviderConfig document from them.
   *
   * Applied at load and again on every ServiceProviderConfig request, so a
   * change to a runtime setting reaches the published document.
   *
   * @param base - the base URL the document's locations are built on
   */
  applyCapabilities(base?: string): void {
    const { log, scimAuth, SCIMMY } = this.deps;
    log.debug("Entering Scim.applyCapabilities(). base=" + (base || '(none ' +
                                                                    'yet)'));
    SCIMMY.Config.set({
      patch: true,
      bulk: { supported: true, maxOperations: this.bulkMaxOperations(),
              maxPayloadSize: this.bulkMaxPayloadSize() },
      filter: { supported: true, maxResults: this.maxResults() },
      changePassword: false,
      sort: true,
      etag: false
    });
    // -------------------------------------------------------------------------
    // THE SCHEMES, AND THE RESET IN FRONT OF THEM WHICH IS NOT OPTIONAL.
    //
    // `authenticationSchemes` is the one configuration property scimmy treats
    // as CUMULATIVE: `set` PUSHES onto the array, and only an empty value
    // clears it. This function is deliberately called more than once — at
    // require time and again at the top of the ServiceProviderConfig handler,
    // so that a scheme turned off at /admin/config disappears from the
    // published document — so without the reset the array would grow by four
    // every time somebody read the document, and a client would be handed the
    // same scheme fourteen times with nothing in the code looking wrong.
    //
    // Only the CANONICAL-TYPED schemes go through here; the other three are
    // appended to the serialised document by the handler below. The reason is
    // scimmy's, and it is a correct reading of RFC 7643 rather than a defect —
    // see schemesForConfig() in scim_auth.ts.
    // -------------------------------------------------------------------------
    SCIMMY.Config.set('authenticationSchemes', []);
    const schemes = scimAuth.schemesForConfig(base || '');
    if (schemes.length) {
      SCIMMY.Config.set('authenticationSchemes', schemes);
    }
    log.debug("Leaving Scim.applyCapabilities(). " + schemes.length +
              " canonical scheme(s).");
  }

  // ---------------------------------------------------------------------------
  // The location prefix for `meta.location` and the Location header.
  //
  // Built from the request the way every other URL in this service is — through
  // baseUrlOf(), which honours a forwarded header only when global.trustProxy
  // says to. Do not pin a scheme or a host here: this service answers correctly
  // as localhost, as `sts` on a compose network and through a published port
  // because nothing in it is told which, and a SCIM `meta.location` pointing at
  // the wrong one is a URL a provisioning client will store and keep using.
  // ---------------------------------------------------------------------------
  private locationPrefix(req: ScimRequest, type: string): string {
    const { log, baseUrlOf } = this.deps;
    log.debug("Entering Scim.locationPrefix().");
    log.debug("Leaving Scim.locationPrefix().");
    return baseUrlOf(req) + BASE + '/' + type + '/';
  }

  // How long this request took, in milliseconds, or null when nothing stamped
  // it. NULL AND NOT ZERO: admin_stats.js counts a call with no duration
  // towards the call total and towards nothing else, so an unstamped path shows
  // up as a smaller latency sample rather than as a fast request. The only
  // unstamped path today would be a sender called from outside handle(), which
  // is a thing this file does not do and this function is what keeps honest if
  // it ever does.
  private elapsedFor(req: ScimRequest): number | null {
    const { log } = this.deps;
    log.debug("Entering Scim.elapsedFor().");
    const started = req && req.scimStartedAt;
    log.debug("Leaving Scim.elapsedFor().");
    return typeof started === 'number' ? Date.now() - started : null;
  }

  // ---------------------------------------------------------------------------
  // A SCIM ERROR, WHICH IS THE ONE THING A MOCK MUST GET EXACTLY RIGHT.
  //
  // RFC 7644 section 3.12: a JSON object with the Error schema URN, the HTTP
  // status AS A STRING, and an optional `scimType` from a closed list. The
  // status being a string is the detail everybody gets wrong and every client
  // checks.
  //
  // It is built through SCIMMY.Messages.ErrorResponse rather than by hand so
  // that the shape comes from the same library that produced the error, and the
  // counting happens HERE — one place, at the moment an answer goes out —
  // rather than at each handler, which is the reasoning that keeps signJwt()
  // the single token counter.
  // ---------------------------------------------------------------------------
  // The code for the condition a SCIM error below was thrown for, carried on
  // the Types.Error itself under the non-enumerable Symbol errorCodes.mark()
  // uses. scimmy rethrows a Types.Error untouched and ErrorResponse serialises
  // only schemas, status, scimType and detail, so the body is unchanged.
  private readonly coded = (code: string, error: any): any => {
    const { log, errorCodes } = this.deps;
    log.debug("Entering Scim.coded().");
    log.debug("Leaving Scim.coded().");
    return errorCodes.mark(error, code);
  };

  // ---------------------------------------------------------------------------
  // A SECURITY ADMINISTRATOR'S WRITE OVER SCIM (#645, 2026-11-02). SCIM is a
  // door onto the same directory the management API and the LDAP socket
  // guard (`common/security_operations.ts`, `ldap_server.js`'s
  // `securityNeedOf()`), and it reaches two of the things only a Security
  // Administrator may change: the role's GROUP (a PATCH adding a member is a
  // grant) and the User of a person who HOLDS the role (a password, an
  // `active: false`, a delete). The caller passes when it holds the role — a
  // person on the roster of the realm, an application that is a member of
  // SECURITY_ADMIN — and is refused 403 otherwise. An unauthenticated caller
  // (development's permissive SCIM) is asked nothing, as it is asked nothing
  // anywhere else on this surface.
  // ---------------------------------------------------------------------------
  private securityRefusal(req: ScimRequest, what: string): any {
    const { log, SCIMMY } = this.deps;
    const { coded } = this;
    log.debug("Entering Scim.securityRefusal().");
    const decision: any = (req && (req as any).scimAuth) || null;
    if (!decision || decision.anonymous || !decision.principal) {
      log.debug("Leaving Scim.securityRefusal(). Nobody to ask.");
      return null;
    }
    const name = String(decision.principal);
    let holds = false;
    try {
      holds = decision.isClient
        ? roles.rolesOf({ kind: 'application', name: name,
                          authenticated: true })
            .indexOf(SecurityOperations.REGISTER_ROLE) >= 0
        : adminRbac.holdsSecurity(name, realms.currentId());
    } catch (e) {
      // A roster that cannot be read holds nobody: this is a refusal, and
      // it does not open because the directory failed.
      log.debug("Caught in Scim.securityRefusal(): " +
                ((e && e.message) || e));
      holds = false;
    }
    if (holds) {
      log.debug("Leaving Scim.securityRefusal(). A Security Administrator.");
      return null;
    }
    log.info('scim: refusing ' + name + ': ' + what + ' is a Security ' +
             'Administrator\'s change.');
    log.debug("Leaving Scim.securityRefusal(). Refused.");
    return coded('STS-SCIM-0086', new SCIMMY.Types.Error(403, null,
      'Only a Security Administrator may ' + what + '. "' + name + '" does ' +
      'not hold SECURITY_ADMIN: a person is granted it on /admin/rbac, an ' +
      'application is made a member of the role on /admin/roles.'));
  }

  // Whether a person's entry holds the Security Administrator's role, in the
  // realm being served.
  private entryHoldsSecurity(entry: any): boolean {
    const { log, directory } = this.deps;
    log.debug("Entering Scim.entryHoldsSecurity().");
    let holds = false;
    try {
      holds = !!entry && adminRbac.holdsSecurity(
        String(directory.usernameOfEntry(entry) || ''), realms.currentId());
    } catch (e) {
      // Not knowing whether they hold it treats them as holding it: the
      // refusal is the safe answer about somebody's account.
      log.debug("Caught in Scim.entryHoldsSecurity(): " +
                ((e && e.message) || e));
      holds = !!entry;
    }
    log.debug("Leaving Scim.entryHoldsSecurity(). " + holds);
    return holds;
  }

  // Whether a group name is the Security Administrator's group.
  private isSecurityGroup(name: unknown): boolean {
    const { log, config } = this.deps;
    log.debug("Entering Scim.isSecurityGroup().");
    const wanted = String(config.value(
      SecurityOperations.SECURITY_GROUP_SETTING) || '').trim().toLowerCase();
    log.debug("Leaving Scim.isSecurityGroup().");
    return !!wanted && String(name || '').trim().toLowerCase() === wanted;
  }

  // ---------------------------------------------------------------------------
  // ADMINISTRATORS ARE NOT WRITTEN OVER SCIM, BY DEFAULT (#2733, rcbj
  // 2026-12-14). A SCIM client of this realm — another realm's outbound
  // client, a provisioning product — must not be able to make somebody an
  // administrator here, change one or remove one: a PATCH adding a member to
  // `admin.writeGroup` was a console grant (`admin-ui/CLAUDE.md` 8a's fourth
  // door), and a PUT of an administrator's User could disable them or take
  // their name. So, while `scim.protectAdministrators` is on (the default,
  // per realm), every write of a console role GROUP — create, PUT, PATCH,
  // delete, and a create or rename whose displayName is a role group's cn —
  // and every update or delete of the USER of a person who holds a console
  // role here or is the realm's bootstrap administrator is refused 403,
  // `STS-SCIM-0091`, from EVERY caller, a Security Administrator included:
  // the console, `/admin-api` and LDAP are where administrators are made.
  // Inside a Bulk each operation reaches the same handlers. Reads are
  // unchanged. Not knowing whether an entry holds a role treats it as
  // holding it (#645's rule). Off, the writes are #645's again.
  // ---------------------------------------------------------------------------
  private protectsAdministrators(): boolean {
    const { log, config } = this.deps;
    log.debug("Entering Scim.protectsAdministrators().");
    log.debug("Leaving Scim.protectsAdministrators().");
    return config.value('scim.protectAdministrators') !== false;
  }

  // ---------------------------------------------------------------------------
  // THE PROTECTED FIELDS OVER SCIM (#2971, rcbj's option (c), 2026-12-19). A
  // change to a field the model marks `@protectedField` — a Group's members
  // or displayName, a User's userName or name — needs a caller holding
  // ADMIN_WRITE: a provisioning APPLICATION holds it as a member of the
  // realm's ADMIN_WRITE role (#2733's arrangement for SECURITY_ADMIN), a
  // person on the realm's roster. Creating a resource and changing its
  // ordinary fields stay under `scim:write`. Development's unauthenticated
  // SCIM may create and change ordinary fields, and is refused a protected
  // one: nobody is asking, so nobody holds the role. Asked at the write
  // (`ProtectedFields.holds()`), so a membership taken away while a request
  // waits is taken away for its write.
  // ---------------------------------------------------------------------------
  private writePrincipal(req: ScimRequest): any {
    const { log } = this.deps;
    log.debug("Entering Scim.writePrincipal().");
    const decision: any = (req && (req as any).scimAuth) || null;
    const anonymous = !decision || decision.anonymous || !decision.principal;
    const name = anonymous ? '' : String(decision.principal);
    const isClient = !anonymous && !!decision.isClient;
    const realm = realms.currentId();
    const caller = this.callerActor(req);
    log.debug("Leaving Scim.writePrincipal().");
    return {
      door: 'scim',
      who: name,
      limits: caller ? require('../common/agent_limits').guard(caller) :
        undefined,
      holdsAdminWrite: function (): boolean {
        if (anonymous) {
          return false;
        }
        if (isClient) {
          return roles.rolesOf({ kind: 'application', name: name,
                                 authenticated: true })
            .indexOf('ADMIN_WRITE') >= 0;
        }
        const held = adminRbac.rolesOf(name, realm);
        return !!held && held.write === true && held.open !== true;
      }
    };
  }

  // The 403 for a write the directory refused because it changed a
  // protected field (#2971): see writePrincipal().
  private protectedRefusal(req: ScimRequest, written: any): any {
    const { log, SCIMMY } = this.deps;
    const { coded } = this;
    log.debug("Entering Scim.protectedRefusal().");
    const decision: any = (req && (req as any).scimAuth) || null;
    const who = decision && !decision.anonymous && decision.principal
      ? String(decision.principal) : '';
    log.debug("Leaving Scim.protectedRefusal().");
    return coded('STS-SCIM-0093', new SCIMMY.Types.Error(403, null,
      ((written && written.errors && written.errors[0]) ||
       'This change reaches a protected field.') + ' ' +
      (who ? 'Make "' + who + '" a member of ADMIN_WRITE on /admin/roles ' +
             '(POST /admin-api/roles/add-member), or leave the field out.'
           : 'An unauthenticated caller holds no role: authenticate as a ' +
             'provisioning application that is a member of ADMIN_WRITE.')));
  }

  // The 403 for a write that would give an administrator role while
  // two-person approval is on (#3279). THE CODE REACHES THE AUDIT LOG BY THE
  // REQUEST'S OWN ROW, except inside a Bulk: its answer is a 200 and its row
  // carries no operation's code, so the refusal is written down here.
  private twoPersonRefusal(req: ScimRequest, action: string,
                           refused: any): any {
    const { log, audit, SCIMMY } = this.deps;
    const { coded } = this;
    log.debug("Entering Scim.twoPersonRefusal().");
    if (/\/Bulk\/?$/i.test(String((req && (req as any).path) || ''))) {
      audit.audit({
        action: action, outcome: 'refused', errorCode: 'STS-SCIM-0097',
        actor: (req && req.scimAuth && req.scimAuth.principal) || '',
        protocol: 'SCIM', channel: 'http', target: String(refused.dn || ''),
        summary: 'SCIM was refused a write that would give an ' +
                 'administrator role while two-person approval is on',
        reason: refused.errors[0]
      });
    }
    log.debug("Leaving Scim.twoPersonRefusal().");
    return coded('STS-SCIM-0097',
                 new SCIMMY.Types.Error(403, null, refused.errors[0]));
  }

  // The 403 for a write of an administrator or a role group (#2733).
  private administratorRefusal(req: ScimRequest, what: string): any {
    const { log, errorCodes, SCIMMY } = this.deps;
    const { coded } = this;
    log.debug("Entering Scim.administratorRefusal().");
    const decision: any = (req && (req as any).scimAuth) || null;
    log.info(errorCodes.tag('STS-SCIM-0091') + 'scim: refusing ' +
             String((decision && decision.principal) || 'a caller') + ': ' +
             what + ' (scim.protectAdministrators).');
    log.debug("Leaving Scim.administratorRefusal().");
    return coded('STS-SCIM-0091', new SCIMMY.Types.Error(403, null,
      'This realm does not let SCIM ' + what + ': administrators and the ' +
      'groups that confer this service\'s roles are managed on the ' +
      'console, /admin-api or LDAP, never over SCIM ' +
      '(scim.protectAdministrators).'));
  }

  // Whether a person's entry administers the realm being served: a console
  // role by membership, or its bootstrap administrator (#2733).
  private entryAdministers(entry: any): boolean {
    const { log, directory } = this.deps;
    log.debug("Entering Scim.entryAdministers().");
    let holds = false;
    try {
      holds = !!entry && adminRbac.administers(
        String(directory.usernameOfEntry(entry) || entry.dn || ''),
        realms.currentId()).length > 0;
    } catch (e) {
      // Not knowing treats them as holding (#645's rule): the refusal is
      // the safe answer about somebody's account.
      log.debug("Caught in Scim.entryAdministers(): " +
                ((e && e.message) || e));
      holds = !!entry;
    }
    log.debug("Leaving Scim.entryAdministers(). " + holds);
    return holds;
  }

  // Whether any of the names given is a group that confers one of this
  // service's own roles in the realm — the console's three, and every
  // other built-in or native role's (`roles.roleGroupOf()`, #2733); a name
  // that cannot be asked about is treated as one.
  private isRoleGroup(names: unknown[]): boolean {
    const { log } = this.deps;
    log.debug("Entering Scim.isRoleGroup().");
    let answer = false;
    try {
      answer = names.some(function (name) {
        return !!String(name == null ? '' : name).trim() &&
          !!roles.roleGroupOf(String(name));
      });
    } catch (e) {
      log.debug("Caught in Scim.isRoleGroup(): " + ((e && e.message) || e));
      answer = true;
    }
    log.debug("Leaving Scim.isRoleGroup(). " + answer);
    return answer;
  }

  // The cn of a group entry, or the first RDN's value.
  private groupCnOf(entry: any, dn: string): string {
    const { log } = this.deps;
    log.debug("Entering Scim.groupCnOf().");
    const group = Classes.Group.fromEntry((entry && entry.attributes) || {});
    const rdn = String(dn || '').split(',')[0] || '';
    log.debug("Leaving Scim.groupCnOf().");
    return group.name !== undefined ? group.name
                                    : rdn.slice(rdn.indexOf('=') + 1);
  }

  // ---------------------------------------------------------------------------
  // AN AGENT DOES NOT ADMINISTER THE REGISTER (#3028).
  //
  // `/admin-api/agents` refuses that caller with STS-AGENT-0004 and the
  // sentence above. This door is the same refusal, and only for a write
  // or a delete whose entry's immediate parent RDN is exactly
  // `ou=agents`. There is no Agent resource. A User is a person under
  // `ou=users`, and a Group create is `cn=<name>,ou=groups`, so every
  // write those paths name today is not this question — a person's
  // `active: false` included. `ou=agentsmith`, `ou=secret-agents` and a
  // later `ou=agents` are not that RDN. A child of `ou=agents,ou=spiffe`
  // has it, and is the same question.
  //
  // THE CALLER is judged by the register itself, `Agents.actorIsAgent()`,
  // the function `/admin-api/agents` asks. It was a copy here until it
  // missed the agent a delegated token acts for. An application is not an
  // agent because its kind is application. Identity is not authority. A credential
  // confers none: this refusal issues nothing. The code is marked on the
  // error and is not in the JSON.
  // ---------------------------------------------------------------------------
  /**
   * The self-administration refusal for a DN under `ou=agents`, or null
   * when the write is not one.
   *
   * A person, a group under `ou=groups`, and any other parent are null,
   * before the caller is asked. An agent caller of an agent entry is
   * 403, `STS-AGENT-0004`.
   *
   * @param req - the request, whose `scimAuth` is the caller
   * @param dn - the distinguished name about to be written or deleted
   * @returns the SCIM error to throw, or null
   */
  agentRegisterRefusal(req: ScimRequest, dn: unknown): any {
    const { log, SCIMMY } = this.deps;
    const { coded } = this;
    log.debug("Entering Scim.agentRegisterRefusal().");
    if (!this.agentEntryDn(dn)) {
      log.debug("Leaving Scim.agentRegisterRefusal(). Not an agent.");
      return null;
    }
    let agent = false;
    try {
      agent = this.callerIsAgent(req);
    } catch (e) {
      // The register could not be read. An agent entry is refused
      // rather than written: not knowing is not a grant.
      log.debug("Caught in Scim.agentRegisterRefusal(): " +
        ((e && e.message) || e));
      agent = true;
    }
    if (!agent) {
      log.debug("Leaving Scim.agentRegisterRefusal(). Not the caller.");
      return null;
    }
    const refused = coded('STS-AGENT-0004',
      new SCIMMY.Types.Error(403, null, NOT_ADMIN));
    log.debug("Leaving Scim.agentRegisterRefusal(). Refused.");
    return refused;
  }

  // ---------------------------------------------------------------------------
  // NOR DOES IT CHANGE WHO ANSWERS FOR IT (#3028, rcbj 2026-12-23): the
  // people and groups that are its owner, sponsor or operator. The
  // access-control policy's answer, asked by `common/agent_stewards.ts`
  // before anything is written, whatever verb or Bulk operation it came by.
  // ---------------------------------------------------------------------------
  /**
   * The refusal of an agent's write of a person or a group, or null.
   *
   * @param req - the request, whose `scimAuth` is the caller
   * @param kind - `directory-person` or `directory-group`
   * @param act - `create`, `update` or `delete`
   * @param dn - the entry as it is, or as a create would name it
   * @returns the SCIM error to throw, or null
   */
  private stewardRefusal(req: ScimRequest,
                         kind: 'directory-person' | 'directory-group',
                         act: 'create' | 'update' | 'delete',
                         dn: string): any {
    const { log, SCIMMY, errorCodes } = this.deps;
    log.debug("Entering Scim.stewardRefusal(). " + act);
    const actor = this.callerActor(req);
    const refused = actor ? require('../common/agent_stewards').refusal({
      actor: actor, kind: kind, act: act, dn: dn, door: 'scim' }) : null;
    if (!refused) {
      log.debug("Leaving Scim.stewardRefusal(). Not refused.");
      return null;
    }
    log.info(errorCodes.tag(errorCodes.codeOf(refused)) + 'scim: refusing ' +
             String(actor.name || actor.clientId) + ' to ' + act + ' ' + dn +
             '.');
    log.debug("Leaving Scim.stewardRefusal(). Refused.");
    // error-code: none — the policy's own code, carried by coded()
    return this.coded(errorCodes.codeOf(refused),
      new SCIMMY.Types.Error(403, null, refused.errors.join(' ')));
  }

  /**
   * Whether the immediate parent RDN is exactly `ou=agents`.
   *
   * The second RDN decides. `ou=agentsmith`, `ou=secret-agents` and a
   * later `ou=agents` are not it. The container itself is not an entry.
   *
   * @param dn - a distinguished name, or anything else
   * @returns true when that parent RDN is `ou=agents`
   */
  private agentEntryDn(dn: unknown): boolean {
    const { log } = this.deps;
    log.debug("Entering Scim.agentEntryDn().");
    const text = String(dn == null ? '' : dn).trim();
    const parts = this.dnRdns(text);
    let yes = false;
    if (parts.length >= 2) {
      yes = this.rdnKey(parts[1]) === 'ou=agents';
    }
    log.debug("Leaving Scim.agentEntryDn(). " + yes);
    return yes;
  }

  /**
   * Whether this caller is an agent, or speaks for one: `/admin-api`'s own
   * question, `Agents.actorIsAgent()`, asked of what this door verified.
   *
   * That includes the agent a delegated token was issued to act as and
   * every actor in its `act` chain, each outside issuer's subject as the
   * pair. An empty caller is nobody.
   *
   * @param req - the request
   * @returns true when the caller resolves to an agent
   */
  private callerIsAgent(req: ScimRequest): boolean {
    const { log } = this.deps;
    log.debug("Entering Scim.callerIsAgent().");
    const actor = this.callerActor(req);
    // Loaded at the call. agents.ts registers nothing, and requiring
    // it from the top of this file is not what the write is asking.
    const agents = require('../common/agents');
    const yes = !!actor && agents.actorIsAgent(actor);
    log.debug("Leaving Scim.callerIsAgent(). " + yes);
    return yes;
  }

  // The caller as `Agents.actorIsAgent()` takes one, or null for nobody.
  private callerActor(req: ScimRequest): any {
    const { log } = this.deps;
    log.debug("Entering Scim.callerActor().");
    const decision: any = (req && req.scimAuth) || null;
    if (!decision || decision.anonymous) {
      log.debug("Leaving Scim.callerActor(). Nobody.");
      return null;
    }
    const agents = require('../common/agents');
    const principal = String(decision.principal || '').trim();
    const clientId = String(decision.clientId || '').trim();
    log.debug("Leaving Scim.callerActor().");
    return {
      name: principal,
      kind: decision.isClient ? 'application' : 'person',
      sub: String(decision.sub || '').trim(),
      // This door verifies every credential in the realm it was sent to.
      realm: realms.currentId(),
      // A credential other than a token names its client as the principal.
      clientId: clientId || (decision.isClient ? principal : ''),
      parties: agents.Agents.partiesOf(decision.claims)
    };
  }

  /**
   * The RDNs of a DN, split on unescaped commas.
   *
   * @param dn - a distinguished name
   * @returns the RDNs, untrimmed
   */
  private dnRdns(dn: string): string[] {
    const { log } = this.deps;
    log.debug("Entering Scim.dnRdns().");
    const parts: string[] = [];
    let cur = '';
    let i = 0;
    while (i < dn.length) {
      const ch = dn.charAt(i);
      if (ch === '\\' && i + 1 < dn.length) {
        cur += ch + dn.charAt(i + 1);
        i += 2;
      } else if (ch === ',') {
        parts.push(cur);
        cur = '';
        i += 1;
      } else {
        cur += ch;
        i += 1;
      }
    }
    parts.push(cur);
    log.debug("Leaving Scim.dnRdns(). " + parts.length);
    return parts;
  }

  /**
   * One RDN as `type=value`, lower case, or empty.
   *
   * @param rdn - one RDN
   * @returns the key
   */
  private rdnKey(rdn: string): string {
    const { log } = this.deps;
    log.debug("Entering Scim.rdnKey().");
    const eq = rdn.indexOf('=');
    if (eq < 0) {
      log.debug("Leaving Scim.rdnKey(). None.");
      return '';
    }
    const type = rdn.slice(0, eq).trim().toLowerCase();
    const value = rdn.slice(eq + 1).trim().toLowerCase();
    const key = type + '=' + value;
    log.debug("Leaving Scim.rdnKey().");
    return key;
  }

  private sendScimError(req: ScimRequest, res: any, info: CallInfo,
                       ex: any): void {
    const { log, stats, errorCodes, SCIMMY } = this.deps;
    const { coded } = this;
    log.debug("Entering Scim.sendScimError(). status=" + (ex && ex.status));
    let error = (ex instanceof SCIMMY.Types.Error) ? ex
      : coded('STS-SCIM-0020',
              new SCIMMY.Types.Error(500, null,
                                     String((ex && ex.message) || ex)));
    // THIS FUNCTION MUST NOT THROW (2026-09-13). ErrorResponse refuses any
    // status outside RFC 7644 section 3.12's list and any scimType that status
    // does not allow, and this is called from a promise's `.catch()` — so a
    // throw here is an unhandled rejection and node ends the PROCESS. A
    // directory write answered 507 did exactly that: one full directory took
    // every protocol on every socket down. A status the section does not list
    // is this service's defect, so it goes out as 500 with the same detail and
    // its own code.
    let body = null;
    try {
      body = new SCIMMY.Messages.ErrorResponse(error);
    } catch (e) {
      log.debug("Caught in Scim.sendScimError(): " + ((e && e.message) || e));
      log.error(errorCodes.tag('STS-SCIM-0075') + 'scim: a SCIM error with ' +
                'status ' + error.status + ' and scimType ' +
                (error.scimType || '(none)') + ' (raised as ' +
                (errorCodes.codeOf(error) || 'no code') + ') is not one ' +
                'RFC 7644 section 3.12 allows, and was sent as 500: ' +
                ((e && e.message) || e));
      const detail = String(error.message || '');
      error = coded('STS-SCIM-0075', new SCIMMY.Types.Error(500, null, detail));
      body = new SCIMMY.Messages.ErrorResponse(error);
    }
    const text = JSON.stringify(body, null, 2);
    stats.recordScim({ operation: info.operation,
                       resourceType: info.resourceType,
                       status: error.status, ok: false,
                       scimType: error.scimType,
                       // Which scheme got this far. A refusal from the
                       // authentication gate has none by definition, and is
                       // counted as `refused` rather than being attributed to
                       // whatever the caller attempted — the status and
                       // scimType tables beside it already say what happened.
                       authScheme: (req.scimAuth && req.scimAuth.ok &&
                                    req.scimAuth.scheme) || 'refused',
                       // WHO, only when the gate BELIEVED them. A refusal often
                       // carries a name — Basic and Digest both put one on the
                       // wire — and attributing traffic to an identity this
                       // service declined to accept is the one mistake
                       // /admin/scim/monitor could make that would matter. See
                       // the note on `clients` in admin_stats.js.
                       principal: (req.scimAuth && req.scimAuth.ok &&
                                   req.scimAuth.principal) || '',
                       isClient: !!(req.scimAuth && req.scimAuth.ok &&
                                    req.scimAuth.isClient),
                       ms: this.elapsedFor(req), bytes: Buffer.byteLength(text),
                       method: req.method, path: req.path });
    // The code the throw site named. A Types.Error with none was raised inside
    // scimmy itself — its own schema coercion, filter parser or Bulk limits.
    errorCodes.mark(res, errorCodes.codeOf(error) ||
      (error.status >= HttpStatus.INTERNAL_SERVER_ERROR ? 'STS-SCIM-0022' :
       'STS-SCIM-0021'));
    // end() rather than send() — see the note on sendScim().
    res.status(error.status)
       .type('application/scim+json')
       .set('Cache-Control', 'no-store')
       .end(text);
    log.debug("Leaving Scim.sendScimError(). " + error.status + " " +
              (error.scimType || '(no scimType)') + ": " + error.message);
  }

  // ---------------------------------------------------------------------------
  // A SUCCESSFUL SCIM ANSWER.
  //
  // `res.end()` rather than `res.send()`, and that is not a micro-optimisation:
  // express computes a weak ETag for every `send()` body, and this server
  // ADVERTISES `etag: {supported: false}` in its ServiceProviderConfig. A
  // document that says there is no version control, on responses carrying a
  // version, is exactly the drift building the document out of SCIMMY.Config
  // was meant to prevent — and a client that noticed the header and started
  // sending `If-Match` would get its precondition ignored, which is the worst
  // of the three possible behaviours. `app.set('etag', false)` would have fixed
  // it too and would have turned the header off for the whole service, which is
  // not this module's call to make.
  // ---------------------------------------------------------------------------
  private sendScim(req: ScimRequest, res: any, info: CallInfo,
                   status: number, body: unknown, location?: string): void {
    const { log, stats } = this.deps;
    log.debug("Entering Scim.sendScim(). status=" + status);
    // Serialised BEFORE it is counted, because the counter reports how many
    // bytes went back and there is no way to know that from the object. It is
    // the same string res.end() is handed below — built once, so the figure on
    // /admin/scim/monitor is the payload rather than an estimate of it.
    const text = body === undefined ? '' :
      JSON.stringify(this.forTheWire(body), null, 2);
    stats.recordScim({ operation: info.operation,
                       resourceType: info.resourceType,
                       status: status, ok: true, scimType: '',
                       authScheme: (req.scimAuth &&
                                    req.scimAuth.scheme) || 'anonymous',
                       // The authenticated principal, which is what
                       // /admin/scim/monitor counts distinct clients by. Empty
                       // on a discovery call, where it is counted as anonymous
                       // rather than as a client with no name.
                       principal: (req.scimAuth &&
                                   req.scimAuth.principal) || '',
                       isClient: !!(req.scimAuth && req.scimAuth.isClient),
                       ms: this.elapsedFor(req), bytes: Buffer.byteLength(text),
                       method: req.method, path: req.path });
    if (location) {
      res.set('Location', location);
    }
    res.status(status)
       .type('application/scim+json')
       .set('Cache-Control', 'no-store')
       .end(text);
    log.debug("Leaving Scim.sendScim(). " + status + ".");
  }

  // ---------------------------------------------------------------------------
  // A startIndex PAST THE END IS AN EMPTY PAGE (#354, RFC 7644 3.4.2.4).
  //
  // scimmy's ListResponse offsets its array only when
  // `Resources.length >= startIndex`. A startIndex past totalResults fails
  // that test, so the page is the FIRST rows again — or the first `count`
  // of them, when count is smaller than the list — while startIndex and
  // totalResults say the page is past the end. A client that pages until
  // an empty page then loops, and one that counts what it received sees
  // the same people twice. Found on testidp: four names, startIndex 5 and
  // 100, both answered with those four.
  //
  // The page past the end has no results. Resources is empty and
  // itemsPerPage, the number returned, is 0. The requested startIndex
  // stays, and totalResults stays the size of the match. An empty match
  // is the same rule: nothing is at index 1, so itemsPerPage is 0 rather
  // than the count that was asked. A startIndex on the last result is
  // that one row, and ListResponse already sliced it. Users, Groups and
  // every .search leave through forTheWire(), so this is the one place.
  //
  // AND EVERY PAGE'S itemsPerPage IS WHAT IT RETURNED (rcbj on #695,
  // 2026-11-04). scimmy echoes the `count` that was asked, so a short page
  // inside the match — four names, count 10, startIndex 3 — said 10 while
  // it carried two. RFC 7644 section 3.4.2 defines it as "the number of
  // resources returned in a list response page"; it was pinned as the echo
  // until then.
  // ---------------------------------------------------------------------------
  private emptyPagePastTheEnd(plain: any): void {
    const { log } = this.deps;
    log.debug("Entering Scim.emptyPagePastTheEnd().");
    const start = Number(plain.startIndex);
    const total = Number(plain.totalResults);
    if (Number.isInteger(start) && Number.isInteger(total) &&
        start > total) {
      plain.Resources = [];
      plain.itemsPerPage = 0;
      log.debug("Leaving Scim.emptyPagePastTheEnd(). Past " + total + ".");
      return;
    }
    if (Array.isArray(plain.Resources) && plain.itemsPerPage !== undefined) {
      plain.itemsPerPage = plain.Resources.length;
    }
    log.debug("Leaving Scim.emptyPagePastTheEnd().");
  }

  // ---------------------------------------------------------------------------
  // EVERY USER AND GROUP LEAVES PRUNED (#206).
  //
  // The egress handlers pad every multi-valued and complex member for
  // scimmy's filter matcher (scim_map.ts's toScimUser()), and only the LIST
  // path took the padding off — a single resource keeps it, deliberately,
  // because scimmy applies a PATCH to what egress returned and a valuePath
  // like `emails[type eq "work"]` runs the same matcher. So a Group read or
  // patched by id went out with `"members": []` where a list left the member
  // out: two answers for one state. RFC 7643 section 2.5 makes them
  // equivalent, and scim2-tester, reading a removed `members` back, took the
  // empty array for a removal that had not happened. Pruned HERE, on the way
  // out, where no matcher is left to need the padding: each User or Group
  // resource in the body, and nothing else — a discovery document's empty
  // `subAttributes` or `canonicalValues` is a statement, not padding.
  // ---------------------------------------------------------------------------
  private forTheWire(body: unknown): unknown {
    const { log, scimMap } = this.deps;
    log.debug("Entering Scim.forTheWire().");
    const plain: any = JSON.parse(JSON.stringify(body));
    const isResource = function (one: any): boolean {
      const type = one && one.meta && one.meta.resourceType;
      return type === 'User' || type === 'Group';
    };
    if (plain && Array.isArray(plain.Resources)) {
      // Before the prune: a page past the end is discarded whole (#354).
      this.emptyPagePastTheEnd(plain);
      plain.Resources = plain.Resources.map(function (one: any) {
        return isResource(one) ? scimMap.prune(one) : one;
      });
      log.debug("Leaving Scim.forTheWire(). A list.");
      return plain;
    }
    log.debug("Leaving Scim.forTheWire().");
    return isResource(plain) ? scimMap.prune(plain) : plain;
  }

  // ---------------------------------------------------------------------------
  // THE WRAPPER EVERY HANDLER GOES THROUGH.
  //
  // Three things happen here and each would otherwise be repeated seventeen
  // times, which is how one of them comes to be missing from the eighteenth:
  //
  //   * the OFF switch. `scim.enabled` is checked once, at the top, and answers
  //     501 rather than 404 — the routes exist, the feature is turned off, and
  //     those are different sentences to a client trying to work out whether it
  //     has the wrong URL.
  //   * the error funnel. Anything a handler throws becomes a proper SCIM error
  //     response. That matters more than it looks with scimmy in the stack:
  //     Resource#read() and #write() CATCH anything that is not a Types.Error
  //     and re-throw it as a 404 "Resource not found", so an ordinary
  //     programming mistake inside an egress handler surfaces to the client as
  //     a missing user. Logging the original here is what makes that findable.
  //   * the counting, which happens in the two senders above.
  //   * AUTHENTICATION, added last and belonging here for exactly the reason
  //     the other three do. Every SCIM route goes through this function, so
  //     this is one gate and not eighteen — and the eighteenth is the one that
  //     would have been missed. `info.need` says what the operation costs:
  //     'read', 'write', or 'none' for the discovery endpoints, which are open
  //     unless `scim.authDiscovery` says otherwise.
  //
  // The ORDER of the first two matters. The OFF switch answers before the gate,
  // so that a service with SCIM turned off says so rather than demanding a
  // credential for an endpoint that would refuse it anyway — "the feature is
  // off" and "you are not authenticated" send somebody to two different places.
  // ---------------------------------------------------------------------------
  private handle(info: CallInfo, fn: ScimHandler): ScimHandler {
    const { log, scimAuth, errorCodes, SCIMMY } = this.deps;
    const { coded } = this;
    log.debug("Entering Scim.handle().");
    log.debug("Leaving Scim.handle().");
    // THE REALM'S REGISTER OF CUSTOM ATTRIBUTES IS READ ONCE PER REQUEST
    // (#699): everything the request does, its continuations included, runs
    // inside `inRequest()`. See `scim_realm_schema.ts`.
    const realmSchema = this.deps.realmSchema;
    const inner: ScimHandler = (req, res) => {
      log.debug("Entering the SCIM " + info.operation + " handler for " +
                info.resourceType + ".");
      // WHEN THIS REQUEST STARTED, stamped here because this is the one place
      // every SCIM request passes through on the way in, exactly as the two
      // senders are the one place they pass through on the way out. A per-route
      // stamp would have been eighteen of them and the eighteenth is the one
      // that would have been missed — the same argument this function's header
      // makes about the gate. What it buys is the latency column on
      // /admin/scim/monitor; a request with no stamp is counted with NO
      // duration rather than with a zero, because a zero would pull the mean
      // down and look healthy.
      req.scimStartedAt = Date.now();
      if (!this.enabled()) {
        this.sendScimError(req, res, info,
                           coded('STS-SCIM-0001',
                                 new SCIMMY.Types.Error(501, null,
          'SCIM is turned off on this service (scim.enabled). The routes are ' +
          'registered, which is why this is a 501 and not a 404. Turn it ' +
          'back on at /admin/scim or with SCIM_ENABLED=true.')));
        log.debug("Leaving the SCIM handler. It is turned off.");
        return;
      }

      // EVERYTHING AFTER THE PLACEMENT BELOW, unchanged but for being an
      // arrow function (so `this` is still the instance) that both of the
      // placement's outcomes reach.
      const authenticateAndRun = (): any => {
      log.debug("Entering authenticateAndRun().");
      // WHO IS ASKING. scim_auth.ts decides and never touches `res`; the answer
      // is turned into SCIM's own error shape here, because what a refusal
      // LOOKS like is protocol knowledge and stays in the protocol module. The
      // headers it hands back are set either way: on a refusal they are the
      // WWW-Authenticate challenges RFC 7644 section 2 makes a SHALL (and, in
      // the DPoP nonce handshake, the DPoP-Nonce a wallet needs to retry), and
      // on success they can be the RFC 7616 Authentication-Info that lets a
      // client authenticate this server back.
      //
      // **`authenticateSpent()` SINCE 2026-09-14 (#46 section 5)**: the same
      // decision, with a Digest nonce count or a HOBA signature spent across
      // the cluster before it is accepted — which is a round trip, so the rest
      // of this gate runs when it is in.
      scimAuth.authenticateSpent(req, info.need || 'none')
        .then((decision) => {
          Object.keys(decision.headers || {}).forEach((name) => {
            res.set(name, decision.headers[name]);
          });
          // Stashed on the request rather than passed down: the handlers below
          // build their own info objects at each call site, and threading a
          // fifth argument through all of them is how one of them comes to be
          // missing it. It is read by the two senders (for the per-scheme
          // counters), by auditScim() (for the actor) and by /Me (for the
          // subject).
          req.scimAuth = decision;
          if (!decision.ok) {
            // scim_auth.ts names the condition on the decision it refused with.
            this.sendScimError(req, res, info,
              coded(errorCodes.codeOf(decision) || 'STS-SCIM-0029',
              new SCIMMY.Types.Error(decision.status, decision.scimType,
                                     decision.detail)));
            log.debug("The SCIM handler refused the caller with " +
                      decision.status + ".");
            return undefined;
          }
          const precondition = this.preconditionRefusal(req);
          if (precondition) {
            this.sendScimError(req, res, info, precondition);
            log.debug("The SCIM handler refused an If-Match.");
            return undefined;
          }
          // BEFORE scimmy TOKENISES ANYTHING (#2916; 1.1.x #2915):
          // see scimmyTextRefusal().
          const unbounded = this.scimmyTextRefusal(req);
          if (unbounded) {
            this.sendScimError(req, res, info, unbounded);
            log.debug("The SCIM handler refused a text scimmy would parse.");
            return undefined;
          }
          // WHO IS WRITING (#2971), for the directory's protected-field
          // question at every write this request makes: see
          // writePrincipal().
          return ProtectedFields.as(this.writePrincipal(req), () => {
            return fn(req, res);
          });
        })
        .catch((ex) => {
          log.debug("Caught in Scim.handle(): " + ((ex && ex.message) || ex));
          if (!(ex instanceof SCIMMY.Types.Error)) {
            // Logged whole, because scimmy will already have flattened anything
            // that reached it into a 404 and the real message is the only way
            // to tell a genuine "no such user" from a defect in this file.
            log.error(errorCodes.tag('STS-SCIM-0020') +
                      'scim: the ' + info.operation + ' handler for ' +
                      info.resourceType + ' threw: ' +
                      (ex && ex.stack ? ex.stack : ex));
          }
          this.sendScimError(req, res, info, ex);
        });
      log.debug("Leaving authenticateAndRun().");
      return undefined;
      };

      // WHICH CELL ANSWERS (#98), FIRST — before the gate below, because a
      // Digest nonce count and a HOBA signature are spent where they are
      // checked, and the cell that owns the request must be the one that
      // spends them. A request about a person homed in another cell is sent
      // there whole; a Group write or a BulkRequest spanning cells is
      // refused whole. `scim_cells.ts` argues each operation; single-cell
      // mode does not ask at all, so its gate starts in the same tick it
      // always did.
      if (!cells.isMulti()) {
        authenticateAndRun();
        log.debug("Leaving the SCIM handler (the answer is on its way).");
        return;
      }
      scimCells.place(req, res, info, realms.currentId())
        .then((placed) => {
          if (placed.relayed) {
            log.debug("The SCIM request was relayed to its home cell.");
            return undefined;
          }
          if (placed.refusal) {
            const r = placed.refusal;
            // error-code: none — scim_cells.ts chose the STS-CELL code
            this.sendScimError(req, res, info,
                               coded(r.code, new SCIMMY.Types.Error(
                                 r.status, r.scimType, r.detail)));
            log.debug("The SCIM request could not be placed in one cell.");
            return undefined;
          }
          return authenticateAndRun();
        })
        .catch((ex) => {
          log.debug("Caught in Scim.handle(): " + ((ex && ex.message) || ex));
          // A placement that failed is served here, which is what an unknown
          // person always was: the owning cell, if there is one, answers for
          // its own when it is asked (`oauth2.ts`'s back-channel placement
          // makes the same choice). Unless an answer has already started,
          // which is a relay that failed after it began and has answered.
          return res.headersSent ? undefined : authenticateAndRun();
        });
      log.debug("Leaving the SCIM handler (the answer is on its way).");
    };
    return (req, res) => {
      return realmSchema.inRequest(function () {
        return inner(req, res);
      });
    };
  }

  // ---------------------------------------------------------------------------
  // `If-Match` ON A WRITE, WHICH THIS SERVICE CANNOT SATISFY (#206).
  //
  // There is no ETag here (the header says why, and the ServiceProviderConfig
  // says `etag.supported: false`), and until this a PUT, PATCH or DELETE
  // carrying `If-Match: W/"3"` was performed anyway — the precondition
  // ignored, which sendScim()'s own note calls the worst of the three
  // possible behaviours, because the client believes it was honoured. RFC
  // 9110 section 13.1.1 decides it: an `If-Match` other than `*` is FALSE
  // when no current entity-tag matches it, and with no entity-tags nothing
  // ever does — so the answer is 412, and RFC 7644 section 3.13 asks the same
  // of a version a service provider does not use. `*` is true for any
  // resource that exists, which the handler finds out. Asked after the
  // credential, so an anonymous caller learns nothing from the difference.
  // ---------------------------------------------------------------------------
  private preconditionRefusal(req: ScimRequest): any {
    const { log, SCIMMY } = this.deps;
    const { coded } = this;
    log.debug("Entering Scim.preconditionRefusal().");
    const method = String(req.method || '').toUpperCase();
    const asked = req.headers && req.headers['if-match'];
    if (['PUT', 'PATCH', 'DELETE'].indexOf(method) < 0 ||
        asked === undefined || String(asked).trim() === '*') {
      log.debug("Leaving Scim.preconditionRefusal(). Nothing to refuse.");
      return null;
    }
    log.debug("Leaving Scim.preconditionRefusal(). Refused.");
    return coded('STS-SCIM-0081', new SCIMMY.Types.Error(412, null,
      'This request is conditional on If-Match: ' + String(asked) + ', and ' +
      'this service keeps no entity-tags (etag.supported is false in the ' +
      'ServiceProviderConfig), so no version can match it. Nothing was ' +
      'changed. Send the request without If-Match, or with If-Match: *.'));
  }

  // The request body, as SCIM sends it. app.js parses every body as TEXT (one
  // bodyParser for the whole service), and `application/scim+json` is not
  // `application/json` — so helpers.parseBody() would fall through to its
  // form-encoded branch and hand back an object with one very long key. Parsed
  // here, and a body that is not JSON is `invalidSyntax` rather than an empty
  // object silently failing a required-attribute check three frames later.
  private scimBody(req: ScimRequest): any {
    const { log, validation, errorCodes, SCIMMY } = this.deps;
    const { coded } = this;
    log.debug("Entering Scim.scimBody(). content-type=" +
              (req.headers['content-type'] || '(none)'));
    const raw = typeof req.body === 'string' ? req.body : '';
    if (!raw.trim()) {
      log.debug("Leaving Scim.scimBody(). There was no body.");
      return undefined;
    }
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (e) {
      log.debug("Caught in Scim.scimBody(): " + ((e && e.message) || e));
      log.debug("Leaving Scim.scimBody(). It was not JSON.");
      throw coded('STS-SCIM-0002', new SCIMMY.Types.Error(400, 'invalidSyntax',
        'The request body is not JSON: ' + e.message));
    }
    // ---------------------------------------------------------------------
    // **A `__proto__` AT ANY DEPTH IS REFUSED BEFORE scimmy COERCES IT.**
    // `JSON.parse` produces a real own `__proto__` property — harmless in
    // itself, and dangerous the moment anything MERGES the object, which is
    // exactly what a SCIM PATCH and scimmy's own coercion do.
    //
    // **OUTSIDE THE catch ABOVE, AND THAT IS NOT A TIDY-UP.** Thrown inside it,
    // this refusal came back as *"The request body is not JSON: …"*, which is
    // false in the one way that matters — the body IS JSON, and a client told
    // its syntax is wrong will go looking in the wrong place. The two failures
    // are different and answer differently.
    //
    // The SHAPE is deliberately not checked here: RFC 7643 is scimmy's to
    // enforce and it does, on the way in and on the way out. A second schema
    // over the same document would be the "one copy of each fact" rule broken
    // where the fact is already checked.
    // ---------------------------------------------------------------------
    const safe = validation.checkDocument(parsed, 'SCIM document');
    if (!safe.ok) {
      log.debug("Leaving Scim.scimBody(). " + safe.code + ".");
      throw coded(errorCodes.codeOf(safe) || 'STS-SCIM-0003',
        new SCIMMY.Types.Error(400, 'invalidSyntax', safe.detail));
    }
    log.debug("Leaving Scim.scimBody(). Parsed " + raw.length + " byte(s).");
    return parsed;
  }

  // ---------------------------------------------------------------------------
  // THE QUERY PARAMETERS, TURNED INTO WHAT scimmy'S RESOURCE CONSTRUCTOR WANTS.
  //
  // One conversion matters and is easy to miss: `startIndex` and `count` arrive
  // off a query string as STRINGS, and that constructor tests them with
  // Number.isInteger() — so `?count=5` is silently DROPPED and the client gets
  // the default page size while believing it asked for five. Parsed here, and a
  // value that is not a number is refused rather than ignored, because a client
  // that asked for a page size and got a different one has no way to find out.
  //
  // `count` is also clamped to `scim.maxResults`, which is what the
  // ServiceProviderConfig advertises as `filter.maxResults`. RFC 7644 section
  // 3.4.2.4 permits exactly this and requires the response to say what actually
  // happened, which the ListResponse's `itemsPerPage` does.
  // ---------------------------------------------------------------------------
  // A filter as scimmy evaluates it correctly (scim_filter.ts), or a throw.
  private filterText(text: string): string {
    const { log, SCIMMY } = this.deps;
    const { coded } = this;
    log.debug("Entering Scim.filterText().");
    const read = ScimFilter.forScimmy(text);
    if (read.problem) {
      log.debug("Leaving Scim.filterText(). Refused.");
      throw coded('STS-SCIM-0094', new SCIMMY.Types.Error(400,
        'invalidFilter', 'This filter cannot be evaluated: ' + read.problem +
        '.'));
    }
    log.debug("Leaving Scim.filterText().");
    return read.text;
  }

  private queryParams(req: ScimRequest): Record<string, any> {
    const { log, SCIMMY } = this.deps;
    const { coded } = this;
    log.debug("Entering Scim.queryParams().");
    const query = req.query || {};
    const params: Record<string, any> = {};
    // **BOUNDED BEFORE scimmy's FILTER PARSER SEES THEM.** `filter` is not a
    // string this service compares — it is an EXPRESSION LANGUAGE
    // (RFC 7644 section 3.4.2.2) that `SCIMMY.Types.Filter` parses, so its cost
    // is a function of its length and its nesting rather than of the directory.
    // A megabyte of `and (...)` is a parse, not a search, and nothing before
    // this said how long one may be. `attributes` and `sortBy` are attribute
    // paths and are bounded for the same reason one step down.
    //
    // The cap is generous — a real filter over a dozen attributes is a few
    // hundred characters — and REFUSING is right rather than truncating: half a
    // filter is a different query, and answering one silently is worse than
    // answering none.
    ['filter', 'attributes', 'excludedAttributes', 'sortBy',
     'sortOrder'].forEach((name) => {
      const raw = query[name];
      const value = Array.isArray(raw) ? raw[0] : raw;
      if (value !== undefined && String(value) !== '') {
        const text = String(value);
        if (text.length > SCIM_QUERY_MAX) {
          throw coded('STS-SCIM-0004',
                      new SCIMMY.Types.Error(400, 'invalidFilter',
            'The "' + name + '" parameter is ' + text.length + ' characters ' +
            'and the limit ' +
            'is ' + SCIM_QUERY_MAX + '. A filter is an expression ' +
            'this service parses rather than a value it compares, so its ' +
            'cost is a property of its length.'));
        }
        params[name] = name === 'filter' ? this.filterText(text) : text;
      }
    });
    ['startIndex', 'count'].forEach((name) => {
      const raw = query[name];
      const value = Array.isArray(raw) ? raw[0] : raw;
      if (value === undefined || String(value) === '') {
        return;
      }
      const parsed = Number(value);
      if (!Number.isInteger(parsed)) {
        throw coded('STS-SCIM-0005', new SCIMMY.Types.Error(400, 'invalidValue',
          'Expected ' + name + ' to be an integer; got "' + String(value) +
          '".'));
      }
      params[name] = parsed;
    });
    if (params.count === undefined || params.count > this.maxResults()) {
      params.count = this.maxResults();
    }
    log.debug("Leaving Scim.queryParams(). " + Object.keys(params).length +
              " parameter(s).");
    return params;
  }

  // ---------------------------------------------------------------------------
  // EVERY TEXT scimmy TOKENISES AS A FILTER, BOUNDED BEFORE IT DOES (#2916;
  // 1.1.x #2915).
  //
  // A crafted SCIM filter, path or id can make scimmy's filter tokeniser
  // backtrack for seconds per request. It is the library's code, so it
  // cannot be rewritten here; what reaches it can be bounded. scimmy
  // tokenises, and so this asks about:
  //
  //   * `filter`, `attributes` and `excludedAttributes`, on a query string
  //     or in a SearchRequest body (`attributes` becomes a filter too);
  //   * the resource id in the path, which scimmy turns into a filter;
  //   * a PATCH operation's `path`, whose `[...]` is a value filter;
  //   * the values of a PATCH `remove`, which scimmy builds a filter from;
  //   * all of these inside a BulkRequest, which scimmy applies itself and
  //     so never passes through the handlers below.
  //
  // Each text may hold at most SCIM_FILTER_ESCAPES_MAX escape characters
  // (STS-SCIM-0092) and be at most SCIM_QUERY_MAX characters (STS-SCIM-0004,
  // queryParams()'s bound, which a SearchRequest body, an id and a PATCH
  // path did not have; a remove's values are bounded one string at a time,
  // since a group's members are removed in one value). Asked after the
  // credential, in handle(), so an anonymous caller learns nothing new. A
  // body that is not JSON is left to the handler to refuse.
  // ---------------------------------------------------------------------------
  private scimmyTextRefusal(req: ScimRequest): any {
    const { log, SCIMMY } = this.deps;
    const { coded } = this;
    log.debug("Entering Scim.scimmyTextRefusal().");
    const texts: Array<{ name: string; text: string; long: boolean }> = [];
    const add = function (name: string, value: unknown,
                          longAllowed?: boolean): void {
      if (value === undefined || value === null) {
        return;
      }
      texts.push({ name: name, long: !!longAllowed,
                   text: Array.isArray(value) ? value.map(String).join(',')
                     : String(value) });
    };
    // A remove's values: every key and every string, walked rather than
    // recursed (a body is up to the service's 5 MB), each string bounded
    // alone and the escapes counted over all of them, since scimmy reads
    // them as one filter.
    const removeValues = function (name: string, value: unknown): void {
      const pending: unknown[] = [value];
      const strings: string[] = [];
      while (pending.length) {
        const one = pending.pop();
        if (typeof one === 'string') {
          strings.push(one);
        } else if (one && typeof one === 'object') {
          Object.keys(one).forEach(function (key) {
            if (!Array.isArray(one)) {
              strings.push(key);
            }
            pending.push((one as any)[key]);
          });
        }
      }
      strings.forEach(function (one) {
        add(name, one);
      });
      add(name, strings.join(' '), true);
    };
    const query = req.query || {};
    // A query parameter's length is queryParams()'s to refuse, with the
    // detail it always gave; only its escapes are asked here.
    ['filter', 'attributes', 'excludedAttributes'].forEach(function (name) {
      const raw = query[name];
      // EVERY ELEMENT OF A REPEATED PARAMETER, not only the one
      // queryParams() hands on today (the first): what reaches scimmy
      // must not depend on which copy a later reader picks.
      (Array.isArray(raw) ? raw : [raw]).forEach(function (one: unknown) {
        add('the ' + name + ' parameter', one, true);
      });
    });
    if (req.params && req.params.id !== undefined) {
      add('the resource id', req.params.id);
    }
    let body: any = null;
    const raw = typeof req.body === 'string' ? req.body : '';
    if (raw.trim()) {
      try {
        body = JSON.parse(raw);
      } catch (e) {
        log.debug("Caught in Scim.scimmyTextRefusal(): " +
                  ((e && e.message) || e));
        // Not JSON: scimBody() refuses it in the handler, with its own code.
        body = null;
      }
    }
    let misread = '';
    // A request body, and the `data` of each Bulk operation one level down
    // (a Bulk operation carries no Bulk of its own).
    const document = function (where: string, doc: any,
                               depth: number): void {
      if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
        return;
      }
      ['filter', 'attributes', 'excludedAttributes'].forEach(function (name) {
        add(where + name, doc[name]);
      });
      const operations = Array.isArray(doc.Operations) ? doc.Operations : [];
      operations.forEach(function (op: any, i: number) {
        if (!op || typeof op !== 'object') {
          return;
        }
        const at = where + 'Operations[' + i + '].';
        add(at + 'path', op.path);
        // A PATCH path is applied inside scimmy from the body itself, so
        // one it would read wrongly is refused rather than rewritten.
        if (typeof op.path === 'string' && !misread &&
            op.path.length <= SCIM_QUERY_MAX &&
            op.path.indexOf('[') >= 0 &&
            ScimFilter.parenthesised(op.path)) {
          misread = at + 'path';
        }
        if (String(op.op || '').toLowerCase() === 'remove' &&
            op.value !== undefined) {
          removeValues(at + 'value', op.value);
        }
        if (depth === 0) {
          document(at + 'data.', op.data, depth + 1);
        }
      });
    };
    document('the body\'s ', body, 0);
    if (misread) {
      log.debug("Leaving Scim.scimmyTextRefusal(). A grouped value filter.");
      return coded('STS-SCIM-0094', new SCIMMY.Types.Error(400,
        'invalidFilter', 'The value filter of ' +
        misread.replace(/^the /, '') + ' groups its conditions with ' +
        'parentheses, which this service does not evaluate in a path. ' +
        'Write it without them.'));
    }
    for (const one of texts) {
      if (!one.long && one.text.length > SCIM_QUERY_MAX) {
        log.debug("Leaving Scim.scimmyTextRefusal(). Too long.");
        return coded('STS-SCIM-0004', new SCIMMY.Types.Error(400,
          'invalidFilter', 'The ' + one.name.replace(/^the /, '') +
          ' is ' + one.text.length + ' characters and the limit is ' +
          SCIM_QUERY_MAX + '. It is parsed as a filter expression, so its ' +
          'cost is a property of its length.'));
      }
      let escapes = 0;
      for (let i = 0; i < one.text.length; i++) {
        const c = one.text.charCodeAt(i);
        if (c === 0x5c || c === 0x0a) {
          escapes++;
        }
      }
      if (escapes > SCIM_FILTER_ESCAPES_MAX) {
        log.debug("Leaving Scim.scimmyTextRefusal(). Too many escapes.");
        return coded('STS-SCIM-0092', new SCIMMY.Types.Error(400,
          'invalidFilter', 'The ' + one.name.replace(/^the /, '') +
          ' holds ' + escapes + ' escape characters (backslashes and ' +
          'line feeds), and the limit is ' + SCIM_FILTER_ESCAPES_MAX +
          '. It is parsed as a filter expression, and the parser is slow ' +
          'on them.'));
      }
    }
    log.debug("Leaving Scim.scimmyTextRefusal(). " + texts.length +
              " text(s) within the bounds.");
    return null;
  }

  // A SearchRequest body (section 3.4.3) carries the same members in JSON. Same
  // clamp, same integer rule — and the same function shape, so the two doors to
  // one query cannot drift.
  //
  // ONE CONVERSION IS NOT COSMETIC. In a SearchRequest body `attributes` and
  // `excludedAttributes` are MULTI-VALUED — a JSON array — while on a query
  // string they are one comma-separated string, and scimmy's Resource
  // constructor wants the query-string spelling. `String(["a","b"])` is
  // `"a,b"`, which is exactly right, and that is why this is written as a
  // String() rather than left to happen: an array reaching that constructor
  // unconverted is `["a","b"] pr` in a filter, which parses as nothing and
  // silently returns every attribute.
  private searchParams(body: any): Record<string, any> {
    const { log, SCIMMY } = this.deps;
    const { coded } = this;
    log.debug("Entering Scim.searchParams().");
    const source = body || {};
    const params: Record<string, any> = {};
    ['filter', 'attributes', 'excludedAttributes', 'sortBy',
     'sortOrder'].forEach((name) => {
      if (source[name] !== undefined && String(source[name]) !== '') {
        params[name] = name === 'filter'
          ? this.filterText(String(source[name])) : String(source[name]);
      }
    });
    ['startIndex', 'count'].forEach((name) => {
      if (source[name] === undefined) {
        return;
      }
      const parsed = Number(source[name]);
      if (!Number.isInteger(parsed)) {
        throw coded('STS-SCIM-0005', new SCIMMY.Types.Error(400, 'invalidValue',
          'Expected ' + name + ' to be an integer; got "' +
          String(source[name]) + '".'));
      }
      params[name] = parsed;
    });
    if (params.count === undefined || params.count > this.maxResults()) {
      params.count = this.maxResults();
    }
    log.debug("Leaving Scim.searchParams(). " + Object.keys(params).length +
              " parameter(s).");
    return params;
  }

  // ---------------------------------------------------------------------------
  // FILTERING, WHICH IS DONE HERE AND NOT BY scimmy — AND A DEFECT IT ROUTES
  // AROUND.
  //
  // `Resource#read()` does NOT apply the filter it parsed. It parses it, hands
  // the resource instance (carrying `.filter`) to the egress handler and wraps
  // whatever comes back — so a handler that ignores `.filter` returns everybody
  // for every query, which looks like a working server right up until somebody
  // filters. The sort and the pagination ARE applied for us, by ListResponse.
  // A startIndex past the end is the exception: that constructor returns
  // the first rows, and forTheWire() empties the page (#354).
  //
  // **THE DEFECT.** `SCIMMY.Types.Filter#match()` in scimmy 1.3.5 handles a
  // nested attribute by diving into it — `new
  // Filter([expressions]).match([actual])` — without first checking that
  // `actual` is there. When it is not, the recursive call reaches
  // `Object.entries(undefined)` and THROWS. So a filter naming any
  // sub-attribute (`emails.value co "@example.com"`, `name.familyName sw "Sm"`)
  // blows up on the first resource that lacks that member, which in a directory
  // is the ordinary case and not an edge one. The exception surfaces as a 400
  // `invalidValue` saying "Cannot convert undefined or null to object", which
  // points at nothing.
  //
  // It is routed around in `scim_map.ts`'s toScimUser(), which pads every
  // multi-valued and complex member so that the value is always at least an
  // empty array or object, and `prune()` takes the padding off before the
  // resource goes on the wire. That is the same kind of workaround
  // `toSearchEntry()` uses for ldapjs's SearchResponse.send(), and it is
  // documented in both places for the same reason: it is two lines that look
  // like a stylistic choice.
  //
  // The try/catch here is the belt to that braces. A filter this service cannot
  // evaluate is refused as `invalidFilter` — an honest answer a client can act
  // on — rather than surfacing as a 500 or, worse, as an empty list that reads
  // as "no such user".
  // ---------------------------------------------------------------------------
  // THE PEOPLE A `userName eq "…"` FILTER CAN MATCH (#616), from the
  // directory's name index — `existingUserEntry()`, the uniqueness rule a
  // login name already has — or null when the filter is anything else: one
  // or more `userName eq` terms joined by `or` (SCIMMY's parse is an array of
  // alternatives, each an object of the attribute's `[operator, value]`).
  // A superset of the matches: the caller still applies the filter.
  private userNameLookups(filter: any): any[] | null {
    const { log, directory } = this.deps;
    log.debug("Entering Scim.userNameLookups().");
    if (!Array.isArray(filter) || !filter.length || filter.length > 16) {
      log.debug("Leaving Scim.userNameLookups(). Not a short OR.");
      return null;
    }
    const names = [];
    for (const term of filter) {
      const keys = term && typeof term === 'object' ? Object.keys(term) : [];
      const asked = keys.length === 1 && keys[0].toLowerCase() === 'username'
        ? term[keys[0]] : null;
      if (!Array.isArray(asked) || asked.length !== 2 ||
          String(asked[0]).toLowerCase() !== 'eq' ||
          typeof asked[1] !== 'string') {
        log.debug("Leaving Scim.userNameLookups(). Not userName eq.");
        return null;
      }
      names.push(asked[1]);
    }
    const out = [];
    const seen = new Set();
    names.forEach((name) => {
      const stored = directory.existingUserEntry(name);
      const entry = stored ? directory.readPerson(stored.dn) : null;
      if (entry && !seen.has(String(entry.dn).toLowerCase())) {
        seen.add(String(entry.dn).toLowerCase());
        out.push(entry);
      }
    });
    log.debug("Leaving Scim.userNameLookups(). " + out.length + " found.");
    return out;
  }

  private applyFilter(filter: any, values: any[], definition: any): any[] {
    const { log, errorCodes, SCIMMY } = this.deps;
    const { coded } = this;
    log.debug("Entering Scim.applyFilter(). " + values.length +
              " candidate(s).");
    if (!filter) {
      log.debug("Leaving Scim.applyFilter(). There was no filter.");
      return values;
    }
    // Refused here, outside the try below, so that its own code survives.
    const folded = this.foldFilter(filter, definition);
    try {
      const copies = values.map((value, index) => {
        const copy = JSON.parse(JSON.stringify(value));
        folded.paths.forEach((path) => {
          this.foldValuesAt(copy, path);
        });
        copy.__scimIndex = index;
        return copy;
      });
      const matched = folded.filter.match(copies).map((copy) => {
        return values[copy.__scimIndex];
      });
      log.debug("Leaving Scim.applyFilter(). " + matched.length + " matched.");
      return matched;
    } catch (ex) {
      log.debug("Caught in Scim.applyFilter(): " + ((ex && ex.message) || ex));
      log.warn(errorCodes.tag('STS-SCIM-0006') +
               'scim: a filter could not be evaluated (' + ex.message + '). ' +
               'This is refused rather than answered with an empty list, ' +
               'because "no results" and "I could not read your filter" are ' +
               'different answers and a client can only act on the second.');
      throw coded('STS-SCIM-0006', new SCIMMY.Types.Error(400, 'invalidFilter',
        'This filter could not be evaluated against the resources here: ' +
        ex.message));
    }
  }

  // ---------------------------------------------------------------------------
  // THE FILTER, READ AGAINST THE SCHEMA scimmy's MATCHER IGNORES (#206).
  //
  // `SCIMMY.Types.Filter#match()` compares every string exactly and orders
  // any two values of one JavaScript type, whatever the attribute's
  // definition says. RFC 7644 section 3.4.2.2 makes two things depend on
  // that definition and scimmy honoured neither, which scim2/test-suite
  // found:
  //
  //   * a comparison of a `caseExact: false` attribute — `userName`, every
  //     `emails.value`, most of the schema — SHALL ignore case, so
  //     `userName eq "ALICE"` finds `alice`. It found nobody.
  //   * `gt`, `ge`, `lt` and `le` on a BOOLEAN or BINARY attribute SHALL be
  //     refused 400 `invalidFilter`. `active gt true` answered 200.
  //
  // The comparison stays scimmy's. What changes is its input: this returns a
  // copy of the filter whose expected strings are folded to lower case
  // wherever the attribute is a case-insensitive string, and the paths it
  // folded, so that applyFilter() folds the same members of each candidate
  // before matching. An attribute the schema does not declare is left as it
  // was, compared exactly and never refused here.
  // ---------------------------------------------------------------------------
  private foldFilter(filter: any, definition: any):
      { filter: any; paths: string[][] } {
    const { log, SCIMMY } = this.deps;
    const { coded } = this;
    log.debug("Entering Scim.foldFilter(). " + filter.expression);
    const paths: string[][] = [];
    const describe = function (path: string[]): any {
      try {
        return definition.attribute(path.join('.'));
      } catch (e) {
        log.debug("Caught in Scim.foldFilter(): " + ((e && e.message) || e));
        return null;
      }
    };
    const leaf = function (path: string[], expression: any[]): any[] {
      const negated = String(expression[0]).toLowerCase() === 'not';
      const comparator = String(expression[negated ? 1 : 0]).toLowerCase();
      const expected = expression[negated ? 2 : 1];
      const attribute = describe(path);
      if (!attribute) {
        return expression;
      }
      const type = String(attribute.type);
      if (['gt', 'ge', 'lt', 'le'].indexOf(comparator) >= 0 &&
          (type === 'boolean' || type === 'binary')) {
        throw coded('STS-SCIM-0082', new SCIMMY.Types.Error(400,
          'invalidFilter', '"' + comparator + '" orders values, and ' +
          path.join('.') + ' is a ' + type + ' attribute, which has no ' +
          'order: RFC 7644 section 3.4.2.2 refuses such a comparison.'));
      }
      if ((type === 'string' || type === 'reference') &&
          attribute.config.caseExact !== true &&
          typeof expected === 'string') {
        if (!paths.some(function (seen) {
          return seen.join('.').toLowerCase() ===
                 path.join('.').toLowerCase();
        })) {
          paths.push(path);
        }
        const out = expression.slice(0);
        out[negated ? 2 : 1] = expected.toLowerCase();
        return out;
      }
      return expression;
    };
    const isLeaf = function (value: any[]): boolean {
      return value.length > 0 && typeof value[0] === 'string';
    };
    const walk = function (node: any, prefix: string[]): any {
      const out: Record<string, any> = {};
      Object.keys(node).forEach(function (key) {
        const value = node[key];
        const path = prefix.concat([key]);
        if (Array.isArray(value) && isLeaf(value)) {
          out[key] = leaf(path, value);
        } else if (Array.isArray(value) && value.every(Array.isArray)) {
          out[key] = value.map(function (one: any[]) {
            return leaf(path, one);
          });
        } else if (Array.isArray(value)) {
          out[key] = value.map(function (one: any) {
            return walk(one, path);
          });
        } else if (value && typeof value === 'object') {
          out[key] = walk(value, path);
        } else {
          out[key] = value;
        }
      });
      return out;
    };
    const expressions = Array.prototype.slice.call(filter).map(
      function (one: any) {
        return walk(one, []);
      });
    const rebuilt = paths.length
      ? new SCIMMY.Types.Filter(JSON.parse(JSON.stringify(expressions)))
      : filter;
    log.debug("Leaving Scim.foldFilter(). " + paths.length +
              " case-insensitive path(s).");
    return { filter: rebuilt, paths: paths };
  }

  // Every string at `path` in `resource` in lower case, in place, through
  // arrays on the way — the candidate's half of foldFilter(). Member names
  // are matched without regard to case, as scimmy's matcher matches them.
  private foldValuesAt(resource: any, path: string[]): void {
    const { log } = this.deps;
    log.debug("Entering Scim.foldValuesAt().");
    const fold = function (node: any, depth: number): any {
      if (Array.isArray(node)) {
        return node.map(function (one) {
          return fold(one, depth);
        });
      }
      if (depth === path.length) {
        return typeof node === 'string' ? node.toLowerCase() : node;
      }
      if (!node || typeof node !== 'object') {
        return node;
      }
      const key = Object.keys(node).filter(function (name) {
        return name.toLowerCase() === path[depth].toLowerCase();
      })[0];
      if (key !== undefined) {
        node[key] = fold(node[key], depth + 1);
      }
      return node;
    };
    fold(resource, 0);
    log.debug("Leaving Scim.foldValuesAt().");
  }

  // ---------------------------------------------------------------------------
  // THE USER RESOURCE.
  //
  // The three handlers are the whole of the persistence layer. Everything above
  // them — the schema, the coercion, the filter grammar, PATCH, the
  // ListResponse — is scimmy's; everything below them is ldap_server.js's; and
  // this is the boundary, which is why it is short.
  // ---------------------------------------------------------------------------

  // The groups a person is in, in the shape scim_map.ts wants. Read through the
  // SAME function the groups claim reads (`groupsOfUser()`), so a SCIM resource
  // and an access token cannot disagree about who is in what — which they would
  // within a week if this walked the tree itself.
  private groupsOf(dn: string): any[] {
    const { log, directory } = this.deps;
    log.debug("Entering Scim.groupsOf().");
    const answer = directory.groupsOfUser(dn);
    log.debug("Leaving Scim.groupsOf().");
    return (answer.groups || []).map((group) => {
      return { dn: group.dn, cn: group.cn,
               id: directory.resourceIdOfDn(group.dn) };
    });
  }

  // The link values a resource asks for, checked, or null where it does not
  // say `federationLinks`. Each goes through the one check the console and
  // /admin-api use (`federation_links.ts`'s resolveRequest()), and a link
  // another person carries is refused 409 — a partner's subject names one
  // person here.
  //
  // WHAT "NOT SAID" MEANS DEPENDS ON THE METHOD, because scimmy hands this
  // handler a coerced resource that has already lost an EMPTY array:
  //   POST   absent is no links;
  //   PUT    absent is "unchanged" — `active`'s rule, so a client that never
  //          heard of this extension cannot unlink anybody — unless the raw
  //          body names the member, which is how `federationLinks: []` says
  //          "none";
  //   PATCH  scimmy applied the operations to the resource as egress drew
  //          it, links included, so absent means a remove took them all.
  private federationLinksFrom(data: any, existing: any,
                              req: any): string[] | null {
    const { log, SCIMMY, scimMap, federation, fedLinks, directory,
            parseBody } = this.deps;
    const { coded } = this;
    log.debug("Entering Scim.federationLinksFrom().");
    const urn = scimMap.IYA_STS_USER_SCHEMA;
    const extension = data && data[urn];
    let asked = extension && extension.federationLinks;
    if (asked === undefined || asked === null) {
      const method = String((req && req.method) || '').toUpperCase();
      let raw: any = null;
      if (method === 'PUT') {
        try {
          raw = parseBody(req);
        } catch (e) {
          log.debug("Caught in Scim.federationLinksFrom(): " +
                    ((e && e.message) || e));
          raw = null;
        }
      }
      const saidEmpty = !!(raw && raw[urn] &&
                           Array.isArray(raw[urn].federationLinks) &&
                           !raw[urn].federationLinks.length);
      if (method === 'PATCH' || (method === 'PUT' && saidEmpty)) {
        asked = [];
      } else {
        log.debug("Leaving Scim.federationLinksFrom(). Not said.");
        return method === 'POST' || !existing ? [] : null;
      }
    }
    const values: string[] = [];
    [].concat(asked).forEach(function (one: any) {
      const resolved = fedLinks.resolveRequest({
        relationship: one && one.relationship, issuer: one && one.issuer,
        subject: one && one.subject });
      if (!resolved.ok) {
        // error-code: none — resolveRequest() names and marks the code
        throw coded(resolved.code, new SCIMMY.Types.Error(400,
          'invalidValue', resolved.why));
      }
      const others = federation.peopleLinkedBy(resolved.value)
        .filter(function (holder: any) {
          return !existing || directory.normalizeDn(holder.dn) !==
                              directory.normalizeDn(existing.dn);
        });
      if (others.length) {
        throw coded('STS-FED-0107', new SCIMMY.Types.Error(409, 'uniqueness',
          'The federation link ' + resolved.value + ' is already carried ' +
          'by ' + others.map(function (holder: any) {
            return holder.username;
          }).join(', ') + '; a partner\'s subject names one person here.'));
      }
      if (values.indexOf(resolved.value) < 0) {
        values.push(resolved.value);
      }
    });
    log.debug("Leaving Scim.federationLinksFrom(). " + values.length);
    return values;
  }

  // The realm's custom values a User write asks for (#699), checked, or null
  // where the write leaves them as they are. A value the person editor's
  // check refuses is 400 invalidValue (`STS-SCIM-0087`), before anything is
  // written. The verb is the RESOURCE's: a create has no id, and an update
  // is a PATCH only when the request is one — a PUT or PATCH inside a
  // BulkRequest arrives on a POST, and is read by the PUT rule, which
  // leaves the values alone unless the resource carries them.
  private customValuesFrom(data: any, resource: any, req: any): any {
    const { log, SCIMMY, realmSchema, parseBody } = this.deps;
    const { coded } = this;
    log.debug("Entering Scim.customValuesFrom().");
    const method = String((req && req.method) || '').toUpperCase();
    const verb = !(resource && resource.id) ? 'POST'
      : method === 'PATCH' ? 'PATCH' : 'PUT';
    let raw: any = null;
    if (verb === 'PUT' && method === 'PUT') {
      try {
        raw = parseBody(req);
      } catch (e) {
        log.debug("Caught in Scim.customValuesFrom(): " +
                  ((e && e.message) || e));
        // An unreadable body names nothing: the resource scimmy coerced is
        // what is read.
        raw = null;
      }
    }
    const answer = realmSchema.fromScim(data, verb, raw);
    if (answer && 'error' in answer) {
      throw coded('STS-SCIM-0087', new SCIMMY.Types.Error(400,
        'invalidValue', answer.error));
    }
    log.debug("Leaving Scim.customValuesFrom(). " +
              (answer ? 'Said.' : 'Not said.'));
    return answer;
  }

  private userResourceFor(entry: any, req: ScimRequest): any {
    const { log, directory, scimMap } = this.deps;
    log.debug("Entering Scim.userResourceFor().");
    const resource = scimMap.toScimUser(entry, {
      groups: this.groupsOf(entry.dn),
      location: this.locationPrefix(req, 'Users'),
      locations: { User: this.locationPrefix(req, 'Users'),
                   Group: this.locationPrefix(req, 'Groups') },
      // WHAT THIS PERSON IS CALLED WHEN THEIR ENTRY HAS NO `uid` — which is an
      // ordinary entry here and not a broken one, since a client certificate's
      // is named `cn=<CN>,ou=users` and carries none. Read through the
      // directory's own function rather than parsed out of the DN here, for the
      // reason normalizeDn() is exported: a second reading of a DN in this
      // module would eventually disagree with the one existingUserEntry()
      // matches a name against. What is DONE with it is scim_map.ts's decision
      // and the whole of it is in toScimUser().
      rdnName: directory.usernameOfEntry(entry)
    });
    // THE PERSON'S FEDERATION LINKS (#109), and only where there are any: an
    // absent member is how RFC 7643 says "none". In the OBJECT form, not the
    // namespaced one scim_map.ts's egressPath() writes for the enterprise
    // members: scimmy's coercion of a multi-valued COMPLEX member keeps it
    // only there, and nothing here filters on it.
    // The entry object carries canonical attribute names; the concept finds
    // the member whatever its spelling (#1390).
    const attributes = entry.attributes || {};
    const links = (Classes.PersonRecord.fromEntry(attributes).federationLink ||
                   [])
      .map((value) => { return this.deps.fedLinks.parse(value); })
      .filter(Boolean)
      .map(function (one) {
        return { relationship: one.relationship, issuer: one.issuer,
                 subject: one.subject };
      });
    if (links.length) {
      // MERGED into the extension, which since #128 may already hold the
      // identity-assurance members the mapping wrote.
      resource[scimMap.IYA_STS_USER_SCHEMA] = Object.assign(
        resource[scimMap.IYA_STS_USER_SCHEMA] || {},
        { federationLinks: links });
    }
    // THE REALM'S CUSTOM ATTRIBUTES (#699), only where the person holds one,
    // and in the NAMESPACED form `scim_map.ts`'s egressPath() writes for the
    // enterprise members: the filter matcher below finds an extension member
    // only there (an object-form member matched nobody), and scimmy's
    // coercion folds it into the object form on the wire. Never both forms:
    // the coercion would concatenate a multi-valued member's two copies.
    const custom = this.deps.realmSchema.toScim(attributes);
    if (custom) {
      Object.keys(custom).forEach(function (name) {
        resource[ScimRealmSchema.CUSTOM_SCHEMA + ':' + name] = custom[name];
      });
    }
    // The manager as a SCIM id, where the directory holds the DN (2026-09-14).
    //
    // **READ AT THE NAMESPACED MEMBER, WHICH IS WHERE toScimUser() WRITES IT
    // (#206).** This read `resource[ENTERPRISE_SCHEMA].manager` — the object
    // form — which egress never writes (scim_map.ts's egressPath() argues
    // why), so the translation never ran and every User with a manager went
    // out carrying the manager's DN as `manager.value`: the one identifier a
    // client cannot send back, since an id is what `manager.value` takes.
    // scim2-tester found it. With the id, the `$ref` RFC 7643 section 4.3
    // gives the manager: the manager's own resource, where it has one.
    const managerKey = scimMap.ENTERPRISE_SCHEMA + ':manager';
    const manager = resource[managerKey];
    if (manager && manager.value) {
      const managerDn = manager.value;
      manager.value = directory.resourceIdOfDn(managerDn);
      if (directory.readPerson(managerDn)) {
        manager.$ref = this.locationPrefix(req, 'Users') +
          encodeURIComponent(manager.value);
      }
    }
    log.debug("Leaving Scim.userResourceFor().");
    return resource;
  }

  // A CREATE THAT ARRIVES INSIDE A BULK REQUEST CLAIMS ITS NAME TOO
  // (2026-09-14, #46 follow-up).
  //
  // `createHandler()` below claims a userName or displayName across nodes
  // before it writes, and a BulkRequest's POST operations never pass through
  // it: scimmy applies each straight to the resource, which reaches the ingress
  // handler. So two Bulk creates of one name, one to each node, both answered
  // 201 with ids — the race `ldap/directory_create_claims.ts` closes at every
  // other door. scimmy AWAITS an ingress handler, so the claim is made here,
  // for a create (no `resource.id`) the create handler has not already claimed
  // (`req.__scimCreateClaimed`: claiming a name twice in one request would
  // refuse the request's own second ask). A refusal is the create handler's:
  // 409 `uniqueness` (`STS-LDAP-0092`), or 500 when the store could not be
  // asked (`STS-LDAP-0093`) — inside a Bulk response, that operation's own
  // status. Inert anywhere a create cannot race.
  // ---------------------------------------------------------------------------
  private claimingIngress(type: string, handler: Fn): Fn {
    const { log, SCIMMY } = this.deps;
    const { coded } = this;
    log.debug("Entering Scim.claimingIngress(). " + type);
    log.debug("Leaving Scim.claimingIngress().");
    // A DEFECT IS A 500, NOT THE 404 SCIMMY MAKES OF IT (#1590 P1). scimmy
    // rethrows a Types.Error untouched and flattens anything else a write
    // handler throws into "Resource undefined not found", a 404 — and a 4xx
    // is a refusal the operation chose, which keeps what it wrote (rcbj's
    // Q1). An exception half-way through a create is not that: answered
    // 500, its unit of work is rolled back.
    const claimed = this.claimedIngress(type, handler);
    // EACH WRITE IS A SAVEPOINT OF THE REQUEST'S UNIT (#1590 P8, the review
    // of #2933). A Bulk's operations are answered one by one (RFC 7644
    // section 3.7), so one refused after it wrote must take back only its
    // own writes: `undoCreate()`'s `undoOperation()` dooms `current()`,
    // which is this savepoint. A single write is one too since #2934, which
    // gave a consequence run after the savepoint ended (an
    // `account_review.activity` filing) to the request's unit; before it,
    // that write outlived the request's rollback (`unit_atomicity.js` B).
    // Outside a unit, or with units off, it runs as it always did.
    const inSavepoint = (resource, data, ctx) => {
      if (!writeScope.current()) {
        return claimed(resource, data, ctx);
      }
      return writeScope.unit('a SCIM ' + type + ' write', () => {
        return claimed(resource, data, ctx);
      });
    };
    return async (resource, data, ctx) => {
      try {
        return await inSavepoint(resource, data, ctx);
      } catch (e) {
        log.debug("Caught in the SCIM " + type + " ingress: " +
                  ((e && e.message) || e));
        if (e instanceof SCIMMY.Types.Error) {
          throw e;
        }
        throw coded('STS-SCIM-0020', new SCIMMY.Types.Error(500, null,
          String((e && e.message) || e)));
      }
    };
  }

  // The ingress `claimingIngress()` guards: the cell, the name claim, and
  // the handler.
  private claimedIngress(type: string, handler: Fn): Fn {
    const { log, directory, createClaims, SCIMMY } = this.deps;
    const { coded } = this;
    log.debug("Entering Scim.claimedIngress(). " + type);
    log.debug("Leaving Scim.claimedIngress().");
    return async (resource, data, ctx) => {
      const req = (ctx || {}).req;
      // THE PERSON'S CELL (#98), before either claim below and before
      // anything is written: a create is homed HERE and claims its login
      // name in the global routing index first; an update may not ask to
      // move the person. Every User write passes, a BulkRequest's included,
      // which is why it is here and not in the create handler.
      // `scim_cells.ts`'s `ingressRefusal()`; nothing in single-cell mode.
      if (type === 'User') {
        const refused = await scimCells.ingressRefusal(data, !resource.id,
                                                       realms.currentId());
        if (refused) {
          // error-code: none — scim_cells.ts chose the STS-CELL code
          throw coded(refused.code, new SCIMMY.Types.Error(
            refused.status, refused.scimType, refused.detail));
        }
      }
      if (resource.id || (req && req.__scimCreateClaimed)) {
        return handler(resource, data, ctx);
      }
      const given = data || {};
      const held = await directory.claimCreate(type === 'User'
        ? { username: String(given.userName || '').trim() }
        : { group: String(given.displayName || '').trim() });
      if (!held.ok && held.reason === 'name') {
        throw coded('STS-LDAP-0210', new SCIMMY.Types.Error(400,
          'invalidValue', createClaims.refusalMessage(held)));
      }
      if (!held.ok && held.reason === 'store') {
        throw coded('STS-LDAP-0093', new SCIMMY.Types.Error(500, null,
          createClaims.refusalMessage(held)));
      }
      if (!held.ok) {
        throw coded('STS-LDAP-0092', new SCIMMY.Types.Error(409, 'uniqueness',
          createClaims.refusalMessage(held)));
      }
      let written;
      try {
        written = await handler(resource, data, ctx);
      } catch (e) {
        log.debug("Caught in Scim.claimedIngress(): " +
                  ((e && e.message) || e));
        held.settle(false);
        throw e;
      }
      held.settle(true);
      return written;
    };
  }

  // ---------------------------------------------------------------------------
  // THE GROUP RESOURCE.
  //
  // Shorter than the user's and with one thing that is not obvious: what comes
  // back from GET /Groups is every group by BOTH of ldap_server.js's rules —
  // under ou=groups, OR carrying a group objectClass wherever it sits. So a
  // group a client added under ou=people IS a SCIM Group here. That is not a
  // leak: it is this service having exactly one answer to "what is a group",
  // which the console and the groups claim already use, and a SCIM view with a
  // third opinion would be the second definition that eventually disagrees.
  // ---------------------------------------------------------------------------
  private groupResourceFor(entry: any, req: ScimRequest): any {
    const { log, directory, scimMap } = this.deps;
    log.debug("Entering Scim.groupResourceFor().");
    log.debug("Leaving Scim.groupResourceFor().");
    return scimMap.toScimGroup(entry, {
      // Each member with its SCIM id beside its DN (2026-09-14), so a member's
      // `value` is the same id that person's own User resource carries.
      members: (entry.members || []).map((member) => {
        return Object.assign({}, member,
                             { id: directory.resourceIdOfDn(member.dn) });
      }),
      location: this.locationPrefix(req, 'Groups'),
      locations: { User: this.locationPrefix(req, 'Users'),
                   Group: this.locationPrefix(req, 'Groups') }
    });
  }

  // ---------------------------------------------------------------------------
  // THE PUBLISHED SCHEMAS ARE THE MODEL'S (#1579), AND SAY WHAT THE DIRECTORY
  // HOLDS, AND NOTHING MORE (#206, 2026-09-26).
  //
  // Every schema /Schemas lists is written in `models/scim/scim.tsp`, and
  // this builds scimmy's definitions from what the build generated
  // (`scim_map.ts`'s SCHEMAS and COMMON). scimmy coerces every body through
  // those definitions on the way in and every resource on the way out, so
  // the model is also what refuses a member of the wrong type, a value no
  // canonical list offers and a missing required attribute.
  //
  // scimmy ships RFC 7643's User, Group and EnterpriseUser whole, and until
  // #206 they were published unchanged. But this service stores a User in ONE
  // directory entry through `scim_map.ts`, and a member with no row there was
  // ACCEPTED, answered 200 or 201, and gone on the next read — a promise RFC
  // 7643 section 7 makes /Schemas keep, broken silently; scim2-tester reported
  // each (#206). Until #1579 those members were truncated off scimmy's copies
  // here; now the model simply does not write them, and a shipped
  // definition's attributes are REPLACED by the model's. `scim/CLAUDE.md`
  // lists what was left out and why, and the model's header says the same.
  //
  // A core schema's common attributes (RFC 7643 section 3.1) are the model's
  // too, which is where `schemas` is returned always: RFC 7643 section 3
  // makes it REQUIRED on every representation, and scimmy gave it `returned:
  // default`, so `?attributes=userName` sent resources with no `schemas` at
  // all (RFC 7644 section 3.9's minimum set; scim2/test-suite). An
  // extension's are scimmy's, which nothing reads.
  //
  // Idempotent on the shipped definitions, which are the process's: a second
  // run replaces the model's attributes with the model's, and keeps the
  // extensions already added to them.
  // ---------------------------------------------------------------------------

  // scimmy's configuration of one attribute of the model. RFC 7643's
  // characteristics are the model's words; scimmy states two of them its own
  // way — a read-only attribute is `mutable: false`, a write-only one is one
  // taken only `in` — and leaves a `uniqueness` of false out of /Schemas.
  private scimmyConfig(attribute: any, shadow: boolean): any {
    const { log } = this.deps;
    log.debug("Entering Scim.scimmyConfig(). " + attribute.name);
    const config: any = {};
    if (shadow) {
      config.shadow = true;
    }
    if (attribute.multiValued) {
      config.multiValued = true;
    }
    if (attribute.description) {
      config.description = attribute.description;
    }
    if (attribute.required) {
      config.required = true;
    }
    if (attribute.canonicalValues) {
      config.canonicalValues = attribute.canonicalValues.slice(0);
    }
    if (attribute.caseExact) {
      config.caseExact = true;
    }
    if (attribute.mutability === 'readOnly') {
      config.mutable = false;
    } else if (attribute.mutability === 'immutable') {
      config.mutable = 'immutable';
    }
    if (attribute.returned !== 'default') {
      config.returned = attribute.returned;
    }
    if (attribute.uniqueness === 'unpublished') {
      config.uniqueness = false;
    } else if (attribute.uniqueness !== 'none') {
      config.uniqueness = attribute.uniqueness;
    }
    if (attribute.referenceTypes) {
      config.referenceTypes = attribute.referenceTypes.slice(0);
    }
    if (attribute.direction !== 'both') {
      config.direction = attribute.direction;
    }
    log.debug("Leaving Scim.scimmyConfig().");
    return config;
  }

  // One attribute of the model as a scimmy Attribute, with its
  // sub-attributes. `shadow` is a common attribute's: on the resource, never
  // listed in /Schemas.
  private scimmyAttribute(attribute: any, shadow: boolean): any {
    const { log, SCIMMY } = this.deps;
    log.debug("Entering Scim.scimmyAttribute(). " + attribute.name);
    const built = new SCIMMY.Types.Attribute(attribute.type, attribute.name,
      this.scimmyConfig(attribute, shadow),
      (attribute.subAttributes || []).map((one: any) => {
        return this.scimmyAttribute(one, false);
      }));
    log.debug("Leaving Scim.scimmyAttribute().");
    return built;
  }

  // Every schema of the model as what scimmy's `extend()` takes, by URN: a
  // shipped one's class, its attributes replaced; this service's own, a new
  // definition; the realm's, `scim_realm_schema.ts`'s.
  private installSchemas(): Record<string, any> {
    const { log, SCIMMY, scimMap, realmSchema } = this.deps;
    log.debug("Entering Scim.installSchemas().");
    const Attribute = SCIMMY.Types.Attribute;
    const byUrn: Record<string, any> = {};
    scimMap.SCHEMAS.forEach((schema: any) => {
      if (schema.realmDefined) {
        byUrn[schema.id] = realmSchema.extension();
        return;
      }
      const own = schema.attributes.map((one: any) => {
        return this.scimmyAttribute(one, false);
      });
      if (!schema.resource && !schema.shipped) {
        const made = new SCIMMY.Types.SchemaDefinition(schema.name,
          schema.id, schema.description, own);
        if (schema.register && !schema.extension) {
          // A resource type of this service's own (#3028): its common
          // attributes are the model's, as a core schema's are, without the
          // externalId its register has no place for.
          made.attributes.splice(0, made.attributes.length,
            ...scimMap.COMMON.filter(function (one: any) {
              return one.name !== 'externalId';
            }).map((one: any) => {
              return this.scimmyAttribute(one, true);
            }), ...own);
        }
        byUrn[schema.id] = made;
        return;
      }
      // A shipped schema's class, by the name the model gives it; the build
      // refuses a shipped name scimmy has no class for.
      const shipped = SCIMMY.Schemas[schema.name];
      const definition = shipped.definition;
      const common = schema.resource
        ? scimMap.COMMON.map((one: any) => {
          return this.scimmyAttribute(one, true);
        })
        : definition.attributes.filter(function (one: any) {
          return one instanceof Attribute && one.config.shadow === true;
        });
      const extensions = definition.attributes.filter(function (one: any) {
        return !(one instanceof Attribute);
      });
      definition.attributes.splice(0, definition.attributes.length,
        ...common, ...own, ...extensions);
      definition.name = schema.name;
      definition.description = schema.description;
      byUrn[schema.id] = shipped;
    });
    log.debug("Leaving Scim.installSchemas(). " +
              Object.keys(byUrn).length + " schema(s).");
    return byUrn;
  }

  // The two scimmy resources, User and Group, declared with the handlers
  // that make the directory their store. Called once, at load (see the
  // transitional code at the bottom).
  /**
   * Declares the two scimmy resources, User and Group, with the handlers that
   * make the directory their store. Called once, when the instance is wired.
   */
  declareResources(): void {
    const { log, directory, scimMap, errorCodes, SCIMMY,
            realmSchema } = this.deps;
    const { coded } = this;
    log.debug("Entering Scim.declareResources().");
    const schemas = this.installSchemas();
    const claimingIngress = this.claimingIngress.bind(this) as Fn;
    // EXTENDED WITH THE MODEL'S EXTENSIONS OF THE USER RESOURCE TYPE, in its
    // order (RFC 7643 section 6): the Enterprise User schema (section 4.3),
    // this service's own (#109) and the realm's custom attributes (#699).
    // Each has to be DECLARED rather than merely mapped. scim_map.ts has
    // carried employeeNumber, department, organization, division and manager
    // since SCIM arrived here, but an attribute scimmy's schema definition
    // does not know about is dropped by its coercion in both directions — so
    // those five went out of a POST and came back as nothing, and /Schemas
    // listed two documents while this service claimed three. Declaring it
    // puts the URN in /Schemas and in the User resource type's
    // schemaExtensions, and makes the namespaced member on the wire the one
    // the mapping writes.
    //
    // `required` is the model's, and false for all three: a User carrying
    // none of the enterprise extension is an ordinary User rather than an
    // invalid one, and /ResourceTypes says the realm's is required where the
    // realm requires one of its attributes (`scim_realm_schema.ts`).
    const userResource = SCIMMY.Resources.declare(SCIMMY.Resources.User);
    const userSchema = scimMap.SCHEMAS.filter(function (one: any) {
      return one.id === scimMap.USER_SCHEMA;
    })[0];
    (userSchema.extensions || []).forEach(function (one: any) {
      userResource.extend(schemas[one.schema], one.required);
    });
    userResource
      .egress((resource, ctx) => {
        log.debug("Entering the SCIM User egress handler. id=" +
                  (resource.id || '(a list)'));
        const req = (ctx || {}).req;
        if (resource.id) {
          const entry = directory.readPerson(resource.id);
          if (!entry) {
            // Thrown as a Types.Error rather than returned as null, because
            // Resource#read() turns a null into "Unexpected empty value
            // returned by egress handler" — a 500 — where this is a perfectly
            // ordinary 404.
            throw coded('STS-SCIM-0007', new SCIMMY.Types.Error(404, null,
              'There is no entry at ' + resource.id + ' under ' +
              directory.usersDn() + '.'));
          }
          log.debug("Leaving the SCIM User egress handler. One resource.");
          return this.userResourceFor(entry, req);
        }
        // `userName eq` IS ASKED OF THE DIRECTORY'S NAME INDEX where the
        // directory is a window onto the store (#616): it is the question a
        // provisioning client asks before every create, and `allPersons()`
        // paged and copied every person in the realm to answer it. The
        // filter is still applied to what the index found, so the answer is
        // the walk's; any other filter still lists everybody (said in
        // `scim/CLAUDE.md`).
        const named = typeof directory.directoryIsWindowed === 'function' &&
          directory.directoryIsWindowed()
          ? this.userNameLookups(resource.filter) : null;
        const all = (named || directory.allPersons()).map((entry) => {
          return this.userResourceFor(entry, req);
        });
        const matched = this.applyFilter(resource.filter, all,
          SCIMMY.Resources.User.schema.definition);
        log.debug("Leaving the SCIM User egress handler. " + matched.length +
                  " of " + all.length + " resource(s).");
        // Pruned only now: the padding exists for the matcher and this is where
        // it stops being useful. See scim_map.ts's toScimUser().
        return matched.map(scimMap.prune);
      })
      .ingress(claimingIngress('User', (resource, data, ctx) => {
        log.debug("Entering the SCIM User ingress handler. id=" +
                  (resource.id || '(a create)'));
        const req = (ctx || {}).req;

        // TRIMMED ONCE, AND WRITTEN BACK ONTO THE RESOURCE, which is the whole
        // point of doing it here rather than in three places. The name is read
        // three times — to build the DN, to check uniqueness, and to become the
        // `uid` attribute — and trimming it for the first two and not the third
        // produced an entry whose DN said `uid=lead` while its `uid` attribute
        // held `" lead"`. That is one name with two spellings in one entry: the
        // DN a client is handed as its id does not name what the entry says it
        // is, `existingUserEntry()` finds it by one and not the other, and the
        // uniqueness check below stops matching, so the same person can be
        // created twice.
        const userName = String(data.userName || '').trim();
        if (data.userName !== undefined) {
          data.userName = userName;
        }

        if (userName.toLowerCase() === REFUSED_USERNAME) {
          // The reachable negative. See the header: a SCIM client's error
          // handling is built around scimType codes that a permissive server
          // never produces.
          throw coded('STS-SCIM-0008',
                      new SCIMMY.Types.Error(400, 'invalidValue',
            'The userName "' + REFUSED_USERNAME + '" is refused on purpose, ' +
            'so that a negative test has something to fail on — the same ' +
            'reserved value the password grant, WS-Trust, the WS-Federation ' +
            'sign-in screen and every LDAP bind here refuse. Nothing else ' +
            'about this request was wrong.'));
        }

        const existing = resource.id ? directory.readPerson(resource.id) : null;
        if (resource.id && !existing) {
          throw coded('STS-SCIM-0007', new SCIMMY.Types.Error(404, null,
            'There is no entry at ' + resource.id + ' under ' +
            directory.usersDn() + '.'));
        }
        // WHO ANSWERS FOR AN AGENT (#3028): see stewardRefusal().
        const stewardHere = this.stewardRefusal(req, 'directory-person',
          existing ? 'update' : 'create', existing ? existing.dn :
            'uid=' + userName + ',' + directory.usersDn());
        if (stewardHere) {
          throw stewardHere;
        }
        // AN ADMINISTRATOR'S ACCOUNT (#2733): see administratorRefusal().
        // A PUT, a PATCH and a 409-adoption PUT by userName all arrive here
        // with the id of the entry they would change.
        if (existing && this.protectsAdministrators() &&
            this.entryAdministers(existing)) {
          throw this.administratorRefusal(req, 'change the User of an ' +
            'administrator of this realm');
        }
        // A HOLDER'S ACCOUNT (#645): see securityRefusal().
        if (existing && this.entryHoldsSecurity(existing)) {
          const refusedHere = this.securityRefusal(req,
            'change the User of a person who holds the Security ' +
            'Administrator\'s role');
          if (refusedHere) {
            throw refusedHere;
          }
        }

        // THE FEDERATION LINKS, CHECKED BEFORE ANYTHING IS WRITTEN (#109): a
        // create refused for a bad link must not leave a person behind. null
        // where the resource does not say `federationLinks`, which leaves the
        // entry's links as they are.
        const linkValues = this.federationLinksFrom(data, existing, req);
        // THE REALM'S CUSTOM ATTRIBUTES (#699), checked here for the same
        // reason: a refused value leaves nobody behind. null where the
        // resource leaves them as they are (`scim_realm_schema.ts` says when).
        // The verb is the resource's, not the request's: inside a
        // BulkRequest every operation arrives on a POST.
        const customValues = this.customValuesFrom(data, resource, req);

        // ---------------------------------------------------------------------
        // A CREATE GOES THROUGH `createUser()`, WHICH IS THE DIRECTORY'S OWN
        // DOOR, AND THIS IS THE ONE THING IN THIS FILE MOST WORTH NOT UNDOING.
        //
        // SCIM is the FOURTH way a person can be put in this directory — after
        // an `ldapadd`, the console's form and POST /admin-api/users/create —
        // and the last three already share one function so that "creating a
        // user" cannot come to mean three things. This one used to build its
        // own DN, run its own uniqueness scan and apply its own name-syntax
        // rule, and each of the three was subtly weaker:
        //
        //   * THE DN. createUser() applies namePlan(), which FOLDS a new name
        //     onto an entry that is already this person's under a different
        //     naming attribute — a client certificate's `cn=rcbj,ou=users`,
        //     say. Building `uid=rcbj,ou=users` directly would have created a
        //     second object for one person, which is precisely what that fold
        //     exists to prevent.
        //   * UNIQUENESS. createUser() asks existingUserEntry(), which matches
        //     on the `uid` attribute AND on the RDN value. The scan here
        //     compared only `uid`, so a person whose entry a certificate had
        //     named by `cn` was invisible to it and SCIM would happily create
        //     them a second time — the "one entry per person at every door"
        //     rule broken at the newest door.
        //   * THE NAME. Both refused RFC 4514's reserved characters and the two
        //     lists had already drifted by one (`#` anywhere, versus only
        //     leading). There is now one regex, `nameUsableInDn()`, and all
        //     three doors read it.
        //
        // What SCIM keeps for itself is the ANSWER SHAPE: createUser() returns
        // errors for a human to read on a web page, and a SCIM client needs a
        // status and a `scimType`. That translation is this module's job and
        // stays here, which is the same split oauth2_bcp.js has with oauth2.js
        // — one decides, the other says it in its own protocol.
        // ---------------------------------------------------------------------
        let dn;
        // ALL OR NOTHING (ASVS 5.0.0 2.3.3): createUser() writes the entry
        // before the resource is merged over it, so a refusal after that
        // point would leave a bare entry nobody asked for, and a retry would
        // meet its own name as a conflict. Each refusal below the create goes
        // through undoCreate(), which deletes what this request made.
        let createdHere = '';
        const undoCreate = (err: any): any => {
          // THE UNIT FIRST (#1590 P8): where it holds the entry's image it
          // undoes everything this request wrote, the entry with the rest;
          // the delete below is for where it cannot (memory mode, units
          // off).
          if (createdHere && writeScope.undoOperation(
            'a SCIM create that was refused', [['d', createdHere]])) {
            createdHere = '';
          }
          if (createdHere) {
            // `undo`: a person who never stood is told nothing, and no
            // observer hears of an account removed (#1590 P1, as a service
            // account's compensation does): the mail it queued outlived
            // the unit of work that rolled the create back.
            const undone = directory.deletePerson(createdHere,
              { door: 'a SCIM create that was refused', undo: true });
            if (!undone.ok) {
              log.warn(errorCodes.tag('STS-SCIM-0090') + 'scim: a refused ' +
                       'create left ' + createdHere + ' behind: ' +
                       (undone.reason || 'not deleted') + '.');
            }
            createdHere = '';
          }
          return err;
        };
        if (existing) {
          // An update keeps the DN it has. A rename is an LDAP modrdn rather
          // than a PUT — and since 2026-09-14 it would not change the SCIM id
          // either, which is the entry's `entryUUID`.
          dn = existing.dn;

          // UNIQUENESS on an update, which createUser() cannot answer because
          // nothing is being created. The same lookup it uses, so both doors
          // agree about what "taken" means — and compared by DN, so that
          // leaving somebody's userName as it was is not a conflict with
          // themselves.
          const clash = directory.existingUserEntry(userName);
          if (clash &&
              directory.normalizeDn(clash.dn) !== directory.normalizeDn(
                  existing.dn)) {
            throw coded('STS-LDAP-0005',
                        new SCIMMY.Types.Error(409, 'uniqueness',
              'There is already a user called "' + userName + '" here, at ' +
              clash.dn +
              '. RFC 7643 section 4.1.1 makes userName unique, and this ' +
              'directory keeps one entry per person at every door.'));
          }
          // A CHANGED userName is a new username (#3349): see
          // `principalNamesake()`, which passes one left as it was.
          const namesake = directory.principalNamesake(userName, existing.dn);
          if (namesake) {
            throw coded('STS-LDAP-0312',
              new SCIMMY.Types.Error(409, 'uniqueness',
                directory.namesakeSentence(userName, namesake)));
          }
        } else {
          // THE RESOURCE AS IT WILL BE WRITTEN, HELD TO THE REALM'S
          // ATTRIBUTE POLICY (#396) BEFORE ANYTHING IS: createUser() below
          // writes the entry with nothing of the resource on it, and the
          // resource is merged over it a few lines later, so it is this —
          // not that create — the policy is asked of (createUser() is told
          // so with `requiredExempt`). A resource the mapping refuses is
          // left to that refusal, below.
          const preview = scimMap.fromScimUser(data, {});
          if (!preview.errors.length) {
            const prospective = Object.assign({ uid: [userName] },
                                              preview.attributes);
            if (customValues) {
              realmSchema.applyTo(prospective, customValues);
            }
            attributePolicy.deriveCommonName(prospective);
            // WHOSE PROFILE (#1241): the newcomer's — the uid's groups
            // (any already listing the DN they will have) and their own
            // reference, which SCIM does not map, so `default` unless a
            // group names one. SCIM's `groups` is read-only (RFC 7643
            // section 4.1.2), so a create adds no group.
            const incomplete = attributePolicy.createRefusal(
              prospective, { uid: userName, attributes: prospective });
            if (incomplete) {
              throw coded('STS-LDAP-0162',
                new SCIMMY.Types.Error(400, 'invalidValue',
                  incomplete.message + ' Over SCIM: userName is uid, ' +
                  'name.givenName givenName, name.familyName sn, ' +
                  'displayName cn and emails mail.'));
            }
          }
          const made = directory.createUser(userName, {
            origin: 'scim',
            channel: 'http',
            protocol: 'SCIM',
            requiredExempt: 'scim',
            // The persona, only where scim.inventOnCreate asks for it — and
            // createUser() invents nothing in product mode either way.
            invent: this.inventOnCreate(),
            // WHO provisioned them. It used to be blank, because nothing at
            // these endpoints authenticated and audit.js's actor resolver reads
            // the browser session — which a provisioning client does not have.
            // Now there is a credential, so the row can say whose act this was;
            // it is passed rather than resolved because only this request
            // knows.
            actor: (req && req.scimAuth && req.scimAuth.principal) || '',
            // THE PROVISIONING CLIENT (#539), whose locale policy gives the
            // person a language where the resource names none. Only an
            // OAuth caller has a client_id; any other scheme gets the
            // realm's default profile.
            application: (req && req.scimAuth && req.scimAuth.clientId) || '',
            note: 'provisioned over SCIM 2.0' +
                  ((req && req.scimAuth && req.scimAuth.scheme &&
                    req.scimAuth.scheme !== 'anonymous')
                    ? ' (' + req.scimAuth.scheme + ')' : '')
          });
          // AN ADMINISTRATOR ROLE NAMES THIS DN ALREADY (#3279).
          if (!made.ok && errorCodes.codeOf(made) === 'STS-SCIM-0097') {
            throw this.twoPersonRefusal(req, 'user.create', made);
          }
          if (!made.ok) {
            // `existing` on the refusal is how createUser() reports a name that
            // is taken, and it is the only one of its refusals that is a 409
            // rather than a 400 — a client retries a conflict differently from
            // the way it retries a bad value. The directory's own code for
            // which refusal it was, or this one.
            throw coded(errorCodes.codeOf(made) || 'STS-SCIM-0009',
              new SCIMMY.Types.Error(made.existing ? 409 : 400,
                made.existing ? 'uniqueness' : 'invalidValue',
                (made.errors || []).join(' ')));
          }
          dn = made.dn;
          createdHere = made.dn;
        }

        // Read back rather than reusing what came in, because on a create the
        // entry createUser() just wrote is what the SCIM attributes are merged
        // OVER — objectClass, the description saying where it came from, and
        // the invented persona values it filled. The window rule then does the
        // rest: what SCIM sent replaces what it maps, and everything else
        // stays.
        const before = directory.readPerson(dn);
        const converted = scimMap.fromScimUser(data,
                                               before ? before.attributes : {});
        // A LANGUAGE THE LOCALE POLICY GAVE THE NEW PERSON (#539) survives
        // the merge where the resource names none: the merge replaces what
        // SCIM maps, and an absent preferredLanguage would otherwise remove
        // the one createUser() just wrote. Only on a create — an update that
        // leaves it out is a client's removal, and is honoured.
        if (!existing && before && !converted.attributes.preferredLanguage &&
            !converted.attributes.preferredlanguage) {
          const given = (before.attributes || {}).preferredlanguage ||
                        (before.attributes || {}).preferredLanguage;
          if (given && [].concat(given).length) {
            converted.attributes.preferredLanguage = [].concat(given);
          }
        }
        if (converted.errors.length) {
          throw undoCreate(coded('STS-SCIM-0010',
            new SCIMMY.Types.Error(400, 'invalidValue',
                                   converted.errors.join(' '))));
        }
        if (customValues) {
          realmSchema.applyTo(converted.attributes, customValues);
        }
        // A `cn` FROM THE NAMES where the resource gives no displayName
        // (#396), as every other door does; and on an update, no required
        // value taken away — a PATCH reaches here as the whole resource too.
        const cnDerived =
          attributePolicy.deriveCommonName(converted.attributes);
        if (existing && before) {
          // WHOSE PROFILE (#1241): the person as the write leaves them —
          // their own stsAttributePolicy (SCIM maps none, so the entry's)
          // and the groups they are in, read by their uid.
          const taken = attributePolicy.editRefusal(
            before.attributes || {}, converted.attributes,
            { uid: userName,
              attributes: Object.assign({}, before.attributes || {},
                                        converted.attributes) });
          if (taken) {
            throw coded('STS-LDAP-0164',
              new SCIMMY.Types.Error(400, 'invalidValue', taken.message));
          }
        }

        // The manager arrives as a SCIM id and is stored as the DN LDAP's
        // `manager` holds (2026-09-14); a value naming no entry is kept as
        // sent.
        if (converted.attributes.manager) {
          try {
            converted.attributes.manager =
              [].concat(converted.attributes.manager).map((value) => {
                return directory.dnForResourceId(value);
              });
          } catch (e) {
            log.debug("Caught in the SCIM User ingress handler: " +
                      ((e && e.message) || e));
            throw undoCreate(e);
          }
        }
        // The links, where the resource said them: REPLACED, whatever the
        // entry carried — a removal among them ends that partner's sessions
        // through the directory's own write hook.
        if (linkValues) {
          Object.keys(converted.attributes).forEach(function (name) {
            if (name.toLowerCase() === 'federationlink') {
              delete converted.attributes[name];
            }
          });
          if (linkValues.length) {
            converted.attributes.federationLink = linkValues;
          }
        }
        // `scim` (#64): an address a provisioning client sends is verified —
        // SCIM is one of the trusted sources rcbj named.
        // THE SECOND HALF OF A CREATE (#2971): createUser() made the entry
        // and this write puts SCIM's values over it, so it is the create,
        // and the create's rule is scim:write's. An update is asked.
        // A `cn` derived above where the entry held none is the service's
        // filling of an empty name, not the caller's change of one
        // (`ProtectedFields.filling()`).
        // #3028: a person is under ou=users, so this is null. An entry
        // whose immediate parent RDN is ou=agents is the register.
        const agentRefusal = this.agentRegisterRefusal(req, dn);
        if (agentRefusal) {
          throw undoCreate(agentRefusal);
        }
        // `completesCreate` (#3093): on a create this write is the create's
        // second half, so the entry keeps ONE instant for createTimestamp
        // and modifyTimestamp — RFC 7643 section 3.1's `lastModified` equal
        // to `created` on a resource nobody has modified. They were two
        // readings of the clock, a few milliseconds and sometimes a second
        // boundary apart (`stampWritten()` in ldap_server.js argues it).
        const completesCreate = !!createdHere;
        const writePersonNow = (): any => {
          const write = (): any => {
            return directory.writePerson(dn, converted.attributes,
                                         { mailSource: 'scim',
                                           completesCreate });
          };
          return cnDerived ? ProtectedFields.filling(['cn'], write) : write();
        };
        const written = createdHere
          ? ProtectedFields.asDirectory(writePersonNow)
          : writePersonNow();
        if (!written.ok && written.reason === 'protected-field') {
          throw undoCreate(this.protectedRefusal(req, written));
        }
        // TWO-PERSON APPROVAL (#3279), as for a group below.
        if (!written.ok && written.reason === 'two-person-approval') {
          throw undoCreate(this.twoPersonRefusal(req, 'user.update', written));
        }
        if (!written.ok) {
          // 500 and not 507 for a full directory: RFC 7644 section 3.12 lists
          // no 507, and scimmy refuses to build an error it does not list.
          throw undoCreate(coded(
            errorCodes.codeOf(written) || 'STS-SCIM-0011',
            new SCIMMY.Types.Error(written.reason === 'full' ? 500 : 400,
              written.reason === 'full' ? null : 'invalidValue',
              written.reason === 'full'
                ? 'The directory holds its maximum of ' +
                  directory.maxEntries() +
                  ' entries (ldap.maxEntries). Nothing was written.'
                : 'The entry could not be written at ' + dn + ' (' +
                  written.reason + ').')));
        }
        createdHere = '';

        // The credential-claim fill, FOR THE PERSON THIS REQUEST CREATED.
        // createUser() already ran applyVcAttributes() on the entry it made —
        // but the write just above REPLACED the attribute set with SCIM's
        // window merged over it, so a mapped attribute the client did not send
        // (a `street` the persona had invented, say) is gone again. This puts
        // back only what is ABSENT, so nothing the SCIM client sent is touched,
        // and /admin/vc's selection reaches a provisioned person exactly as it
        // reaches one who signed in.
        //
        // **IT WAS `populateVcAttributes()` — THE WHOLE-REALM SWEEP — UNTIL
        // 2026-09-07, AND THAT MADE THIS DOOR QUADRATIC.** That function walks
        // every entry in the realm twice, and this called it once per person,
        // to fix up the one entry named on the line above. Five thousand
        // creates over SCIM took 254.6s and slowed from 8.79ms each to 101.54ms
        // as the directory filled; `/admin-api` and LDAP, which never called
        // it, did the same five thousand in 4.1s and 2.2s and stayed flat. See
        // populateVcAttributesAt() in ldap/ldap_server.js, which argues why the
        // sweep is still right for the two callers that mean every entry and
        // wrong for every caller that means one.
        if (!existing && this.inventOnCreate()) {
          // Still the create (#3093): what it fills does not move
          // `meta.lastModified` off `meta.created`.
          directory.populateVcAttributesAt(dn, { completesCreate: true });
        }

        // ONLY THE UPDATE IS RECORDED HERE. createUser() writes its own
        // `user.create` row — naming SCIM, because it now takes a protocol —
        // and a second row from this module would be one act counted twice at
        // the SAME layer, which is the double-recording rule 3c warns about.
        // The HTTP call is a different layer and is recorded by app.js either
        // way.
        if (existing) {
          this.auditScim('user.update', dn, converted.attributes, req);
        }

        const entry = directory.readPerson(dn);
        log.debug("Leaving the SCIM User ingress handler. The entry was " +
                  (written.created ? 'created.' : 'updated.'));
        return scimMap.prune(this.userResourceFor(entry, req));
      }))
      .degress(async (resource, ctx) => {
        log.debug("Entering the SCIM User degress handler. id=" + resource.id);
        // WHO ANSWERS FOR AN AGENT (#3028): see stewardRefusal().
        const leaving = directory.readPerson(resource.id);
        const stewardHere = leaving && this.stewardRefusal((ctx || {}).req,
          'directory-person', 'delete', leaving.dn);
        if (stewardHere) {
          throw stewardHere;
        }
        // AN ADMINISTRATOR'S ACCOUNT (#2733): see administratorRefusal().
        if (this.protectsAdministrators() &&
            this.entryAdministers(directory.readPerson(resource.id))) {
          throw this.administratorRefusal((ctx || {}).req, 'delete the User ' +
            'of an administrator of this realm');
        }
        // A HOLDER'S ACCOUNT (#645): see securityRefusal().
        if (this.entryHoldsSecurity(directory.readPerson(resource.id))) {
          const refusedHere = this.securityRefusal((ctx || {}).req,
            'delete the User of a person who holds the Security ' +
            'Administrator\'s role');
          if (refusedHere) {
            throw refusedHere;
          }
        }
        // #3028: a person id is not an ou=agents DN, so this is null.
        const agentRefusal = this.agentRegisterRefusal((ctx || {}).req,
          resource.id);
        if (agentRefusal) {
          throw agentRefusal;
        }
        const removed = directory.deletePerson(resource.id);
        // THE LAST SECURITY ADMINISTRATOR (#3072): RFC 7644 section 3.12's
        // 400, the request valid and the state it would leave refused.
        if (!removed.ok && removed.reason === 'last-security-administrator') {
          throw coded('STS-ADMIN-1135',
            new SCIMMY.Types.Error(400, 'mutability', removed.errors[0]));
        }
        if (!removed.ok && removed.reason === 'protected') {
          // THE DEFAULT REALM'S BOOTSTRAP ADMINISTRATOR (2026-09-13), which no
          // door may delete — see ldap_server.js's
          // isBootstrapAdministratorEntry(). RFC 7644 section 3.12 lists 403
          // for a request the server refuses to perform on an otherwise valid
          // resource.
          throw coded(errorCodes.codeOf(removed) || 'STS-SCIM-0012',
            new SCIMMY.Types.Error(403, null,
              'The entry at ' + resource.id + ' is its realm\'s bootstrap ' +
              'administrator (admin.bootstrapUsername), and it cannot be ' +
              'deleted.'));
        }
        if (!removed.ok) {
          throw coded(errorCodes.codeOf(removed) || 'STS-SCIM-0012',
            new SCIMMY.Types.Error(removed.reason === 'notLeaf' ? 400 : 404,
            removed.reason === 'notLeaf' ? 'invalidValue' : null,
            removed.reason === 'notLeaf'
              ? 'The entry at ' + resource.id + ' has children, and this ' +
                'directory refuses a delete of anything that is not a leaf ' +
                '(RFC 4511 section 4.8). Delete what is under it first.'
              : 'There is no entry at ' + resource.id + ' under ' +
                directory.usersDn() + '.'));
        }
        // The directory takes the person out of every group that lists them
        // (forgetGroupMemberships(), #1612) and logs it for the batch, in one
        // walk (#351); a SCIM client need not remove them from their groups
        // first.
        this.auditScim('user.delete', resource.id, {}, (ctx || {}).req);
        // INSIDE A BULK (#351), every so many deletes: the batch's gathered
        // sign-outs are handed over and the event loop turns once, so a
        // BulkRequest of thousands never holds this process for all of them.
        const step = directory.personBatchStep();
        if (step) {
          await step;
        }
        log.debug("Leaving the SCIM User degress handler.");
      });

    SCIMMY.Resources.declare(SCIMMY.Resources.Group)
      .egress((resource, ctx) => {
        log.debug("Entering the SCIM Group egress handler. id=" +
                  (resource.id || '(a list)'));
        const req = (ctx || {}).req;
        if (resource.id) {
          const entry = directory.readGroupEntry(resource.id);
          if (!entry) {
            throw coded('STS-SCIM-0013', new SCIMMY.Types.Error(404, null,
              'There is no group at ' + resource.id + '. An entry that ' +
              'exists and is not a group answers the same way: it is not a ' +
              'Group resource either.'));
          }
          log.debug("Leaving the SCIM Group egress handler. One resource.");
          return this.groupResourceFor(entry, req);
        }
        const all = directory.allGroupEntries().map((entry) => {
          return this.groupResourceFor(entry, req);
        });
        const matched = this.applyFilter(resource.filter, all,
          SCIMMY.Resources.Group.schema.definition);
        log.debug("Leaving the SCIM Group egress handler. " + matched.length +
                  " of " + all.length + " group(s).");
        return matched.map(scimMap.prune);
      })
      .ingress(claimingIngress('Group', async (resource, data, ctx) => {
        log.debug("Entering the SCIM Group ingress handler. id=" +
                  (resource.id || '(a create)'));
        const req = (ctx || {}).req;
        // Trimmed and written back for the reason the User handler's userName
        // is: this becomes both the RDN value and the `cn` attribute, and
        // trimming one of the two is one group with two names.
        const displayName = String(data.displayName || '').trim();
        if (data.displayName !== undefined) {
          data.displayName = displayName;
        }
        const existing = resource.id ?
          directory.readGroupEntry(resource.id) : null;
        if (resource.id && !existing) {
          throw coded('STS-SCIM-0013',
            new SCIMMY.Types.Error(404, null,
                                   'There is no group at ' + resource.id +
                                   '.'));
        }
        // WHO ANSWERS FOR AN AGENT (#3028): see stewardRefusal(). Its
        // members are who they are, so any write of the group is asked.
        const stewardHere = this.stewardRefusal(req, 'directory-group',
          existing ? 'update' : 'create',
          existing ? existing.dn : directory.groupDnFor(displayName));
        if (stewardHere) {
          throw stewardHere;
        }
        // A CONSOLE ROLE GROUP (#2733): see administratorRefusal(). Its
        // name now, by cn and by DN, and the name the write would give it,
        // so neither a create under a role group's cn nor a rename onto one
        // passes.
        if (this.protectsAdministrators() && this.isRoleGroup(existing
              ? [this.groupCnOf(existing, resource.id), existing.dn,
                 data.displayName === undefined ? '' : displayName]
              : [displayName])) {
          throw this.administratorRefusal(req, existing
            ? 'change a group that confers one of this service\'s roles'
            : 'create a group that confers one of this service\'s roles');
        }
        // THE ROLE'S GROUP (#645): see securityRefusal().
        // Its name now and the name the write would give it.
        if ((existing ? [this.groupCnOf(existing, resource.id), displayName]
                      : [displayName]).some((one) => {
          return this.isSecurityGroup(one);
        })) {
          const refusedHere = this.securityRefusal(req,
            'change the Security Administrator\'s group');
          if (refusedHere) {
            throw refusedHere;
          }
        }

        const converted = scimMap.fromScimGroup(data,
                                                existing ? existing.attributes :
                                                {});
        if (converted.errors.length) {
          throw coded('STS-SCIM-0014',
            new SCIMMY.Types.Error(400, 'invalidValue',
                                   converted.errors.join(' ')));
        }

        // The same DN-syntax rule createUser() applies to a username, read from
        // the one place it is written (see nameUsableInDn() in ldap_server.js).
        // A group has no createUser() of its own to defer to — nothing but an
        // `ldapadd` and this creates one — so the CHECK is shared even though
        // the door is not. Only on a create: an update keeps the DN it has, so
        // a displayName that could not have been an RDN moves nothing, and
        // refusing it would make a group an `ldapadd` put there with an awkward
        // name un-editable over SCIM.
        if (!existing && !directory.nameUsableInDn(displayName)) {
          throw coded('STS-LDAP-0046',
                      new SCIMMY.Types.Error(400, 'invalidValue',
            'This displayName carries a character RFC 4514 section 2.4 ' +
            'reserves in a DN (one of , = + < > # ; " \\). A group here is ' +
            'stored at a its entry\'s DN, so such a name would produce a ' +
            'group that cannot be read back. Refused rather than escaped, ' +
            'for the reason createUser() refuses the same characters in a ' +
            'username: an `ldapadd` can still create it, with the escaping ' +
            'written out by the client.'));
        }

        const dn = existing ? existing.dn : directory.groupDnFor(displayName);
        if (!existing && directory.readGroupEntry(dn)) {
          throw coded('STS-LDAP-0004', new SCIMMY.Types.Error(409, 'uniqueness',
            'There is already a group at ' + dn + '.'));
        }

        // A MEMBER THAT NAMES NOTHING IS REFUSED since 2026-11-10 (rcbj): a
        // group lists only what is there, and a delete takes a DN out of every
        // group (`ldap_server.js` membersNamingNothing() and
        // forgetGroupMemberships()). writeGroupEntry() is where it is refused,
        // answered below as 400 invalidValue naming what is not there. Until
        // then one was accepted, so the state /admin/groups reports could be
        // produced. A MEMBER ARRIVES AS A SCIM ID AND IS STORED AS A DN
        // (2026-09-14): a `member` value is a DN in LDAP, and every reader of a
        // group here — the groups claim, /admin/groups, an ldapsearch — reads
        // it as one. A value that names no entry is kept as it was sent, and
        // so refused by name.
        if (converted.attributes.member) {
          converted.attributes.member = converted.attributes.member
            .map((value) => {
              return directory.dnForResourceId(value);
            });
        }
        // #3028: a new group is under ou=groups. An entry already sitting
        // directly under ou=agents is the register.
        const agentRefusal = this.agentRegisterRefusal(req, dn);
        if (agentRefusal) {
          throw agentRefusal;
        }
        // THE SECURITY ADMINISTRATOR ROSTER'S CLAIM (#3072,
        // `common/security_roster.ts`): asked for by the directory, taken,
        // and the same write made again inside it.
        const written: any = await SecurityRoster.writeWithClaim(() => {
          return directory.writeGroupEntry(dn, converted.attributes);
        }, (sentence) => {
          return errorCodes.mark({ ok: false, reason: 'security-roster',
                                   errors: [sentence] }, 'STS-ADMIN-1136');
        });
        if (!written.ok && written.reason === 'protected-field') {
          throw this.protectedRefusal(req, written);
        }
        // TWO-PERSON APPROVAL (#3279), whatever scim.protectAdministrators
        // says: `roleHolderAdded()` in ldap_server.js.
        if (!written.ok && written.reason === 'two-person-approval') {
          throw this.twoPersonRefusal(req, 'group.update', written);
        }
        if (!written.ok && (written.reason === 'last-security-administrator' ||
                            written.reason === 'security-roster')) {
          throw coded(errorCodes.codeOf(written) || 'STS-ADMIN-1135',
            new SCIMMY.Types.Error(400, 'mutability', written.errors[0]));
        }
        if (!written.ok) {
          // 500 and not 507 for a full directory: RFC 7644 section 3.12 lists
          // no 507, and scimmy refuses to build an error it does not list.
          throw coded(errorCodes.codeOf(written) || 'STS-SCIM-0011',
            new SCIMMY.Types.Error(written.reason === 'full' ? 500 : 400,
              written.reason === 'full' ? null : 'invalidValue',
              written.reason === 'full'
                ? 'The directory holds its maximum of ' +
                  directory.maxEntries() +
                  ' entries (ldap.maxEntries). Nothing was written.'
                : written.reason === 'danglingMember'
                ? 'Nothing is stored at ' +
                  (written.members || []).join(', ') + ', so it cannot be a ' +
                  'member of this group. A group lists only people, groups ' +
                  'and applications that are there: create them first. ' +
                  'Nothing was written.'
                : 'The entry could not be written at ' + dn + ' (' +
                  written.reason + ').'));
        }

        this.auditScim(written.created ? 'group.create' : 'group.update', dn,
                  converted.attributes, req);

        log.debug("Leaving the SCIM Group ingress handler. The entry was " +
                  (written.created ? 'created.' : 'updated.'));
        return scimMap.prune(
          this.groupResourceFor(directory.readGroupEntry(dn), req));
      }))
      .degress((resource, ctx) => {
        log.debug("Entering the SCIM Group degress handler. id=" + resource.id);
        const doomed = directory.readGroupEntry(resource.id);
        // WHO ANSWERS FOR AN AGENT (#3028): see stewardRefusal().
        const stewardHere = doomed && this.stewardRefusal((ctx || {}).req,
          'directory-group', 'delete', doomed.dn);
        if (stewardHere) {
          throw stewardHere;
        }
        // A CONSOLE ROLE GROUP (#2733): see administratorRefusal().
        if (doomed && this.protectsAdministrators() &&
            this.isRoleGroup([this.groupCnOf(doomed, resource.id),
                              doomed.dn])) {
          throw this.administratorRefusal((ctx || {}).req,
            'delete a group that confers one of this service\'s roles');
        }
        // THE ROLE'S GROUP (#645): see securityRefusal().
        if (doomed && this.isSecurityGroup(this.groupCnOf(doomed,
                                                          resource.id))) {
          const refusedHere = this.securityRefusal((ctx || {}).req,
            'delete the Security Administrator\'s group');
          if (refusedHere) {
            throw refusedHere;
          }
        }
        if (doomed) {
          // #3028: the same refusal as the group write, on the stored DN.
          const agentRefusal = this.agentRegisterRefusal((ctx || {}).req,
            doomed.dn);
          if (agentRefusal) {
            throw agentRefusal;
          }
        }
        const removed = directory.deleteGroupEntry(resource.id);
        if (!removed.ok && removed.reason === 'last-security-administrator') {
          throw coded('STS-ADMIN-1135',
            new SCIMMY.Types.Error(400, 'mutability', removed.errors[0]));
        }
        if (!removed.ok) {
          throw coded(errorCodes.codeOf(removed) || 'STS-SCIM-0012',
            new SCIMMY.Types.Error(removed.reason === 'notLeaf' ? 400 : 404,
            removed.reason === 'notLeaf' ? 'invalidValue' : null,
            removed.reason === 'notLeaf'
              ? 'The entry at ' + resource.id + ' has children and this ' +
                'directory refuses a delete of anything that is not a leaf.'
              : 'There is no group at ' + resource.id + '.'));
        }
        this.auditScim('group.delete', resource.id, {}, (ctx || {}).req);
        log.debug("Leaving the SCIM Group degress handler.");
      });
    // THE AGENT RESOURCE (#3028), whose handlers are `scim_agents.ts`'s:
    // the register's acts, and no directory write of this file's.
    this.deps.agentResource.declare(schemas[ScimAgents.SCHEMA],
      [schemas[ScimAgents.EXTENSION], schemas[ScimAgents.GOVERNANCE]], {
        base: (req: ScimRequest): string => {
          return this.deps.baseUrlOf(req) + BASE;
        },
        applyFilter: this.applyFilter.bind(this)
      });
    log.debug("Leaving Scim.declareResources().");
  }

  // ---------------------------------------------------------------------------
  // THE AUDIT ROW FOR A SCIM WRITE.
  //
  // It uses the DIRECTORY vocabulary — `user.create`, `group.update` and the
  // rest — rather than a set of SCIM actions of its own, and that is the
  // decision worth recording. A SCIM POST and an `ldapadd` are the same act
  // arriving by two routes; giving them different action names would mean a
  // reader filtering /admin/audit for "a user was created" seeing only half the
  // creations, which is the blind spot rule 3c warns about. The PROTOCOL column
  // is what says which door it came through, and the channel is `http` because
  // it did.
  //
  // NO VALUES ARE NAMED, only attribute names — audit.js's rule, unchanged. It
  // matters here as much as anywhere: a SCIM body is somebody's HR record.
  //
  // The HTTP call itself is ALSO recorded, by app.js's call log, as a protocol
  // endpoint call. That is one act producing two rows at two layers, which the
  // audit page already says happens and is why this does not try to suppress
  // it.
  // ---------------------------------------------------------------------------
  private auditScim(action: string, dn: string, attributes: any,
                    req: ScimRequest): void {
    const { log, audit } = this.deps;
    log.debug("Entering Scim.auditScim().");
    audit.audit({
      action: action,
      // The authenticated caller, which this surface has had since the SCIM
      // endpoints started requiring one. It is passed in rather than resolved
      // by audit.js's actor resolver, because that resolver reads the browser
      // session and a provisioning client has none — the whole point of the
      // schemes in scim_auth.ts is that a caller can be somebody without one.
      actor: (req && req.scimAuth && req.scimAuth.principal) || '',
      protocol: 'SCIM',
      channel: 'http',
      target: dn,
      summary: 'SCIM ' + (action.indexOf('.create') > 0 ? 'created' :
                          action.indexOf('.delete') > 0 ? 'deleted' :
                          'updated') +
               ' ' + dn,
      detail: { attributes: Object.keys(attributes || {}).sort().join(', ') }
    });
    log.debug("Leaving Scim.auditScim().");
  }

  // ---------------------------------------------------------------------------
  // /Me (section 3.11), WHICH USED TO BE A REFUSAL AND IS NOW AN ALIAS.
  //
  // It answered 501 for one reason — "nothing here authenticates, so there is
  // never a subject to alias" — and that sentence stopped being true the moment
  // these endpoints started requiring a credential. Leaving the 501 in place
  // would have been the most easily-noticed lie on this surface: a client reads
  // the ServiceProviderConfig, authenticates, and is told there is nobody to
  // be.
  //
  // So it resolves the authenticated subject to a directory entry and delegates
  // to the SAME User handlers /Users/{id} uses — no second read path, no second
  // write path, and therefore nothing that can come to disagree about what a
  // User resource is.
  //
  // **THE 501 IS STILL REACHABLE AND IS STILL THE RIGHT ANSWER IN TWO CASES**,
  // which is why it was worth keeping rather than replacing: when the caller is
  // ANONYMOUS, because there genuinely is no subject (unreachable at /Me since
  // authentication stopped being something that could be turned off on
  // 2026-09-06, and kept as the guard); and on POST, because /Me creates the
  // authenticated subject and the subject of a request is by definition already
  // there. A caller whose credential names somebody with no directory entry
  // gets a 404 instead — the alias resolved and there is nothing at the end of
  // it, which is a different sentence.
  //
  // The COMMON case for that 404 is worth knowing: a client_credentials token
  // has no person behind it, and a client certificate authenticates a DN. Both
  // are perfectly good credentials for provisioning somebody else and neither
  // is anybody /Me could be.
  // ---------------------------------------------------------------------------
  private meSubject(req: ScimRequest): string {
    const { log, stats, directory, SCIMMY } = this.deps;
    const { coded } = this;
    log.debug("Entering Scim.meSubject().");
    const decision = req.scimAuth || {};
    if (!decision.ok || decision.anonymous || !decision.principal) {
      log.debug("Leaving Scim.meSubject(). Nobody authenticated.");
      throw coded('STS-SCIM-0015', new SCIMMY.Types.Error(501, null,
        '/Me is an alias for the subject the request authenticated as (RFC ' +
        '7644 section 3.11), and this request authenticated as nobody — ' +
        'authentication is turned off here, so there is no subject to alias. ' +
        'Present a credential, or ask for the user by id. This is a 501 ' +
        'rather than a 404 because the alias is unavailable, not because the ' +
        'resource is missing.'));
    }
    // Through the one resolver every other reader of this directory uses, so
    // that `alice` and `urn:uuid:<entryUUID>` reach ONE entry and a name with
    // an '@' reaches the entry that holds it whole (#3215); the reason this
    // is not a lookup by the raw principal. objectFor() then handles all three
    // identity shapes, including the DN of a client certificate and a DID,
    // which a lookup by username could not.
    const key = stats.personKeyOf(decision.principal) || decision.principal;
    const located = directory.objectFor(key);
    if (!located || !located.found) {
      log.debug("Leaving Scim.meSubject(). " + key + " has no entry.");
      throw coded('STS-SCIM-0016', new SCIMMY.Types.Error(404, null,
        'This request authenticated as "' + decision.principal + '", and ' +
        'there is no entry for them ' +
        'under ' + directory.usersDn() + ' — so the alias resolves to ' +
        'nothing. That is the ordinary answer for a client_credentials token ' +
        'or a client certificate, neither of which has a person behind it: ' +
        'both are good credentials for provisioning somebody else, and ' +
        'neither is anybody /Me could be. Create the entry first, or use ' +
        '/Users.'));
    }
    log.debug("Leaving Scim.meSubject(). " + located.dn);
    return located.dn;
  }

  private listHandler(type: string, Resource: any): ScimHandler {
    const { log } = this.deps;
    log.debug("Entering Scim.listHandler().");
    log.debug("Leaving Scim.listHandler().");
    return async (req, res) => {
      const list = await new Resource(this.queryParams(req))
        .read({ req: req });
      this.sendScim(req, res, { operation: 'list', resourceType: type },
                    HttpStatus.OK,
                    list);
    };
  }

  private searchHandler(type: string, Resource: any): ScimHandler {
    const { log, SCIMMY } = this.deps;
    const { coded } = this;
    log.debug("Entering Scim.searchHandler().");
    log.debug("Leaving Scim.searchHandler().");
    return async (req, res) => {
      const body = this.scimBody(req) || {};
      // The schema URN is REQUIRED on a SearchRequest (section 3.4.3) and is
      // checked, unlike most things here: a POST to .search carrying an
      // ordinary resource body is a client that meant to create something, and
      // answering it as an empty search would be the most confusing possible
      // reply.
      const schemas = Array.isArray(body.schemas) ? body.schemas : [];
      if (schemas.indexOf(SEARCH_REQUEST_URN) < 0) {
        throw coded('STS-SCIM-0018',
                    new SCIMMY.Types.Error(400, 'invalidSyntax',
          'A .search body must carry schemas: ["' + SEARCH_REQUEST_URN +
          '"] (RFC 7644 section 3.4.3).'));
      }
      const list = await new Resource(this.searchParams(body))
        .read({ req: req });
      this.sendScim(req, res, { operation: 'search', resourceType: type },
                    HttpStatus.OK,
                    list);
    };
  }

  private readHandler(type: string, Resource: any): ScimHandler {
    const { log } = this.deps;
    log.debug("Entering Scim.readHandler().");
    log.debug("Leaving Scim.readHandler().");
    return async (req, res) => {
      const one = await new Resource(String(req.params.id),
                                     this.queryParams(req)).read({ req: req });
      this.sendScim(req, res, { operation: 'read', resourceType: type },
                    HttpStatus.OK,
                    one);
    };
  }

  private createHandler(type: string, Resource: any): ScimHandler {
    const { log, directory, createClaims, SCIMMY } = this.deps;
    const { coded } = this;
    log.debug("Entering Scim.createHandler().");
    log.debug("Leaving Scim.createHandler().");
    return async (req, res) => {
      const body = this.scimBody(req);
      // -----------------------------------------------------------------------
      // THE NAME IS CLAIMED FIRST WHEN SEVERAL NODES WRITE ONE STORE
      // (2026-09-14, #46 section 3). Two creates of one userName on two nodes
      // each found nobody and each answered 201 with an id, and the store could
      // keep only one of them — so the other client held an id naming nothing.
      // The second is a 409 `uniqueness` now, exactly what it would have been a
      // moment later; a store that cannot be asked is a 500. Inert anywhere a
      // create cannot race. `ldap/directory_create_claims.ts` argues it.
      // -----------------------------------------------------------------------
      const given = (body && typeof body === 'object') ? body : {};
      // An agent's id is made here and is nobody's name to race for (#3028).
      const held = type === 'Agent'
        ? { ok: true, settle: () => undefined }
        : await directory.claimCreate(type === 'User'
        ? { username: given.userName } : { group: given.displayName });
      if (!held.ok && held.reason === 'name') {
        // 400 invalidValue: the name cannot be stored, and a retry will not
        // shorten it (#1402). RFC 7644 section 3.12 lists no 503.
        throw coded('STS-LDAP-0210', new SCIMMY.Types.Error(400,
          'invalidValue', createClaims.refusalMessage(held)));
      }
      if (!held.ok && held.reason === 'store') {
        // 500 and not 503: RFC 7644 section 3.12 lists no 503, which is the
        // same reading `scim_auth.ts` makes of its own store failure.
        throw coded('STS-LDAP-0093', new SCIMMY.Types.Error(500, null,
          createClaims.refusalMessage(held)));
      }
      if (!held.ok) {
        throw coded('STS-LDAP-0092', new SCIMMY.Types.Error(409, 'uniqueness',
          createClaims.refusalMessage(held)));
      }
      // Claimed: the ingress handler must not claim the same name again.
      req.__scimCreateClaimed = true;
      let created;
      try {
        created = await new Resource(this.queryParams(req))
          .write(body, { req: req });
      } catch (e) {
        log.debug("Caught in Scim.createHandler(): " + ((e && e.message) || e));
        held.settle(false);
        throw e;
      }
      held.settle(true);
      this.sendScim(req, res, { operation: 'create', resourceType: type },
                    HttpStatus.CREATED,
                    created,
                    this.locationPrefix(req, type + 's') +
                      encodeURIComponent(created.id));
    };
  }

  private replaceHandler(type: string, Resource: any): ScimHandler {
    const { log } = this.deps;
    log.debug("Entering Scim.replaceHandler().");
    log.debug("Leaving Scim.replaceHandler().");
    return async (req, res) => {
      const body = this.scimBody(req);
      const updated = await new Resource(String(req.params.id),
                                         this.queryParams(req))
        .write(body, { req: req });
      this.sendScim(req, res, { operation: 'replace', resourceType: type },
                    HttpStatus.OK,
                    updated);
    };
  }

  // PATCH is the one operation this file does not implement at all: scimmy's
  // PatchOp reads the resource through egress, applies the operations against
  // the schema, and writes the result back through ingress. So the two handlers
  // above are what makes PATCH work, and there is no third code path to keep in
  // step.
  //
  // A PATCH that changes nothing returns 204 with no body, which section 3.5.2
  // permits and scimmy signals by resolving to undefined. A client that always
  // parses the response body is exactly what that case is for.
  // ---------------------------------------------------------------------------
  // TWO PATCH OPERATIONS ON A WHOLE EXTENSION THAT scimmy CANNOT APPLY, PUT
  // IN THE SHAPE IT CAN (#206). Nothing else about an operation is touched.
  //
  // 1. A VALUE FOR A WHOLE EXTENSION MAY NAME ITS OWN SCHEMA.
  // `{"op": "add", "path": "urn:…:enterprise:2.0:User", "value":
  // {"schemas": ["urn:…:enterprise:2.0:User"], "employeeNumber": "42"}}` is
  // what scim2-models writes for an extension, and scimmy failed it with
  // "Cannot add property schemas, object is not extensible" — a 400 naming
  // an internal of the library, for a request whose `schemas` only repeats
  // the URN the path already names. `schemas` is not an attribute of an
  // extension (RFC 7643 section 3.3: the extension's attributes are the
  // container's members), so it is taken off such a value before scimmy
  // applies the operation; everything else in the value is applied as sent.
  // A `schemas` naming some OTHER URN is left for scimmy to refuse.
  //
  // 2. `{"op": "remove", "path": "urn:…:enterprise:2.0:User"}` — every
  // attribute of the extension, RFC 7644 section 3.5.2.2 — failed inside
  // scimmy with "Cannot convert undefined or null to object", because the
  // resource egress hands it carries an extension's members in their
  // namespaced form (scim_map.ts's egressPath()) and never under the bare
  // URN. It is applied as one `remove` per attribute the extension declares,
  // which scimmy applies correctly and which is what removing the extension
  // means; an attribute with no value is removed without complaint.
  // ---------------------------------------------------------------------------
  private normalisePatch(body: any, Resource: any): any {
    const { log } = this.deps;
    log.debug("Entering Scim.normalisePatch().");
    const operations = body && Array.isArray(body.Operations)
      ? body.Operations : [];
    const extensionOf = function (path: string): any {
      if (!/^urn:/i.test(path)) {
        return null;
      }
      try {
        const found = Resource.schema.definition.attribute(path);
        return found && Array.isArray(found.attributes) &&
          String(found.id || '').toLowerCase() === path.toLowerCase()
          ? found : null;
      } catch (e) {
        log.debug("Caught in Scim.normalisePatch(): " +
                  ((e && e.message) || e));
        return null;
      }
    };
    const expanded: any[] = [];
    operations.forEach(function (op: any) {
      const target = String((op && op.path) || '');
      const extension = String((op && op.op) || '').toLowerCase() ===
        'remove' ? extensionOf(target) : null;
      if (!extension) {
        expanded.push(op);
        return;
      }
      extension.attributes.filter(function (attribute: any) {
        return !attribute.config.shadow;
      }).forEach(function (attribute: any) {
        expanded.push({ op: op.op, path: extension.id + ':' + attribute.name });
      });
    });
    if (body && Array.isArray(body.Operations)) {
      body.Operations = expanded;
    }
    expanded.forEach(function (op: any) {
      const target = String((op && op.path) || '');
      const value = op && op.value;
      if (!/^urn:/i.test(target) || !value || typeof value !== 'object' ||
          Array.isArray(value) || !Array.isArray(value.schemas)) {
        return;
      }
      const names = value.schemas.map(function (one: unknown) {
        return String(one).toLowerCase();
      });
      if (names.length === 1 && names[0] === target.toLowerCase()) {
        delete value.schemas;
      }
    });
    log.debug("Leaving Scim.normalisePatch().");
    return body;
  }

  private modifyHandler(type: string, Resource: any): ScimHandler {
    const { log } = this.deps;
    log.debug("Entering Scim.modifyHandler().");
    log.debug("Leaving Scim.modifyHandler().");
    return async (req, res) => {
      const body = this.normalisePatch(this.scimBody(req), Resource);
      const patched = await new Resource(String(req.params.id),
                                         this.queryParams(req))
        .patch(body, { req: req });
      if (patched === undefined) {
        this.sendScim(req, res, { operation: 'modify', resourceType: type },
                      HttpStatus.NO_CONTENT, undefined);
        return;
      }
      this.sendScim(req, res, { operation: 'modify', resourceType: type },
                    HttpStatus.OK,
                    patched);
    };
  }

  private deleteHandler(type: string, Resource: any): ScimHandler {
    const { log } = this.deps;
    log.debug("Entering Scim.deleteHandler().");
    log.debug("Leaving Scim.deleteHandler().");
    return async (req, res) => {
      await new Resource(String(req.params.id)).dispose({ req: req });
      this.sendScim(req, res, { operation: 'delete', resourceType: type },
                    HttpStatus.NO_CONTENT,
                    undefined);
    };
  }

  // ---------------------------------------------------------------------------
  // GET /scim — what this is, for a person.
  //
  // The same shape /admin/ldap/service and /tls have: a page that says what the
  // protocol surface is, what it will and will not do, and where to point a
  // client — plus ?format=json so a test can read the same facts. It is NOT a
  // SCIM endpoint and says so; a real SCIM server publishes none of this.
  // Since #584 the page is drawn in the browser (`web_scim_description.ts`)
  // from the document below, which its shell carries.
  // ---------------------------------------------------------------------------
  // What this surface is, as data. Shared by the page and by ?format=json so
  // the two cannot disagree — the same reason /admin/sts-metadata reads the
  // router.
  /**
   * Describes this surface as data, shared by its console page and by
   * `?format=json` so the two cannot disagree.
   *
   * @param req - the request
   * @returns the description
   */
  description(req: ScimRequest): any {
    const { log, baseUrlOf, stats, directory, scimAuth, scimMap } = this.deps;
    log.debug("Entering Scim.description().");
    const base = baseUrlOf(req);
    const fill = serverProse.fill;
    const negativeParams = { read: scimAuth.scopeRead(),
                             write: scimAuth.scopeWrite(),
                             password: scimAuth.REFUSED_PASSWORD,
                             username: REFUSED_USERNAME };
    const out = {
      enabled: this.enabled(),
      baseUrl: base + BASE,
      specifications: ['RFC 7642', 'RFC 7643', 'RFC 7644', 'RFC 6750',
                       'RFC 7617', 'RFC 7616', 'RFC 7486', 'RFC 9449'],
      // Every scheme, whether it is on, what it costs a caller, and the access
      // control policy behind it — from scim_auth.ts's table, which is the same
      // table the WWW-Authenticate challenge and the ServiceProviderConfig are
      // built from. So this page cannot describe a scheme a client would not be
      // offered.
      authentication: scimAuth.describe(req),
      store: {
        what: DESCRIPTION_PROSE.store,
        users: directory.usersDn(),
        groups: directory.groupsDn(),
        baseDn: directory.baseDn(),
        userCount: directory.personCount(),
        groupCount: directory.allGroupEntries().length,
        entryCount: directory.entryCount(),
        maxEntries: directory.maxEntries()
      },
      identifiers: {
        id: "the entry's entryUUID (RFC 4530)",
        why: DESCRIPTION_PROSE.identifiersWhy,
        example: base + BASE + '/Users/' +
                 directory.resourceIdOfDn('uid=alice,' + directory.usersDn())
      },
      endpoints: [
        { method: 'GET', path: BASE + '/ServiceProviderConfig',
          what: ENDPOINT_WHAT.serviceProviderConfig },
        { method: 'GET', path: BASE + '/ResourceTypes',
          what: ENDPOINT_WHAT.resourceTypes },
        { method: 'GET', path: BASE + '/Schemas',
          what: ENDPOINT_WHAT.schemas },
        { method: 'GET', path: BASE + '/Users',
          what: ENDPOINT_WHAT.usersList },
        { method: 'POST', path: BASE + '/Users',
          what: ENDPOINT_WHAT.usersCreate },
        { method: 'POST', path: BASE + '/Users/.search',
          what: ENDPOINT_WHAT.usersSearch },
        { method: 'GET', path: BASE + '/Users/{id}',
          what: ENDPOINT_WHAT.userRead },
        { method: 'PUT', path: BASE + '/Users/{id}',
          what: ENDPOINT_WHAT.userReplace },
        { method: 'PATCH', path: BASE + '/Users/{id}',
          what: ENDPOINT_WHAT.userModify },
        { method: 'DELETE', path: BASE + '/Users/{id}',
          what: ENDPOINT_WHAT.userDelete },
        { method: '(the same seven)', path: BASE + '/Groups',
          what: ENDPOINT_WHAT.groups },
        { method: '(the same seven)', path: BASE + '/Agents',
          what: ENDPOINT_WHAT.agents },
        { method: 'POST', path: BASE + '/.search',
          what: ENDPOINT_WHAT.search },
        { method: 'POST', path: BASE + '/Bulk',
          what: fill(ENDPOINT_WHAT.bulk, { n: this.bulkMaxOperations() }) },
        { method: 'GET / PUT / PATCH / DELETE', path: BASE + '/Me',
          what: ENDPOINT_WHAT.me },
        { method: 'POST', path: '/.well-known/hoba/register',
          what: ENDPOINT_WHAT.hoba }
      ],
      // The sentences that matter most, in the order somebody is likely to
      // be surprised by them (`DOES_NOT_DO`).
      doesNotDo: [
        // Mode-dependent since #70: this said "checks almost nothing" in
        // product mode too, where every scheme is verified.
        scimAuth.permissive()
          ? (scimAuth.authRequired() ? DOES_NOT_DO.permissive
                                     : DOES_NOT_DO.permissiveOff)
          : (scimAuth.authRequired() ? DOES_NOT_DO.product
                                     : DOES_NOT_DO.productOff),
        DOES_NOT_DO.scope,
        DOES_NOT_DO.active,
        DOES_NOT_DO.etag,
        DOES_NOT_DO.member
      ],
      reachableNegatives: REACHABLE_NEGATIVES.map((row) => {
        return { what: fill(row.what, negativeParams),
                 answer: fill(row.answer, negativeParams) };
      }),
      mapping: Object.assign({
        what: DESCRIPTION_PROSE.mapping
      // ONE PROJECTION, IN scim_map.ts, SINCE 2026-09-06. This endpoint and
      // /admin-api/scim each had one of their own and they had already drifted
      // — the same table, published by one service at two endpoints, describing
      // itself differently. That module's describeMapping() argues it at
      // length.
      }, scimMap.describeMapping()),
      counters: stats.scimSnapshot(),
      console: helpers.rebaseTo(base, 'admin-console') + '/admin/scim',
      managementApi: helpers.rebaseTo(base, 'management-api') +
                     '/admin-api/scim'
    };
    log.debug("Leaving Scim.description(). " + out.endpoints.length +
              " endpoint(s) described.");
    return out;
  }

  // Every route this module registers, in the order they always were.
  /**
   * Registers every route under `/scim/v2` and the HOBA registration page,
   * in the order they always were.
   *
   * Called by `common/protocol_stack.ts`; requiring this module registers
   * nothing.
   *
   * @param app - the shared express application
   */
  registerRoutes(app: any): void {
    const { log, baseUrlOf, audit, directory, scimAuth, errorCodes,
            SCIMMY } = this.deps;
    const { coded } = this;
    log.debug("Entering Scim.registerRoutes().");
    // -------------------------------------------------------------------------
    // THE ROUTES.
    //
    // Registered against the shared app one by one, in the order RFC 7644
    // section 3.2 tabulates them. Two ordering notes:
    //
    //   * `.search` is registered BEFORE `/:id` for each resource type. It does
    //     not matter today, because `.search` is a POST and there is no POST on
    //     `/:id` — but the day somebody adds one, `/Users/.search` would start
    //     being routed as an id of `.search`, and the failure would be a 404
    //     for a request that looks perfectly correct.
    //   * every one of these is visible to `GET /admin/sts-metadata`, which is
    //     the reason they are here rather than behind a mounted Router. See the
    //     header.
    // -------------------------------------------------------------------------

    // --- discovery (section 4) -----------------------------------------------

    app.get(BASE + '/ServiceProviderConfig', this.handle(
      { operation: 'discovery', resourceType: 'ServiceProviderConfig',
        need: 'none' },
      async (req, res) => {
        // Re-applied so that a runtime change to scim.maxResults, either bulk
        // limit, or which authentication schemes are offered is in the document
        // as well as in the enforcement. See applyCapabilities().
        this.applyCapabilities(baseUrlOf(req));
        const document =
          await new SCIMMY.Resources.ServiceProviderConfig().read();
        const body = JSON.parse(JSON.stringify(document));

        // ---------------------------------------------------------------------
        // THE THREE SCHEMES RFC 7643 HAS NO NAME FOR, AND THE `primary` FLAG.
        //
        // RFC 7644 section 2 names six ways to authenticate and RFC 7643
        // section 5 gives `authenticationSchemes.type` five canonical values,
        // and the two lists do not cover each other: there is no canonical
        // value for a client certificate, a cookie or HOBA. scimmy enforces the
        // canonical five (its ServiceProviderConfig definition carries them as
        // canonicalValues and its coercion throws on anything else), which is a
        // correct reading of that document — so the four it can validate go
        // through SCIMMY.Config and the other three are appended HERE, to the
        // serialised document, carrying an honest type of their own. Both
        // halves come from ONE table in scim_auth.ts, so the document cannot
        // advertise a scheme that is turned off nor omit one that is on.
        //
        // A ServiceProviderConfig listing four of the seven ways in would be
        // the most misleading document this service publishes, and it is the
        // first thing a SCIM client reads. `primary` is added here for the same
        // reason: RFC 7643's example in section 8.5 carries it and its schema
        // definition does not define it, so scimmy rejects it as an unknown
        // sub-attribute.
        // ---------------------------------------------------------------------
        body.authenticationSchemes = (body.authenticationSchemes || [])
          .concat(scimAuth.schemesBeyondTheCanonicalList(baseUrlOf(req)));
        const primary = scimAuth.primarySchemeId();
        body.authenticationSchemes.forEach((scheme) => {
          if (primary && scheme.type === 'oauthbearertoken') {
            scheme.primary = true;
          }
        });
        // The documentation link is built per request rather than set once in
        // SCIMMY.Config, for the reason every other URL here is: this service
        // answers on more than one address and none of them is written down.
        body.documentationUri = baseUrlOf(req) + '/scim';
        body.meta = Object.assign({}, body.meta, {
          location: baseUrlOf(req) + BASE + '/ServiceProviderConfig'
        });
        this.sendScim(req, res,
                      { operation: 'discovery',
                        resourceType: 'ServiceProviderConfig' },
                      HttpStatus.OK, body);
      }));

    app.get(BASE + '/ResourceTypes', this.handle(
      { operation: 'discovery', resourceType: 'ResourceType', need: 'none' },
      async (req, res) => {
        const list = await new SCIMMY.Resources.ResourceType(
            this.queryParams(req)).read();
        // The custom-attribute extension REQUIRED where the realm requires
        // one of its attributes (#699).
        this.sendScim(req, res,
                      { operation: 'discovery', resourceType: 'ResourceType' },
                      HttpStatus.OK, this.deps.agentResource.published(
                        this.deps.realmSchema.publishResourceTypes(list)));
      }));

    app.get(BASE + '/ResourceTypes/:id', this.handle(
      { operation: 'discovery', resourceType: 'ResourceType', need: 'none' },
      async (req, res) => {
        const one = await new SCIMMY.Resources.ResourceType(
            String(req.params.id)).read();
        this.sendScim(req, res,
                      { operation: 'discovery', resourceType: 'ResourceType' },
                      HttpStatus.OK, this.deps.agentResource.published(
                        this.deps.realmSchema.publishResourceTypes(one)));
      }));

    app.get(BASE + '/Schemas', this.handle(
      { operation: 'discovery', resourceType: 'Schema', need: 'none' },
      async (req, res) => {
        const list =
          await new SCIMMY.Resources.Schema(this.queryParams(req)).read();
        // `required` FROM THE REALM'S ATTRIBUTE POLICY (#699, RFC 7643
        // section 7), on a copy of what scimmy drew: its definitions are the
        // process's, and it would enforce a `required` on the way out too.
        this.sendScim(req, res,
                      { operation: 'discovery', resourceType: 'Schema' },
                        HttpStatus.OK,
                      this.deps.agentResource.published(
                        this.deps.realmSchema.publishSchemas(list)));
      }));

    app.get(BASE + '/Schemas/:id', this.handle(
      { operation: 'discovery', resourceType: 'Schema', need: 'none' },
      async (req, res) => {
        const one =
          await new SCIMMY.Resources.Schema(String(req.params.id)).read();
        this.sendScim(req, res,
                      { operation: 'discovery', resourceType: 'Schema' },
                        HttpStatus.OK,
                      this.deps.agentResource.published(
                        this.deps.realmSchema.publishSchemas(one)));
      }));

    app.get(BASE + '/Me', this.handle(
      { operation: 'read', resourceType: 'Self', need: 'read' },
      async (req, res) => {
        const one = await new SCIMMY.Resources.User(this.meSubject(req),
                                                    this.queryParams(req))
          .read({ req: req });
        this.sendScim(req, res, { operation: 'read', resourceType: 'Self' },
                      HttpStatus.OK, one);
      }));

    app.put(BASE + '/Me', this.handle(
      { operation: 'replace', resourceType: 'Self', need: 'write' },
      async (req, res) => {
        const updated = await new SCIMMY.Resources.User(this.meSubject(req),
                                                        this.queryParams(req))
          .write(this.scimBody(req), { req: req });
        this.sendScim(req, res, { operation: 'replace', resourceType: 'Self' },
                      HttpStatus.OK, updated);
      }));

    app.patch(BASE + '/Me', this.handle(
      { operation: 'modify', resourceType: 'Self', need: 'write' },
      async (req, res) => {
        const patched = await new SCIMMY.Resources.User(this.meSubject(req),
                                                        this.queryParams(req))
          .patch(this.scimBody(req), { req: req });
        if (patched === undefined) {
          this.sendScim(req, res, { operation: 'modify', resourceType: 'Self' },
                        HttpStatus.NO_CONTENT, undefined);
          return;
        }
        this.sendScim(req, res, { operation: 'modify', resourceType: 'Self' },
                      HttpStatus.OK, patched);
      }));

    app.delete(BASE + '/Me', this.handle(
      { operation: 'delete', resourceType: 'Self', need: 'write' },
      async (req, res) => {
        // It deletes the caller's own entry, and nothing here stops it — bar
        // the default realm's bootstrap administrator, which the shared delete
        // handler refuses at every door. That is the same permissiveness as the
        // rest of this surface rather than an oversight — a provisioning
        // client's deprovisioning path is exactly what this mock exists to let
        // somebody run, and refusing self-deletion would be this service
        // inventing a rule the specification does not have.
        await new SCIMMY.Resources.User(this.meSubject(req))
          .dispose({ req: req });
        this.sendScim(req, res, { operation: 'delete', resourceType: 'Self' },
                      HttpStatus.NO_CONTENT, undefined);
      }));

    app.post(BASE + '/Me', this.handle(
      { operation: 'create', resourceType: 'Self', need: 'write' },
      (req) => {
        // Section 3.11 lists POST among the methods /Me accepts, and there is
        // nothing sensible for it to mean here: the subject of an authenticated
        // request already exists by the time the request is being handled.
        // Refused with the reason rather than aliased onto a create, which
        // would put the caller's own name on somebody else's body.
        this.meSubject(req);
        throw coded('STS-SCIM-0017', new SCIMMY.Types.Error(501, null,
          'POST /Me would create the subject this request authenticated as, ' +
          'and that subject already exists — it is what the credential ' +
          'named. Create somebody with ' +
          'POST ' + BASE + '/Users. The other four methods on /Me do work.'));
      }));

    // HOBA registration — see the note above HOBA_REGISTER_PATH, at the top.

    app.get(HOBA_REGISTER_PATH, (req, res) => {
      log.debug("Entering GET " + HOBA_REGISTER_PATH + ".");
      const auth = scimAuth.describe(req);
      /** @type {any} */
      const hoba = auth.schemes.filter((row) => {
        return row.id === 'hoba';
      })[0] || {};
      res.status(HttpStatus.OK)
         .type('application/json')
         .set('Cache-Control', 'no-store')
         .send(JSON.stringify({
        what: 'Client public key registration for HOBA (RFC 7486 section 7), ' +
              'which is one of the authentication schemes the SCIM endpoints ' +
              'here accept.',
        enabled: !!hoba.enabled,
        method: 'POST',
        contentType: 'application/x-www-form-urlencoded',
        parameters: {
          pub: 'REQUIRED. A PEM SubjectPublicKeyInfo block — an RSA public ' +
               'key. RFC 7486 registers algorithm 0 (RSA-SHA256) and 1 ' +
               '(RSA-SHA1); this service accepts 0.',
          username: 'REQUIRED unless the request carries a browser session ' +
                    'cookie. Who the key is for. This parameter is this ' +
                    'service\'s own: RFC 7486 registers a key inside an ' +
                    'already-authenticated context and there is rarely one ' +
                    'here.',
          kid: 'Optional. The key id you will send in the credential. ' +
               'Defaults to a hash of the key itself, so that two keys ' +
               'cannot claim one id.'
        },
        answers: 'On success, 201 with the header Hobareg: regok (RFC 7486 ' +
                 'section 7) and a JSON body naming the kid, the username ' +
                 'and the directory entry the key went on.',
        thenAuthenticateWith:
          'Authorization: HOBA result="kid.challenge.nonce.sig"',
        theChallengeIsOn: 'any 401 from ' + BASE +
                          ', in a WWW-Authenticate header',
        nothingIsCheckedAboutTheRegistration:
          'Anybody may register any key for any name, and the name is ' +
          'created in the directory if it is new. The SIGNATURE is then ' +
          'really verified, which is the half that makes this worth having — ' +
          'a signature check that passed anything would not be the scheme.',
        storedAs: 'hobaPublicKey on the person\'s entry under ' +
                  directory.usersDn() + ', ' +
                  'as "<kid> <base64 DER>". An ldapsearch and /admin/users ' +
                  'show it.',
        console: baseUrlOf(req, 'admin-console') + '/admin/scim',
        surface: baseUrlOf(req) + '/scim'
      }, null, 2));
      log.debug("Leaving GET " + HOBA_REGISTER_PATH + ".");
    });

    // THE REGISTRATION ITSELF, once it is known to be answered here — split
    // out of the route (#98) so the cell placement can come first and both of
    // its outcomes reach it.
    const answerHobaRegistration = (req: any, res: any): void => {
      log.debug("Entering answerHobaRegistration().");
      // Written by SCIM's principal, as its other writes are (#3279).
      const result = ProtectedFields.as(this.writePrincipal(req), () => {
        return scimAuth.registerHobaKey(req);
      });
      Object.keys(result.headers || {}).forEach((name) => {
        res.set(name, result.headers[name]);
      });
      if (!result.ok) {
        errorCodes.mark(res, errorCodes.codeOf(result) || 'STS-SCIM-0023');
        res.status(result.status)
           .type('application/json')
           .set('Cache-Control', 'no-store')
           .send(JSON.stringify({ error: result.detail }, null, 2));
        log.debug("Leaving answerHobaRegistration(). " + result.status + ".");
        return;
      }
      // The directory row, in the directory's own vocabulary — a registration
      // is an entry being updated, and a reader filtering /admin/audit for
      // "what happened to this person" wants it beside the rest. The action is
      // `user.update` rather than one of its own for the reason auditScim()
      // gives: one act, one vocabulary, whichever door it came through.
      audit.audit({
        action: 'user.update', actor: result.body.username, protocol: 'SCIM',
        channel: 'http',
        target: result.body.dn,
        summary: 'a HOBA public key was registered for ' + result.body.username,
        detail: { attributes: result.body.attribute, kid: result.body.kid }
      });
      res.status(result.status)
         .type('application/json')
         .set('Cache-Control', 'no-store')
         .send(JSON.stringify(result.body, null, 2));
      log.debug("Leaving answerHobaRegistration(). Registered " +
                result.body.kid + ".");
    };

    app.post(HOBA_REGISTER_PATH, (req, res) => {
      log.debug("Entering POST " + HOBA_REGISTER_PATH + ".");
      if (!this.enabled()) {
        errorCodes.mark(res, 'STS-SCIM-0001');
        res.status(HttpStatus.NOT_IMPLEMENTED).type('application/json')
           .set('Cache-Control', 'no-store')
           .send(JSON.stringify({ error: 'SCIM is turned off on this service ' +
                                         '(scim.enabled), and HOBA ' +
                                         'registration is part of its ' +
                                         'authentication surface. The route ' +
                                         'is registered, which is why this ' +
                                         'is a 501 and not a 404.' }, null, 2));
        log.debug("Leaving POST " + HOBA_REGISTER_PATH + ". SCIM is off.");
        return;
      }
      if (cells.isMulti() && !req.stsCellRelay) {
        // THE PERSON'S CELL (#98), before anything is read or written: a
        // key goes on the entry where it is homed, and a new name is made
        // where a new person is homed. The body is form-encoded text here.
        const raw = typeof req.body === 'string' ? req.body : '';
        const username = String(new URLSearchParams(raw).get('username') ||
                                '').trim();
        scimCells.placeHobaRegistration(req, res, realms.currentId(),
                                        username)
          .then((relayed) => {
            if (!relayed) {
              answerHobaRegistration(req, res);
            }
          }, (e) => {
            log.debug("Caught in POST " + HOBA_REGISTER_PATH + ": " +
                      ((e && e.message) || e));
            if (!res.headersSent) {
              answerHobaRegistration(req, res);
            }
          });
        log.debug("Leaving POST " + HOBA_REGISTER_PATH + ". Placing it.");
        return;
      }
      answerHobaRegistration(req, res);
      log.debug("Leaving POST " + HOBA_REGISTER_PATH + ".");
    });

    // --- Users (sections 3.3 to 3.6) -----------------------------------------

    [{ type: 'User', endpoint: '/Users', Resource: SCIMMY.Resources.User },
     { type: 'Group', endpoint: '/Groups',
       Resource: SCIMMY.Resources.Group },
     // The agent register (#3028), 501 while `scim.agents` is off.
     { type: 'Agent', endpoint: '/Agents',
       Resource: this.deps.agentResource.resource() }].forEach((row) => {
      const path = BASE + row.endpoint;
      // `need` is the whole of the access control policy at this layer: reading
      // needs the read scope and everything else needs the write scope, and the
      // two do not imply one another. A POST to `.search` is a READ that
      // happens to use POST because a filter can be longer than a URL (RFC 7644
      // section 3.4.3) — deciding this on the HTTP method rather than on the
      // operation would have made the one endpoint whose method lies about it
      // need the write scope.
      app.get(path,
              this.handle({ operation: 'list', resourceType: row.type,
                            need: 'read' },
                          this.listHandler(row.type, row.Resource)));
      app.post(path,
               this.handle({ operation: 'create', resourceType: row.type,
                             need: 'write' },
                           this.createHandler(row.type, row.Resource)));
      // Before /:id — see the note above.
      app.post(path + '/.search',
               this.handle({ operation: 'search', resourceType: row.type,
                             need: 'read' },
                           this.searchHandler(row.type, row.Resource)));
      app.get(path + '/:id',
              this.handle({ operation: 'read', resourceType: row.type,
                            need: 'read' },
                          this.readHandler(row.type, row.Resource)));
      app.put(path + '/:id',
              this.handle({ operation: 'replace', resourceType: row.type,
                            need: 'write' },
                          this.replaceHandler(row.type, row.Resource)));
      app.patch(path + '/:id',
                this.handle({ operation: 'modify', resourceType: row.type,
                              need: 'write' },
                            this.modifyHandler(row.type, row.Resource)));
      app.delete(path + '/:id',
                 this.handle({ operation: 'delete', resourceType: row.type,
                               need: 'write' },
                             this.deleteHandler(row.type, row.Resource)));
    });

    // --- the root search (section 3.4.3) -------------------------------------

    app.post(BASE + '/.search', this.handle(
      { operation: 'search', resourceType: 'User', need: 'read' },
      async (req, res) => {
        const body = this.scimBody(req) || {};
        const schemas = Array.isArray(body.schemas) ? body.schemas : [];
        if (schemas.indexOf(SEARCH_REQUEST_URN) < 0) {
          throw coded('STS-SCIM-0018',
                      new SCIMMY.Types.Error(400, 'invalidSyntax',
            'A .search body must carry schemas: ["' + SEARCH_REQUEST_URN +
            '"] (RFC 7644 section 3.4.3).'));
        }
        // ACROSS BOTH RESOURCE TYPES, which is what the root .search means and
        // is the one thing it does that the per-type one cannot. scimmy's
        // SearchRequest#apply() does the fan-out and the merge.
        //
        // ITS CONSTRUCTOR WANTS A DIFFERENT SHAPE FROM THE RESOURCE CONSTRUCTOR
        // and that asymmetry cost an afternoon. It validates `schemas` itself
        // and REFUSES a request object without one — so the members cannot
        // simply be handed over the way the per-type handlers hand them to a
        // Resource — and it wants `attributes`/`excludedAttributes` as ARRAYS,
        // which is the SearchRequest spelling, where a Resource wants the
        // comma-separated query-string one. So the two are converted back here
        // rather than reusing searchParams()'s output unchanged.
        const request = Object.assign({}, this.searchParams(body),
                                      { schemas: [SEARCH_REQUEST_URN] });
        ['attributes', 'excludedAttributes'].forEach((name) => {
          if (request[name] !== undefined) {
            request[name] = String(request[name]).split(',')
              .map((part) => { return part.trim(); })
              .filter((part) => { return part !== ''; });
          }
        });
        const list = await new SCIMMY.Messages.SearchRequest(request)
          .apply([SCIMMY.Resources.User, SCIMMY.Resources.Group]
            // Agents only for a caller who may list them (#3028).
            .concat(this.deps.agentResource.mayList(req)
              ? [this.deps.agentResource.resource()] : []), { req: req });
        this.sendScim(req, res, { operation: 'search', resourceType: 'User' },
                      HttpStatus.OK, list);
      }));

    // --- bulk (section 3.7) --------------------------------------------------

    app.post(BASE + '/Bulk', this.handle(
      // A BulkRequest carries creates, replaces, patches and deletes and never
      // a read (RFC 7644 section 3.7 defines no GET operation inside one), so
      // it is a write whatever is in it — and a bulk of nothing but deletes
      // must not be reachable with a read-only credential because the envelope
      // looked harmless.
      { operation: 'bulk', resourceType: 'Bulk', need: 'write' },
      async (req, res) => {
        const body = this.scimBody(req);
        // The payload limit is checked here rather than left to the express
        // body parser, because the parser's limit is a service-wide 5 MB and
        // this one is advertised in the ServiceProviderConfig — a client reads
        // a published limit as a promise, and a request refused at a different
        // size than the document says is the drift this arrangement exists to
        // prevent.
        const size = Buffer.byteLength(
          typeof req.body === 'string' ? req.body : '', 'utf8');
        if (size > this.bulkMaxPayloadSize()) {
          throw coded('STS-SCIM-0019', new SCIMMY.Types.Error(413, null,
            'This BulkRequest is ' + size +
            ' bytes and the advertised maximum is ' +
            this.bulkMaxPayloadSize() + ' (scim.bulkMaxPayloadSize, ' +
                                        'published as ' +
            'bulk.maxPayloadSize in the ServiceProviderConfig).'));
        }
        // AN OPERATION THAT WAITS FOR ITSELF (2026-12-22). scimmy resolves a
        // `bulkId:` reference by awaiting the POST that carries that id, and
        // awaits itself for ever when the two are one: the request never
        // answered, and its unit of work never ended. A resource cannot
        // refer to an id it does not have yet, so it is refused.
        (Array.isArray(body && body.Operations) ? body.Operations : [])
          .forEach((op: any, index: number) => {
            if (op && typeof op.bulkId === 'string' && op.bulkId &&
                JSON.stringify(op.data === undefined ? null : op.data)
                  .indexOf(JSON.stringify('bulkId:' + op.bulkId)) >= 0) {
              throw coded('STS-SCIM-0095', new SCIMMY.Types.Error(400,
                'invalidValue', 'Operation ' + (index + 1) + ' of this ' +
                'BulkRequest refers to its own bulkId, "' + op.bulkId +
                '", which has no id until the operation is done.'));
            }
          });
        // ONE BATCH OF PERSON DELETES (#351): each operation is still applied
        // in order and answered with its own status, as section 3.7 requires,
        // and a delete's entry goes at once; what each deleted person held is
        // read and ended for the batch together, not one person at a time.
        const bulk = new SCIMMY.Messages.BulkRequest(body,
                                                     this.bulkMaxOperations());
        // SEVERAL OPERATIONS IN ONE UNIT (#1590 P8): never doomed whole by
        // one operation's undo; each write is a savepoint of it.
        writeScope.carriesSeveral('a SCIM Bulk of ' +
          (Array.isArray(body && body.Operations) ? body.Operations.length
            : 0) + ' operation(s)');
        const result = await directory.inPersonBatch(() => {
          return bulk.apply([SCIMMY.Resources.User, SCIMMY.Resources.Group,
                             this.deps.agentResource.resource()],
                            { req: req });
        }, { door: 'a SCIM Bulk' });
        // 200 rather than a status derived from the operations inside: RFC 7644
        // section 3.7 puts each operation's own status in its own `status`
        // member, and a bulk that was accepted and processed succeeded whatever
        // happened inside it. The counters see it as one `bulk` plus whatever
        // the operations inside recorded on their own way through — which is
        // stated on /admin/scim, because a reader adding the column up will
        // otherwise find it does not tally.
        this.sendScim(req, res, { operation: 'bulk', resourceType: 'Bulk' },
                      HttpStatus.OK, result);
      }));

    // --- everything else under the base (section 3.12) -----------------------
    //
    // A path under /scim/v2 that names no endpoint (#206). It fell through to
    // express's own 404 — an HTML page, `Cannot GET …` — so a SCIM client
    // that mistyped a resource type got a body it could not parse where RFC
    // 7644 section 3.12 promises every error in the Error schema; scim2-tester
    // checks exactly this with a random URL. REGISTERED LAST UNDER THE BASE,
    // after every endpoint above, and per method rather than with app.all(),
    // so that /admin/sts-metadata lists what it answers. Through handle()
    // like everything else, so it is counted and gated: a caller presenting
    // a credential that fails is refused as at any other path, and one
    // presenting nothing is told the path is not an endpoint — which is no
    // secret, since the endpoints are published.
    const unknown = this.handle(
      { operation: 'unknown', resourceType: 'None', need: 'none' },
      async (req) => {
        throw coded('STS-SCIM-0080', new SCIMMY.Types.Error(404, null,
          req.method + ' ' + String(req.path) + ' is not a SCIM endpoint ' +
          'here. The resource types are at ' + BASE + '/ResourceTypes, and ' +
          'every endpoint is listed at /scim.'));
      });
    app.get(BASE + '/*', unknown);
    app.post(BASE + '/*', unknown);
    app.put(BASE + '/*', unknown);
    app.patch(BASE + '/*', unknown);
    app.delete(BASE + '/*', unknown);

    // THE DESCRIPTION PAGE (#584): not a SCIM endpoint, as it says, and so
    // a static surface's shell since #584 (`common/description_pages.ts`).
    // `/scim/v2/*` is SCIM's and is unchanged.
    app.get('/scim', (req, res) => {
      log.debug("Entering GET /scim.");
      const info = this.description(req);
      if (DescriptionPages.asksForJson(req,
            String(req.query.format || '').toLowerCase() === 'json')) {
        res.status(HttpStatus.OK).set('Cache-Control', 'no-store').json(info);
        log.debug("Leaving GET /scim. JSON.");
        return;
      }
      // Beside the document, the two facts the page drew that it does not
      // hold: whether this realm VERIFIES a credential (per mode, #543
      // round 2), and the SCIM base path.
      DescriptionPages.send(req, res, { base: '/scim', title: 'SCIM 2.0',
        view: { kind: 'scim', document: info,
                verifiesCredentials: mode.verifiesCredentials(),
                base: BASE } });
      log.debug("Leaving GET /scim. The shell.");
    });
    // Its script (#584), on this application's own path (#472).
    app.get(DescriptionPages.scriptPath('/scim'), (req, res) => {
      log.debug("Entering GET /scim/description.js.");
      DescriptionPages.script(req, res);
      log.debug("Leaving GET /scim/description.js.");
    });
    log.debug("Leaving Scim.registerRoutes().");
  }

  // ---------------------------------------------------------------------------
  // THE CONSOLE'S SLOT, FILLED HERE.
  //
  // /admin/scim renders what description() returns, so the endpoint list, the
  // "what it does not do" sentences and the reachable negatives are written
  // ONCE — in the module that implements them — and the console page shows the
  // same thing GET /scim?format=json does. A page carrying its own copy of
  // what `active: false` does would be the copy that stops being true — as
  // "deactivates nobody" did on 2026-09-17.
  //
  // The direction is inverted for the reason ldap_server.js's readers are, and
  // it passes rule 3e's test on both grounds: a require from admin.js into this
  // module would have pulled every /scim route — and, because this module
  // requires ldap_server.js, every /admin/ldap route as well — into the express
  // router ahead of the console's own, and /admin/sts-metadata is built by
  // walking that router. Since #50's R1 the /scim half is gone (requiring
  // this module registers nothing; `common/protocol_stack.ts` registers its
  // routes at 22), but `ldap_server.js` is JavaScript and still registers
  // /admin/ldap when required, and a require from admin.js closes a cycle.
  //
  // Guarded, exactly as those two are: a copy of admin.js without the slot
  // costs a warning rather than a TypeError at require time, which would take
  // the whole service down over one page.
  /**
   * Fills the console's SCIM reader slot, the inverted hook of rule 3e; a
   * console without the slot costs a warning.
   */
  fillConsoleSlot(): void {
    const { log, adminConsole } = this.deps;
    log.debug("Entering Scim.fillConsoleSlot().");
    if (typeof adminConsole.setScimReader === 'function') {
      adminConsole.setScimReader(this.description.bind(this));
    } else {
      log.warn('scim: the admin console offers no setScimReader(), so ' +
               '/admin/scim will report the counters and not the surface. ' +
               'SCIM itself is unaffected.');
    }
    log.debug("Leaving Scim.fillConsoleSlot().");
  }

  // The start-up line.
  /**
   * Logs the start-up line: where SCIM is, and whether a credential is required
   * and verified.
   */
  announce(): void {
    const { log, scimAuth } = this.deps;
    log.debug("Entering Scim.announce().");
    log.info('scim: SCIM 2.0 is registered at ' + BASE + ' and provisions ' +
             'into the embedded directory. A credential is ' +
             (scimAuth.authRequired() ? 'REQUIRED' :
               'optional — authentication is off') +
             (scimAuth.permissive()
               ? ' and every scheme offered is permissive'
               : ' and each scheme offered is verified') +
             '; active:false disables the account. GET /scim says what it ' +
             'will not do.');
    log.debug("Leaving Scim.announce().");
  }

  // THE WORK LOADING THIS MODULE USED TO DO WITH ITS OWN INSTANCE (#50, R2),
  // run by `common/instance_slot.ts` once for whichever instance is
  // installed, in the order the statements used to run: capabilities, User,
  // Group, the console's slot, the log line. The routes are not here — the
  // composition root registers them, after it has installed the instance.
  /**
   * Does what loading this module used to do with its instance, once, for
   * whichever instance is installed: capabilities, User, Group, the console's
   * slot and the start-up line.
   *
   * @param instance - the installed instance
   */
  static wire(instance: Scim): void {
    helpers.log.debug("Entering Scim.wire().");
    instance.applyCapabilities();
    instance.declareResources();
    instance.fillConsoleSlot();
    instance.announce();
    helpers.log.debug("Leaving Scim.wire().");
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
const slot = new InstanceSlot<Scim>(
  'scim/scim',
  () => new Scim(Scim.defaultDeps()),
  Scim.wire,
  helpers.log);

// ROUTES ARE REGISTERED BY THE COMPOSITION ROOT (#50, R1): requiring this
// module no longer registers anything. `common/protocol_stack.ts` calls the
// exported `registerRoutes(app)` at the point in the route order where
// requiring this module used to register them.

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * SCIM 2.0 at `/scim/v2`, provisioning into the embedded directory.
 *
 * @namespace
 */
export = {
  /**
   * Registers every SCIM route on the installed instance.
   *
   * @param target - the shared express application
   */
  registerRoutes: (target: any): void => slot.get().registerRoutes(target),
  Scim: Scim,
  /**
   * Installs the instance the composition root built (#50, R2).
   *
   * @param instance - the instance the facades forward to
   */
  installInstance: (instance: Scim): void => slot.install(instance),
  /**
   * Says where the installed instance came from: `root`, `default`, or `none`.
   *
   * @returns the origin label
   */
  instanceOrigin: (): string => slot.origin(),
  BASE: Scim.BASE,
  REFUSED_USERNAME: Scim.REFUSED_USERNAME,
  PROSE_ROUTES: Scim.PROSE_ROUTES,
  prose: Scim.prose,
  enabled: slot.forward('enabled'),
  description: slot.forward('description'),
  agentRegisterRefusal: slot.forward('agentRegisterRefusal')
};
