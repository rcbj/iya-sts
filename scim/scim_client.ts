// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: scim_client.ts
//
// ===========================================================================
// THE OUTBOUND SCIM CLIENT (#552, 2026-10-10): this realm's people and groups,
// pushed to a remote SCIM 2.0 service provider.
//
// `scim/scim.ts` is the other direction — a SERVICE PROVIDER, provisioned
// into. This file is a CLIENT of somebody else's: RFC 7643 resources over RFC
// 7644, created, replaced or patched, deactivated or deleted as the directory
// changes, and reconciled on demand or on a schedule. rcbj's decisions are on
// #552; what follows is how each is met.
//
// **A CLIENT IS AN APPLICATION ENTRY** declared for the `scim-client`
// family (`common/applications.js`): its address, how it authenticates, who
// and which groups it pushes, and what deprovisioning means there. Its three
// credentials — a Basic password, an OAuth client secret, a TLS private key —
// are SEALED and WITHHELD on the entry, opened only for the request that
// uses them (`applications.scimClientCredentialOf()`), never kept.
//
// **A CHANGE IS A ROW, AND THE ROW IS THE RESOURCE.** The directory tells
// every listener of each write to a person's entry and of each membership
// change (`ldap_server.js`'s `addAccountObserver()`); for each enabled client
// of the realm a row is queued per affected RESOURCE — `<client>|User|<uuid>`
// or `<client>|Group|<uuid>` — in `oauth-oidc/outbound_delivery.ts`'s queue
// (claims, fences, retries, dead letters), and the row carries no data: the
// send reads the entry as it is THEN. So changes to one resource are
// delivered in order (one row, one attempt in flight) and coalesce; a change
// that lands while its row is in flight, at any node, requeues it when the
// attempt ends (`changes` against `covered`, `ScimClients.owes()`, #1906).
// Different resources go in parallel, up to `scimClient.concurrency`.
//
// **EVERY CLIENT HAS ITS OWN RETRY QUEUE AND DEAD-LETTER QUEUE** — its rows
// of the one store, by `clientId`: queued (never attempted), retrying
// (attempted and due again), dead (a final failure, kept for an operator to
// retry or purge). One store per client cannot be declared — a store is per
// realm at its declaration (root CLAUDE.md) and a client is a runtime entry.
//
// **EVERY SCHEDULE IS A CLUSTER SCHEDULER JOB** (rcbj's directive, and his
// again on #552): `scim-client.deliver` sends what is due — new changes and
// retries alike — and `scim-client.reconcile` runs the scheduled
// reconciliations. The queue's own in-process retry timer is turned off here
// (`later` does nothing), so no delivery is sent by a timer of its own.
//
// **EXPONENTIAL BACKOFF, PER DELIVERY AND PER CLIENT (rcbj, #552)**, so a
// struggling service provider is not swamped:
//   * a delivery's retry waits backoffMs × 2^(n−1), full jitter, capped at
//     scimClient.maxBackoffMs, and longer where a 429 or 503 says Retry-After;
//   * a failure that says the SERVER is struggling — the network, a timeout,
//     429, 500, 502, 503, 504 — PAUSES THE CLIENT: none of its deliveries is
//     attempted until the pause ends (the queue's holdUntil hook), the
//     pause doubles with each consecutive such failure, jittered and capped,
//     and when it ends ONE delivery goes first (the probe); the rest follow
//     only after a success, which ends the pause. The pause is a persisted
//     row (`scimClient.state`; `scimClient.pause`, global, in a service
//     deployed as cells), so every node — and every cell — honours it.
//
// RFC 7643 / 7644, as a client is bound by them (the checklist on #552):
//   * TLS, the server identity checked, no credential in a URI, a base URI
//     with no query (7644 sections 7.1, 7.2, 1.3) — `scim_client_rules.ts`;
//   * `application/scim+json` both ways (section 3.8);
//   * discovery before use — /ServiceProviderConfig for patch, filter,
//     maxResults and etag, /ResourceTypes for the endpoints (sections 3.2, 4);
//   * a create never sends `id`, `meta` or a User's `groups`; `externalId` is
//     the entry's entryUUID, which this client owns (7643 section 3.1); a 409
//     `uniqueness` ADOPTS the resource found by externalId, then userName or
//     displayName, rather than retrying (7644 section 3.3);
//   * a replace is a PUT of the whole owned state to a known id; a 404 there
//     re-creates (section 3.5.1); PATCH only where `patch.supported`, else
//     GET then PUT (section 3.5.2);
//   * ETags where `etag.supported`: If-Match on a PUT, a PATCH and a DELETE,
//     and a 412 — or a 400 `invalidVers` — re-reads and tries again a
//     bounded number of times (section 3.14);
//   * a group's `members[].value` is the service provider's id, so a member
//     goes in once that person is there (7643 section 4.2);
//   * a DELETE answered 404 is done (7644 section 3.6);
//   * only a network failure, a timeout, 429, 500, 502, 503 and 504 are
//     retried; every other answer is a dead letter carrying its scimType,
//     read from the Error body whether its `status` is a string or a number
//     (section 3.12). Three scimTypes CHANGE what the client does, and are
//     the only ones that do: `tooMany` narrows the query (section 3.4.2),
//     `uniqueness` on a create adopts (section 3.3; any other 409 is a dead
//     letter), and `invalidVers` re-reads as a 412 does. `mutability` is
//     deliberately a dead letter: the attribute it names is immutable THERE,
//     and a re-read cannot change what this client would send;
//   * a resource sent carries every extension /ResourceTypes marks
//     `required` — the enterprise one, empty if need be, since RFC 7643
//     section 4.3 makes none of its attributes required — and any other
//     required extension, which this client has no values for, is a dead
//     letter naming it (STS-SCIMC-0029);
//   * the realm's custom attributes (#2732) go in this service's own
//     CustomAttributes extension only where the provider's /ResourceTypes
//     lists it for User, and only the members its /Schemas defines, each in
//     the type it declares (RFC 7643 sections 3.3, 6, 7); a provider without
//     it gets exactly the User it got before;
//   * a resource missing an attribute RFC 7643 requires (`userName`,
//     `displayName`) is not sent (STS-SCIMC-0030), and a replace clears what
//     this client sent before and the entry no longer has — `null`, or `[]`
//     for a multi-valued attribute — rather than leaving the service
//     provider to guess (section 3.5.1);
//   * a list is read page by page from startIndex 1, and when the answer
//     carries no `totalResults` the paging goes on until a page is empty or
//     brings nothing new, rather than stopping after the first;
//   * no credential, token or filter value is ever logged (section 7.5.2).
//
// IN A SERVICE DEPLOYED AS CELLS (#553; scim/CLAUDE.md argues each part):
//   * a person is pushed only from their HOME cell — a projection is not
//     this cell's — and only when the issuance policy releases them to the
//     client's declared jurisdiction (`release-attributes`, purpose
//     `scim-provision`); a refusal is out of scope, never a dead letter;
//   * a person who left this cell is looked up in the routing index first:
//     homed elsewhere is a HANDOVER (nothing sent), gone everywhere a
//     deprovision;
//   * `scimClientCells` limits which cells push at all;
//   * a group's membership changes by PATCH only, each cell adding its own
//     members and removing only ids it linked; any cell may create it (a
//     409 adopts by externalId, unreplaced); ONE OWNER cell renames and
//     deletes it, deleting only when every cell answers
//     `scim-client-group-share` with no member; without PATCH the owner
//     PUTs every cell's share merged, and nothing while a cell is away;
//   * the PAUSE is global (`scimClient.pause`) and one probe goes for the
//     whole service; each cell's concurrency budget for a client is
//     `scimClient.concurrency` split across the cells that push to it;
//   * the console and `/admin-api` show every cell's queues
//     (`scim-client-summary`, `acrossCells()`), and the five acts on a
//     cell's queue take a `cell` (`scim-client-act`), none being every cell.
// In a service that is one cell none of it is asked.
// ===========================================================================

import http = require('http');
import https = require('https');
import fs = require('fs');
import helpers = require('../common/helpers');
import Classes = require('../common/domain_classes');
import DomainMap = require('../common/domain_map');
import config = require('../common/config');
import realms = require('../common/realms');
import mode = require('../common/mode');
import errorCodes = require('../common/error_codes');
import audit = require('../common/audit');
import stsCrypto = require('../common/crypto');
import OutboundTls = require('../common/outbound_tls');
import OutboundLimits = require('../common/outbound_limits');
import InstanceSlot = require('../common/instance_slot');
import Rules = require('./scim_client_rules');
import outbound = require('../oauth-oidc/outbound_delivery');
// The directory's own filter matching (#632): a scope filter on `uid` or
// `mail` ignores case as an LDAP search of the same entries does. A leaf.
import LdapMatching = require('../ldap/ldap_matching');
import truststores = require('../common/truststores');
import HttpStatus = require('../common/http_status');

type Json = any;

const FAMILY = 'scim-client';
const USER_SCHEMA = 'urn:ietf:params:scim:schemas:core:2.0:User';
const GROUP_SCHEMA = 'urn:ietf:params:scim:schemas:core:2.0:Group';
const ENTERPRISE_SCHEMA =
  'urn:ietf:params:scim:schemas:extension:enterprise:2.0:User';
// THE REALM'S CUSTOM ATTRIBUTES (#699 serves them, #2732 sends them): this
// service's own extension, sent only to a service provider whose
// /ResourceTypes lists it for User, and only the members its /Schemas
// defines. `scim_realm_schema.ts` holds the same URN for the provider side.
const CUSTOM_SCHEMA =
  'urn:ietf:params:scim:schemas:extension:iya-sts:2.0:CustomAttributes';
// The extensions a User this client sends may carry, and so the ones whose
// members `owned` records as `<urn>:<name>`.
const USER_EXTENSIONS = [ENTERPRISE_SCHEMA, CUSTOM_SCHEMA];
const PATCH_OP = 'urn:ietf:params:scim:api:messages:2.0:PatchOp';
// The answer "the roster, or the role register, could not be read" (#2767):
// a person's `reason`, or a group's role. Never a decision: see
// notKnown().
const NOT_KNOWN = 'not-known';
const MEDIA_TYPE = 'application/scim+json';
const UUID_SHAPED = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
import writeScope = require('../persistence/write_scope');
// A response larger than this is not a SCIM answer this client reads.
import ScimProperties = require('./properties');
const MAX_RESPONSE_BYTES = ScimProperties.MAX_RESPONSE_BYTES;
// How long a discovered service provider configuration is believed.
const DISCOVERY_TTL_MS = ScimProperties.DISCOVERY_TTL_MS;
// The most pages one reconciliation reads per resource type.
const MAX_PAGES = ScimProperties.MAX_PAGES;

// THE STORES, per realm at their declarations (root CLAUDE.md's rule).
// The deliveries — every client's rows, told apart by `clientId`.
//
// **NOT TOMBSTONED, unlike every other kind of the queue (2026-10-13).** A
// tombstone ends a key for good — the persisted store refuses a later write
// of it — which is right for the others' random ids and wrong here: a row's
// key is `<client>|<type>|<uuid>`, a NAME written again every time that
// resource changes. Tombstoned, a purged dead letter, a row removed by
// retention or a removed client's rows would have ended the key, and the
// next change to that person or group would have been refused at the flush.
// realms.js says it in as many words: never for anything keyed by a name.
// The merge by rank still orders two nodes' copies; and a row written again
// under a key that was deleted starts at a NEW generation (enqueue()).
//
// MERGED BY `ScimClients.mergeDelivery()`, ON ARRIVAL TOO (#1906): one node
// marks a row changed while another sends it, and the rank alone kept the
// sender's copy whole, so the change was dropped and never delivered.
const deliveries = realms.map({ persist: 'scimClient.deliveries',
  mergeRow: function (mine: Json, theirs: Json): Json {
    return ScimClients.mergeDelivery(mine, theirs);
  },
  mergeOnApply: true });
// Which service provider resource each entry is, per client:
// `<client>|<type>|<uuid>` -> { remoteId, etag, dn, name, inactive, at }.
const links = realms.map({ persist: 'scimClient.links' });
// Per client: the pause (`pausedUntil`, `failures`, `probe`) and the last
// reconciliation. In a service deployed as cells the PAUSE is kept in
// `pauses` instead, and this holds the last reconciliation alone.
//
// BOTH PAUSE ROWS ARE MERGED, NOT WRITTEN WHOLE (#2881, #1590). Each was
// read, changed and written back whole, so two nodes recording a failure
// and a success at once each wrote its copy over the other's: a success
// undone by a failure counted on a copy from before it (a client left
// paused that had answered), or one node's failure count lost (a pause
// ended early). Now a success that ends a run of failures counts the
// row's `run` on, and two copies merge by `ScimClients.mergePause()`: the
// copy of the later run stands whole, and within one run the larger
// failure count, the later `pausedUntil` and the later probe. The last
// reconciliation, on this row, is the later one.
const states = realms.map({ persist: 'scimClient.state',
  mergeRow: function (mine: Json, theirs: Json): Json {
    return ScimClients.mergePause(mine, theirs);
  },
  mergeOnApply: true });
// THE PAUSE SHARED BY EVERY CELL (#553 section 5), per client: `failures`,
// `pausedUntil`, `probe` and `probeAt`. GLOBAL-tier (`persistence/
// tiers.js`): a 429 or a 5xx seen in any cell pauses every cell, and one
// probe goes cluster-wide. Written only on a failure and a recovery, and it
// holds no person's data — a client id, two times, a count and the probe's
// row id. Unused, and empty, in a service that is one cell.
const pauses = realms.map({ persist: 'scimClient.pause',
  mergeRow: function (mine: Json, theirs: Json): Json {
    return ScimClients.mergePause(mine, theirs);
  },
  mergeOnApply: true });
// WHAT A CLIENT KEEPS OUT (#2733): `<client>|<type>|<uuid>` ->
// { type, uuid, name, reason, roles, since }, one row per administrator or
// role group the client's scope would otherwise push. Written only by the
// delivery of that resource's own row, which the queue claims one attempt
// at a time, so two nodes never write one key at once. Cell-tier, beside
// the links (`persistence/tiers.js`).
const keptOut = realms.map({ persist: 'scimClient.keptOut' });

// The members of a client's definition, as the act takes them, against the
// attribute each is written to. The three credentials are not here: they are
// written only when given (write-only).
const MEMBERS: Array<[string, string]> = [
  ['baseUrl', 'scimClientBaseUrl'],
  ['authMethod', 'scimClientAuthMethod'],
  ['username', 'scimClientUsername'],
  ['tokenEndpoint', 'scimClientTokenEndpoint'],
  ['oauthClientId', 'scimClientOAuthClientId'],
  ['oauthClientAuth', 'scimClientOAuthClientAuth'],
  ['oauthScope', 'scimClientOAuthScope'],
  ['oauthResource', 'scimClientOAuthResource'],
  ['tlsSource', 'scimClientTlsSource'],
  ['tlsCertificate', 'scimClientTlsCertificate'],
  ['caCertificates', 'scimClientCaCertificates'],
  ['scopeMode', 'scimClientScopeMode'],
  ['scopeFilter', 'scimClientScopeFilter'],
  ['groupMode', 'scimClientGroupMode'],
  ['deprovision', 'scimClientDeprovision'],
  ['reconcileMinutes', 'scimClientReconcileMinutes'],
  // A service deployed as cells (#553).
  ['jurisdiction', 'scimClientJurisdiction'],
  // The request rate (#553, rcbj 2026-10-13): '' or 0 is no limit.
  ['maxRequestsPerSecond', 'scimClientMaxRequestsPerSecond']
];
const LIST_MEMBERS: Array<[string, string]> = [
  ['scopeGroups', 'scimClientScopeGroups'],
  ['groups', 'scimClientGroups'],
  ['cells', 'scimClientCells']
];
const CREDENTIALS: Array<[string, string]> = [
  ['password', 'scimClientPassword'],
  ['oauthClientSecret', 'scimClientOAuthClientSecret'],
  ['tlsPrivateKey', 'scimClientTlsPrivateKey']
];
const ACTIONS = ['add-client', 'update-client', 'remove-client',
                 'issue-certificate', 'test-connection', 'reconcile',
                 'retry-delivery', 'retry-dead', 'purge-dead', 'deliver-now'];
// The acts that are a CELL'S (#553 section 7): its own queue, its own
// residents. With a `cell` member they go to that cell; without one, to
// every cell that pushes.
const CELL_ACTIONS = ['retry-delivery', 'retry-dead', 'purge-dead',
                      'reconcile', 'deliver-now'];
// The inter-cell operations this module registers (#553).
const OP_GROUP_SHARE = 'scim-client-group-share';
const OP_SUMMARY = 'scim-client-summary';
const OP_ACT = 'scim-client-act';
// The purpose a person's push is asked of the issuance policy under.
const PURPOSE = 'scim-provision';
// A jurisdiction code, as the cell map spells one.
const JURISDICTION_SHAPED = /^[a-z0-9][a-z0-9-]{0,31}$/;
// A cell id, as `cells.peers` spells one.
const CELL_SHAPED = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
// How long a probe elected in another cell is waited for before a cell
// takes the probe over (#553 section 5): that cell may have gone.
const FOREIGN_PROBE_MS = ScimProperties.FOREIGN_PROBE_MS;
// The most processes whose changes one delivery row tells apart (#1906).
const CHANGE_SOURCES_MAX = ScimProperties.CHANGE_SOURCES_MAX;
// The default custom-attribute converter, built at its first use (see
// `defaultDeps()`'s `customAttributes`).
let customConverter: Json = null;

interface ScimClientsDeps {
  log: typeof helpers.log;
  config: typeof config;
  realms: Json;
  mode: Json;
  errorCodes: typeof errorCodes;
  audit: Json;
  now: () => number;
  random: () => number;
  // Lazily, each: they are loaded long after this module, or would close a
  // cycle through the directory.
  applications(): Json;
  directory(): Json;
  scimMap(): Json;
  tlsClientCertificates(): Json;
  scheduler(): Json;
  ldapjs(): Json;
  // WHO IS KEPT OUT (#2733), each lazily: the console roster
  // (`admin-ui/admin_rbac.ts`'s `administers()`) and the role register
  // (`common/roles.js`'s `roleGroupOf()`).
  consoleRoster(): Json;
  roleRegister(): Json;
  // The HTTP request, replaceable by a test.
  transport?: (options: Json, body: string | null) => Promise<Json>;
  // A wait INSIDE one operation (the rate limit's), replaceable by a test.
  sleep?: (ms: number) => Promise<void>;
  // A SERVICE DEPLOYED AS CELLS (#553), each lazily and each replaceable by
  // a test: the cell map, the channel between cells, the routing index, the
  // transfer question, and whether a person is a PROJECTION here (homed
  // elsewhere, their session held here).
  cells(): Json;
  channel(): Json;
  routing(): Json;
  transfer(): Json;
  projected(realmId: string, uuid: string): boolean;
  // The four stores, for a test that runs two cells in one process; the
  // module's own otherwise.
  stores?: { deliveries: Json; links: Json; states: Json; pauses: Json;
             keptOut?: Json };
  // Members laid over the delivery queue's own dependencies (a test's
  // claims).
  deliveryDeps?: Json;
  // This process's name on the changes it queues (#1906), for a test that
  // runs two nodes in one process; the queue's own otherwise.
  source?: string;
  // THE ORDER OF A ROW AND ITS ENTRY ACROSS PROCESSES (run #500): whether
  // this process's writes commit after they are made (a database store),
  // a wait for the directory writes made so far to commit, and the read
  // barrier a sweep takes before it sends. See `queueAfterCommit()`.
  writesCommitLater?(): boolean;
  directoryCommitted?(): Promise<Json[] | null>;
  catchUp?(): Promise<Json | null>;
  // The ambient realm's custom attributes (#2732), lazily: `definitions()`
  // and `toScim(attributes)`, `scim_realm_schema.ts`'s two, so a value goes
  // out in the form the realm's own /scim/v2 answers it (#699). Absent, the
  // client sends no custom attribute.
  customAttributes?(): Json;
}

/**
 * The outbound SCIM 2.0 client (#552): every `scim-client` application entry
 * of a realm, the deliveries of its people's and groups' changes to its
 * service provider, its queues, and its reconciliation.
 */
class ScimClients {
  /**
   * The family a client's application entry is declared for.
   */
  static readonly FAMILY = FAMILY;
  /**
   * The acts the console and `/admin-api/scim/clients/:action` share.
   */
  static readonly ACTIONS = ACTIONS;
  // The queue, built once the instance is.
  readonly delivery: Json;
  // Per process: a client's discovered configuration, and its OAuth token.
  private readonly discovered = new Map<string, Json>();
  private readonly tokens = new Map<string, Json>();
  // Settings whose ignored value has been logged in this process.
  private readonly announced = new Set<string>();
  // The stores this instance reads and writes.
  private readonly deliveries: Json;
  private readonly links: Json;
  private readonly states: Json;
  private readonly pauses: Json;
  private readonly keptOut: Json;
  // The concurrency budget per client, briefly remembered (#553 section 5).
  private readonly budgets = new Map<string, Json>();
  // Per client, in this process: when the next request may leave (the
  // request rate, scimClientMaxRequestsPerSecond).
  private readonly nextSlot = new Map<string, number>();
  // Per realm, the clients a directory change is observed for (#625): the
  // rows of `list()`, kept by the applications listing's clock
  // (`applications.listingVersion()`). See `observedClients()`.
  private readonly observing: Json;
  // The changes observed and not yet queued, waiting for the directory
  // write they are for to commit (`queueAfterCommit()`), and whether the
  // drain that writes them is running.
  private readonly afterCommit: Json[] = [];
  private draining = false;

  /**
   * Builds the client from its dependencies, and its delivery queue.
   *
   * @param deps - the logger, settings, realms, mode, error codes, audit, the
   *   clock, and lazy loaders of the registry, the directory, the SCIM
   *   mapping, the certificate issuer, the scheduler and ldapjs
   */
  constructor(private readonly deps: ScimClientsDeps) {
    deps.log.debug("Entering ScimClients.constructor().");
    const self = this;
    const stores = deps.stores || { deliveries: deliveries, links: links,
                                    states: states, pauses: pauses };
    this.deliveries = stores.deliveries;
    this.links = stores.links;
    this.states = stores.states;
    this.pauses = stores.pauses;
    this.keptOut = stores.keptOut || keptOut;
    this.observing = typeof deps.realms.keyed === 'function'
      ? deps.realms.keyed(function (): Json {
        return { version: null, clients: null };
      }) : null;
    const deliveryDeps = Object.assign(outbound.OutboundDelivery.defaultDeps(),
      { now: deps.now,
        // NO TIMER OF THE QUEUE'S OWN: a retry is sent by the
        // scim-client.deliver sweep, a cluster scheduler job (#552).
        later: function (): void {
          return undefined;
        } }, deps.deliveryDeps || {});
    this.delivery = new outbound.OutboundDelivery({
      label: 'SCIM client delivery',
      store: this.deliveries,
      attemptScope: 'scimClient.delivery',
      attribute: 'scimClientBaseUrl',
      body: 'json',
      settings: { attempts: 'scimClient.attempts',
                  timeoutMs: 'scimClient.timeoutMs',
                  backoffMs: 'scimClient.backoffMs',
                  leaseMs: 'scimClient.leaseMs',
                  retentionS: 'scimClient.retentionS',
                  maxRows: 'scimClient.maxRows',
                  concurrency: 'scimClient.concurrency',
                  summaryS: 'scimClient.summaryS' },
      codes: { outboundOff: 'STS-SCIMC-0001', url: 'STS-SCIMC-0002',
               internal: 'STS-SCIMC-0006', unresolved: 'STS-SCIMC-0006',
               redirect: 'STS-SCIMC-0008', build: 'STS-SCIMC-0004',
               timeout: 'STS-SCIMC-0005', network: 'STS-SCIMC-0006',
               status400: 'STS-SCIMC-0007', status: 'STS-SCIMC-0008',
               deferred: 'STS-SCIMC-0011', stale: 'STS-SCIMC-0012',
               summary: 'STS-SCIMC-0013', sweepFailed: 'STS-SCIMC-0014',
               retry: 'STS-SCIMC-0015', behind: 'STS-SCIMC-0039' },
      deadLetterHint: 'Protocols → SCIM → Clients lists each client\'s ' +
                      'dead letters.',
      prepare: function (): Promise<Json> {
        return Promise.resolve({ body: null });
      },
      send: function (row: Json): Promise<Json> {
        return self.sendRow(row);
      },
      judge: function (result: Json): Json {
        return result && result.judgement ? result.judgement : null;
      },
      backoff: function (n: number, row: Json): number {
        return self.retryDelay(n, row);
      },
      holdUntil: function (row: Json, at: number): number {
        return self.holdUntil(row, at);
      },
      beforeAttempts: function (): Promise<boolean> {
        return self.catchUp();
      },
      awaitsBarrier: function (row: Json): boolean {
        return self.onlyForeign(row);
      },
      // THE CHANGES THIS SEND COVERS (#1906): those on the row before this
      // process caught up, whose entry it can therefore read, and every one
      // this process queued itself, whose entry it holds. Another's change
      // that reached the row later, or a barrier that failed, is not
      // covered, and is sent again rather than taken for sent.
      onAttempt: function (row: Json, seen: Json | null): Json {
        const me = self.source();
        const own = row.changes && row.changes[me];
        return { covered: Object.assign({}, seen && seen.changes,
                                        own ? { [me]: own } : {}) };
      },
      renew: function (row: Json): Json | null {
        return self.renew(row);
      },
      laneOf: function (row: Json): Json {
        return self.laneOf(row);
      },
      onFinish: function (row: Json, state: string, code: string,
                         why: string): void {
        self.finished(row, state, code, why);
      },
      viewExtra: function (row: Json): Json {
        return { client: row.clientId, type: row.type, uuid: row.uuid,
                 name: row.name || '',
                 pendingChange: !!row.pendingChange ||
                   (row.state === 'dead' && ScimClients.owes(row)) };
      },
      searchText: function (row: Json): string {
        return [row.clientId, row.type, row.uuid, row.name].join(' ');
      },
      sweepJob: { id: 'scim-client.deliver',
                  title: 'Outbound SCIM deliveries',
                  describe: 'Sends every outbound SCIM client\'s due ' +
                            'deliveries — new changes and retries alike — ' +
                            'to its service provider, scimClient.concurrency ' +
                            'at a time, skipping a client while it is ' +
                            'paused by its backoff, and keeps the queues to ' +
                            'their retention (#552).',
                  owner: 'scim/scim_client.ts',
                  everySetting: 'scimClient.sweepS' }
    }, deliveryDeps);
    deps.log.debug("Leaving ScimClients.constructor().");
  }

  /**
   * Returns the real modules.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): ScimClientsDeps {
    helpers.log.debug("Entering ScimClients.defaultDeps().");
    helpers.log.debug("Leaving ScimClients.defaultDeps().");
    return {
      log: helpers.log,
      config: config,
      realms: realms,
      mode: mode,
      errorCodes: errorCodes,
      audit: audit,
      now: function (): number {
        return Date.now();
      },
      random: function (): number {
        return stsCrypto.randomInt(0, 1000000) / 1000000;
      },
      applications: function (): Json {
        return require('../common/applications');
      },
      directory: function (): Json {
        return require('../ldap/ldap_server');
      },
      scimMap: function (): Json {
        return require('./scim_map');
      },
      tlsClientCertificates: function (): Json {
        return require('../common/tls_client_certificates');
      },
      scheduler: function (): Json {
        return require('../cluster/scheduler');
      },
      ldapjs: function (): Json {
        return require('ldapjs');
      },
      consoleRoster: function (): Json {
        return require('../admin-ui/admin_rbac');
      },
      roleRegister: function (): Json {
        return require('../common/roles');
      },
      cells: function (): Json {
        return require('../common/cells');
      },
      channel: function (): Json {
        return require('../common/cell_channel');
      },
      routing: function (): Json {
        return require('../common/cell_routing');
      },
      transfer: function (): Json {
        return require('../common/cell_transfer');
      },
      projected: function (realmId: string, uuid: string): boolean {
        return require('../common/cell_sessions')
          .isProjected(realmId, 'uuid', uuid);
      },
      writesCommitLater: function (): boolean {
        const persistence = require('../persistence/persistence');
        return typeof persistence.answersAfterCommit === 'function' &&
          !!persistence.answersAfterCommit();
      },
      directoryCommitted: function (): Promise<Json[] | null> {
        const persistence = require('../persistence/persistence');
        const at = persistence.writeGeneration();
        return persistence.commitThrough({ directory: at.directory,
                                           minted: 0 });
      },
      catchUp: function (): Promise<Json | null> {
        const persistence = require('../persistence/persistence');
        return typeof persistence.syncNow === 'function'
          ? persistence.syncNow() : Promise.resolve(null);
      },
      customAttributes: function (): Json {
        // ONE CONVERTER FOR THE PROCESS, HOLDING NOTHING OF A REALM'S: its
        // `definitions()` reads the AMBIENT realm's register at each call
        // (it caches only inside `inRequest()`, which this client never
        // enters), and `toScim()` uses nothing else. scimmy is not handed
        // to it, because only the provider's `extension()` needs it.
        if (!customConverter) {
          const RealmSchema = require('./scim_realm_schema');
          customConverter = new RealmSchema(RealmSchema.defaultDeps(null));
        }
        return customConverter;
      }
    };
  }

  /**
   * Wires the installed instance: the directory's change observer and the
   * two scheduler jobs.
   *
   * @param instance - the instance installed
   */
  static wire(instance: ScimClients): void {
    helpers.log.debug("Entering ScimClients.wire().");
    instance.install();
    helpers.log.debug("Leaving ScimClients.wire().");
  }

  /**
   * Listens to the directory and registers the two cluster scheduler jobs.
   * Called once, by the composition root.
   */
  install(): void {
    const { log, scheduler, directory } = this.deps;
    const self = this;
    log.debug("Entering ScimClients.install().");
    try {
      directory().addAccountObserver(function (event: Json): void {
        self.observe(event);
      });
    } catch (e) {
      log.debug("Caught in ScimClients.install(): " +
                ((e && e.message) || e));
    }
    this.registerCellOps();
    this.delivery.scheduleSweep();
    const jobs = scheduler();
    if (!jobs.job('scim-client.reconcile')) {
      jobs.register({
        id: 'scim-client.reconcile',
        title: 'Outbound SCIM reconciliations',
        describe: 'Reconciles each outbound SCIM client whose ' +
                  'scimClientReconcileMinutes has come round: every person ' +
                  'and group in its scope is pushed, and what its service ' +
                  'provider holds under an externalId of this realm\'s and ' +
                  'no longer in scope is deprovisioned (#552).',
        owner: 'scim/scim_client.ts',
        everySetting: 'scimClient.reconcileCheckS', everySettingUnit: 's',
        run: function (): Promise<Json> {
          return self.reconcileDue();
        }
      });
    }
    log.debug("Leaving ScimClients.install().");
  }

  /**
   * Registers the inter-cell operations this client answers for other
   * cells (#553): `scim-client-group-share`, `scim-client-summary` and
   * `scim-client-act`. Harmless in a service that is one cell, where nobody
   * calls them.
   */
  registerCellOps(): void {
    const { log, channel } = this.deps;
    const self = this;
    log.debug("Entering ScimClients.registerCellOps().");
    try {
      const ch = channel();
      ch.registerOp(OP_GROUP_SHARE, function (body: Json): Promise<Json> {
        return self.answerGroupShare(body);
      }, { reads: true });
      ch.registerOp(OP_SUMMARY, function (body: Json,
                                          ctx: Json): Promise<Json> {
        return self.answerSummary(body, ctx);
      }, { reads: true });
      ch.registerOp(OP_ACT, function (body: Json, ctx: Json): Promise<Json> {
        return self.answerAct(body, ctx);
      }, { reads: true });
    } catch (e) {
      log.debug("Caught in ScimClients.registerCellOps(): " +
                ((e && e.message) || e));
    }
    log.debug("Leaving ScimClients.registerCellOps().");
  }

  // =========================================================================
  // THE REGISTER: the realm's application entries declared for the family.
  // =========================================================================

  // One value of a view's fields, as text.
  private one(fields: Json, attribute: string): string {
    const { log } = this.deps;
    log.debug("Entering ScimClients.one(). " + attribute);
    const value = fields[attribute];
    log.debug("Leaving ScimClients.one().");
    return String((Array.isArray(value) ? value[0] : value) == null ? ''
      : (Array.isArray(value) ? value[0] : value)).trim();
  }

  // Every value of a view's fields, as text.
  private many(fields: Json, attribute: string): string[] {
    const { log } = this.deps;
    log.debug("Entering ScimClients.many(). " + attribute);
    const value = fields[attribute];
    const out = (Array.isArray(value) ? value : (value ? [value] : []))
      .map(function (one: Json) {
        return String(one).trim();
      }).filter(function (one: string) {
        return !!one;
      });
    log.debug("Leaving ScimClients.many(). " + out.length);
    return out;
  }

  // Whether development admits plain http to a service provider.
  private httpAllowed(): boolean {
    const { log, config, mode } = this.deps;
    log.debug("Entering ScimClients.httpAllowed().");
    const answer = !!config.value('scimClient.allowHttp') &&
      !!mode.dialsPlainHttpOutbound();
    log.debug("Leaving ScimClients.httpAllowed(). " + answer);
    return answer;
  }

  // What stops a client from being used, as sentences.
  private problemsOf(c: Json): string[] {
    const { log } = this.deps;
    log.debug("Entering ScimClients.problemsOf(). " + c.identifier);
    const out: string[] = [];
    const http = this.httpAllowed();
    const base = Rules.urlProblem(c.baseUrl, 'base URI', http, true);
    if (base) {
      out.push(base);
    }
    if (Rules.AUTH_METHODS.indexOf(c.authMethod) < 0) {
      out.push('The authentication method "' + c.authMethod + '" is not ' +
               'one of ' + Rules.AUTH_METHODS.join(', ') + '.');
    }
    if (c.authMethod === 'basic') {
      if (!c.username) {
        out.push('Basic authentication needs a user name.');
      }
      if (!c.passwordSet) {
        out.push('Basic authentication needs a password.');
      }
    }
    if (c.authMethod === 'oauth2') {
      const token = Rules.urlProblem(c.tokenEndpoint, 'token endpoint',
                                     http, false);
      if (token) {
        out.push(token);
      }
      if (!c.oauthClientId) {
        out.push('OAuth 2.0 needs a client_id.');
      }
      if (!c.oauthClientSecretSet) {
        out.push('OAuth 2.0 needs a client secret.');
      }
      if (Rules.OAUTH_CLIENT_AUTH.indexOf(c.oauthClientAuth) < 0) {
        out.push('"' + c.oauthClientAuth + '" is not one of ' +
                 Rules.OAUTH_CLIENT_AUTH.join(', ') + '.');
      }
    }
    if (Rules.TLS_SOURCES.indexOf(c.tlsSource) < 0) {
      out.push('"' + c.tlsSource + '" is not a certificate source.');
    }
    if (c.tlsSource !== 'none' &&
        (!c.tlsCertificate || !c.tlsPrivateKeySet)) {
      out.push(c.tlsSource === 'issued'
        ? 'No client certificate has been issued yet.'
        : 'A client certificate needs its certificate and its private key.');
    }
    if (c.authMethod === 'none' && c.tlsSource === 'none') {
      out.push('A client must authenticate (RFC 7644 section 2): choose ' +
               'basic or oauth2, or a TLS client certificate.');
    }
    if (Rules.SCOPE_MODES.indexOf(c.scopeMode) < 0) {
      out.push('"' + c.scopeMode + '" is not a scope.');
    }
    if (c.scopeMode === 'groups' && !c.scopeGroups.length) {
      out.push('The groups scope names no group.');
    }
    if (c.scopeMode === 'filter') {
      const filter = this.filterProblem(c.scopeFilter);
      if (filter) {
        out.push(filter);
      }
    }
    if (Rules.GROUP_MODES.indexOf(c.groupMode) < 0) {
      out.push('"' + c.groupMode + '" is not a group mode.');
    }
    if (c.groupMode === 'selected' && !c.groups.length) {
      out.push('Selected groups names no group.');
    }
    if (Rules.DEPROVISION.indexOf(c.deprovision) < 0) {
      out.push('"' + c.deprovision + '" is not deactivate or delete.');
    }
    const minutes = Number(c.reconcileMinutes);
    if (!/^\d+$/.test(String(c.reconcileMinutes)) || minutes > 525600) {
      out.push('The reconciliation interval is a whole number of minutes, ' +
               '0 to 525600.');
    }
    const rate = String(c.maxRequestsPerSecond || '');
    if (rate && (!/^\d+$/.test(rate) || Number(rate) > 100000)) {
      out.push('The request rate is a whole number of requests a second, ' +
               '0 (no limit) to 100000.');
    }
    this.cellProblems(c).forEach(function (one) {
      out.push(one);
    });
    log.debug("Leaving ScimClients.problemsOf(). " + out.length);
    return out;
  }

  // Whether an LDAP filter can be evaluated here, as a sentence or ''.
  private filterProblem(filter: string): string {
    const { log, ldapjs } = this.deps;
    log.debug("Entering ScimClients.filterProblem().");
    if (!String(filter || '').trim()) {
      log.debug("Leaving ScimClients.filterProblem(). Empty.");
      return 'The filter scope has no filter.';
    }
    try {
      ldapjs().parseFilter(String(filter));
    } catch (e) {
      log.debug("Caught in ScimClients.filterProblem(): " +
                ((e && e.message) || e));
      log.debug("Leaving ScimClients.filterProblem(). Unreadable.");
      return 'The scope filter is not an LDAP filter (RFC 4515): ' +
             ((e && e.message) || e);
    }
    log.debug("Leaving ScimClients.filterProblem(). Readable.");
    return '';
  }

  // One application view as a client row. Never a credential: the view
  // carries the withheld sentence, so its presence says one is set.
  private rowOf(view: Json): Json {
    const { log } = this.deps;
    log.debug("Entering ScimClients.rowOf().");
    const fields = view.fields || {};
    const row: Json = { id: view.identifier, identifier: view.identifier,
                        dn: view.dn || '', name: view.name || view.identifier };
    // THE TWO TABLES ARE READ BY NAME ON PURPOSE (#1579): MEMBERS and
    // LIST_MEMBERS map a row's member to the attribute it is written to as
    // well as read from (`writeDefinition()` below), so the two directions are
    // one table and cannot disagree. The fixed reads after them are the
    // ScimProvisioningTarget concept's; its three secrets are named only to
    // say whether each is set, and none leaves this function.
    const target = Classes.ScimProvisioningTarget.fromEntry(fields,
      { secrets: ['clientPassword', 'clientOAuthClientSecret',
                  'clientTlsPrivateKey'] });
    MEMBERS.forEach((pair) => {
      row[pair[0]] = this.one(fields, pair[1]);
    });
    LIST_MEMBERS.forEach((pair) => {
      row[pair[0]] = this.many(fields, pair[1]);
    });
    row.enabled = /^true$/i.test(String(target.clientEnabled || '').trim());
    row.authMethod = row.authMethod || 'basic';
    row.oauthClientAuth = row.oauthClientAuth || 'client_secret_basic';
    row.tlsSource = row.tlsSource || 'none';
    row.scopeMode = row.scopeMode || 'all';
    row.groupMode = row.groupMode || 'none';
    row.deprovision = row.deprovision || 'deactivate';
    row.reconcileMinutes = row.reconcileMinutes || '0';
    row.jurisdiction = String(row.jurisdiction || '').toLowerCase();
    row.passwordSet = !!String(target.clientPassword || '').trim();
    row.oauthClientSecretSet =
      !!String(target.clientOAuthClientSecret || '').trim();
    row.tlsPrivateKeySet = !!String(target.clientTlsPrivateKey || '').trim();
    row.certificate = this.certificateFacts(row.tlsCertificate);
    row.problems = this.problemsOf(row);
    row.usable = row.problems.length === 0;
    log.debug("Leaving ScimClients.rowOf(). " + row.identifier);
    return row;
  }

  // The subject, issuer and expiry of a client certificate, for a page.
  private certificateFacts(pem: string): Json {
    const { log } = this.deps;
    log.debug("Entering ScimClients.certificateFacts().");
    if (!pem) {
      log.debug("Leaving ScimClients.certificateFacts(). None.");
      return null;
    }
    try {
      const cert = stsCrypto.parseCertificate(pem);
      log.debug("Leaving ScimClients.certificateFacts().");
      return { subject: String(cert.subject || '').replace(/\n/g, ', '),
               issuer: String(cert.issuer || '').replace(/\n/g, ', '),
               notAfter: cert.validTo, serial: cert.serialNumber };
    } catch (e) {
      log.debug("Caught in ScimClients.certificateFacts(): " +
                ((e && e.message) || e));
      log.debug("Leaving ScimClients.certificateFacts(). Unreadable.");
      return { error: 'not a certificate' };
    }
  }

  /**
   * Whether an application view, record or raw entry is an outbound SCIM
   * client.
   *
   * @param entry - a view or record (`fields`), or raw entry attributes
   * @returns true for a client
   */
  isClient(entry: unknown): boolean {
    const { log, applications } = this.deps;
    log.debug("Entering ScimClients.isClient().");
    const e: Json = (entry && typeof entry === 'object') ? entry as Json : {};
    const record = e.fields ? e : { fields: e.attributes || e };
    const answer = applications().declaredFamiliesOf(record)
      .indexOf(FAMILY) >= 0;
    log.debug("Leaving ScimClients.isClient(). " + answer);
    return answer;
  }

  /**
   * The ambient realm's clients, as rows. Never a credential.
   *
   * @returns the rows
   */
  list(): Json[] {
    const { log, applications } = this.deps;
    const self = this;
    log.debug("Entering ScimClients.list().");
    const out = applications().list().filter(function (view: Json) {
      return self.isClient(view);
    }).map(function (view: Json) {
      return self.rowOf(view);
    });
    log.debug("Leaving ScimClients.list(). " + out.length);
    return out;
  }

  /**
   * One client of the ambient realm, by identifier or DN, or null.
   *
   * @param id - the identifier or the entry's DN
   * @returns the row, or null
   */
  get(id: string): Json | null {
    const { log } = this.deps;
    log.debug("Entering ScimClients.get(). " + id);
    const wanted = String(id || '').trim().toLowerCase();
    const found = wanted ? this.list().filter(function (row: Json) {
      return row.identifier.toLowerCase() === wanted ||
             String(row.dn).toLowerCase() === wanted;
    })[0] || null : null;
    log.debug("Leaving ScimClients.get(). " + (found ? 'found' : 'none'));
    return found;
  }

  // =========================================================================
  // A SERVICE DEPLOYED AS CELLS (#553). Every answer here is the single-cell
  // one when the service is one cell, so nothing below changes there.
  // =========================================================================

  /**
   * Whether the service is deployed as cells.
   *
   * @returns true when `cells.id` is set
   */
  multi(): boolean {
    const { log, cells } = this.deps;
    log.debug("Entering ScimClients.multi().");
    let answer = false;
    try {
      answer = !!cells().isMulti();
    } catch (e) {
      log.debug("Caught in ScimClients.multi(): " + ((e && e.message) || e));
      answer = false;
    }
    log.debug("Leaving ScimClients.multi(). " + answer);
    return answer;
  }

  // This cell's id, '' in a service that is one cell.
  private here(): string {
    const { log, cells } = this.deps;
    log.debug("Entering ScimClients.here().");
    const id = this.multi() ? String(cells().id() || '') : '';
    log.debug("Leaving ScimClients.here(). " + id);
    return id;
  }

  // What is wrong with a client's two cell members, as sentences. Their
  // shapes are checked always; that a listed cell EXISTS only where the
  // service is deployed as cells, since one cell has no map to look in.
  private cellProblems(c: Json): string[] {
    const { log, cells } = this.deps;
    log.debug("Entering ScimClients.cellProblems().");
    const out: string[] = [];
    if (c.jurisdiction && !JURISDICTION_SHAPED.test(c.jurisdiction)) {
      out.push('"' + c.jurisdiction + '" is not a jurisdiction code (lower ' +
               'case letters, digits and hyphens, as the cell map spells ' +
               'one).');
    }
    const multi = this.multi();
    (c.cells || []).forEach(function (one: string) {
      if (!CELL_SHAPED.test(one)) {
        out.push('"' + one + '" is not a cell id.');
      } else if (multi && !cells().get(one)) {
        out.push('This service has no cell "' + one + '".');
      }
    });
    log.debug("Leaving ScimClients.cellProblems(). " + out.length);
    return out;
  }

  /**
   * The cells that push to a client (#553 section 2): those its
   * `scimClientCells` lists that the service has, or every cell. Sorted, so
   * every cell computes the same list.
   *
   * @param c - the client row
   * @returns the cell ids; `['']` in a service that is one cell
   */
  pushingCells(c: Json): string[] {
    const { log, cells } = this.deps;
    log.debug("Entering ScimClients.pushingCells().");
    if (!this.multi()) {
      log.debug("Leaving ScimClients.pushingCells(). One cell.");
      return [''];
    }
    const all = (cells().all() || []).map(function (one: Json) {
      return String(one.id);
    });
    const listed = (c.cells || []).filter(function (one: string) {
      return all.indexOf(one) >= 0;
    });
    const out = (listed.length || (c.cells || []).length ? listed : all)
      .slice().sort();
    log.debug("Leaving ScimClients.pushingCells(). " + out.length);
    return out;
  }

  /**
   * Whether this cell pushes to a client at all. Always, in a service that
   * is one cell.
   *
   * @param c - the client row
   * @returns true when this cell sends for it
   */
  pushesHere(c: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering ScimClients.pushesHere().");
    const answer = !this.multi() ||
                   this.pushingCells(c).indexOf(this.here()) >= 0;
    log.debug("Leaving ScimClients.pushesHere(). " + answer);
    return answer;
  }

  /**
   * The cell that owns a group's LIFECYCLE at a client (#553 section 3) —
   * its rename and its deletion, and the merged replace for a service
   * provider without PATCH: the realm's `cells.homeCell` when it pushes to
   * the client, else one chosen by a hash of the group's UUID, the same in
   * every cell.
   *
   * @param c - the client row
   * @param uuid - the group's entryUUID
   * @returns the cell id; '' in a service that is one cell
   */
  ownerCell(c: Json, uuid: string): string {
    const { log, config } = this.deps;
    log.debug("Entering ScimClients.ownerCell().");
    const pushing = this.pushingCells(c);
    if (!this.multi() || !pushing.length) {
      log.debug("Leaving ScimClients.ownerCell(). One cell.");
      return pushing[0] || '';
    }
    const home = String(config.value('cells.homeCell') || '').trim();
    if (home && pushing.indexOf(home) >= 0) {
      log.debug("Leaving ScimClients.ownerCell(). The realm's home cell.");
      return home;
    }
    const digest = stsCrypto.sha256Hex(String(uuid || '').toLowerCase());
    const at = parseInt(digest.slice(0, 8), 16) % pushing.length;
    log.debug("Leaving ScimClients.ownerCell(). " + pushing[at]);
    return pushing[at];
  }

  /**
   * Why the issuance policy refuses to let a person's data go to a client's
   * service provider (#553 section 2), or '' when it lets it — the
   * `release-attributes` question, purpose `scim-provision`, asked by the
   * person's home cell with the client's declared jurisdiction as the
   * serving side. Never asked in a service that is one cell.
   *
   * @param c - the client row
   * @param uuid - the person's entryUUID
   * @returns the refusal's sentence, or ''
   */
  transferRefusal(c: Json, uuid: string): string {
    const { log, realms, transfer } = this.deps;
    log.debug("Entering ScimClients.transferRefusal().");
    if (!this.multi()) {
      log.debug("Leaving ScimClients.transferRefusal(). One cell.");
      return '';
    }
    let answer: Json;
    try {
      answer = transfer().releaseDecision({
        realm: realms.currentId(), homeCell: this.here(), servingCell: '',
        servingJurisdiction: c.jurisdiction || '', purpose: PURPOSE,
        subject: 'urn:uuid:' + uuid });
    } catch (e) {
      // A decision that cannot be made is not a permission: the person is
      // left out, as the strict default would leave them.
      log.debug("Caught in ScimClients.transferRefusal(): " +
                ((e && e.message) || e));
      answer = { allowed: false, why: 'the transfer could not be decided: ' +
                                      ((e && e.message) || e) };
    }
    const why = answer && answer.allowed ? '' : String((answer && answer.why) ||
                                                        'refused');
    log.debug("Leaving ScimClients.transferRefusal(). " +
              (why ? 'refused' : 'allowed'));
    return why;
  }

  // Whether a person in this cell's directory is a PROJECTION — homed in
  // another cell, their session held here (#98 D4) — and so not this
  // cell's to push.
  private projectedHere(uuid: string): boolean {
    const { log, realms, projected } = this.deps;
    log.debug("Entering ScimClients.projectedHere().");
    let answer = false;
    if (this.multi()) {
      try {
        answer = !!projected(realms.currentId(), uuid);
      } catch (e) {
        log.debug("Caught in ScimClients.projectedHere(): " +
                  ((e && e.message) || e));
        answer = false;
      }
    }
    log.debug("Leaving ScimClients.projectedHere(). " + answer);
    return answer;
  }

  // The cell a person this cell does not hold is homed in, when that is
  // ANOTHER cell — asked of the routing index, never of the local directory
  // (#553 section 4). '' when nobody holds them, or they are homed here.
  private async homedElsewhere(uuid: string): Promise<string> {
    const { log, realms, routing } = this.deps;
    log.debug("Entering ScimClients.homedElsewhere().");
    if (!this.multi()) {
      log.debug("Leaving ScimClients.homedElsewhere(). One cell.");
      return '';
    }
    const home = String(await routing().homeOf(realms.currentId(), 'uuid',
                                               uuid) || '');
    const answer = home && home !== this.here() ? home : '';
    log.debug("Leaving ScimClients.homedElsewhere(). " + (answer || 'no'));
    return answer;
  }

  /**
   * Whether a person is PUSHED by a client from this cell: in its scope, no
   * administrator of the realm (#2733), and — in a service deployed as
   * cells — homed here and released to its service provider's jurisdiction
   * by the issuance policy.
   *
   * A person who would be pushed but for a roster that could not be read is
   * NOT pushed, and `doubt.unknown` is set: a caller that would take
   * something away because of this answer has to wait instead (#2767).
   *
   * @param c - the client row
   * @param entry - the person's entry object
   * @param doubt - an object whose `unknown` is set when it is not known
   * @returns true when the person is pushed
   */
  pushable(c: Json, entry: Json, doubt?: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering ScimClients.pushable().");
    const uuid = this.uuidOf(entry);
    let answer = this.inScope(c, entry);
    if (answer && this.multi()) {
      answer = !!uuid && !this.projectedHere(uuid) &&
               !this.transferRefusal(c, uuid);
    }
    if (answer) {
      // LAST, so a person who is not pushed whatever the roster says
      // raises no doubt about it.
      const held = this.administratorOf(entry);
      if (held && held.reason === NOT_KNOWN && doubt) {
        doubt.unknown = true;
      }
      answer = !held;
    }
    log.debug("Leaving ScimClients.pushable(). " + answer);
    return answer;
  }

  // =========================================================================
  // WHO IS IN SCOPE, AND WHICH GROUPS GO.
  // =========================================================================

  // An entry's attributes as a filter reads them: lower-cased names, and no
  // credential, so the filter is no oracle for one.
  private matchable(entry: Json): Json {
    const { log } = this.deps;
    log.debug("Entering ScimClients.matchable().");
    const out: Json = {};
    const attributes = (entry && entry.attributes) || {};
    Object.keys(attributes).forEach(function (name) {
      const lower = name.toLowerCase();
      if (/password|secret|privatekey|credential|backupcodes|totp|history|apppassword|activationtoken/.test(lower)) {
        return;
      }
      out[lower] = [].concat(attributes[name]).map(String);
    });
    out.entrydn = [String(entry && entry.dn || '')];
    log.debug("Leaving ScimClients.matchable().");
    return out;
  }

  // Whether a group (by cn or DN) is one of a list of cns or DNs.
  private namesGroup(list: string[], group: Json): boolean {
    const { log, directory } = this.deps;
    log.debug("Entering ScimClients.namesGroup().");
    const dir = directory();
    const dn = dir.normalizeDn(String(group.dn || ''));
    const cn = String(group.cn || '').toLowerCase();
    const answer = list.some(function (one) {
      const text = String(one).trim();
      return text.indexOf('=') >= 0 ? dir.normalizeDn(text) === dn
                                    : text.toLowerCase() === cn;
    });
    log.debug("Leaving ScimClients.namesGroup(). " + answer);
    return answer;
  }

  /**
   * Whether a person's entry is in a client's scope, in the ambient realm.
   *
   * @param c - the client row
   * @param entry - the person's entry object
   * @returns true when the person is pushed
   */
  inScope(c: Json, entry: Json): boolean {
    const { log, directory, ldapjs } = this.deps;
    const self = this;
    log.debug("Entering ScimClients.inScope().");
    if (!entry) {
      log.debug("Leaving ScimClients.inScope(). No entry.");
      return false;
    }
    if (c.scopeMode === 'groups') {
      const found = directory().groupsOfUser(entry.dn).groups || [];
      const answer = found.some(function (group: Json) {
        return self.namesGroup(c.scopeGroups, group);
      });
      log.debug("Leaving ScimClients.inScope(). groups: " + answer);
      return answer;
    }
    if (c.scopeMode === 'filter') {
      let answer = false;
      try {
        answer = LdapMatching.matches(
          ldapjs().parseFilter(c.scopeFilter), this.matchable(entry));
      } catch (e) {
        log.debug("Caught in ScimClients.inScope(): " +
                  ((e && e.message) || e));
        log.warn(errorCodes.tag('STS-SCIMC-0022') + 'scim client "' +
                 c.identifier + '": its scope filter cannot be evaluated, ' +
                 'so nobody is in its scope.');
        answer = false;
      }
      log.debug("Leaving ScimClients.inScope(). filter: " + answer);
      return answer;
    }
    log.debug("Leaving ScimClients.inScope(). all.");
    return true;
  }

  // The in-scope people among a group's members, as entry objects. Where the
  // roster could not be read for one of them, `doubt.unknown` is set and the
  // list is not one to take members out by (#2767).
  private membersInScope(c: Json, group: Json, doubt?: Json): Json[] {
    const { log, directory } = this.deps;
    const self = this;
    log.debug("Entering ScimClients.membersInScope().");
    const dir = directory();
    const out: Json[] = [];
    const seen: Record<string, boolean> = {};
    (group.members || []).forEach(function (member: Json) {
      const dn = dir.normalizeDn(String(member.dn || ''));
      if (!dn || seen[dn]) {
        return;
      }
      seen[dn] = true;
      const person = dir.readPerson(member.dn);
      if (person && self.pushable(c, person, doubt)) {
        out.push(person);
      }
    });
    log.debug("Leaving ScimClients.membersInScope(). " + out.length);
    return out;
  }

  /**
   * Whether a group is pushed by a client, in the ambient realm.
   *
   * @param c - the client row
   * @param group - the group's entry object, with its members
   * @param doubt - an object whose `unknown` is set when the roster or the
   *   role register could not be read (#2767)
   * @returns true when the group is pushed
   */
  groupInScope(c: Json, group: Json, doubt?: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering ScimClients.groupInScope(). " + c.groupMode);
    let answer = false;
    if (!group || c.groupMode === 'none' ||
        this.confersRole(group, doubt)) {
      // A group conferring one of this service's roles is never pushed,
      // whatever the mode (#2733).
      answer = false;
    } else if (c.groupMode === 'all') {
      answer = true;
    } else if (c.groupMode === 'selected') {
      answer = this.namesGroup(c.groups, { dn: group.dn,
        cn: this.groupNameOf(group) });
    } else {
      answer = this.membersInScope(c, group, doubt).length > 0;
    }
    log.debug("Leaving ScimClients.groupInScope(). " + answer);
    return answer;
  }

  // =========================================================================
  // ADMINISTRATORS AND ROLE GROUPS ARE KEPT OUT (#2733, rcbj 2026-12-14).
  //
  // No client pushes a person who holds a console role in this realm (Admin
  // Read, Admin Write, Security Administrator, by membership) or is its
  // bootstrap administrator, nor a group whose membership confers one of
  // this service's own roles (`roles.roleGroupOf()`: the console's three,
  // REMOTE_PEPS', XACML_USER's, AUTHZEN_PEPS', PIV_KEY_RECOVERY's and the
  // SSF and report roles' groups), whatever the scope or `groupMode` says;
  // and a pushed group leaves its administrator members out (`pushable()`
  // in `membersInScope()`). ALWAYS, with no setting: an administrator of
  // one realm made an administrator of another by a provisioning client is
  // the thing this exists to stop, and the service provider may be one
  // that has no `scim.protectAdministrators` of its own.
  //
  // KEPT OUT IS OUT OF SCOPE, NOT A DEAD LETTER: nothing is sent, and a
  // resource pushed before — a person who BECOMES an administrator — is
  // deprovisioned as `deprovision` says, through its link, like a person
  // who left the scope. The decision is recorded (`keptOut`, one row per
  // resource the scope would otherwise push), shown on the client's page
  // and its `/admin-api` answer, and audited ONCE PER CHANGE of it
  // (`scim-client.kept-out`, `STS-SCIMC-0037`): a membership change queues
  // the person's row (the account observer), and the row's delivery is
  // where the decision is made again.
  //
  // A ROLE GROUP IS NEVER DELETED THERE (#2767). One linked by a release
  // before #2733 may be the service provider's OWN group, adopted by its
  // displayName: deleting it took the provider's administrators away. So
  // leaveRoleGroup() takes out only members this client linked, and drops
  // the link.
  //
  // NOT KNOWN IS NOT A DECISION EITHER WAY (#2767): where the roster or the
  // role register could not be read, nothing is sent — neither the person,
  // who may be an administrator, nor a deprovisioning, which would lock out
  // everybody in scope over one failed read — and the delivery is retried
  // (`STS-SCIMC-0038`).
  // =========================================================================

  /**
   * Whether a person administers the ambient realm (#2733): `{ reason,
   * roles }` when they do — `bootstrap-administrator`, `console-role`, or
   * `not-known` when the roster could not be read, so that they are never
   * pushed and never deprovisioned on it — and null when they do not.
   *
   * @param entry - the person's entry object
   * @returns the decision, or null
   */
  administratorOf(entry: Json): Json | null {
    const { log, directory, realms, consoleRoster } = this.deps;
    log.debug("Entering ScimClients.administratorOf().");
    if (!entry) {
      log.debug("Leaving ScimClients.administratorOf(). No entry.");
      return null;
    }
    let held: string[] = [];
    try {
      held = consoleRoster().administers(
        String(directory().usernameOfEntry(entry) || entry.dn || ''),
        realms.currentId()) || [];
    } catch (e) {
      log.debug("Caught in ScimClients.administratorOf(): " +
                ((e && e.message) || e));
      log.debug("Leaving ScimClients.administratorOf(). Not known.");
      return { reason: NOT_KNOWN, roles: [] };
    }
    if (!held.length) {
      log.debug("Leaving ScimClients.administratorOf(). No.");
      return null;
    }
    const answer = {
      reason: held.indexOf('bootstrap') >= 0 ? 'bootstrap-administrator'
                                             : 'console-role',
      roles: held.filter(function (one: string) {
        return one !== 'bootstrap';
      })
    };
    log.debug("Leaving ScimClients.administratorOf(). " + answer.reason);
    return answer;
  }

  // The built-in or native role a group confers in the ambient realm
  // (#2733), by its cn or DN; '' when none, and NOT_KNOWN when the register
  // cannot be read.
  private roleGroupOf(group: Json): string {
    const { log } = this.deps;
    log.debug("Entering ScimClients.roleGroupOf().");
    const answer = this.roleNamedBy([this.groupNameOf(group),
                                     String(group.dn || '')]);
    log.debug("Leaving ScimClients.roleGroupOf(). " + (answer || 'none'));
    return answer;
  }

  // The role any of some group names or DNs confers.
  private roleNamedBy(names: string[]): string {
    const { log, roleRegister } = this.deps;
    log.debug("Entering ScimClients.roleNamedBy().");
    let answer = '';
    try {
      const register = roleRegister();
      names.forEach(function (name) {
        answer = answer || register.roleGroupOf(name);
      });
    } catch (e) {
      log.debug("Caught in ScimClients.roleNamedBy(): " +
                ((e && e.message) || e));
      answer = NOT_KNOWN;
    }
    log.debug("Leaving ScimClients.roleNamedBy(). " + (answer || 'none'));
    return answer;
  }

  // Whether a group confers a role, so is not pushed; not knowing is yes,
  // with `doubt.unknown` set.
  private confersRole(group: Json, doubt?: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering ScimClients.confersRole().");
    const role = this.roleGroupOf(group);
    if (role === NOT_KNOWN && doubt) {
      doubt.unknown = true;
    }
    log.debug("Leaving ScimClients.confersRole(). " + !!role);
    return !!role;
  }

  // The role the group of a delivery row confers, by its entry, or — a group
  // deleted here — by the name and DN its link remembers. Asked whatever
  // `groupMode` says: a role group that LEFT the client's scope is the
  // provider's no less than one kept out of it (#2767).
  private roleOfGroupRow(c: Json, row: Json): string {
    const { log, directory } = this.deps;
    log.debug("Entering ScimClients.roleOfGroupRow().");
    const dir = directory();
    const stored = dir.entryByUuid(row.uuid);
    const group = stored ? dir.readGroupEntry(stored.dn) : null;
    if (group) {
      const held = this.roleGroupOf(group);
      log.debug("Leaving ScimClients.roleOfGroupRow(). Here.");
      return held;
    }
    const link = this.linkOf(c, 'Group', row.uuid) || {};
    const answer = this.roleNamedBy([String(link.name || row.name || ''),
                                     String(link.dn || '')]);
    log.debug("Leaving ScimClients.roleOfGroupRow(). Gone here.");
    return answer;
  }

  // Whether a client's scope and group mode would push a group, were it
  // not a role group: the question that makes a role group KEPT OUT rather
  // than merely out of scope (#2733).
  private groupWouldGo(c: Json, group: Json): boolean {
    const { log, directory } = this.deps;
    log.debug("Entering ScimClients.groupWouldGo(). " + c.groupMode);
    const dir = directory();
    let answer = false;
    if (c.groupMode === 'all') {
      answer = true;
    } else if (c.groupMode === 'selected') {
      answer = this.namesGroup(c.groups, { dn: group.dn,
        cn: this.groupNameOf(group) });
    } else if (c.groupMode === 'member-groups') {
      answer = (group.members || []).some((member: Json) => {
        const person = dir.readPerson(member.dn);
        return !!person && this.inScope(c, person);
      });
    }
    log.debug("Leaving ScimClients.groupWouldGo(). " + answer);
    return answer;
  }

  /**
   * Whether a delivery row's resource is KEPT OUT of a client (#2733), in
   * the ambient realm: the decision (`{ reason, roles }`), or null. Only a
   * resource the client's scope would otherwise push is kept out; one
   * outside it is merely out of scope. `not-known` is no decision: a caller
   * waits (#2767).
   *
   * @param c - the client row
   * @param type - `User` or `Group`
   * @param uuid - the entry's entryUUID
   * @returns the decision, or null
   */
  keptOutOf(c: Json, type: string, uuid: string): Json | null {
    const { log, directory } = this.deps;
    log.debug("Entering ScimClients.keptOutOf(). " + type);
    const dir = directory();
    const stored = dir.entryByUuid(uuid);
    let answer: Json | null = null;
    if (stored && type === 'User' && dir.isPersonEntry(stored) &&
        !this.projectedHere(uuid)) {
      const entry = dir.readPerson(stored.dn);
      answer = entry && this.inScope(c, entry)
        ? this.administratorOf(entry) : null;
    } else if (stored && type === 'Group' && c.groupMode !== 'none') {
      const group = dir.readGroupEntry(stored.dn);
      const role = group ? this.roleGroupOf(group) : '';
      answer = role && this.groupWouldGo(c, group)
        ? (role === NOT_KNOWN ? { reason: NOT_KNOWN, roles: [] }
                              : { reason: 'role-group', roles: [role] })
        : null;
    }
    log.debug("Leaving ScimClients.keptOutOf(). " +
              (answer ? answer.reason : 'no'));
    return answer;
  }

  // The kept-out record of a resource brought in step with a decision, and
  // its one audit row when the decision CHANGED (#2733). Called only from
  // the delivery of the resource's own row, so one key has one writer.
  private noteKeptOut(c: Json, row: Json, decision: Json | null): void {
    const { log, realms, now, audit } = this.deps;
    log.debug("Entering ScimClients.noteKeptOut().");
    const store = this.keptOut.realmMap(realms.currentId());
    const key = this.rowId(c.identifier, row.type, row.uuid);
    const held = store.get(key) || null;
    const name = String(row.name || (held && held.name) || row.uuid);
    if (!decision) {
      if (held) {
        store.delete(key);
        audit.audit({ action: 'scim-client.kept-out', category: 'admin',
                      protocol: 'SCIM 2.0', channel: 'internal',
                      outcome: 'success', target: c.identifier,
                      summary: row.type + ' ' + name + ' is no longer kept ' +
                               'out of SCIM client ' + c.identifier + '.',
                      detail: { client: c.identifier, type: row.type,
                                uuid: row.uuid, keptOut: false } });
      }
      log.debug("Leaving ScimClients.noteKeptOut(). " +
                (held ? "Released." : "Nothing held."));
      return;
    }
    const roles = (decision.roles || []).slice().sort();
    if (held && held.reason === decision.reason &&
        (held.roles || []).join(',') === roles.join(',')) {
      log.debug("Leaving ScimClients.noteKeptOut(). Unchanged.");
      return;
    }
    store.set(key, { type: row.type, uuid: row.uuid, name: name,
                     reason: decision.reason, roles: roles,
                     since: held ? held.since
                                 : new Date(now()).toISOString() });
    log.info(errorCodes.tag('STS-SCIMC-0037') + 'scim client "' +
             c.identifier + '": ' + row.type + ' ' + row.uuid + ' is kept ' +
             'out (' + decision.reason + ').');
    audit.audit({ action: 'scim-client.kept-out', category: 'admin',
                  protocol: 'SCIM 2.0', channel: 'internal',
                  outcome: 'refused', errorCode: 'STS-SCIMC-0037',
                  target: c.identifier,
                  summary: row.type + ' ' + name + ' is kept out of SCIM ' +
                           'client ' + c.identifier + ': ' +
                           ScimClients.keptOutWhy(decision.reason, roles) +
                           '.',
                  detail: { client: c.identifier, type: row.type,
                            uuid: row.uuid, keptOut: true,
                            reason: decision.reason, roles: roles } });
    log.debug("Leaving ScimClients.noteKeptOut(). Recorded.");
  }

  // A kept-out decision in English, for the audit row (the page draws its
  // own, in the reader's language).
  private static keptOutWhy(reason: string, roles: string[]): string {
    helpers.log.debug("Entering ScimClients.keptOutWhy().");
    const list = roles.join(', ');
    helpers.log.debug("Leaving ScimClients.keptOutWhy().");
    return reason === 'bootstrap-administrator'
      ? 'the realm\'s bootstrap administrator'
      : reason === 'console-role' ? 'holds the console role(s) ' + list
      : reason === 'role-group' ? 'its members hold the role ' + list
      : 'whether they administer the realm could not be read';
  }

  // The kept-out records of a client in the ambient realm, newest first.
  private keptOutRows(clientId: string, limit: number): Json[] {
    const { log, realms } = this.deps;
    log.debug("Entering ScimClients.keptOutRows().");
    const prefix = clientId + '|';
    const out: Json[] = [];
    this.keptOut.realmMap(realms.currentId()).forEach(function (one: Json,
                                                             key: string) {
      if (key.indexOf(prefix) === 0 && one) {
        out.push({ type: String(one.type || ''), uuid: String(one.uuid || ''),
                   name: String(one.name || ''),
                   reason: String(one.reason || ''),
                   roles: (one.roles || []).map(String),
                   since: String(one.since || '') });
      }
    });
    out.sort(function (a: Json, b: Json) {
      return b.since.localeCompare(a.since);
    });
    log.debug("Leaving ScimClients.keptOutRows(). " + out.length);
    return out.slice(0, limit);
  }

  // A group's name, as the domain model says it is (#1390); '' when the entry
  // holds none.
  private groupNameOf(group: Json): string {
    const { log } = this.deps;
    log.debug("Entering ScimClients.groupNameOf().");
    const name = Classes.Group.fromEntry(group.attributes).name || '';
    log.debug("Leaving ScimClients.groupNameOf().");
    return name;
  }

  // The entry's UUID, from an entry object.
  private uuidOf(entry: Json): string {
    const { log } = this.deps;
    log.debug("Entering ScimClients.uuidOf().");
    // A person's or a group's: DirectoryEntry's (#1579).
    const value = String(DomainMap.fieldOf('DirectoryEntry', 'entryUuid',
      (entry && entry.attributes) || {}) || '').toLowerCase();
    log.debug("Leaving ScimClients.uuidOf().");
    return UUID_SHAPED.test(value) ? value : '';
  }

  // =========================================================================
  // THE QUEUE: a row per (client, resource), its state, and the pause.
  // =========================================================================

  private rowId(clientId: string, type: string, uuid: string): string {
    const { log } = this.deps;
    log.debug("Entering ScimClients.rowId().");
    log.debug("Leaving ScimClients.rowId().");
    return clientId + '|' + type + '|' + uuid;
  }

  // A client's backoff state in a realm, or a fresh one.
  private stateOf(realmId: string, clientId: string): Json {
    const { log } = this.deps;
    log.debug("Entering ScimClients.stateOf(). " + clientId);
    const held = this.states.realmMap(realmId).get(clientId);
    log.debug("Leaving ScimClients.stateOf().");
    return Object.assign({ failures: 0, pausedUntil: 0, probe: '',
                           probeAt: 0, run: 0, lastReconcileAt: 0,
                           lastReconcile: null },
                         held || {});
  }

  // THE PAUSE (#553 section 5): in a service that is one cell, the fields of
  // the client's state row; in one deployed as cells, the client's row of
  // the GLOBAL `pauses` store, so a 429 or a 5xx any cell sees pauses every
  // cell, and one probe goes for the whole service.
  private pauseOf(realmId: string, clientId: string): Json {
    const { log } = this.deps;
    log.debug("Entering ScimClients.pauseOf(). " + clientId);
    if (!this.multi()) {
      log.debug("Leaving ScimClients.pauseOf(). One cell.");
      return this.stateOf(realmId, clientId);
    }
    const held = this.pauses.realmMap(realmId).get(clientId);
    log.debug("Leaving ScimClients.pauseOf(). Shared.");
    return Object.assign({ failures: 0, pausedUntil: 0, probe: '',
                           probeAt: 0, run: 0 }, held || {});
  }

  /**
   * Two nodes' copies of a client's pause row merged (#2881, #1590): the
   * row of `scimClient.pause`, or of `scimClient.state`, which also holds
   * the last reconciliation. Pure, the same from either side, and settled
   * after one: merging the answer with either copy gives the answer.
   *
   * A RUN of failures is told by `run`, which a success that ends the
   * pause counts on (`notePause()`): a count, never a clock. The copies
   * of the highest run are the ones that stand, and a copy of an older run
   * adds nothing, so a failure counted on a copy from before the success
   * does not undo it. Within the run, the larger failure count (each node
   * only ever adds to the one it read), the later `pausedUntil`, and the
   * probe stamped later (`probeAt`, a tie by its text). The last
   * reconciliation is the one made later, kept apart from the run.
   *
   * @param mine - the copy held here
   * @param theirs - the copy arriving, or the store's
   * @returns the merged row
   */
  static mergePause(mine: Json, theirs: Json): Json {
    // A HOT PATH (every flush and apply of the row): no Entering/Leaving
    // pair.
    if (!mine || !theirs || typeof mine !== 'object' ||
        typeof theirs !== 'object') {
      return mine || theirs;
    }
    const num = function (v: unknown): number {
      return Number(v) || 0;
    };
    const run = Math.max(num(mine.run), num(theirs.run));
    const inRun = [mine, theirs].filter(function (c: Json): boolean {
      return num(c.run) === run;
    });
    const out: Json = { failures: 0, pausedUntil: 0, probe: '',
                        probeAt: 0, run: run };
    inRun.forEach(function (c: Json): void {
      out.failures = Math.max(out.failures, num(c.failures));
      out.pausedUntil = Math.max(out.pausedUntil, num(c.pausedUntil));
      const probe = String(c.probe || '');
      if (num(c.probeAt) > out.probeAt ||
          (num(c.probeAt) === out.probeAt && probe > out.probe)) {
        out.probe = probe;
        out.probeAt = num(c.probeAt);
      }
    });
    if ('lastReconcileAt' in mine || 'lastReconcileAt' in theirs ||
        'lastReconcile' in mine || 'lastReconcile' in theirs) {
      const text = function (c: Json): string {
        return JSON.stringify(c.lastReconcile === undefined
          ? null : c.lastReconcile);
      };
      const a = num(mine.lastReconcileAt);
      const b = num(theirs.lastReconcileAt);
      const later = a !== b ? (a > b ? mine : theirs)
        : (text(mine) >= text(theirs) ? mine : theirs);
      out.lastReconcileAt = num(later.lastReconcileAt);
      out.lastReconcile = later.lastReconcile === undefined
        ? null : later.lastReconcile;
    }
    return out;
  }

  private writePause(realmId: string, clientId: string, patch: Json): void {
    const { log } = this.deps;
    log.debug("Entering ScimClients.writePause(). " + clientId);
    if (!this.multi()) {
      this.writeState(realmId, clientId, patch);
      log.debug("Leaving ScimClients.writePause(). One cell.");
      return;
    }
    const next = Object.assign(this.pauseOf(realmId, clientId), patch);
    this.pauses.realmMap(realmId).set(clientId, next);
    log.debug("Leaving ScimClients.writePause(). Shared.");
  }

  // THE RUN IS ENDED BY A COUNT (#2881): a lift writes the next `run`, so a
  // copy of the run it ends — this node's flush merging with the stored
  // row, another node going on failing on its copy — loses to it in the
  // merge (`mergePause()`). A lift that only zeroed the fields of the same
  // run would lose to the larger count and the later end, and the client
  // would stay paused. The probe's success and the console's deliver-now
  // both end the pause through here.
  private liftPause(realmId: string, clientId: string): void {
    const { log } = this.deps;
    log.debug("Entering ScimClients.liftPause(). " + clientId);
    const state = this.pauseOf(realmId, clientId);
    this.writePause(realmId, clientId,
                    { failures: 0, pausedUntil: 0, probe: '', probeAt: 0,
                      run: (Number(state.run) || 0) + 1 });
    log.debug("Leaving ScimClients.liftPause().");
  }

  // What a row is called as a PROBE: its id, and in a service deployed as
  // cells the cell's too, since a group's row has the same id in every cell.
  private probeName(row: Json): string {
    const { log } = this.deps;
    log.debug("Entering ScimClients.probeName().");
    log.debug("Leaving ScimClients.probeName().");
    return this.multi() ? this.here() + '#' + row.id : String(row.id);
  }

  /**
   * The request rate a client may be sent in this cell (#553, rcbj
   * 2026-10-13): its `scimClientMaxRequestsPerSecond` divided by the cells
   * that push to it, rounded up — the whole rate in a service that is one
   * cell. 0 is no limit.
   *
   * @param c - the client row
   * @returns requests a second, or 0
   */
  rateOf(c: Json): number {
    const { log } = this.deps;
    log.debug("Entering ScimClients.rateOf().");
    const rate = Number(c && c.maxRequestsPerSecond) || 0;
    if (rate <= 0) {
      log.debug("Leaving ScimClients.rateOf(). No limit.");
      return 0;
    }
    const cells = Math.max(1, this.pushingCells(c).length);
    const answer = Math.max(1, Math.ceil(rate / cells));
    log.debug("Leaving ScimClients.rateOf(). " + answer);
    return answer;
  }

  // Waits, inside the operation that is about to send, until a client's
  // next request may leave: requests are spaced 1000 / rate ms apart, per
  // client, in this process. A WAIT, never a refusal, and never a timer of
  // the client's own — the delivery that is sending is what waits.
  private async throttle(c: Json): Promise<void> {
    const { log, realms, now, sleep } = this.deps;
    log.debug("Entering ScimClients.throttle().");
    const rate = this.rateOf(c);
    if (!rate) {
      log.debug("Leaving ScimClients.throttle(). No limit.");
      return;
    }
    const key = realms.currentId() + '|' + c.identifier;
    const at = now();
    const slot = Math.max(at, this.nextSlot.get(key) || 0);
    this.nextSlot.set(key, slot + 1000 / rate);
    if (slot > at) {
      await (sleep || ScimClients.sleep)(slot - at);
    }
    log.debug("Leaving ScimClients.throttle(). Waited " + (slot - at) +
              "ms.");
  }

  /**
   * Resolves after a number of milliseconds: a wait inside one request.
   *
   * @param ms - how long
   * @returns a promise settled then
   */
  static sleep(ms: number): Promise<void> {
    helpers.log.debug("Entering ScimClients.sleep().");
    helpers.log.debug("Leaving ScimClients.sleep().");
    return new Promise(function (resolve): void {
      setTimeout(resolve, Math.max(0, ms));
    });
  }

  /**
   * The concurrency budget of a row's client in this cell (#553 section 5):
   * `scimClient.concurrency` divided by the cells that push to the client,
   * rounded up and never below one, as the delivery queue's lane. None in a
   * service that is one cell, where the queue's own limit is the budget.
   *
   * @param row - a due row
   * @returns `{ key, limit }`, or null
   */
  laneOf(row: Json): Json {
    const { log, config, now } = this.deps;
    log.debug("Entering ScimClients.laneOf().");
    if (!this.multi()) {
      log.debug("Leaving ScimClients.laneOf(). One cell.");
      return null;
    }
    const key = row.realm + '|' + row.clientId;
    const held = this.budgets.get(key);
    if (held && now() - held.at < 5000) {
      log.debug("Leaving ScimClients.laneOf(). Remembered.");
      return { key: key, limit: held.limit };
    }
    const c = this.get(row.clientId);
    const cells = c ? Math.max(1, this.pushingCells(c).length) : 1;
    const total = Math.max(1, Number(config.value('scimClient.concurrency')));
    const limit = Math.max(1, Math.ceil(total / cells));
    this.budgets.set(key, { limit: limit, at: now() });
    log.debug("Leaving ScimClients.laneOf(). " + limit);
    return { key: key, limit: limit };
  }

  private writeState(realmId: string, clientId: string, patch: Json): Json {
    const { log } = this.deps;
    log.debug("Entering ScimClients.writeState(). " + clientId);
    const next = Object.assign(this.stateOf(realmId, clientId), patch);
    this.states.realmMap(realmId).set(clientId, next);
    log.debug("Leaving ScimClients.writeState().");
    return next;
  }

  // The exponential backoff, full jitter: a random time up to base × 2^(n−1),
  // capped. Never less than a second.
  private backoffMs(n: number): number {
    const { log, config, random } = this.deps;
    log.debug("Entering ScimClients.backoffMs(). " + n);
    const base = Math.max(1000, Number(config.value('scimClient.backoffMs')));
    const cap = Math.max(base, Number(config.value('scimClient.maxBackoffMs')));
    const ceiling = Math.min(cap, base * Math.pow(2, Math.max(0, n - 1)));
    const answer = Math.max(1000, Math.round(ceiling / 2 +
                                             random() * ceiling / 2));
    log.debug("Leaving ScimClients.backoffMs(). " + answer);
    return answer;
  }

  /**
   * Queues a resource's change for a client, in the ambient realm: a new
   * row; a pending row marked changed; a sent row queued again; a dead row
   * left dead and marked as having a change waiting.
   *
   * @param c - the client row
   * @param type - `User` or `Group`
   * @param uuid - the entry's UUID
   * @param name - what to call it on a page
   * @returns the row as it stands
   */
  enqueue(c: Json, type: string, uuid: string, name?: string): Json {
    const { log, realms, now } = this.deps;
    log.debug("Entering ScimClients.enqueue(). " + type + " " + uuid);
    const realmId = realms.currentId();
    const id = this.rowId(c.identifier, type, uuid);
    const at = now();
    const due = at;
    const held = this.delivery.liveRow(realmId, id);
    let row: Json;
    if (!held) {
      // THE GENERATION IS THE CLOCK, not 1: the queue claims each attempt
      // by (key, generation, attempt), and a key written again after its row
      // was purged, expired or its client removed would otherwise ask for
      // a claim its earlier row already took — and wait out the lease
      // (scimClient.leaseMs) before anything was sent. Found by the audit's
      // test of a change after purge-dead (2026-10-13).
      row = this.delivery.queue({ id: id, realm: realmId,
        clientId: c.identifier, type: type, uuid: uuid,
        name: String(name || ''), changedAt: at,
        changes: this.changesWith(null, at), uri: c.baseUrl,
        nextAttemptAt: due, generation: at }).row;
    } else if (held.state === 'pending') {
      row = this.delivery.writeRow(Object.assign(held, {
        changedAt: at, changes: this.changesWith(held, at),
        name: String(name || held.name || '') }));
    } else if (held.state === 'sent') {
      row = this.delivery.writeRow(Object.assign(held,
        outbound.freshFields(at), {
          generation: Number(held.generation) + 1, changedAt: at,
          changes: this.changesWith(held, at),
          nextAttemptAt: due, name: String(name || held.name || '') }));
    } else {
      // A DEAD LETTER STAYS ON ITS QUEUE until an operator retries it; the
      // retry sends the resource as it is then, this change included.
      row = this.delivery.writeRow(Object.assign(held, {
        pendingChange: true, changedAt: at,
        changes: this.changesWith(held, at) }));
    }
    log.debug("Leaving ScimClients.enqueue(). " + row.state);
    return row;
  }

  // -------------------------------------------------------------------------
  // WHICH CHANGES A ROW STILL OWES (#1906).
  //
  // A row said when it last changed (`changedAt`) and when it was last sent,
  // and the sending node compared the two on its own copy. A change marked at
  // another node while the send was in flight was not on that copy yet, and
  // the merge by rank then kept the sender's copy whole: the row read `sent`
  // and the change was never delivered. The two times were two nodes' clocks
  // besides. So a row carries:
  //   * `changes`: per process, the stamp of the last change it queued. Only
  //     that process writes its own, always upwards, so no two clocks are
  //     compared and a merge keeps the larger of each;
  //   * `covered`: the `changes` the attempt that stands had caught up with
  //     before it read the entry. It goes with the attempt, so a merge takes
  //     it from the copy that wins and never joins two: an attempt that was
  //     fenced out says nothing about what the later one read.
  // A row owes a delivery while any stamp is above the one covered. It is
  // asked when an attempt lands (`finished()`) and by every sweep of every
  // landed row (`renew()`), because the change may meet the outcome only in
  // the store. A mistake is always a send repeated, never a change dropped.
  // -------------------------------------------------------------------------
  // Whether what a row owes is only other processes' changes (#1906): while
  // this process cannot catch up it may not hold their entries, and a send
  // would cover none of them, so the row would be sent at every sweep until
  // the barrier recovered. It waits instead. A row owing a change of this
  // process's own, or a retry owing none, is sent.
  // Hot path (every due row of such a sweep): no Entering/Leaving pair.
  private onlyForeign(row: Json): boolean {
    if (!row.changes || !ScimClients.owes(row)) {
      return false;
    }
    const me = this.source();
    const covered = row.covered || {};
    return !(Number(row.changes[me]) > (Number(covered[me]) || 0));
  }

  private source(): string {
    const { log } = this.deps;
    log.debug("Entering ScimClients.source().");
    log.debug("Leaving ScimClients.source().");
    return this.deps.source || outbound.HOLDER;
  }

  private changesWith(held: Json | null, at: number): Json {
    const { log } = this.deps;
    log.debug("Entering ScimClients.changesWith().");
    const me = this.source();
    const changes = Object.assign({}, held && held.changes);
    changes[me] = Math.max(at, (Number(changes[me]) || 0) + 1);
    log.debug("Leaving ScimClients.changesWith().");
    return changes;
  }

  /**
   * Whether a delivery row holds a change its standing attempt did not cover
   * (#1906). A row written before `changes` existed is judged by its times.
   *
   * @param row - the row
   * @returns true when a change is still to be sent
   */
  static owes(row: Json): boolean {
    // A HOT PATH (every landed row of every sweep): no Entering/Leaving pair.
    if (!row.changes) {
      return Number(row.changedAt) > Number(row.lastAttemptAt);
    }
    const covered = row.covered || {};
    return Object.keys(row.changes).some(function (source) {
      return Number(row.changes[source]) > (Number(covered[source]) || 0);
    });
  }

  /**
   * Two nodes' copies of a delivery row merged (#1906): the copy the queue's
   * rank keeps (`outbound_delivery.ts`'s `compareRows()`), with every
   * process's latest change of either. Pure, and settled after one.
   *
   * At most `CHANGE_SOURCES_MAX` processes are told apart; past that the
   * oldest COVERED ones are dropped, never one still owed.
   *
   * @param mine - the copy held here
   * @param theirs - the copy arriving, or the store's
   * @returns the merged row
   */
  static mergeDelivery(mine: Json, theirs: Json): Json {
    // A HOT PATH (every flush and apply of the row): no Entering/Leaving
    // pair.
    if (!mine || !theirs) {
      return mine || theirs;
    }
    const kept = outbound.mergeRow(mine, theirs);
    if (!mine.changes && !theirs.changes) {
      return kept;
    }
    const changes: Json = Object.assign({}, mine.changes);
    Object.keys(theirs.changes || {}).forEach(function (source) {
      changes[source] = Math.max(Number(changes[source]) || 0,
                                 Number(theirs.changes[source]) || 0);
    });
    const covered = kept.covered || {};
    const over = Object.keys(changes).length - CHANGE_SOURCES_MAX;
    if (over > 0) {
      Object.keys(changes).filter(function (source) {
        return changes[source] <= (Number(covered[source]) || 0);
      }).sort(function (a, b) {
        return changes[a] - changes[b] || (a < b ? -1 : 1);
      }).slice(0, over).forEach(function (source) {
        delete changes[source];
      });
    }
    return Object.assign({}, kept, { changes: changes,
      changedAt: Math.max(Number(mine.changedAt) || 0,
                          Number(theirs.changedAt) || 0) });
  }

  /**
   * Queues a landed row again when it still owes a change (#1906): a new
   * generation, due now, holding the changes it held.
   *
   * @param row - a `sent` row
   * @returns the row as it stands, or null when nothing is owed or its
   *   client is gone
   */
  renew(row: Json): Json | null {
    const { log, realms, now } = this.deps;
    // Asked of every landed row at every sweep: no Entering line until one
    // owes something.
    if (!ScimClients.owes(row)) {
      return null;
    }
    log.debug("Entering ScimClients.renew(). " + row.id);
    const realm = realms.get(row.realm);
    const c = realm ? realms.run(realm, () => this.get(row.clientId)) : null;
    if (!c) {
      log.debug("Leaving ScimClients.renew(). No such client.");
      return null;
    }
    const written = this.delivery.writeRow(Object.assign({}, row,
      outbound.freshFields(now()),
      { generation: Number(row.generation) + 1 }));
    log.debug("Leaving ScimClients.renew(). Queued again.");
    return written;
  }

  // A finished delivery: its audit row, the client's pause cleared or not,
  // and a change that landed while it was in flight queued again.
  private finished(row: Json, state: string, code: string, why: string): void {
    const { log, audit } = this.deps;
    log.debug("Entering ScimClients.finished(). " + row.id + " " + state);
    audit.audit({ action: 'scim-client.delivery', category: 'admin',
                  protocol: 'SCIM 2.0', channel: 'internal',
                  outcome: state === 'sent' ? 'success' : 'failure',
                  errorCode: state === 'sent' ? undefined : code,
                  target: row.clientId,
                  summary: (state === 'sent' ? 'Delivered ' : 'Dead-lettered ') +
                           row.type + ' ' + (row.name || row.uuid) + ' to ' +
                           'SCIM client ' + row.clientId +
                           (state === 'sent' ? '' : ': ' + why),
                  detail: { client: row.clientId, type: row.type,
                            uuid: row.uuid, attempts: row.attempts } });
    if (state === 'sent') {
      this.renew(row);
    }
    log.debug("Leaving ScimClients.finished().");
  }

  /**
   * The wait before a delivery's next attempt: the exponential backoff with
   * full jitter, capped at `scimClient.maxBackoffMs`, and never shorter than
   * a Retry-After the service provider sent.
   *
   * @param n - the attempt that failed
   * @param row - the row, with the judgement's `retryAfterMs`
   * @returns milliseconds
   */
  retryDelay(n: number, row: Json): number {
    const { log } = this.deps;
    log.debug("Entering ScimClients.retryDelay(). " + n);
    const answer = Math.max(this.backoffMs(n), Number(row.retryAfterMs) || 0);
    log.debug("Leaving ScimClients.retryDelay(). " + answer);
    return answer;
  }

  /**
   * Holds a paused client's deliveries: while the pause lasts, every one;
   * after it, every one but the PROBE, until a delivery succeeds. A probe
   * that is no longer pending (sent, dead or gone) is replaced by the row
   * asking.
   *
   * @param row - a due row
   * @param at - now
   * @returns a time after `at` to hold it, or 0
   */
  holdUntil(row: Json, at: number): number {
    const { log } = this.deps;
    log.debug("Entering ScimClients.holdUntil(). " + row.id);
    const state = this.pauseOf(row.realm, row.clientId);
    if (!Number(state.failures)) {
      log.debug("Leaving ScimClients.holdUntil(). Not paused.");
      return 0;
    }
    if (Number(state.pausedUntil) > at) {
      log.debug("Leaving ScimClients.holdUntil(). Paused.");
      return Number(state.pausedUntil);
    }
    const me = this.probeName(row);
    if (state.probe && state.probe !== me) {
      const mark = this.multi() ? this.here() + '#' : '';
      const ours = String(state.probe).indexOf(mark) === 0;
      if (ours) {
        const probe = this.delivery.liveRow(
          row.realm, String(state.probe).slice(mark.length));
        if (probe && probe.state === 'pending') {
          log.debug("Leaving ScimClients.holdUntil(). The probe goes " +
                    "first.");
          return at + Math.max(1000, this.backoffMs(1));
        }
      } else if (at < Math.max(Number(state.pausedUntil) || 0,
                               Number(state.probeAt) || 0) +
                      FOREIGN_PROBE_MS) {
        // ANOTHER CELL'S PROBE (#553 section 5): one probe goes for the
        // whole service; this cell takes it over only once that cell has
        // been silent past the pause for FOREIGN_PROBE_MS — it may be gone.
        log.debug("Leaving ScimClients.holdUntil(). Another cell probes.");
        return at + Math.max(1000, this.backoffMs(1));
      }
    }
    if (state.probe !== me) {
      // The probe is stamped in either kind of service, so two nodes'
      // copies settle on the one taken later (`mergePause()`).
      this.writePause(row.realm, row.clientId, { probe: me, probeAt: at });
    }
    log.debug("Leaving ScimClients.holdUntil(). The probe.");
    return 0;
  }

  // A failure that says the SERVER is struggling pauses the client; a
  // success ends the pause. Answers the delay of the row that failed.
  private notePause(row: Json, struggling: boolean, ok: boolean,
                    retryAfterMs: number): void {
    const { log, now } = this.deps;
    log.debug("Entering ScimClients.notePause(). " + row.clientId);
    const state = this.pauseOf(row.realm, row.clientId);
    const me = this.probeName(row);
    if (ok) {
      // A SUCCESS ENDS THE PAUSE ONLY WHEN IT IS THE PROBE'S, or the pause has
      // run out: a request that was already in flight when another failed
      // says nothing about whether the service provider has recovered.
      const ends = !Number(state.failures) || state.probe === me ||
                   Number(state.pausedUntil) <= now();
      if (ends && (state.failures || state.pausedUntil)) {
        this.liftPause(row.realm, row.clientId);
      }
      log.debug("Leaving ScimClients.notePause(). Cleared.");
      return;
    }
    if (!struggling) {
      log.debug("Leaving ScimClients.notePause(). Not the server's.");
      return;
    }
    const failures = Number(state.failures || 0) + 1;
    const pause = Math.max(this.backoffMs(failures), retryAfterMs || 0);
    // THE PROBE: the row that ends the pause goes alone — in a service
    // deployed as cells, alone in the whole service.
    this.writePause(row.realm, row.clientId,
                    { failures: failures, pausedUntil: now() + pause,
                      probe: me, probeAt: now() });
    log.warn(errorCodes.tag('STS-SCIMC-0008') + 'scim client "' +
             row.clientId + '" in realm "' + row.realm + '": the service ' +
             'provider is failing (' + failures + ' in a row); its queue is ' +
             'paused for ' + Math.round(pause / 1000) + 's.');
    log.debug("Leaving ScimClients.notePause(). " + pause + "ms.");
  }

  // =========================================================================
  // THE DIRECTORY'S CHANGES.
  // =========================================================================

  /**
   * The directory's observer: queues each affected resource for each enabled
   * client of the realm. Never throws into the write.
   *
   * @param event - `{ kind, dn, username, realm, before, after, group }`
   */
  observe(event: Json): void {
    const { log, realms } = this.deps;
    log.debug("Entering ScimClients.observe(). " +
              (event && event.kind));
    try {
      const realm = realms.get(String((event && event.realm) || ''));
      if (realm) {
        realms.run(realm, () => this.observeInRealm(event));
      }
    } catch (e) {
      log.debug("Caught in ScimClients.observe(): " + ((e && e.message) || e));
      log.error(errorCodes.tag('STS-SCIMC-0023') + 'scim client: a ' +
                'directory change could not be queued: ' +
                ((e && e.message) || e));
    }
    log.debug("Leaving ScimClients.observe().");
  }

  private observeInRealm(event: Json): void {
    const { log, directory } = this.deps;
    log.debug("Entering ScimClients.observeInRealm().");
    // A CELL THAT DOES NOT PUSH TO A CLIENT QUEUES NOTHING FOR IT (#553
    // section 2): `scimClientCells` lists the cells that do.
    const clients = this.observedClients().filter((c: Json) => {
      return c.enabled && this.pushesHere(c);
    });
    if (!clients.length) {
      log.debug("Leaving ScimClients.observeInRealm(). No client.");
      return;
    }
    const dir = directory();
    const kind = String(event.kind || '');
    const pick = function (snapshot: Json): string {
      const value = snapshot && DomainMap.fieldOf('DirectoryEntry',
        'entryUuid', snapshot);
      return String(value || '').toLowerCase();
    };
    let uuid = pick(event.after) || pick(event.before);
    if (!uuid && kind.indexOf('deleted') !== 0) {
      uuid = String(dir.resourceIdOfDn(event.dn) || '').toLowerCase();
    }
    const name = String(event.username || '');
    // A PROJECTION IS NOT A RESIDENT (#553 section 1): a person whose
    // session this cell holds is pushed by their home cell, never here.
    const projection = UUID_SHAPED.test(uuid) && this.projectedHere(uuid);
    // What is queued is decided NOW, against the directory as this write
    // left it; the rows are WRITTEN once the write has committed
    // (`queueAfterCommit()`, below).
    const users = clients.filter((c: Json) => {
      return UUID_SHAPED.test(uuid) && !projection &&
        this.wantsDelivery(c, uuid);
    });
    const grouped = clients.filter((c: Json) => {
      return c.groupMode !== 'none';
    });
    // The person's groups: a person entering or leaving the scope changes
    // who those groups' members are there.
    const groupDns = grouped.length
      ? (dir.groupsOfUser(event.dn).groups || []).map((group: Json) => {
        return String(group.dn);
      }) : [];
    if (kind === 'membership' && event.group) {
      groupDns.unshift(String(event.group));
    }
    this.queueAfterCommit(() => {
      users.forEach((c: Json) => {
        this.enqueue(c, 'User', uuid, name);
      });
      grouped.forEach((c: Json) => {
        groupDns.forEach((dn: string) => {
          this.enqueueGroupByDn(c, dn);
        });
      });
    });
    log.debug("Leaving ScimClients.observeInRealm(). " + clients.length +
              " client(s).");
  }

  // -------------------------------------------------------------------------
  // A ROW IS WRITTEN ONLY ONCE THE DIRECTORY WRITE IT IS FOR HAS COMMITTED
  // (run #500, 2026-11-18).
  //
  // The row carries no data — the send reads the entry as it is THEN — so
  // the whole design rests on one thing: a process that sees the row can
  // read the change it was queued for. Against a shared store that was not
  // true. The directory flush and the minted flush the row rides are two
  // transactions (`persistence/CLAUDE.md`, the pool's floor of four), and
  // the minted one could commit first; and a change-log pull applies a page
  // row by row, asynchronously, so a sweep could run between the row and
  // the entry. In the `cluster` mode of run #500 a title set through node A
  // was queued there, node B's deliver-now saw the row 200 ms later, read
  // the person from a replica that did not yet hold the title, PUT the old
  // one and marked the row sent — and nothing queued it again, because the
  // change had landed before the attempt began. A LOST UPDATE: the service
  // provider kept the old title for good, every queue reading empty.
  //
  // Two halves close it, and each needs the other:
  // * HERE, the writer: where this process's writes are answered after
  //   they commit (a database store), the rows a change queues are written
  //   once the directory has committed everything dirty when they are
  //   written — so the row's own change-log row comes after the entry's;
  // * at the SENDER, the sweep: before it attempts anything it catches up
  //   with everything committed before it (`catchUp()`, the queue's
  //   `beforeAttempts` hook), which then includes the entry.
  // Where nothing commits later (memory, a test's stub) the rows are
  // written at once, as they always were. The changes are batched: one
  // wait for every change observed while the previous one ran, so a bulk
  // load waits once per directory flush rather than once per entry.
  // -------------------------------------------------------------------------
  private queueAfterCommit(work: () => void): void {
    const { log, realms } = this.deps;
    log.debug("Entering ScimClients.queueAfterCommit().");
    if (!this.deps.writesCommitLater || !this.deps.writesCommitLater()) {
      work();
      log.debug("Leaving ScimClients.queueAfterCommit(). Written now.");
      return;
    }
    this.afterCommit.push({ realm: realms.current(), work: work });
    if (!this.draining) {
      this.draining = true;
      // A MICROTASK LATER, so the generation read covers the whole write:
      // some doors tell the observers before they mark the entry dirty.
      Promise.resolve().then(() => this.drainAfterCommit());
    }
    log.debug("Leaving ScimClients.queueAfterCommit(). " +
              this.afterCommit.length + " waiting for the commit.");
  }

  private async drainAfterCommit(): Promise<void> {
    const { log, realms } = this.deps;
    log.debug("Entering ScimClients.drainAfterCommit().");
    let batches = 0;
    while (this.afterCommit.length) {
      const batch = this.afterCommit.splice(0);
      batches++;
      try {
        const committed = this.deps.directoryCommitted
          ? await this.deps.directoryCommitted() : null;
        if ((committed || []).some((one: Json) => one && one.error)) {
          // The write is the store's to retry and report; the change is
          // queued anyway, because a row queued too early is a send
          // repeated, and a row never queued is a change lost.
          log.debug("ScimClients.drainAfterCommit(): the directory flush " +
                    "failed; the change is queued regardless.");
        }
      } catch (e) {
        log.debug("Caught in ScimClients.drainAfterCommit(): " +
                  ((e && e.message) || e));
      }
      batch.forEach((one: Json) => {
        try {
          realms.run(one.realm, one.work);
        } catch (e) {
          log.debug("Caught in ScimClients.drainAfterCommit(): " +
                    ((e && e.message) || e));
          log.error(errorCodes.tag('STS-SCIMC-0023') + 'scim client: a ' +
                    'directory change could not be queued: ' +
                    ((e && e.message) || e));
        }
      });
    }
    this.draining = false;
    log.debug("Leaving ScimClients.drainAfterCommit(). " + batches +
              " batch(es).");
  }

  /**
   * The sender's half of the ordering above: before a sweep attempts
   * anything, everything committed before it is applied in this process —
   * the entry a due row was queued for included. Never rejects.
   *
   * @returns a promise of true once caught up, or at once where this
   *   process shares no store; false where it could not be
   */
  async catchUp(): Promise<boolean> {
    const { log } = this.deps;
    log.debug("Entering ScimClients.catchUp().");
    try {
      const state = this.deps.catchUp ? await this.deps.catchUp() : null;
      // A process that shares no store has nothing to catch up with, and
      // answers `caughtUp: false` with `coordinating: false`.
      const ready = !(state && state.caughtUp === false &&
                      state.coordinating !== false);
      log.debug("Leaving ScimClients.catchUp(). " +
                (ready ? "Caught up." : "Not caught up."));
      return ready;
    } catch (e) {
      log.debug("Caught in ScimClients.catchUp(): " +
                ((e && e.message) || e));
      log.debug("Leaving ScimClients.catchUp(). The barrier failed.");
      return false;
    }
  }

  // -------------------------------------------------------------------------
  // THE CLIENTS A DIRECTORY CHANGE IS OBSERVED FOR, KEPT (#625).
  //
  // `observeInRealm()` runs on EVERY directory change, and it asked `list()`
  // each time — a copy of every application view in the realm built, and
  // each turned into a row, to find the few declared for scim-client: half
  // a second of every thirty on a request worker of 8081 during an LDAP bulk
  // load, whether the realm had a client or not. The rows change only when
  // something under ou=applications does, so they are kept per realm by
  // `applications.listingVersion()`, the clock `list()`'s own parse is kept
  // by — moved by every write there, every write naming no DN, and every row
  // another process wrote that this one applied — and a change to a person
  // costs a comparison. A store with no clock (a test's stub) keeps nothing.
  //
  // What is kept is read, never written: a row is handed to `pushesHere()`,
  // `wantsDelivery()` and `enqueue()`, which read it. Whether this cell
  // pushes is still asked per change, since the cells' settings are not on
  // the applications clock.
  // -------------------------------------------------------------------------
  private observedClients(): Json[] {
    const { log, applications } = this.deps;
    log.debug("Entering ScimClients.observedClients().");
    const apps = applications();
    const version = this.observing &&
      typeof apps.listingVersion === 'function'
      ? apps.listingVersion() : null;
    if (version === null || version === undefined) {
      log.debug("Leaving ScimClients.observedClients(). No clock.");
      return this.list();
    }
    const held = this.observing();
    if (held.clients && held.version === version) {
      log.debug("Leaving ScimClients.observedClients(). Kept.");
      return held.clients;
    }
    held.clients = this.list();
    held.version = version;
    log.debug("Leaving ScimClients.observedClients(). Listed.");
    return held.clients;
  }

  // Whether a change to a person is a delivery for a client (#553 section
  // 2): always in a service that is one cell; in one deployed as cells, NOT
  // when the issuance policy refuses the person's transfer to the client's
  // jurisdiction and this cell never pushed them — so a refusal is no
  // delivery, and never a dead letter. Pushed before, it is a delivery: the
  // one that deprovisions them.
  private wantsDelivery(c: Json, uuid: string): boolean {
    const { log } = this.deps;
    log.debug("Entering ScimClients.wantsDelivery().");
    if (!this.multi()) {
      log.debug("Leaving ScimClients.wantsDelivery(). One cell.");
      return true;
    }
    const link = this.linkOf(c, 'User', uuid);
    if (link && link.remoteId) {
      log.debug("Leaving ScimClients.wantsDelivery(). Linked.");
      return true;
    }
    const refused = this.transferRefusal(c, uuid);
    if (refused) {
      log.debug(errorCodes.tag('STS-SCIMC-0031') + 'scim client "' +
                c.identifier + '": a person is not pushed; the issuance ' +
                'policy keeps their data out of "' + (c.jurisdiction || '?') +
                '".');
    }
    log.debug("Leaving ScimClients.wantsDelivery(). " + !refused);
    return !refused;
  }

  // A group by its DN: its UUID if it is there, or the link that remembers
  // it if it is gone.
  private enqueueGroupByDn(c: Json, dn: string): void {
    const { log, directory, realms } = this.deps;
    log.debug("Entering ScimClients.enqueueGroupByDn().");
    const dir = directory();
    const group = dir.readGroupEntry(dn);
    let uuid = group ? this.uuidOf(group) : '';
    let name = group ? this.groupNameOf(group) : '';
    if (!uuid) {
      const wanted = dir.normalizeDn(dn);
      const prefix = c.identifier + '|Group|';
      this.links.realmMap(realms.currentId()).forEach(function (link: Json,
                                                           key: string) {
        if (!uuid && key.indexOf(prefix) === 0 && link &&
            dir.normalizeDn(String(link.dn || '')) === wanted) {
          uuid = key.slice(prefix.length);
          name = String(link.name || '');
        }
      });
    }
    if (uuid) {
      this.enqueue(c, 'Group', uuid, name);
    }
    log.debug("Leaving ScimClients.enqueueGroupByDn(). " +
              (uuid || 'unknown'));
  }

  // =========================================================================
  // THE WIRE: one HTTP request, with the client's TLS and credential.
  // =========================================================================

  // The TLS options for a client: the CA certificates beside the public
  // roots, the host check, and the client certificate. Throws when the TLS
  // material is unusable.
  private tlsOptions(c: Json): Json {
    const { log, config, mode, applications } = this.deps;
    log.debug("Entering ScimClients.tlsOptions(). " + c.identifier);
    const pems: string[] = [];
    const add = function (text: string): void {
      const found = String(text || '').match(
        /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g);
      (found || []).forEach(function (one) {
        pems.push(one);
      });
    };
    add(c.caCertificates);
    const file = String(config.value('scimClient.caFile') || '').trim();
    if (file) {
      // Checked and read through one descriptor (#2247).
      let text = '';
      try {
        text = OutboundTls.readNamedFile(file, { fs: fs });
      } catch (e) {
        log.debug("Caught in ScimClients.tlsOptions(): " +
                  ((e && e.message) || e));
        if (e && e.namedFileRefused) {
          throw new Error('scimClient.caFile is not a file in a directory ' +
                          'security.fileRoots lists');
        }
        throw e;
      }
      add(text);
    }
    // `outbound-scim`'s truststores where it is assigned (#2118), the client's
    // own CAs beside them; unassigned, as before.
    const assigned = truststores.namesFor('outbound-scim').assigned ?
      OutboundTls.optionsFor('outbound-scim', { extraPems: pems.filter(
        function (pem) {
          return String(c.caCertificates || '').indexOf(pem) >= 0;
        }) }) : null;
    if (assigned && assigned.problem) {
      throw new Error(assigned.problem.why);
    }
    const out: Json = assigned ||
      OutboundTls.verifiedOptions(pems.length ? pems : null);
    if (config.value('scimClient.skipTlsVerification')) {
      if (mode.skipsOutboundTlsVerification()) {
        log.warn('scim client "' + c.identifier + '": the service ' +
                 'provider\'s certificate is NOT verified ' +
                 '(scimClient.skipTlsVerification, development mode).');
        out.rejectUnauthorized = false;
        delete out.checkServerIdentity;
      } else if (!this.announced.has('skip')) {
        this.announced.add('skip');
        log.warn(errorCodes.tag('STS-SCIMC-0027') + 'scim client: ' +
                 'scimClient.skipTlsVerification is ignored in product ' +
                 'mode; certificates are verified.');
      }
    }
    if (c.tlsSource !== 'none') {
      const key = applications().scimClientCredentialOf(
        c.identifier, 'scimClientTlsPrivateKey');
      if (!c.tlsCertificate || !key) {
        throw new Error('the client certificate or its private key is ' +
                        'missing');
      }
      // Both read here, so an unusable pair fails before anything is sent.
      stsCrypto.parseCertificate(c.tlsCertificate);
      stsCrypto.privateKeyFrom(key);
      out.cert = c.tlsCertificate;
      out.key = key;
    }
    log.debug("Leaving ScimClients.tlsOptions().");
    return out;
  }

  // One HTTP exchange. Answers `{ ok, status, kind, why, json, text,
  // headers }` and never rejects; `kind` is the queue's: url, build,
  // timeout, network or status. `pace`, when given, is the request rate's
  // wait, taken AFTER the host is vetted and just before the send: vetting
  // resolves the name, and a slot taken before it let a slow first lookup
  // push one request late and the next out right behind it (15 ms apart at
  // 4 a second, tests/scim_client.js S3, #2481).
  private exchange(target: string, method: string, headers: Json,
                   body: string | null, tls: Json,
                   pace?: () => Promise<void>): Promise<Json> {
    const { log, config, transport } = this.deps;
    log.debug("Entering ScimClients.exchange(). " + method);
    let parsed: URL;
    try {
      parsed = new URL(target);
    } catch (e) {
      log.debug("Caught in ScimClients.exchange(): " +
                ((e && e.message) || e));
      log.debug("Leaving ScimClients.exchange(). Not a URL.");
      return Promise.resolve({ ok: false, kind: 'url', status: 0,
                               why: 'not a URL' });
    }
    if (parsed.protocol === 'http:' && !this.httpAllowed()) {
      log.debug("Leaving ScimClients.exchange(). Plain http refused.");
      return Promise.resolve({ ok: false, kind: 'url', status: 0,
                               code: 'STS-SCIMC-0003',
                               why: 'plain http is refused (RFC 7644 ' +
                                    'section 7.2)' });
    }
    const timeout = Number(config.value('scimClient.timeoutMs'));
    const options: Json = Object.assign({}, parsed.protocol === 'https:'
      ? tls : {}, {
        method: method, hostname: parsed.hostname.replace(/^\[|\]$/g, ''),
        port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
        path: parsed.pathname + parsed.search,
        headers: Object.assign({}, headers),
        timeout: timeout, protocol: parsed.protocol,
        servername: parsed.hostname });
    if (body !== null) {
      options.headers['Content-Length'] = Buffer.byteLength(body);
    }
    log.debug("Leaving ScimClients.exchange(). Vetting the host.");
    const send = transport || ScimClients.httpRequest;
    // HELD TO `security.outboundAllowedHosts` (#2481, rcbj: every outbound
    // call checks the list), before anything is sent: the base URI and the
    // token endpoint alike. An administrator configured the address; a
    // private one is diallable when the list admits it (#2587), and the
    // product metadata refusal and the pin apply. Lazily: the federation
    // module requires `helpers`.
    const fedHttp = require('../federation/federation_http');
    return Promise.resolve(fedHttp.vetHost(options.hostname))
      .then(function (vetted: Json): Json {
        if (!vetted || !vetted.ok) {
          return { ok: false, kind: 'url', status: 0,
                   code: 'STS-SCIMC-0036',
                   why: 'the host cannot be dialled: ' +
                        String((vetted && vetted.why) ||
                               'its host was refused') };
        }
        if (vetted.address) {
          options.lookup = fedHttp.pinnedLookup(vetted);
        }
        return Promise.resolve(pace ? pace() : undefined)
          .then(function (): Json {
            return send(options, body);
          });
      }).then(function (answer: Json): Json {
      if (answer.kind) {
        return answer;
      }
      let json: Json = null;
      if (answer.text) {
        try {
          json = JSON.parse(answer.text);
        } catch (e) {
          // Not JSON: an answer that is not SCIM, judged by its status alone.
          log.debug("Caught in ScimClients.exchange(): " +
                    ((e && e.message) || e));
          json = null;
        }
      }
      const status = Number(answer.status) || 0;
      const ok = status >= HttpStatus.OK &&
        status < HttpStatus.MULTIPLE_CHOICES;
      // RFC 7644 section 3.12's Error body, read only on a failure: its
      // `status` may be a string or a number, and its scimType is what three
      // of the client's decisions turn on (tooMany, uniqueness, invalidVers).
      const error = ok ? { status: 0, scimType: '' } : Rules.errorOf(json);
      return { ok: ok, kind: ok ? '' : 'status', status: status,
               headers: answer.headers || {}, text: answer.text || '',
               json: json, scimType: error.scimType,
               errorStatus: error.status,
               why: ok ? '' : 'HTTP ' + status +
                 (error.scimType ? ' (scimType ' + error.scimType + ')'
                                 : '') +
                 (error.status && error.status !== status
                   ? ' (the Error body says ' + error.status + ')' : '') };
    });
  }

  /**
   * One HTTP request over node's http or https module: no redirect followed,
   * the answer capped. Never rejects.
   *
   * @param options - node's request options
   * @param body - the body, or null
   * @returns a promise of `{ status, headers, text }` or a failure
   *   `{ kind, why }`
   */
  static httpRequest(options: Json, body: string | null): Promise<Json> {
    helpers.log.debug("Entering ScimClients.httpRequest().");
    return new Promise(function (resolve): void {
      const lib: Json = options.protocol === 'https:' ? https : http;
      const opts = Object.assign({}, options);
      delete opts.protocol;
      let settled = false;
      const done = function (value: Json): void {
        if (!settled) {
          settled = true;
          resolve(value);
        }
      };
      let req: Json;
      try {
        req = lib.request(opts, function (res: Json): void {
          const chunks: Buffer[] = [];
          let size = 0;
          res.on('data', function (chunk: Buffer): void {
            size += chunk.length;
            if (size > MAX_RESPONSE_BYTES) {
              res.destroy();
              done({ kind: 'network', why: 'the answer is too large' });
              return;
            }
            chunks.push(chunk);
          });
          res.on('end', function (): void {
            done({ status: res.statusCode, headers: res.headers,
                   text: Buffer.concat(chunks).toString('utf8') });
          });
          res.on('error', function (e: Json): void {
            done({ kind: 'network', why: String((e && e.message) || e) });
          });
        });
      } catch (e) {
        helpers.log.debug("Caught in ScimClients.httpRequest(): " +
                          ((e && e.message) || e));
        done({ kind: 'build', why: String((e && e.message) || e) });
        return;
      }
      req.on('timeout', function (): void {
        req.destroy(new Error('timeout'));
        done({ kind: 'timeout', why: 'no answer in ' + options.timeout +
                                     'ms' });
      });
      req.on('error', function (e: Json): void {
        done({ kind: 'network', why: String((e && e.message) || e) });
      });
      // The shared target and header bound (ASVS 4.2.5). A request over it
      // is destroyed, and the error handler above reports it.
      OutboundLimits.guard(req, {
        timeoutMs: Number(options.timeout) || 0,
        secure: options.protocol === 'https:',
        where: String(options.hostname || options.host || '')
      });
      if (body !== null) {
        req.write(body);
      }
      req.end();
      helpers.log.debug("Leaving ScimClients.httpRequest().");
    });
  }

  // An OAuth 2.0 access token for a client, cached until a minute before it
  // expires; `fresh` forgets the cached one first.
  private async tokenFor(c: Json, tls: Json, fresh: boolean): Promise<Json> {
    const { log, applications, realms, now } = this.deps;
    log.debug("Entering ScimClients.tokenFor(). " + c.identifier);
    const key = realms.currentId() + '|' + c.identifier;
    const held = this.tokens.get(key);
    if (!fresh && held && held.expiresAt > now() + 60000 &&
        held.endpoint === c.tokenEndpoint && held.clientId === c.oauthClientId) {
      log.debug("Leaving ScimClients.tokenFor(). Cached.");
      return { ok: true, token: held.token };
    }
    this.tokens.delete(key);
    const secret = applications().scimClientCredentialOf(
      c.identifier, 'scimClientOAuthClientSecret');
    const form = new URLSearchParams({ grant_type: 'client_credentials' });
    if (c.oauthScope) {
      form.set('scope', c.oauthScope);
    }
    if (c.oauthResource) {
      form.set('resource', c.oauthResource);
    }
    const headers: Json = { 'Content-Type': 'application/x-www-form-urlencoded',
                            Accept: 'application/json' };
    if (c.oauthClientAuth === 'client_secret_post') {
      form.set('client_id', c.oauthClientId);
      form.set('client_secret', secret);
    } else {
      // RFC 6749 section 2.3.1: each half form-urlencoded before Basic.
      headers.Authorization = 'Basic ' + Buffer.from(
        encodeURIComponent(c.oauthClientId) + ':' +
        encodeURIComponent(secret)).toString('base64');
    }
    const answer = await this.exchange(c.tokenEndpoint, 'POST', headers,
                                       form.toString(), tls);
    const token = answer.json && answer.json.access_token;
    if (!answer.ok || !token) {
      log.debug("Leaving ScimClients.tokenFor(). Refused.");
      return { ok: false, answer: answer,
               why: 'the token request ' + (answer.ok ? 'answered no ' +
                    'access_token' : 'failed: ' + answer.why) };
    }
    const lifetime = Number(answer.json.expires_in) > 0
      ? Number(answer.json.expires_in) * 1000 : 300000;
    this.tokens.set(key, { token: String(token), expiresAt: now() + lifetime,
                           endpoint: c.tokenEndpoint,
                           clientId: c.oauthClientId });
    log.debug("Leaving ScimClients.tokenFor(). Issued.");
    return { ok: true, token: String(token) };
  }

  /**
   * One SCIM request for a client, authenticated as the client says, with
   * one fresh token after a 401 on a cached one.
   *
   * @param c - the client row
   * @param method - the HTTP method
   * @param path - the path under the base URI, its query included
   * @param body - the JSON body, or null
   * @param extra - more headers (If-Match)
   * @returns a promise of the exchange's answer
   */
  async request(c: Json, method: string, path: string, body: Json,
                extra?: Json): Promise<Json> {
    const { log, applications } = this.deps;
    log.debug("Entering ScimClients.request(). " + method);
    // A provisioning write is the queue's, sent by its job and never inside
    // the operation that raised it (#1590); a read is a lookup.
    const open = method === 'GET' ? ''
      : writeScope.insideUnit('a SCIM ' + method);
    if (open) {
      log.debug("Leaving ScimClients.request(). Inside a unit.");
      return { ok: false, kind: 'network', status: 0, code: 'STS-STORE-0212',
               why: open };
    }
    let tls: Json;
    try {
      tls = this.tlsOptions(c);
    } catch (e) {
      log.debug("Caught in ScimClients.request(): " + ((e && e.message) || e));
      log.debug("Leaving ScimClients.request(). TLS material.");
      return { ok: false, kind: 'build', status: 0, code: 'STS-SCIMC-0004',
               why: 'the TLS material is unusable: ' +
                    ((e && e.message) || e) };
    }
    const target = c.baseUrl.replace(/\/+$/, '') + path;
    const headers: Json = Object.assign({ Accept: MEDIA_TYPE + ', ' +
                                                  'application/json' },
                                        extra || {});
    const text = body === null || body === undefined ? null
      : JSON.stringify(body);
    if (text !== null) {
      headers['Content-Type'] = MEDIA_TYPE + '; charset=utf-8';
    }
    for (let round = 0; round < 2; round++) {
      // THE REQUEST RATE: every request to the service provider — a
      // delivery, a lookup, discovery, a reconciliation's page — waits for
      // its slot rather than failing. The wait is inside exchange(), after
      // the host is vetted, so the slot is the moment the request leaves.
      const self = this;
      const pace = function (): Promise<void> {
        return self.throttle(c);
      };
      if (c.authMethod === 'basic') {
        const password = applications().scimClientCredentialOf(
          c.identifier, 'scimClientPassword');
        headers.Authorization = 'Basic ' + Buffer.from(
          String(c.username) + ':' + password).toString('base64');
      } else if (c.authMethod === 'oauth2') {
        const token = await this.tokenFor(c, tls, round > 0);
        if (!token.ok) {
          log.debug("Leaving ScimClients.request(). No token.");
          const a = token.answer || {};
          return { ok: false, kind: a.kind && a.kind !== 'status'
                     ? a.kind : 'status',
                   status: a.status || 0, code: 'STS-SCIMC-0010',
                   why: token.why };
        }
        headers.Authorization = 'Bearer ' + token.token;
      }
      const answer = await this.exchange(target, method, headers, text, tls,
                                         pace);
      if (answer.status === HttpStatus.UNAUTHORIZED && c
        .authMethod === 'oauth2' && round === 0) {
        log.debug("ScimClients.request(): 401 on a cached token; once more " +
                  "with a fresh one.");
        continue;
      }
      log.debug("Leaving ScimClients.request(). " + answer.status);
      return answer;
    }
    log.debug("Leaving ScimClients.request(). Unreachable.");
    return { ok: false, kind: 'build', status: 0, why: 'no attempt' };
  }

  // =========================================================================
  // DISCOVERY (RFC 7644 section 4; RFC 7643 sections 5, 6).
  // =========================================================================

  /**
   * What a client's service provider supports, read from its
   * /ServiceProviderConfig and /ResourceTypes and believed for ten minutes;
   * an unreadable one is assumed to support nothing optional.
   *
   * @param c - the client row
   * @param force - true to read it again now
   * @returns a promise of `{ patch, filter, maxResults, etag, endpoints,
   *   custom, ok, why }`, `custom` being what /Schemas defines of the
   *   custom-attribute extension where the User type lists it
   */
  async discovery(c: Json, force?: boolean): Promise<Json> {
    const { log, realms, now } = this.deps;
    log.debug("Entering ScimClients.discovery(). " + c.identifier);
    const key = realms.currentId() + '|' + c.identifier + '|' + c.baseUrl;
    const held = this.discovered.get(key);
    if (!force && held && now() - held.at < DISCOVERY_TTL_MS) {
      log.debug("Leaving ScimClients.discovery(). Cached.");
      return held;
    }
    const out: Json = { ok: false, at: now(), patch: false, filter: false,
                        maxResults: 0, etag: false, bulk: false,
                        endpoints: { User: '/Users', Group: '/Groups' },
                        requiredExtensions: {}, authenticationSchemes: [],
                        why: '',
                        // `{ offered, members, why }` (customMembers()).
                        custom: { offered: false, members: [], why: '' } };
    let offered = false;
    const spc = await this.request(c, 'GET', '/ServiceProviderConfig', null);
    if (spc.ok && spc.json && typeof spc.json === 'object') {
      const j = spc.json;
      out.ok = true;
      out.patch = !!(j.patch && j.patch.supported);
      out.filter = !!(j.filter && j.filter.supported);
      out.maxResults = Number(j.filter && j.filter.maxResults) || 0;
      out.etag = !!(j.etag && j.etag.supported);
      out.bulk = !!(j.bulk && j.bulk.supported);
      out.authenticationSchemes = (Array.isArray(j.authenticationSchemes)
        ? j.authenticationSchemes : []).map(function (one: Json) {
          return String((one && one.type) || '');
        });
    } else {
      out.why = '/ServiceProviderConfig: ' + (spc.why || 'not a SCIM ' +
                                              'document');
      out.answer = spc;
    }
    const types = await this.request(c, 'GET', '/ResourceTypes', null);
    if (types.ok && types.json) {
      const list = Array.isArray(types.json) ? types.json
        : (types.json.Resources || []);
      list.forEach(function (one: Json) {
        const name = String((one && (one.name || one.id)) || '');
        if ((name === 'User' || name === 'Group') && one.endpoint) {
          const endpoint = String(one.endpoint);
          out.endpoints[name] = endpoint.charAt(0) === '/' ? endpoint
            : '/' + endpoint;
          out.requiredExtensions[name] = (one.schemaExtensions || [])
            .filter(function (ext: Json) {
              return ext && ext.required;
            }).map(function (ext: Json) {
              return String(ext.schema);
            });
          if (name === 'User') {
            offered = (Array.isArray(one.schemaExtensions)
              ? one.schemaExtensions : []).some(function (ext: Json) {
                return !!ext && ext.schema === CUSTOM_SCHEMA;
              });
          }
        }
      });
    }
    // THE CUSTOM-ATTRIBUTE EXTENSION (#2732): its members are read from
    // /Schemas only where the User type lists it (RFC 7643 section 6), and
    // kept with the rest of this discovery.
    if (offered) {
      out.custom = await this.customMembers(c);
      if (out.custom.answer) {
        // A provider that did not ANSWER is not one without the members:
        // the delivery waits, as for any other discovery document.
        out.ok = false;
        out.why = out.custom.why;
        out.answer = out.custom.answer;
        delete out.custom.answer;
      }
    }
    if (!out.ok) {
      log.warn(errorCodes.tag('STS-SCIMC-0019') + 'scim client "' +
               c.identifier + '": ' + out.why + '. Assuming /Users and ' +
               '/Groups, and no PATCH, filter or ETag support.');
    }
    this.discovered.set(key, out);
    log.debug("Leaving ScimClients.discovery(). ok=" + out.ok);
    return out;
  }

  /**
   * The members a service provider defines for the custom-attribute
   * extension, read from `GET /Schemas/{urn}` and, where that is not
   * answered as the schema, from the `GET /Schemas` list (RFC 7644 section
   * 4 offers both). A member that is read-only there, or complex, is left
   * out: nothing this client sends could be written to it.
   *
   * @param c - the client row
   * @returns `{ offered: true, members: [{ name, type, multiValued }], why }`;
   *   no members and a `why` where the schema could not be read, and the
   *   `answer` where the provider did not answer at all (network, timeout,
   *   a status worth retrying)
   */
  private async customMembers(c: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering ScimClients.customMembers(). " + c.identifier);
    const out: Json = { offered: true, members: [], why: '' };
    let schema: Json = null;
    const one = await this.request(c, 'GET', '/Schemas/' +
                                   encodeURIComponent(CUSTOM_SCHEMA), null);
    if (one.ok && one.json && one.json.id === CUSTOM_SCHEMA) {
      schema = one.json;
    } else {
      const all = await this.request(c, 'GET', '/Schemas', null);
      const list = all.ok && all.json ? (Array.isArray(all.json) ? all.json
        : (all.json.Resources || [])) : [];
      schema = list.filter(function (doc: Json) {
        return !!doc && doc.id === CUSTOM_SCHEMA;
      })[0] || null;
      if (!schema) {
        out.why = '/Schemas: ' + (all.ok ? 'no schema ' + CUSTOM_SCHEMA
          : (all.why || one.why || 'not answered'));
        if (!all.ok && (['timeout', 'network'].indexOf(all.kind) >= 0 ||
                        Rules.retryable(all.status))) {
          out.answer = all;
        }
      }
    }
    if (schema) {
      (Array.isArray(schema.attributes) ? schema.attributes : [])
        .forEach(function (attr: Json) {
          const name = String((attr && attr.name) || '');
          const type = String((attr && attr.type) || 'string');
          if (!name || type === 'complex' ||
              attr.mutability === 'readOnly') {
            return;
          }
          out.members.push({ name: name, type: type,
                             multiValued: !!attr.multiValued });
        });
    } else {
      // Nothing is sent for the extension; the rest of the discovery
      // stands, so the delivery goes on without it.
      log.warn(errorCodes.tag('STS-SCIMC-0019') + 'scim client "' +
               c.identifier + '": ' + out.why + '. The realm\'s custom ' +
               'attributes are not sent.');
    }
    log.debug("Leaving ScimClients.customMembers(). " + out.members.length);
    return out;
  }

  // =========================================================================
  // THE RESOURCES THIS CLIENT SENDS.
  // =========================================================================

  /**
   * Which of the ambient realm's custom attributes go to a client's service
   * provider (#2732): each one whose name (any case, RFC 7643 section 2.1)
   * the provider's /Schemas defines for the custom-attribute extension, and
   * that is not multi-valued here where it is single-valued there — a value
   * is never dropped to fit. Everything else is named in `notDefined`, which
   * the client's page shows, so an operator sees why it does not arrive.
   *
   * @param disc - the discovery, or nothing
   * @returns `{ offered, members: [{ local, remote }], notDefined, why }`
   */
  customPlan(disc: Json): Json {
    const { log } = this.deps;
    log.debug("Entering ScimClients.customPlan().");
    const custom = (disc && disc.custom) || { offered: false, members: [] };
    let defs: Json[] = [];
    try {
      defs = this.deps.customAttributes
        ? this.deps.customAttributes().definitions() || [] : [];
    } catch (e) {
      // A register that cannot be read sends nothing custom, as a realm
      // that defines nothing does; the rest of the User still goes.
      log.debug("Caught in ScimClients.customPlan(): " +
                ((e && e.message) || e));
      defs = [];
    }
    const remote: Record<string, Json> = {};
    (custom.offered ? custom.members || [] : []).forEach(function (m: Json) {
      remote[String(m.name).toLowerCase()] = m;
    });
    const out: Json = { offered: !!custom.offered, members: [],
                        notDefined: [], why: String(custom.why || '') };
    defs.forEach(function (local: Json) {
      const there = remote[String(local.name).toLowerCase()];
      if (!there || (local.multi && !there.multiValued)) {
        out.notDefined.push(String(local.name));
        return;
      }
      out.members.push({ local: local, remote: there });
    });
    log.debug("Leaving ScimClients.customPlan(). " + out.members.length +
              " sent, " + out.notDefined.length + " not.");
    return out;
  }

  /**
   * One custom-attribute value, in the form this realm's /scim/v2 answers it
   * (#699: an integer and a boolean as JSON's, a date `YYYY-MM-DD`, the rest
   * strings), put in the type the service provider declares for the member
   * (RFC 7643 section 2.3), or undefined where it cannot be without changing
   * it.
   *
   * @param type - the provider's declared type
   * @param value - the value as `toScim()` drew it
   * @returns the value to send, or undefined
   */
  static customValue(type: string, value: Json): Json {
    helpers.log.debug("Entering ScimClients.customValue(). " + type);
    if (value === undefined || value === null) {
      helpers.log.debug("Leaving ScimClients.customValue(). No value.");
      return undefined;
    }
    const text = String(value).trim();
    let out: Json;
    switch (type) {
      case 'integer': {
        const number = typeof value === 'number' ? value
          : (/^-?\d+$/.test(text) ? Number(text) : NaN);
        out = Number.isSafeInteger(number) ? number : undefined;
        break;
      }
      case 'decimal': {
        const number = typeof value === 'number' ? value
          : (text === '' ? NaN : Number(text));
        out = Number.isFinite(number) ? number : undefined;
        break;
      }
      case 'boolean': {
        if (typeof value === 'boolean') {
          out = value;
        } else if (/^(true|false)$/i.test(text)) {
          out = text.toLowerCase() === 'true';
        } else {
          out = undefined;
        }
        break;
      }
      case 'dateTime': {
        // A date has no time: midnight UTC is the one instant that names
        // the same day everywhere it is read back as a date.
        if (/^\d{4}-\d{2}-\d{2}$/.test(text)) {
          out = text + 'T00:00:00Z';
        } else {
          out = /^\d{4}-\d{2}-\d{2}T/.test(text) ? text : undefined;
        }
        break;
      }
      default:
        out = text === '' ? undefined : text;
    }
    helpers.log.debug("Leaving ScimClients.customValue(). " +
                      (out === undefined ? 'Not sendable.' : 'Converted.'));
    return out;
  }

  /**
   * The custom-attribute extension of a User this client sends, from the
   * entry's values, or null where it carries none (#2732).
   *
   * @param entry - the person's entry object
   * @param disc - the discovery
   * @returns the extension's object, or null
   */
  private customOf(entry: Json, disc: Json): Json | null {
    const { log } = this.deps;
    log.debug("Entering ScimClients.customOf().");
    const plan = this.customPlan(disc);
    if (!plan.members.length) {
      log.debug("Leaving ScimClients.customOf(). Nothing to send.");
      return null;
    }
    const held = this.deps.customAttributes().toScim(
      (entry && entry.attributes) || {}) || {};
    const out: Json = {};
    plan.members.forEach(function (one: Json) {
      const list = (held[one.local.name] === undefined ? []
        : [].concat(held[one.local.name]))
        .map(function (value: Json) {
          return ScimClients.customValue(String(one.remote.type), value);
        })
        .filter(function (value: Json) {
          return value !== undefined;
        });
      if (!list.length) {
        return;
      }
      out[one.remote.name] = one.remote.multiValued ? list : list[0];
    });
    const count = Object.keys(out).length;
    log.debug("Leaving ScimClients.customOf(). " + count);
    return count ? out : null;
  }

  /**
   * A person's entry as the User resource this client sends: the SCIM
   * server's own mapping, with nothing a client may not send (`id`, `meta`,
   * `groups`), the enterprise extension, the realm's custom attributes where
   * the service provider defines them (#2732) and no other extension,
   * `externalId` the entry's UUID, and the manager as the service provider's
   * id where that person is there.
   *
   * @param c - the client row
   * @param entry - the person's entry object
   * @param disc - the discovery, which says what of the custom-attribute
   *   extension the service provider defines; without it none is sent
   * @returns the resource
   */
  outboundUser(c: Json, entry: Json, disc?: Json): Json {
    const { log, scimMap, directory, realms } = this.deps;
    log.debug("Entering ScimClients.outboundUser().");
    const map = scimMap();
    const dir = directory();
    let resource = map.toScimUser(entry, {
      groups: [], rdnName: dir.usernameOfEntry(entry) });
    resource = map.prune(resource);
    delete resource.id;
    delete resource.meta;
    delete resource.groups;
    delete resource.password;
    const out: Json = {};
    const enterprise: Json = {};
    Object.keys(resource).forEach(function (name) {
      const value = resource[name];
      if (name === 'schemas') {
        return;
      }
      if (name.indexOf('urn:') !== 0) {
        out[name] = value;
        return;
      }
      if (name === ENTERPRISE_SCHEMA) {
        Object.assign(enterprise, value || {});
        return;
      }
      if (name.indexOf(ENTERPRISE_SCHEMA + ':') === 0) {
        enterprise[name.slice(ENTERPRISE_SCHEMA.length + 1)] = value;
      }
      // Any other extension — this service's own User extension — is not
      // the service provider's to read. The custom attributes are added
      // below, from the entry, in the provider's own terms.
    });
    if (enterprise.manager && enterprise.manager.value) {
      const managerUuid = String(dir.resourceIdOfDn(enterprise.manager.value)
                                 || '').toLowerCase();
      const link = this.links.realmMap(realms.currentId()).get(
        this.rowId(c.identifier, 'User', managerUuid));
      if (link && link.remoteId) {
        enterprise.manager = { value: link.remoteId };
      } else {
        delete enterprise.manager;
      }
    }
    out.schemas = [USER_SCHEMA];
    if (Object.keys(enterprise).length) {
      out.schemas.push(ENTERPRISE_SCHEMA);
      out[ENTERPRISE_SCHEMA] = enterprise;
    }
    const custom = this.customOf(entry, disc);
    if (custom) {
      out.schemas.push(CUSTOM_SCHEMA);
      out[CUSTOM_SCHEMA] = custom;
    }
    out.externalId = this.uuidOf(entry);
    log.debug("Leaving ScimClients.outboundUser().");
    return out;
  }

  // =========================================================================
  // WHAT A RESOURCE MUST CARRY, AND WHAT A REPLACE CLEARS.
  // =========================================================================

  /**
   * Why a resource may not be sent to a client's service provider, as a
   * failure the queue dead-letters, or null when it may: an attribute RFC
   * 7643 requires is missing (STS-SCIMC-0030), or /ResourceTypes marks an
   * extension `required` that this client has no values for
   * (STS-SCIMC-0029). The enterprise extension is ADDED, empty where the
   * entry has none of it: RFC 7643 section 4.3 makes none of its attributes
   * required, so an empty one is a valid one.
   *
   * @param disc - the discovery
   * @param type - `User` or `Group`
   * @param body - the resource; the enterprise extension is added to it
   * @returns null, or `{ ok: false, code, why }`
   */
  unsendable(disc: Json, type: string, body: Json): Json | null {
    const { log } = this.deps;
    log.debug("Entering ScimClients.unsendable(). " + type);
    const missing = Rules.missingRequired(type, body);
    if (missing.length) {
      log.debug("Leaving ScimClients.unsendable(). Missing an attribute.");
      return { ok: false, code: 'STS-SCIMC-0030',
               why: 'the ' + type + ' has no ' + missing.join(' or ') +
                    ', which RFC 7643 requires; nothing was sent' };
    }
    const required: string[] = (disc.requiredExtensions &&
                                disc.requiredExtensions[type]) || [];
    const unknown: string[] = [];
    required.forEach(function (schema: string) {
      if (body.schemas.indexOf(schema) >= 0) {
        return;
      }
      if (type === 'User' && schema === ENTERPRISE_SCHEMA) {
        body.schemas.push(ENTERPRISE_SCHEMA);
        body[ENTERPRISE_SCHEMA] = body[ENTERPRISE_SCHEMA] || {};
        return;
      }
      // The custom attributes, where the provider's /Schemas was read:
      // added empty if the person holds none, and whether that satisfies
      // what the provider requires of its members is the provider's to say
      // (#2732).
      if (type === 'User' && schema === CUSTOM_SCHEMA && disc.custom &&
          disc.custom.offered && !disc.custom.why) {
        body.schemas.push(CUSTOM_SCHEMA);
        body[CUSTOM_SCHEMA] = body[CUSTOM_SCHEMA] || {};
        return;
      }
      unknown.push(schema);
    });
    if (unknown.length) {
      log.debug("Leaving ScimClients.unsendable(). A required extension.");
      return { ok: false, code: 'STS-SCIMC-0029',
               why: 'the service provider\'s ' + type + ' resource type ' +
                    'requires the extension ' + unknown.join(', ') +
                    ', which this client has no values for; nothing was ' +
                    'sent' };
    }
    log.debug("Leaving ScimClients.unsendable(). Sendable.");
    return null;
  }

  /**
   * What a User this client sends OWNS there: each attribute it carries
   * with a value, top-level or of the enterprise or custom-attribute
   * extension (`<urn>:<name>`), and whether it is multi-valued (`many`) or not
   * (`one`). Kept on the link, so the next replace can clear what the
   * entry no longer has.
   *
   * @param body - the resource sent
   * @returns `{ name: 'one' | 'many' }`
   */
  static ownedOf(body: Json): Json {
    helpers.log.debug("Entering ScimClients.ownedOf().");
    const out: Json = {};
    const note = function (key: string, value: Json): void {
      if (value === null || value === undefined ||
          (Array.isArray(value) && !value.length)) {
        return;
      }
      out[key] = Array.isArray(value) ? 'many' : 'one';
    };
    Object.keys(body || {}).forEach(function (name) {
      if (name === 'schemas' || name === 'externalId') {
        return;
      }
      if (USER_EXTENSIONS.indexOf(name) >= 0) {
        Object.keys(body[name] || {}).forEach(function (sub) {
          note(name + ':' + sub, body[name][sub]);
        });
        return;
      }
      note(name, body[name]);
    });
    helpers.log.debug("Leaving ScimClients.ownedOf().");
    return out;
  }

  /**
   * A replace's body with every attribute this client sent before and the
   * entry no longer has set to `null` — `[]` for a multi-valued one — so
   * the service provider CLEARS it (RFC 7644 section 3.5.1: null and an
   * empty array are how a PUT says "no value") rather than keeping a value
   * this realm withdrew, which section 3.5.1 leaves it free to do for an
   * attribute a PUT merely leaves out.
   *
   * A custom attribute is cleared only while the service provider still
   * defines it (`clearable`): one it does not define now would be refused
   * (#2732). It stays this client's, and is cleared by the first replace
   * after the service provider defines it again (`ownedAfter()`, #2767).
   *
   * @param body - the resource to send
   * @param owned - the link's `owned`, or nothing
   * @param clearable - whether an extension member (`<urn>:<name>`) may be
   *   sent cleared; every one may, without it
   * @returns a copy of the body with the clears added
   */
  static withClears(body: Json, owned: Json,
                    clearable?: (key: string) => boolean): Json {
    helpers.log.debug("Entering ScimClients.withClears().");
    const out: Json = Object.assign({}, body,
                                    { schemas: body.schemas.slice() });
    Object.keys(owned || {}).forEach(function (key) {
      const empty = owned[key] === 'many' ? [] : null;
      const urn = USER_EXTENSIONS.filter(function (one) {
        return key.indexOf(one + ':') === 0;
      })[0];
      if (urn) {
        if (clearable && !clearable(key)) {
          return;
        }
        const sub = key.slice(urn.length + 1);
        const ext = Object.assign({}, out[urn] || {});
        if (!(sub in ext)) {
          ext[sub] = empty;
          out[urn] = ext;
          if (out.schemas.indexOf(urn) < 0) {
            out.schemas.push(urn);
          }
        }
        return;
      }
      if (!(key in out)) {
        out[key] = empty;
      }
    });
    helpers.log.debug("Leaving ScimClients.withClears().");
    return out;
  }

  // What a replaced User's link records as this client's: what the body
  // sent, and the custom attributes sent BEFORE that this replace could not
  // clear, because the service provider does not define them now (#2767).
  // Forgotten, one whose /Schemas was away for a while would keep, for
  // good, a value the entry lost in the meantime: no later replace would
  // know it was this client's to clear.
  private ownedAfter(body: Json, before: Json, disc: Json): Json {
    const { log } = this.deps;
    log.debug("Entering ScimClients.ownedAfter().");
    const out = ScimClients.ownedOf(body);
    const may = this.clearable(disc);
    Object.keys(before || {}).forEach(function (key) {
      if (!(key in out) && !may(key)) {
        out[key] = before[key];
      }
    });
    log.debug("Leaving ScimClients.ownedAfter().");
    return out;
  }

  // Which extension members a replace may send cleared, for withClears():
  // the enterprise ones always, a custom attribute only while the service
  // provider's /Schemas still defines it (#2732).
  private clearable(disc: Json): (key: string) => boolean {
    const { log } = this.deps;
    log.debug("Entering ScimClients.clearable().");
    const custom = (disc && disc.custom) || {};
    const defined: Record<string, boolean> = {};
    (custom.offered ? custom.members || [] : []).forEach(function (m: Json) {
      defined[String(m.name).toLowerCase()] = true;
    });
    log.debug("Leaving ScimClients.clearable().");
    return function (key: string): boolean {
      if (key.indexOf(CUSTOM_SCHEMA + ':') !== 0) {
        return true;
      }
      return !!defined[key.slice(CUSTOM_SCHEMA.length + 1).toLowerCase()];
    };
  }

  // =========================================================================
  // ONE DELIVERY.
  // =========================================================================

  // A judged failure for the queue, the pause noted.
  private failure(row: Json, answer: Json, code: string, why: string): Json {
    const { log, now } = this.deps;
    log.debug("Entering ScimClients.failure(). " + code);
    const status = Number(answer && answer.status) || 0;
    const network = answer && ['timeout', 'network'].indexOf(answer.kind) >= 0;
    // ANOTHER CELL NOT ANSWERING (#553 section 3) is worth another attempt
    // and says nothing about the service provider, so it pauses nobody.
    const cell = !!answer && answer.kind === 'cell';
    // SO IS A ROSTER THIS SERVICE COULD NOT READ (#2767), for both reasons.
    const local = !!answer && answer.kind === 'local';
    const retry = network || cell || local || Rules.retryable(status);
    const struggling = network || status === HttpStatus.TOO_MANY_REQUESTS ||
      status >= HttpStatus.INTERNAL_SERVER_ERROR;
    let retryAfterMs = 0;
    const header = answer && answer.headers && answer.headers['retry-after'];
    if (header) {
      const seconds = Number(header);
      retryAfterMs = Number.isFinite(seconds) ? seconds * 1000
        : Math.max(0, Date.parse(String(header)) - now());
    }
    retryAfterMs = Math.min(retryAfterMs, 86400000);
    this.notePause(row, struggling, false, retryAfterMs);
    log.debug("Leaving ScimClients.failure(). retry=" + retry);
    return { ok: false, status: status, kind: answer ? answer.kind : 'build',
             why: why,
             judgement: { ok: false, retry: retry, code: code, why: why,
                          patch: { retryAfterMs: retryAfterMs } } };
  }

  // The code a failed answer is filed under.
  private codeFor(answer: Json): string {
    const { log } = this.deps;
    log.debug("Entering ScimClients.codeFor().");
    let code = 'STS-SCIMC-0008';
    if (answer.code) {
      code = answer.code;
    } else if (answer.kind === 'timeout') {
      code = 'STS-SCIMC-0005';
    } else if (answer.kind === 'network') {
      code = 'STS-SCIMC-0006';
    } else if (answer.kind === 'url') {
      code = 'STS-SCIMC-0002';
    } else if (answer.kind === 'build') {
      code = 'STS-SCIMC-0004';
    } else if (answer.status === HttpStatus.UNAUTHORIZED || answer
      .status === HttpStatus.FORBIDDEN) {
      code = 'STS-SCIMC-0009';
    } else if (answer.status >= HttpStatus.BAD_REQUEST && answer
      .status < HttpStatus.INTERNAL_SERVER_ERROR &&
               !Rules.retryable(answer.status)) {
      code = 'STS-SCIMC-0007';
    }
    log.debug("Leaving ScimClients.codeFor(). " + code);
    return code;
  }

  /**
   * Sends one row: reads the resource as it is now and makes the service
   * provider hold it, or not hold it. Resolves the queue's result; never
   * rejects.
   *
   * @param row - the delivery row
   * @returns a promise of `{ ok, status, kind, why, judgement }`
   */
  async sendRow(row: Json): Promise<Json> {
    const { log, realms } = this.deps;
    log.debug("Entering ScimClients.sendRow(). " + row.id);
    const realm = realms.get(row.realm);
    if (!realm) {
      log.debug("Leaving ScimClients.sendRow(). No realm.");
      return { ok: false, status: 0, kind: 'build', why: 'no such realm',
               judgement: { ok: false, retry: false, code: 'STS-SCIMC-0001',
                            why: 'the realm is gone' } };
    }
    return realms.run(realm, async () => {
      let answer: Json;
      try {
        answer = await this.sendInRealm(row);
      } catch (e) {
        log.debug("Caught in ScimClients.sendRow(): " +
                  ((e && e.message) || e));
        answer = this.failure(row, { kind: 'build', status: 0 },
                              'STS-SCIMC-0004', String((e && e.message) || e));
      }
      log.debug("Leaving ScimClients.sendRow(). ok=" + answer.ok);
      return answer;
    });
  }

  private async sendInRealm(row: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering ScimClients.sendInRealm().");
    const c = this.get(row.clientId);
    if (!c || !c.enabled) {
      log.debug("Leaving ScimClients.sendInRealm(). No client.");
      return { ok: false, status: 0, kind: 'build',
               why: 'the client is gone or disabled',
               judgement: { ok: false, retry: false, code: 'STS-SCIMC-0001',
                            why: 'SCIM client "' + row.clientId + '" is ' +
                                 (c ? 'disabled' : 'gone') } };
    }
    if (c.problems.length) {
      log.debug("Leaving ScimClients.sendInRealm(). Not usable.");
      return { ok: false, status: 0, kind: 'url', why: c.problems[0],
               judgement: { ok: false, retry: false,
                            code: 'STS-SCIMC-0002', why: c.problems[0] } };
    }
    // NOTHING TO SEND, decided before the service provider is asked anything
    // (#553): a cell that no longer pushes to the client, a person handed
    // over to another cell, a person the issuance policy keeps out who was
    // never pushed. Each is done, not failed.
    const idle = await this.nothingToSend(c, row);
    if (idle) {
      // A person handed over to another cell is not THIS cell's to list as
      // kept out any more (#2767); one who still is stays listed.
      if (!this.keptOutOf(c, row.type, row.uuid)) {
        this.noteKeptOut(c, row, null);
      }
      log.debug("Leaving ScimClients.sendInRealm(). Nothing to send.");
      return { ok: true, status: HttpStatus.OK, kind: '', judgement: { ok:
        true } };
    }
    // KEPT OUT (#2733), decided — and recorded — before the service
    // provider is asked anything: never pushed, so nothing to do; pushed
    // before, so on to syncUser() or syncGroup(), which deprovision it. A
    // role group goes the same way out of scope as kept out (#2767): with no
    // link it is left alone, never looked for.
    const kept = this.keptOutOf(c, row.type, row.uuid);
    const role = row.type === 'Group' ? this.roleOfGroupRow(c, row) : '';
    if (role === NOT_KNOWN || (kept && kept.reason === NOT_KNOWN)) {
      const unknown = this.notKnown(row.type);
      log.debug("Leaving ScimClients.sendInRealm(). Not known.");
      return this.failure(row, unknown.answer, unknown.code, unknown.why);
    }
    this.noteKeptOut(c, row, kept);
    const held = kept || role ? this.linkOf(c, row.type, row.uuid) : null;
    if ((kept || role) && (!held || !held.remoteId)) {
      if (held) {
        // A cell's link with no id: the one groupByMerge() keeps.
        this.writeLink(c, row.type, row.uuid, null);
      }
      log.debug("Leaving ScimClients.sendInRealm(). Kept out.");
      return { ok: true, status: HttpStatus.OK, kind: '', judgement: { ok:
        true } };
    }
    const disc = await this.discovery(c);
    if (!disc.ok && disc.answer &&
        (['timeout', 'network'].indexOf(disc.answer.kind) >= 0 ||
         Rules.retryable(disc.answer.status))) {
      // The service provider is not answering at all: its discovery is not
      // to be believed, and the delivery waits like any other failure.
      this.discovered.delete(this.deps.realms.currentId() + '|' +
                             c.identifier + '|' + c.baseUrl);
      log.debug("Leaving ScimClients.sendInRealm(). Unreachable.");
      return this.failure(row, disc.answer, this.codeFor(disc.answer),
                          disc.why);
    }
    const outcome = row.type === 'Group'
      ? await this.syncGroup(c, disc, row)
      : await this.syncUser(c, disc, row);
    if (outcome.ok) {
      this.notePause(row, false, true, 0);
      log.debug("Leaving ScimClients.sendInRealm(). Delivered.");
      return { ok: true, status: outcome.status || HttpStatus.OK, kind: '',
               judgement: { ok: true } };
    }
    log.debug("Leaving ScimClients.sendInRealm(). Failed.");
    return this.failure(row, outcome.answer || {},
                        outcome.code || this.codeFor(outcome.answer || {}),
                        outcome.why || (outcome.answer || {}).why ||
                        'it failed');
  }

  // A resource's link, its key and its store.
  private linkOf(c: Json, type: string, uuid: string): Json {
    const { log, realms } = this.deps;
    log.debug("Entering ScimClients.linkOf().");
    const held = this.links.realmMap(realms.currentId())
      .get(this.rowId(c.identifier, type, uuid));
    log.debug("Leaving ScimClients.linkOf().");
    return held ? Object.assign({}, held) : null;
  }

  private writeLink(c: Json, type: string, uuid: string, link: Json | null):
      void {
    const { log, realms, now } = this.deps;
    log.debug("Entering ScimClients.writeLink().");
    const store = this.links.realmMap(realms.currentId());
    const key = this.rowId(c.identifier, type, uuid);
    if (link) {
      store.set(key, Object.assign({}, link, { at: now() }));
    } else {
      store.delete(key);
    }
    log.debug("Leaving ScimClients.writeLink().");
  }

  // The resources a list answer carries (RFC 7644 section 3.4.2: no
  // `Resources` when there are none).
  private static resourcesOf(json: Json): Json[] {
    helpers.log.debug("Entering ScimClients.resourcesOf().");
    const list = json && Array.isArray(json.Resources) ? json.Resources : [];
    helpers.log.debug("Leaving ScimClients.resourcesOf(). " + list.length);
    return list;
  }

  /**
   * Finds the service provider's resource by an attribute's value, where it
   * supports filtering. Answers `{ ok, id, etag }` (`id` '' when there is
   * none), or a failure; more than one match is a failure for an operator.
   *
   * @param c - the client row
   * @param disc - the discovery
   * @param type - `User` or `Group`
   * @param attribute - `externalId`, `userName` or `displayName`
   * @param value - the value
   * @returns a promise of the answer
   */
  async findBy(c: Json, disc: Json, type: string, attribute: string,
               value: string): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering ScimClients.findBy(). " + type + " " + attribute);
    if (!disc.filter || !value) {
      log.debug("Leaving ScimClients.findBy(). No filtering.");
      return { ok: true, id: '' };
    }
    const query = '?filter=' +
      encodeURIComponent(Rules.eqFilter(attribute, value)) +
      '&attributes=' + encodeURIComponent('id,externalId,meta');
    let answer = await this.request(c, 'GET', disc.endpoints[type] + query,
                                    null);
    if (ScimClients.isTooMany(answer)) {
      // NARROWED (RFC 7644 section 3.4.2: tooMany is "more results than the
      // server is willing to calculate or process"): the filter is already
      // one equality, so what is left to narrow is the page. Two are all
      // this question needs — none, one, or more than one.
      log.debug("ScimClients.findBy(): tooMany; asking for two.");
      answer = await this.request(c, 'GET', disc.endpoints[type] + query +
                                  '&startIndex=1&count=2', null);
      if (ScimClients.isTooMany(answer)) {
        log.debug("Leaving ScimClients.findBy(). tooMany, narrowed.");
        return { ok: false, answer: answer, code: 'STS-SCIMC-0028',
                 why: 'the service provider answered tooMany to an ' +
                      'equality filter on ' + attribute + ', even for a ' +
                      'page of two' };
      }
    }
    if (!answer.ok) {
      log.debug("Leaving ScimClients.findBy(). Failed.");
      return { ok: false, answer: answer };
    }
    const found = ScimClients.resourcesOf(answer.json);
    if (found.length > 1) {
      log.debug("Leaving ScimClients.findBy(). Ambiguous.");
      return { ok: false, answer: answer, code: 'STS-SCIMC-0026',
               why: 'the service provider holds ' + found.length + ' ' + type +
                    ' resources with this ' + attribute };
    }
    const one = found[0] || null;
    log.debug("Leaving ScimClients.findBy(). " + (one ? 'found' : 'none'));
    return { ok: true, id: one && one.id ? String(one.id) : '',
             etag: one && one.meta && one.meta.version
               ? String(one.meta.version) : '',
             externalId: one && one.externalId ? String(one.externalId) : '' };
  }

  // The ETag of an answer: the header, else meta.version (RFC 7644 section
  // 3.14), verbatim — `W/` included.
  private static etagOf(answer: Json): string {
    helpers.log.debug("Entering ScimClients.etagOf().");
    const header = answer && answer.headers && answer.headers.etag;
    const meta = answer && answer.json && answer.json.meta &&
                 answer.json.meta.version;
    helpers.log.debug("Leaving ScimClients.etagOf().");
    return String(header || meta || '');
  }

  // Whether an answer is RFC 7644 section 3.4.2's tooMany: a 400 whose Error
  // body says so.
  private static isTooMany(answer: Json): boolean {
    helpers.log.debug("Entering ScimClients.isTooMany().");
    const answer2 = !!answer && answer.status === HttpStatus.BAD_REQUEST &&
                    answer.scimType === 'tooMany';
    helpers.log.debug("Leaving ScimClients.isTooMany(). " + answer2);
    return answer2;
  }

  // Whether an answer says the version sent is stale: 412 (RFC 7644 section
  // 3.14), or a 400 `invalidVers` (section 3.12), which a service provider
  // answers to an If-Match it no longer holds.
  private static isStale(answer: Json): boolean {
    helpers.log.debug("Entering ScimClients.isStale().");
    const stale = !!answer && (answer
      .status === HttpStatus.PRECONDITION_FAILED ||
      (answer.status === HttpStatus.BAD_REQUEST && answer
        .scimType === 'invalidVers'));
    helpers.log.debug("Leaving ScimClients.isStale(). " + stale);
    return stale;
  }

  // A write to a known resource — PUT, PATCH or DELETE — with If-Match where
  // the service provider keeps ETags; a stale version (412, or 400
  // invalidVers) re-reads it and tries again, bounded. A re-read answered
  // 404 is returned as it is: the caller decides what a resource that is
  // gone means (a DELETE is done; a replace creates).
  private async writeKnown(c: Json, disc: Json, method: string,
                           path: string, body: Json, etag: string):
      Promise<Json> {
    const { log, config } = this.deps;
    log.debug("Entering ScimClients.writeKnown(). " + method);
    let version = etag;
    const rounds = Math.max(0, Number(config.value('scimClient.etagRetries')));
    for (let i = 0; i <= rounds; i++) {
      const extra: Json = {};
      if (disc.etag && version) {
        extra['If-Match'] = version;
      }
      const answer = await this.request(c, method, path, body, extra);
      // Only where ETags are kept: without them no If-Match was sent, and a
      // re-read would send the same request again.
      if (!ScimClients.isStale(answer) || !disc.etag) {
        log.debug("Leaving ScimClients.writeKnown(). " + answer.status);
        return answer;
      }
      const fresh = await this.request(c, 'GET', path, null);
      if (!fresh.ok) {
        log.debug("Leaving ScimClients.writeKnown(). The re-read failed.");
        return fresh;
      }
      version = ScimClients.etagOf(fresh);
    }
    log.debug("Leaving ScimClients.writeKnown(). Stale too often.");
    return { ok: false, status: HttpStatus.PRECONDITION_FAILED, kind: 'status',
             code: 'STS-SCIMC-0021',
             why: 'the ' + method + ' was refused as stale (HTTP 412 or ' +
                  'invalidVers) ' + (rounds + 1) + ' times' };
  }

  // Deactivates a user there: PATCH active false, or GET then PUT.
  private async deactivate(c: Json, disc: Json, path: string, etag: string):
      Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering ScimClients.deactivate().");
    if (disc.patch) {
      const answer = await this.writeKnown(c, disc, 'PATCH', path,
        { schemas: [PATCH_OP],
          Operations: [{ op: 'replace', path: 'active', value: false }] },
        etag);
      log.debug("Leaving ScimClients.deactivate(). PATCH " + answer.status);
      return answer;
    }
    const current = await this.request(c, 'GET', path, null);
    if (!current.ok) {
      log.debug("Leaving ScimClients.deactivate(). The read failed.");
      return current;
    }
    // A 200 that carries no User is NOT a deactivation (2026-12-22): handed
    // back as it was, it was an ok answer, and the person was recorded as
    // deactivated at a provider nobody had sent anything to.
    if (!current.json || typeof current.json !== 'object' ||
        !current.json.id) {
      log.debug("Leaving ScimClients.deactivate(). Nothing was read.");
      return { ok: false, status: current.status, kind: 'status',
               code: 'STS-SCIMC-0025',
               why: 'the read before the deactivation answered HTTP ' +
                    current.status + ' with no resource, so nothing was ' +
                    'changed there' };
    }
    const body = Object.assign({}, current.json, { active: false });
    delete body.id;
    delete body.meta;
    delete body.groups;
    const answer = await this.writeKnown(c, disc, 'PUT', path, body,
                                         ScimClients.etagOf(current));
    log.debug("Leaving ScimClients.deactivate(). PUT " + answer.status);
    return answer;
  }

  // The service provider's id of an entry: the link, else a search by
  // externalId. `{ ok, id, etag }` or a failure.
  private async remoteOf(c: Json, disc: Json, type: string, uuid: string):
      Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering ScimClients.remoteOf(). " + type);
    const link = this.linkOf(c, type, uuid);
    if (link && link.remoteId) {
      log.debug("Leaving ScimClients.remoteOf(). Linked.");
      return { ok: true, id: link.remoteId, etag: link.etag || '',
               link: link };
    }
    const found = await this.findBy(c, disc, type, 'externalId', uuid);
    log.debug("Leaving ScimClients.remoteOf(). Searched.");
    return found;
  }

  // Creates a resource; a 409 uniqueness adopts the one found by externalId,
  // then by `second` (userName or displayName). `{ ok, id, etag, created }`
  // or a failure.
  //
  // `adoptOnly` (#553 section 3, a group in a service deployed as cells):
  // the resource found by EXTERNALID alone is adopted and NOT replaced —
  // another cell made it, and a PUT of this cell's share would overwrite
  // that cell's members; the caller PATCHes this cell's members in.
  private async create(c: Json, disc: Json, type: string, body: Json,
                       second: [string, string],
                       adoptOnly?: boolean): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering ScimClients.create(). " + type);
    const answer = await this.request(c, 'POST', disc.endpoints[type], body);
    if (answer.ok) {
      const id = answer.json && answer.json.id;
      if (!id) {
        log.debug("Leaving ScimClients.create(). No id.");
        return { ok: false, answer: answer, code: 'STS-SCIMC-0025',
                 why: 'the create answered no resource id' };
      }
      log.debug("Leaving ScimClients.create(). Created.");
      return { ok: true, id: String(id), etag: ScimClients.etagOf(answer),
               created: true };
    }
    if (answer.status !== HttpStatus.CONFLICT || answer
      .scimType !== 'uniqueness') {
      // A 409 WITHOUT `uniqueness` is not "it is already there" (RFC 7644
      // section 3.12 gives 409 to uniqueness alone, but a service provider
      // may answer it to a conflict of its own): nothing is adopted on a
      // guess, and it is a dead letter carrying what it said.
      log.debug("Leaving ScimClients.create(). " + answer.status);
      return { ok: false, answer: answer };
    }
    // ADOPT, NOT RETRY (RFC 7644 section 3.3).
    let found = await this.findBy(c, disc, type, 'externalId',
                                  String(body.externalId || ''));
    if (found.ok && !found.id && second[1] && !adoptOnly) {
      found = await this.findBy(c, disc, type, second[0], second[1]);
      // NOT ANOTHER ENTRY'S (2026-11-16, #1612's rule: a person deleted and
      // made again under the same name inherits nothing). Found by userName
      // or displayName, a resource whose `externalId` names a DIFFERENT
      // entry is not this one's to adopt: it is, above all, the deleted
      // person's User that `deprovision: deactivate` left there, and
      // adopting it handed a namesake the deleted person's account at the
      // service provider. RFC 7643 section 3.1 makes `externalId` the
      // client's identifier, so a value that is not this entry's is never
      // overwritten either. Not adopted, not deleted (the operator chose to
      // keep it), and not retried: a dead letter carrying STS-SCIMC-0035, as
      // STS-SCIMC-0020's nothing-to-adopt is. A resource
      // with NO externalId is adopted as before — one somebody made there,
      // which no entry of this realm ever claimed.
      const theirs = String(found.externalId || '').toLowerCase();
      const ours = String(body.externalId || '').toLowerCase();
      if (found.ok && found.id && theirs && theirs !== ours) {
        log.debug("Leaving ScimClients.create(). Another entry's.");
        return { ok: false, answer: answer, code: 'STS-SCIMC-0035',
                 why: 'HTTP 409 uniqueness, and the ' + type + ' found by ' +
                      second[0] + ' carries the externalId of another ' +
                      'entry (a deleted one\'s, or another client\'s), so ' +
                      'it was not adopted' };
      }
    }
    if (!found.ok || !found.id) {
      log.debug("Leaving ScimClients.create(). Nothing to adopt.");
      return found.ok ? { ok: false, answer: answer, code: 'STS-SCIMC-0020',
                          why: 'HTTP 409 uniqueness, and nothing to adopt ' +
                               'was found by externalId or ' + second[0] }
                      : found;
    }
    if (adoptOnly) {
      log.debug("Leaving ScimClients.create(). Adopted, not replaced.");
      return { ok: true, id: found.id, etag: found.etag || '',
               adopted: true };
    }
    const path = disc.endpoints[type] + '/' + encodeURIComponent(found.id);
    const replaced = await this.writeKnown(c, disc, 'PUT', path, body,
                                           found.etag || '');
    if (!replaced.ok) {
      log.debug("Leaving ScimClients.create(). The adopt failed.");
      return { ok: false, answer: replaced };
    }
    log.debug("Leaving ScimClients.create(). Adopted.");
    return { ok: true, id: found.id, etag: ScimClients.etagOf(replaced),
             adopted: true };
  }

  // Whether a row needs nothing sent, in a service deployed as cells
  // (#553): the sentence saying why, or ''. Never in one cell.
  private async nothingToSend(c: Json, row: Json): Promise<string> {
    const { log, directory } = this.deps;
    log.debug("Entering ScimClients.nothingToSend().");
    if (!this.multi()) {
      log.debug("Leaving ScimClients.nothingToSend(). One cell.");
      return '';
    }
    if (!this.pushesHere(c)) {
      log.debug("Leaving ScimClients.nothingToSend(). Not pushed from here.");
      return 'this cell does not push to the client';
    }
    if (row.type !== 'User') {
      log.debug("Leaving ScimClients.nothingToSend(). A group.");
      return '';
    }
    const dir = directory();
    const stored = dir.entryByUuid(row.uuid);
    const projection = this.projectedHere(row.uuid);
    const resident = !!stored && dir.isPersonEntry(stored) && !projection;
    if (!resident) {
      // A MOVE IS A HANDOVER, NOT A DEPROVISION (#553 section 4): the routing
      // index says where they are now, and that cell pushes them — adopting
      // the resource by its externalId, the entryUUID a move keeps.
      const elsewhere = projection ? 'a projection here'
                                   : await this.homedElsewhere(row.uuid);
      if (elsewhere) {
        this.handOver(c, row.uuid);
        log.debug("Leaving ScimClients.nothingToSend(). Handed over.");
        return 'homed in another cell';
      }
      log.debug("Leaving ScimClients.nothingToSend(). Gone everywhere.");
      return '';
    }
    const link = this.linkOf(c, 'User', row.uuid);
    if ((!link || !link.remoteId) && this.transferRefusal(c, row.uuid)) {
      log.debug(errorCodes.tag('STS-SCIMC-0031') + 'scim client "' +
                c.identifier + '": a person is not pushed; the issuance ' +
                'policy keeps their data out of "' + (c.jurisdiction || '?') +
                '".');
      log.debug("Leaving ScimClients.nothingToSend(). Kept out.");
      return 'kept out by the issuance policy';
    }
    log.debug("Leaving ScimClients.nothingToSend(). Something to send.");
    return '';
  }

  // A person this cell held is homed in another cell now (#553 section 4):
  // this cell's link to them goes, and so does their id from this cell's
  // share of every group — so this cell never REMOVES them from a group
  // they are still in, which their new home cell keeps them in.
  private handOver(c: Json, uuid: string): void {
    const { log, realms } = this.deps;
    log.debug("Entering ScimClients.handOver().");
    const link = this.linkOf(c, 'User', uuid);
    const remoteId = link && link.remoteId ? String(link.remoteId) : '';
    this.writeLink(c, 'User', uuid, null);
    if (remoteId) {
      const prefix = c.identifier + '|Group|';
      const store = this.links.realmMap(realms.currentId());
      const changed: Array<[string, Json]> = [];
      store.forEach(function (one: Json, key: string) {
        if (key.indexOf(prefix) === 0 && one && Array.isArray(one.members) &&
            one.members.indexOf(remoteId) >= 0) {
          changed.push([key, Object.assign({}, one, {
            members: one.members.filter(function (id: string) {
              return id !== remoteId;
            }) })]);
        }
      });
      changed.forEach(function (pair) {
        store.set(pair[0], pair[1]);
      });
    }
    log.debug("Leaving ScimClients.handOver().");
  }

  // One person.
  private async syncUser(c: Json, disc: Json, row: Json): Promise<Json> {
    const { log, directory } = this.deps;
    log.debug("Entering ScimClients.syncUser(). " + row.uuid);
    const dir = directory();
    const stored = dir.entryByUuid(row.uuid);
    // A PROJECTION IS NOT A RESIDENT (#553 section 1); nothingToSend() has
    // already handed one over, so here it reads as gone.
    const entry = stored && dir.isPersonEntry(stored) &&
                  !this.projectedHere(row.uuid)
      ? dir.readPerson(stored.dn) : null;
    // THE TRANSFER DECISION (#553 section 2): a refusal is OUT OF SCOPE —
    // not pushed, and deprovisioned through its link if it was.
    const keptOut = entry ? this.transferRefusal(c, row.uuid) : '';
    // AN ADMINISTRATOR IS KEPT OUT TOO (#2733): out of scope, and so
    // deprovisioned below if they were pushed before they became one.
    const inScope = !!entry && !keptOut && this.inScope(c, entry);
    const administers = inScope ? this.administratorOf(entry) : null;
    if (administers && administers.reason === NOT_KNOWN) {
      // Asked again here: discovery was awaited since sendInRealm() asked.
      log.debug("Leaving ScimClients.syncUser(). Not known.");
      return this.notKnown('User');
    }
    const wanted = inScope && !administers;
    if (!wanted) {
      if (keptOut) {
        const held = this.linkOf(c, 'User', row.uuid);
        if (!held || !held.remoteId) {
          log.debug("Leaving ScimClients.syncUser(). Kept out; never sent.");
          return { ok: true };
        }
      }
      const remote = await this.remoteOf(c, disc, 'User', row.uuid);
      if (!remote.ok) {
        log.debug("Leaving ScimClients.syncUser(). The lookup failed.");
        return remote;
      }
      if (!remote.id) {
        this.writeLink(c, 'User', row.uuid, null);
        log.debug("Leaving ScimClients.syncUser(). Nothing there.");
        return { ok: true };
      }
      const path = disc.endpoints.User + '/' + encodeURIComponent(remote.id);
      if (c.deprovision === 'delete') {
        // Through writeKnown(): If-Match, and a stale version re-read.
        const gone = await this.writeKnown(c, disc, 'DELETE', path, null,
                                           remote.etag || '');
        if (!gone.ok && gone.status !== HttpStatus.NOT_FOUND) {
          log.debug("Leaving ScimClients.syncUser(). The delete failed.");
          return { ok: false, answer: gone };
        }
        this.writeLink(c, 'User', row.uuid, null);
        log.debug("Leaving ScimClients.syncUser(). Deleted.");
        return { ok: true, status: gone.status };
      }
      const off = await this.deactivate(c, disc, path, remote.etag || '');
      if (!off.ok && off.status !== HttpStatus.NOT_FOUND) {
        log.debug("Leaving ScimClients.syncUser(). The deactivate failed.");
        return { ok: false, answer: off };
      }
      this.writeLink(c, 'User', row.uuid, off.status === HttpStatus.NOT_FOUND ?
                     null :
        Object.assign({}, remote.link || {}, { remoteId: remote.id,
          etag: ScimClients.etagOf(off), inactive: true,
          dn: entry ? entry.dn : '', name: row.name || '' }));
      log.debug("Leaving ScimClients.syncUser(). Deactivated.");
      return { ok: true, status: off.status };
    }
    const body = this.outboundUser(c, entry, disc);
    const refused = this.unsendable(disc, 'User', body);
    if (refused) {
      log.debug("Leaving ScimClients.syncUser(). Not sendable.");
      return refused;
    }
    const remote = await this.remoteOf(c, disc, 'User', row.uuid);
    if (!remote.ok) {
      log.debug("Leaving ScimClients.syncUser(). The lookup failed.");
      return remote;
    }
    let result: Json = null;
    let owned = ScimClients.ownedOf(body);
    if (remote.id) {
      const path = disc.endpoints.User + '/' + encodeURIComponent(remote.id);
      // What was sent before and is gone now is cleared, not left behind.
      const replaced = await this.writeKnown(c, disc, 'PUT', path,
        ScimClients.withClears(body, remote.link && remote.link.owned,
                               this.clearable(disc)),
        remote.etag || '');
      if (replaced.ok) {
        result = { ok: true, id: remote.id,
                   etag: ScimClients.etagOf(replaced) };
        owned = this.ownedAfter(body, remote.link && remote.link.owned,
                                disc);
      } else if (replaced.status !== HttpStatus.NOT_FOUND) {
        log.debug("Leaving ScimClients.syncUser(). The replace failed.");
        return { ok: false, answer: replaced };
      }
    }
    if (!result) {
      result = await this.create(c, disc, 'User', body,
                                 ['userName', String(body.userName || '')]);
      if (!result.ok) {
        log.debug("Leaving ScimClients.syncUser(). The create failed.");
        return result;
      }
    }
    this.writeLink(c, 'User', row.uuid, { remoteId: result.id,
      etag: result.etag || '', inactive: body.active === false,
      dn: entry.dn, name: String(body.userName || ''),
      owned: owned });
    // A person deactivated there and active again is a member again: a group
    // leaves out a member whose link says inactive (syncGroup()).
    const reactivated = !!(remote.link && remote.link.inactive) &&
                        body.active !== false;
    // ADOPTED, IN A SERVICE DEPLOYED AS CELLS, IS A PERSON WHO MOVED HERE
    // (#553 section 4): their groups are this cell's to keep them in now.
    // Found by its externalId rather than linked here is the same arrival.
    const arrived = this.multi() &&
                    (!!result.adopted || (!!remote.id && !remote.link));
    if ((result.created || reactivated || arrived) &&
        c.groupMode !== 'none') {
      // NOW A MEMBER CAN BE NAMED (RFC 7643 section 4.2: a member's value
      // is the service provider's id): the person's groups go again.
      (dir.groupsOfUser(entry.dn).groups || []).forEach((group: Json) => {
        this.enqueueGroupByDn(c, String(group.dn));
      });
    }
    log.debug("Leaving ScimClients.syncUser(). Delivered.");
    return { ok: true };
  }

  // One group.
  private async syncGroup(c: Json, disc: Json, row: Json): Promise<Json> {
    const { log, directory } = this.deps;
    log.debug("Entering ScimClients.syncGroup(). " + row.uuid);
    const role = this.roleOfGroupRow(c, row);
    if (role === NOT_KNOWN) {
      log.debug("Leaving ScimClients.syncGroup(). Not known.");
      return this.notKnown('Group');
    }
    if (role) {
      const left = await this.leaveRoleGroup(c, disc, row);
      log.debug("Leaving ScimClients.syncGroup(). A role group.");
      return left;
    }
    if (this.multi()) {
      // A GROUP ACROSS CELLS (#553 section 3): each cell's share, and one
      // owner cell for its lifecycle.
      const across = await this.syncGroupCells(c, disc, row);
      log.debug("Leaving ScimClients.syncGroup(). Across cells.");
      return across;
    }
    const dir = directory();
    const stored = dir.entryByUuid(row.uuid);
    const group = stored ? dir.readGroupEntry(stored.dn) : null;
    const doubt: Json = { unknown: false };
    const wanted = !!group && this.groupInScope(c, group, doubt);
    if (doubt.unknown) {
      log.debug("Leaving ScimClients.syncGroup(). The scope is not known.");
      return this.notKnown('Group');
    }
    const remote = await this.remoteOf(c, disc, 'Group', row.uuid);
    if (!remote.ok) {
      log.debug("Leaving ScimClients.syncGroup(). The lookup failed.");
      return remote;
    }
    if (!wanted) {
      if (remote.id) {
        const path = disc.endpoints.Group + '/' +
          encodeURIComponent(remote.id);
        const gone = await this.writeKnown(c, disc, 'DELETE', path, null,
                                           remote.etag || '');
        if (!gone.ok && gone.status !== HttpStatus.NOT_FOUND) {
          log.debug("Leaving ScimClients.syncGroup(). The delete failed.");
          return { ok: false, answer: gone };
        }
      }
      this.writeLink(c, 'Group', row.uuid, null);
      log.debug("Leaving ScimClients.syncGroup(). Not pushed.");
      return { ok: true };
    }
    const displayName = this.groupNameOf(group) || group.dn;
    const memberIds: string[] = [];
    const people = this.membersInScope(c, group, doubt);
    if (doubt.unknown) {
      // A member nobody could judge would be PATCHed out on a guess.
      log.debug("Leaving ScimClients.syncGroup(). A member is not known.");
      return this.notKnown('Group');
    }
    people.forEach((person: Json) => {
      const uuid = this.uuidOf(person);
      const link = uuid ? this.linkOf(c, 'User', uuid) : null;
      if (link && link.remoteId && !link.inactive) {
        memberIds.push(String(link.remoteId));
      } else if (uuid) {
        // Not there yet: the person goes first, and this group again once
        // they are (syncUser()).
        this.enqueue(c, 'User', uuid, dir.usernameOfEntry(person));
      }
    });
    const body: Json = {
      schemas: [GROUP_SCHEMA], displayName: displayName,
      externalId: row.uuid,
      members: memberIds.map(function (id) {
        return { value: id, type: 'User' };
      })
    };
    const refused = this.unsendable(disc, 'Group', body);
    if (refused) {
      log.debug("Leaving ScimClients.syncGroup(). Not sendable.");
      return refused;
    }
    let result: Json = null;
    if (remote.id) {
      const path = disc.endpoints.Group + '/' + encodeURIComponent(remote.id);
      const updated = disc.patch
        ? await this.patchGroup(c, disc, path, body, remote.etag || '')
        : await this.writeKnown(c, disc, 'PUT', path, body,
                                remote.etag || '');
      if (updated.ok) {
        result = { ok: true, id: remote.id, etag: ScimClients.etagOf(updated) };
      } else if (updated.status !== HttpStatus.NOT_FOUND) {
        log.debug("Leaving ScimClients.syncGroup(). The update failed.");
        return { ok: false, answer: updated };
      }
    }
    if (!result) {
      result = await this.create(c, disc, 'Group', body,
                                 ['displayName', displayName]);
      if (!result.ok) {
        log.debug("Leaving ScimClients.syncGroup(). The create failed.");
        return result;
      }
    }
    this.writeLink(c, 'Group', row.uuid, { remoteId: result.id,
      etag: result.etag || '', dn: group.dn, name: displayName });
    log.debug("Leaving ScimClients.syncGroup(). Delivered.");
    return { ok: true };
  }

  // A role group leaves a client (#2767), in one cell or across cells: each
  // cell takes out the members IT linked, and drops its link. NEVER A
  // DELETE, and no question of the owner cell, which has nothing to decide:
  // the group may be the service provider's own, adopted by its displayName
  // by a release before #2733, with administrators of its own in it.
  //
  // A provider with no PATCH could only be sent a whole member list, which
  // is the overwrite this avoids, so it is sent nothing; and a 403 (it
  // protects the group), a 404 (it is gone) and a 405 or 501 (PATCH it
  // advertised and does not do) are its last word. Each drops the link.
  // Anything else keeps it and fails as any delivery does.
  //
  // AN ADMINISTRATOR'S OWN LINK MAY BE GONE BEFORE THE GROUP IS REACHED,
  // and nothing is owed then. `deprovision: deactivate` keeps the link, so
  // linkedUserIds() still names them; it goes only where the User itself is
  // gone there (DELETE, or a 404), and RFC 7643 section 3.1 never lets an id
  // be used again, so one left in a member list names nobody.
  private async leaveRoleGroup(c: Json, disc: Json, row: Json):
      Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering ScimClients.leaveRoleGroup(). " + row.uuid);
    const link = this.linkOf(c, 'Group', row.uuid);
    if (link && link.remoteId && disc.patch) {
      const path = disc.endpoints.Group + '/' +
        encodeURIComponent(link.remoteId);
      const out = await this.patchShare(c, disc, path, { share: [],
        before: Array.isArray(link.members) ? link.members : [] }, '',
        link.etag || '');
      const settled = out.ok || [HttpStatus.FORBIDDEN, HttpStatus.NOT_FOUND,
        HttpStatus.METHOD_NOT_ALLOWED, HttpStatus.NOT_IMPLEMENTED]
        .indexOf(out.status) >= 0;
      if (!settled) {
        log.debug("Leaving ScimClients.leaveRoleGroup(). Failed.");
        return { ok: false, answer: out };
      }
    }
    this.writeLink(c, 'Group', row.uuid, null);
    log.debug("Leaving ScimClients.leaveRoleGroup(). Left.");
    return { ok: true };
  }

  // A group's members and name by PATCH: the members it should have against
  // the members it has, added and removed by value (RFC 7644 section 3.5.2).
  private async patchGroup(c: Json, disc: Json, path: string, body: Json,
                           etag: string): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering ScimClients.patchGroup().");
    const current = await this.request(c, 'GET', path + '?attributes=' +
      encodeURIComponent('members,displayName'), null);
    if (!current.ok) {
      log.debug("Leaving ScimClients.patchGroup(). The read failed.");
      return current;
    }
    const have = ((current.json && current.json.members) || [])
      .map(function (one: Json) {
        return String((one && one.value) || '');
      });
    const want = body.members.map(function (one: Json) {
      return String(one.value);
    });
    const operations: Json[] = [];
    if (current.json && current.json.displayName !== body.displayName) {
      operations.push({ op: 'replace', path: 'displayName',
                        value: body.displayName });
    }
    const adding = want.filter(function (id: string) {
      return have.indexOf(id) < 0;
    });
    if (adding.length) {
      operations.push({ op: 'add', path: 'members',
                        value: adding.map(function (id: string) {
                          return { value: id };
                        }) });
    }
    have.filter(function (id: string) {
      return id && want.indexOf(id) < 0;
    }).forEach(function (id: string) {
      operations.push({ op: 'remove',
                        path: 'members[' + Rules.eqFilter('value', id) + ']' });
    });
    if (!operations.length) {
      log.debug("Leaving ScimClients.patchGroup(). Nothing to change.");
      return current;
    }
    const answer = await this.writeKnown(c, disc, 'PATCH', path,
      { schemas: [PATCH_OP], Operations: operations },
      ScimClients.etagOf(current) || etag);
    log.debug("Leaving ScimClients.patchGroup(). " + answer.status);
    return answer;
  }

  // =========================================================================
  // A GROUP ACROSS CELLS (#553 section 3). A group's DEFINITION is global and
  // its person membership is split: each cell holds its own residents' share
  // (`persistence/tiers.js`). So no cell ever sends a member list:
  //   * membership changes by PATCH only — a cell adds its own linked
  //     members and removes only ids it linked itself;
  //   * any cell may create the group, and a 409 adopts the one another cell
  //     made, by externalId (the entryUUID, the same in every cell), without
  //     replacing it;
  //   * ONE OWNER CELL (ownerCell()) renames it and deletes it, deleting only
  //     when every pushing cell answers `scim-client-group-share` with no
  //     member — a cell that cannot be reached means not deleted;
  //   * a service provider without PATCH is written by the owner alone: the
  //     shares gathered over the same operation (the provider's opaque ids,
  //     nothing else), merged and PUT — and nothing PUT while a cell cannot
  //     be reached, so a partial membership is never written.
  // =========================================================================

  // Whether a group is in a client's scope by its DEFINITION — the mode and
  // the selection, not who is in it (member-groups asks every cell's share).
  private groupDefined(c: Json, group: Json, doubt?: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering ScimClients.groupDefined(). " + c.groupMode);
    let answer = false;
    if (!group || c.groupMode === 'none' ||
        this.confersRole(group, doubt)) {
      // Never a role group (#2733): see groupInScope().
      answer = false;
    } else if (c.groupMode === 'selected') {
      answer = this.namesGroup(c.groups, { dn: group.dn,
        cn: this.groupNameOf(group) });
    } else {
      answer = true;
    }
    log.debug("Leaving ScimClients.groupDefined(). " + answer);
    return answer;
  }

  /**
   * This cell's SHARE of a group at a client (#553 section 3): the service
   * provider's ids of the group's members homed here who are pushed, linked
   * and active. Only the provider's opaque ids — never an attribute.
   *
   * @param c - the client row
   * @param group - the group's entry object, with this cell's members
   * @param queue - true to queue a member who is not there yet (their
   *   group is queued again once they are)
   * @param doubt - an object whose `unknown` is set when a member could not
   *   be judged, so the share is not one to act on (#2767)
   * @returns the ids, sorted
   */
  shareOf(c: Json, group: Json, queue: boolean, doubt?: Json): string[] {
    const { log, directory } = this.deps;
    log.debug("Entering ScimClients.shareOf().");
    const dir = directory();
    const out: string[] = [];
    this.membersInScope(c, group, doubt).forEach((person: Json) => {
      const uuid = this.uuidOf(person);
      const link = uuid ? this.linkOf(c, 'User', uuid) : null;
      if (link && link.remoteId && !link.inactive) {
        if (out.indexOf(String(link.remoteId)) < 0) {
          out.push(String(link.remoteId));
        }
      } else if (uuid && queue) {
        this.enqueue(c, 'User', uuid, dir.usernameOfEntry(person));
      }
    });
    log.debug("Leaving ScimClients.shareOf(). " + out.length);
    return out.sort();
  }

  // The provider ids of every person this cell linked for a client: the ids
  // this cell may REMOVE from a group, and no other.
  private linkedUserIds(c: Json): Record<string, boolean> {
    const { log, realms } = this.deps;
    log.debug("Entering ScimClients.linkedUserIds().");
    const prefix = c.identifier + '|User|';
    const out: Record<string, boolean> = {};
    this.links.realmMap(realms.currentId()).forEach(function (link: Json,
                                                             key: string) {
      if (key.indexOf(prefix) === 0 && link && link.remoteId) {
        out[String(link.remoteId)] = true;
      }
    });
    log.debug("Leaving ScimClients.linkedUserIds().");
    return out;
  }

  // A failure because whether a person administers the realm, or a group
  // confers a role, could not be read (#2767): nothing is sent, and the
  // delivery is retried, pausing nobody — the service provider did nothing.
  private notKnown(type: string): Json {
    const { log } = this.deps;
    log.debug("Entering ScimClients.notKnown().");
    const why = type === 'Group'
      ? 'whether the group confers one of this service\'s roles, or its ' +
        'members administer the realm, could not be read; nothing is sent'
      : 'whether the person administers the realm could not be read; ' +
        'nothing is sent';
    log.debug("Leaving ScimClients.notKnown().");
    return { ok: false, code: 'STS-SCIMC-0038', why: why,
             answer: { kind: 'local', status: 0, why: why } };
  }

  // A failure because another cell did not answer: retried, pausing nobody.
  private cellFailure(why: string): Json {
    const { log } = this.deps;
    log.debug("Entering ScimClients.cellFailure().");
    log.debug("Leaving ScimClients.cellFailure().");
    return { ok: false, code: 'STS-SCIMC-0032', why: why,
             answer: { kind: 'cell', status: 0, why: why } };
  }

  /**
   * Asks every OTHER cell that pushes to a client for its share of a group,
   * over `scim-client-group-share` (#553 section 3).
   *
   * @param c - the client row
   * @param uuid - the group's entryUUID
   * @returns a promise of `{ shares: { cell: ids }, unreachable: [cells] }`
   */
  async askShares(c: Json, uuid: string): Promise<Json> {
    const { log, realms, channel } = this.deps;
    log.debug("Entering ScimClients.askShares().");
    const here = this.here();
    const out: Json = { shares: {}, unreachable: [] };
    const others = this.pushingCells(c).filter(function (one) {
      return one && one !== here;
    });
    await Promise.all(others.map(function (cell: string) {
      return Promise.resolve().then(function () {
        return channel().call(cell, OP_GROUP_SHARE, {
          realm: realms.currentId(), client: c.identifier, uuid: uuid });
      }).then(function (answer: Json) {
        out.shares[cell] = (answer && Array.isArray(answer.members)
          ? answer.members : []).map(String);
      }, function (e: Json) {
        log.warn(errorCodes.tag('STS-SCIMC-0032') + 'scim client "' +
                 c.identifier + '": cell "' + cell + '" did not answer ' +
                 OP_GROUP_SHARE + ': ' + ((e && e.message) || e));
        out.unreachable.push(cell);
      });
    }));
    log.debug("Leaving ScimClients.askShares(). " +
              out.unreachable.length + " unreachable.");
    return out;
  }

  // Tells a group's owner cell to look at it again (its share here changed,
  // and the owner deletes or merges). True once it is told; the owner is
  // this cell, it is queued here.
  private async tellOwner(c: Json, uuid: string, name: string):
      Promise<boolean> {
    const { log, realms, channel } = this.deps;
    log.debug("Entering ScimClients.tellOwner().");
    const owner = this.ownerCell(c, uuid);
    if (!owner || owner === this.here()) {
      this.enqueue(c, 'Group', uuid, name);
      log.debug("Leaving ScimClients.tellOwner(). Here.");
      return true;
    }
    try {
      await channel().call(owner, OP_GROUP_SHARE, {
        realm: realms.currentId(), client: c.identifier, uuid: uuid,
        recheck: true });
    } catch (e) {
      log.warn(errorCodes.tag('STS-SCIMC-0032') + 'scim client "' +
               c.identifier + '": the owner cell "' + owner + '" of a ' +
               'group could not be told: ' + ((e && e.message) || e));
      log.debug("Leaving ScimClients.tellOwner(). Unreachable.");
      return false;
    }
    log.debug("Leaving ScimClients.tellOwner(). Told.");
    return true;
  }

  /**
   * Answers `scim-client-group-share` for another cell: this cell's share of
   * a group at a client — the provider's ids, nothing else — and, with
   * `recheck`, queues the group here when this cell owns it.
   *
   * @param body - `{ realm, client, uuid, recheck }`
   * @returns a promise of `{ members }`
   */
  async answerGroupShare(body: Json): Promise<Json> {
    const { log, realms, directory } = this.deps;
    log.debug("Entering ScimClients.answerGroupShare().");
    const given = body || {};
    const realm = realms.get(String(given.realm || ''));
    if (!realm) {
      log.debug("Leaving ScimClients.answerGroupShare(). No realm.");
      return { members: [] };
    }
    const answer = realms.run(realm, () => {
      const c = this.get(String(given.client || ''));
      const uuid = String(given.uuid || '').toLowerCase();
      if (!c || !UUID_SHAPED.test(uuid) || !this.pushesHere(c)) {
        return { members: [] };
      }
      const dir = directory();
      const stored = dir.entryByUuid(uuid);
      const group = stored ? dir.readGroupEntry(stored.dn) : null;
      const doubt: Json = { unknown: false };
      const members = group && this.groupDefined(c, group, doubt)
        ? this.shareOf(c, group, false, doubt) : [];
      if (given.recheck && this.ownerCell(c, uuid) === this.here()) {
        const link = this.linkOf(c, 'Group', uuid);
        this.enqueue(c, 'Group', uuid, group
          ? this.groupNameOf(group) : (link && link.name) || '');
        this.deliverSoon();
      } else if (doubt.unknown) {
        // NO ANSWER RATHER THAN A SHORT ONE (#2767): the owner deletes a
        // group no cell has a member in, and PUTs the shares it is given.
        // Refused, this cell reads there as one that did not answer, and
        // the owner waits (STS-SCIMC-0032).
        throw new Error(errorCodes.tag('STS-SCIMC-0038') +
                        this.notKnown('Group').why);
      }
      return { members: members };
    });
    log.debug("Leaving ScimClients.answerGroupShare().");
    return answer;
  }

  // A MOVE REACHES THE GROUP FIRST (run #325, `sts_cells_scim_client` 5).
  // A person moved out of this cell leaves this cell's share of each group
  // they are in, and the group's row and the person's row are both queued
  // here. Where the group's row was taken first, the person had not been
  // handed over yet (handOver(), from nothingToSend()), so the group's link
  // still named them as this cell's, and patchShare() took them out of a
  // group their new home cell had just put them back in. So a member this
  // cell linked who is missing from its share, and is not resident here,
  // is asked of the routing index first: homed in another cell, they are
  // handed over now, and are never this cell's to remove. Nobody holding
  // them is a person gone everywhere, whom this cell does take out.
  private async handOverMovedMembers(c: Json, link: Json | null,
                                     share: string[]): Promise<void> {
    const { log, directory, realms } = this.deps;
    log.debug("Entering ScimClients.handOverMovedMembers().");
    const before: string[] = link && Array.isArray(link.members)
      ? link.members.map(String) : [];
    const leaving = before.filter(function (id: string) {
      return id && share.indexOf(id) < 0;
    });
    if (!leaving.length || !this.multi()) {
      log.debug("Leaving ScimClients.handOverMovedMembers(). None.");
      return;
    }
    const prefix = c.identifier + '|User|';
    const uuids: string[] = [];
    this.links.realmMap(realms.currentId()).forEach(function (one: Json,
                                                             key: string) {
      if (key.indexOf(prefix) === 0 && one &&
          leaving.indexOf(String(one.remoteId || '')) >= 0) {
        uuids.push(key.slice(prefix.length));
      }
    });
    const dir = directory();
    for (const uuid of uuids) {
      const stored = dir.entryByUuid(uuid);
      const resident = !!stored && dir.isPersonEntry(stored) &&
        !this.projectedHere(uuid);
      if (!resident && await this.homedElsewhere(uuid)) {
        this.handOver(c, uuid);
      }
    }
    log.debug("Leaving ScimClients.handOverMovedMembers(). " +
              uuids.length + " asked.");
  }

  // One group in a service deployed as cells.
  private async syncGroupCells(c: Json, disc: Json, row: Json):
      Promise<Json> {
    const { log, directory } = this.deps;
    log.debug("Entering ScimClients.syncGroupCells(). " + row.uuid);
    const dir = directory();
    const stored = dir.entryByUuid(row.uuid);
    const group = stored ? dir.readGroupEntry(stored.dn) : null;
    const doubt: Json = { unknown: false };
    const defined = !!group && this.groupDefined(c, group, doubt);
    const share = defined ? this.shareOf(c, group, true, doubt) : [];
    if (doubt.unknown) {
      log.debug("Leaving ScimClients.syncGroupCells(). Not known.");
      return this.notKnown('Group');
    }
    await this.handOverMovedMembers(c, this.linkOf(c, 'Group', row.uuid),
                                    share);
    const link = this.linkOf(c, 'Group', row.uuid);
    const facts: Json = {
      group: group, defined: defined, share: share, link: link,
      owner: this.ownerCell(c, row.uuid) === this.here(),
      before: link && Array.isArray(link.members) ? link.members : [],
      displayName: group ? (this.groupNameOf(group) || group.dn)
                         : String((link && link.name) || row.name || '')
    };
    const outcome = disc.patch
      ? await this.groupByPatch(c, disc, row, facts)
      : await this.groupByMerge(c, disc, row, facts);
    log.debug("Leaving ScimClients.syncGroupCells(). ok=" + outcome.ok);
    return outcome;
  }

  // The link a cell keeps for a group: the provider's id and THIS cell's
  // share as it last wrote it.
  private keepGroupLink(c: Json, row: Json, facts: Json, id: string,
                        etag: string, members: string[]): void {
    const { log } = this.deps;
    log.debug("Entering ScimClients.keepGroupLink().");
    this.writeLink(c, 'Group', row.uuid, { remoteId: id, etag: etag || '',
      dn: facts.group ? facts.group.dn : ((facts.link && facts.link.dn) || ''),
      name: facts.displayName, members: members.slice() });
    log.debug("Leaving ScimClients.keepGroupLink().");
  }

  // A provider WITH PATCH: this cell's share by PATCH; the owner's
  // lifecycle when this cell has nothing there.
  private async groupByPatch(c: Json, disc: Json, row: Json, facts: Json):
      Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering ScimClients.groupByPatch().");
    const wantedHere = facts.defined &&
      (c.groupMode !== 'member-groups' || facts.share.length > 0);
    for (let round = 0; round < 2; round++) {
      const remote = await this.remoteOf(c, disc, 'Group', row.uuid);
      if (!remote.ok) {
        log.debug("Leaving ScimClients.groupByPatch(). The lookup failed.");
        return remote;
      }
      if (!wantedHere) {
        const out = await this.groupLeft(c, disc, row, facts, remote);
        log.debug("Leaving ScimClients.groupByPatch(). Nothing here.");
        return out;
      }
      let id = String(remote.id || '');
      let etag = String(remote.etag || '');
      if (!id) {
        const body: Json = { schemas: [GROUP_SCHEMA],
          displayName: facts.displayName, externalId: row.uuid,
          members: facts.share.map(function (one: string) {
            return { value: one, type: 'User' };
          }) };
        const refused = this.unsendable(disc, 'Group', body);
        if (refused) {
          log.debug("Leaving ScimClients.groupByPatch(). Not sendable.");
          return refused;
        }
        const made = await this.create(c, disc, 'Group', body,
                                       ['displayName', facts.displayName],
                                       true);
        if (!made.ok) {
          log.debug("Leaving ScimClients.groupByPatch(). Not created.");
          return made;
        }
        if (made.created) {
          this.keepGroupLink(c, row, facts, made.id, made.etag, facts.share);
          log.debug("Leaving ScimClients.groupByPatch(). Created.");
          return { ok: true };
        }
        // Another cell made it: this cell's members go in by PATCH.
        id = made.id;
        etag = made.etag || '';
      }
      const path = disc.endpoints.Group + '/' + encodeURIComponent(id);
      const patched = await this.patchShare(c, disc, path, facts,
        facts.owner ? facts.displayName : '', etag);
      if (patched.ok) {
        this.keepGroupLink(c, row, facts, id, ScimClients.etagOf(patched),
                           facts.share);
        log.debug("Leaving ScimClients.groupByPatch(). Patched.");
        return { ok: true };
      }
      if (patched.status !== HttpStatus.NOT_FOUND || round > 0) {
        log.debug("Leaving ScimClients.groupByPatch(). The PATCH failed.");
        return { ok: false, answer: patched };
      }
      // Gone there: forget the id and find or make it again.
      this.writeLink(c, 'Group', row.uuid, null);
      facts.before = [];
    }
    log.debug("Leaving ScimClients.groupByPatch(). Unreachable.");
    return { ok: false, answer: { kind: 'build', status: 0,
                                  why: 'no attempt' } };
  }

  // This cell's members of a group by PATCH (RFC 7644 section 3.5.2): adds
  // its share's ids the group lacks, removes ids THIS CELL linked that are
  // no longer in its share — never another cell's — and, for the owner, the
  // rename.
  private async patchShare(c: Json, disc: Json, path: string, facts: Json,
                           rename: string, etag: string): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering ScimClients.patchShare().");
    const current = await this.request(c, 'GET', path + '?attributes=' +
      encodeURIComponent('members,displayName'), null);
    if (!current.ok) {
      log.debug("Leaving ScimClients.patchShare(). The read failed.");
      return current;
    }
    const have = ((current.json && current.json.members) || [])
      .map(function (one: Json) {
        return String((one && one.value) || '');
      });
    const mine = this.linkedUserIds(c);
    (facts.before || []).forEach(function (id: string) {
      mine[id] = true;
    });
    const share: string[] = facts.share;
    const operations: Json[] = [];
    if (rename && current.json && current.json.displayName !== rename) {
      operations.push({ op: 'replace', path: 'displayName', value: rename });
    }
    const adding = share.filter(function (id) {
      return have.indexOf(id) < 0;
    });
    if (adding.length) {
      operations.push({ op: 'add', path: 'members',
                        value: adding.map(function (id) {
                          return { value: id };
                        }) });
    }
    have.filter(function (id: string) {
      return id && mine[id] && share.indexOf(id) < 0;
    }).forEach(function (id: string) {
      operations.push({ op: 'remove',
                        path: 'members[' + Rules.eqFilter('value', id) + ']' });
    });
    if (!operations.length) {
      log.debug("Leaving ScimClients.patchShare(). Nothing to change.");
      return current;
    }
    const answer = await this.writeKnown(c, disc, 'PATCH', path,
      { schemas: [PATCH_OP], Operations: operations },
      ScimClients.etagOf(current) || etag);
    log.debug("Leaving ScimClients.patchShare(). " + answer.status);
    return answer;
  }

  // This cell has nothing in a group (it is gone, out of the client's
  // scope, or — member-groups — none of this cell's people are in it): this
  // cell's members come out, and the OWNER decides whether the group goes.
  private async groupLeft(c: Json, disc: Json, row: Json, facts: Json,
                          remote: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering ScimClients.groupLeft().");
    if (remote.id && facts.before.length) {
      const path = disc.endpoints.Group + '/' + encodeURIComponent(remote.id);
      const out = await this.patchShare(c, disc, path,
        Object.assign({}, facts, { share: [] }), '', remote.etag || '');
      if (!out.ok && out.status !== HttpStatus.NOT_FOUND) {
        log.debug("Leaving ScimClients.groupLeft(). The PATCH failed.");
        return { ok: false, answer: out };
      }
    }
    if (facts.owner) {
      const out = await this.ownerLifecycle(c, disc, row, facts, remote);
      log.debug("Leaving ScimClients.groupLeft(). The owner decided.");
      return out;
    }
    if (facts.link && !(await this.tellOwner(c, row.uuid,
                                             facts.displayName))) {
      log.debug("Leaving ScimClients.groupLeft(). The owner was not told.");
      return this.cellFailure('the owner cell of the group could not be ' +
                              'reached; this cell\'s members are out, and ' +
                              'whether the group goes is the owner\'s');
    }
    this.writeLink(c, 'Group', row.uuid, null);
    log.debug("Leaving ScimClients.groupLeft(). Left.");
    return { ok: true };
  }

  // THE OWNER'S LIFECYCLE, when the owner itself has nothing in the group:
  // every other pushing cell is asked for its share; any member anywhere
  // keeps the group (renamed if need be); no member anywhere — and every
  // cell answered — deletes it. A cell that cannot be reached: not deleted,
  // and retried.
  private async ownerLifecycle(c: Json, disc: Json, row: Json, facts: Json,
                               remote: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering ScimClients.ownerLifecycle().");
    const asked = await this.askShares(c, row.uuid);
    if (asked.unreachable.length) {
      log.debug("Leaving ScimClients.ownerLifecycle(). A cell is away.");
      return this.cellFailure('cell(s) ' + asked.unreachable.join(', ') +
                              ' could not be asked whether they still have ' +
                              'members in the group; it is not deleted');
    }
    const elsewhere = Object.keys(asked.shares).some(function (cell) {
      return asked.shares[cell].length > 0;
    });
    if (elsewhere) {
      // Kept: other cells have members. The rename is still the owner's.
      if (remote.id && facts.defined) {
        const path = disc.endpoints.Group + '/' +
          encodeURIComponent(remote.id);
        const renamed = await this.patchShare(c, disc, path,
          Object.assign({}, facts, { share: [], before: [] }),
          facts.displayName, remote.etag || '');
        if (!renamed.ok) {
          log.debug("Leaving ScimClients.ownerLifecycle(). Not renamed.");
          return { ok: false, answer: renamed };
        }
        this.keepGroupLink(c, row, facts, remote.id,
                           ScimClients.etagOf(renamed), []);
      }
      log.debug("Leaving ScimClients.ownerLifecycle(). Kept.");
      return { ok: true };
    }
    if (remote.id) {
      const path = disc.endpoints.Group + '/' + encodeURIComponent(remote.id);
      const gone = await this.writeKnown(c, disc, 'DELETE', path, null,
                                         remote.etag || '');
      if (!gone.ok && gone.status !== HttpStatus.NOT_FOUND) {
        log.debug("Leaving ScimClients.ownerLifecycle(). Not deleted.");
        return { ok: false, answer: gone };
      }
    }
    this.writeLink(c, 'Group', row.uuid, null);
    log.debug("Leaving ScimClients.ownerLifecycle(). Deleted.");
    return { ok: true };
  }

  // A provider WITHOUT PATCH (#553 section 3, rcbj's decision 2): only the
  // owner writes, a PUT of every cell's share merged. Another cell tells
  // the owner; the owner PUTs only when every cell answered.
  private async groupByMerge(c: Json, disc: Json, row: Json, facts: Json):
      Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering ScimClients.groupByMerge().");
    if (!facts.owner) {
      if (!(await this.tellOwner(c, row.uuid, facts.displayName))) {
        log.debug("Leaving ScimClients.groupByMerge(). Owner not told.");
        return this.cellFailure('the owner cell of the group could not be ' +
                                'reached to replace its members');
      }
      if (facts.defined || facts.link) {
        this.writeLink(c, 'Group', row.uuid, facts.defined
          ? { remoteId: (facts.link && facts.link.remoteId) || '', etag: '',
              dn: facts.group ? facts.group.dn : '',
              name: facts.displayName, members: facts.share.slice() }
          : null);
      }
      log.debug("Leaving ScimClients.groupByMerge(). The owner writes.");
      return { ok: true };
    }
    const asked = await this.askShares(c, row.uuid);
    if (asked.unreachable.length) {
      log.debug("Leaving ScimClients.groupByMerge(). A cell is away.");
      return this.cellFailure('cell(s) ' + asked.unreachable.join(', ') +
                              ' could not be asked for their members; ' +
                              'nothing is replaced until every cell ' +
                              'answers');
    }
    const merged: string[] = facts.share.slice();
    Object.keys(asked.shares).sort().forEach(function (cell) {
      asked.shares[cell].forEach(function (id: string) {
        if (merged.indexOf(id) < 0) {
          merged.push(id);
        }
      });
    });
    const remote = await this.remoteOf(c, disc, 'Group', row.uuid);
    if (!remote.ok) {
      log.debug("Leaving ScimClients.groupByMerge(). The lookup failed.");
      return remote;
    }
    const wanted = facts.defined &&
      (c.groupMode !== 'member-groups' || merged.length > 0);
    if (!wanted) {
      if (remote.id) {
        const path = disc.endpoints.Group + '/' +
          encodeURIComponent(remote.id);
        const gone = await this.writeKnown(c, disc, 'DELETE', path, null,
                                           remote.etag || '');
        if (!gone.ok && gone.status !== HttpStatus.NOT_FOUND) {
          log.debug("Leaving ScimClients.groupByMerge(). Not deleted.");
          return { ok: false, answer: gone };
        }
      }
      this.writeLink(c, 'Group', row.uuid, null);
      log.debug("Leaving ScimClients.groupByMerge(). Deleted.");
      return { ok: true };
    }
    const body: Json = { schemas: [GROUP_SCHEMA],
      displayName: facts.displayName, externalId: row.uuid,
      members: merged.map(function (one) {
        return { value: one, type: 'User' };
      }) };
    const refused = this.unsendable(disc, 'Group', body);
    if (refused) {
      log.debug("Leaving ScimClients.groupByMerge(). Not sendable.");
      return refused;
    }
    let result: Json = null;
    if (remote.id) {
      const path = disc.endpoints.Group + '/' + encodeURIComponent(remote.id);
      const replaced = await this.writeKnown(c, disc, 'PUT', path, body,
                                             remote.etag || '');
      if (replaced.ok) {
        result = { ok: true, id: remote.id,
                   etag: ScimClients.etagOf(replaced) };
      } else if (replaced.status !== HttpStatus.NOT_FOUND) {
        log.debug("Leaving ScimClients.groupByMerge(). Not replaced.");
        return { ok: false, answer: replaced };
      }
    }
    if (!result) {
      // A 409 here adopts AND replaces: the owner holds every share.
      result = await this.create(c, disc, 'Group', body,
                                 ['displayName', facts.displayName]);
      if (!result.ok) {
        log.debug("Leaving ScimClients.groupByMerge(). Not created.");
        return result;
      }
    }
    this.keepGroupLink(c, row, facts, result.id, result.etag || '',
                       facts.share);
    log.debug("Leaving ScimClients.groupByMerge(). Replaced, merged.");
    return { ok: true };
  }

  // =========================================================================
  // RECONCILIATION.
  // =========================================================================

  // Every resource of a type the service provider holds: `id` and
  // `externalId`, page by page from startIndex 1 (RFC 7644 section
  // 3.4.2.4), TOLERANT OF INCONSISTENT PAGES:
  //   * a page shorter than asked for is not the end — a service provider
  //     may cap a page below `count` — and neither is a missing
  //     `totalResults`: without one the paging goes on until a page is
  //     empty or brings no id not already seen (until the audit of
  //     2026-10-13 it stopped after page one, so a service provider that
  //     omits the total was reconciled one page deep);
  //   * with `totalResults`, it stops once startIndex passes it, or at an
  //     empty page, whichever is first;
  //   * a resource seen twice — the set moved under the paging — counts
  //     once;
  //   * a 400 `tooMany` NARROWS the query (section 3.4.2): the page is
  //     halved and the same page asked again, down to one; then, where the
  //     service provider filters, only resources with an externalId are
  //     asked for (`externalId pr`), which are the only ones a
  //     reconciliation reads. Past that it is a failure (STS-SCIMC-0028).
  private async listRemote(c: Json, disc: Json, type: string):
      Promise<Json> {
    const { log, config } = this.deps;
    log.debug("Entering ScimClients.listRemote(). " + type);
    let count = Math.max(1, Number(config.value('scimClient.pageSize')));
    if (disc.maxResults > 0) {
      count = Math.min(count, disc.maxResults);
    }
    let filter = '';
    const out: Json[] = [];
    const seen: Record<string, boolean> = {};
    let start = 1;
    for (let page = 0; page < MAX_PAGES; page++) {
      const answer = await this.request(c, 'GET', disc.endpoints[type] +
        '?startIndex=' + start + '&count=' + count +
        (filter ? '&filter=' + encodeURIComponent(filter) : '') +
        '&attributes=' + encodeURIComponent('id,externalId'), null);
      if (ScimClients.isTooMany(answer)) {
        if (count > 1) {
          count = Math.max(1, Math.floor(count / 2));
          log.debug("ScimClients.listRemote(): tooMany; " + count +
                    " a page.");
          continue;
        }
        if (!filter && disc.filter) {
          filter = 'externalId pr';
          log.debug("ScimClients.listRemote(): tooMany; externalId pr.");
          continue;
        }
        log.debug("Leaving ScimClients.listRemote(). tooMany, narrowed.");
        return { ok: false, answer: answer, code: 'STS-SCIMC-0028' };
      }
      if (!answer.ok) {
        log.debug("Leaving ScimClients.listRemote(). Failed.");
        return { ok: false, answer: answer };
      }
      const found = ScimClients.resourcesOf(answer.json);
      let fresh = 0;
      found.forEach(function (one: Json) {
        const id = String((one && one.id) || '');
        if (id && seen[id]) {
          return;
        }
        if (id) {
          seen[id] = true;
        }
        fresh++;
        out.push(one);
      });
      const total = answer.json && answer.json.totalResults;
      const hasTotal = total !== undefined && total !== null &&
                       Number.isFinite(Number(total));
      start += found.length;
      if (!found.length || (hasTotal && start > Number(total)) ||
          (!hasTotal && !fresh)) {
        break;
      }
    }
    log.debug("Leaving ScimClients.listRemote(). " + out.length);
    return { ok: true, resources: out };
  }

  /**
   * Reconciles one client in the ambient realm: queues every person and
   * group in its scope, and every resource the service provider holds under
   * an externalId of this realm's that is no longer in scope; then sends.
   *
   * @param c - the client row
   * @param actor - who asked, or the scheduler
   * @returns a promise of `{ ok, users, groups, deprovisioned, why }`
   */
  async reconcile(c: Json, actor: string): Promise<Json> {
    const { log, directory, realms, now, audit } = this.deps;
    log.debug("Entering ScimClients.reconcile(). " + c.identifier);
    const realmId = realms.currentId();
    const dir = directory();
    const result: Json = { ok: true, users: 0, groups: 0, deprovisioned: 0,
                           why: '' };
    if (!this.pushesHere(c)) {
      // A cell `scimClientCells` leaves out has nothing of this client's to
      // reconcile (#553 section 2).
      log.debug("Leaving ScimClients.reconcile(). Not pushed from here.");
      return Object.assign(result, { notPushedHere: true });
    }
    const multi = this.multi();
    try {
      const desired: Record<string, boolean> = {};
      // WHO COULD NOT BE JUDGED (#2767): queued, so the delivery retries
      // until they can be, and never counted as deprovisioned.
      const unknown: Record<string, boolean> = {};
      // The administrators kept out, by key, for the listing below.
      const administrators: Record<string, Json> = {};
      // EACH CELL RECONCILES ITS OWN RESIDENTS (#553 section 6): pushable()
      // leaves out a projection and a person the policy keeps out.
      dir.allPersons().forEach((person: Json) => {
        const uuid = this.uuidOf(person);
        const doubt: Json = { unknown: false };
        if (uuid && this.pushable(c, person, doubt)) {
          desired['User|' + uuid] = true;
          this.enqueue(c, 'User', uuid, dir.usernameOfEntry(person));
          result.users++;
        } else if (uuid && (!multi || !this.projectedHere(uuid)) &&
                   this.inScope(c, person)) {
          const held = this.administratorOf(person);
          if (doubt.unknown || (held && held.reason === NOT_KNOWN)) {
            unknown['User|' + uuid] = true;
            this.enqueue(c, 'User', uuid, dir.usernameOfEntry(person));
          } else if (held) {
            // KEPT OUT (#2733): queued so its delivery records the decision
            // and deprovisions what was pushed — never desired.
            administrators['User|' + uuid] = person;
            this.enqueue(c, 'User', uuid, dir.usernameOfEntry(person));
          }
        }
      });
      if (c.groupMode !== 'none') {
        dir.allGroupEntries().forEach((group: Json) => {
          const uuid = this.uuidOf(group);
          const doubt: Json = { unknown: false };
          if (uuid && this.groupInScope(c, group, doubt)) {
            desired['Group|' + uuid] = true;
            this.enqueue(c, 'Group', uuid,
                         this.groupNameOf(group));
            result.groups++;
          } else if (uuid && (doubt.unknown || this.roleGroupOf(group)) &&
                     this.groupWouldGo(c, group)) {
            // KEPT OUT (#2733), or not known, for the person's reasons
            // above.
            unknown['Group|' + uuid] = !!doubt.unknown;
            this.enqueue(c, 'Group', uuid, this.groupNameOf(group));
          }
        });
      }
      // WHAT THIS CLIENT IS LISTED AS KEEPING OUT, asked again (#2767): a
      // scope or a group mode narrowed since puts a resource outside both
      // loops above, and only its own delivery takes it off the list.
      this.keptOutRows(c.identifier, Infinity).forEach((one: Json) => {
        if (!desired[one.type + '|' + one.uuid]) {
          this.enqueue(c, one.type, one.uuid, one.name);
        }
      });
      const disc = await this.discovery(c, true);
      for (const type of ['User', 'Group']) {
        if (type === 'Group' && c.groupMode === 'none' &&
            !this.hasLinks(c, 'Group')) {
          continue;
        }
        const listed = await this.listRemote(c, disc, type);
        if (!listed.ok) {
          result.ok = false;
          result.why = type + ' listing failed: ' +
                       (listed.code === 'STS-SCIMC-0028'
                         ? 'tooMany, even narrowed to one a page'
                         : ((listed.answer && listed.answer.why) ||
                            'unknown'));
          continue;
        }
        listed.resources.forEach((one: Json) => {
          const uuid = String((one && one.externalId) || '').toLowerCase();
          if (!UUID_SHAPED.test(uuid) || desired[type + '|' + uuid] ||
              unknown[type + '|' + uuid]) {
            return;
          }
          const link = this.linkOf(c, type, uuid);
          // OURS: an externalId this client linked, or one that is an entry
          // of this realm. Anything else belongs to somebody else.
          if (!link && !dir.entryByUuid(uuid)) {
            return;
          }
          if (type === 'Group') {
            const role = this.roleOfGroupRow(c, { uuid: uuid, name: '' });
            if (role === NOT_KNOWN) {
              this.enqueue(c, type, uuid, link ? link.name : '');
              return;
            }
            if (role && !link) {
              // A role group this client never linked is left alone
              // (#2767), so there is nothing to queue or count.
              return;
            }
          }
          if (multi && !link && !this.reconcilesUnlinked(c, type, uuid,
                                                         one)) {
            return;
          }
          const administrator = administrators[type + '|' + uuid];
          if (!link && administrator && one.id) {
            // AN ADMINISTRATOR FOUND THERE AND NEVER LINKED (#2767) — made
            // by another client, or before the link was lost — is linked to
            // the resource found, as reconcilesUnlinked() does: a kept-out
            // person with no link is a person never pushed, so their
            // delivery sent nothing and this counted them all the same.
            this.writeLink(c, type, uuid, { remoteId: String(one.id),
              etag: '', dn: administrator.dn,
              name: dir.usernameOfEntry(administrator) });
          }
          // Already deactivated there is done — unless deprovisioning now
          // means delete, when it is queued and deleted.
          if (link && link.inactive && c.deprovision !== 'delete') {
            return;
          }
          this.enqueue(c, type, uuid, link ? link.name : '');
          result.deprovisioned++;
        });
      }
    } catch (e) {
      log.debug("Caught in ScimClients.reconcile(): " +
                ((e && e.message) || e));
      result.ok = false;
      result.why = String((e && e.message) || e);
    }
    if (!result.ok) {
      log.warn(errorCodes.tag('STS-SCIMC-0023') + 'scim client "' +
               c.identifier + '": the reconciliation failed part way: ' +
               result.why);
    }
    this.writeState(realmId, c.identifier, { lastReconcileAt: now(),
                                             lastReconcile: result });
    audit.audit({ action: 'scim-client.reconcile', category: 'admin',
                  protocol: 'SCIM 2.0', channel: 'internal',
                  outcome: result.ok ? 'success' : 'failure',
                  errorCode: result.ok ? undefined : 'STS-SCIMC-0023',
                  actor: actor, target: c.identifier,
                  summary: 'SCIM client ' + c.identifier + ' reconciled: ' +
                           result.users + ' user(s) and ' + result.groups +
                           ' group(s) in scope, ' + result.deprovisioned +
                           ' to deprovision' +
                           (result.ok ? '' : '; ' + result.why),
                  detail: result });
    this.deliverSoon();
    log.debug("Leaving ScimClients.reconcile(). ok=" + result.ok);
    return result;
  }

  // In a service deployed as cells, whether a remote resource this cell
  // never linked is this cell's to deprovision (#553 section 6). A person:
  // only a RESIDENT here — a projection is another cell's — and a resident
  // the policy keeps out is linked to the resource found, so it is
  // deprovisioned through that link and never searched for again. A group:
  // only in its OWNER cell, which alone deletes one.
  private reconcilesUnlinked(c: Json, type: string, uuid: string,
                             remote: Json): boolean {
    const { log, directory } = this.deps;
    log.debug("Entering ScimClients.reconcilesUnlinked(). " + type);
    if (type === 'Group') {
      const owner = this.ownerCell(c, uuid) === this.here();
      log.debug("Leaving ScimClients.reconcilesUnlinked(). Owner: " + owner);
      return owner;
    }
    const dir = directory();
    const stored = dir.entryByUuid(uuid);
    if (!stored || !dir.isPersonEntry(stored) || this.projectedHere(uuid)) {
      log.debug("Leaving ScimClients.reconcilesUnlinked(). Not resident.");
      return false;
    }
    if (remote && remote.id && this.transferRefusal(c, uuid)) {
      this.writeLink(c, 'User', uuid, { remoteId: String(remote.id),
                                        etag: '', dn: stored.dn, name: '' });
    }
    log.debug("Leaving ScimClients.reconcilesUnlinked(). Resident.");
    return true;
  }

  // Whether a client has linked any resource of a type.
  private hasLinks(c: Json, type: string): boolean {
    const { log, realms } = this.deps;
    log.debug("Entering ScimClients.hasLinks().");
    const prefix = c.identifier + '|' + type + '|';
    let found = false;
    this.links.realmMap(realms.currentId()).forEach(function (link: Json,
                                                         key: string) {
      if (!found && key.indexOf(prefix) === 0) {
        found = true;
      }
    });
    log.debug("Leaving ScimClients.hasLinks(). " + found);
    return found;
  }

  /**
   * The `scim-client.reconcile` job: every client in every realm whose
   * interval has come round.
   *
   * @returns a promise of `{ reconciled }`
   */
  async reconcileDue(): Promise<Json> {
    const { log, realms, now } = this.deps;
    log.debug("Entering ScimClients.reconcileDue().");
    let reconciled = 0;
    for (const realm of realms.list()) {
      await realms.run(realm, async () => {
        for (const c of this.list()) {
          const minutes = Number(c.reconcileMinutes) || 0;
          const state = this.stateOf(realm.id, c.identifier);
          if (c.enabled && c.usable && minutes > 0 && this.pushesHere(c) &&
              now() - Number(state.lastReconcileAt || 0) >= minutes * 60000) {
            await this.reconcile(c, 'scheduler');
            reconciled++;
          }
        }
      });
    }
    log.debug("Leaving ScimClients.reconcileDue(). " + reconciled);
    return { reconciled: reconciled };
  }

  // Sends what is due now, without waiting: the sweep, once.
  private deliverSoon(): void {
    const { log } = this.deps;
    log.debug("Entering ScimClients.deliverSoon().");
    const self = this;
    // AFTER THE OPERATION THAT QUEUED IT COMMITS (#1590 P6): a change to a
    // person queues its push in the person's operation, and a sweep started
    // inside it would send what a rollback then withdraws. Outside a unit
    // `afterCommit()` runs it now.
    writeScope.afterCommit(function () {
      self.delivery.sweep().catch(function (e: Json) {
        log.debug("Caught in ScimClients.deliverSoon(): " +
                  ((e && e.message) || e));
      });
    });
    log.debug("Leaving ScimClients.deliverSoon().");
  }

  // =========================================================================
  // THE VIEW AND THE ACTS (rule 7: the console's and /admin-api's).
  // =========================================================================

  // A client's queues in the ambient realm: queued, retrying, dead, sent.
  private queuesOf(clientId: string, limit: number): Json {
    const { log, realms } = this.deps;
    const self = this;
    log.debug("Entering ScimClients.queuesOf(). " + clientId);
    const out: Json = { queued: [], retrying: [], dead: [],
                        counts: { queued: 0, retrying: 0, dead: 0, sent: 0 } };
    this.deliveries.realmMap(realms.currentId()).forEach(function (row: Json) {
      if (!row || row.clientId !== clientId) {
        return;
      }
      const which = row.state === 'dead' ? 'dead'
        : row.state === 'sent' ? 'sent'
        : Number(row.attempts) > 0 ? 'retrying' : 'queued';
      out.counts[which]++;
      if (which !== 'sent' && out[which].length < limit) {
        out[which].push(self.delivery.view(row));
      }
    });
    ['queued', 'retrying', 'dead'].forEach(function (which) {
      out[which].sort(function (a: Json, b: Json) {
        return String(b.queuedAt || '').localeCompare(String(a.queuedAt || ''));
      });
    });
    log.debug("Leaving ScimClients.queuesOf().");
    return out;
  }

  // What the client's page says of the realm's custom attributes (#2732):
  // whether the provider's User type lists the extension, which of this
  // realm's attributes go, which do not (not defined there, or
  // single-valued there and multi-valued here), and why /Schemas could not
  // be read where it could not.
  private customView(disc: Json): Json {
    const { log } = this.deps;
    log.debug("Entering ScimClients.customView().");
    const plan = this.customPlan(disc);
    log.debug("Leaving ScimClients.customView().");
    return { offered: plan.offered,
             sent: plan.members.map(function (one: Json) {
               return String(one.local.name);
             }),
             notDefined: plan.notDefined, why: plan.why };
  }

  /**
   * The view Protocols → SCIM → Clients is drawn from: every client of the
   * realm with its queue counts and pause; and, where `query.client` names
   * one, that client's page — its configuration, discovery, queues and
   * links. Never a credential.
   *
   * @param query - the page's query
   * @returns the view
   */
  view(query?: Json): Json {
    const { log, realms, now } = this.deps;
    const self = this;
    log.debug("Entering ScimClients.view().");
    const realmId = realms.currentId();
    const rows = this.list().map(function (c: Json) {
      const state = self.stateOf(realmId, c.identifier);
      const pause = self.pauseOf(realmId, c.identifier);
      return Object.assign({}, c, {
        counts: self.queuesOf(c.identifier, 0).counts,
        pausedUntil: Number(pause.pausedUntil) > now()
          ? new Date(Number(pause.pausedUntil)).toISOString() : '',
        failures: Number(pause.failures) || 0,
        lastReconcileAt: state.lastReconcileAt
          ? new Date(Number(state.lastReconcileAt)).toISOString() : '',
        lastReconcile: state.lastReconcile || null });
    });
    const out: Json = {
      family: FAMILY,
      clients: rows,
      choices: { authMethods: Rules.AUTH_METHODS.slice(),
                 oauthClientAuth: Rules.OAUTH_CLIENT_AUTH.slice(),
                 tlsSources: Rules.TLS_SOURCES.slice(),
                 scopeModes: Rules.SCOPE_MODES.slice(),
                 groupModes: Rules.GROUP_MODES.slice(),
                 deprovision: Rules.DEPROVISION.slice() },
      httpAllowed: this.httpAllowed()
    };
    const wanted = query && query.client ? String(query.client) : '';
    if (wanted) {
      const c = rows.filter(function (one: Json) {
        return one.identifier.toLowerCase() === wanted.toLowerCase();
      })[0] || null;
      if (c) {
        let linked = 0;
        this.links.realmMap(realmId).forEach(function (link: Json,
                                                       key: string) {
          if (key.indexOf(c.identifier + '|') === 0) {
            linked++;
          }
        });
        const disc = this.discovered.get(realmId + '|' + c.identifier + '|' +
                                         c.baseUrl) || null;
        out.client = Object.assign({}, c, {
          queues: this.queuesOf(c.identifier, 200),
          linked: linked,
          // What the client keeps out, and why (#2733).
          keptOut: this.keptOutRows(c.identifier, 200),
          discovery: disc ? { ok: disc.ok, patch: disc.patch,
                              filter: disc.filter, maxResults: disc.maxResults,
                              etag: disc.etag, bulk: disc.bulk,
                              endpoints: disc.endpoints,
                              authenticationSchemes:
                                disc.authenticationSchemes,
                              customAttributes: this.customView(disc),
                              at: new Date(disc.at).toISOString(),
                              why: disc.why } : null });
      } else {
        out.client = null;
        out.missing = wanted;
      }
    }
    log.debug("Leaving ScimClients.view(). " + rows.length + " client(s).");
    return out;
  }

  // =========================================================================
  // EVERY CELL'S QUEUES ON ONE PAGE (#553 section 7): each cell answers
  // `scim-client-summary` with its own counts, pause and — where the policy
  // releases them to the asking cell — its queues; an act may name the cell
  // it is for (`act()`). Only the console and `/admin-api` name a cell.
  // =========================================================================

  // One client's state in this cell, for another cell's page: counts, the
  // pause, the last reconciliation, and with `rows` its retrying and dead
  // deliveries.
  private cellSummaryOf(c: Json, rows: boolean): Json {
    const { log, realms, now } = this.deps;
    log.debug("Entering ScimClients.cellSummaryOf().");
    const realmId = realms.currentId();
    const queues = this.queuesOf(c.identifier, rows ? 200 : 0);
    const pause = this.pauseOf(realmId, c.identifier);
    const state = this.stateOf(realmId, c.identifier);
    const out: Json = {
      identifier: c.identifier, pushes: this.pushesHere(c),
      counts: queues.counts,
      pausedUntil: Number(pause.pausedUntil) > now()
        ? new Date(Number(pause.pausedUntil)).toISOString() : '',
      failures: Number(pause.failures) || 0,
      lastReconcileAt: state.lastReconcileAt
        ? new Date(Number(state.lastReconcileAt)).toISOString() : ''
    };
    if (rows) {
      out.queued = queues.queued;
      out.retrying = queues.retrying;
      out.dead = queues.dead;
    }
    log.debug("Leaving ScimClients.cellSummaryOf().");
    return out;
  }

  /**
   * Answers `scim-client-summary` for another cell's console: this cell's
   * counts and pause for every client of the realm — and, for the one
   * client named, its queued, retrying and dead deliveries, which name this
   * cell's residents, so only where the issuance policy releases them to
   * the asking cell (`release-attributes`, purpose `directory-list`).
   *
   * @param body - `{ realm, client }`
   * @param ctx - `{ peer }`, the asking cell
   * @returns a promise of `{ cell, clients, withheld }`
   */
  async answerSummary(body: Json, ctx: Json): Promise<Json> {
    const { log, realms, transfer } = this.deps;
    log.debug("Entering ScimClients.answerSummary().");
    const given = body || {};
    const realm = realms.get(String(given.realm || ''));
    if (!realm) {
      log.debug("Leaving ScimClients.answerSummary(). No realm.");
      return { cell: this.here(), clients: [] };
    }
    const answer = realms.run(realm, () => {
      const wanted = String(given.client || '').toLowerCase();
      let released = false;
      let why = '';
      if (wanted) {
        const decided = transfer().releaseDecision({
          realm: realms.currentId(), homeCell: this.here(),
          servingCell: String((ctx && ctx.peer) || ''),
          purpose: 'directory-list' });
        released = !!(decided && decided.allowed);
        why = released ? '' : String((decided && decided.why) || '');
      }
      return {
        cell: this.here(),
        withheld: why,
        clients: this.list().map((c: Json) => {
          return this.cellSummaryOf(c, released &&
            c.identifier.toLowerCase() === wanted);
        })
      };
    });
    log.debug("Leaving ScimClients.answerSummary().");
    return answer;
  }

  /**
   * Answers `scim-client-act` for another cell: one of the five acts on
   * this cell's own queue and residents, done here and nowhere else.
   *
   * @param body - `{ realm, body, actor }`
   * @param ctx - `{ peer }`, the asking cell
   * @returns a promise of the act's answer, its code spelt out (`code`)
   */
  async answerAct(body: Json, ctx: Json): Promise<Json> {
    const { log, realms } = this.deps;
    log.debug("Entering ScimClients.answerAct().");
    const given = body || {};
    const act = Object.assign({}, given.body || {});
    const realm = realms.get(String(given.realm || ''));
    if (!realm || CELL_ACTIONS.indexOf(String(act.action || '')) < 0) {
      log.debug("Leaving ScimClients.answerAct(). Refused.");
      return { ok: false, code: 'STS-SCIMC-0016',
               errors: ['Not an act another cell may send.'] };
    }
    const answer: Json = await realms.run(realm, () => {
      return this.act(act, { actor: String(given.actor || ''), via: 'cell',
                             local: true,
                             fromCell: String((ctx && ctx.peer) || '') });
    });
    log.debug("Leaving ScimClients.answerAct(). ok=" + !!answer.ok);
    return Object.assign({ code: errorCodes.codeOf(answer) || '' }, answer);
  }

  /**
   * Lays every cell's state of each client over a view of this cell's
   * (#553 section 7): `byCell` on each client row — this cell first, then
   * each other cell's answer to `scim-client-summary`, a cell that cannot
   * be reached as `reachable: false`, never left off — and on the client's
   * page each cell's queues. The view as it is in a service that is one
   * cell.
   *
   * @param view - `view()`'s answer
   * @param query - the page's query (`client`)
   * @returns a promise of the view
   */
  async acrossCells(view: Json, query?: Json): Promise<Json> {
    const { log, realms, cells, channel } = this.deps;
    log.debug("Entering ScimClients.acrossCells().");
    if (!view || !this.multi()) {
      log.debug("Leaving ScimClients.acrossCells(). One cell.");
      return view;
    }
    const here = this.here();
    const wanted = query && query.client ? String(query.client) : '';
    const others = (cells().all() || []).map(function (one: Json) {
      return String(one.id);
    }).filter(function (one: string) {
      return one && one !== here;
    });
    const answers: Json = {};
    await Promise.all(others.map(function (cell: string) {
      return Promise.resolve().then(function () {
        return channel().call(cell, OP_SUMMARY, {
          realm: realms.currentId(), client: wanted });
      }).then(function (got: Json) {
        answers[cell] = { reachable: true, answer: got || {} };
      }, function (e: Json) {
        log.warn(errorCodes.tag('STS-SCIMC-0034') + 'scim client: cell "' +
                 cell + '" did not answer ' + OP_SUMMARY + ': ' +
                 ((e && e.message) || e));
        answers[cell] = { reachable: false,
                          error: String((e && e.message) || e) };
      });
    }));
    const rowFor = (identifier: string, rows: boolean): Json[] => {
      log.debug("Entering rowFor(). " + identifier);
      const mine = this.get(identifier);
      const first: Json = mine
        ? Object.assign({ cell: here, here: true, reachable: true },
                        this.cellSummaryOf(mine, rows))
        : { cell: here, here: true, reachable: true };
      log.debug("Leaving rowFor().");
      return [first].concat(others.map(function (cell: string) {
        const got = answers[cell];
        if (!got || !got.reachable) {
          return { cell: cell, here: false, reachable: false,
                   error: got ? got.error : '' };
        }
        const one = ((got.answer.clients || []) as Json[])
          .filter(function (x: Json) {
            return String(x.identifier).toLowerCase() ===
                   identifier.toLowerCase();
          })[0] || {};
        return Object.assign({ cell: cell, here: false, reachable: true,
                               withheld: rows ? got.answer.withheld || ''
                                              : '' }, one);
      }));
    };
    (view.clients || []).forEach(function (c: Json) {
      c.byCell = rowFor(c.identifier, false);
    });
    if (view.client) {
      view.client.byCell = rowFor(view.client.identifier, true);
    }
    view.cellId = here;
    log.debug("Leaving ScimClients.acrossCells(). " + others.length +
              " other cell(s).");
    return view;
  }

  /**
   * `view()` with every cell's state laid over it — what the console's
   * Clients tab and `GET /admin-api/scim/clients` answer.
   *
   * @param query - the page's query
   * @returns a promise of the view
   */
  viewAcrossCells(query?: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering ScimClients.viewAcrossCells().");
    log.debug("Leaving ScimClients.viewAcrossCells().");
    return this.acrossCells(this.view(query), query);
  }

  // A coded refusal.
  private refusal(code: string, errors: string[]): Json {
    const { log, errorCodes } = this.deps;
    log.debug("Entering ScimClients.refusal(). " + code);
    log.debug("Leaving ScimClients.refusal().");
    return errorCodes.mark({ ok: false, errors: errors }, code);
  }

  // One cell's answer to an act. Another cell's code crossed the channel spelt
  // out (`code`, `answerAct()`), because a mark does not survive JSON; it is a
  // mark again here, so that what this act answers never carries it (#1355).
  // THE COUNTS OF A RECONCILIATION DONE IN EVERY CELL, merged into the one
  // answer (#553 section 7). Until CI run #250 the fan-out answer carried
  // only each cell's sentence, so a caller reading `users` and `groups` —
  // the single-cell answer's members — read nothing. The merge is not a sum
  // throughout, because the two kinds of resource are held differently:
  //   * `users` and `deprovisioned` ARE summed: a person is reconciled only
  //     in their home cell (section 1), and a deprovision is queued by the
  //     cell that linked the resource, so no two cells count the same one;
  //   * `groups` is the MOST any cell queued: a group's definition is every
  //     cell's (section 3), so each pushing cell queues every group in scope
  //     to PATCH its own share of the membership. That is one queued row per
  //     cell, by design, and still one group — summing would report a group
  //     in two cells as two.
  // A cell that could not be reached adds nothing; `ok` is false when any
  // reachable cell's reconciliation failed part way.
  private static mergedReconcile(results: Json[]): Json {
    helpers.log.debug("Entering ScimClients.mergedReconcile().");
    const out: Json = { users: 0, groups: 0, deprovisioned: 0 };
    let failed = false;
    results.forEach(function (one: Json) {
      if (!one || !one.reachable) {
        return;
      }
      out.users += Number(one.users) || 0;
      out.deprovisioned += Number(one.deprovisioned) || 0;
      out.groups = Math.max(out.groups, Number(one.groups) || 0);
      if (one.ok === false) {
        failed = true;
      }
    });
    if (failed) {
      out.why = 'The reconciliation failed part way in at least one ' +
                'cell; each cell\'s result is listed in cells.';
    }
    helpers.log.debug("Leaving ScimClients.mergedReconcile(). " + out.users +
                      " user(s), " + out.groups + " group(s).");
    return out;
  }

  private cellResult(cell: string, answer: Json): Json {
    const { log, errorCodes } = this.deps;
    log.debug("Entering ScimClients.cellResult(). " + cell);
    const out: Json = Object.assign({ cell: cell, reachable: true }, answer);
    const code = String(out.code || errorCodes.codeOf(answer) || '');
    delete out.code;
    log.debug("Leaving ScimClients.cellResult().");
    return code ? errorCodes.mark(out, code) : out;
  }

  // A definition from an act's body over the row it changes.
  private definitionFrom(given: Json, before: Json | null): Json {
    const { log } = this.deps;
    log.debug("Entering ScimClients.definitionFrom().");
    const out: Json = {};
    MEMBERS.forEach(function (pair) {
      out[pair[0]] = given[pair[0]] !== undefined
        ? String(given[pair[0]] == null ? '' : given[pair[0]]).trim()
        : (before ? String(before[pair[0]] || '') : '');
    });
    LIST_MEMBERS.forEach(function (pair) {
      const value = given[pair[0]];
      out[pair[0]] = value !== undefined
        ? (Array.isArray(value) ? value : String(value).split(/[\n,]/))
          .map(function (one: Json) {
            return String(one).trim();
          }).filter(function (one: string) {
            return !!one;
          })
        : (before ? before[pair[0]].slice() : []);
    });
    out.enabled = given.enabled !== undefined
      ? /^(true|on|1|yes)$/i.test(String(given.enabled))
      : (before ? before.enabled : false);
    out.authMethod = out.authMethod || 'basic';
    out.oauthClientAuth = out.oauthClientAuth || 'client_secret_basic';
    out.tlsSource = out.tlsSource || 'none';
    out.scopeMode = out.scopeMode || 'all';
    out.groupMode = out.groupMode || 'none';
    out.deprovision = out.deprovision || 'deactivate';
    out.reconcileMinutes = out.reconcileMinutes || '0';
    out.jurisdiction = String(out.jurisdiction || '').toLowerCase();
    out.passwordSet = !!given.password || !!(before && before.passwordSet);
    out.oauthClientSecretSet = !!given.oauthClientSecret ||
      !!(before && before.oauthClientSecretSet);
    out.tlsPrivateKeySet = !!given.tlsPrivateKey ||
      !!(before && before.tlsPrivateKeySet);
    log.debug("Leaving ScimClients.definitionFrom().");
    return out;
  }

  // What a definition may not be at the write: the use problems, less the
  // ones a client only has until its certificate is issued.
  private writeProblems(d: Json, given: Json): string[] {
    const { log } = this.deps;
    log.debug("Entering ScimClients.writeProblems().");
    const out = this.problemsOf(d).filter(function (one) {
      return one !== 'No client certificate has been issued yet.';
    });
    if (given.tlsCertificate) {
      try {
        stsCrypto.parseCertificate(String(given.tlsCertificate));
      } catch (e) {
        log.debug("Caught in ScimClients.writeProblems(): " +
                  ((e && e.message) || e));
        out.push('The client certificate is not a PEM certificate.');
      }
    }
    if (given.tlsPrivateKey) {
      try {
        stsCrypto.privateKeyFrom(String(given.tlsPrivateKey));
      } catch (e) {
        log.debug("Caught in ScimClients.writeProblems(): " +
                  ((e && e.message) || e));
        out.push('The private key is not a PEM private key.');
      }
    }
    if (d.caCertificates) {
      const found = String(d.caCertificates).match(
        /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) || [];
      if (!found.length) {
        out.push('The CA certificates hold no PEM certificate.');
      }
      found.forEach(function (pem) {
        try {
          stsCrypto.parseCertificate(pem);
        } catch (e) {
          out.push('A CA certificate does not parse: ' +
                   ((e && e.message) || e));
        }
      });
    }
    log.debug("Leaving ScimClients.writeProblems(). " + out.length);
    return out;
  }

  // Writes a definition onto the entry: each changed member, the two lists,
  // the switch, and each credential given. Answers the registry's refusals.
  private writeDefinition(identifier: string, d: Json, before: Json | null,
                          given: Json, actor: string): string[] {
    const { log, applications } = this.deps;
    log.debug("Entering ScimClients.writeDefinition(). " + identifier);
    const apps = applications();
    const errors: string[] = [];
    const set = function (attribute: string, value: string): void {
      if (errors.length) {
        return;
      }
      const result = apps.updateApplication(identifier, {
        attribute: attribute, mode: 'set', value: value, actor: actor });
      if (!result.ok) {
        errors.push.apply(errors, result.errors || ['refused']);
      }
    };
    MEMBERS.forEach(function (pair) {
      const was = before ? String(before[pair[0]] || '') : '';
      if (d[pair[0]] !== was) {
        set(pair[1], d[pair[0]]);
      }
    });
    LIST_MEMBERS.forEach(function (pair) {
      const was: string[] = before ? before[pair[0]] : [];
      const now: string[] = d[pair[0]];
      was.filter(function (one) {
        return now.indexOf(one) < 0;
      }).forEach(function (one) {
        if (!errors.length) {
          const r = apps.updateApplication(identifier, {
            attribute: pair[1], mode: 'remove', value: one, actor: actor });
          if (!r.ok) {
            errors.push.apply(errors, r.errors || ['refused']);
          }
        }
      });
      now.filter(function (one) {
        return was.indexOf(one) < 0;
      }).forEach(function (one) {
        if (!errors.length) {
          const r = apps.updateApplication(identifier, {
            attribute: pair[1], mode: 'add', value: one, actor: actor });
          if (!r.ok) {
            errors.push.apply(errors, r.errors || ['refused']);
          }
        }
      });
    });
    if (!before || before.enabled !== d.enabled) {
      set('scimClientEnabled', d.enabled ? 'TRUE' : 'FALSE');
    }
    CREDENTIALS.forEach(function (pair) {
      if (given[pair[0]]) {
        set(pair[1], String(given[pair[0]]));
      }
    });
    log.debug("Leaving ScimClients.writeDefinition(). " + errors.length);
    return errors;
  }

  // One audit row for a change to a client's definition: names, never a
  // credential.
  private changed(identifier: string, what: string, actor: string): void {
    const { log, audit } = this.deps;
    log.debug("Entering ScimClients.changed(). " + what);
    audit.audit({ action: 'scim-client.change', category: 'admin',
                  protocol: 'SCIM 2.0', channel: 'internal', actor: actor,
                  target: identifier,
                  summary: 'SCIM client ' + identifier + ' ' + what });
    log.debug("Leaving ScimClients.changed().");
  }

  /**
   * Performs one act, for the console and the API: add-client,
   * update-client, remove-client, issue-certificate, test-connection,
   * reconcile, retry-delivery, retry-dead, purge-dead and deliver-now.
   *
   * IN A SERVICE DEPLOYED AS CELLS (#553 section 7) the five acts on a
   * cell's own queue and residents — retry-delivery, retry-dead,
   * purge-dead, reconcile and deliver-now — take a `cell` member and are
   * sent to that cell over `scim-client-act`; without one they are done in
   * every cell, and the answer lists each cell's result, a cell that cannot
   * be reached as such. A `cell` is refused in a service that is one cell,
   * and for a cell the service does not have (STS-SCIMC-0033).
   *
   * @param body - `action` and its members, and `cell`
   * @param context - `actor` and `via`
   * @returns a promise of `{ ok, message, ... }` or a coded refusal
   */
  async act(body: Json, context?: Json): Promise<Json> {
    const { log, realms, cells, channel } = this.deps;
    const given = Object.assign({}, body || {});
    const ctx = context || {};
    const action = String(given.action || '');
    log.debug("Entering ScimClients.act(). " + action);
    const named = given.cell === undefined || given.cell === null ? ''
      : String(given.cell).trim();
    delete given.cell;
    if (CELL_ACTIONS.indexOf(action) < 0 || ctx.local) {
      if (named) {
        log.debug("Leaving ScimClients.act(). A cell on a client act.");
        return this.refusal('STS-SCIMC-0033', ['"' + action + '" is an act ' +
          'on the client itself and names no cell.']);
      }
      const plain = await this.actHere(given, ctx);
      log.debug("Leaving ScimClients.act(). Here.");
      return plain;
    }
    if (!this.multi()) {
      if (named) {
        log.debug("Leaving ScimClients.act(). One cell.");
        return this.refusal('STS-SCIMC-0033', ['This service is not ' +
          'deployed as cells, so an act names no cell.']);
      }
      const one = await this.actHere(given, ctx);
      log.debug("Leaving ScimClients.act(). One cell.");
      return one;
    }
    if (named && !cells().get(named)) {
      log.debug("Leaving ScimClients.act(). No such cell.");
      return this.refusal('STS-SCIMC-0033', ['This service has no cell "' +
                                             named + '".']);
    }
    const here = this.here();
    const targets = named ? [named]
      : [here].concat((cells().all() || []).map(function (one: Json) {
          return String(one.id);
        }).filter(function (one: string) {
          return one && one !== here;
        }));
    const actor = String(ctx.actor || '');
    const results: Json[] = [];
    for (const cell of targets) {
      if (cell === here) {
        const mine = await this.actHere(given, ctx);
        results.push(this.cellResult(cell, mine));
        continue;
      }
      try {
        const theirs = await channel().call(cell, OP_ACT, {
          realm: realms.currentId(), body: given, actor: actor });
        results.push(this.cellResult(cell, theirs || {}));
      } catch (e) {
        log.warn(errorCodes.tag('STS-SCIMC-0034') + 'scim client: cell "' +
                 cell + '" did not answer ' + OP_ACT + ' (' + action + '): ' +
                 ((e && e.message) || e));
        results.push({ cell: cell, reachable: false, ok: false,
                       message: 'Cell ' + cell + ' could not be reached.' });
      }
    }
    if (named) {
      const only = results[0];
      log.debug("Leaving ScimClients.act(). In cell " + named + ".");
      return only.reachable ? only
        : this.refusal('STS-SCIMC-0034', [only.message]);
    }
    const ok = results.some(function (one) {
      return one.ok;
    });
    const out: Json = {
      ok: ok,
      cells: results.map(function (one) {
        return { cell: one.cell, reachable: one.reachable, ok: !!one.ok,
                 message: String(one.message ||
                                 (one.errors || []).join(' ') || ''),
                 count: one.count };
      }),
      message: results.map(function (one) {
        return one.cell + ': ' + String(one.message ||
                                        (one.errors || []).join(' ') || '');
      }).join(' ')
    };
    if (action === 'reconcile') {
      Object.assign(out, ScimClients.mergedReconcile(results));
    }
    if (!ok) {
      log.debug("Leaving ScimClients.act(). Refused in every cell.");
      const first = results.filter(function (one) {
        return one.reachable;
      })[0];
      return this.refusal(first ? (errorCodes.codeOf(first) ||
                                   'STS-SCIMC-0016')
                                : 'STS-SCIMC-0034',
                          [out.message]);
    }
    log.debug("Leaving ScimClients.act(). In " + results.length +
              " cell(s).");
    return out;
  }

  /**
   * Performs one act IN THIS CELL: add-client, update-client,
   * remove-client, issue-certificate, test-connection, reconcile,
   * retry-delivery, retry-dead, purge-dead and deliver-now. `act()` decides
   * which cells an act goes to.
   *
   * @param body - `action` and its members
   * @param context - `actor` and `via`
   * @returns a promise of `{ ok, message, ... }` or a coded refusal
   */
  async actHere(body: Json, context?: Json): Promise<Json> {
    const { log, applications, errorCodes, realms, audit } = this.deps;
    const given = body || {};
    const ctx = context || {};
    const actor = String(ctx.actor || '');
    const action = String(given.action || '');
    log.debug("Entering ScimClients.actHere(). " + action);
    if (ACTIONS.indexOf(action) < 0) {
      log.debug("Leaving ScimClients.actHere(). Unknown action.");
      return this.refusal('STS-SCIMC-0016', ['Unknown action "' + action +
        '". The acts are: ' + ACTIONS.join(', ') + '.']);
    }
    if (action === 'add-client') {
      const identifier = String(given.identifier || '').trim();
      if (!identifier) {
        log.debug("Leaving ScimClients.actHere(). No identifier.");
        return this.refusal('STS-SCIMC-0017', ['A client needs an ' +
                                               'identifier.']);
      }
      const d = this.definitionFrom(given, null);
      const problems = this.writeProblems(d, given);
      if (problems.length) {
        log.debug("Leaving ScimClients.actHere(). Refused.");
        return this.refusal('STS-SCIMC-0017', problems);
      }
      const created = applications().createApplication({
        identifier: identifier,
        name: String(given.name || '').trim() || identifier,
        protocols: [FAMILY], fields: {}, actor: actor });
      if (!created.ok) {
        log.debug("Leaving ScimClients.actHere(). Not created.");
        return this.refusal(errorCodes.codeOf(created) || 'STS-SCIMC-0017',
                            created.errors || []);
      }
      const errors = this.writeDefinition(identifier, d, null, given, actor);
      if (errors.length) {
        applications().deleteApplication(identifier, { actor: actor });
        log.debug("Leaving ScimClients.actHere(). A write was refused.");
        return this.refusal('STS-SCIMC-0017', errors);
      }
      this.changed(identifier, 'was added', actor);
      const row = this.get(identifier);
      log.debug("Leaving ScimClients.actHere(). Added.");
      return { ok: true, client: row,
               message: 'SCIM client ' + identifier + ' is added' +
                        (row && !row.usable ? ', and is not usable yet: ' +
                                              row.problems.join(' ') : '.') };
    }
    if (action === 'retry-delivery') {
      const id = String(given.id || '');
      const result = this.delivery.retry(id, actor, 'SCIM');
      if (result.ok) {
        audit.audit({ action: 'scim-client.queue', category: 'admin',
                      protocol: 'SCIM 2.0', channel: 'internal', actor: actor,
                      target: id, summary: 'A SCIM dead letter was retried: ' +
                                           id });
        this.deliverSoon();
      }
      log.debug("Leaving ScimClients.actHere(). Retried: " + result.ok);
      return result.ok ? { ok: true, message: 'The dead letter is queued ' +
                                              'again.' }
                       : this.refusal(errorCodes.codeOf(result) ||
                                      'STS-SCIMC-0015', [result.message]);
    }
    const id = String(given.id || given.client || '').trim();
    const before = id ? this.get(id) : null;
    if (!before) {
      log.debug("Leaving ScimClients.actHere(). No such client.");
      return this.refusal('STS-SCIMC-0016', ['There is no SCIM client "' +
                                             id + '" in this realm.']);
    }
    if (action === 'update-client') {
      const d = this.definitionFrom(given, before);
      const problems = this.writeProblems(d, given);
      if (problems.length) {
        log.debug("Leaving ScimClients.actHere(). Refused.");
        return this.refusal('STS-SCIMC-0017', problems);
      }
      const errors = this.writeDefinition(before.identifier, d, before, given,
                                          actor);
      if (errors.length) {
        log.debug("Leaving ScimClients.actHere(). A write was refused.");
        return this.refusal('STS-SCIMC-0017', errors);
      }
      if (given.name !== undefined && String(given.name).trim() &&
          String(given.name).trim() !== before.name) {
        const named = applications().updateApplication(before.identifier, {
          attribute: 'appName', mode: 'set', value: String(given.name).trim(),
          actor: actor });
        if (!named.ok) {
          log.debug("Leaving ScimClients.actHere(). The name was refused.");
          return this.refusal(errorCodes.codeOf(named) || 'STS-SCIMC-0017',
                              named.errors || []);
        }
      }
      this.forget(before);
      this.changed(before.identifier, 'was changed', actor);
      const row = this.get(before.identifier);
      log.debug("Leaving ScimClients.actHere(). Changed.");
      return { ok: true, client: row,
               message: 'SCIM client ' + before.name + ' is changed' +
                        (row && !row.usable ? '. It is not usable: ' +
                                              row.problems.join(' ') : '.') };
    }
    if (action === 'remove-client') {
      const gone = applications().deleteApplication(before.identifier,
                                                    { actor: actor });
      if (!gone.ok) {
        log.debug("Leaving ScimClients.actHere(). Not removed.");
        return this.refusal(errorCodes.codeOf(gone) || 'STS-SCIMC-0017',
                            gone.errors || []);
      }
      this.purgeClient(before.identifier);
      this.forget(before);
      this.changed(before.identifier, 'was removed', actor);
      log.debug("Leaving ScimClients.actHere(). Removed.");
      return { ok: true, message: 'SCIM client ' + before.name + ' is ' +
               'removed, with its credentials, queues and links. Nothing at ' +
               'the service provider changed.' };
    }
    if (action === 'issue-certificate') {
      const issued = await this.deps.tlsClientCertificates().issue(
        realms.currentId(), { kind: 'application',
                              application: before.identifier,
                              label: 'SCIM client ' + before.identifier });
      if (!issued.ok) {
        log.debug("Leaving ScimClients.actHere(). Not issued.");
        return this.refusal('STS-SCIMC-0024', issued.errors ||
                            ['The certificate could not be issued.']);
      }
      const pem = [issued.issued.certificatePem]
        .concat(issued.issued.chainPem || []).join('\n');
      const errors = this.writeDefinition(before.identifier,
        Object.assign(this.definitionFrom({}, before),
                      { tlsSource: 'issued', tlsCertificate: pem }),
        before, { tlsPrivateKey: issued.issued.privateKeyPem }, actor);
      if (errors.length) {
        log.debug("Leaving ScimClients.actHere(). Not written.");
        return this.refusal('STS-SCIMC-0024', errors);
      }
      this.forget(before);
      this.changed(before.identifier, 'was issued a TLS client certificate ' +
                   '(serial ' + issued.issued.serialHex + ')', actor);
      log.debug("Leaving ScimClients.actHere(). Issued.");
      return { ok: true, certificate: { subject: issued.issued.subject,
                                        serial: issued.issued.serialHex,
                                        notAfter: issued.issued.notAfter,
                                        rootPem: issued.issued.rootPem },
               message: 'A TLS client certificate was issued to ' +
                        before.identifier + ' by this realm\'s CA. The ' +
                        'service provider must trust the service Root.' };
    }
    if (action === 'test-connection') {
      const disc = await this.discovery(before, true);
      const probe = await this.request(before, 'GET',
        disc.endpoints.User + '?startIndex=1&count=1&attributes=id', null);
      log.debug("Leaving ScimClients.actHere(). Tested.");
      if (!probe.ok) {
        return this.refusal(this.codeFor(probe), ['The service provider ' +
          'refused or did not answer: ' + probe.why]);
      }
      return { ok: true, discovery: { ok: disc.ok, patch: disc.patch,
                                      filter: disc.filter, etag: disc.etag,
                                      endpoints: disc.endpoints,
                                      why: disc.why },
               totalResults: probe.json ? probe.json.totalResults : null,
               message: 'The service provider answered: ' +
                        (disc.ok ? 'PATCH ' + (disc.patch ? 'yes' : 'no') +
                                   ', filter ' + (disc.filter ? 'yes' : 'no') +
                                   ', ETags ' + (disc.etag ? 'yes' : 'no')
                                 : disc.why) + '.' };
    }
    if (action === 'reconcile') {
      if (!before.usable) {
        log.debug("Leaving ScimClients.actHere(). Not usable.");
        return this.refusal('STS-SCIMC-0017', before.problems);
      }
      if (!before.enabled) {
        // Every row it queued would be dead-lettered at the send
        // (STS-SCIMC-0001): a disabled client sends nothing.
        log.debug("Leaving ScimClients.actHere(). Disabled.");
        return this.refusal('STS-SCIMC-0017', ['SCIM client ' +
          before.identifier + ' is disabled; enable it to reconcile.']);
      }
      const result = await this.reconcile(before, actor || 'administrator');
      log.debug("Leaving ScimClients.actHere(). Reconciled.");
      return Object.assign({ message: 'Reconciled: ' + result.users +
        ' user(s) and ' + result.groups + ' group(s) queued, ' +
        result.deprovisioned + ' to deprovision' +
        (result.ok ? '.' : '; ' + result.why) }, result);
    }
    if (action === 'retry-dead' || action === 'purge-dead') {
      const store = this.deliveries.realmMap(realms.currentId());
      const dead: Json[] = [];
      store.forEach(function (row: Json) {
        if (row && row.clientId === before.identifier && row.state === 'dead') {
          dead.push(row);
        }
      });
      dead.forEach((row) => {
        if (action === 'retry-dead') {
          this.delivery.retry(row.id, actor, 'SCIM');
        } else {
          store.delete(row.id);
        }
      });
      audit.audit({ action: 'scim-client.queue', category: 'admin',
                    protocol: 'SCIM 2.0', channel: 'internal', actor: actor,
                    target: before.identifier,
                    summary: dead.length + ' dead letter(s) of SCIM client ' +
                             before.identifier + ' were ' +
                             (action === 'retry-dead' ? 'retried' : 'purged') });
      if (action === 'retry-dead') {
        this.deliverSoon();
      }
      log.debug("Leaving ScimClients.actHere(). " + action);
      return { ok: true, count: dead.length,
               message: dead.length + ' dead letter(s) ' +
                        (action === 'retry-dead' ? 'queued again.'
                                                 : 'purged.') };
    }
    // deliver-now: the pause's run ENDED, as the probe's success ends it
    // (`liftPause()`), or the flush and the other nodes keep the pause.
    this.liftPause(realms.currentId(), before.identifier);
    this.dueNow(before.identifier, realms.currentId());
    this.deliverSoon();
    log.debug("Leaving ScimClients.actHere(). Delivering now.");
    return { ok: true, message: 'The pause is lifted and ' + before.name +
             '\'s queue is being sent now.' };
  }

  /**
   * Makes every pending row of a client due now (the deliver-now act).
   *
   * @param clientId - the client
   * @param realmId - the realm
   */
  dueNow(clientId: string, realmId: string): void {
    const { log, now } = this.deps;
    log.debug("Entering ScimClients.dueNow(). " + clientId);
    const at = now();
    this.deliveries.realmMap(realmId).forEach((row: Json) => {
      if (row && row.clientId === clientId && row.state === 'pending' &&
          Number(row.nextAttemptAt) > at) {
        this.delivery.writeRow(Object.assign({}, row, { nextAttemptAt: at,
                                                        retryAfterMs: 0 }));
      }
    });
    log.debug("Leaving ScimClients.dueNow().");
  }

  // A client gone: its rows, links and state.
  //
  // THESE DELETES ARE NOT MERGED (#2881): `mergePause()` merges two copies
  // of a row and has nothing to say about a row that is gone, so a late
  // copy of the pause row from another node (a flush or an apply in flight
  // when the client was removed) can bring it back. It matters only if a
  // client identifier is used again: the new client would start paused
  // under the old one's run until a success or a deliver-now lifts it.
  private purgeClient(clientId: string): void {
    const { log, realms } = this.deps;
    log.debug("Entering ScimClients.purgeClient(). " + clientId);
    const realmId = realms.currentId();
    const prefix = clientId + '|';
    [this.deliveries, this.links, this.keptOut].forEach(function (store:
                                                                 Json) {
      const map = store.realmMap(realmId);
      const keys: string[] = [];
      map.forEach(function (value: Json, key: string) {
        if (key.indexOf(prefix) === 0) {
          keys.push(key);
        }
      });
      keys.forEach(function (key) {
        map.delete(key);
      });
    });
    this.states.realmMap(realmId).delete(clientId);
    if (this.multi()) {
      this.pauses.realmMap(realmId).delete(clientId);
    }
    log.debug("Leaving ScimClients.purgeClient().");
  }

  // What this process remembers about a client: its discovery and its token.
  private forget(c: Json): void {
    const { log, realms } = this.deps;
    log.debug("Entering ScimClients.forget(). " + c.identifier);
    const prefix = realms.currentId() + '|' + c.identifier;
    Array.from(this.discovered.keys()).forEach((key) => {
      if (key.indexOf(prefix + '|') === 0) {
        this.discovered.delete(key);
      }
    });
    this.tokens.delete(prefix);
    log.debug("Leaving ScimClients.forget().");
  }
}

const slot = new InstanceSlot<ScimClients>(
  'scim/scim_client',
  () => new ScimClients(ScimClients.defaultDeps()),
  ScimClients.wire,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * The outbound SCIM client (#552): the register of `scim-client` application
 * entries, their deliveries, queues and reconciliation.
 *
 * @namespace
 */
export = {
  ScimClients: ScimClients,
  FAMILY: FAMILY,
  ACTIONS: ACTIONS,
  /**
   * Installs the instance the composition root built, and wires it.
   *
   * @param instance - the instance every facade here forwards to
   */
  installInstance: (instance: ScimClients): void => slot.install(instance),
  /**
   * Tells where the instance in use came from.
   *
   * @returns `root`, `default` or `none`
   */
  instanceOrigin: (): string => slot.origin(),
  list: slot.forward('list'),
  get: slot.forward('get'),
  view: slot.forward('view'),
  viewAcrossCells: slot.forward('viewAcrossCells'),
  acrossCells: slot.forward('acrossCells'),
  act: slot.forward('act'),
  reconcile: slot.forward('reconcile'),
  reconcileDue: slot.forward('reconcileDue'),
  sendRow: slot.forward('sendRow'),
  observe: slot.forward('observe'),
  enqueue: slot.forward('enqueue'),
  isClient: slot.forward('isClient'),
  /**
   * The installed instance's delivery queue (its sweep, for a test).
   *
   * @returns the queue
   */
  delivery: (): Json => slot.get().delivery
};
