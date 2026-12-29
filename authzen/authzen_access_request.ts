// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: authzen_access_request.ts
//
// ===========================================================================
// THE AUTHZEN ACCESS REQUEST AND APPROVAL PROFILE (#1180), AND ITS CALLBACK
// COMPANION: THIS SERVICE AS THE PROFILE'S ACCESS REQUEST SERVICE AS WELL AS
// ITS PDP. rcbj's decisions of 2026-10-30 on #1180 are the design:
//
//   1. **THE POLICY MARKS A DENIAL REQUESTABLE**, by the XACML advice
//      `urn:sts:xacml:advice:access-request` on a Deny. Its assignments
//      (`ADVICE_PREFIX` + a name) say who approves — `approver-role`,
//      `approver-group`, `approver-owners` (the resource application's
//      owners, `common/ownership.ts`) — the longest approval
//      (`max-approval-seconds`), whether emergency access is allowed
//      (`emergency`), which context members bind (`context-member`), and
//      the `template` and `reason` the denial carries. No advice, no
//      request: a denial is an ordinary `false`. There is no per-realm or
//      per-application switch beyond `authzen.accessRequests` itself.
//   2. **WHO MAY APPROVE IS ASKED OF THE PDP**: the access-control policy,
//      resource `authzen-access-request`, action `approve-access-request`,
//      with the approver, the requester, the subject and the tuple as
//      facts (`common/access_gate.ts`'s `accessRequestObject`). So
//      self-approval and separation of duties are XACML rules — the
//      built-in document's fourth rule — and never an `if` here. What this
//      file computes is who is ELIGIBLE (the advice's role, group or
//      owners), which is routing — who is mailed, whose portal lists it —
//      and a fact the rule reads.
//   3. **APPROVERS ACT IN THE PORTAL AND THE CONSOLE**: `decide()` is the
//      one door both reach (`portal/portal_access_requests.ts` through
//      `/account-api`, `authzen/authzen_admin.ts` through `/admin-api`), and
//      approvers are mailed through the mail channel. A revocation from
//      either door (#1203) mails the requester the same way, at the address
//      on their own entry and with no link. The portal lists only the live
//      approvals that person gave, and revokes only those: a revocation on
//      the portal's door by anybody but the approval's own approver is
//      refused (`STS-AUTHZEN-0141`). A revocation is asked as its own
//      action, `revoke-access-request`; a repository policy that never
//      names that action is asked `approve-access-request` instead, so a
//      deployment's own policy decides a revocation as it always did.
//   4. **CALLBACK IS IN THE FIRST BUILD**, to a URL registered for the
//      requester (rcbj's decision 4: an application's
//      `appAuthzenCallbackUri`, or a person's or service account's
//      `stsAuthzenCallbackUri`, each written by an administrator) and never
//      one taken from the request alone, under the outbound policy every
//      other delivery takes (`federation_http.deliverJson()`): https
//      verified, no redirect, the internal-address refusal, the kill
//      switch. `federation/CLAUDE.md` carries its row among the URLs this
//      service dials. A failed delivery is retried by this file's own
//      scheduler job, up to a bound snapshotted onto the task, the wait
//      doubling from the backoff up to a day. A finished task is kept past
//      its retention while its delivery is still being tried, never past
//      the bound's last attempt.
//
// ---------------------------------------------------------------------------
// THE INVARIANT THAT GOVERNS EVERYTHING BELOW: AN APPROVAL NEVER TURNS A
// DENIAL INTO A PERMIT BY ITSELF. Approved, a task hands the PEP an
// `approval` to carry on its next evaluation; that evaluation is a NEW
// decision by the realm's root policy, and the approval reaches it only as
// three TRUSTED facts in the environment (`urn:sts:xacml:authzen:
// approval-id`, `:approved-until`, `:approver`) written after `verify()`
// found it — signed by nobody but this realm's store, within its
// `approved_until`, not revoked, presented by the caller it was issued to,
// for the application it was issued for, and the tuple an exact match
// (the profile's structural comparison). A policy that ignores those facts
// denies exactly as it did; a policy that requires them permits only an
// approved tuple. The values a PEP sends in `context.approval` beside the
// id are never believed, except `state` (#1204): a signed approval is
// verified, and a bad signature is not an approval, but the store still
// decides revocation and expiry. A state with no row is not an approval.
//
// THE BINDING. A requestable denial carries a `binding_token`: a JWS this
// realm signs (`oauth2.ts`'s `signPublishedDocument()`, the one signer of a
// published document) over the denied tuple — subject, resource and action
// whole (less `subject.properties.act`, the profile's exclusion), the
// context members the advice named, the caller, the application and the
// advice's approval terms — and `binding_hash`, the base64url SHA-256 of
// the RFC 8785 canonical JSON of `{ subject, resource, action, context }`
// (`stsCrypto.jcsCanonicalJson`). Inline claims stay, which is the form
// the profile recommends; the hash is what a verifier may check instead,
// including a token that carries the hash and omits the inline tuple. The
// token is audienced to this realm's access request endpoint and expires
// with the denial. It is the by-value form an independent service requires
// and a same-service one may still issue.
//
// THE SAME DENIAL IS ALSO A ROW (#1204), keyed by `evaluation_id`, in
// `authzen.accessRequestDenials`. This process is the PDP and the access
// request service together, so a submission may name the denial by
// `evaluation_id` and the echoed `expires_at` and omit the token. When the
// token is present it is authoritative and the id is only checked against
// it. The row outlives the denial by the skew and a day, so an expired
// denial is still told from one this realm never issued. The approval is
// by reference and by value: the task is a store row, looked up by
// `approval.id`, and `approve()` also signs `approval.state`. Revoking one
// is still a write.
//
// THE SUBMISSION SCHEMA (#1204). A requestable denial carries
// `request_schema_url`, the same origin as its `endpoint`
// (`GET /access/v1/access-requests/schema`). The document is JSON
// Schema draft 2020-12 and describes the augmentations
// `requestedAccess()` accepts: `context.business_justification`,
// `requested_access.requested_until` and
// `requested_access.emergency`, and that emergency requires the
// justification. None of them is required on an ordinary submission,
// and the schema is not a second validator. This service hosts no
// form of its own there: see THE HOSTED FORM below for `form_url`.
// `display` (#1204) is a hint for a person, never bound or read back: see
// THE DISPLAY HINTS below.
//
// THE TASK is a row of the per-realm store `authzen.accessRequests`:
// `pending`, then exactly once one of `approved`, `denied`, `expired`,
// `cancelled`, `failed` — every transition one audit row. `failed` (#1202)
// is a workflow step that cannot complete: an approval that could not be
// stored (`STS-AUTHZEN-0142`), or approvers the advice named who resolve,
// certainly, to nobody (`STS-AUTHZEN-0143`, noticed by the job). Expiry is the
// scheduler job `authzen.access-requests` (rcbj's rule on periodic work):
// a pending task past its `expires_at` is moved to `expired` (and its
// callback sent), a finished one is removed a day after it finished, or
// after its approval ran out if that is later, and a callback whose last
// attempt failed in a way that can succeed is sent again. A read checks the
// deadline itself, so an expired task never answers pending whenever the
// job last ran.
//
// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50): `AccessRequests` takes what it uses through
// its constructor; the stores are declared at module scope, because a store
// becomes per realm at its declaration (`tests/realm_isolation.js`). A
// LIBRARY: it registers no route — `authzen.ts` carries the four — and its
// job is registered when the composition root installs the instance.
// ===========================================================================

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import realms = require('../common/realms');
import writeScope = require('../persistence/write_scope');
import stsCrypto = require('../common/crypto');
// The lexical spaces of an advice's values (`termsOf()`). A leaf the
// mapping already loads.
import datatypes = require('../xacml/xacml_datatypes');
import authzenModel = require('./authzen_model');
import HttpStatus = require('../common/http_status');

const { log } = helpers;

type Json = any;
type Req = import('express').Request;
type Res = import('express').Response;

// THE ADVICE that marks a denial requestable, and its assignments' prefix.
const ADVICE_ID = 'urn:sts:xacml:advice:access-request';
const ADVICE_PREFIX = ADVICE_ID + ':';

// The capability the metadata names while this is on.
const CAPABILITY = 'urn:openid:authzen:capability:access-request';

// The request endpoint, under the realm's prefix, and the submission
// schema beside it. The schema path is registered before `/:id`, or
// Express would read "schema" as a task id.
const REQUESTS_PATH = '/access/v1/access-requests';
const SCHEMA_PATH = REQUESTS_PATH + '/schema';
// THE HOSTED FORM AND THE TICKET (#1204): a portal page, so the person
// signs in there and the page is the portal's static surface.
const FORM_PATH = '/portal/access-request';
// The most of a person's own requests the page lists.
import AuthzenProperties = require('./properties');
const MAX_MINE = AuthzenProperties.MAX_MINE;
// THE CATALOG COMPANION (#1204): a denial's Catalogs Document, and the one
// catalog under it, the entitlements the policy's advice lists.
const CATALOGS_PATH = REQUESTS_PATH + '/catalogs';
const ENTITLEMENT_POINTER = '/requested_access/entitlement';
// THE DEPENDENT FIELD (#2022, the CATALOG companion's `scope_params`,
// rcbj 2026-12-19): a second catalog, scoped by the entitlement chosen,
// and the one scope parameter this service accepts.
const SCOPE_POINTER = '/requested_access/entitlement_scope';
const SCOPE_PARAM = 'entitlement';
// THE BULK COMPANION (#1204): a bundle's id prefix and its index key.
const BUNDLE_PREFIX = 'arb_';
const BUNDLE_KEY = 'bundle:';
// THE ACTOR COMPANION (#1204): the deepest actor chain read, and the
// longest of its identifiers.
const MAX_ACT_DEPTH = 8;
const MAX_URL = AuthzenProperties.MAX_URL;
// A Catalog Endpoint page's default and largest size (the draft's section
// 7: the endpoint MAY clamp `limit`).
const CATALOG_PAGE = AuthzenProperties.CATALOG_PAGE;
const CATALOG_PAGE_MAX = AuthzenProperties.CATALOG_PAGE_MAX;

// The access-control question (`common/access_gate.ts`).
const GATE_RESOURCE = 'authzen-access-request';
const GATE_ACTION = 'approve-access-request';
// A revocation's own action (#1203). The built-in document permits it
// wherever it permits an approval; a repository policy that never names it
// is asked GATE_ACTION instead, so an existing policy decides a revocation
// as it did before the action existed.
const GATE_REVOKE_ACTION = 'revoke-access-request';

// The lifecycle, the first status the only one that is not terminal, and
// the CALLBACK companion's event names, which are the terminal statuses:
// the model's Task Handle (`models/authzen/authzen_members.tsp`, #1579).
// `partial` is a BULK Task Handle's aggregate only (#1204): no single
// task is ever partial, so it is neither a task's status nor an event.
const STATES = Object.freeze(authzenModel.valuesOf('task-handle', 'status')
  .filter(function (one: string): boolean {
    return one !== 'partial';
  }));
const EVENTS = Object.freeze(STATES.slice(1));

// The context members that are the profile's machinery, never part of the
// authorization-relevant context and never bound.
const MACHINERY = Object.freeze(['access_request', 'evaluation_id',
  'evaluated_at', 'reason', 'approval', 'application',
  'supported_obligations']);

// How long a finished task is kept for the PEP to read it (the profile's
// SHOULD: at least 24 hours after it reached a terminal status).
const RETENTION_S = AuthzenProperties.RETENTION_S;

// The scope of a task's one decision claim (#1590).
const DECISION_CLAIM_SCOPE = 'authzen.access-request';
// The claim on a bulk request's callback's first attempt for one aggregate
// status (#2022): the bundle id and the event.
const BUNDLE_CALLBACK_CLAIM_SCOPE = 'authzen.bundle-callback';
// A standing subscription's first attempt for an event (#2022).
const STANDING_CALLBACK_CLAIM_SCOPE = 'authzen.standing-callback';
// An access request's Shared Signals event, sent once per status (#2022).
const SIGNAL_CLAIM_SCOPE = 'authzen.access-request-signal';
// An actor assertion is spent once (#2022), by its issuer and `jti`.
const ASSERTION_CLAIM_SCOPE = 'authzen.actor-assertion';
// The truststore use case an actor assertion is verified under (#2022).
const ASSERTION_USE_CASE = 'authzen-actor-assertion';
// The longest an actor assertion may live, `exp` - `iat`, in seconds, and
// the longest one may be (#2022): an assertion is a one-time proof made
// for one submission, not a credential to keep.
const ASSERTION_MAX_LIFETIME_S = AuthzenProperties.ASSERTION_MAX_LIFETIME_S;
const ASSERTION_MAX_CHARS = AuthzenProperties.ASSERTION_MAX_CHARS;
// How long after a request finished the job still sends its Shared Signals
// event when the first try could not be claimed (#2022), seconds.
const SIGNAL_WINDOW_S = AuthzenProperties.SIGNAL_WINDOW_S;
const COMPACT_JWS = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;

// The clock skew a submission's freshness tolerates (the profile's typical
// 30 seconds).
const SKEW_S = AuthzenProperties.SKEW_S;

// The most of anything one row carries, and the most approvers one task
// mails.
const MAX_ID = AuthzenProperties.MAX_ID;
const MAX_TEXT = AuthzenProperties.MAX_TEXT;
const MAX_LIST = AuthzenProperties.MAX_LIST;
const MAX_MAILED = AuthzenProperties.MAX_MAILED;
const MAX_CALLBACKS = AuthzenProperties.MAX_CALLBACKS;

// The scheduler job.
const JOB = 'authzen.access-requests';
const JOB_EVERY_MS = AuthzenProperties.JOB_EVERY_MS;

// The longest wait between two callback attempts: the backoff doubles
// from the configured one up to this (#1202).
const BACKOFF_CAP_S = AuthzenProperties.BACKOFF_CAP_S;

// The longest an attempt is held in flight, and the least.
const INFLIGHT_MIN_S = AuthzenProperties.INFLIGHT_MIN_S;

// The index row of every pending task (`awaiting()`), and the prefix of a
// row per approver (`grantedBy()`): each a list of task ids, so a portal
// page reads its own rows rather than the store.
const PENDING_KEY = 'pending:tasks';
const APPROVER_PREFIX = 'approver:';

// A callback POST that is already running, keyed by realm and task id. A
// Promise cannot be stored on the row. `resetForTests()` clears it.
const flights = new Map<string, Promise<boolean>>();

// The realms whose denial store was last seen full, so the full store is
// logged when it fills and when it has room again, not per denial (#1204).
const denialsFull = new Set<string>();

// ---------------------------------------------------------------------------
// THE STORES, per realm at their declaration and persisted, so a task
// survives a restart in product mode and every request worker reads the
// same one (the minted-row rule of persistence/CLAUDE.md). A row is JSON
// and an in-place edit is re-set (`save()`). No bearer value is a key: the
// index holds an approval id, an idempotency key and a binding token's jti
// as their SHA-256 (`stsCrypto.credentialDigest()`) — and, since 2026-11-16,
// each subject's tasks, under the SHA-256 of the subject id as the PEP sent
// it (*THE SUBJECT INDEX*, below).
// ---------------------------------------------------------------------------
//
// TWO NODES' COPIES OF A TASK ARE MERGED (#1590): a decision at one node and
// a callback's write-back or another decision at the other each wrote the
// whole row, and the later flush won, so a deny answered OK could be
// overturned into an approval, and a revocation undone. `mergeTasks()`:
// a finished task beats a pending one, a decision made under the task's
// claim beats one that was not, and of two unclaimed the one that grants
// nothing; a revocation is final; the delivery that went further stands.
// A hot path (every row a flush writes): no Entering/Leaving pair.
const tasks = realms.map({
  persist: 'authzen.accessRequests',
  mergeRow: function (mine: Json, theirs: Json): Json {
    return AccessRequests.mergeTasks(mine, theirs);
  },
  mergeOnApply: true,
  expiresAt: function (row: Json): number | null {
    const until = row && typeof row === 'object' ? Number(row.keepUntil) : 0;
    return until > 0 ? (until + 3600) * 1000 : null;
  }
});
const index = realms.map({ persist: 'authzen.accessRequestIndex',
                           expiresAt: realms.expiryField('until', 1000) });
// A requestable denial, keyed by evaluation_id (#1204). It outlives the
// denial (keepUntil is the deadline, the skew and a day) so a submission
// after the window is expired rather than unknown. A hot path of a flush,
// the same as `tasks`: no Entering/Leaving pair.
const denials = realms.map({
  persist: 'authzen.accessRequestDenials',
  expiresAt: function (row: Json): number | null {
    const until = row && typeof row === 'object' ? Number(row.keepUntil) : 0;
    return until > 0 ? until * 1000 : null;
  }
});

// The parts of a `realms.map()` store this module uses.
interface Store {
  readonly size?: number;
  get(key: string): any;
  set(key: string, value: any): unknown;
  delete(key: string): boolean;
  forEach(fn: (value: any, key: string) => void): void;
}

// An access request's approval terms, read off the advice.
interface Terms {
  roles: string[];
  groups: string[];
  owners: boolean;
  maxSeconds: number;
  emergency: boolean;
  contextMembers: string[];
  template: string;
  reason: string;
  // The advice's own display text (#1204), sent verbatim while
  // `authzen.accessRequestDisplay` is on. Present only when the advice
  // gives it, so a binding_token's terms are unchanged otherwise.
  displayTitle?: string;
  displayDescription?: string;
  // The entitlements the advice lists (#1204, the CATALOG companion),
  // `{ value, label }`. Present only when the advice names any, so a
  // binding_token's terms are unchanged otherwise.
  // The dependent catalog (#2022, `scope_params`): items of one
  // entitlement each, `entitlement-scope` = `entitlement|value|label`.
  entitlementScopes?: { entitlement: string; value: string;
                        label: string }[];
  entitlements?: { value: string; label: string; risk?: string;
                   owner?: string }[];
  // The advice asked that the owners of a verified actor be approvers too
  // (#2022, the ACTOR companion's routing). Present only when it does.
  actorOwners?: boolean;
}

// An approver, as the two doors name one.
interface Approver {
  // Who decides, as this realm knows them: a person's username here, or the
  // `urn:uuid:` subject of one who is of another realm
  // (`common/caller_identity.ts`). Every lookup and comparison is by this.
  username: string;
  // How a page names them, and the actor of an audit row, where those are
  // not `username`.
  label?: string;
  actor?: string;
  // `portal` or `admin-api`.
  door: string;
  // The roles the door established (the management API's), unioned in by
  // the access PEP.
  roles?: string[];
}

// What `verify()` answers about a presented approval.
interface Verdict {
  ok: boolean;
  reason: string;
  task?: Json;
}

interface AccessRequestDeps {
  log: typeof log;
  config: any;
  audit: any;
  errorCodes: any;
  realms: any;
  helpers: any;
  tasks: Store;
  index: Store;
  denials: Store;
  now: () => number;
  // Loaded when used, never at load: each is far up a chain this library
  // must not load early.
  loadOauth2(): any;
  loadGate(): any;
  loadRoles(): any;
  loadOwnership(): any;
  loadApplications(): any;
  loadAdmin(): any;
  loadMailUses(): any;
  loadFedHttp(): any;
  loadScheduler(): any;
  loadAccessPep(): any;
  loadI18n(): any;
  loadClaims(): any;
  loadWriteScope(): any;
  // Shared Signals' relay (#2022), a library read from the cache.
  loadSignals(): any;
}

/**
 * Formats epoch milliseconds as an RFC 3339 instant, to the second.
 *
 * @param ms - epoch milliseconds
 * @returns the instant, `Z`
 */
function instant(ms: number): string {
  log.debug("Entering instant().");
  log.debug("Leaving instant().");
  return new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z');
}

/**
 * Tells whether a value is a JSON object (not an array, not null).
 *
 * @param value - the value
 * @returns true for an object
 */
function isObject(value: unknown): boolean {
  log.debug("Entering isObject().");
  log.debug("Leaving isObject().");
  return !!value && typeof value === 'object' && !Array.isArray(value);
}

/**
 * The profile's access requests: the requestable denial, the submission,
 * the task, the approval, its verification at re-evaluation, the expiry
 * job and the callback.
 */
class AccessRequests {
  /**
   * Builds the module over its dependencies.
   *
   * @param deps - the logger, settings, audit log, error codes, realms,
   *   helpers, the three stores, a clock, and lazy loaders
   */
  // The task whose decision claim this process holds while the act runs:
  // `finish()` marks the decision as made under it (`decidedOnce`). The act
  // is synchronous, so nothing else runs between the set and the clear.
  private claimHeld = '';

  constructor(private readonly deps: AccessRequestDeps) {
    deps.log.debug("Entering AccessRequests.constructor().");
    deps.log.debug("Leaving AccessRequests.constructor().");
  }

  /**
   * Merges two nodes' copies of one task (#1590), the same from either side
   * and from any grouping of three or more (associative):
   *
   * * WHICH TASK STANDS is decided over its identity alone — the finished
   *   over the pending; of two finished, the one decided under the task's
   *   claim, then the one that grants nothing, then the earlier, then a
   *   fixed order of statuses, then the identity's text. What the merge
   *   itself carries (below) is left out, so a merged copy ranks as the
   *   copy it came from.
   * * REVOCATIONS are kept whichever copy stands: every approval id's
   *   earliest `revokedAt` from every copy, before the subject's deletion.
   *   The standing approval's is on it; any other's in `revokedApprovals`.
   * * THE SIGNED APPROVAL (`approval.state`) likewise, per approval id: the
   *   standing approval's on it, any other's in `approvalStates`.
   * * A DELETED SUBJECT (`subjectForgottenAt`, the earliest) revokes the
   *   standing approval at that instant, derived and never recorded, so an approval decided at another
   *   node while the person was deleted here is not live (#1612).
   * * CALLBACK DELIVERIES are kept per status they were made for
   *   (`forStatus`), the one that went further; the standing status's is
   *   `callbackDelivery`, the others in `otherDeliveries`. A delivery of
   *   one status is never taken for another's.
   *
   * @param mine - this process's copy
   * @param theirs - the other copy
   * @returns the task that stands
   */
  static mergeTasks(mine: Json, theirs: Json): Json {
    // A HOT PATH (every flush of a task): no Entering/Leaving pair.
    if (!mine || !theirs || typeof mine !== 'object' ||
        typeof theirs !== 'object') {
      return mine || theirs;
    }
    const base = AccessRequests.taskRank(mine) >=
      AccessRequests.taskRank(theirs) ? mine : theirs;
    const out: Json = Object.assign({}, base);
    delete out.revokedApprovals;
    delete out.otherDeliveries;
    delete out.callbackDelivery;
    delete out.bundleDeliveries;
    delete out.signalled;
    // The statuses whose Shared Signals event went (#2022): either copy's.
    const signalled: string[] = [];
    [mine, theirs].forEach(function (t: Json): void {
      Object.keys((t && t.signalled) || {}).forEach(function (k: string) {
        if (signalled.indexOf(k) < 0) {
          signalled.push(k);
        }
      });
    });
    if (signalled.length) {
      out.signalled = {};
      signalled.sort().forEach(function (k: string) {
        out.signalled[k] = true;
      });
    }
    // Revocations, by approval id: the earliest.
    const revoked: Json = {};
    const forgotten = [mine, theirs].map(function (t: Json): number {
      return Number(t.subjectForgottenAt) || 0;
    }).filter(function (n: number): boolean {
      return n > 0;
    });
    const noteRevoked = function (id: unknown, at: unknown): void {
      const when = Number(at) || 0;
      if (!id || when <= 0) {
        return;
      }
      const key = String(id);
      revoked[key] = revoked[key] ? Math.min(revoked[key], when) : when;
    };
    [mine, theirs].forEach(function (t: Json): void {
      // A revocation at the instant of the copy's own deletion is the
      // deletion's (derived below), not one recorded by an act.
      if (t.approval && typeof t.approval === 'object' &&
          Number(t.approval.revokedAt) !== Number(t.subjectForgottenAt)) {
        noteRevoked(t.approval.id, t.approval.revokedAt);
      }
      const more = t.revokedApprovals;
      if (more && typeof more === 'object') {
        Object.keys(more).forEach(function (id: string): void {
          noteRevoked(id, more[id]);
        });
      }
    });
    if (forgotten.length) {
      out.subjectForgottenAt = Math.min.apply(null, forgotten);
      // A revocation at or after the deletion is the deletion's: it is not
      // recorded, whichever grouping met it, so the record is the same.
      Object.keys(revoked).forEach(function (id: string): void {
        if (revoked[id] >= out.subjectForgottenAt) {
          delete revoked[id];
        }
      });
    }
    // THE SIGNED APPROVAL (`approval.state`, R9): written after the
    // approval when the realm's keys are in the HSM
    // (`approvalStateLater()`), so one copy of an approval may carry it and
    // the other not. Kept per approval id, whichever copy stands.
    const states: Json = {};
    const noteState = function (id: unknown, state: unknown): void {
      if (!id || typeof state !== 'string' || !state) {
        return;
      }
      const key = String(id);
      if (!states[key] || state > states[key]) {
        states[key] = state;
      }
    };
    [mine, theirs].forEach(function (t: Json): void {
      if (t.approval && typeof t.approval === 'object') {
        noteState(t.approval.id, t.approval.state);
      }
      const more = t.approvalStates;
      if (more && typeof more === 'object') {
        Object.keys(more).forEach(function (id: string): void {
          noteState(id, more[id]);
        });
      }
    });
    delete out.approvalStates;
    if (out.approval && typeof out.approval === 'object') {
      const approval = Object.assign({}, out.approval);
      delete approval.revokedAt;
      delete approval.state;
      if (states[String(approval.id)]) {
        approval.state = states[String(approval.id)];
      }
      // The deletion revokes the approval that STANDS, derived here and
      // never recorded as a revocation: the deletion is carried, so it is
      // derived again whichever approval stands after a later merge.
      const ends = [Number(revoked[String(approval.id)]) || 0,
                    Number(out.subjectForgottenAt) || 0]
        .filter(function (n: number): boolean {
          return n > 0;
        });
      if (ends.length) {
        approval.revokedAt = Math.min.apply(null, ends);
      }
      out.approval = approval;
    }
    const others: Json = {};
    Object.keys(revoked).sort().forEach(function (id: string): void {
      if (!out.approval || String(out.approval.id) !== id) {
        others[id] = revoked[id];
      }
    });
    if (Object.keys(others).length) {
      out.revokedApprovals = others;
    }
    const otherStates: Json = {};
    Object.keys(states).sort().forEach(function (id: string): void {
      if (!out.approval || String(out.approval.id) !== id) {
        otherStates[id] = states[id];
      }
    });
    if (Object.keys(otherStates).length) {
      out.approvalStates = otherStates;
    }
    // Callback deliveries, by the status each was made for.
    const deliveries: Json = {};
    const noteDelivery = function (d: Json, status: unknown): void {
      if (!d || typeof d !== 'object') {
        return;
      }
      const key = String(d.forStatus || status || '');
      const held = deliveries[key];
      if (!held || AccessRequests.deliveryRank(d) >
                   AccessRequests.deliveryRank(held)) {
        deliveries[key] = d;
      }
    };
    [mine, theirs].forEach(function (t: Json): void {
      noteDelivery(t.callbackDelivery, t.status);
      const more = t.otherDeliveries;
      if (more && typeof more === 'object') {
        Object.keys(more).forEach(function (status: string): void {
          noteDelivery(more[status], status);
        });
      }
    });
    if (deliveries[String(out.status)]) {
      out.callbackDelivery = deliveries[String(out.status)];
    }
    const otherDeliveries: Json = {};
    Object.keys(deliveries).sort().forEach(function (status: string): void {
      if (status !== String(out.status)) {
        otherDeliveries[status] = deliveries[status];
      }
    });
    if (Object.keys(otherDeliveries).length) {
      out.otherDeliveries = otherDeliveries;
    }
    // A BULK REQUEST'S DELIVERIES (#2022), on its first item's row: per
    // aggregate status, the one that went further.
    const bundled: Json = {};
    [mine, theirs].forEach(function (t: Json): void {
      const more = t.bundleDeliveries;
      if (more && typeof more === 'object') {
        Object.keys(more).forEach(function (status: string): void {
          const d = more[status];
          if (d && typeof d === 'object' &&
              (!bundled[status] || AccessRequests.deliveryRank(d) >
                                   AccessRequests.deliveryRank(
                                     bundled[status]))) {
            bundled[status] = d;
          }
        });
      }
    });
    if (Object.keys(bundled).length) {
      const ordered: Json = {};
      Object.keys(bundled).sort().forEach(function (status: string): void {
        ordered[status] = bundled[status];
      });
      out.bundleDeliveries = ordered;
    }
    return AccessRequests.canonical(out) === AccessRequests.canonical(base)
      ? base : out;
  }

  // The fixed order of statuses that breaks a tie of equal rank and equal
  // finish (#1590): the one granting least first.
  private static readonly STATUS_ORDER = ['approved', 'expired',
                                          'cancelled', 'denied'];

  /**
   * A task's rank in the merge: decided over its identity alone, never over
   * what the merge carries (`mergeTasks()`), so it is a total order and the
   * merge is associative.
   *
   * @param t - a copy of a task
   * @returns the rank, compared as text
   */
  static taskRank(t: Json): string {
    // A HOT PATH (every merge): no Entering/Leaving pair.
    const finished = t.status && t.status !== 'pending' ? 1 : 0;
    const claimed = finished && t.decidedOnce ? 1 : 0;
    const grantsNothing = finished && t.status !== 'approved' ? 1 : 0;
    // Earlier finished first: the larger the later key, the earlier.
    const early = finished
      ? String(9999999999 - (Number(t.finishedAt) || 0)).padStart(10, '0')
      : '0000000000';
    const order = AccessRequests.STATUS_ORDER.indexOf(String(t.status)) + 1;
    const identity: Json = Object.assign({}, t);
    delete identity.revokedApprovals;
    delete identity.otherDeliveries;
    delete identity.callbackDelivery;
    delete identity.bundleDeliveries;
    delete identity.signalled;
    delete identity.subjectForgottenAt;
    delete identity.approvalStates;
    if (identity.approval && typeof identity.approval === 'object') {
      identity.approval = Object.assign({}, identity.approval);
      delete identity.approval.revokedAt;
      delete identity.approval.state;
    }
    return [finished, claimed, grantsNothing].join('') + early +
      String(order) + '|' + AccessRequests.canonical(identity);
  }

  /**
   * How far a callback delivery went: delivered, then failed, then the
   * attempts made, then its text.
   *
   * @param d - a delivery record
   * @returns the rank, compared as text
   */
  static deliveryRank(d: Json): string {
    // A HOT PATH (every merge): no Entering/Leaving pair.
    if (!d || typeof d !== 'object') {
      return '';
    }
    const final = d.state === 'delivered' ? 2 : d.state === 'failed' ? 1
                                                                   : 0;
    const tries = Array.isArray(d.attempts) ? d.attempts.length : 0;
    return String(final) + String(tries).padStart(6, '0') + '|' +
      AccessRequests.canonical(d);
  }

  /**
   * The dependencies built from the real modules.
   *
   * @returns the dependencies
   */
  static defaultDeps(): AccessRequestDeps {
    log.debug("Entering AccessRequests.defaultDeps().");
    const lazy = function (name: string, path: string): () => any {
      log.debug("Entering lazy(). " + name);
      log.debug("Leaving lazy().");
      return function (): any {
        log.debug("Entering " + name + "().");
        log.debug("Leaving " + name + "().");
        return require(path);
      };
    };
    log.debug("Leaving AccessRequests.defaultDeps().");
    return {
      log: log,
      config: require('../common/config'),
      audit: require('../common/audit'),
      errorCodes: require('../common/error_codes'),
      realms: realms,
      helpers: helpers,
      tasks: tasks,
      index: index,
      denials: denials,
      // A hot path (every read of a task asks the clock): no
      // Entering/Leaving pair.
      now: function (): number {
        return Date.now();
      },
      loadOauth2: lazy('loadOauth2', '../oauth-oidc/oauth2'),
      loadGate: lazy('loadGate', '../common/access_gate'),
      loadRoles: lazy('loadRoles', '../common/roles'),
      loadOwnership: lazy('loadOwnership', '../common/ownership'),
      loadApplications: lazy('loadApplications', '../common/applications'),
      loadAdmin: lazy('loadAdmin', './authzen_admin'),
      loadMailUses: lazy('loadMailUses', '../common/mail_uses'),
      loadFedHttp: lazy('loadFedHttp', '../federation/federation_http'),
      loadScheduler: lazy('loadScheduler', '../cluster/scheduler'),
      loadAccessPep: lazy('loadAccessPep', '../xacml/xacml_access_pep'),
      // The catalogs `display` is drawn from (#1204). A leaf.
      loadI18n: lazy('loadI18n', '../common/i18n'),
      // The cluster's one-decision claims (#1590), and the request's unit.
      loadClaims: lazy('loadClaims', '../cluster/cluster_claims'),
      loadWriteScope: lazy('loadWriteScope', '../persistence/write_scope'),
      loadSignals: lazy('loadSignals', '../ssf/service_signals')
    };
  }

  // -------------------------------------------------------------------------
  // SETTINGS
  // -------------------------------------------------------------------------
  /**
   * Whether the profile answers in this realm (`authzen.accessRequests`).
   *
   * @returns true unless switched off
   */
  enabled(): boolean {
    const { log, config } = this.deps;
    log.debug("Entering AccessRequests.enabled().");
    log.debug("Leaving AccessRequests.enabled().");
    return config.value('authzen.accessRequests') !== false;
  }

  // -------------------------------------------------------------------------
  // THE DISPLAY HINTS (#1204; the profile's sections 5.1, 7.1 and 11.11).
  // Hints for a person, never policy (13.4): nothing reads them back, they
  // are not bound and a submission never echoes them. They name no
  // approver, role, group, policy or tuple (19, and 13.3.3).
  // -------------------------------------------------------------------------
  /**
   * Whether the display hints are sent (`authzen.accessRequestDisplay`).
   *
   * @returns true when on
   */
  displays(): boolean {
    const { log, config } = this.deps;
    log.debug("Entering AccessRequests.displays().");
    log.debug("Leaving AccessRequests.displays().");
    return config.value('authzen.accessRequestDisplay') === true;
  }

  /**
   * The languages a request's `Accept-Language` asks for, best first.
   *
   * @param req - the request, or nothing
   * @returns canonical tags
   */
  languagesOf(req: Req | null | undefined): string[] {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.languagesOf().");
    const header = req && req.headers
      ? req.headers['accept-language'] : '';
    if (!header) {
      log.debug("Leaving AccessRequests.languagesOf(). None asked.");
      return [];
    }
    let out: string[] = [];
    try {
      out = this.deps.loadI18n().acceptLanguage(String(header));
    } catch (e) {
      // A header that cannot be read asks for nothing: English.
      log.debug("Caught in AccessRequests.languagesOf(): " +
                ((e && e.message) || e));
      out = [];
    }
    log.debug("Leaving AccessRequests.languagesOf(). " + out.join(' '));
    return out;
  }

  /**
   * A translator for those languages, English when nothing answers.
   *
   * @param languages - canonical tags, best first
   * @returns the translator, or null when none can be built
   */
  private translatorFor(languages: string[]): Json {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.translatorFor().");
    let out: Json = null;
    try {
      out = this.deps.loadI18n().translator(languages || []);
    } catch (e) {
      // No catalog: no display. The hints are optional (5.1, 7.1).
      log.debug("Caught in AccessRequests.translatorFor(): " +
                ((e && e.message) || e));
      out = null;
    }
    log.debug("Leaving AccessRequests.translatorFor(). " + !!out);
    return out;
  }

  /**
   * A requestable denial's `display`: the advice's own text when it gave
   * any, else the service's, in the asked language.
   *
   * @param terms - the advice's terms
   * @param languages - the evaluation request's languages
   * @returns `{ title, description }`, or null when off
   */
  denialDisplay(terms: Terms, languages: string[]): Json | null {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AccessRequests.denialDisplay().");
    if (!self.displays()) {
      log.debug("Leaving AccessRequests.denialDisplay(). Off.");
      return null;
    }
    const t = (terms.displayTitle && terms.displayDescription)
      ? null : self.translatorFor(languages);
    const title = terms.displayTitle ||
      (t ? String(t.text('authzenDisplay.denialTitle')) : '');
    const description = terms.displayDescription ||
      (t ? String(t.text('authzenDisplay.denialDescription')) : '');
    const out: Json = {};
    if (title) {
      out.title = title;
    }
    if (description) {
      out.description = description;
    }
    log.debug("Leaving AccessRequests.denialDisplay().");
    return Object.keys(out).length ? out : null;
  }

  /**
   * A Task Handle's `display`, for its status, in the asked language.
   *
   * @param status - the task's status
   * @param languages - the caller's languages
   * @returns `{ title, description }`, or null when off
   */
  taskDisplay(status: string, languages: string[]): Json | null {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AccessRequests.taskDisplay(). " + status);
    if (!self.displays() || STATES.indexOf(status) < 0) {
      log.debug("Leaving AccessRequests.taskDisplay(). Off.");
      return null;
    }
    const t = self.translatorFor(languages);
    if (!t) {
      log.debug("Leaving AccessRequests.taskDisplay(). No catalog.");
      return null;
    }
    const out = {
      title: String(t.text('authzenDisplay.taskTitle',
                           { status: status })),
      description: String(t.text('authzenDisplay.taskDescription',
                                 { status: status }))
    };
    log.debug("Leaving AccessRequests.taskDisplay().");
    return out;
  }

  // An integer setting, read directly (never `|| n`, the root CLAUDE.md's
  // rule: the row's own min and max bound it).
  private seconds(key: string): number {
    const { log, config } = this.deps;
    log.debug("Entering AccessRequests.seconds(). " + key);
    log.debug("Leaving AccessRequests.seconds().");
    return Number(config.value(key));
  }

  // The current time in epoch seconds. A hot path (every read of a task and
  // of an index row): no Entering/Leaving pair.
  private nowS(): number {
    return Math.floor(this.deps.now() / 1000);
  }

  // -------------------------------------------------------------------------
  // THE PURE HELPERS: the profile's structural comparison, and the JSON a
  // digest is taken over.
  // -------------------------------------------------------------------------
  /**
   * A value as canonical JSON: object members sorted, so two values equal
   * under the profile's structural comparison (same JSON types, strings
   * codepoint for codepoint, arrays in order, the same member names, an
   * absent member distinct from `null`) write the same text.
   *
   * @param value - the value
   * @returns the text
   */
  static canonical(value: unknown): string {
    log.debug("Entering AccessRequests.canonical().");
    // A hot path (every member of every compared object): no
    // Entering/Leaving pair.
    const walk = function (one: any): string {
      if (Array.isArray(one)) {
        return '[' + one.map(walk).join(',') + ']';
      }
      if (one && typeof one === 'object') {
        return '{' + Object.keys(one).filter(function (key: string) {
          return one[key] !== undefined;
        }).sort().map(function (key: string) {
          return JSON.stringify(key) + ':' + walk(one[key]);
        }).join(',') + '}';
      }
      return one === undefined ? 'null' : JSON.stringify(one);
    };
    log.debug("Leaving AccessRequests.canonical().");
    return walk(value);
  }

  /**
   * A subject, resource or action as the binding compares it: the object
   * whole, less `subject.properties.act` (the profile's exclusion, so an
   * actor normalised to `client.actor` compares the same), and less any
   * member the evaluation's model does not name. AuthZEN 1.0 section
   * 10.1.1 has those IGNORED (#936), so one may neither be signed into a
   * denial nor make a submission differ from it.
   *
   * @param name - subject, resource or action
   * @param value - the object
   * @returns a copy
   */
  static bound(name: string, value: unknown): Json {
    log.debug("Entering AccessRequests.bound(). " + name);
    if (!isObject(value)) {
      log.debug("Leaving AccessRequests.bound(). Not an object.");
      return value === undefined ? null : value;
    }
    const out = JSON.parse(JSON.stringify(value));
    const named = authzenModel.fieldOf('evaluation', name).fields
      .map(function (one: Json) {
        return one.name;
      });
    Object.keys(out).forEach(function (key: string) {
      if (named.indexOf(key) < 0) {
        delete out[key];
      }
    });
    if (name === 'subject' && isObject(out.properties)) {
      delete out.properties.act;
      if (!Object.keys(out.properties).length) {
        delete out.properties;
      }
    }
    log.debug("Leaving AccessRequests.bound().");
    return out;
  }

  /**
   * The authorization-relevant context: the members the advice named, as
   * the request carried them (absent ones left absent).
   *
   * @param context - the request's context
   * @param members - the member names
   * @returns the bound members
   */
  static relevant(context: unknown, members: string[]): Json {
    log.debug("Entering AccessRequests.relevant().");
    const given: Json = isObject(context) ? context : {};
    const out: Json = {};
    (members || []).forEach(function (name: string) {
      if (MACHINERY.indexOf(name) < 0 &&
          Object.prototype.hasOwnProperty.call(given, name)) {
        out[name] = given[name];
      }
    });
    log.debug("Leaving AccessRequests.relevant().");
    return out;
  }

  /**
   * The profile's hashed binding: base64url (no padding) SHA-256 of the
   * RFC 8785 canonical JSON of `{ subject, resource, action, context }`.
   * The subject is already bound (`bound()`), and the context is the set
   * `binding_context_members` names, which may be empty.
   *
   * @param subject - the bound subject
   * @param resource - the bound resource
   * @param action - the bound action
   * @param context - the bound context
   * @returns the hash
   */
  static bindingHash(subject: Json, resource: Json, action: Json,
                     context: Json): string {
    log.debug("Entering AccessRequests.bindingHash().");
    const jcs = stsCrypto.jcsCanonicalJson({
      subject: subject === undefined ? null : subject,
      resource: resource === undefined ? null : resource,
      action: action === undefined ? null : action,
      context: isObject(context) ? context : {}
    });
    const out = String(stsCrypto.digest('sha256', jcs, 'base64url'));
    log.debug("Leaving AccessRequests.bindingHash().");
    return out;
  }

  /**
   * Whether a request's tuple is the stored one: subject, resource and
   * action bound the same way, and the named context members.
   *
   * @param stored - the denial or the approval, already bound
   * @param given - the request
   * @param members - the context members that bind
   * @returns true when they match
   */
  private static sameTuple(stored: Json, given: Json,
                           members: string[]): boolean {
    log.debug("Entering AccessRequests.sameTuple().");
    let same = true;
    ['subject', 'resource', 'action'].forEach(function (name: string) {
      if (same && AccessRequests.canonical(AccessRequests.bound(name,
            given[name])) !== AccessRequests.canonical(stored[name])) {
        same = false;
      }
    });
    if (same && AccessRequests.canonical(AccessRequests.relevant(
          given.context, members || [])) !==
        AccessRequests.canonical(stored.context || {})) {
      same = false;
    }
    log.debug("Leaving AccessRequests.sameTuple(). " + same);
    return same;
  }

  /**
   * Reads the access-request advice of a PDP answer into approval terms,
   * or null when the answer carries none.
   *
   * @param advice - the answer's advice, as `xacml_pdp.js` returns it
   * @returns the terms, or null
   */
  static termsOf(advice: Json[]): Terms | null {
    log.debug("Entering AccessRequests.termsOf().");
    const found = (advice || []).filter(function (one: Json) {
      return one && String(one.id) === ADVICE_ID;
    });
    if (!found.length) {
      log.debug("Leaving AccessRequests.termsOf(). No advice.");
      return null;
    }
    const out: Terms = { roles: [], groups: [], owners: false,
                         maxSeconds: 0, emergency: false,
                         contextMembers: [], template: '', reason: '' };
    // An entitlement's `risk_level` and `owner` (#2022), by its value: the
    // assignments may come in any order, so they are joined to the list
    // once it is whole.
    const risks: Json = {};
    const itemOwners: Json = {};
    found.forEach(function (one: Json) {
      (one.assignments || []).forEach(function (a: Json) {
        const id = String(a.attributeId || '');
        if (id.indexOf(ADVICE_PREFIX) !== 0) {
          return;
        }
        let value: unknown = a.value;
        try {
          value = datatypes.writeValue(a.type, a.value);
        } catch (e) {
          // The engine's own value, as it holds it; read as text below.
          log.debug("Caught in AccessRequests.termsOf(): " +
                    ((e && e.message) || e));
        }
        const text = String(value == null ? '' : value).trim();
        const name = id.slice(ADVICE_PREFIX.length);
        // A hot path of one read: no Entering/Leaving pair.
        const add = function (list: string[]): void {
          if (text && list.length < MAX_LIST && list.indexOf(text) < 0) {
            list.push(text.slice(0, 256));
          }
        };
        switch (name) {
          case 'approver-role':
            add(out.roles);
            break;
          case 'approver-group':
            add(out.groups);
            break;
          case 'approver-owners':
            out.owners = out.owners || text === 'true';
            break;
          case 'approver-actor-owners':
            // Routing by an actor (#2022): present only when true, so a
            // binding_token's terms are unchanged otherwise.
            if (text === 'true') {
              out.actorOwners = true;
            }
            break;
          case 'max-approval-seconds': {
            const n = Math.floor(Number(text));
            if (n > 0 && (!out.maxSeconds || n < out.maxSeconds)) {
              out.maxSeconds = n;
            }
            break;
          }
          case 'emergency':
            out.emergency = out.emergency || text === 'true';
            break;
          case 'context-member':
            add(out.contextMembers);
            break;
          case 'template':
            out.template = out.template || text.slice(0, 128);
            break;
          case 'reason':
            out.reason = out.reason || text.slice(0, 128);
            break;
          case 'display-title':
            // The policy author's words (#1204): kept as written, cut,
            // never translated.
            out.displayTitle = out.displayTitle || text.slice(0, 256);
            break;
          case 'display-description':
            out.displayDescription = out.displayDescription ||
              text.slice(0, MAX_TEXT);
            break;
          case 'entitlement': {
            // `value` or `value|label` (#1204): one catalog item.
            const cut = text.indexOf('|');
            const value = (cut < 0 ? text : text.slice(0, cut)).trim()
              .slice(0, MAX_ID);
            const label = (cut < 0 ? '' : text.slice(cut + 1)).trim()
              .slice(0, 256) || value;
            const list = out.entitlements || [];
            if (value && list.length < MAX_LIST &&
                !list.some(function (one) {
                  return one.value === value;
                })) {
              list.push({ value: value, label: label });
            }
            out.entitlements = list;
            break;
          }
          case 'entitlement-scope': {
            // `entitlement|value` or `entitlement|value|label` (#2022): one
            // item of the dependent catalog, under one entitlement. The
            // first of a pair is kept; the list is capped as the
            // entitlements are.
            const parts = text.split('|');
            const under = String(parts[0] || '').trim().slice(0, MAX_ID);
            const value = String(parts[1] || '').trim().slice(0, MAX_ID);
            const label = parts.slice(2).join('|').trim().slice(0, 256) ||
              value;
            const list = out.entitlementScopes || [];
            if (under && value && list.length < MAX_LIST &&
                !list.some(function (one) {
                  return one.entitlement === under && one.value === value;
                })) {
              list.push({ entitlement: under, value: value, label: label });
            }
            out.entitlementScopes = list;
            break;
          }
          case 'entitlement-risk':
          case 'entitlement-owner': {
            // `value|text` (#2022, the CATALOG companion's section 8): the
            // item's risk classification or its owner. The first given for
            // a value is kept.
            const cut = text.indexOf('|');
            const value = cut < 0 ? '' : text.slice(0, cut).trim()
              .slice(0, MAX_ID);
            const said = cut < 0 ? '' : text.slice(cut + 1).trim();
            const into = name === 'entitlement-risk' ? risks : itemOwners;
            if (value && said &&
                !Object.prototype.hasOwnProperty.call(into, value)) {
              into[value] = said.slice(0, name === 'entitlement-risk'
                ? 64 : 256);
            }
            break;
          }
        }
      });
    });
    // A scope item under an entitlement the advice does not list could
    // never be chosen: it is dropped, so the catalog never offers it.
    if (out.entitlementScopes) {
      const values = (out.entitlements || []).map(function (one) {
        return one.value;
      });
      out.entitlementScopes = out.entitlementScopes.filter(function (one) {
        return values.indexOf(one.entitlement) >= 0;
      });
      if (!out.entitlementScopes.length) {
        delete out.entitlementScopes;
      }
    }
    (out.entitlements || []).forEach(function (one) {
      if (Object.prototype.hasOwnProperty.call(risks, one.value)) {
        one.risk = String(risks[one.value]);
      }
      if (Object.prototype.hasOwnProperty.call(itemOwners, one.value)) {
        one.owner = String(itemOwners[one.value]);
      }
    });
    log.debug("Leaving AccessRequests.termsOf(). " + out.roles.length +
              " role(s), " + out.groups.length + " group(s), owners " +
              out.owners + ".");
    return out;
  }

  // -------------------------------------------------------------------------
  // THE REQUESTABLE DENIAL (the profile's section on it).
  // -------------------------------------------------------------------------
  /**
   * The base URL of this realm's PDP, as the request reached it.
   *
   * @param req - the request
   * @returns the base, the realm's prefix included
   */
  baseOf(req: Req): string {
    const { log, helpers } = this.deps;
    log.debug("Entering AccessRequests.baseOf().");
    log.debug("Leaving AccessRequests.baseOf().");
    return String(helpers.baseUrlOf(req, 'authzen') || '');
  }

  /**
   * The Decision Context members that make a denial requestable:
   * `evaluation_id`, `evaluated_at`, `reason` and `access_request`, with a
   * `binding_token` this realm signed over the denied tuple, a record
   * of that denial keyed by `evaluation_id`, and `request_schema_url`.
   * Null when the profile is off,
   * the answer carries no access-request advice, or the token could not be
   * signed — in each case the denial stays an ordinary `false` (the
   * profile: no `access_request` without verifiable binding material).
   *
   * @param req - the request, for the base
   * @param body - the evaluation request as the caller sent it
   * @param terms - the advice's terms
   * @param caller - the trusted caller's name
   * @param application - the trusted application
   * @param deferred - #1955 P8 follow-up: where the realm's keys are in the
   *   HSM, a list the binding token's signature is DEFERRED to — the token
   *   is signed off the event loop by `signDeferredDenials()` before the
   *   answer is sent; absent, it is signed here, as it always was
   * @returns the context members, or null
   */
  requestableDenial(req: Req, body: Json, terms: Terms | null,
                    caller: string, application: string,
                    deferred?: Json[]): Json | null {
    const self = this;
    const { log, errorCodes, helpers } = this.deps;
    log.debug("Entering AccessRequests.requestableDenial().");
    if (!terms || !self.enabled()) {
      log.debug("Leaving AccessRequests.requestableDenial(). Not " +
                "requestable.");
      return null;
    }
    const base = self.baseOf(req);
    const now = self.nowS();
    const lifetime = self.seconds('authzen.accessRequestDenialLifetimeS');
    const expiresAt = instant((now + lifetime) * 1000);
    const evaluationId = 'eval_' + helpers.randomId(18);
    const given: Json = isObject(body) ? body : {};
    const subject = AccessRequests.bound('subject', given.subject);
    const resource = AccessRequests.bound('resource', given.resource);
    const action = AccessRequests.bound('action', given.action);
    const context = AccessRequests.relevant(given.context,
                                             terms.contextMembers);
    let hash = '';
    try {
      hash = AccessRequests.bindingHash(subject, resource, action, context);
    } catch (e) {
      // No verifiable binding without the hash the token claims. The
      // denial stays an ordinary false, the same as a signature that
      // could not be made.
      log.debug("Caught in AccessRequests.requestableDenial(): " +
                ((e && e.message) || e));
      log.error(errorCodes.tag('STS-AUTHZEN-0087') + 'authzen: a ' +
                'requestable denial\'s binding_hash could not be made, so ' +
                'the denial is answered as an ordinary false: ' +
                ((e && e.message) || e));
      log.debug("Leaving AccessRequests.requestableDenial(). No hash.");
      return null;
    }
    const jti = helpers.randomId(18);
    const claims: Json = {
      aud: base + REQUESTS_PATH,
      sub: String((given.subject || {}).id || ''),
      jti: jti,
      typ: 'authzen-access-request-denial',
      denial_expires_at: expiresAt,
      evaluation_id: evaluationId,
      subject: subject,
      resource: resource,
      action: action,
      context: context,
      binding_context_members: terms.contextMembers.slice(0),
      binding_hash: hash,
      caller: caller,
      application: application,
      terms: terms
    };
    const record: Json = {
      evaluationId: evaluationId,
      jti: jti,
      subject: subject,
      resource: resource,
      action: action,
      context: context,
      bindingContextMembers: terms.contextMembers.slice(0),
      bindingHash: hash,
      caller: caller,
      application: application,
      terms: terms,
      denialExpiresAt: expiresAt,
      base: base,
      evaluatedAt: instant(now * 1000),
      reason: terms.reason || 'approval_required',
      template: terms.template || ''
    };
    let token = '';
    if (deferred) {
      const pending: Json = { claims: claims, base: base,
                              lifetime: lifetime, denial: null,
                              record: record, now: now,
                              expiresAt: expiresAt };
      deferred.push(pending);
      const later = self.denialFrom(evaluationId, now, expiresAt, base,
                                    terms, '', { languages:
                                      self.languagesOf(req),
                                      recorded: self.denialRoom() });
      pending.denial = later;
      log.debug("Leaving AccessRequests.requestableDenial(). Its token is " +
                "signed off the event loop.");
      return later;
    }
    try {
      token = String(self.deps.loadOauth2().signPublishedDocument(
        claims, base, lifetime, 'oauth-signed-metadata') || '');
    } catch (e) {
      log.error(errorCodes.tag('STS-AUTHZEN-0087') + 'authzen: a ' +
                'requestable denial\'s binding_token could not be signed, ' +
                'so the denial is answered as an ordinary false: ' +
                ((e && e.message) || e));
      token = '';
    }
    if (!token) {
      log.debug("Leaving AccessRequests.requestableDenial(). Not signed.");
      return null;
    }
    const recorded = self.recordSigned(record, token, now, lifetime,
                                       expiresAt);
    log.debug("Leaving AccessRequests.requestableDenial().");
    return self.denialFrom(evaluationId, now, expiresAt, base, terms, token,
                           { languages: self.languagesOf(req),
                             recorded: recorded });
  }

  // Records a requestable denial once its binding token is signed, with the
  // expiry the token itself carries (the lifetime asked of the signer when
  // it cannot be read back). Shared by the synchronous door and by
  // `signDeferredDenials()` (#1955 P8 follow-up), so a deferred denial is
  // recorded exactly as one signed in place.
  private recordSigned(record: Json, token: string, now: number,
                       lifetime: number, expiresAt: string): boolean {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AccessRequests.recordSigned().");
    let exp = now + lifetime;
    try {
      const part = token.split('.')[1] || '';
      const payload = JSON.parse(Buffer.from(part, 'base64url')
        .toString('utf8'));
      if (payload && Number(payload.exp) > 0) {
        exp = Number(payload.exp);
      }
    } catch (e) {
      // The lifetime asked of the signer is the expiry the record keeps.
      log.debug("Caught in AccessRequests.recordSigned(): " +
                ((e && e.message) || e));
    }
    const deadline = Math.min(exp,
      Math.floor(Date.parse(expiresAt) / 1000) || exp);
    const full: Json = Object.assign({}, record, {
      exp: exp,
      keepUntil: deadline + SKEW_S + RETENTION_S
    });
    const recorded = self.recordDenial(full);
    log.debug("Leaving AccessRequests.recordSigned(). " + recorded);
    return recorded;
  }

  // Whether the denial store has room for one more record (the 0144 cap):
  // what a denial whose token is signed later (#1955 P8) is answered on,
  // corrected by `signDeferredDenials()` if the record was not kept.
  private denialRoom(): boolean {
    const { log, denials } = this.deps;
    log.debug("Entering AccessRequests.denialRoom().");
    const cap = this.seconds('authzen.accessRequestMaxDenials');
    const held = typeof denials.size === 'number' ? denials.size : 0;
    log.debug("Leaving AccessRequests.denialRoom().");
    return !(cap > 0 && held >= cap);
  }

  // The context members of a requestable denial, around its binding token.
  // `extras` (#1204): the request's languages, for `display`, and whether
  // the denial is recorded, which `form_url` and `request_catalogs_url`
  // work from.
  private denialFrom(evaluationId: string, now: number, expiresAt: string,
                     base: string, terms: Terms, token: string,
                     extras?: Json): Json {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AccessRequests.denialFrom().");
    const more: Json = extras || {};
    const accessRequest: Json = { expires_at: expiresAt,
                                  endpoint: base + REQUESTS_PATH,
                                  request_schema_url: base + SCHEMA_PATH,
                                  binding_token: token };
    if (terms.template) {
      accessRequest.template = terms.template;
    }
    const display = self.denialDisplay(terms, more.languages || []);
    if (display) {
      accessRequest.display = display;
    }
    // THE HOSTED FORM (#1204) works from the denial's record, so a denial
    // the record could not keep (the 0144 cap) names no form.
    if (more.recorded && self.formOn()) {
      accessRequest.form_url = self.formUrlOf(base, evaluationId);
    }
    // THE CATALOG COMPANION (#1204, its section 5): only for a recorded
    // denial whose advice lists entitlements; `request_schema_url`, which
    // the draft requires beside it, is always present.
    if (more.recorded && self.catalogsOn() &&
        (terms.entitlements || []).length) {
      accessRequest.request_catalogs_url = base + CATALOGS_PATH + '/' +
        encodeURIComponent(evaluationId);
    }
    log.debug("Leaving AccessRequests.denialFrom().");
    return { evaluation_id: evaluationId, evaluated_at: instant(now * 1000),
             reason: terms.reason || 'approval_required',
             access_request: accessRequest };
  }

  /**
   * Signs the binding tokens `requestableDenial()` deferred (#1955 P8
   * follow-up), off the event loop, writing each into its denial's
   * `access_request`. A token that cannot be signed is logged as the
   * synchronous door logs it (`STS-AUTHZEN-0087`) and its evaluation id
   * answered, so the caller turns that denial back into an ordinary `false`.
   *
   * @param deferred - the list handed to `requestableDenial()`
   * @returns a promise of the evaluation ids whose token was not signed
   */
  async signDeferredDenials(deferred: Json[]): Promise<string[]> {
    const self = this;
    const { log, errorCodes } = this.deps;
    log.debug("Entering AccessRequests.signDeferredDenials(). " +
              deferred.length);
    const unsigned: string[] = [];
    for (let i = 0; i < deferred.length; i++) {
      const one = deferred[i];
      let token = '';
      try {
        token = String(await self.deps.loadOauth2()
          .signPublishedDocumentAsync(one.claims, one.base, one.lifetime,
                                      'oauth-signed-metadata') || '');
      } catch (e) {
        log.debug("Caught in AccessRequests.signDeferredDenials(): " +
                  ((e && e.message) || e));
        log.error(errorCodes.tag('STS-AUTHZEN-0087') + 'authzen: a ' +
                  'requestable denial\'s binding_token could not be signed, ' +
                  'so the denial is answered as an ordinary false: ' +
                  ((e && e.message) || e));
        token = '';
      }
      if (token) {
        one.denial.access_request.binding_token = token;
        const recorded = self.recordSigned(one.record, token, one.now,
                                           one.lifetime, one.expiresAt);
        // The record was not kept after all (#1204): no form and no
        // catalogs work without it.
        if (!recorded) {
          delete one.denial.access_request.form_url;
          delete one.denial.access_request.request_catalogs_url;
        }
      } else {
        unsigned.push(String(one.denial.evaluation_id));
      }
    }
    log.debug("Leaving AccessRequests.signDeferredDenials(). " +
              unsigned.length + " unsigned.");
    return unsigned;
  }

  // -------------------------------------------------------------------------
  // THE PROBLEM RESPONSES (RFC 9457, the profile's error section).
  // -------------------------------------------------------------------------
  /**
   * Writes an `application/problem+json` answer and marks its code.
   *
   * @param res - the response
   * @param status - the HTTP status
   * @param type - the profile's problem type's last segment, or '' for
   *   `about:blank`
   * @param code - the error code, recorded and never sent
   * @param detail - what the caller is told
   */
  // error-code: none — the helper's definition; each caller passes its code.
  problem(res: Res, status: number, type: string, code: string,
          detail: string): void {
    const { log, errorCodes } = this.deps;
    log.debug("Entering AccessRequests.problem(). " + code);
    errorCodes.mark(res, code);
    // THE TYPE AND ITS TITLE ARE THE MODEL'S (`ProblemTypes`, #1579); a
    // refusal with none is `about:blank`, titled by its status.
    const named = type ? authzenModel.problemType(type) : null;
    // A 415 (#936) is titled for what it is: `about:blank`'s title is the
    // status's phrase (RFC 9457 section 4.2.1), and "Bad request" would
    // tell the caller the body was wrong when it was never read.
    // A 403 — the profile switched off (#2208) — is "Forbidden".
    const untitled = status >= HttpStatus.INTERNAL_SERVER_ERROR ? 'Server error'
      : status === HttpStatus.UNSUPPORTED_MEDIA_TYPE ? 'Unsupported media type'
        : status === HttpStatus.NOT_FOUND ? 'Not found'
          : status === HttpStatus.FORBIDDEN ? 'Forbidden' : 'Bad request';
    const body: Json = {
      type: named ? named.uri : 'about:blank',
      title: named ? named.title : untitled,
      status: status, detail: detail };
    authzenModel.hold('problem', body, 'an access request endpoint');
    res.status(status).type('application/problem+json')
       .set('Cache-Control', 'no-store')
       .send(JSON.stringify(body, null, 2));
    log.debug("Leaving AccessRequests.problem().");
  }

  // -------------------------------------------------------------------------
  // THE TASK
  // -------------------------------------------------------------------------
  // Re-sets a row after an in-place edit: the journal sees `set`, never an
  // edit (gnap_store.ts's rule).
  private save(task: Json): void {
    const { log, tasks } = this.deps;
    log.debug("Entering AccessRequests.save(). " + task.id + " " +
              task.status);
    tasks.set(task.id, task);
    this.noteSubject(task);
    this.notePending(task);
    this.noteApprover(task);
    log.debug("Leaving AccessRequests.save().");
  }

  // -------------------------------------------------------------------------
  // THE PENDING AND APPROVER INDEXES (#1203): what a portal page lists is
  // read through them, so its cost is the person's own rows (an approver's
  // approvals) or the pending tasks (bounded by
  // `authzen.accessRequestMaxPending`), never every task the realm keeps.
  // Each row is a list of task ids in `index`, written by `save()` (one
  // get, and a set only when it changes). Two writers in two processes can
  // lose one another's id; the sweep job walks every task already and puts
  // a missing one back, so a list is at most a minute behind the store.
  // -------------------------------------------------------------------------
  // WRITTEN OUTSIDE THE REQUEST'S UNIT (#1590): the pending list is one row
  // every access request of the realm writes, so inside it one that failed
  // rolled back the others. A reader takes each id's task and skips one that
  // is not there, and the sweep rewrites the list from the tasks, so an id
  // left or lost by a request that was rolled back is put right there.
  // Adds a task id to an index row, kept until at least `until`.
  private noteUnder(key: string, id: string, until: number): void {
    const { log, index } = this.deps;
    log.debug("Entering AccessRequests.noteUnder().");
    const row = index.get(key);
    const ids: string[] = row && Array.isArray(row.tasks)
      ? row.tasks.slice(0) : [];
    const was = row ? Number(row.until) || 0 : 0;
    const keep = Math.max(was, Number(until) || 0);
    if (row && ids.indexOf(id) >= 0 && was >= keep) {
      log.debug("Leaving AccessRequests.noteUnder(). Already noted.");
      return;
    }
    if (ids.indexOf(id) < 0) {
      ids.push(id);
    }
    writeScope.independent(function () {
      index.set(key, { tasks: ids, until: keep });
    });
    log.debug("Leaving AccessRequests.noteUnder().");
  }

  // Takes a task id out of an index row, and the row out when it empties.
  private unnoteUnder(key: string, id: string): void {
    const { log, index } = this.deps;
    log.debug("Entering AccessRequests.unnoteUnder().");
    const row = index.get(key);
    if (!row || !Array.isArray(row.tasks) || row.tasks.indexOf(id) < 0) {
      log.debug("Leaving AccessRequests.unnoteUnder(). Not noted.");
      return;
    }
    const ids = row.tasks.filter(function (one: string) {
      return one !== id;
    });
    writeScope.independent(function () {
      if (!ids.length) {
        index.delete(key);
      } else {
        index.set(key, { tasks: ids, until: row.until });
      }
    });
    log.debug("Leaving AccessRequests.unnoteUnder().");
  }

  // The ids an index row lists.
  private idsUnder(key: string): string[] {
    const { log, index } = this.deps;
    log.debug("Entering AccessRequests.idsUnder().");
    const row = index.get(key);
    const out: string[] = row && Array.isArray(row.tasks)
      ? row.tasks.map(String) : [];
    log.debug("Leaving AccessRequests.idsUnder(). " + out.length);
    return out;
  }

  // A pending task is listed; a finished one is taken off.
  private notePending(task: Json): void {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.notePending().");
    if (!task || !task.id) {
      log.debug("Leaving AccessRequests.notePending(). No id.");
      return;
    }
    if (task.status === 'pending') {
      this.noteUnder(PENDING_KEY, String(task.id),
                     Number(task.expiresAt) + RETENTION_S);
    } else {
      this.unnoteUnder(PENDING_KEY, String(task.id));
    }
    log.debug("Leaving AccessRequests.notePending().");
  }

  // The index key of one approver's approvals.
  private static approverKey(username: string): string {
    log.debug("Entering AccessRequests.approverKey().");
    log.debug("Leaving AccessRequests.approverKey().");
    return APPROVER_PREFIX + stsCrypto.credentialDigest(
      String(username == null ? '' : username).trim().toLowerCase());
  }

  // An approval is listed under the person who gave it.
  private noteApprover(task: Json): void {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.noteApprover().");
    const approval = task && task.approval;
    if (!approval || !approval.approver || !task.id) {
      log.debug("Leaving AccessRequests.noteApprover(). No approver.");
      return;
    }
    this.noteUnder(AccessRequests.approverKey(String(approval.approver)),
                   String(task.id), Number(task.keepUntil) || 0);
    log.debug("Leaving AccessRequests.noteApprover().");
  }

  // -------------------------------------------------------------------------
  // THE SUBJECT INDEX (2026-11-16, #1612's rule: a person deleted and made
  // again under the same name inherits nothing).
  //
  // A task names its subject as the PEP sent it — a username, as often as
  // not — and an approval is verified by an exact match of that subject. So
  // a person made again under a deleted person's name was the subject of the
  // deleted person's approvals: a PEP presenting one was answered approved.
  // A person's delete therefore ends their tasks (`forgetSubject()`, from
  // `ldap_server.js`'s `forgetPersonHoldings()`): a pending one is
  // cancelled, an approved one's approval revoked, each with its audit row.
  // To find them without walking the store, each subject's task ids are an
  // index row — `subject:<SHA-256 of the lower-cased id>` in `index`, the
  // module's own per-realm store — written by `save()` (one get, and a set
  // only when the row changes) and kept as long as the latest of its tasks;
  // a task the sweep removes leaves it. A task written before this existed
  // is noted by the sweep job, which walks every task already: the
  // backfill, within a minute of the upgrade, and never on the delete path.
  // -------------------------------------------------------------------------
  private static subjectKey(id: string): string {
    log.debug("Entering AccessRequests.subjectKey().");
    log.debug("Leaving AccessRequests.subjectKey().");
    return 'subject:' + stsCrypto.credentialDigest(
      String(id == null ? '' : id).trim().toLowerCase());
  }

  // A task's subject id, trimmed; '' when it has none.
  private static subjectOf(task: Json): string {
    log.debug("Entering AccessRequests.subjectOf().");
    log.debug("Leaving AccessRequests.subjectOf().");
    return String(((task && task.subject) || {}).id || '').trim();
  }

  // The index keys of a task's subject: the id the request named, and the
  // entry it is.
  private static subjectKeysOf(task: Json): string[] {
    log.debug("Entering AccessRequests.subjectKeysOf().");
    const subject = AccessRequests.subjectOf(task);
    const out = [subject, subject && task.subjectEntry].filter(Boolean)
      .map(function (one: string) {
        return AccessRequests.subjectKey(one);
      });
    log.debug("Leaving AccessRequests.subjectKeysOf().");
    return out;
  }

  // Notes a task under its subject.
  private noteSubject(task: Json): void {
    const { index } = this.deps;
    log.debug("Entering AccessRequests.noteSubject().");
    (task.id ? AccessRequests.subjectKeysOf(task) : []).forEach(
      function (key: string) {
        const row = index.get(key);
        const ids: string[] = row && Array.isArray(row.tasks)
          ? row.tasks.slice(0) : [];
        const was = row ? Number(row.until) || 0 : 0;
        const until = Math.max(was, Number(task.keepUntil) || 0);
        if (row && ids.indexOf(task.id) >= 0 && was >= until) {
          return;
        }
        if (ids.indexOf(task.id) < 0) {
          ids.push(task.id);
        }
        index.set(key, { tasks: ids, until: until });
      });
    log.debug("Leaving AccessRequests.noteSubject().");
  }

  // Takes a removed task out of its subject's rows.
  private unnoteSubject(task: Json): void {
    const { index } = this.deps;
    log.debug("Entering AccessRequests.unnoteSubject().");
    AccessRequests.subjectKeysOf(task).forEach(function (key: string) {
      const row = index.get(key);
      if (!row || !Array.isArray(row.tasks)) {
        return;
      }
      const ids = row.tasks.filter(function (one: string) {
        return one !== task.id;
      });
      if (!ids.length) {
        index.delete(key);
      } else if (ids.length !== row.tasks.length) {
        index.set(key, { tasks: ids, until: row.until });
      }
    });
    log.debug("Leaving AccessRequests.unnoteSubject().");
  }

  /**
   * Ends every task of the ambient realm whose subject is one of a deleted
   * person's identifiers, found through the subject index: a pending one
   * cancelled, an approved one's approval revoked, each with its audit row.
   * So a person made again under the name is the subject of none of them.
   *
   * @param ids - the deleted person's identifiers (the username, and the
   *   `urn:uuid:` subject and mail addresses a PEP may have sent instead)
   * @returns how many tasks were ended
   */
  forgetSubject(ids: string | string[]): number {
    const self = this;
    const { log, index, audit } = this.deps;
    log.debug("Entering AccessRequests.forgetSubject().");
    const wanted = ([] as string[]).concat(ids || [])
      .map(function (one: string) {
        return String(one == null ? '' : one).trim().toLowerCase();
      }).filter(function (one: string) {
        return !!one;
      });
    let ended = 0;
    wanted.forEach(function (subject: string) {
      const key = AccessRequests.subjectKey(subject);
      const row = index.get(key);
      ((row && row.tasks) || []).forEach(function (id: string) {
        const task = self.task(String(id));
        if (!task ||
            AccessRequests.subjectOf(task).toLowerCase() !== subject) {
          return;
        }
        const why = 'its subject, ' + AccessRequests.subjectOf(task) +
                    ', was deleted from the directory';
        // THE DELETION TRAVELS WITH THE TASK (#1590): a copy decided at
        // another node without hearing of it merges with this one, and the
        // merge revokes its approval at this instant (`mergeTasks()`).
        task.subjectForgottenAt = task.subjectForgottenAt || self.nowS();
        if (task.status === 'pending') {
          if (self.finish(task, 'cancelled',
                          { actor: 'the directory', why: why })) {
            ended += 1;
          }
        } else if (task.status === 'approved' && task.approval &&
                   !task.approval.revokedAt) {
          task.approval.revokedAt = self.nowS();
          self.save(task);
          audit.audit({ action: 'authzen.access-request.revoked',
                        actor: 'the directory', protocol: 'AuthZEN',
                        detail: 'The approval of ' + task.id + ' was ' +
                                'revoked: ' + why + '; a re-evaluation ' +
                                'carrying it is not approved from now on.' });
          ended += 1;
        } else {
          self.save(task);
        }
      });
      // AFTER the saves above, which note the subject again.
      if (row) {
        index.delete(key);
      }
    });
    log.debug("Leaving AccessRequests.forgetSubject(). " + ended);
    return ended;
  }

  // One index row, kept until `until` (epoch seconds).
  private remember(kind: string, value: string, taskId: string,
                   extra: Json, until: number): void {
    const { log, index } = this.deps;
    log.debug("Entering AccessRequests.remember(). " + kind);
    index.set(kind + ':' + stsCrypto.credentialDigest(value),
              Object.assign({ task: taskId, until: until }, extra || {}));
    log.debug("Leaving AccessRequests.remember().");
  }

  // The index row for a value, or null.
  private recalled(kind: string, value: string): Json {
    const { log, index } = this.deps;
    log.debug("Entering AccessRequests.recalled(). " + kind);
    const row = value ? index.get(kind + ':' +
                                  stsCrypto.credentialDigest(value)) : null;
    const live = row && Number(row.until) > this.nowS() ? row : null;
    log.debug("Leaving AccessRequests.recalled(). " + !!live);
    return live;
  }

  /**
   * One task by its id, with its deadline applied at the read: a pending
   * task past its `expires_at` reads as expired whenever the job last ran
   * (correctness rather than housekeeping, the root CLAUDE.md's rule).
   *
   * @param id - the task id
   * @returns the row, or null
   */
  task(id: string): Json {
    const self = this;
    const { log, tasks } = this.deps;
    log.debug("Entering AccessRequests.task().");
    const row = id ? tasks.get(String(id)) : null;
    if (!row) {
      log.debug("Leaving AccessRequests.task(). None.");
      return null;
    }
    if (row.status === 'pending' && Number(row.expiresAt) <= self.nowS()) {
      self.finish(row, 'expired', { actor: 'the access request service',
                                    why: 'it reached its expires_at' });
    }
    log.debug("Leaving AccessRequests.task(). " + row.status);
    return row;
  }

  /**
   * The Task Handle a PEP is answered (the profile's task object): never
   * the approver, the policy or the tuple, which a status response must not
   * disclose to a caller not authorized for them.
   *
   * @param task - the row
   * @param languages - the caller's languages, for `display` (#1204);
   *   absent where nobody asked, as on a callback, and then no display
   * @returns the handle
   */
  handleOf(task: Json, languages?: string[]): Json {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.handleOf().");
    const out: Json = {
      id: task.id,
      status: task.status,
      status_endpoint: task.base + REQUESTS_PATH + '/' + task.id,
      expires_at: instant(Number(task.status === 'pending'
        ? task.expiresAt : task.keepUntil) * 1000)
    };
    if (task.status === 'pending') {
      out.links = { cancel: out.status_endpoint + '/cancel' };
      out.progress = { current_step: 1, total_steps: 1,
                       step_name: 'approval' };
    }
    const display = languages ? this.taskDisplay(task.status, languages)
      : null;
    if (display) {
      out.display = display;
    }
    // THE TICKET (sections 7.1 and 11.11, #1204): where the subject sees
    // the request, while the hosted form is on.
    if (this.formOn()) {
      out.links = Object.assign(out.links || {},
                                { ticket: this.ticketUrlOf(task) });
    }
    log.debug("Leaving AccessRequests.handleOf().");
    return out;
  }

  /**
   * The response body for a task: the handle, and the `reevaluate` result
   * once it is approved (the profile: REQUIRED then).
   *
   * @param task - the row
   * @param languages - the caller's languages, for `display`
   * @returns `{ task, result? }`
   */
  bodyOf(task: Json, languages?: string[]): Json {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AccessRequests.bodyOf().");
    const out: Json = { task: self.handleOf(task, languages || []) };
    if (task.status === 'approved' && task.approval) {
      const approval: Json = { id: task.approval.id,
                               approved_at: instant(
                                 task.approval.approvedAt * 1000),
                               approved_until: instant(
                                 task.approval.approvedUntil * 1000) };
      if (task.approval.state) {
        approval.state = task.approval.state;
      }
      out.result = { mode: 'reevaluate', approval: approval };
    }
    // Every answer this body is sent in is held to the model's Task
    // response (#1579): a gap is recorded, the answer is unchanged.
    authzenModel.hold('task-response', out, 'an access request endpoint');
    log.debug("Leaving AccessRequests.bodyOf().");
    return out;
  }

  /**
   * Moves a pending task to a terminal status, exactly once: the audit
   * row, the retention, and the callback. A task already finished is left
   * as it is.
   *
   * @param task - the row, edited in place and re-set
   * @param status - the terminal status
   * @param why - `{ actor, why, code }` for the audit row
   * @returns true when it moved
   */
  finish(task: Json, status: string, why: Json): boolean {
    const self = this;
    const { log, audit } = this.deps;
    log.debug("Entering AccessRequests.finish(). " + task.id + " " + status);
    if (task.status !== 'pending' || STATES.indexOf(status) < 1) {
      log.debug("Leaving AccessRequests.finish(). Already " + task.status +
                ".");
      return false;
    }
    const now = self.nowS();
    task.status = status;
    task.finishedAt = now;
    if (self.claimHeld && self.claimHeld === task.id) {
      task.decidedOnce = true;
    }
    task.keepUntil = Math.max(now + RETENTION_S,
      task.approval ? Number(task.approval.approvedUntil) : 0);
    if (status === 'failed') {
      // `failed` is the status of a step that could not be written, so a
      // store that will not take this write either still gets the audit
      // row and the callback below: those are the record then.
      try {
        self.save(task);
      } catch (e) {
        log.debug("Caught in AccessRequests.finish(): " +
                  ((e && e.message) || e));
        log.error(self.deps.errorCodes.tag('STS-AUTHZEN-0142') +
                  'authzen: the failed access request ' + task.id +
                  ' could not be stored either: ' + ((e && e.message) || e));
      }
    } else {
      self.save(task);
    }
    // The idempotency key lives as long as the task, the profile's SHOULD.
    if (task.idempotency) {
      self.deps.index.set(task.idempotency.key,
        Object.assign({}, task.idempotency.row,
                      { until: task.keepUntil }));
    }
    audit.audit({
      action: 'authzen.access-request.' + status,
      actor: String((why && why.actor) || ''),
      protocol: 'AuthZEN',
      errorCode: (why && why.code) || undefined,
      detail: 'The access request ' + task.id + ' from ' + task.requester +
        ' (application "' + task.application + '") is ' + status +
        ((why && why.why) ? ': ' + String(why.why) : '') + '.'
    });
    // THE CALLBACK GOES ONCE THE DECISION IS IN THE STORE (#1590; rcbj,
    // 2026-12-16), and never if the operation that made it is rolled back.
    // The profile asks for no order between the two. A process that stops
    // in between leaves a finished task with no delivery row, which the
    // delivery job takes for outstanding (`deliveryOutstanding()`).
    writeScope.afterCommit(function () {
      // An item of a bulk request may be its last to finish (#2022): the
      // bundle's callback, which its first item carries, is tried too.
      if (task.bundle) {
        self.notifyBundleOf(String(task.bundle));
      }
      // Its Shared Signals event (#2022), where the application asked.
      self.signal(task);
      return self.notify(task);
    });
    log.debug("Leaving AccessRequests.finish().");
    return true;
  }

  // Writes the denial record. A failure leaves the token issued: the
  // by-value form still verifies, and an evaluation_id of this denial is
  // then unknown (0073).
  //
  // A SIZE CAP, AT THE INSERT (#1204): `authzen.accessRequestMaxDenials`
  // rows per realm. A full store records nothing new, and the denial is
  // still requestable by its binding_token; an evaluation_id-only
  // submission of it is then unknown (0073). The full store is logged when
  // it fills and when it has room again, never once per denial.
  private recordDenial(record: Json): boolean {
    const { log, errorCodes, denials, audit } = this.deps;
    log.debug("Entering AccessRequests.recordDenial().");
    const id = String(record.evaluationId);
    const cap = this.seconds('authzen.accessRequestMaxDenials');
    const realms = this.deps.realms;
    const realm = String((realms && typeof realms.currentId === 'function'
      ? realms.currentId() : '') || '');
    const held = typeof denials.size === 'number' ? denials.size : 0;
    if (cap > 0 && held >= cap && !denials.get(id)) {
      if (!denialsFull.has(realm)) {
        denialsFull.add(realm);
        log.warn(errorCodes.tag('STS-AUTHZEN-0144') + 'authzen: this ' +
                 'realm holds ' + held + ' requestable denials ' +
                 '(authzen.accessRequestMaxDenials), so new ones are not ' +
                 'recorded; each is still requestable by its ' +
                 'binding_token.');
        audit.audit({ action: 'authzen.access-request.denials-full',
                      actor: 'the access request service',
                      protocol: 'AuthZEN', errorCode: 'STS-AUTHZEN-0144',
                      detail: 'The requestable denial store is full (' +
                              held + ' of ' + cap + '). A new denial is ' +
                              'requestable by its binding_token only ' +
                              'until the job removes old ones.' });
      }
      log.debug("Leaving AccessRequests.recordDenial(). Full.");
      return false;
    }
    if (denialsFull.delete(realm)) {
      log.info('authzen: the requestable denial store has room again; ' +
               'denials are recorded by evaluation_id once more.');
    }
    try {
      denials.set(id, record);
    } catch (e) {
      log.debug("Caught in AccessRequests.recordDenial(): " +
                ((e && e.message) || e));
      log.debug("Leaving AccessRequests.recordDenial(). Not written.");
      log.error(errorCodes.tag('STS-AUTHZEN-0139') + 'authzen: the ' +
                'requestable denial ' + record.evaluationId + ' could not ' +
                'be recorded, so an evaluation_id-only submission of it ' +
                'cannot be resolved; the binding_token is still issued: ' +
                ((e && e.message) || e));
      return false;
    }
    log.debug("Leaving AccessRequests.recordDenial().");
    return true;
  }

  // The denial named by an evaluation_id, in the shape `submit()` reads off
  // a binding token, or null when this realm has none for this base that
  // it still keeps.
  private denialByEvaluation(evaluationId: string, base: string): Json | null {
    const { log, denials } = this.deps;
    log.debug("Entering AccessRequests.denialByEvaluation().");
    const id = String(evaluationId || '').slice(0, MAX_ID);
    const row = id ? denials.get(id) : null;
    let bound: Json = null;
    if (row && row.base === base && Number(row.keepUntil) > this.nowS()) {
      bound = {
        jti: row.jti,
        typ: 'authzen-access-request-denial',
        denial_expires_at: row.denialExpiresAt,
        evaluation_id: row.evaluationId,
        subject: row.subject,
        resource: row.resource,
        action: row.action,
        context: row.context || {},
        binding_context_members: row.bindingContextMembers || [],
        binding_hash: row.bindingHash,
        caller: row.caller,
        application: row.application,
        terms: row.terms,
        exp: row.exp
      };
    }
    log.debug("Leaving AccessRequests.denialByEvaluation(). " + !!bound);
    return bound;
  }

  // -------------------------------------------------------------------------
  // THE SUBMISSION (the profile's section on it).
  // -------------------------------------------------------------------------
  /**
   * Verifies one submission's shape, denial binding, freshness, tuple and
   * the caller's scope, without consuming anything (#1204: a bulk
   * submission's every item is checked by this, as a single one is).
   *
   * @param req - the request, for the base
   * @param caller - the admitted caller
   * @param body - the submission, or one bulk item made into one
   * @param scope - `(caller, application)` → the caller's scope check
   * @returns `{ bound, scoped, base }`, or `{ refusal }`
   */
  private verifyOne(req: Req, caller: Json, body: unknown,
                    scope: (caller: Json, application: string) => Json):
    Json {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AccessRequests.verifyOne().");
    const no = AccessRequests.refusal;
    // THE SHAPE IS THE MODEL'S (#1579): `AccessRequestSubmission` — the
    // members it takes, BULK's refused, the denied tuple's three objects.
    // `denial`, `requested_access` and `callback` are read at their own
    // places below, between the checks that need state.
    const shape = authzenModel.read('access-request', body);
    if (shape) {
      log.debug("Leaving AccessRequests.verifyOne(). " + shape.code);
      return no(400, '', shape.code, shape.message);
    }
    const given: Json = body;
    const denial = given.denial;
    const unbound = authzenModel.field('access-request', 'denial', denial);
    if (unbound) {
      log.debug("Leaving AccessRequests.verifyOne(). No denial.");
      return no(400, 'not_requestable', unbound.code, unbound.message);
    }
    const base = self.baseOf(req);
    // THE TOKEN IS AUTHORITATIVE WHEN IT IS PRESENT. evaluation_id is a
    // binding only with no token, resolved from the denial record. Either
    // way the echo and the freshness below run before anything is consumed.
    let bound: Json = null;
    if (denial.binding_token) {
      bound = self.verifyBinding(String(denial.binding_token), base);
      if (!bound) {
        log.debug("Leaving AccessRequests.verifyOne(). Did not verify.");
        return no(400, 'invalid_denial_binding', 'STS-AUTHZEN-0073',
                  'denial.binding_token is not one this realm issued ' +
                  'for this endpoint.');
      }
      if (denial.evaluation_id !== undefined &&
          String(denial.evaluation_id) !== String(bound.evaluation_id || '')) {
        log.debug("Leaving AccessRequests.verifyOne(). evaluation_id " +
                  "differs.");
        return no(400, 'invalid_denial_binding', 'STS-AUTHZEN-0074',
                  'denial.evaluation_id is not the evaluation the ' +
                  'binding_token names.');
      }
    } else {
      bound = self.denialByEvaluation(String(denial.evaluation_id || ''),
                                      base);
      if (!bound) {
        log.debug("Leaving AccessRequests.verifyOne(). No such denial.");
        return no(400, 'invalid_denial_binding', 'STS-AUTHZEN-0073',
                  'denial.evaluation_id names no requestable denial this ' +
                  'realm issued for this endpoint.');
      }
    }
    const now = self.nowS();
    const echoed = Date.parse(String(denial.expires_at || ''));
    if (String(denial.expires_at || '') !== String(bound.denial_expires_at)) {
      log.debug("Leaving AccessRequests.verifyOne(). expires_at differs.");
      return no(400, 'invalid_denial_binding', 'STS-AUTHZEN-0074',
                'denial.expires_at is not the value the denial carried; ' +
                'echo it unchanged.');
    }
    const deadline = Math.min(Number(bound.exp) || 0,
                              Math.floor(echoed / 1000) || 0);
    if (!(deadline > 0) || now > deadline + SKEW_S) {
      log.debug("Leaving AccessRequests.verifyOne(). Expired.");
      return no(410, 'expired_denial', 'STS-AUTHZEN-0075',
                'The requestable denial expired at ' +
                String(denial.expires_at) + '; evaluate again for a ' +
                'fresh one.');
    }
    const mismatch = self.bindingMismatch(bound, given, caller.name);
    if (mismatch) {
      log.debug("Leaving AccessRequests.verifyOne(). " + mismatch);
      return no(400, 'invalid_denial_binding', 'STS-AUTHZEN-0074',
                'The request does not match the denial it names: ' +
                mismatch + '.');
    }
    // A token that proved the tuple by hash and carried no inline claims:
    // the task's tuple is the submission's, now that the hash matched.
    if (!isObject(bound.subject)) {
      const members = bound.binding_context_members;
      bound.subject = AccessRequests.bound('subject', given.subject);
      bound.resource = AccessRequests.bound('resource', given.resource);
      bound.action = AccessRequests.bound('action', given.action);
      bound.context = Array.isArray(members)
        ? AccessRequests.relevant(given.context, members) : {};
    }
    // THE APPLICATION IS STILL THE CALLER'S: a scope taken away between
    // the denial and the submission ends the request here.
    const scoped = scope(caller, String(bound.application || ''));
    if (!scoped.application) {
      log.debug("Leaving AccessRequests.verifyOne(). Out of scope.");
      return no(403, '', 'STS-AUTHZEN-0077', 'This caller may no longer ' +
                'ask about the application "' +
                String(bound.application).slice(0, 120) + '".');
    }
    log.debug("Leaving AccessRequests.verifyOne().");
    return { bound: bound, scoped: scoped, base: base };
  }

  // A refusal `verifyOne()` hands back, written by its caller.
  private static refusal(status: number, type: string, code: string,
                         detail: string): Json {
    log.debug("Entering AccessRequests.refusal(). " + code);
    log.debug("Leaving AccessRequests.refusal().");
    return { refusal: { status: status, type: type, code: code,
                        detail: detail } };
  }

  /**
   * Answers one submission: the binding verified, the task made (or found
   * again by its Idempotency-Key or its binding token), and the approvers
   * mailed. Writes the response.
   *
   * @param req - the request
   * @param res - the response
   * @param caller - the admitted caller, `{ name, kind, identifier }`
   * @param body - the parsed body, or undefined when it was not JSON
   * @param scope - `(caller, application)` → the caller's scope check
   */
  submit(req: Req, res: Res, caller: Json, body: unknown,
         scope: (caller: Json, application: string) => Json): void {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AccessRequests.submit().");
    // THE BULK COMPANION (#1204): `items`, while it is on, is a bundle of
    // single submissions; off, the single model refuses `items` as before.
    if (isObject(body) && (body as Json).items !== undefined &&
        self.bulkOn()) {
      self.submitBulk(req, res, caller, body as Json, scope);
      log.debug("Leaving AccessRequests.submit(). A bulk submission.");
      return;
    }
    const one = self.verifyOne(req, caller, body, scope);
    if (one.refusal) {
      // error-code: none — verifyOne()'s own code, carried on its refusal.
      self.problem(res, one.refusal.status, one.refusal.type,
                   one.refusal.code, one.refusal.detail);
      log.debug("Leaving AccessRequests.submit(). " + one.refusal.code);
      return;
    }
    const given: Json = body;
    const bound: Json = one.bound;
    const scoped: Json = one.scoped;
    const base: string = one.base;
    // IDEMPOTENCY, scoped to the authenticated caller (the profile's
    // SHOULD), compared over the canonical body.
    const key = String(req.headers['idempotency-key'] || '').slice(0, 256);
    const fingerprint = stsCrypto.digest('sha256',
      AccessRequests.canonical(AccessRequests.withoutAssertion(given)),
      'base64url');
    const again = (key ? self.recalled('idem', caller.name + '\n' + key)
                       : null) ||
                  self.recalled('jti', String(bound.jti || ''));
    if (again) {
      const earlier = self.task(String(again.task));
      // A TASK THE SUBJECT MADE ON THE HOSTED FORM (#1204) is this denial's
      // one task: its PEP gets it back, unless it asks for something else.
      const formMade = !!earlier && earlier.origin === 'form' &&
        self.sameAugmentations(earlier, given);
      if (earlier && (again.fingerprint === fingerprint || formMade) &&
          earlier.requester === caller.name) {
        res.status(earlier.status === 'pending' ? HttpStatus.ACCEPTED :
                   HttpStatus.CREATED)
           .type('application/json').set('Cache-Control', 'no-store')
           .set('Location', self.handleOf(earlier).status_endpoint)
           .send(JSON.stringify(self.bodyOf(earlier,
             self.languagesOf(req)), null, 2));
        log.debug("Leaving AccessRequests.submit(). The same request.");
        return;
      }
      self.problem(res, 409, 'duplicate_request', 'STS-AUTHZEN-0076',
                   'This ' + (key ? 'Idempotency-Key' : 'denial') + ' was ' +
                   'already used for a request whose body differs.');
      log.debug("Leaving AccessRequests.submit(). A duplicate.");
      return;
    }
    const asked = self.requestedAccess(given, bound.terms || {});
    if (asked.problem) {
      self.problem(res, 400, '', asked.code, asked.problem);
      log.debug("Leaving AccessRequests.submit(). " + asked.code);
      return;
    }
    const callback = self.callbackOf(given.callback, caller);
    if (callback.problem) {
      self.problem(res, 400, '', callback.code || 'STS-AUTHZEN-0079',
                   callback.problem);
      log.debug("Leaving AccessRequests.submit(). A callback refused.");
      return;
    }
    // THE ACTOR COMPANION (#1204): a claimed chain verified against the
    // caller's own credential, or refused; `client.source` as recorded.
    const acting = self.actorOf(given.client, caller, base);
    if (acting.problem) {
      self.problem(res, 400, '', acting.code, acting.problem);
      log.debug("Leaving AccessRequests.submit(). " + acting.code);
      return;
    }
    if (self.pendingCount() >=
        self.seconds('authzen.accessRequestMaxPending')) {
      self.problem(res, 503, '', 'STS-AUTHZEN-0078', 'This realm holds as ' +
                   'many pending access requests as it may ' +
                   '(authzen.accessRequestMaxPending); try again later.');
      log.debug("Leaving AccessRequests.submit(). Full.");
      return;
    }
    const entries = self.entriesOf(bound, caller.name, caller.kind);
    if (!entries) {
      self.unreadProblem(res);
      log.debug("Leaving AccessRequests.submit(). Unread.");
      return;
    }
    const task = self.openTask({
      entries: entries,
      base: base, requester: caller.name, requesterKind: caller.kind,
      client: isObject(given.client)
        ? { id: String(given.client.id || '').slice(0, MAX_ID),
            name: String(given.client.name || '').slice(0, MAX_TEXT) }
        : null,
      application: scoped.application, bound: bound, asked: asked,
      callback: callback.value, key: key, fingerprint: fingerprint,
      actor: caller.name, origin: 'pep', formSubmittedBy: '',
      acting: acting.actor, source: acting.source });
    res.status(task.status === 'pending' ? HttpStatus.ACCEPTED :
               HttpStatus.CREATED)
       .type('application/json').set('Cache-Control', 'no-store')
       .set('Location', self.handleOf(task).status_endpoint)
       .send(JSON.stringify(self.bodyOf(task, self.languagesOf(req)), null,
                            2));
    log.debug("Leaving AccessRequests.submit(). " + task.id + " " +
              task.status);
  }

  /**
   * Opens a task for a verified denial: the row, its indexes, the audit
   * row, emergency access where it applies, and the approvers' mail. The
   * one place a task is made, for a PEP's submission and the hosted
   * form's (#1204) alike.
   *
   * @param spec - `{ entries, base, requester, requesterKind, client,
   *   application, bound, asked, callback, key, fingerprint, actor, origin,
   *   formSubmittedBy }`
   * @returns the task
   */
  private openTask(spec: Json): Json {
    const self = this;
    const { log, helpers } = this.deps;
    log.debug("Entering AccessRequests.openTask(). " + spec.origin);
    const now = self.nowS();
    const bound = spec.bound;
    const asked = spec.asked;
    const key = String(spec.key || '');
    const task: Json = {
      id: 'arq_' + helpers.randomId(24),
      status: 'pending',
      realm: String(self.deps.realms.currentId() || ''),
      base: spec.base,
      requester: spec.requester,
      requesterKind: spec.requesterKind,
      client: spec.client || null,
      application: spec.application,
      evaluationId: String(bound.evaluation_id || ''),
      subject: bound.subject,
      // Whose entries the two are, where they are people of this realm.
      // See `sameNames()`.
      subjectEntry: spec.entries.subject,
      requesterEntry: spec.entries.requester,
      resource: bound.resource,
      action: bound.action,
      context: bound.context || {},
      contextMembers: bound.binding_context_members || [],
      terms: bound.terms || {},
      requestedUntil: asked.until,
      emergency: asked.emergency,
      justification: asked.justification,
      // The catalog item the request chose (#1204), '' when none.
      entitlement: String(asked.entitlement || ''),
      // And its item of the dependent catalog (#2022), '' when none.
      entitlementScope: String(asked.entitlementScope || ''),
      // A STANDING SUBSCRIPTION (#2022) where the submission named no
      // callback of its own and the requesting application has one.
      callback: spec.callback || self.standingCallbackOf({
        name: spec.requester, kind: spec.requesterKind }) || null,
      createdAt: now,
      expiresAt: now + self.seconds('authzen.accessRequestLifetimeS'),
      keepUntil: now + self.seconds('authzen.accessRequestLifetimeS') +
                 RETENTION_S,
      approval: null,
      decidedBy: '',
      idempotency: null
    };
    // Where the request was made: `pep`, or `form` with the person who
    // submitted it there (#1204), for the audit row and the console.
    if (spec.origin === 'form') {
      task.origin = 'form';
      task.formSubmittedBy = String(spec.formSubmittedBy || '');
    }
    // THE VERIFIED ACTOR CHAIN AND THE SOURCE (#1204, the ACTOR
    // companion), context for the approvers and the audit, never a fact.
    if (spec.acting) {
      task.actor = spec.acting;
    }
    // ONE ITEM OF A BULK REQUEST (#1204): its bundle and its position.
    // The first item CARRIES the bundle's callback (#2022): its spec and
    // its deliveries, per aggregate status, ride on that row, so they are
    // merged, retried and kept by the machinery every task's are.
    if (spec.bundle) {
      task.bundle = String(spec.bundle);
      task.position = Number(spec.position) || 0;
      if (spec.bundleCallback) {
        task.bundleCallback = spec.bundleCallback;
      }
    }
    if (spec.source) {
      task.source = spec.source;
    }
    const indexRow: Json = { fingerprint: spec.fingerprint };
    if (key) {
      const indexKey = 'idem:' + stsCrypto.credentialDigest(
        spec.requester + '\n' + key);
      task.idempotency = { key: indexKey, row: Object.assign(
        { task: task.id }, indexRow) };
    }
    self.save(task);
    if (key) {
      self.remember('idem', spec.requester + '\n' + key, task.id, indexRow,
                    task.keepUntil);
    }
    self.remember('jti', String(bound.jti || ''), task.id, indexRow,
                  Number(bound.exp) + SKEW_S);
    self.deps.audit.audit({
      action: 'authzen.access-request.submitted',
      actor: spec.actor,
      protocol: 'AuthZEN',
      detail: 'The access request ' + task.id + ' was submitted for a ' +
        String(task.subject.type || '') + ' to ' +
        String(task.action.name || '') + ' a ' +
        String(task.resource.type || '') + ', application "' +
        task.application + '"' + (task.emergency ? ', as an emergency' : '') +
        (task.entitlement ? ', for the entitlement "' +
          String(task.entitlement).slice(0, 128) + '"' : '') +
        (task.actor ? ', acted for by ' + (task.actor.chain || [])
          .map(function (one: Json) {
            return String(one.id).slice(0, 128);
          }).join(' for ') : '') +
        (key ? ', with an Idempotency-Key' : '') +
        (task.origin === 'form' ? ', by its subject on the hosted form, ' +
          'for the PEP ' + String(task.requester) : '') + '.'
    });
    // EMERGENCY ACCESS (the profile's `requested_access.emergency`, a
    // request signal and never an override): only where the policy's own
    // advice allowed it, with a business justification, for the shortest
    // lifetime, approved at once and every approver told for the review
    // after use the profile asks for.
    if (task.emergency) {
      self.approve(task, { username: '', door: 'emergency' },
                   'emergency access the policy allows, justified: ' +
                   String(task.justification).slice(0, 200));
    }
    self.mailApprovers(task);
    log.debug("Leaving AccessRequests.openTask(). " + task.id);
    return task;
  }

  /**
   * Whether a PEP's submission asks for what the hosted form already asked
   * (#1204): nothing at all, or the same justification, end and emergency.
   *
   * @param task - the form's task
   * @param given - the PEP's submission
   * @returns true when it asks for nothing else
   */
  private sameAugmentations(task: Json, given: Json): boolean {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AccessRequests.sameAugmentations().");
    const context: Json = isObject(given.context) ? given.context : {};
    if (given.requested_access === undefined &&
        context.business_justification === undefined) {
      log.debug("Leaving AccessRequests.sameAugmentations(). Nothing asked.");
      return true;
    }
    const asked = self.requestedAccess(given, task.terms || {});
    const out = !asked.problem &&
      Number(asked.until || 0) === Number(task.requestedUntil || 0) &&
      !!asked.emergency === !!task.emergency &&
      String(asked.justification || '') ===
        String(task.justification || '') &&
      String(asked.entitlement || '') === String(task.entitlement || '') &&
      String(asked.entitlementScope || '') ===
        String(task.entitlementScope || '');
    log.debug("Leaving AccessRequests.sameAugmentations(). " + out);
    return out;
  }

  // -------------------------------------------------------------------------
  // THE BULK COMPANION (#1204). This service issues no bundle denial — a
  // batch evaluation answers each item with a requestable denial of its own
  // — so every item carries its own `denial` (its section 3.1) and a
  // top-level one is bundle binding material it never issued. Each item is
  // checked exactly as a single submission is (`verifyOne()`, with the
  // top-level subject and context), and becomes an ordinary task: approvers
  // decide it alone, and its approval verifies alone (section 3.6). The
  // bundle is an index row holding the items' ids in order; its Task
  // Handle is built from them whenever it is read (section 3.4). A
  // callback on a bulk submission (#2022), while
  // `authzen.accessRequestBulkCallbacks` is on, is carried by the first
  // item's row and sent once for the aggregate, `partial` included
  // (`notify()`); off, it is refused as before.
  // -------------------------------------------------------------------------
  /**
   * Whether `items` is read (`authzen.accessRequestBulk`).
   *
   * @returns true when it and the profile are on
   */
  bulkOn(): boolean {
    const { log, config } = this.deps;
    log.debug("Entering AccessRequests.bulkOn().");
    log.debug("Leaving AccessRequests.bulkOn().");
    return this.enabled() &&
      config.value('authzen.accessRequestBulk') === true;
  }

  /**
   * Whether a bulk submission may carry a callback
   * (`authzen.accessRequestBulkCallbacks`, #2022).
   *
   * @returns true when it and the bulk companion are on
   */
  bulkCallbacksOn(): boolean {
    const { log, config } = this.deps;
    log.debug("Entering AccessRequests.bulkCallbacksOn().");
    log.debug("Leaving AccessRequests.bulkCallbacksOn().");
    return this.bulkOn() &&
      config.value('authzen.accessRequestBulkCallbacks') === true;
  }

  /**
   * Answers a bulk submission: every item verified, then every item a
   * task, then the bundle's Task Handle.
   *
   * @param req - the request
   * @param res - the response
   * @param caller - the admitted caller
   * @param given - the submission, with `items`
   * @param scope - `(caller, application)` → the caller's scope check
   */
  private submitBulk(req: Req, res: Res, caller: Json, given: Json,
                     scope: (caller: Json, application: string) => Json):
    void {
    const self = this;
    const { log, helpers, index } = this.deps;
    log.debug("Entering AccessRequests.submitBulk().");
    const most = self.seconds('authzen.accessRequestMaxBulkItems');
    const items: Json[] = Array.isArray(given.items) ? given.items : [];
    if (!Array.isArray(given.items) || !items.length || items.length > most ||
        !items.every(isObject)) {
      self.problem(res, 400, '', 'STS-AUTHZEN-0157', 'items must hold ' +
                   'from 1 to ' + most + ' objects, each with resource, ' +
                   'action and its own denial.');
      log.debug("Leaving AccessRequests.submitBulk(). Bad items.");
      return;
    }
    if (given.resource !== undefined || given.action !== undefined) {
      self.problem(res, 400, '', 'STS-AUTHZEN-0156', 'With items, the ' +
                   'top-level resource and action are omitted (the BULK ' +
                   'companion\'s section 3.1).');
      log.debug("Leaving AccessRequests.submitBulk(). A top-level tuple.");
      return;
    }
    if (given.denial !== undefined ||
        !items.every(function (one: Json): boolean {
          return one.denial !== undefined;
        })) {
      self.problem(res, 400, 'invalid_denial_binding', 'STS-AUTHZEN-0158',
                   'Every item carries its own denial: this service issues ' +
                   'no bundle denial, so a top-level denial binds nothing.');
      log.debug("Leaving AccessRequests.submitBulk(). A bundle denial.");
      return;
    }
    // A CALLBACK ON A BULK REQUEST (#2022): only while
    // `authzen.accessRequestBulkCallbacks` is on, held to the caller's
    // registered URLs as a single submission's is. Off, refused as before.
    let bundleCallback: Json = null;
    if (given.callback !== undefined && !self.bulkCallbacksOn()) {
      self.problem(res, 400, '', 'STS-AUTHZEN-0160', 'A bulk submission ' +
                   'takes no callback in this realm ' +
                   '(authzen.accessRequestBulkCallbacks); poll the ' +
                   'bundle\'s status endpoint.');
      log.debug("Leaving AccessRequests.submitBulk(). A callback.");
      return;
    }
    if (given.callback !== undefined) {
      const read = self.callbackOf(given.callback, caller, true);
      if (read.problem) {
        self.problem(res, 400, '', read.code || 'STS-AUTHZEN-0079',
                     read.problem);
        log.debug("Leaving AccessRequests.submitBulk(). A callback " +
                  "refused.");
        return;
      }
      bundleCallback = read.value;
    }
    // IDEMPOTENCY OVER THE WHOLE BODY (section 3.1), per caller, first: a
    // retry finds its bundle before its items' denials read as used.
    const key = String(req.headers['idempotency-key'] || '').slice(0, 256);
    const fingerprint = stsCrypto.digest('sha256',
      AccessRequests.canonical(AccessRequests.withoutAssertion(given)),
      'base64url');
    const again = key ? self.recalled('idem', caller.name + '\n' + key)
      : null;
    if (again) {
      const earlier = self.bundleOf(String(again.task));
      if (earlier && again.fingerprint === fingerprint &&
          earlier.row.requester === caller.name) {
        self.sendBundle(res, earlier, self.languagesOf(req));
        log.debug("Leaving AccessRequests.submitBulk(). The same bundle.");
        return;
      }
      self.problem(res, 409, 'duplicate_request', 'STS-AUTHZEN-0076',
                   'This Idempotency-Key was already used for a request ' +
                   'whose body differs.');
      log.debug("Leaving AccessRequests.submitBulk(). A duplicate.");
      return;
    }
    // EACH ITEM, AS A SINGLE SUBMISSION WOULD BE CHECKED, before anything
    // is made.
    const top: Json = isObject(given.requested_access)
      ? given.requested_access : {};
    const checked: Json[] = [];
    for (let i = 0; i < items.length; i++) {
      const item = items[i];
      const merged: Json = Object.assign({}, top,
        isObject(item.requested_access) ? item.requested_access : {});
      const single: Json = {
        subject: given.subject, resource: item.resource,
        action: item.action, denial: item.denial };
      if (given.context !== undefined) {
        single.context = given.context;
      }
      if (Object.keys(merged).length) {
        single.requested_access = merged;
      }
      const one = self.verifyOne(req, caller, single, scope);
      if (one.refusal) {
        // error-code: none — verifyOne()'s own code, carried on its refusal.
        self.problem(res, one.refusal.status, one.refusal.type,
                     one.refusal.code, 'items[' + i + ']: ' +
                     one.refusal.detail);
        log.debug("Leaving AccessRequests.submitBulk(). Item " + i + ".");
        return;
      }
      if (checked.length &&
          one.scoped.application !== checked[0].scoped.application) {
        self.problem(res, 400, '', 'STS-AUTHZEN-0159', 'items[' + i + ']\'s ' +
                     'denial is about another application: one bulk ' +
                     'request is one application\'s.');
        log.debug("Leaving AccessRequests.submitBulk(). Mixed.");
        return;
      }
      const jti = String(one.bound.jti || '');
      if (self.recalled('jti', jti) ||
          checked.some(function (done: Json): boolean {
            return String(done.bound.jti || '') === jti;
          })) {
        self.problem(res, 409, 'duplicate_request', 'STS-AUTHZEN-0076',
                     'items[' + i + ']\'s denial was already requested.');
        log.debug("Leaving AccessRequests.submitBulk(). Item " + i +
                  " requested.");
        return;
      }
      const asked = self.requestedAccess(single, one.bound.terms || {});
      if (asked.problem) {
        // error-code: none — requestedAccess()'s own code.
        self.problem(res, 400, '', asked.code, 'items[' + i + ']: ' +
                     asked.problem);
        log.debug("Leaving AccessRequests.submitBulk(). " + asked.code);
        return;
      }
      checked.push({ bound: one.bound, scoped: one.scoped, base: one.base,
                     asked: asked });
    }
    const acting = self.actorOf(given.client, caller, checked[0].base);
    if (acting.problem) {
      // error-code: none — actorOf()'s own code.
      self.problem(res, 400, '', acting.code, acting.problem);
      log.debug("Leaving AccessRequests.submitBulk(). " + acting.code);
      return;
    }
    if (self.pendingCount() + checked.length >
        self.seconds('authzen.accessRequestMaxPending')) {
      self.problem(res, 503, '', 'STS-AUTHZEN-0078', 'This realm holds as ' +
                   'many pending access requests as it may ' +
                   '(authzen.accessRequestMaxPending); try again later.');
      log.debug("Leaving AccessRequests.submitBulk(). Full.");
      return;
    }
    const entries = checked.map(function (one: Json): Json {
      return self.entriesOf(one.bound, caller.name, caller.kind);
    });
    if (!entries.every(Boolean)) {
      self.unreadProblem(res);
      log.debug("Leaving AccessRequests.submitBulk(). Unread.");
      return;
    }
    const id = BUNDLE_PREFIX + helpers.randomId(24);
    const client = isObject(given.client)
      ? { id: String(given.client.id || '').slice(0, MAX_ID),
          name: String(given.client.name || '').slice(0, MAX_TEXT) }
      : null;
    const ids = checked.map(function (one: Json, i: number): string {
      return String(self.openTask({
        entries: entries[i], base: one.base,
        requester: caller.name, requesterKind: caller.kind,
        client: client, application: one.scoped.application,
        bound: one.bound, asked: one.asked, callback: null, key: '',
        fingerprint: fingerprint, actor: caller.name, origin: 'pep',
        formSubmittedBy: '', acting: acting.actor, source: acting.source,
        bundle: id, position: i,
        bundleCallback: i === 0 && bundleCallback
          ? Object.assign({ bundle: id }, bundleCallback) : null }).id);
    });
    const now = self.nowS();
    const until = now + self.seconds('authzen.accessRequestLifetimeS') +
      self.seconds('authzen.accessRequestMaxApprovalS') + RETENTION_S;
    index.set(BUNDLE_KEY + stsCrypto.credentialDigest(id),
              { id: id, tasks: ids, requester: caller.name,
                requesterEntry: entries[0].requester,
                base: checked[0].base, createdAt: now, until: until });
    if (key) {
      self.remember('idem', caller.name + '\n' + key, id,
                    { fingerprint: fingerprint }, until);
    }
    self.deps.audit.audit({
      action: 'authzen.access-request.submitted',
      actor: caller.name,
      protocol: 'AuthZEN',
      detail: 'The bulk access request ' + id + ' was submitted with ' +
        ids.length + ' item(s): ' + ids.join(', ') + '.'
    });
    self.sendBundle(res, self.bundleOf(id), self.languagesOf(req));
    log.debug("Leaving AccessRequests.submitBulk(). " + id);
  }

  /**
   * A bundle and its items, or null when there is none (or it is gone).
   *
   * @param id - the bundle's id
   * @returns `{ row, tasks }`
   */
  bundleOf(id: string): Json {
    const self = this;
    const { log, index } = this.deps;
    log.debug("Entering AccessRequests.bundleOf().");
    if (String(id || '').indexOf(BUNDLE_PREFIX) !== 0) {
      log.debug("Leaving AccessRequests.bundleOf(). Not a bundle.");
      return null;
    }
    const row = index.get(BUNDLE_KEY + stsCrypto.credentialDigest(
      String(id).slice(0, MAX_ID)));
    if (!row || Number(row.until) <= self.nowS()) {
      log.debug("Leaving AccessRequests.bundleOf(). None.");
      return null;
    }
    const tasks = (row.tasks || []).map(function (one: string): Json {
      return self.task(String(one));
    });
    log.debug("Leaving AccessRequests.bundleOf(). " + tasks.length);
    return { row: row, tasks: tasks };
  }

  // Each item's status, in order: a row that is gone reads as expired.
  private static itemStatuses(tasks: Json[]): string[] {
    log.debug("Entering AccessRequests.itemStatuses().");
    log.debug("Leaving AccessRequests.itemStatuses().");
    return (tasks || []).map(function (one: Json): string {
      return one ? String(one.status) : 'expired';
    });
  }

  /**
   * A bundle's aggregate status (the BULK companion's section 3.4):
   * pending while any item is, the one status all items share, or
   * `partial` when they finished differently.
   *
   * @param tasks - the bundle's items, in order (null where one is gone)
   * @returns the aggregate
   */
  static aggregateOf(tasks: Json[]): string {
    log.debug("Entering AccessRequests.aggregateOf().");
    const statuses = AccessRequests.itemStatuses(tasks);
    const distinct = statuses.filter(function (one: string, i: number) {
      return statuses.indexOf(one) === i;
    });
    log.debug("Leaving AccessRequests.aggregateOf().");
    return statuses.indexOf('pending') >= 0 ? 'pending'
      : distinct.length === 1 ? distinct[0] : 'partial';
  }

  /**
   * A bundle's Task Handle and body (section 3.4): the aggregate status,
   * and each item's resource, action, status and, once approved, its own
   * result. No top-level result.
   *
   * @param bundle - `bundleOf()`'s answer
   * @param languages - the caller's languages; null for a handle built for
   *   nobody (a callback's, #2022), which carries no display
   * @returns `{ task }`
   */
  bundleBody(bundle: Json, languages: string[] | null): Json {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AccessRequests.bundleBody().");
    const tasks: Json[] = bundle.tasks;
    const statuses = AccessRequests.itemStatuses(tasks);
    const status = AccessRequests.aggregateOf(tasks);
    const items = tasks.map(function (one: Json, i: number): Json {
      if (!one) {
        return { resource: {}, action: {}, status: statuses[i] };
      }
      const item: Json = { resource: one.resource, action: one.action,
                           status: String(one.status) };
      const result = self.bodyOf(one).result;
      if (result) {
        item.result = result;
      }
      return item;
    });
    const ends = tasks.map(function (one: Json): number {
      return one ? Number(one.status === 'pending' ? one.expiresAt
                                                   : one.keepUntil) : 0;
    });
    const endpoint = String(bundle.row.base) + REQUESTS_PATH + '/' +
      String(bundle.row.id);
    const handle: Json = { id: String(bundle.row.id), status: status,
                           status_endpoint: endpoint,
                           expires_at: instant(Math.max.apply(null,
                             ends.concat([0])) * 1000),
                           items: items };
    if (status === 'pending') {
      handle.links = { cancel: endpoint + '/cancel' };
    }
    const display = languages ? self.taskDisplay(status, languages) : null;
    if (display) {
      handle.display = display;
    }
    const out = { task: handle };
    authzenModel.hold('task-response', out, 'a bulk access request');
    log.debug("Leaving AccessRequests.bundleBody(). " + status);
    return out;
  }

  // Writes a bundle's answer: 202 while any item is pending, 201 once all
  // are finished.
  private sendBundle(res: Res, bundle: Json, languages: string[]): void {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.sendBundle().");
    const body = this.bundleBody(bundle, languages);
    res.status(body.task.status === 'pending' ? HttpStatus.ACCEPTED :
               HttpStatus.CREATED)
       .type('application/json').set('Cache-Control', 'no-store')
       .set('Location', body.task.status_endpoint)
       .send(JSON.stringify(body, null, 2));
    log.debug("Leaving AccessRequests.sendBundle().");
  }

  // The bundle a caller may read, or null with unknown_task written.
  private callersBundle(res: Res, caller: Json, id: string): Json {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.callersBundle().");
    const bundle = this.bundleOf(id);
    if (!bundle || !this.isRequester(caller, bundle.row)) {
      this.problem(res, HttpStatus.NOT_FOUND, 'unknown_task',
                   'STS-AUTHZEN-0080',
                   'There is no such task for this caller.');
      log.debug("Leaving AccessRequests.callersBundle(). Unknown.");
      return null;
    }
    log.debug("Leaving AccessRequests.callersBundle().");
    return bundle;
  }

  /**
   * A bundle's status endpoint.
   *
   * @param res - the response
   * @param caller - the admitted caller
   * @param id - the bundle's id
   */
  private bundleStatus(res: Res, caller: Json, id: string): void {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AccessRequests.bundleStatus().");
    const bundle = self.callersBundle(res, caller, id);
    if (!bundle) {
      log.debug("Leaving AccessRequests.bundleStatus(). Refused.");
      return;
    }
    const body = self.bundleBody(bundle, self.languagesOf((res as Json).req));
    if (body.task.status === 'pending') {
      res.set('Retry-After',
              String(self.seconds('authzen.accessRequestRetryAfterS')));
    }
    res.status(HttpStatus.OK).type('application/json').set('Cache-Control',
                                                           'no-store')
       .send(JSON.stringify(body, null, 2));
    log.debug("Leaving AccessRequests.bundleStatus(). " + body.task.status);
  }

  /**
   * A bundle's cancellation (section 3.6): every pending item cancelled,
   * the finished ones left; 409 when none was pending.
   *
   * @param res - the response
   * @param caller - the admitted caller
   * @param id - the bundle's id
   * @param body - the optional `{ reason }`
   */
  private async bundleCancel(res: Res, caller: Json, id: string,
                             body: unknown): Promise<void> {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AccessRequests.bundleCancel().");
    const bundle = self.callersBundle(res, caller, id);
    if (!bundle) {
      log.debug("Leaving AccessRequests.bundleCancel(). Refused.");
      return;
    }
    const given: Json = isObject(body) ? body : {};
    let cancelled = 0;
    let unclaimed = false;
    // EACH ITEM THROUGH ITS ONE DECISION CLAIM (#1590): an approval of one
    // at another node and this cancellation are not both answered.
    for (const one of bundle.tasks) {
      if (!one || one.status !== 'pending') {
        continue;
      }
      const done = await self.decidingOnce(one.id, function (): Json {
        const now = self.task(one.id);
        if (!now || now.status !== 'pending') {
          return { ok: false };
        }
        const ended = self.finish(now, 'cancelled', {
          actor: caller.name,
          why: 'with its bulk request ' + id + ', by the requesting PEP' +
            (given.reason ? ' (' + String(given.reason).slice(0, 64) + ')'
                          : '') });
        return { ok: !!ended };
      });
      if (done && done.ok) {
        cancelled += 1;
      } else if (self.deps.errorCodes.codeOf(done) === 'STS-AUTHZEN-0161') {
        unclaimed = true;
      }
    }
    if (!cancelled && unclaimed) {
      self.problem(res, 503, '', 'STS-AUTHZEN-0161',
                   'The cancellation could not be recorded just now, so ' +
                   'nothing was cancelled. Try again.');
      log.debug("Leaving AccessRequests.bundleCancel(). No claim store.");
      return;
    }
    if (!cancelled) {
      self.problem(res, 409, 'invalid_task_state', 'STS-AUTHZEN-0082',
                   'Every item of this request has already finished.');
      log.debug("Leaving AccessRequests.bundleCancel(). Finished.");
      return;
    }
    const answer = self.bundleBody(self.bundleOf(id),
                                   self.languagesOf((res as Json).req));
    res.status(HttpStatus.OK).type('application/json').set('Cache-Control',
                                                           'no-store')
       .send(JSON.stringify(answer, null, 2));
    log.debug("Leaving AccessRequests.bundleCancel(). " + cancelled);
  }

  // -------------------------------------------------------------------------
  // THE ACTOR COMPANION (#1204). An AuthZEN caller is the PEP itself — a
  // directory entry by its certificate, or a client by its own
  // client_credentials token (`authzen_caller.ts`) — so a credential here
  // can authorize two chains (its section 3.2): one link that is the
  // caller itself, or, link for link, the `act` chain of the caller's own
  // RFC 8693 token. Any other claimed chain is refused (0153): the MUST
  // governs the MAY of the same section, so nothing unverified is kept.
  // `client.source` has no verification in the draft and is audit-only.
  // Neither is ever an XACML fact: the approval question is unchanged.
  // `subject.properties.act` stays out of the binding (`bound()`), the
  // base profile's rule today; openid/authzen#756 would change that.
  // -------------------------------------------------------------------------
  /**
   * Whether `client.actor` and `client.source` are read
   * (`authzen.accessRequestActor`).
   *
   * @returns true when it and the profile are on
   */
  actorOn(): boolean {
    const { log, config } = this.deps;
    log.debug("Entering AccessRequests.actorOn().");
    log.debug("Leaving AccessRequests.actorOn().");
    return this.enabled() &&
      config.value('authzen.accessRequestActor') === true;
  }

  // -------------------------------------------------------------------------
  // AN ACTOR ASSERTION (#2022; rcbj, 2026-12-19). THIS SERVICE'S OWN
  // DESIGN, PENDING THE DRAFT: the ACTOR companion names "signed assertions
  // from a trusted issuer" as a proof of a chain and gives them no place
  // in the request. Here it is `client.actor.assertion`, a compact JWS
  // whose `iss` is the issuer vouching for the chain, `sub` the immediate
  // actor and `act` the rest (RFC 8693 section 4.1's nesting), `aud` this
  // realm's access request endpoint, `azp` the PEP submitting it, and
  // `exp`, `iat` and `jti`. It is verified, THROUGH `common/crypto.js`,
  // against the key sets the `authzen-actor-assertion` truststore use
  // case names that are BOUND TO `actor-issuer:<iss>` (#2149: never a
  // pool), pasted keys only, so no request makes this service dial
  // anything. It is spent ONCE across the cluster, by a claim on its
  // issuer and `jti` (STS-AUTHZEN-0167 a replay, 0168 a claim store that
  // cannot be asked), and only its digest is kept. Read BEFORE the
  // synchronous submission (`submit()`), whose `actorOf()` then compares
  // the chain the assertion vouches for with `client.actor`, link for
  // link. The assertion stays out of the idempotency fingerprint, so a
  // retry carries a fresh one and finds its task.
  // -------------------------------------------------------------------------
  /**
   * Whether an actor assertion is read (`authzen.accessRequestActorAssertions`,
   * #2022).
   *
   * @returns true when it and `authzen.accessRequestActor` are on
   */
  actorAssertionsOn(): boolean {
    const { log, config } = this.deps;
    log.debug("Entering AccessRequests.actorAssertionsOn().");
    log.debug("Leaving AccessRequests.actorAssertionsOn().");
    return this.actorOn() &&
      config.value('authzen.accessRequestActorAssertions') === true;
  }

  // A submission without its actor assertion: what the idempotency
  // fingerprint is taken over (#2022).
  private static withoutAssertion(given: Json): Json {
    log.debug("Entering AccessRequests.withoutAssertion().");
    if (!isObject(given) || !isObject(given.client) ||
        !isObject(given.client.actor) ||
        given.client.actor.assertion === undefined) {
      log.debug("Leaving AccessRequests.withoutAssertion(). None.");
      return given;
    }
    const actor = Object.assign({}, given.client.actor);
    delete actor.assertion;
    log.debug("Leaving AccessRequests.withoutAssertion().");
    return Object.assign({}, given, {
      client: Object.assign({}, given.client, { actor: actor }) });
  }

  /**
   * Reads and verifies a submission's `client.actor.assertion` (#2022),
   * spending it once. Answers the caller to submit as: the admitted one,
   * carrying the chain the assertion vouches for when there is one.
   *
   * @param req - the request, for this realm's endpoint
   * @param caller - the admitted caller
   * @param body - the parsed body
   * @returns a promise of `{ caller }`, or `{ status, problem, code }`
   */
  async actorAssertionOf(req: Req, caller: Json, body: unknown):
    Promise<Json> {
    const self = this;
    const { log, config } = this.deps;
    log.debug("Entering AccessRequests.actorAssertionOf().");
    const given: Json = body;
    const actor: Json = isObject(given) && isObject(given.client)
      ? given.client.actor : undefined;
    if (!self.actorAssertionsOn() || !isObject(actor) ||
        actor.assertion === undefined) {
      log.debug("Leaving AccessRequests.actorAssertionOf(). None read.");
      return { caller: caller };
    }
    // A hot path of one refusal: no Entering/Leaving pair.
    const refuse = function (why: string): Json {
      return { status: HttpStatus.BAD_REQUEST, code: 'STS-AUTHZEN-0166',
               problem: 'client.actor.assertion does not verify: ' + why +
                        '.' };
    };
    const jwt = actor.assertion;
    if (typeof jwt !== 'string' || jwt.length > ASSERTION_MAX_CHARS ||
        !COMPACT_JWS.test(jwt)) {
      log.debug("Leaving AccessRequests.actorAssertionOf(). Not a JWS.");
      return refuse('it is not a compact JWS');
    }
    let header: Json = null;
    let peeked: Json = null;
    try {
      const parts = jwt.split('.');
      header = JSON.parse(Buffer.from(parts[0], 'base64url')
        .toString('utf8'));
      peeked = JSON.parse(Buffer.from(parts[1], 'base64url')
        .toString('utf8'));
    } catch (e) {
      log.debug("Caught in AccessRequests.actorAssertionOf(): " +
                ((e && (e as Json).message) || e));
      header = null;
    }
    const alg = String((isObject(header) && header.alg) || '');
    const iss = isObject(peeked) && typeof peeked.iss === 'string'
      ? peeked.iss.slice(0, MAX_URL) : '';
    if (!alg || alg.toLowerCase() === 'none' || /^HS/i.test(alg) || !iss) {
      log.debug("Leaving AccessRequests.actorAssertionOf(). " +
                "Unverifiable.");
      return refuse('it names no issuer, or an algorithm a public key ' +
                    'cannot verify');
    }
    // THE ISSUER'S OWN KEYS, never a pool (#2149).
    const sources: Json = require('../common/truststores').keySources(
      ASSERTION_USE_CASE, { kind: 'actor-issuer', id: iss });
    const kid = String(header.kid || '');
    let keys: Json[] = [];
    (sources.sets || []).forEach(function (set: Json) {
      keys = keys.concat(set.keys || []);
    });
    keys = keys.filter(function (k: Json) {
      return !kid || !k.kid || k.kid === kid;
    });
    const audience = self.baseOf(req) + REQUESTS_PATH;
    let claims: Json = null;
    let why = 'no key set bound to actor-issuer:' + iss + ' is assigned ' +
      'to the ' + ASSERTION_USE_CASE + ' truststore use case';
    for (const jwk of keys) {
      const held = require('../common/certificate_trust').bareKey(jwk);
      if (!held.ok) {
        why = String(held.why);
        continue;
      }
      try {
        claims = stsCrypto.verifyJws(jwt, stsCrypto.publicKeyFromJwk(jwk), {
          algorithms: [alg], issuer: iss, audience: audience,
          clockTolerance: Number(config.value('oauth2.clockSkewS')) || 0
        });
        break;
      } catch (e) {
        log.debug("Caught in AccessRequests.actorAssertionOf(): " +
                  ((e && (e as Json).message) || e));
        why = 'its signature or a claim did not verify (' +
          String((e && (e as Json).message) || e).slice(0, 200) + ')';
        claims = null;
      }
    }
    if (!claims) {
      log.debug("Leaving AccessRequests.actorAssertionOf(). Not verified.");
      return refuse(why);
    }
    const now = self.nowS();
    const exp = Number(claims.exp);
    const iat = Number(claims.iat);
    const jti = typeof claims.jti === 'string' ? claims.jti : '';
    const own = [caller.name, caller.clientId, caller.identifier]
      .filter(Boolean).map(String);
    if (!Number.isFinite(exp) || !Number.isFinite(iat) || !jti ||
        jti.length > MAX_ID || exp - iat > ASSERTION_MAX_LIFETIME_S ||
        exp <= now) {
      log.debug("Leaving AccessRequests.actorAssertionOf(). Its lifetime.");
      return refuse('it needs exp, iat and jti, and lives at most ' +
                    ASSERTION_MAX_LIFETIME_S + ' seconds');
    }
    if (own.indexOf(String(claims.azp || '')) < 0) {
      log.debug("Leaving AccessRequests.actorAssertionOf(). Another PEP.");
      return refuse('its azp is not the caller submitting it');
    }
    // THE CHAIN IT VOUCHES FOR: `sub`, then each nested `act`.
    const chain: Json[] = [];
    let at: Json = { sub: claims.sub, act: claims.act };
    while (isObject(at) && chain.length <= MAX_ACT_DEPTH) {
      if (typeof at.sub !== 'string' || !at.sub) {
        break;
      }
      chain.push({ id: at.sub, issuer: typeof at.iss === 'string' && at.iss
        ? at.iss : iss });
      at = at.act;
    }
    if (!chain.length || chain.length > MAX_ACT_DEPTH || isObject(at)) {
      log.debug("Leaving AccessRequests.actorAssertionOf(). A bad chain.");
      return refuse('its sub and act chain are not a chain of at most ' +
                    MAX_ACT_DEPTH);
    }
    // SPENT ONCE, on every node (the concurrency rule): a claim on its
    // issuer and jti for as long as it could still be presented.
    let spent: Json = null;
    try {
      spent = await self.deps.loadClaims().claim({
        scope: ASSERTION_CLAIM_SCOPE,
        value: stsCrypto.credentialDigest(iss + '\n' + jti),
        ttlMs: Math.max(1, exp - now +
          (Number(config.value('oauth2.clockSkewS')) || 0)) * 1000 });
    } catch (e) {
      log.debug("Caught in AccessRequests.actorAssertionOf(): " +
                ((e && (e as Json).message) || e));
      spent = { ok: false, reason: 'error' };
    }
    if (!spent || !spent.ok) {
      const used = !!spent && spent.reason === 'used';
      log.debug("Leaving AccessRequests.actorAssertionOf(). " +
                (used ? 'Replayed.' : 'Unclaimed.'));
      return used
        ? { status: HttpStatus.BAD_REQUEST, code: 'STS-AUTHZEN-0167', problem:
            'client.actor.assertion was already presented; an assertion ' +
            'is spent by the first submission that carries it.' }
        : { status: HttpStatus.SERVICE_UNAVAILABLE,
            code: 'STS-AUTHZEN-0168', problem:
            'client.actor.assertion could not be checked against the ' +
            'ones already presented; try again.' };
    }
    log.debug("Leaving AccessRequests.actorAssertionOf(). " + chain.length +
              " link(s) from " + iss);
    return { caller: Object.assign({}, caller, {
      actorAssertion: { iss: iss, chain: chain } }) };
  }

  /**
   * The links of an actor chain, immediate actor first: `{ id, issuer,
   * type }` each, from `client.actor`'s `id`/`issuer`/`type` and then the
   * nested `act`'s `sub`/`iss`/`sub_profile`; or a sentence when its shape
   * is wrong.
   *
   * @param actor - `client.actor`
   * @returns `{ links }` or `{ problem }`
   */
  private actorLinks(actor: unknown): Json {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.actorLinks().");
    const links: Json[] = [];
    // A hot path of one walk: no Entering/Leaving pair.
    const text = function (value: unknown, most: number): string | null {
      if (value === undefined) {
        return '';
      }
      return typeof value === 'string' && value.length <= most
        ? value : null;
    };
    let at: unknown = actor;
    let depth = 0;
    while (at !== undefined) {
      if (!isObject(at) || depth >= MAX_ACT_DEPTH) {
        log.debug("Leaving AccessRequests.actorLinks(). Not a chain.");
        return { problem: 'client.actor must be an object, its act ' +
                          'nested objects, at most ' + MAX_ACT_DEPTH +
                          ' deep.' };
      }
      const one: Json = at;
      const id = text(depth ? one.sub : one.id, 256);
      const issuer = text(depth ? one.iss : one.issuer, MAX_URL);
      const type = text(depth ? one.sub_profile : one.type, 64);
      if (!id || issuer === null || type === null) {
        log.debug("Leaving AccessRequests.actorLinks(). A bad link.");
        return { problem: 'Every link of client.actor needs a string ' +
                          (depth ? 'sub' : 'id') + ', and its ' +
                          (depth ? 'iss and sub_profile' :
                                   'issuer and type') +
                          ', when present, must be short strings.' };
      }
      const link: Json = { id: id };
      if (issuer) {
        link.issuer = issuer;
      }
      if (type) {
        link.type = type;
      }
      links.push(link);
      at = one.act;
      depth += 1;
    }
    log.debug("Leaving AccessRequests.actorLinks(). " + links.length);
    return { links: links };
  }

  /**
   * Whether approval is routed by an actor (`authzen.accessRequestActorRouting`,
   * #2022): it, and the verified chain it reads, are on.
   *
   * @returns true when it and `authzen.accessRequestActor` are on
   */
  actorRoutingOn(): boolean {
    const { log, config } = this.deps;
    log.debug("Entering AccessRequests.actorRoutingOn().");
    log.debug("Leaving AccessRequests.actorRoutingOn().");
    return this.actorOn() &&
      config.value('authzen.accessRequestActorRouting') === true;
  }

  /**
   * The owners of the actors a task's verified chain names in this
   * directory, as stored DNs: the ACTOR companion's section 3 lets routing
   * consider any identity in the chain, and this service routes to the
   * owners of each link that is one of this realm's applications or
   * service accounts (#2022). Only when the advice asked for it
   * (`approver-actor-owners`), routing is on, and the chain was verified;
   * a link another issuer vouched for names nothing here.
   *
   * @param task - the row
   * @returns `{ asked, owners }`: whether the advice and the switch ask
   *   for it at all, and the owner DNs found (none when nothing resolves)
   */
  actorOwnersOf(task: Json): { asked: boolean; owners: string[] } {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.actorOwnersOf().");
    const terms: Json = (task && task.terms) || {};
    const actor: Json = task && task.actor;
    const chain: Json[] = actor && Array.isArray(actor.chain)
      ? actor.chain : [];
    const local: number[] = actor && Array.isArray(actor.local)
      ? actor.local : [];
    if (!terms.actorOwners || !this.actorRoutingOn() || !chain.length ||
        !local.length) {
      log.debug("Leaving AccessRequests.actorOwnersOf(). Not asked.");
      return { asked: false, owners: [] };
    }
    const self = this;
    const ownership = this.deps.loadOwnership();
    const owners: string[] = [];
    local.forEach(function (i: number) {
      const link = chain[i];
      if (!link || !link.id) {
        return;
      }
      // THE ENTRY THE LINK NAMES, by identifier, username or DN, as the
      // AuthZEN tab resolves a caller: an application or a service account,
      // the two kinds a workload or an agent is. A person has no owners.
      let entry: Json = null;
      try {
        entry = self.deps.loadAdmin().callerOf(String(link.id));
      } catch (e) {
        // A register that cannot be read routes to nobody: the safe
        // direction, as `eligible()` reads it.
        log.debug("Caught in AccessRequests.actorOwnersOf(): " +
                  ((e && e.message) || e));
        entry = null;
      }
      if (!entry || (entry.kind !== 'application' &&
                     entry.kind !== 'service-account')) {
        return;
      }
      const facts = ownership.objectOf(entry.kind, String(entry.name));
      ((facts && facts.found && facts.owners) || []).forEach(
        function (dn: string) {
          if (dn && owners.indexOf(dn) < 0) {
            owners.push(dn);
          }
        });
    });
    log.debug("Leaving AccessRequests.actorOwnersOf(). " + owners.length);
    return { asked: true, owners: owners };
  }

  /**
   * Reads and verifies `client.actor`, and reads `client.source` (the
   * ACTOR companion's sections 3.1 and 3.2).
   *
   * @param client - the submission's `client`
   * @param caller - the admitted caller
   * @param base - this realm's base, its issuer for a self link
   * @returns `{ actor, source }` (each null when absent or off), or
   *   `{ problem, code }`
   */
  actorOf(client: unknown, caller: Json, base: string): Json {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AccessRequests.actorOf().");
    if (!self.actorOn() || !isObject(client)) {
      log.debug("Leaving AccessRequests.actorOf(). Not read.");
      return { actor: null, source: null };
    }
    const given: Json = client;
    let source: Json = null;
    if (given.source !== undefined) {
      const s: Json = given.source;
      const fine = isObject(s) &&
        ['session_id', 'integration_id'].every(function (name: string) {
          return s[name] === undefined ||
            (typeof s[name] === 'string' && s[name].length <= 256);
        }) &&
        (s.external_url === undefined ||
         (typeof s.external_url === 'string' &&
          s.external_url.length <= MAX_URL &&
          /^https:\/\/[^\s/?#]+/i.test(s.external_url)));
      if (!fine) {
        log.debug("Leaving AccessRequests.actorOf(). A bad source.");
        return { problem: 'client.source must be an object whose ' +
                          'session_id and integration_id are short ' +
                          'strings and whose external_url is an https ' +
                          'URL.', code: 'STS-AUTHZEN-0155' };
      }
      source = {};
      ['session_id', 'external_url', 'integration_id'].forEach(
        function (name: string) {
          if (s[name]) {
            source[name] = String(s[name]);
          }
        });
      if (!Object.keys(source).length) {
        source = null;
      }
    }
    if (given.actor === undefined) {
      log.debug("Leaving AccessRequests.actorOf(). No actor.");
      return { actor: null, source: source };
    }
    const read = self.actorLinks(given.actor);
    if (read.problem) {
      log.debug("Leaving AccessRequests.actorOf(). A bad chain.");
      return { problem: read.problem, code: 'STS-AUTHZEN-0155' };
    }
    const links: Json[] = read.links;
    const own = [caller.name, caller.clientId, caller.identifier]
      .filter(Boolean).map(String);
    const issuers = [String(base || ''), String(caller.iss || '')]
      .filter(Boolean);
    // 1. ONE LINK THAT IS THE CALLER ITSELF.
    const itself = links.length === 1 &&
      own.indexOf(String(links[0].id)) >= 0 &&
      (!links[0].issuer || issuers.indexOf(String(links[0].issuer)) >= 0);
    // 2. THE CALLER'S OWN TOKEN'S `act` CHAIN, LINK FOR LINK.
    let carried = false;
    if (!itself && isObject(caller.act)) {
      const chain: Json[] = [];
      let at: Json = caller.act;
      while (isObject(at) && chain.length <= MAX_ACT_DEPTH) {
        chain.push(at);
        at = at.act;
      }
      carried = chain.length === links.length &&
        links.every(function (link: Json, i: number) {
          const token = chain[i];
          const iss = String(token.iss || caller.iss || '');
          return String(token.sub || '') === String(link.id) &&
            (!link.issuer || String(link.issuer) === iss);
        });
    }
    // 3. AN ACTOR ASSERTION'S CHAIN (#2022), verified and spent by
    // `actorAssertionOf()` before this: link for link, each link's issuer
    // the one the assertion gives it. The recorded link carries that
    // issuer, so routing never reads a link the assertion's issuer vouched
    // for as this realm's.
    const vouched: Json[] = !itself && !carried && caller.actorAssertion &&
      self.actorAssertionsOn() ? caller.actorAssertion.chain || [] : [];
    const asserted = vouched.length > 0 && vouched.length === links.length &&
      links.every(function (link: Json, i: number) {
        return String(vouched[i].id) === String(link.id) &&
          (!link.issuer || String(link.issuer) === String(vouched[i].issuer));
      });
    if (asserted) {
      links.forEach(function (link: Json, i: number) {
        link.issuer = String(vouched[i].issuer);
      });
    }
    if (!itself && !carried && !asserted) {
      log.debug("Leaving AccessRequests.actorOf(). Not authorized.");
      return { problem: 'The caller\'s credential does not authorize the ' +
                        'actor chain in client.actor.',
               code: 'STS-AUTHZEN-0154' };
    }
    // THE LINKS THIS REALM NAMES (#2022, routing by an actor): no issuer,
    // or one of this realm's own. A link another issuer vouched for is
    // verified as a claim of the token, but its id is that issuer's, so
    // it never names an entry of this directory.
    const local: number[] = [];
    links.forEach(function (link: Json, i: number) {
      if (!link.issuer || issuers.indexOf(String(link.issuer)) >= 0) {
        local.push(i);
      }
    });
    log.debug("Leaving AccessRequests.actorOf(). " + links.length +
              " link(s), " + (itself ? 'the caller itself' :
                              carried ? 'its token' : 'an assertion'));
    return { actor: { chain: links,
                      verifiedBy: itself ? 'caller' :
                        carried ? 'token' : 'assertion',
                      local: local },
             source: source };
  }

  // -------------------------------------------------------------------------
  // THE CATALOG COMPANION (#1204). A catalog here is the POLICY'S: the
  // entitlements the access-request advice lists for the denied tuple, so
  // it is scoped to the original Subject, Resource and Action by
  // construction (its sections 7 and 11). The Catalogs Document and the
  // Catalog Endpoint answer only the caller the denial was answered to,
  // while it is still scoped to the application; anybody else is told
  // nothing (0149). A query string is never logged (section 13).
  // -------------------------------------------------------------------------
  /**
   * Whether the catalogs answer (`authzen.accessRequestCatalogs`).
   *
   * @returns true when it and the profile are on
   */
  catalogsOn(): boolean {
    const { log, config } = this.deps;
    log.debug("Entering AccessRequests.catalogsOn().");
    log.debug("Leaving AccessRequests.catalogsOn().");
    return this.enabled() &&
      config.value('authzen.accessRequestCatalogs') === true;
  }

  /**
   * Whether a Catalog Item carries the well-known members beside its value
   * and label (`authzen.accessRequestCatalogItemFields`, #2022).
   *
   * @returns true when it and the catalogs are on
   */
  catalogItemFieldsOn(): boolean {
    const { log, config } = this.deps;
    log.debug("Entering AccessRequests.catalogItemFieldsOn().");
    log.debug("Leaving AccessRequests.catalogItemFieldsOn().");
    return this.catalogsOn() &&
      config.value('authzen.accessRequestCatalogItemFields') === true;
  }

  /**
   * Whether the dependent catalog answers (`authzen.accessRequestCatalogScopes`,
   * #2022): a second catalog-backed field, `requested_access.entitlement_scope`,
   * whose Catalog Reference names `scope_params` `{ entitlement }`.
   *
   * @returns true when it and the catalogs are on
   */
  catalogScopesOn(): boolean {
    const { log, config } = this.deps;
    log.debug("Entering AccessRequests.catalogScopesOn().");
    log.debug("Leaving AccessRequests.catalogScopesOn().");
    return this.catalogsOn() &&
      config.value('authzen.accessRequestCatalogScopes') === true;
  }

  // The dependent catalog's items under one entitlement (#2022).
  private static scopesUnder(terms: Json, entitlement: string): Json[] {
    log.debug("Entering AccessRequests.scopesUnder().");
    log.debug("Leaving AccessRequests.scopesUnder().");
    return ((terms && terms.entitlementScopes) || []).filter(
      function (one: Json) {
        return String(one.entitlement) === String(entitlement);
      });
  }

  /**
   * The entitlements of a recorded denial the subject already holds: a
   * task of the same subject, asked by the same caller about the same
   * application and the same tuple, approved for that entitlement, whose
   * approval is live — what `verify()` would accept from this caller
   * (#2022, the CATALOG companion's `granted`). Found through the subject
   * index, never a walk of the store. Informational: the draft forbids a
   * PEP to take it for a decision, and nothing here does either.
   *
   * @param row - the denial record
   * @returns the values held
   */
  grantedValues(row: Json): string[] {
    const self = this;
    const { log, index } = this.deps;
    log.debug("Entering AccessRequests.grantedValues().");
    const subject = String(((row && row.subject) || {}).id || '').trim();
    const held: string[] = [];
    if (!subject) {
      log.debug("Leaving AccessRequests.grantedValues(). No subject.");
      return held;
    }
    const noted = index.get(AccessRequests.subjectKey(subject));
    const ids: string[] = noted && Array.isArray(noted.tasks)
      ? noted.tasks : [];
    const now = self.nowS();
    const asked: Json = { subject: row.subject, resource: row.resource,
                          action: row.action, context: row.context };
    ids.forEach(function (id: string) {
      const task = self.task(String(id));
      if (!task || task.status !== 'approved' || !task.entitlement ||
          !task.approval || task.approval.revokedAt ||
          Number(task.approval.approvedUntil) <= now ||
          String(task.requester) !== String(row.caller) ||
          String(task.application) !== String(row.application) ||
          !AccessRequests.sameTuple(task, asked,
                                    task.contextMembers || [])) {
        return;
      }
      const value = String(task.entitlement);
      if (held.indexOf(value) < 0) {
        held.push(value);
      }
    });
    log.debug("Leaving AccessRequests.grantedValues(). " + held.length);
    return held;
  }

  /**
   * The recorded denial a catalog call names, for its own caller, or null
   * with the refusal written.
   *
   * @param res - the response
   * @param caller - the admitted caller
   * @param evaluationId - the denial's id, from the path
   * @param scope - `(caller, application)` → the caller's scope check
   * @returns the record, or null
   */
  private catalogDenial(res: Res, caller: Json, evaluationId: string,
                        scope: (caller: Json, application: string) => Json):
    Json | null {
    const self = this;
    const { log, denials } = this.deps;
    log.debug("Entering AccessRequests.catalogDenial().");
    if (!self.catalogsOn()) {
      // 403 while off (#2208): the Catalog Profile prescribes no status.
      self.problem(res, 403, '', 'STS-AUTHZEN-0153', 'The access request ' +
                   'catalogs are turned off in this realm ' +
                   '(authzen.accessRequestCatalogs).');
      log.debug("Leaving AccessRequests.catalogDenial(). Off.");
      return null;
    }
    const id = String(evaluationId || '').slice(0, MAX_ID);
    const row = id ? denials.get(id) : null;
    const ok = !!row && Number(row.keepUntil) > self.nowS() &&
      String(row.caller) === String(caller.name) &&
      ((row.terms || {}).entitlements || []).length > 0 &&
      !!scope(caller, String(row.application || '')).application;
    if (!ok) {
      self.problem(res, 404, '', 'STS-AUTHZEN-0150', 'There is no catalog ' +
                   'for this caller under that denial.');
      log.debug("Leaving AccessRequests.catalogDenial(). Unknown.");
      return null;
    }
    log.debug("Leaving AccessRequests.catalogDenial().");
    return row;
  }

  /**
   * Answers a denial's Catalogs Document (the CATALOG companion's
   * section 6): the one catalog-backed field and its endpoint.
   *
   * @param req - the request, for the base
   * @param res - the response
   * @param caller - the admitted caller
   * @param evaluationId - the denial's id
   * @param scope - the caller's scope check
   */
  catalogsDocument(req: Req, res: Res, caller: Json, evaluationId: string,
                   scope: (caller: Json, application: string) => Json):
    void {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AccessRequests.catalogsDocument().");
    const row = self.catalogDenial(res, caller, evaluationId, scope);
    if (!row) {
      log.debug("Leaving AccessRequests.catalogsDocument(). Refused.");
      return;
    }
    const fields: Json = {};
    fields[ENTITLEMENT_POINTER] = {
      endpoint: self.baseOf(req) + CATALOGS_PATH + '/' +
        encodeURIComponent(String(row.evaluationId)) + '/entitlements',
      search_param: 'q'
    };
    // THE DEPENDENT FIELD (#2022), where the advice gives one: its
    // endpoint is called with the entitlement the PEP chose, which is the
    // one scope parameter accepted (rcbj, 2026-12-19).
    if (self.catalogScopesOn() &&
        ((row.terms || {}).entitlementScopes || []).length) {
      const scopeParams: Json = {};
      scopeParams[SCOPE_PARAM] = ENTITLEMENT_POINTER;
      fields[SCOPE_POINTER] = {
        endpoint: self.baseOf(req) + CATALOGS_PATH + '/' +
          encodeURIComponent(String(row.evaluationId)) +
          '/entitlement-scopes',
        search_param: 'q',
        scope_params: scopeParams
      };
    }
    const body = authzenModel.held('catalogs-document', { fields: fields },
                                   'the Catalogs Document');
    res.status(HttpStatus.OK).type('application/json').set('Cache-Control',
                                                           'no-store')
       .send(JSON.stringify(body, null, 2));
    log.debug("Leaving AccessRequests.catalogsDocument().");
  }

  /**
   * Answers the entitlements Catalog Endpoint (the CATALOG companion's
   * sections 7 and 8): the denial's items matching `q`, a page at a time.
   *
   * @param req - the request, for `q`, `cursor` and `limit`
   * @param res - the response
   * @param caller - the admitted caller
   * @param evaluationId - the denial's id
   * @param scope - the caller's scope check
   */
  catalogItems(req: Req, res: Res, caller: Json, evaluationId: string,
               scope: (caller: Json, application: string) => Json,
               scoped?: boolean): void {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AccessRequests.catalogItems()." +
              (scoped ? ' The dependent catalog.' : ''));
    if (scoped && self.catalogsOn() && !self.catalogScopesOn()) {
      self.problem(res, 403, '', 'STS-AUTHZEN-0164', 'The dependent ' +
                   'access request catalog is turned off in this realm ' +
                   '(authzen.accessRequestCatalogScopes).');
      log.debug("Leaving AccessRequests.catalogItems(). Scopes off.");
      return;
    }
    const row = self.catalogDenial(res, caller, evaluationId, scope);
    if (!row) {
      log.debug("Leaving AccessRequests.catalogItems(). Refused.");
      return;
    }
    // A hot path of one read: no Entering/Leaving pair.
    const first = function (value: unknown): string {
      return String((Array.isArray(value) ? value[0] : value) || '');
    };
    const query: Json = req.query || {};
    // THE SCOPE PARAMETER (#2022): the dependent catalog answers only
    // under an entitlement the denial lists, which the PEP resolved first
    // (section 7). Any other parameter is ignored, as section 7 asks.
    const under = scoped ? first(query[SCOPE_PARAM]).slice(0, MAX_ID) : '';
    if (scoped && !((row.terms || {}).entitlements || []).some(
      function (one: Json) {
        return String(one.value) === under;
      })) {
      self.problem(res, 400, '', 'STS-AUTHZEN-0163', SCOPE_PARAM + ' must ' +
                   'be one of the values the entitlements catalog lists.');
      log.debug("Leaving AccessRequests.catalogItems(). No scope.");
      return;
    }
    const q = first(query.q).trim().toLowerCase().slice(0, 256);
    const asked = Math.floor(Number(first(query.limit)) || 0);
    const limit = asked > 0 ? Math.min(asked, CATALOG_PAGE_MAX)
      : CATALOG_PAGE;
    // The cursor is bound to the search AND the scope: a cursor of one
    // entitlement's list does not page another's.
    const tag = stsCrypto.digest('sha256', q + (scoped ? '\n' + under : ''),
                                 'base64url').slice(0, 16);
    let offset = 0;
    const cursor = first(query.cursor);
    if (cursor) {
      let read: Json = null;
      try {
        read = JSON.parse(Buffer.from(cursor, 'base64url').toString('utf8'));
      } catch (e) {
        log.debug("Caught in AccessRequests.catalogItems(): " +
                  ((e && e.message) || e));
        read = null;
      }
      if (!isObject(read) || read.q !== tag ||
          !Number.isInteger(read.o) || read.o < 0) {
        self.problem(res, 400, '', 'STS-AUTHZEN-0151', 'cursor is not one ' +
                     'this Catalog Endpoint issued for this search.');
        log.debug("Leaving AccessRequests.catalogItems(). A bad cursor.");
        return;
      }
      offset = read.o;
    }
    const source: Json[] = scoped
      ? AccessRequests.scopesUnder(row.terms || {}, under)
      : ((row.terms || {}).entitlements || []);
    const matching = source.filter(
      function (one: Json) {
        return !q || String(one.value).toLowerCase().indexOf(q) >= 0 ||
          String(one.label).toLowerCase().indexOf(q) >= 0;
      });
    // THE WELL-KNOWN MEMBERS (#2022, section 8), while they are on: the
    // advice's risk and owner as it gave them, and `granted` only where it
    // is true. The owner is the policy's to disclose (section 12): it is
    // here only because the advice the denial was signed over names it.
    const fields = !scoped && self.catalogItemFieldsOn();
    const granted = fields ? self.grantedValues(row) : [];
    const page = matching.slice(offset, offset + limit).map(
      function (one: Json) {
        const item: Json = { value: String(one.value),
                             label: String(one.label) };
        if (fields && one.risk) {
          item.risk_level = String(one.risk);
        }
        if (fields && one.owner) {
          item.owner = String(one.owner);
        }
        if (fields && granted.indexOf(String(one.value)) >= 0) {
          item.granted = true;
        }
        return item;
      });
    const body: Json = { items: page, total: matching.length };
    if (offset + limit < matching.length) {
      body.next_cursor = Buffer.from(JSON.stringify(
        { o: offset + limit, q: tag }), 'utf8').toString('base64url');
    }
    res.status(HttpStatus.OK).type('application/json').set('Cache-Control',
                                                           'no-store')
       .send(JSON.stringify(authzenModel.held('catalog-response', body,
         'the Catalog Endpoint'), null, 2));
    log.debug("Leaving AccessRequests.catalogItems(). " + page.length);
  }

  // -------------------------------------------------------------------------
  // THE HOSTED FORM AND THE TICKET (#1204; the profile's sections 16, 7.1
  // and 11.11). `form_url` is the portal page `/portal/access-request`
  // with the denial's `evaluation_id`; the subject signs in there and
  // submits the denial's access request themselves. The task is the one a
  // PEP's own submission would make — the recorded tuple, application and
  // terms, `requester` the PEP the denial was answered to — so that PEP
  // reads it, cancels it and re-evaluates with its approval, and gets it
  // back when it submits the same denial (`sameAugmentations()`). The draft
  // does not say how what the person gives reaches the task; making the
  // denial's own submission is this service's answer. `links.ticket` is
  // the same page with the task's id. Nothing on either names an approver
  // (section 19). Only the denial's SUBJECT is answered, the same refusal
  // (0146) whether or not the thing exists.
  // -------------------------------------------------------------------------
  /**
   * Whether the hosted form is on (`authzen.accessRequestForm`).
   *
   * @returns true when it and the profile are on
   */
  formOn(): boolean {
    const { log, config } = this.deps;
    log.debug("Entering AccessRequests.formOn().");
    log.debug("Leaving AccessRequests.formOn().");
    return this.enabled() &&
      config.value('authzen.accessRequestForm') === true;
  }

  /**
   * The portal's base for a base of this realm's PDP: the same origin on a
   * default install, the portal's listener where it has one.
   *
   * @param base - this realm's base, the prefix included
   * @returns the portal's base, the prefix included
   */
  private portalBaseOf(base: string): string {
    const { log, helpers } = this.deps;
    log.debug("Entering AccessRequests.portalBaseOf().");
    let out = String(base || '');
    try {
      out = String(helpers.rebaseTo(out, 'portal') || out);
    } catch (e) {
      // The PDP's own base: the page answers there too.
      log.debug("Caught in AccessRequests.portalBaseOf(): " +
                ((e && e.message) || e));
    }
    log.debug("Leaving AccessRequests.portalBaseOf().");
    return out;
  }

  /**
   * A requestable denial's `form_url`.
   *
   * @param base - this realm's base
   * @param evaluationId - the denial's id
   * @returns the URL
   */
  formUrlOf(base: string, evaluationId: string): string {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.formUrlOf().");
    log.debug("Leaving AccessRequests.formUrlOf().");
    return this.portalBaseOf(base) + FORM_PATH + '?evaluation_id=' +
      encodeURIComponent(evaluationId);
  }

  /**
   * A Task Handle's `links.ticket`.
   *
   * @param task - the row
   * @returns the URL
   */
  ticketUrlOf(task: Json): string {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.ticketUrlOf().");
    log.debug("Leaving AccessRequests.ticketUrlOf().");
    return this.portalBaseOf(String(task.base || '')) + FORM_PATH +
      '?request=' + encodeURIComponent(String(task.id));
  }

  /**
   * Whether a person is the subject a denial or a task names: its type one
   * of `authzen.resolveSubjectTypes`, and the row's entry theirs. A row that
   * knows no entry goes by its id, one of the person's names. A person whose
   * entry cannot be read is the subject of nothing.
   *
   * @param who - `approverIdentity()` of the signed-in person
   * @param row - the denial or the task
   * @returns true when it is them
   */
  private isSubject(who: Json, row: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.isSubject().");
    const given: Json = isObject(row.subject) ? row.subject : {};
    if (who.unread || !this.isPersonType(given)) {
      log.debug("Leaving AccessRequests.isSubject(). Unread, or not a " +
                "person's type.");
      return false;
    }
    const id = String(given.id == null ? '' : given.id).trim().toLowerCase();
    const out = row.subjectEntry ? row.subjectEntry === who.entry
      : !!id && who.identity.indexOf(id) >= 0;
    log.debug("Leaving AccessRequests.isSubject(). " + out);
    return out;
  }

  /**
   * What the form shows of a recorded denial: what it asks, and what the
   * person may add. Never who approves.
   *
   * @param row - the denial's record
   * @returns the view's `request`
   */
  private formRequestOf(row: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.formRequestOf().");
    const terms: Json = row.terms || {};
    const until = Math.min(Number(row.exp) || 0,
      Math.floor(Date.parse(String(row.denialExpiresAt || '')) / 1000) || 0);
    const out: Json = {
      evaluationId: String(row.evaluationId),
      subject: row.subject || {},
      action: row.action || {},
      resource: row.resource || {},
      application: String(row.application || ''),
      expiresAt: until,
      emergency: terms.emergency === true,
      entitlements: this.catalogsOn()
        ? (terms.entitlements || []).map(function (one: Json) {
          return { value: String(one.value), label: String(one.label) };
        }) : [],
      maxApprovalS: Number(terms.maxSeconds) > 0
        ? Math.min(Number(terms.maxSeconds),
                   this.seconds('authzen.accessRequestMaxApprovalS'))
        : this.seconds('authzen.accessRequestMaxApprovalS')
    };
    // The advice's own words only: the page is translated in the browser,
    // and the service's sentence is the browser's heading there.
    if (this.displays() && (terms.displayTitle || terms.displayDescription)) {
      out.display = {};
      if (terms.displayTitle) {
        out.display.title = String(terms.displayTitle);
      }
      if (terms.displayDescription) {
        out.display.description = String(terms.displayDescription);
      }
    }
    log.debug("Leaving AccessRequests.formRequestOf().");
    return out;
  }

  /**
   * What the page shows of a task: its status and what it asks.
   *
   * @param task - the row
   * @returns the view's `task`
   */
  private formTaskOf(task: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.formTaskOf().");
    const out: Json = {
      id: String(task.id),
      status: String(task.status),
      origin: task.origin === 'form' ? 'form' : 'pep',
      subject: task.subject || {},
      action: task.action || {},
      resource: task.resource || {},
      application: String(task.application || ''),
      createdAt: Number(task.createdAt) || 0,
      expiresAt: Number(task.expiresAt) || 0
    };
    if (task.status === 'approved' && task.approval &&
        !task.approval.revokedAt) {
      out.approvedUntil = Number(task.approval.approvedUntil) || 0;
    }
    if (task.entitlement) {
      out.entitlement = String(task.entitlement);
    }
    if (task.entitlementScope) {
      out.entitlementScope = String(task.entitlementScope);
    }
    log.debug("Leaving AccessRequests.formTaskOf().");
    return out;
  }

  /**
   * The requests whose subject is this person, newest first, through the
   * subject index — never a walk of the store.
   *
   * @param username - the signed-in person
   * @returns the rows
   */
  private mineOf(username: string): Json[] {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AccessRequests.mineOf().");
    const seen = new Set<string>();
    const out: Json[] = [];
    const who = self.approverIdentity(username);
    who.identity.forEach(function (name: string) {
      self.idsUnder(AccessRequests.subjectKey(name)).forEach(
        function (id: string) {
          if (seen.has(id)) {
            return;
          }
          seen.add(id);
          const task = self.task(id);
          if (task && Number(task.keepUntil) > self.nowS() &&
              self.isSubject(who, task)) {
            out.push(self.formTaskOf(task));
          }
        });
    });
    out.sort(function (a: Json, b: Json) {
      return b.createdAt - a.createdAt;
    });
    log.debug("Leaving AccessRequests.mineOf(). " + out.length);
    return out.slice(0, MAX_MINE);
  }

  /**
   * The page's answer: the form for a denial (`evaluationId`), the ticket
   * for a request (`request`), or the person's own requests (neither).
   *
   * @param username - the signed-in person
   * @param asked - `{ evaluationId, request }`
   * @returns `{ view }`, or `{ refusal: { status, code, message }, view }`
   */
  formView(username: string, asked: Json): Json {
    const self = this;
    const { log, denials } = this.deps;
    log.debug("Entering AccessRequests.formView().");
    const view: Json = { enabled: self.formOn(), mode: 'mine' };
    const refuse = function (status: number, code: string,
                             message: string): Json {
      log.debug("Entering refuse(). " + code);
      log.debug("Leaving refuse().");
      return { refusal: { status: status, code: code, message: message },
               view: { enabled: view.enabled, mode: 'none' } };
    };
    if (!view.enabled) {
      log.debug("Leaving AccessRequests.formView(). Off.");
      return { view: { enabled: false, mode: 'none' } };
    }
    const who = self.approverIdentity(username);
    const evaluationId = String((asked || {}).evaluationId || '')
      .slice(0, MAX_ID);
    const requestId = String((asked || {}).request || '').slice(0, MAX_ID);
    if (requestId) {
      const task = self.task(requestId);
      if (!task || Number(task.keepUntil) <= self.nowS() ||
          !self.isSubject(who, task)) {
        log.debug("Leaving AccessRequests.formView(). Not theirs.");
        return refuse(404, 'STS-AUTHZEN-0147', 'There is no access ' +
                      'request about you with that id.');
      }
      view.mode = 'task';
      view.task = self.formTaskOf(task);
      log.debug("Leaving AccessRequests.formView(). The ticket.");
      return { view: view };
    }
    if (!evaluationId) {
      view.mine = self.mineOf(username);
      log.debug("Leaving AccessRequests.formView(). Their requests.");
      return { view: view };
    }
    const row = denials.get(evaluationId);
    if (!row || Number(row.keepUntil) <= self.nowS()) {
      log.debug("Leaving AccessRequests.formView(). No such denial.");
      return refuse(404, 'STS-AUTHZEN-0146', 'This link names no access ' +
                    'request that can be made here. Ask the application ' +
                    'again for a new one.');
    }
    // The request it became, where it did: that row knows whose it is.
    const again = self.recalled('jti', String(row.jti || ''));
    const earlier = again ? self.task(String(again.task)) : null;
    if (!self.isSubject(who, earlier || row)) {
      log.debug("Leaving AccessRequests.formView(). Not their denial.");
      return refuse(404, 'STS-AUTHZEN-0147', 'This access request is not ' +
                    'about you, so you cannot make it.');
    }
    if (earlier) {
      view.mode = 'task';
      view.task = self.formTaskOf(earlier);
      log.debug("Leaving AccessRequests.formView(). Already made.");
      return { view: view };
    }
    const request = self.formRequestOf(row);
    if (!(request.expiresAt > 0) ||
        self.nowS() > request.expiresAt + SKEW_S) {
      log.debug("Leaving AccessRequests.formView(). Expired.");
      return refuse(410, 'STS-AUTHZEN-0148', 'This access request can no ' +
                    'longer be made: its link has expired. Ask the ' +
                    'application again for a new one.');
    }
    view.mode = 'denial';
    view.request = request;
    log.debug("Leaving AccessRequests.formView(). The form.");
    return { view: view };
  }

  /**
   * The person submits the access request a recorded denial allows, on
   * the hosted form.
   *
   * @param username - the signed-in person
   * @param given - `{ evaluationId, justification, durationS, emergency }`
   * @returns `{ ok, task }`, or `{ ok: false, status, code, error, view }`
   */
  submitByForm(username: string, given: Json): Json {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AccessRequests.submitByForm().");
    const refuse = function (status: number, code: string, error: string,
                             view: Json): Json {
      log.debug("Entering refuse(). " + code);
      log.debug("Leaving refuse().");
      return { ok: false, status: status, code: code, error: error,
               view: view || { enabled: self.formOn(), mode: 'none' } };
    };
    if (!self.formOn()) {
      log.debug("Leaving AccessRequests.submitByForm(). Off.");
      return refuse(403, 'STS-AUTHZEN-0149', 'Access requests cannot be ' +
                    'made here: the hosted form is turned off.', null);
    }
    const shown = self.formView(username,
      { evaluationId: String((given || {}).evaluationId || '') });
    if (shown.refusal) {
      log.debug("Leaving AccessRequests.submitByForm(). " +
                shown.refusal.code);
      return refuse(shown.refusal.status, shown.refusal.code,
                    shown.refusal.message, shown.view);
    }
    if (shown.view.mode !== 'denial') {
      log.debug("Leaving AccessRequests.submitByForm(). Already made.");
      return refuse(409, 'STS-AUTHZEN-0076', 'This access request was ' +
                    'already made.', shown.view);
    }
    const row = self.deps.denials.get(shown.view.request.evaluationId);
    const bound = self.denialByEvaluation(String(row.evaluationId),
                                          String(row.base || ''));
    if (!bound) {
      log.debug("Leaving AccessRequests.submitByForm(). Gone.");
      return refuse(404, 'STS-AUTHZEN-0146', 'This link names no access ' +
                    'request that can be made here.', null);
    }
    // THE SAME READER AS A PEP'S SUBMISSION: the schema's augmentations,
    // built from the form's fields.
    const durationS = Math.floor(Number((given || {}).durationS) || 0);
    const augmented: Json = { context: {}, requested_access: {} };
    const justification = String((given || {}).justification || '').trim();
    if (justification) {
      augmented.context.business_justification = justification;
    }
    if (durationS > 0) {
      augmented.requested_access.requested_until =
        instant((self.nowS() + durationS) * 1000);
    }
    if ((given || {}).emergency === true) {
      augmented.requested_access.emergency = true;
    }
    if ((given || {}).entitlement) {
      augmented.requested_access.entitlement =
        String((given || {}).entitlement);
    }
    // THE HOSTED FORM OFFERS NO DEPENDENT CATALOG (#2022): a request made
    // through it carries no entitlement scope, rather than being refused
    // for a field it never showed.
    const asked = self.requestedAccess(augmented, bound.terms || {}, true);
    if (asked.problem) {
      log.debug("Leaving AccessRequests.submitByForm(). " + asked.code);
      return refuse(400, asked.code, asked.problem, shown.view);
    }
    if (self.pendingCount() >=
        self.seconds('authzen.accessRequestMaxPending')) {
      log.debug("Leaving AccessRequests.submitByForm(). Full.");
      return refuse(503, 'STS-AUTHZEN-0078', 'This realm holds as many ' +
                    'pending access requests as it may; try again later.',
                    shown.view);
    }
    const entries = self.entriesOf(bound, bound.caller, '');
    if (!entries) {
      log.debug("Leaving AccessRequests.submitByForm(). Unread.");
      return refuse(HttpStatus.SERVICE_UNAVAILABLE, 'STS-AUTHZEN-0200',
                    'The directory could not be read, so no access request ' +
                    'was made; try again shortly.', shown.view);
    }
    const task = self.openTask({
      entries: entries,
      base: String(row.base || ''), requester: String(bound.caller || ''),
      requesterKind: '', client: null,
      application: String(bound.application || ''), bound: bound,
      asked: asked, callback: null, key: '',
      fingerprint: stsCrypto.digest('sha256',
        AccessRequests.canonical({ form: augmented,
                                   evaluation_id: row.evaluationId }),
        'base64url'),
      actor: username, origin: 'form', formSubmittedBy: username });
    log.debug("Leaving AccessRequests.submitByForm(). " + task.id);
    return { ok: true, task: task };
  }

  /**
   * Verifies a binding token: this realm's signature, the typ, the issuer,
   * the audience, and none of what an ID Token or an access token of this
   * realm says of a sign-in. Expiry is the caller's, with the skew.
   *
   * @param token - the compact JWS
   * @param base - this realm's base, as the submission reached it
   * @returns the claims, or null
   */
  verifyBinding(token: string, base: string): Json | null {
    const { log, helpers } = this.deps;
    log.debug("Entering AccessRequests.verifyBinding().");
    let claims: Json = null;
    try {
      claims = helpers.verifyOwnJws(token, { ignoreExpiration: true });
    } catch (e) {
      log.debug("Caught in AccessRequests.verifyBinding(): " +
                ((e && e.message) || e));
      claims = null;
    }
    const audiences = claims ? [].concat(claims.aud || []) : [];
    const ok = !!claims && !this.applicationEnded(claims) &&
      claims.typ === 'authzen-access-request-denial' &&
      claims.iss === base && audiences.indexOf(base + REQUESTS_PATH) >= 0 &&
      ['azp', 'nonce', 'auth_time', 'amr', 'client_id'].every(
        function (name) {
          return claims[name] === undefined;
        });
    log.debug("Leaving AccessRequests.verifyBinding(). " + ok);
    return ok ? claims : null;
  }

  /**
   * What differs between a submission and the denial it names, or ''.
   *
   * @param bound - the binding token's claims
   * @param given - the submission
   * @param callerName - the caller submitting it
   * @returns a short description, or ''
   */
  bindingMismatch(bound: Json, given: Json, callerName: string): string {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.bindingMismatch().");
    let out = '';
    if (String(bound.caller) !== String(callerName)) {
      out = 'the denial was answered to another caller';
    }
    const hash = typeof bound.binding_hash === 'string'
      ? bound.binding_hash : '';
    if (!out && hash) {
      let computed = '';
      try {
        const members = bound.binding_context_members;
        computed = AccessRequests.bindingHash(
          AccessRequests.bound('subject', given.subject),
          AccessRequests.bound('resource', given.resource),
          AccessRequests.bound('action', given.action),
          Array.isArray(members)
            ? AccessRequests.relevant(given.context, members) : {});
      } catch (e) {
        // A tuple JCS cannot hold is not the denied one.
        log.debug("Caught in AccessRequests.bindingMismatch(): " +
                  ((e && e.message) || e));
        computed = '';
      }
      if (computed !== hash) {
        out = 'binding_hash does not match the denied tuple';
      }
    }
    if (!out && isObject(bound.subject)) {
      ['subject', 'resource', 'action'].forEach(function (name: string) {
        if (!out && AccessRequests.canonical(AccessRequests.bound(name,
              given[name])) !== AccessRequests.canonical(bound[name])) {
          out = name + ' differs from the denied ' + name;
        }
      });
      if (!out && AccessRequests.canonical(AccessRequests.relevant(
            given.context, bound.binding_context_members || [])) !==
          AccessRequests.canonical(bound.context || {})) {
        out = 'an authorization-relevant context member (' +
              (bound.binding_context_members || []).join(', ') +
              ') differs from the denied evaluation\'s';
      }
    } else if (!out && !hash) {
      out = 'the binding token carries no denied tuple';
    }
    log.debug("Leaving AccessRequests.bindingMismatch(). " + (out || 'ok'));
    return out;
  }

  /**
   * The JSON Schema (draft 2020-12) of the augmentations a submission
   * may add (#1204). `$id` is the URL the document is served at.
   * `requestedAccess()` remains the reader: this document is what an
   * autonomous PEP is told to add, and a submission is not checked
   * against it. Other members of a submission, and other members of
   * `context`, stay allowed — the schema does not set
   * `additionalProperties` to false.
   *
   * @param id - the document's own URL
   * @returns the schema
   */
  static submissionSchema(id: string, catalogs?: boolean,
                          scopes?: boolean): Json {
    log.debug("Entering AccessRequests.submissionSchema().");
    const justification: Json = {
      type: 'string',
      minLength: 1,
      maxLength: MAX_TEXT,
      description: 'A business justification. It is trimmed, and at ' +
                   'most ' + MAX_TEXT + ' characters are kept. Required ' +
                   'when requested_access.emergency is true.'
    };
    const out: Json = {
      $schema: 'https://json-schema.org/draft/2020-12/schema',
      $id: id,
      title: 'Access request augmentations',
      description: 'What this realm accepts added to an access request ' +
                   'submission. Other members of the submission are the ' +
                   'profile\'s and are not described here. None of these ' +
                   'is required unless requested_access.emergency is true.',
      type: 'object',
      properties: {
        context: {
          type: 'object',
          properties: { business_justification: justification }
        },
        requested_access: {
          type: 'object',
          properties: {
            requested_until: {
              type: 'string',
              format: 'date-time',
              description: 'An RFC 3339 instant in the future. It ' +
                           'shortens the approval. Omitted, the ' +
                           'approval holds for the policy\'s maximum.'
            },
            emergency: {
              type: 'boolean',
              description: 'True asks for emergency access. The ' +
                           'denial\'s policy must allow it, which this ' +
                           'document cannot say. False and omitted are ' +
                           'an ordinary submission.'
            }
          }
        }
      },
      allOf: [{
        if: {
          type: 'object',
          properties: {
            requested_access: {
              type: 'object',
              properties: { emergency: { const: true } },
              required: ['emergency']
            }
          },
          required: ['requested_access']
        },
        then: {
          type: 'object',
          properties: {
            context: {
              type: 'object',
              properties: { business_justification: justification },
              required: ['business_justification']
            }
          },
          required: ['context']
        }
      }]
    };
    // THE CATALOG'S FIELD (#1204), described while the catalogs answer:
    // its values are the Catalog Endpoint's, so the schema says only its
    // shape (the CATALOG companion's section 6: the schema defines the
    // data, the Catalogs Document where it comes from).
    if (catalogs) {
      out.properties.requested_access.properties.entitlement = {
        type: 'string',
        minLength: 1,
        maxLength: MAX_ID,
        description: 'Required when the denial names ' +
                     'request_catalogs_url: one of the values its ' +
                     'Catalog Endpoint lists, exactly as listed.'
      };
    }
    // THE DEPENDENT FIELD (#2022), described while it answers.
    if (catalogs && scopes) {
      out.properties.requested_access.properties.entitlement_scope = {
        type: 'string',
        minLength: 1,
        maxLength: MAX_ID,
        description: 'Required when the Catalogs Document names ' +
                     SCOPE_POINTER + ' and the entitlement chosen has ' +
                     'items there: one of the values its Catalog ' +
                     'Endpoint lists with entitlement=<the entitlement ' +
                     'chosen>, exactly as listed.'
      };
    }
    log.debug("Leaving AccessRequests.submissionSchema().");
    return out;
  }

  /**
   * Reads `requested_access` (the two well-known members, the others
   * ignored as the profile's forward compatibility asks) and the
   * emergency path's justification.
   *
   * @param given - the submission
   * @param terms - the advice's terms
   * @param byForm - the hosted form's submission, which does not offer the
   *   dependent catalog (#2022): a scope is not required of it
   * @returns `{ until, emergency, justification }` or `{ problem, code }`
   */
  requestedAccess(given: Json, terms: Json, byForm?: boolean): Json {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AccessRequests.requestedAccess().");
    const shape = authzenModel.field('access-request', 'requested_access',
                                     given.requested_access);
    if (shape) {
      log.debug("Leaving AccessRequests.requestedAccess(). Not an object.");
      return { problem: shape.message, code: shape.code };
    }
    const asked: Json = given.requested_access === undefined ? {}
      : given.requested_access;
    let until = 0;
    if (asked.requested_until !== undefined) {
      const at = Date.parse(String(asked.requested_until));
      if (typeof asked.requested_until !== 'string' || !(at > 0) ||
          Math.floor(at / 1000) <= self.nowS()) {
        log.debug("Leaving AccessRequests.requestedAccess(). A bad until.");
        return { problem: 'requested_access.requested_until must be an ' +
                          'RFC 3339 instant in the future.',
                 code: 'STS-AUTHZEN-0096' };
      }
      until = Math.floor(at / 1000);
    }
    const emergency = asked.emergency === true;
    const context: Json = isObject(given.context) ? given.context : {};
    const justification = typeof context.business_justification ===
      'string' ? context.business_justification.trim().slice(0, MAX_TEXT)
               : '';
    if (emergency && !terms.emergency) {
      log.debug("Leaving AccessRequests.requestedAccess(). No emergency.");
      return { problem: 'requested_access.emergency was asked for, and the ' +
                        'policy that denied this does not allow emergency ' +
                        'access to it.',
               code: 'STS-AUTHZEN-0083' };
    }
    if (emergency && !justification) {
      log.debug("Leaving AccessRequests.requestedAccess(). Unjustified.");
      return { problem: 'Emergency access needs a business justification, ' +
                        'in context.business_justification.',
               code: 'STS-AUTHZEN-0083' };
    }
    // THE CATALOG'S VALUE, VALIDATED WHEN THE SUBMISSION ARRIVES (the
    // CATALOG companion's section 10.3): one of the denial's own
    // entitlements, required when it lists any. Off, the advice's list is
    // ignored, and so is the member.
    let entitlement = '';
    const listed: Json[] = this.catalogsOn()
      ? (terms.entitlements || []) : [];
    if (listed.length) {
      const chosen = asked.entitlement;
      const known = typeof chosen === 'string' &&
        listed.some(function (one: Json) {
          return one.value === chosen;
        });
      if (!known) {
        log.debug("Leaving AccessRequests.requestedAccess(). No " +
                  "entitlement.");
        return { problem: 'requested_access.entitlement must be one of the ' +
                          'values the denial\'s catalog lists.',
                 code: 'STS-AUTHZEN-0152' };
      }
      entitlement = String(chosen);
    }
    // THE DEPENDENT FIELD (#2022), validated the same way: required when
    // the chosen entitlement has items of its own, one of THOSE, and
    // refused when it has none (a value from another entitlement's list is
    // exactly what section 10.3 tells the service to reject). Off, the
    // member is ignored.
    let entitlementScope = '';
    if (entitlement && this.catalogScopesOn()) {
      const under = AccessRequests.scopesUnder(terms, entitlement);
      const picked = asked.entitlement_scope;
      if ((under.length && !(byForm && picked === undefined)) ||
          picked !== undefined) {
        const fine = typeof picked === 'string' &&
          under.some(function (one: Json) {
            return one.value === picked;
          });
        if (!fine) {
          log.debug("Leaving AccessRequests.requestedAccess(). No scope.");
          return { problem: under.length
            ? 'requested_access.entitlement_scope must be one of the ' +
              'values the dependent catalog lists for the entitlement ' +
              'chosen.'
            : 'requested_access.entitlement_scope was given, and the ' +
              'entitlement chosen has no dependent catalog.',
                   code: 'STS-AUTHZEN-0165' };
        }
        entitlementScope = String(picked);
      }
    }
    log.debug("Leaving AccessRequests.requestedAccess().");
    return { until: until, emergency: emergency,
             justification: justification, entitlement: entitlement,
             entitlementScope: entitlementScope };
  }

  // -------------------------------------------------------------------------
  // THE CALLBACK (the CALLBACK companion), rcbj's decision 4, retried by
  // the access-request job (#1202). A callback is registered only for an
  // application. The task status is never written `failed` because of a
  // delivery: `failed` is itself a callback event, `finish()` moves a task
  // exactly once from `pending`, and the status endpoint is what a PEP
  // enforces from. `callbackDelivery.state` is what becomes `failed`.
  // -------------------------------------------------------------------------
  // An integer setting held to the callback bounds. A value the row already
  // clamped still passes through here when an old task has none.
  private clampAttempts(value: number): number {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.clampAttempts().");
    const n = Math.floor(Number(value));
    let out = 5;
    if (n > 20) {
      out = 20;
    } else if (n >= 1) {
      out = n;
    } else {
      out = 1;
    }
    log.debug("Leaving AccessRequests.clampAttempts().");
    return out;
  }

  private clampBackoff(value: number): number {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.clampBackoff().");
    const n = Math.floor(Number(value));
    let out = 60;
    if (n > 86400) {
      out = 86400;
    } else if (n >= 60) {
      out = n;
    }
    log.debug("Leaving AccessRequests.clampBackoff().");
    return out;
  }

  // The directory entry the caller is, or null when it cannot be read. An
  // mTLS caller is kind `entry` named by DN, including an application; a
  // bearer caller is kind `application` named by its client id.
  private callbackCaller(caller: Json): Json | null {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.callbackCaller().");
    const key = caller && caller.kind === 'application'
      ? String(caller.identifier || caller.clientId || caller.name || '')
      : String((caller && caller.name) || '');
    let looked: Json = null;
    try {
      looked = this.deps.loadAdmin().callerOf(key);
    } catch (e) {
      // A registry that cannot be read registers nothing: the request is
      // then refused a callback, the safe direction.
      log.debug("Caught in AccessRequests.callbackCaller(): " +
                ((e && e.message) || e));
      looked = null;
    }
    log.debug("Leaving AccessRequests.callbackCaller().");
    return looked;
  }

  // -------------------------------------------------------------------------
  // A STANDING SUBSCRIPTION (#2022; rcbj, 2026-12-19). THIS SERVICE'S OWN
  // DESIGN, PENDING THE DRAFTS: the CALLBACK companion permits
  // deployment-level event subscriptions "as defined by companion
  // specifications", and none defines one. Here an application's callback
  // URL whose `appAuthzenCallbackConfig` line carries `subscribe` (at most
  // one per application, set-callbacks holds that) is a standing
  // subscription to every event of every access request the application
  // submits without a callback of its own — a bulk request's items
  // included, each its own task — while `authzen.accessRequestStandingCallbacks`
  // is on. It is the request's own callback in every other way: the same
  // signed notification, the same retry bound, the same delivery record.
  // Its FIRST attempt for an event is taken under a cluster claim
  // (`authzen.standing-callback`), as a bulk request's is.
  // -------------------------------------------------------------------------
  /**
   * Whether an application's standing subscription is honoured
   * (`authzen.accessRequestStandingCallbacks`, #2022).
   *
   * @returns true when it and the profile are on
   */
  standingCallbacksOn(): boolean {
    const { log, config } = this.deps;
    log.debug("Entering AccessRequests.standingCallbacksOn().");
    log.debug("Leaving AccessRequests.standingCallbacksOn().");
    return this.enabled() &&
      config.value('authzen.accessRequestStandingCallbacks') === true;
  }

  /**
   * The standing subscription of the application a request came from
   * (#2022), as a request's callback; null when it is off, the requester
   * is not an application or has none.
   *
   * @param caller - `{ name, kind }` of the requester
   * @returns the callback, or null
   */
  standingCallbackOf(caller: Json): Json | null {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AccessRequests.standingCallbackOf().");
    if (!self.standingCallbacksOn() || !caller || !caller.name) {
      log.debug("Leaving AccessRequests.standingCallbackOf(). Off.");
      return null;
    }
    const looked = self.callbackCaller(caller);
    if (!looked || looked.kind !== 'application') {
      log.debug("Leaving AccessRequests.standingCallbackOf(). Not an " +
                "application.");
      return null;
    }
    const urls: string[] = Array.isArray(looked.callbacks)
      ? looked.callbacks.map(String) : [];
    const configs: string[] = Array.isArray(looked.callbackConfigs)
      ? looked.callbackConfigs.map(String) : [];
    const endpoint = urls.filter(function (url: string) {
      return configs.some(function (line: string) {
        return line.indexOf(url + ' ') === 0 &&
          line.slice(url.length + 1).split(/\s+/).indexOf('subscribe') >= 0;
      });
    })[0];
    if (!endpoint) {
      log.debug("Leaving AccessRequests.standingCallbackOf(). None.");
      return null;
    }
    const policy = self.policyFor(endpoint, configs);
    log.debug("Leaving AccessRequests.standingCallbackOf().");
    return { endpoint: endpoint, attempts: policy.attempts,
             backoffS: policy.backoffS, events: EVENTS.slice(0),
             standing: true };
  }

  // -------------------------------------------------------------------------
  // A SHARED SIGNALS EVENT PER FINISHED REQUEST (#2022; rcbj, 2026-12-19).
  // THIS SERVICE'S OWN DESIGN, PENDING THE DRAFTS: the second way an
  // application subscribes to its access requests' events at the
  // deployment level, as a Shared Signals receiver of its own stream. Each
  // request an application submitted sends `access-request-finished`
  // (this service's own event type) to the streams it owns, once it
  // finishes, while `authzen.accessRequestSignals` is on. ONE SEND PER
  // STATUS ACROSS THE CLUSTER: a claim on the task and its status
  // (`authzen.access-request-signal`) before the event is handed over, and
  // `signalled` on the row (merged as a union) once it was, so the job
  // tries again only a request whose claim could not be asked
  // (STS-AUTHZEN-0171), and only within SIGNAL_WINDOW_S of its finish.
  // -------------------------------------------------------------------------
  /**
   * Whether a finished access request is sent over Shared Signals
   * (`authzen.accessRequestSignals`, #2022).
   *
   * @returns true when it and the profile are on
   */
  signalsOn(): boolean {
    const { log, config } = this.deps;
    log.debug("Entering AccessRequests.signalsOn().");
    log.debug("Leaving AccessRequests.signalsOn().");
    return this.enabled() &&
      config.value('authzen.accessRequestSignals') === true;
  }

  /**
   * Sends a finished request's `access-request-finished`, once per status
   * across the cluster (#2022). Never rejects.
   *
   * @param task - the finished row
   * @returns a promise of whether this process handed it over
   */
  async signal(task: Json): Promise<boolean> {
    const self = this;
    const { log, errorCodes } = this.deps;
    log.debug("Entering AccessRequests.signal().");
    const row = self.currentOf(task) || task;
    const status = String((row && row.status) || '');
    if (!self.signalsOn() || !status || status === 'pending' ||
        (row.signalled || {})[status]) {
      log.debug("Leaving AccessRequests.signal(). Not owed.");
      return false;
    }
    const looked = self.callbackCaller({ name: row.requester,
                                         kind: row.requesterKind });
    if (!looked || looked.kind !== 'application' || !looked.name) {
      log.debug("Leaving AccessRequests.signal(). Not an application's.");
      return false;
    }
    let won: Json = null;
    try {
      won = await self.deps.loadClaims().claim({
        scope: SIGNAL_CLAIM_SCOPE, value: String(row.id) + '#' + status,
        ttlMs: Math.max(SIGNAL_WINDOW_S,
                        Number(row.keepUntil || 0) - self.nowS()) * 1000 });
    } catch (e) {
      log.debug("Caught in AccessRequests.signal(): " +
                ((e && (e as Json).message) || e));
      won = { ok: false, reason: 'error' };
    }
    if (!won || !won.ok) {
      if (won && won.reason === 'used') {
        self.markSignalled(row, status);
        log.debug("Leaving AccessRequests.signal(). Another's.");
        return false;
      }
      log.warn(errorCodes.tag('STS-AUTHZEN-0171') + 'authzen: the Shared ' +
               'Signals event of the access request ' + row.id + ' (' +
               status + ') could not be claimed; the job tries again.');
      log.debug("Leaving AccessRequests.signal(). Unclaimed.");
      return false;
    }
    self.markSignalled(row, status);
    try {
      await self.deps.loadSignals().accessRequestFinished({
        application: String(looked.name), taskId: String(row.id),
        status: status,
        statusEndpoint: self.handleOf(row).status_endpoint,
        finishedAt: Number(row.finishedAt) || self.nowS() });
    } catch (e) {
      // The relay never rejects; a throw here is a bug, and the event is
      // a hint whose status endpoint is the record.
      log.debug("Caught in AccessRequests.signal(): " +
                ((e && (e as Json).message) || e));
    }
    log.debug("Leaving AccessRequests.signal(). Sent.");
    return true;
  }

  // Records that a status's Shared Signals event went (#2022), on the row
  // as it is now.
  private markSignalled(row: Json, status: string): void {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.markSignalled().");
    const current = this.currentOf(row) || row;
    current.signalled = Object.assign({}, current.signalled || {});
    current.signalled[status] = true;
    try {
      this.save(current);
    } catch (e) {
      // Not recorded: the claim still keeps the event to one send.
      log.debug("Caught in AccessRequests.markSignalled(): " +
                ((e && (e as Json).message) || e));
    }
    log.debug("Leaving AccessRequests.markSignalled().");
  }

  // The realm settings, overridden by the config line for this exact URL
  // (`endpoint` plus a space). A line that does not parse falls back to
  // the settings: set-callbacks already refused a bad one.
  private policyFor(endpoint: string, configs: string[]): Json {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AccessRequests.policyFor().");
    let attempts = self.clampAttempts(
      self.seconds('authzen.callbackAttempts'));
    let backoffS = self.clampBackoff(
      self.seconds('authzen.callbackBackoffS'));
    const prefix = endpoint + ' ';
    const line = (configs || []).filter(function (one: string) {
      return String(one).indexOf(prefix) === 0;
    })[0];
    if (line) {
      String(line).slice(prefix.length).split(/\s+/).forEach(
        function (token: string) {
          const attemptsMatch = /^attempts=(\d+)$/.exec(token);
          const backoffMatch = /^backoff=(\d+)$/.exec(token);
          if (attemptsMatch) {
            attempts = self.clampAttempts(Number(attemptsMatch[1]));
          }
          if (backoffMatch) {
            backoffS = self.clampBackoff(Number(backoffMatch[1]));
          }
        });
    }
    log.debug("Leaving AccessRequests.policyFor().");
    return { attempts: attempts, backoffS: backoffS };
  }

  // An old task recorded the endpoint and not the bound. The first attempt
  // snapshots the settings then in force, so a later change does not
  // rewrite an in-flight delivery.
  private ensurePolicy(task: Json, bundle?: boolean): void {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AccessRequests.ensurePolicy().");
    const callback = (bundle ? task.bundleCallback : task.callback) || {};
    if (!callback.attempts) {
      callback.attempts = self.clampAttempts(
        self.seconds('authzen.callbackAttempts'));
    }
    if (!callback.backoffS) {
      callback.backoffS = self.clampBackoff(
        self.seconds('authzen.callbackBackoffS'));
    }
    if (bundle) {
      task.bundleCallback = callback;
    } else {
      task.callback = callback;
    }
    log.debug("Leaving AccessRequests.ensurePolicy().");
  }

  private ensureDelivery(task: Json, bundle?: boolean, event?: string):
    Json {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.ensureDelivery().");
    if (bundle) {
      // A BULK REQUEST'S DELIVERIES (#2022), one per aggregate status in a
      // map: the carrying row's own status is not the event, so there is
      // no standing one, and the merge keeps each status's furthest.
      const spec: Json = task.bundleCallback || {};
      const key = String(event || '');
      const all: Json = Object.assign({}, task.bundleDeliveries || {});
      if (!all[key]) {
        all[key] = { forStatus: key, state: 'pending', attempts: [],
                     nextAt: 0, inflightUntil: 0, bound: spec.attempts,
                     backoffS: spec.backoffS, since: this.nowS() };
      }
      task.bundleDeliveries = all;
      log.debug("Leaving AccessRequests.ensureDelivery(). The bundle's.");
      return all[key];
    }
    // A DELIVERY IS OF ONE STATUS (#1590): one recorded for another status
    // than the task's (a merge took the other node's decision) is not this
    // one's; it is kept aside, and this status gets its own.
    const held = task.callbackDelivery;
    if (held && held.forStatus && held.forStatus !== task.status) {
      task.otherDeliveries = Object.assign({}, task.otherDeliveries || {});
      task.otherDeliveries[String(held.forStatus)] = held;
      task.callbackDelivery = null;
    }
    if (!task.callbackDelivery) {
      task.callbackDelivery = {
        forStatus: task.status,
        state: 'pending',
        attempts: [],
        nextAt: 0,
        inflightUntil: 0,
        bound: task.callback.attempts,
        backoffS: task.callback.backoffS
      };
    }
    log.debug("Leaving AccessRequests.ensureDelivery().");
    return task.callbackDelivery;
  }

  private flightKey(task: Json, bundle?: boolean): string {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.flightKey().");
    log.debug("Leaving AccessRequests.flightKey().");
    return String(task.realm || '') + '\n' + String(task.id || '') +
      (bundle ? '\nbundle' : '');
  }

  // A network error, a timeout, an unresolved name or an HTTP 5xx can
  // succeed later. A 4xx, a 3xx and an outbound-policy refusal cannot.
  private deliveryRetryable(status: number, kind: string): boolean {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.deliveryRetryable().");
    let retry = false;
    if (status >= HttpStatus.INTERNAL_SERVER_ERROR) {
      retry = true;
    } else if (status === 0 && (kind === '' || kind === 'network' ||
                                kind === 'timeout' ||
                                kind === 'unresolved')) {
      retry = true;
    }
    log.debug("Leaving AccessRequests.deliveryRetryable(). " + retry);
    return retry;
  }

  /**
   * The callback URLs registered for a caller: an application's
   * `appAuthzenCallbackUri`, or a person's or service account's
   * `stsAuthzenCallbackUri` (rcbj's decision 4 on #1180: a URL registered
   * for the requester; honoured again since the review of #1202, so a
   * 1.1.0 registration keeps working).
   *
   * @param caller - the caller, `{ kind, name, identifier }`
   * @returns the URLs
   */
  registeredCallbacks(caller: Json): string[] {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.registeredCallbacks().");
    const looked = this.callbackCaller(caller);
    const out = looked && Array.isArray(looked.callbacks)
      ? looked.callbacks : [];
    log.debug("Leaving AccessRequests.registeredCallbacks(). " + out.length);
    return out;
  }

  /**
   * Reads a submission's `callback` and holds its endpoint to the caller's
   * registered URLs, exactly.
   *
   * @param given - the submission's `callback`
   * @param caller - the caller
   * @param bulk - a bulk submission's (#2022), whose events include the
   *   BULK companion's `partial`
   * @returns `{ value }` (null for none) or `{ problem }`
   */
  callbackOf(given: unknown, caller: Json, bulk?: boolean): Json {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AccessRequests.callbackOf().");
    if (given === undefined) {
      log.debug("Leaving AccessRequests.callbackOf(). None.");
      return { value: null };
    }
    const shape = authzenModel.field('access-request', 'callback', given);
    if (shape) {
      log.debug("Leaving AccessRequests.callbackOf(). Not an object.");
      return { problem: shape.message };
    }
    const looked = self.callbackCaller(caller);
    const asked: Json = given;
    const endpoint = String(asked.endpoint);
    const urls = looked && Array.isArray(looked.callbacks)
      ? looked.callbacks : [];
    if (!/^https:\/\//i.test(endpoint) || urls.indexOf(endpoint) < 0) {
      log.debug("Leaving AccessRequests.callbackOf(). Not registered.");
      return { problem: 'callback.endpoint must be an https URL an ' +
                        'administrator registered for this caller; ' +
                        'this service never dials one taken from a ' +
                        'request alone.' };
    }
    const listed = authzenModel.field('access-request', 'callback.events',
                                      asked.events);
    if (listed) {
      log.debug("Leaving AccessRequests.callbackOf(). Bad events.");
      return { problem: listed.message };
    }
    // A BULK REQUEST'S EVENTS (#2022) are its aggregate's: the terminal
    // statuses and `partial`, the one an item never has.
    const known: string[] = bulk ? EVENTS.concat(['partial'])
                                 : EVENTS.slice(0);
    const events: string[] = asked.events === undefined ? known.slice(0)
      : asked.events.map(String);
    const state = asked.state === undefined ? undefined
      : String(asked.state).slice(0, MAX_TEXT);
    const policy = self.policyFor(endpoint,
      looked && Array.isArray(looked.callbackConfigs)
        ? looked.callbackConfigs : []);
    log.debug("Leaving AccessRequests.callbackOf().");
    return { value: { endpoint: endpoint, state: state,
                      attempts: policy.attempts, backoffS: policy.backoffS,
                      events: events.filter(function (one: string) {
                        return known.indexOf(one) >= 0;
                      }) } };
  }

  /**
   * Sends a finished task's callback, where it asked for one and for this
   * event. The first attempt runs from `finish()` and is not awaited. A
   * later attempt is the access-request job. The notification carries no
   * `result`, so a PEP fetches the task before it enforces; it is
   * authenticated by a short JWT this realm signs, audienced to the
   * endpoint, as the Bearer — verifiable with the realm's JWKS.
   *
   * A BULK REQUEST'S CALLBACK (#2022) is sent the same way, from the row of
   * its first item, which carries it: its event is the bundle's aggregate
   * status (`partial` included) once no item is pending, and the
   * notification is the bundle's Task Handle with its items. Its FIRST
   * attempt for an event is taken under a cluster claim
   * (`authzen.bundle-callback`, the bundle and the event), because two
   * nodes can finish its last two items at once and each see the bundle
   * finished; a later attempt is ordered by the delivery record, as a
   * single task's is.
   *
   * @param task - the finished row
   * @param bundle - send the bundle callback this row carries (#2022)
   * @returns a promise of whether it was sent, for a test
   */
  notify(task: Json, bundle?: boolean): Promise<boolean> {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AccessRequests.notify(). " + task.id +
              (bundle ? ' (its bundle)' : ''));
    // THE ROW AS IT IS NOW, never one a caller captured earlier (#1202):
    // the sweep walks rows it read before this, and another process may
    // have written since. Only the delivery record is written here.
    const row = self.currentOf(task) || task;
    const callback = bundle ? row.bundleCallback : row.callback;
    const event = bundle ? self.bundleEvent(row) : String(row.status);
    if (!callback || !Array.isArray(callback.events) || !event ||
        event === 'pending' || callback.events.indexOf(event) < 0) {
      log.debug("Leaving AccessRequests.notify(). Not asked for.");
      return Promise.resolve(false);
    }
    const key = self.flightKey(row, bundle);
    const flying = flights.get(key);
    if (flying) {
      log.debug("Leaving AccessRequests.notify(). Already sending.");
      return flying;
    }
    const held = bundle ? (row.bundleDeliveries || {})[event] :
      (row.callbackDelivery &&
       String(row.callbackDelivery.forStatus || row.status) === event
        ? row.callbackDelivery : null);
    // THE FIRST ATTEMPT OF AN EVENT TAKES A CLAIM where two nodes can each
    // decide it is theirs: a bundle's (#2022), whose last two items can
    // finish at two nodes at once, and a standing subscription's (#2022),
    // which nobody asked for in the request and the PEP cannot tell from
    // a duplicate.
    if (!held && (bundle || callback.standing)) {
      log.debug("Leaving AccessRequests.notify(). Its first attempt is " +
                "claimed first.");
      return self.claimBundleEvent(row, event, bundle).then(function (won) {
        return won ? self.deliver(row, bundle, event) : false;
      });
    }
    log.debug("Leaving AccessRequests.notify().");
    return self.deliver(row, bundle, event);
  }

  // The claim on a bundle event's first attempt (#2022): true when this
  // process may make it. A claim another node holds is its delivery; a
  // claim store that cannot be asked sends nothing now, and the job asks
  // again.
  private async claimBundleEvent(row: Json, event: string,
                                 bundle?: boolean): Promise<boolean> {
    const self = this;
    const { log, errorCodes } = this.deps;
    log.debug("Entering AccessRequests.claimBundleEvent(). " + event);
    const spec: Json = (bundle ? row.bundleCallback : row.callback) || {};
    const id = bundle ? String(spec.bundle || '') : String(row.id);
    let won: Json = null;
    try {
      won = await self.deps.loadClaims().claim({
        scope: bundle ? BUNDLE_CALLBACK_CLAIM_SCOPE
                      : STANDING_CALLBACK_CLAIM_SCOPE,
        value: id + '#' + event,
        ttlMs: Math.max(INFLIGHT_MIN_S, Number(spec.backoffS) || 0) *
          2 * 1000 });
    } catch (e) {
      log.debug("Caught in AccessRequests.claimBundleEvent(): " +
                ((e && (e as Json).message) || e));
      won = { ok: false, reason: 'error', why: String(
        (e && (e as Json).message) || e) };
    }
    if (won && won.ok) {
      log.debug("Leaving AccessRequests.claimBundleEvent(). Won.");
      return true;
    }
    if (!won || won.reason !== 'used') {
      log.warn(errorCodes.tag(bundle ? 'STS-AUTHZEN-0162'
                                     : 'STS-AUTHZEN-0170') +
               'authzen: the ' + event + ' callback of the ' +
               (bundle ? 'bulk access request ' : 'access request ') + id +
               (bundle ? '' : ' (a standing subscription)') +
               ' could not be claimed (' + String((won && (won.why ||
               won.reason)) || 'no answer') + '); the job tries again.');
    }
    log.debug("Leaving AccessRequests.claimBundleEvent(). Not ours.");
    return false;
  }

  // One attempt of a delivery `notify()` found due: the delivery record
  // written in flight first, then the POST, then its outcome.
  private deliver(row: Json, bundle: boolean | undefined, event: string):
    Promise<boolean> {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AccessRequests.deliver(). " + event);
    const key = self.flightKey(row, bundle);
    const flying = flights.get(key);
    if (flying) {
      log.debug("Leaving AccessRequests.deliver(). Already sending.");
      return flying;
    }
    self.ensurePolicy(row, bundle);
    const callback = bundle ? row.bundleCallback : row.callback;
    const delivery = self.ensureDelivery(row, bundle, event);
    if (delivery.state === 'delivered' || delivery.state === 'failed') {
      log.debug("Leaving AccessRequests.deliver(). Already " +
                delivery.state + ".");
      return Promise.resolve(false);
    }
    const now = self.nowS();
    if (Number(delivery.inflightUntil) > now ||
        (delivery.attempts.length > 0 && Number(delivery.nextAt) > now)) {
      log.debug("Leaving AccessRequests.deliver(). Not due.");
      return Promise.resolve(false);
    }
    const hold = Math.max(Number(delivery.backoffS) || 60, INFLIGHT_MIN_S);
    delivery.inflightUntil = now + hold;
    delivery.nextAt = now + hold;
    delivery.state = 'pending';
    delivery.bound = callback.attempts;
    delivery.backoffS = callback.backoffS;
    self.save(row);
    let settle: (value: boolean) => void = function () {
      return undefined;
    };
    const promise = new Promise<boolean>(function (resolve) {
      settle = resolve;
    });
    flights.set(key, promise);
    const clear = function (): void {
      if (flights.get(key) === promise) {
        flights.delete(key);
      }
    };
    self.sendCallback(row, bundle, event).then(function (result: Json) {
      const sent = self.settleDelivery(row, result, bundle, event);
      clear();
      settle(sent);
      return sent;
    }, function (e: Json) {
      // The POST rejected rather than answering. Recorded as a retryable
      // attempt, the same as a network error with no policy kind.
      log.debug("Caught in AccessRequests.deliver(): " +
                ((e && e.message) || e));
      const sent = self.settleDelivery(row, {
        ok: false, status: 0, kind: '',
        why: String((e && e.message) || e)
      }, bundle, event);
      clear();
      settle(sent);
      return sent;
    });
    log.debug("Leaving AccessRequests.deliver(). Sending.");
    return promise;
  }

  /**
   * The aggregate status of the bundle a row carries the callback of
   * (#2022): `pending` while any item is, a terminal status or `partial`
   * after, and '' when the row carries none or the bundle is gone.
   *
   * @param row - the carrying row
   * @returns the event
   */
  bundleEvent(row: Json): string {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.bundleEvent().");
    const spec = row && row.bundleCallback;
    const bundle = spec ? this.bundleOf(String(spec.bundle || '')) : null;
    const out = bundle ? AccessRequests.aggregateOf(bundle.tasks) : '';
    log.debug("Leaving AccessRequests.bundleEvent(). " + (out || 'none'));
    return out;
  }

  // The bundle callback of a finished item's bundle, tried now (#2022):
  // the item that finished may be the last, and the row of the first item
  // carries the callback.
  private notifyBundleOf(id: string): Promise<boolean> {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.notifyBundleOf().");
    const bundle = this.bundleOf(id);
    const carrier = bundle && bundle.tasks.length ? bundle.tasks[0] : null;
    if (!carrier || !carrier.bundleCallback) {
      log.debug("Leaving AccessRequests.notifyBundleOf(). None asked.");
      return Promise.resolve(false);
    }
    log.debug("Leaving AccessRequests.notifyBundleOf().");
    return this.notify(carrier, true);
  }

  // Whether a carrying row's bundle callback is still owed (#2022): its
  // bundle still pending, or finished with an event it asked for whose
  // delivery is neither delivered nor failed. `event` is the aggregate.
  private bundleOutstanding(row: Json): { open: boolean; event: string } {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.bundleOutstanding().");
    const spec = row && row.bundleCallback;
    if (!spec) {
      log.debug("Leaving AccessRequests.bundleOutstanding(). None.");
      return { open: false, event: '' };
    }
    const event = this.bundleEvent(row);
    let open = event === 'pending';
    if (event && event !== 'pending' && Array.isArray(spec.events) &&
        spec.events.indexOf(event) >= 0) {
      const d = (row.bundleDeliveries || {})[event];
      open = !(d && (d.state === 'delivered' || d.state === 'failed'));
    }
    log.debug("Leaving AccessRequests.bundleOutstanding(). " + open);
    return { open: open, event: event };
  }

  // Whether a carrying row past its keepUntil is still kept for its
  // bundle's callback (#2022): while the bundle is pending (the bundle
  // row's own lifetime bounds that), and then until every attempt the
  // bound allows has been made, counted from the delivery's first.
  private bundleHoldOpen(row: Json, event: string, now: number): boolean {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.bundleHoldOpen().");
    if (event === 'pending') {
      log.debug("Leaving AccessRequests.bundleHoldOpen(). Pending.");
      return true;
    }
    const d = (row.bundleDeliveries || {})[event];
    const since = d && Number(d.since) > 0 ? Number(d.since) : now;
    log.debug("Leaving AccessRequests.bundleHoldOpen().");
    return now < since + this.horizonS(row, true);
  }

  // The stored row of a task, re-read by id: what a write after an await
  // must start from (rcbj's rule: no lost revocations). The callback
  // policy the caller holds is kept when the stored row has none yet.
  // Null when the row is gone.
  private currentOf(task: Json): Json | null {
    const { log, tasks } = this.deps;
    log.debug("Entering AccessRequests.currentOf().");
    const row = task && task.id ? tasks.get(String(task.id)) : null;
    if (row && row !== task && !row.callback && task.callback) {
      row.callback = task.callback;
    }
    if (row && row !== task && !row.bundleCallback && task.bundleCallback) {
      row.bundleCallback = task.bundleCallback;
    }
    log.debug("Leaving AccessRequests.currentOf(). " + !!row);
    return row || null;
  }

  // The wait after the nth failed attempt (n from 1): the backoff, doubled
  // for each attempt before it, never over a day (#1202).
  private waitAfter(backoffS: number, n: number): number {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.waitAfter().");
    const base = this.clampBackoff(backoffS);
    let wait = base;
    for (let i = 1; i < n && wait < BACKOFF_CAP_S; i += 1) {
      wait *= 2;
    }
    log.debug("Leaving AccessRequests.waitAfter().");
    return Math.min(wait, BACKOFF_CAP_S);
  }

  // The longest a delivery can still be tried after a task finished: each
  // wait of the bound, each attempt's flight, and a run of the job.
  private horizonS(row: Json, bundle?: boolean): number {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.horizonS().");
    const callback = (row && (bundle ? row.bundleCallback : row.callback)) ||
      {};
    const bound = this.clampAttempts(Number(callback.attempts) ||
      this.seconds('authzen.callbackAttempts'));
    const backoff = this.clampBackoff(Number(callback.backoffS) ||
      this.seconds('authzen.callbackBackoffS'));
    let total = JOB_EVERY_MS / 1000;
    for (let n = 1; n <= bound; n += 1) {
      total += Math.max(this.waitAfter(backoff, n), INFLIGHT_MIN_S) +
               JOB_EVERY_MS / 1000;
    }
    log.debug("Leaving AccessRequests.horizonS(). " + total);
    return total;
  }

  // Whether a finished task's callback is still to be delivered: it asked
  // for this event, and its delivery is neither delivered nor failed.
  private deliveryOutstanding(row: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.deliveryOutstanding().");
    const callback = row && row.callback;
    const held = row && row.callbackDelivery;
    // A delivery recorded for another status is not this status's (#1590).
    const delivery = held && (!held.forStatus ||
                              held.forStatus === row.status) ? held : null;
    const out = !!callback && Array.isArray(callback.events) &&
      callback.events.indexOf(row.status) >= 0 &&
      !(delivery && (delivery.state === 'delivered' ||
                     delivery.state === 'failed'));
    log.debug("Leaving AccessRequests.deliveryOutstanding(). " + out);
    return out;
  }

  // Signs the notification and posts it. A signing failure is an attempt
  // with status 0 and no policy kind, so it is retried until the bound is
  // spent: a key can be briefly unreadable.
  // The bearer is signed off the event loop for a realm key in the HSM
  // (#1955 P8 follow-up): `signPublishedDocumentAsync()`, which signs a
  // software key in place.
  private async sendCallback(task: Json, bundle?: boolean,
                             event?: string): Promise<Json> {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AccessRequests.sendCallback().");
    const callback = bundle ? task.bundleCallback : task.callback;
    const id = bundle ? String(callback.bundle) : String(task.id);
    let handle: Json = null;
    if (bundle) {
      // THE BUNDLE'S TASK HANDLE (#2022), its items each with their own
      // status and, once approved, result, as its status endpoint answers
      // it, and built for nobody: no display.
      const held = self.bundleOf(id);
      if (!held) {
        log.debug("Leaving AccessRequests.sendCallback(). The bundle is " +
                  "gone.");
        return { ok: false, status: 0, kind: 'gone',
                 why: 'the bulk access request is gone' };
      }
      handle = self.bundleBody(held, null).task;
    } else {
      handle = self.handleOf(task);
    }
    const payload: Json = { task: handle };
    if (callback.state !== undefined) {
      payload.state = callback.state;
    }
    let bearer = '';
    try {
      bearer = String(await self.deps.loadOauth2().signPublishedDocumentAsync(
        { aud: callback.endpoint, sub: task.requester,
          jti: self.deps.helpers.randomId(18),
          typ: 'authzen-access-request-callback', task_id: id,
          status: bundle ? String(event || handle.status) : task.status },
        task.base, 300, 'oauth-signed-metadata') || '');
    } catch (e) {
      log.debug("Caught in AccessRequests.sendCallback(): " +
                ((e && e.message) || e));
      bearer = '';
    }
    if (!bearer) {
      log.debug("Leaving AccessRequests.sendCallback(). Not signed.");
      return Promise.resolve({
        ok: false, status: 0, kind: '',
        why: 'the notification could not be signed'
      });
    }
    authzenModel.hold('callback-notification', payload,
                      'an access request callback');
    let sent: Promise<Json>;
    try {
      sent = self.deps.loadFedHttp().deliverJson(
        { id: id, authzenCallbackEndpoint: callback.endpoint },
        'authzenCallbackEndpoint', payload,
        { Authorization: 'Bearer ' + bearer }, {});
    } catch (e) {
      log.debug("Caught in AccessRequests.sendCallback(): " +
                ((e && e.message) || e));
      log.debug("Leaving AccessRequests.sendCallback(). Threw.");
      return Promise.resolve({
        ok: false, status: 0, kind: '',
        why: String((e && e.message) || e)
      });
    }
    log.debug("Leaving AccessRequests.sendCallback(). Sending.");
    return Promise.resolve(sent).then(function (result: Json): Json {
      return result || { ok: false, status: 0, kind: '', why: 'no answer' };
    }, function (e: Json): Json {
      log.debug("Caught in AccessRequests.sendCallback(): " +
                ((e && e.message) || e));
      return { ok: false, status: 0, kind: '',
               why: String((e && e.message) || e) };
    });
  }

  // Records one attempt and either schedules the next, gives up, or marks
  // the delivery delivered. The task status is not written. THE ROW IS
  // RE-READ FIRST (#1202): the POST was awaited, so the task this was
  // handed may be older than the store — a revocation written meanwhile
  // would be lost by saving it whole. Only `callbackDelivery` is written
  // onto the row as it is now, and a row the sweep has removed is not
  // brought back.
  private settleDelivery(task: Json, result: Json, bundle?: boolean,
                         event?: string): boolean {
    const self = this;
    const { log, audit, errorCodes } = this.deps;
    log.debug("Entering AccessRequests.settleDelivery().");
    const current = self.currentOf(task);
    const row = current || task;
    if (!row.callback) {
      row.callback = task.callback;
    }
    if (bundle && !row.bundleCallback) {
      row.bundleCallback = task.bundleCallback;
    }
    // What the audit rows name (#2022): the bundle and its aggregate for a
    // bulk request's callback.
    const what = bundle ? String(event) : String(task.status);
    const named = bundle ? 'the bulk access request ' +
      String(row.bundleCallback.bundle) : String(task.id);
    const delivery = self.ensureDelivery(row, bundle, event);
    const store = function (): void {
      log.debug("Entering store().");
      if (current) {
        self.save(current);
      }
      log.debug("Leaving store().");
    };
    const ok = !!(result && result.ok);
    const status = Number(result && result.status) || 0;
    const kind = String((result && result.kind) || '');
    const why = String((result && (result.why || result.status)) ||
                       (ok ? '' : 'no answer')).slice(0, 300);
    const now = self.nowS();
    const attempt: Json = { at: now, status: status, ok: ok, why: why,
                            code: '' };
    delivery.attempts.push(attempt);
    const bound = Number(delivery.bound) || 1;
    if (delivery.attempts.length > bound) {
      delivery.attempts = delivery.attempts.slice(delivery.attempts.length -
                                                   bound);
    }
    if (ok) {
      delivery.state = 'delivered';
      delivery.nextAt = 0;
      delivery.inflightUntil = 0;
      store();
      audit.audit({ action: 'authzen.access-request.callback',
                    actor: 'the access request service', protocol: 'AuthZEN',
                    detail: 'The ' + what + ' callback for ' +
                            named + ' was delivered (' + status + ').' });
      log.debug("Leaving AccessRequests.settleDelivery(). Delivered.");
      return true;
    }
    const retry = self.deliveryRetryable(status, kind) &&
                  delivery.attempts.length < bound;
    attempt.code = retry ? 'STS-AUTHZEN-0091' : 'STS-AUTHZEN-0135';
    audit.audit({ action: 'authzen.access-request.callback',
                  actor: 'the access request service', protocol: 'AuthZEN',
                  errorCode: 'STS-AUTHZEN-0091',
                  detail: 'The ' + what + ' callback for ' + named +
                          ' was not delivered: ' + why + '.' });
    log.warn(errorCodes.tag('STS-AUTHZEN-0091') + 'authzen: the callback ' +
             'for the access request ' + named + ' was not delivered: ' +
             why);
    if (retry) {
      delivery.state = 'pending';
      delivery.nextAt = now + self.waitAfter(Number(delivery.backoffS),
                                             delivery.attempts.length);
      delivery.inflightUntil = 0;
      store();
      log.debug("Leaving AccessRequests.settleDelivery(). Again at " +
                delivery.nextAt + ".");
      return false;
    }
    self.giveUp(row, what, bound, 'will not be tried again', bundle);
    store();
    log.debug("Leaving AccessRequests.settleDelivery(). Given up.");
    return false;
  }

  // Marks a delivery failed, with the final STS-AUTHZEN-0135 audit row.
  // The caller stores the row.
  private giveUp(row: Json, event: string, bound: number,
                 why: string, bundle?: boolean): void {
    const { log, audit, errorCodes } = this.deps;
    log.debug("Entering AccessRequests.giveUp().");
    const delivery = this.ensureDelivery(row, bundle, event);
    delivery.state = 'failed';
    delivery.nextAt = 0;
    delivery.inflightUntil = 0;
    const named = bundle ? 'the bulk access request ' +
      String((row.bundleCallback || {}).bundle || '') : String(row.id);
    audit.audit({ action: 'authzen.access-request.callback',
                  actor: 'the access request service', protocol: 'AuthZEN',
                  errorCode: 'STS-AUTHZEN-0135',
                  detail: 'The ' + event + ' callback for ' + named +
                          ' ' + why + ' (' + delivery.attempts.length +
                          ' of ' + bound + '). The task status is ' +
                          'unchanged.' });
    log.warn(errorCodes.tag('STS-AUTHZEN-0135') + 'authzen: the callback ' +
             'for the access request ' + named + ' ' + why + '.');
    log.debug("Leaving AccessRequests.giveUp().");
  }

  // -------------------------------------------------------------------------
  // THE STATUS AND THE CANCELLATION
  // -------------------------------------------------------------------------
  /**
   * The task a caller may see, or a problem written: a task that is not the
   * caller's is UNKNOWN to it (a leaked handle is not enough, the
   * profile's task handle leakage rule), and one past its retention is
   * expired.
   *
   * @param res - the response, written on a refusal
   * @param caller - the admitted caller
   * @param id - the task id from the path
   * @returns the row, or null when a problem was written
   */
  callersTask(res: Res, caller: Json, id: string): Json {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AccessRequests.callersTask().");
    const task = self.task(String(id || '').slice(0, MAX_ID));
    if (!task || !self.isRequester(caller, task)) {
      self.problem(res, 404, 'unknown_task', 'STS-AUTHZEN-0080',
                   'There is no such task for this caller.');
      log.debug("Leaving AccessRequests.callersTask(). Unknown.");
      return null;
    }
    if (Number(task.keepUntil) <= self.nowS()) {
      self.problem(res, 410, 'task_expired', 'STS-AUTHZEN-0081',
                   'The task handle has expired.');
      log.debug("Leaving AccessRequests.callersTask(). Expired.");
      return null;
    }
    log.debug("Leaving AccessRequests.callersTask().");
    return task;
  }

  /**
   * Answers the task status endpoint: the task, with `Retry-After` while it
   * is pending.
   *
   * @param res - the response
   * @param caller - the admitted caller
   * @param id - the task id
   */
  status(res: Res, caller: Json, id: string): void {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AccessRequests.status().");
    if (String(id || '').indexOf(BUNDLE_PREFIX) === 0) {
      self.bundleStatus(res, caller, String(id));
      log.debug("Leaving AccessRequests.status(). A bundle.");
      return;
    }
    const task = self.callersTask(res, caller, id);
    if (!task) {
      log.debug("Leaving AccessRequests.status(). Refused.");
      return;
    }
    if (task.status === 'pending') {
      res.set('Retry-After',
              String(self.seconds('authzen.accessRequestRetryAfterS')));
    }
    res.status(HttpStatus.OK).type('application/json').set('Cache-Control',
                                                           'no-store')
       .send(JSON.stringify(self.bodyOf(task,
         self.languagesOf((res as Json).req)), null, 2));
    log.debug("Leaving AccessRequests.status(). " + task.status);
  }

  /**
   * Answers the cancellation endpoint: a pending task of the caller's is
   * cancelled; a finished one is 409.
   *
   * @param res - the response
   * @param caller - the admitted caller
   * @param id - the task id
   * @param body - the optional `{ reason, comment }`
   */
  async cancel(res: Res, caller: Json, id: string, body: unknown):
    Promise<void> {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AccessRequests.cancel().");
    if (String(id || '').indexOf(BUNDLE_PREFIX) === 0) {
      await self.bundleCancel(res, caller, String(id), body);
      log.debug("Leaving AccessRequests.cancel(). A bundle.");
      return;
    }
    const task = self.callersTask(res, caller, id);
    if (!task) {
      log.debug("Leaving AccessRequests.cancel(). Refused.");
      return;
    }
    if (task.status !== 'pending') {
      self.problem(res, 409, 'invalid_task_state', 'STS-AUTHZEN-0082',
                   'The task is already ' + task.status + '.');
      log.debug("Leaving AccessRequests.cancel(). Finished.");
      return;
    }
    const given: Json = isObject(body) ? body : {};
    // THROUGH THE TASK'S ONE DECISION CLAIM (#1590): a PEP's cancellation
    // and an approver's decision at another node are not both answered.
    const done = await self.decidingOnce(task.id, function (): Json {
      const now = self.task(task.id);
      if (!now || now.status !== 'pending') {
        return { ok: false, status: now ? now.status : 'gone' };
      }
      self.finish(now, 'cancelled', {
        actor: caller.name,
        why: 'by the requesting PEP' + (given.reason
          ? ' (' + String(given.reason).slice(0, 64) + ')' : '') });
      return { ok: true };
    });
    if (!done.ok) {
      const code = self.deps.errorCodes.codeOf(done);
      if (code === 'STS-AUTHZEN-0161') {
        self.problem(res, 503, '', code,
                     'The cancellation could not be recorded just now.');
      } else {
        const now = self.task(task.id);
        self.problem(res, 409, 'invalid_task_state', 'STS-AUTHZEN-0082',
                     'The task is already ' +
                     (now && now.status !== 'pending' ? now.status
                                                      : 'being decided') +
                     '.');
      }
      log.debug("Leaving AccessRequests.cancel(). Not cancelled.");
      return;
    }
    res.status(HttpStatus.OK).type('application/json').set('Cache-Control',
                                                           'no-store')
       .send(JSON.stringify(authzenModel.held('task-response',
         { task: self.handleOf(task, self.languagesOf((res as Json).req)) },
         'the cancellation'), null, 2));
    log.debug("Leaving AccessRequests.cancel().");
  }

  // -------------------------------------------------------------------------
  // THE APPROVERS
  // -------------------------------------------------------------------------
  /**
   * Who a person is as an approver: every name they could be the subject
   * or the requester of a request under, lowercased, for the policy's
   * self-approval comparison.
   *
   * @param username - the person
   * @returns `{ dn, keys, identity }`
   */
  approverIdentity(username: string): Json {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.approverIdentity().");
    const identity: string[] = [];
    // A hot path inside one decision: no Entering/Leaving pair.
    const add = function (value: unknown): void {
      const text = String(value == null ? '' : value).trim().toLowerCase();
      if (text && identity.indexOf(text) < 0) {
        identity.push(text);
      }
    };
    add(username);
    let own = '';
    let unread = false;
    let who: Json = { dn: '', keys: [] };
    try {
      who = this.deps.loadOwnership().identityOf(username) || who;
    } catch (e) {
      log.debug("Caught in AccessRequests.approverIdentity(): " +
                ((e && e.message) || e));
    }
    add(who.dn);
    try {
      const hooks = this.deps.loadAdmin().directoryHooks();
      const entry = hooks ? hooks.locate(username) : null;
      const at = (entry && entry.attributes) || {};
      Object.keys(at).forEach(function (key: string) {
        const lower = key.toLowerCase();
        if (lower === 'mail' || lower === 'uid') {
          [].concat(at[key] || []).forEach(add);
        } else if (lower === 'entryuuid') {
          [].concat(at[key] || []).forEach(function (one: unknown) {
            own = 'urn:uuid:' + String(one).toLowerCase();
            add(own);
          });
        }
      });
    } catch (e) {
      unread = true;
      log.debug("Caught in AccessRequests.approverIdentity(): " +
                ((e && e.message) || e));
    }
    log.debug("Leaving AccessRequests.approverIdentity(). " +
              identity.length);
    return { dn: String(who.dn || ''), keys: who.keys || [],
             identity: identity, entry: own, unread: unread };
  }

  /**
   * Whether a subject's type is one this realm resolves to a person
   * (`authzen.resolveSubjectTypes`).
   *
   * @param subject - the bound subject
   * @returns true when it is
   */
  private isPersonType(subject: Json): boolean {
    const { log, config } = this.deps;
    log.debug("Entering AccessRequests.isPersonType().");
    const raw = config.value('authzen.resolveSubjectTypes');
    const out = (Array.isArray(raw) ? raw : String(raw || '').split(','))
      .map(function (one: unknown) {
        return String(one).trim();
      }).filter(Boolean)
      .indexOf(String((isObject(subject) ? subject : {}).type || '')) >= 0;
    log.debug("Leaving AccessRequests.isPersonType(). " + out);
    return out;
  }

  /**
   * The entry a name belongs to now, as `urn:uuid:<entryUUID>`, where it is
   * a person of this realm.
   *
   * @param name - a username, a DN or a subject
   * @returns the entry, '' when the name is no person's here, or null when
   *   the directory cannot be read
   */
  private personEntryOf(name: unknown): string | null {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.personEntryOf().");
    let out: string | null = '';
    try {
      const hooks = this.deps.loadAdmin().directoryHooks();
      const text = String(name == null ? '' : name).trim();
      const entry = text && hooks ? hooks.locate(text) : null;
      const at = (entry && entry.person && entry.attributes) || {};
      Object.keys(at).forEach(function (key: string) {
        const value = [].concat(at[key] || [])[0];
        if (key.toLowerCase() === 'entryuuid' && value) {
          out = 'urn:uuid:' + String(value).toLowerCase();
        }
      });
    } catch (e) {
      out = null;
      log.debug("Caught in AccessRequests.personEntryOf(): " +
                ((e && e.message) || e));
    }
    log.debug("Leaving AccessRequests.personEntryOf(). " +
              (out ? 'A person.' : 'Nobody.'));
    return out;
  }

  // Answers a request that was not made because the directory is unread.
  private unreadProblem(res: Res): void {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.unreadProblem().");
    res.setHeader('Retry-After', '5');
    this.problem(res, HttpStatus.SERVICE_UNAVAILABLE, '', 'STS-AUTHZEN-0200',
                 'The directory could not be read, so no access request was ' +
                 'made; send it again shortly.');
    log.debug("Leaving AccessRequests.unreadProblem().");
  }

  /**
   * The entries a new request is about: its subject's and its requester's,
   * each '' where it is no person of this realm.
   *
   * @param bound - what the denial bound
   * @param requester - who asks
   * @param kind - the requester's kind, where the door knows it
   * @returns `{ subject, requester }`, or null when the directory cannot be
   *   read, and then no request is made
   */
  private entriesOf(bound: Json, requester: unknown,
                    kind: unknown): Json {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.entriesOf().");
    const subject = this.isPersonType(bound.subject)
      ? this.personEntryOf((bound.subject || {}).id) : '';
    const asker = kind === 'application'
      ? '' : this.personEntryOf(requester);
    const out = subject === null || asker === null ? null
      : { subject: subject, requester: asker };
    log.debug("Leaving AccessRequests.entriesOf(). " + !!out);
    return out;
  }

  /**
   * Whether a request is this caller's own. One made by a person of the
   * realm belongs to that entry; any other goes by the name. A caller whose
   * entry cannot be read has none.
   *
   * @param caller - the admitted caller
   * @param row - a task, or a bundle's row
   * @returns true when it is theirs
   */
  private isRequester(caller: Json, row: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.isRequester().");
    const own = caller.kind === 'application' ? ''
      : this.personEntryOf(caller.name);
    const out = own !== null &&
      (row.requesterEntry ? row.requesterEntry === own
                          : row.requester === caller.name);
    log.debug("Leaving AccessRequests.isRequester(). " + out);
    return out;
  }

  /**
   * An approver's names, as the policy's self-approval comparison has to
   * see them for one request. The policy compares NAMES, so where the row
   * knows whose entry the subject or the requester is, their recorded name
   * is among the approver's names exactly when the approver is that entry.
   * A request recorded without an entry is compared by name.
   * An approver whose entry cannot be read is taken for that person.
   *
   * @param task - the row
   * @param who - `approverIdentity()`'s answer
   * @returns the names to send
   */
  private sameNames(task: Json, who: Json): string[] {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.sameNames().");
    // A hot path inside one decision: no Entering/Leaving pair.
    const lower = function (value: unknown): string {
      return String(value == null ? '' : value).toLowerCase();
    };
    const sides = [
      { name: lower((task.subject || {}).id), entry: task.subjectEntry },
      { name: lower(task.requester), entry: task.requesterEntry }
    ].filter(function (one: Json) {
      return !!one.name;
    });
    const out: string[] = who.identity.slice();
    const known = sides.filter(function (one: Json) {
      return !!one.entry && (!!who.entry || who.unread);
    });
    // First who the approver is not, then who they are.
    known.forEach(function (one: Json) {
      const byName = sides.some(function (other: Json) {
        return other.name === one.name && known.indexOf(other) < 0;
      });
      const at = out.indexOf(one.name);
      if (!who.unread && one.entry !== who.entry && !byName && at >= 0) {
        out.splice(at, 1);
      }
    });
    known.forEach(function (one: Json) {
      if ((who.unread || one.entry === who.entry) &&
          out.indexOf(one.name) < 0) {
        out.push(one.name);
      }
    });
    log.debug("Leaving AccessRequests.sameNames(). " + out.length);
    return out;
  }

  /**
   * Whether a person is one of a task's approvers: holding a role the
   * advice named, in a group it named, or an owner of the resource
   * application when it named the owners. Routing and a fact; the policy
   * decides.
   *
   * @param username - the person
   * @param task - the row
   * @returns true when eligible
   */
  eligible(username: string, task: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.eligible().");
    const terms: Json = task.terms || {};
    if (!username) {
      log.debug("Leaving AccessRequests.eligible(). Nobody.");
      return false;
    }
    let out = false;
    try {
      if ((terms.roles || []).length) {
        const roles = this.deps.loadRoles();
        const held = roles.rolesOf({ kind: 'user', name: username,
                                     authenticated: true }) || [];
        out = terms.roles.some(function (one: string) {
          return held.indexOf(one) >= 0;
        });
      }
      if (!out && (terms.groups || []).length) {
        const ownership = this.deps.loadOwnership();
        const who = ownership.identityOf(username) || { groups: [] };
        const names = (who.groups || []).map(function (one: Json) {
          return String(one.cn || '').toLowerCase();
        });
        const keys = (who.groups || []).map(function (one: Json) {
          return ownership.Ownership.dnKey(one.dn);
        });
        out = terms.groups.some(function (one: string) {
          return names.indexOf(String(one).toLowerCase()) >= 0 ||
                 keys.indexOf(ownership.Ownership.dnKey(one)) >= 0;
        });
      }
      if (!out && terms.owners) {
        const ownership = this.deps.loadOwnership();
        const facts = ownership.objectOf('application', task.application);
        const who = ownership.identityOf(username) || { keys: [] };
        out = !!facts && facts.found && (facts.owners || []).some(
          function (dn: string) {
            return (who.keys || []).indexOf(
              ownership.Ownership.dnKey(dn)) >= 0;
          });
      }
      if (!out && terms.actorOwners) {
        // ROUTING BY AN ACTOR (#2022): an owner of an actor the verified
        // chain names in this directory.
        const routed = this.actorOwnersOf(task);
        if (routed.owners.length) {
          const ownership = this.deps.loadOwnership();
          const who = ownership.identityOf(username) || { keys: [] };
          out = routed.owners.some(function (dn: string) {
            return (who.keys || []).indexOf(
              ownership.Ownership.dnKey(dn)) >= 0;
          });
        }
      }
    } catch (e) {
      // A register that cannot be read makes nobody an approver: the safe
      // direction, since an approver is somebody something is opened to.
      log.debug("Caught in AccessRequests.eligible(): " +
                ((e && e.message) || e));
      out = false;
    }
    log.debug("Leaving AccessRequests.eligible(). " + out);
    return out;
  }

  /**
   * Asks the access-control policy whether this person may decide this
   * request (rcbj's decision 2).
   *
   * @param task - the row
   * @param approver - who, and through which door
   * @param action - the gate's action: `approve-access-request` (an
   *   approval or a denial, the default) or `revoke-access-request`
   * @returns the gate's answer
   */
  mayDecide(task: Json, approver: Approver, action?: string): Json {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AccessRequests.mayDecide().");
    const gate = self.deps.loadGate();
    const asked = action === GATE_REVOKE_ACTION
      ? (gate.ACTION.REVOKE_ACCESS_REQUEST || GATE_REVOKE_ACTION)
      : (gate.ACTION.APPROVE_ACCESS_REQUEST || GATE_ACTION);
    const identity = self.approverIdentity(approver.username);
    // A hot path inside one decision: no Entering/Leaving pair.
    const lower = function (value: unknown): string {
      return String(value == null ? '' : value).toLowerCase();
    };
    const answer = gate.check({
      resource: gate.RESOURCE.AUTHZEN_ACCESS_REQUEST || GATE_RESOURCE,
      action: asked,
      subject: { name: approver.username, kind: 'user',
                 authenticated: true, roles: approver.roles || [] },
      context: { door: approver.door },
      accessRequestObject: {
        id: task.id,
        requester: lower(task.requester),
        subject: lower((task.subject || {}).id),
        subjectType: String((task.subject || {}).type || ''),
        action: String((task.action || {}).name || ''),
        resource: String((task.resource || {}).id || ''),
        resourceType: String((task.resource || {}).type || ''),
        application: String(task.application || ''),
        eligible: self.eligible(approver.username, task),
        door: approver.door,
        approverIdentity: self.sameNames(task, identity)
      }
    });
    // A PERMIT, AND NOTHING LESS. The gate allows everything where no
    // policy decides (`xacml.enforceAccess` off, no decider, a policy that
    // will not load) — the right answer for a console somebody must reach
    // to fix a policy, and the wrong one for an approval, which would then
    // be anybody's, their own request included. So an approval needs a
    // policy that said Permit.
    const decided = !!answer && answer.allowed === true &&
                    answer.decision === 'Permit';
    log.debug("Leaving AccessRequests.mayDecide(). " + decided);
    return decided ? answer
      : { allowed: false, decision: String((answer || {}).decision || ''),
          why: answer && answer.allowed
            ? 'No policy decided this (' + String(answer.why || '') +
              '), and an access request is approved only on a Permit.'
            : String((answer || {}).why || '') };
  }

  /**
   * Signs `approval.state`: a JWS of the approved tuple, the approval id
   * and its window. A failure is logged and the approval still stands by
   * id — a same-service PEP looks the row up, and a state that could not
   * be signed is simply absent.
   *
   * @param task - the row, still pending
   * @param approval - the approval about to be stored
   * @returns the compact JWS, or '' when it could not be signed
   */
  private approvalState(task: Json, approval: Json): string {
    const self = this;
    const { log, errorCodes } = this.deps;
    log.debug("Entering AccessRequests.approvalState(). " + task.id);
    const now = self.nowS();
    const until = Number(approval.approvedUntil);
    const claims: Json = self.approvalClaims(task, approval);
    let token = '';
    try {
      token = String(self.deps.loadOauth2().signPublishedDocument(
        claims, task.base, Math.max(1, until - now),
        'oauth-signed-metadata') || '');
    } catch (e) {
      // The approval stands by id. A PEP that cannot be shown a state
      // still resolves the row.
      log.debug("Caught in AccessRequests.approvalState(): " +
                ((e && e.message) || e));
      log.error(errorCodes.tag('STS-AUTHZEN-0140') + 'authzen: an ' +
                'approval\'s state could not be signed, so the approval ' +
                'stands by id: ' + ((e && e.message) || e));
      token = '';
    }
    log.debug("Leaving AccessRequests.approvalState(). " + !!token);
    return token;
  }

  // The claims `approval.state` signs.
  private approvalClaims(task: Json, approval: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.approvalClaims(). " + task.id);
    log.debug("Leaving AccessRequests.approvalClaims().");
    return {
      aud: task.base,
      typ: 'authzen-access-request-approval',
      id: approval.id,
      task_id: task.id,
      subject: task.subject,
      resource: task.resource,
      action: task.action,
      context: task.context || {},
      binding_context_members: task.contextMembers || [],
      approved_at: instant(Number(approval.approvedAt) * 1000),
      approved_until: instant(Number(approval.approvedUntil) * 1000),
      approver: approval.approver,
      caller: task.requester,
      application: task.application
    };
  }

  /**
   * Signs `approval.state` off the event loop, for a realm whose keys are in
   * the HSM (#1955 P8 follow-up), and writes it onto the approval once it is
   * made — unless the approval was revoked or replaced meanwhile. A failure
   * is `approvalState()`'s: logged, and the approval stands by id.
   *
   * @param task - the row
   * @param approval - the approval just stored on it
   * @returns a promise settled once the state is written or given up
   */
  private approvalStateLater(task: Json, approval: Json): Promise<void> {
    const self = this;
    const { log, errorCodes } = this.deps;
    log.debug("Entering AccessRequests.approvalStateLater(). " + task.id);
    const until = Number(approval.approvedUntil);
    const lifetime = Math.max(1, until - self.nowS());
    log.debug("Leaving AccessRequests.approvalStateLater().");
    return Promise.resolve().then(function () {
      return self.deps.loadOauth2().signPublishedDocumentAsync(
        self.approvalClaims(task, approval), task.base, lifetime,
        'oauth-signed-metadata');
    }).then(function (signed: any) {
      const token = String(signed || '');
      if (token && task.approval === approval && !approval.revokedAt) {
        approval.state = token;
        self.save(task);
      }
    }, function (e: any) {
      log.debug("Caught in AccessRequests.approvalStateLater(): " +
                ((e && e.message) || e));
      log.error(errorCodes.tag('STS-AUTHZEN-0140') + 'authzen: an ' +
                'approval\'s state could not be signed, so the approval ' +
                'stands by id: ' + ((e && e.message) || e));
    });
  }

  /**
   * Verifies a presented `approval.state` as this realm's JWS of that typ.
   * Expiry is the store's `approvedUntil`, so the token's `exp` is not a
   * second clock.
   *
   * @param token - the compact JWS
   * @returns the claims, or null
   */
  private verifyApprovalState(token: string): Json | null {
    const { log, helpers } = this.deps;
    log.debug("Entering AccessRequests.verifyApprovalState().");
    let claims: Json = null;
    try {
      claims = helpers.verifyOwnJws(token, { ignoreExpiration: true });
    } catch (e) {
      log.debug("Caught in AccessRequests.verifyApprovalState(): " +
                ((e && e.message) || e));
      claims = null;
    }
    if (!claims || claims.typ !== 'authzen-access-request-approval') {
      log.debug("Leaving AccessRequests.verifyApprovalState(). " +
                "Unverifiable.");
      return null;
    }
    if (this.applicationEnded(claims)) {
      log.debug("Leaving AccessRequests.verifyApprovalState(). Its " +
                "application's tokens ended.");
      return null;
    }
    log.debug("Leaving AccessRequests.verifyApprovalState(). Verified.");
    return claims;
  }

  // A BINDING TOKEN OR AN APPROVAL STATE OF AN APPLICATION WHOSE TOKENS
  // ENDED (#3426): its registration was withdrawn or its entry deleted
  // after the token was signed. What it binds is that application's, and
  // it is read as one that does not verify. Judged by `iat`, else the
  // approval's `approved_at`, through `applications.tokensEnded()`; within
  // the second the application registered again in, by `approved_at`'s
  // millisecond where there is one, and otherwise as before the end, since
  // a second cannot place it.
  private applicationEnded(claims: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.applicationEnded().");
    const application = String((claims && claims.application) || '');
    const approvedAt = Date.parse(String((claims && claims.approved_at) ||
                                         '')) || 0;
    const signedAt = Number(claims && claims.iat) > 0
      ? Number(claims.iat) * 1000 + 999 : approvedAt;
    const ended = !!application &&
      require('../common/applications').tokensEnded(application, signedAt,
        function (): number {
          return approvedAt;
        });
    log.debug("Leaving AccessRequests.applicationEnded(). " + ended);
    return ended;
  }

  // Marks a task approved: the approval, its lifetime and its index row.
  // False when it could not be stored, and the task is then `failed`.
  private approve(task: Json, approver: Approver, why: string): boolean {
    const self = this;
    const { log, helpers } = this.deps;
    log.debug("Entering AccessRequests.approve(). " + task.id);
    const now = self.nowS();
    const terms: Json = task.terms || {};
    const limits = [now + self.seconds('authzen.accessRequestMaxApprovalS')];
    if (Number(terms.maxSeconds) > 0) {
      limits.push(now + Number(terms.maxSeconds));
    }
    if (Number(task.requestedUntil) > now) {
      limits.push(Number(task.requestedUntil));
    }
    if (approver.door === 'emergency') {
      limits.push(now + self.seconds('authzen.accessRequestEmergencyS'));
    }
    const approval: Json = { id: 'apr_' + helpers.randomId(24),
                             approvedAt: now,
                             approvedUntil: Math.min.apply(null, limits),
                             approver: approver.username || approver.door,
                             door: approver.door, revokedAt: 0 };
    if (approver.label && approver.label !== approval.approver) {
      approval.approverLabel = approver.label;
    }
    // WITH THE REALM'S KEYS IN THE HSM the state is signed off the event
    // loop (#1955 P8 follow-up) and written onto the approval when it is
    // made; until then the approval stands by id, as it does when a state
    // cannot be signed at all. `decide()` stays synchronous for its three
    // doors (the portal, the console, `/admin-api`).
    if (helpers.keysInHsm()) {
      self.approvalStateLater(task, approval);
    } else {
      const state = self.approvalState(task, approval);
      if (state) {
        approval.state = state;
      }
    }
    // THE APPROVAL IS STORED BEFORE THE TASK SAYS APPROVED (#1202): its
    // index row first, kept as long as the task will be, then the task. A
    // store that refuses either is a step that cannot complete — the task
    // is `failed`, never an `approved` whose approval no re-evaluation can
    // find.
    const keepUntil = Math.max(now + RETENTION_S,
                               Number(approval.approvedUntil));
    const was = { approval: task.approval, decidedBy: task.decidedBy };
    let stored = false;
    try {
      self.remember('approval', approval.id, task.id, {}, keepUntil);
      task.approval = approval;
      task.decidedBy = approval.approverLabel || approval.approver;
      self.finish(task, 'approved', {
        actor: approver.actor || approval.approver, why: why });
      stored = true;
    } catch (e) {
      log.debug("Caught in AccessRequests.approve(): " +
                ((e && e.message) || e));
      self.unstore(task, approval, was, String((e && e.message) || e));
    }
    log.debug("Leaving AccessRequests.approve(). " + stored);
    return stored;
  }

  // An approval that could not be stored: the task back to pending as it
  // was, its index row dropped, and the task moved to `failed`.
  private unstore(task: Json, approval: Json, was: Json,
                  why: string): void {
    const self = this;
    const { log, index } = this.deps;
    log.debug("Entering AccessRequests.unstore(). " + task.id);
    try {
      index.delete('approval:' + stsCrypto.credentialDigest(approval.id));
    } catch (e) {
      // The row may never have been written. A stray one names a task
      // that is not approved, so verify() refuses it.
      log.debug("Caught in AccessRequests.unstore(): " +
                ((e && e.message) || e));
    }
    task.status = 'pending';
    delete task.finishedAt;
    task.approval = was.approval;
    task.decidedBy = was.decidedBy;
    self.finish(task, 'failed', {
      actor: 'the access request service', code: 'STS-AUTHZEN-0142',
      why: 'the approval by ' + String(approval.approver) + ' could not be ' +
           'stored (' + why.slice(0, 200) + ')' });
    log.debug("Leaving AccessRequests.unstore().");
  }

  /**
   * Whether this person may revoke this approval. The policy is asked
   * `revoke-access-request` (#1203). A repository policy that never names
   * that action predates it, and is asked `approve-access-request`
   * instead, the question every revocation was until then — so a
   * deployment's own policy decides as it always did.
   *
   * @param task - the row
   * @param approver - who, and through which door
   * @returns the gate's answer
   */
  mayRevoke(task: Json, approver: Approver): Json {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AccessRequests.mayRevoke().");
    const answer = self.mayDecide(task, approver, GATE_REVOKE_ACTION);
    if (answer.allowed || self.policyNamesRevoke()) {
      log.debug("Leaving AccessRequests.mayRevoke(). " + answer.allowed);
      return answer;
    }
    log.debug("Leaving AccessRequests.mayRevoke(). The policy predates " +
              "the action.");
    return self.mayDecide(task, approver, GATE_ACTION);
  }

  // Whether the access-control policy in force names the revoke action:
  // the built-in document does; a repository entry does when its text
  // carries it. One that cannot be read is taken to name it, which asks
  // the revoke question alone — the narrower answer.
  private policyNamesRevoke(): boolean {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.policyNamesRevoke().");
    let names = true;
    try {
      const loaded = this.deps.loadAccessPep().accessPolicy();
      names = !loaded || !loaded.policy || !!loaded.builtIn ||
        JSON.stringify(loaded.policy).indexOf(GATE_REVOKE_ACTION) >= 0;
    } catch (e) {
      log.debug("Caught in AccessRequests.policyNamesRevoke(): " +
                ((e && e.message) || e));
      names = true;
    }
    log.debug("Leaving AccessRequests.policyNamesRevoke(). " + names);
    return names;
  }

  /**
   * One approver's act on one request — approve, deny or revoke — the one
   * door the portal and the console both reach. The policy is asked first.
   *
   * @param id - the task id
   * @param decision - `approve`, `deny` or `revoke`
   * @param approver - who, and through which door
   * @returns `{ ok: true, task }`, or a coded refusal `{ ok: false, errors }`
   */
  decide(id: string, decision: string, approver: Approver): Json {
    const self = this;
    const { log, errorCodes, audit } = this.deps;
    log.debug("Entering AccessRequests.decide(). " + decision);
    const refused = function (code: string, message: string): Json {
      log.debug("Entering refused(). " + code);
      log.debug("Leaving refused().");
      return errorCodes.mark({ ok: false, errors: [message] }, code);
    };
    if (['approve', 'deny', 'revoke'].indexOf(decision) < 0) {
      log.debug("Leaving AccessRequests.decide(). Unknown.");
      return refused('STS-AUTHZEN-0090', 'The decision is approve, deny or ' +
                     'revoke.');
    }
    // For a row and a sentence; `approver.username` is what decides.
    const actor = approver.actor || approver.username;
    const shown = approver.label || approver.username;
    // AN AGENT ANSWERS NO ACCESS REQUEST (#3028), whichever door it uses:
    // an approval is what the realm's policy reads next.
    const held = require('../common/protected_fields')
      .limitRefusal({ write: 'policy' });
    if (held) {
      audit.audit({ action: 'authzen.access-request.approver-refused',
                    actor: actor, protocol: 'AuthZEN',
                    errorCode: errorCodes.codeOf(held),
                    detail: 'An agent was refused the ' + decision +
                            ' of an access request (via ' + approver.door +
                            ').' });
      log.debug("Leaving AccessRequests.decide(). An agent's.");
      return held;
    }
    const task = self.task(String(id || '').slice(0, MAX_ID));
    const wanted = decision === 'revoke' ? 'approved' : 'pending';
    if (!task || task.status !== wanted ||
        (decision === 'revoke' && (!task.approval ||
                                   task.approval.revokedAt))) {
      log.debug("Leaving AccessRequests.decide(). Not " + wanted + ".");
      return refused(decision === 'revoke' ? 'STS-AUTHZEN-0095'
                                           : 'STS-AUTHZEN-0089',
                     'There is no ' + (decision === 'revoke'
                       ? 'live approval' : 'pending access request') +
                     ' with that id in this realm.');
    }
    const answer = decision === 'revoke'
      ? self.mayRevoke(task, approver) : self.mayDecide(task, approver);
    if (!answer.allowed) {
      audit.audit({ action: 'authzen.access-request.approver-refused',
                    actor: actor, protocol: 'AuthZEN',
                    errorCode: 'STS-AUTHZEN-0088',
                    detail: 'The access-control policy refused ' +
                            shown + ' the ' + decision + ' of ' +
                            task.id + ' (via ' + approver.door + '): ' +
                            String(answer.why || '').slice(0, 300) });
      log.debug("Leaving AccessRequests.decide(). The policy refused.");
      return refused('STS-AUTHZEN-0088', 'The access-control policy does ' +
                     'not let you decide this request (action ' +
                     (decision === 'revoke' ? GATE_REVOKE_ACTION
                                            : GATE_ACTION) +
                     ' on ' + GATE_RESOURCE + '). ' +
                     String(answer.why || ''));
    }
    // ON THE PORTAL'S DOOR A PERSON REVOKES ONLY AN APPROVAL THEY GAVE
    // (#1203), asked after the policy so a refusal it makes is still its
    // own: the page lists only those, and the policy question alone would
    // let any permitted approver revoke another's. The console's door is
    // an administrator's, and keeps the policy's answer.
    if (decision === 'revoke' && approver.door === 'portal' &&
        String(task.approval.approver || '') !== approver.username) {
      audit.audit({ action: 'authzen.access-request.approver-refused',
                    actor: actor, protocol: 'AuthZEN',
                    errorCode: 'STS-AUTHZEN-0141',
                    detail: shown + ' was refused the ' +
                            'revocation of ' + task.id + ' on the portal: ' +
                            'the approval is not one they gave.' });
      log.debug("Leaving AccessRequests.decide(). Not their approval.");
      return refused('STS-AUTHZEN-0141', 'You can revoke only an approval ' +
                     'you gave.');
    }
    if (decision === 'approve') {
      if (!self.approve(task, approver, 'approved by ' + shown +
                        ' via the ' + approver.door)) {
        log.debug("Leaving AccessRequests.decide(). Not stored.");
        return refused('STS-AUTHZEN-0142', 'The approval could not be ' +
                       'stored, so the access request has failed.');
      }
    } else if (decision === 'deny') {
      task.decidedBy = shown;
      self.finish(task, 'denied', { actor: actor,
                                    why: 'denied by ' + shown +
                                         ' via the ' + approver.door });
    } else {
      task.approval.revokedAt = self.nowS();
      self.save(task);
      audit.audit({ action: 'authzen.access-request.revoked',
                    actor: actor, protocol: 'AuthZEN',
                    detail: 'The approval of ' + task.id + ' was revoked ' +
                            'by ' + shown + ' via the ' +
                            approver.door + '; a re-evaluation carrying it ' +
                            'is not approved from now on.' });
      // The revocation stands even when the requester cannot be mailed.
      self.mailRequester(task, approver);
    }
    log.debug("Leaving AccessRequests.decide(). " + task.status);
    return { ok: true, changed: true, task: self.viewOf(task) };
  }

  // ---------------------------------------------------------------------------
  // ONE DECISION PER TASK, ACROSS THE CLUSTER (#1590). `decide()` read the
  // task, saw it pending and wrote it whole, so an approval at one node and
  // a denial at another were both answered OK and the later flush stood:
  // a deny an approver was told had worked could be overturned into access.
  // Every door that ends a pending task by a person's act takes the task's
  // one claim first (`authzen.access-request`), and runs the act with it
  // held; the second is refused, STS-AUTHZEN-0089. A claim the store could
  // not be asked about decides nothing (STS-AUTHZEN-0161). An act that was
  // refused gives the claim back, and so does one rolled back with its
  // unit; one that stands keeps it for as long as the task is kept.
  // A revocation needs none: it only ever ends an approval, and the merge
  // keeps it (`mergeTasks()`).
  // ---------------------------------------------------------------------------
  /**
   * Runs `act` holding the task's one decision claim.
   *
   * @param id - the task id
   * @param act - the act, synchronous, answering `{ ok, ... }`
   * @returns a promise of the act's answer, or a coded refusal
   */
  private async decidingOnce(id: string, act: () => Json): Promise<Json> {
    const self = this;
    const { log, errorCodes } = this.deps;
    log.debug("Entering AccessRequests.decidingOnce().");
    const taskId = String(id || '').slice(0, MAX_ID);
    const task = self.task(taskId);
    if (!task || task.status !== 'pending') {
      // Nothing to claim: the act refuses it as it always has.
      log.debug("Leaving AccessRequests.decidingOnce(). Not pending.");
      return act();
    }
    const claims = self.deps.loadClaims();
    const leftS = Math.max(0, Number(task.expiresAt) - self.nowS()) +
      RETENTION_S + AuthzenProperties.DECISION_CLAIM_SLACK_S;
    const won = await claims.claim({ scope: DECISION_CLAIM_SCOPE,
                                     value: taskId, ttlMs: leftS * 1000 });
    if (!won.ok && won.reason === 'used') {
      const now = self.task(taskId);
      if (!now || now.status !== 'pending') {
        log.debug("Leaving AccessRequests.decidingOnce(). Decided.");
        return act();
      }
      log.debug("Leaving AccessRequests.decidingOnce(). Being decided.");
      return errorCodes.mark({ ok: false, errors: ['Somebody else is ' +
        'deciding this access request at this moment, so your decision ' +
        'was not taken. Read it again to see how it was decided.'] },
        'STS-AUTHZEN-0089');
    }
    if (!won.ok) {
      log.error(errorCodes.tag('STS-AUTHZEN-0161') + 'authzen: the ' +
                'decision of access request ' + taskId + ' could not be ' +
                'claimed (' + String(won.why || won.reason) + '); nothing ' +
                'was decided.');
      log.debug("Leaving AccessRequests.decidingOnce(). No claim store.");
      return errorCodes.mark({ ok: false, errors: ['The decision could not ' +
        'be recorded just now, so nothing was decided. Try again.'] },
        'STS-AUTHZEN-0161');
    }
    // Given back when the act is rolled back with its unit, so the request
    // can be decided again; outside a unit, only when it was refused.
    self.deps.loadWriteScope().compensate(function () {
      return claims.release(won.handle);
    });
    let answer: Json;
    self.claimHeld = taskId;
    try {
      answer = act();
    } catch (e) {
      // AN ACT THAT THREW decided nothing that stands outside a unit, and
      // inside one it is rolled back: the claim is given back either way,
      // or every later decision would be refused until it expires.
      log.debug("Caught in AccessRequests.decidingOnce(): " +
                ((e && (e as Json).message) || e));
      self.claimHeld = '';
      await claims.release(won.handle);
      log.debug("Leaving AccessRequests.decidingOnce(). Threw; given back.");
      throw e;
    } finally {
      self.claimHeld = '';
    }
    if (!answer || !answer.ok) {
      await claims.release(won.handle);
      log.debug("Leaving AccessRequests.decidingOnce(). Refused; given " +
                "back.");
      return answer;
    }
    log.debug("Leaving AccessRequests.decidingOnce(). Decided.");
    return answer;
  }

  /**
   * `decide()` through the task's one decision claim: what every door that
   * a person decides through calls (#1590).
   *
   * @param id - the task id
   * @param decision - `approve`, `deny` or `revoke`
   * @param approver - who decides, and through which door
   * @returns a promise of `decide()`'s answer, or a coded refusal
   */
  decideOnce(id: string, decision: string, approver: Approver):
    Promise<Json> {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AccessRequests.decideOnce(). " + decision);
    const act = function (): Json {
      return self.decide(id, decision, approver);
    };
    log.debug("Leaving AccessRequests.decideOnce().");
    return decision === 'revoke' ? Promise.resolve(act())
                                 : self.decidingOnce(id, act);
  }

  /**
   * `cancelByAdministrator()` through the task's one decision claim.
   *
   * @param id - the task id
   * @param actor - the administrator
   * @returns a promise of the answer
   */
  cancelByAdministratorOnce(id: string, actor: string): Promise<Json> {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AccessRequests.cancelByAdministratorOnce().");
    log.debug("Leaving AccessRequests.cancelByAdministratorOnce().");
    return self.decidingOnce(id, function (): Json {
      return self.cancelByAdministrator(id, actor);
    });
  }

  /**
   * An administrator's cancellation of a pending request.
   *
   * @param id - the task id
   * @param actor - the administrator
   * @returns `{ ok: true, task }` or a coded refusal
   */
  cancelByAdministrator(id: string, actor: string): Json {
    const self = this;
    const { log, errorCodes } = this.deps;
    log.debug("Entering AccessRequests.cancelByAdministrator().");
    const task = self.task(String(id || '').slice(0, MAX_ID));
    if (!task || task.status !== 'pending') {
      log.debug("Leaving AccessRequests.cancelByAdministrator(). Not " +
                "pending.");
      return errorCodes.mark({ ok: false, errors: ['There is no pending ' +
        'access request with that id in this realm.'] }, 'STS-AUTHZEN-0089');
    }
    self.finish(task, 'cancelled', { actor: actor,
                                     why: 'by an administrator' });
    log.debug("Leaving AccessRequests.cancelByAdministrator().");
    return { ok: true, changed: true, task: self.viewOf(task) };
  }

  /**
   * A task as the console and the portal draw it: what is asked, by whom,
   * for whom, and its state.
   *
   * @param task - the row
   * @returns the view
   */
  viewOf(task: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.viewOf().");
    const approval = task.approval || null;
    log.debug("Leaving AccessRequests.viewOf().");
    // Made on the hosted form (#1204): by whom, for the console.
    const form: Json = task.origin === 'form'
      ? { formSubmittedBy: String(task.formSubmittedBy || '') } : {};
    // The catalog item it chose (#1204), for the approver.
    if (task.entitlement) {
      form.entitlement = String(task.entitlement);
    }
    if (task.entitlementScope) {
      form.entitlementScope = String(task.entitlementScope);
    }
    // Who acted, and where it came from (#1204, the ACTOR companion).
    if (task.actor) {
      // `local` (#2022) is routing's, not the approver's.
      // A chain an assertion proved (#2022) is told by its issuer,
      // `assertedBy`, never by a third `verifiedBy` value: the published
      // answers' enum stays the two it was, which a client may rely on.
      form.actor = { chain: task.actor.chain || [] };
      if (task.actor.verifiedBy === 'assertion') {
        form.actor.assertedBy = String(task.actor.issuer ||
          ((task.actor.chain || [])[0] || {}).issuer || '');
      } else {
        form.actor.verifiedBy = task.actor.verifiedBy;
      }
    }
    if (task.source) {
      form.source = task.source;
    }
    return Object.assign({
      id: task.id, status: task.status, requester: task.requester,
      client: task.client, application: task.application,
      subject: task.subject, action: task.action, resource: task.resource,
      context: task.context, emergency: !!task.emergency,
      justification: task.justification || '',
      createdAt: task.createdAt, expiresAt: task.expiresAt,
      finishedAt: task.finishedAt || 0, decidedBy: task.decidedBy || '',
      approval: approval ? { id: approval.id,
                             approvedAt: approval.approvedAt,
                             approvedUntil: approval.approvedUntil,
                             approver: approval.approverLabel ||
                                       approval.approver,
                             revoked: !!approval.revokedAt } : null,
      approvers: { roles: (task.terms || {}).roles || [],
                   groups: (task.terms || {}).groups || [],
                   owners: !!(task.terms || {}).owners,
                   actorOwners: !!(task.terms || {}).actorOwners },
      callbackDelivery: task.callbackDelivery ? {
        state: String(task.callbackDelivery.state || 'pending'),
        bound: Number(task.callbackDelivery.bound) || 0,
        backoffS: Number(task.callbackDelivery.backoffS) || 0,
        nextAt: Number(task.callbackDelivery.nextAt) || 0,
        attempts: (task.callbackDelivery.attempts || []).map(
          function (one: Json) {
            // `code` (#1202): '' for a delivery, the error code otherwise.
            // An attempt recorded before it existed shows the code its
            // outcome had.
            return { at: Number(one.at) || 0, status: Number(one.status) || 0,
                     ok: !!one.ok, why: String(one.why || ''),
                     code: String(one.code || (one.ok ? ''
                                                      : 'STS-AUTHZEN-0091')) };
          })
      } : null
    }, form);
  }

  /**
   * Every task of the ambient realm, newest first, bounded.
   *
   * @param most - how many at most
   * @returns the rows
   */
  list(most: number): Json[] {
    const self = this;
    const { log, tasks } = this.deps;
    log.debug("Entering AccessRequests.list().");
    const out: Json[] = [];
    tasks.forEach(function (row: Json) {
      if (row && row.id) {
        out.push(row);
      }
    });
    out.sort(function (a: Json, b: Json) {
      return Number(b.createdAt) - Number(a.createdAt);
    });
    const shown = out.slice(0, Math.max(0, most)).map(function (row: Json) {
      return self.task(row.id) || row;
    });
    log.debug("Leaving AccessRequests.list(). " + shown.length + " of " +
              out.length);
    return shown;
  }

  /**
   * The pending requests a person may decide: eligible, and the policy
   * letting them — so their own request is not listed where a rule
   * forbids self-approval.
   *
   * @param username - the signed-in person
   * @returns the views
   */
  awaiting(username: string): Json[] {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AccessRequests.awaiting().");
    // THE PENDING INDEX, NOT THE STORE (#1203): the pending tasks only,
    // whose number `authzen.accessRequestMaxPending` bounds, newest first.
    const out = self.rowsOf(self.idsUnder(PENDING_KEY)).filter(
      function (row: Json) {
        return row.status === 'pending' && self.eligible(username, row) &&
          self.mayDecide(row, { username: username,
                                door: 'portal' }).allowed;
      }).slice(0, 100).map(function (row: Json) {
      return self.viewOf(row);
    });
    log.debug("Leaving AccessRequests.awaiting(). " + out.length);
    return out;
  }

  /**
   * The live approvals this person gave and may still revoke (#1203).
   * The approver recorded on the approval, exactly — an emergency
   * approval's approver is the door, so it is not listed here — and the
   * revocation's policy question. One past `approvedUntil` is included:
   * `decide()` still revokes it. Read through the approver's own index
   * row, so the cost is that person's approvals and nobody else's.
   *
   * @param username - the signed-in person
   * @returns the views
   */
  grantedBy(username: string): Json[] {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AccessRequests.grantedBy().");
    const who = String(username || '');
    const ids = who ? self.idsUnder(AccessRequests.approverKey(who)) : [];
    const out = self.rowsOf(ids).filter(function (row: Json) {
      const approval = row.approval;
      return row.status === 'approved' && approval && !approval.revokedAt &&
        approval.approver === who &&
        self.mayRevoke(row, { username: who, door: 'portal' }).allowed;
    }).slice(0, 100).map(function (row: Json) {
      return self.viewOf(row);
    });
    log.debug("Leaving AccessRequests.grantedBy(). " + out.length);
    return out;
  }

  // The tasks an index row lists, newest first, each read with its
  // deadline applied; an id whose task is gone is skipped.
  private rowsOf(ids: string[]): Json[] {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AccessRequests.rowsOf(). " + ids.length);
    const out: Json[] = [];
    ids.forEach(function (id: string) {
      const row = self.task(id);
      if (row && row.id) {
        out.push(row);
      }
    });
    out.sort(function (a: Json, b: Json) {
      return Number(b.createdAt) - Number(a.createdAt);
    });
    log.debug("Leaving AccessRequests.rowsOf(). " + out.length);
    return out;
  }

  // How many tasks of the ambient realm are pending.
  private pendingCount(): number {
    const { log, tasks } = this.deps;
    log.debug("Entering AccessRequests.pendingCount().");
    let n = 0;
    tasks.forEach(function (row: Json) {
      if (row && row.status === 'pending') {
        n += 1;
      }
    });
    log.debug("Leaving AccessRequests.pendingCount(). " + n);
    return n;
  }

  // -------------------------------------------------------------------------
  // THE MAIL (rcbj's decision 3): each approver, at the address on their
  // own entry, through the mail channel — never an address a request names.
  // -------------------------------------------------------------------------
  /**
   * The usernames a task's approvers are, for the mail: the people and the
   * groups' members a configured role names, the named groups' members, and
   * the application's owners (a group owner's members). A computed
   * built-in role has nobody to list and is left out. Bounded.
   *
   * @param task - the row
   * @returns the usernames
   */
  approversOf(task: Json): string[] {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.approversOf().");
    const out = this.approverWalk(task).names;
    log.debug("Leaving AccessRequests.approversOf(). " + out.length);
    return out;
  }

  // The walk `approversOf()` answers, and whether it is CERTAIN (#1202):
  // the directory was readable, nothing threw, and every role the advice
  // named is a configured static role, whose holders are all listed. A
  // computed built-in role, a dynamic selectable role or an unknown one
  // has holders nobody can list, so the walk is not certain then.
  private approverWalk(task: Json): { names: string[]; certain: boolean } {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.approverWalk().");
    const terms: Json = task.terms || {};
    const out: string[] = [];
    let certain = true;
    let routed: { asked: boolean; owners: string[] } =
      { asked: false, owners: [] };
    let hooks: Json = null;
    try {
      hooks = this.deps.loadAdmin().directoryHooks();
    } catch (e) {
      log.debug("Caught in AccessRequests.approverWalk(): " +
                ((e && e.message) || e));
      hooks = null;
    }
    if (!hooks) {
      certain = false;
    }
    // Hot paths of one walk: no Entering/Leaving pair.
    const addName = function (name: unknown): void {
      const text = String(name == null ? '' : name).trim();
      if (text && out.length < MAX_MAILED && out.indexOf(text) < 0) {
        out.push(text);
      }
    };
    const addDn = function (dn: string, depth: number): void {
      const entry = hooks ? hooks.locate(dn) : null;
      if (entry && entry.person) {
        addName(entry.name);
      } else if (hooks && depth < 2) {
        (hooks.members(dn) || []).forEach(function (one: string) {
          addDn(one, depth + 1);
        });
      }
    };
    try {
      const roles = this.deps.loadRoles();
      (terms.roles || []).forEach(function (name: string) {
        const row = roles.read(name);
        if (!row || row.membershipMode === 'dynamic-selectable') {
          certain = false;
        }
        if (row) {
          (row.users || []).forEach(addName);
          (row.groups || []).forEach(function (group: string) {
            addDn(group, 1);
          });
        }
      });
      (terms.groups || []).forEach(function (group: string) {
        addDn(group, 1);
      });
      if (terms.owners) {
        const facts = this.deps.loadOwnership().objectOf('application',
                                                         task.application);
        ((facts && facts.owners) || []).forEach(function (dn: string) {
          addDn(dn, 0);
        });
      }
      routed = this.actorOwnersOf(task);
      routed.owners.forEach(function (dn: string) {
        addDn(dn, 0);
      });
    } catch (e) {
      log.debug("Caught in AccessRequests.approverWalk(): " +
                ((e && e.message) || e));
      certain = false;
    }
    const subject = String((task.subject || {}).id || '').toLowerCase();
    const names = out.filter(function (one: string) {
      return one.toLowerCase() !== subject;
    });
    // NAMED NOBODY IS NOT NOBODY: advice that named no approver at all is
    // decided by an administrator, so it is never "certainly nobody".
    // An actor's owners count as named only where routing found an actor
    // to route by (#2022): advice asking for them on a request with no
    // routable actor named nobody, and an administrator decides it.
    const named = (terms.roles || []).length + (terms.groups || []).length +
                  (terms.owners ? 1 : 0) +
                  (routed.asked && routed.owners.length ? 1 : 0);
    log.debug("Leaving AccessRequests.approverWalk(). " + names.length);
    return { names: names, certain: certain && named > 0 };
  }

  /**
   * Mails a task's approvers: a pending request waiting for them, or an
   * emergency approval to review after use. Never throws.
   *
   * @param task - the row
   * @returns how many were queued
   */
  mailApprovers(task: Json): number {
    const self = this;
    const { log, errorCodes } = this.deps;
    log.debug("Entering AccessRequests.mailApprovers(). " + task.id);
    let queued = 0;
    try {
      const uses = self.deps.loadMailUses();
      const minutes = Math.max(1, Math.round(
        (Number(task.expiresAt) - self.nowS()) / 60));
      self.approversOf(task).forEach(function (username: string) {
        const sent = uses.authzenAccessRequested(username, {
          requester: task.requester,
          subject: String((task.subject || {}).id || ''),
          action: String((task.action || {}).name || ''),
          resource: String((task.resource || {}).type || '') + ' ' +
                    String((task.resource || {}).id || ''),
          application: task.application,
          emergency: !!task.emergency,
          justification: String(task.justification || ''),
          expiresMinutes: minutes,
          dedupKey: 'authzen-access-request:' + task.id + ':' + username
        });
        if (sent && sent.ok !== false) {
          queued += 1;
        }
      });
    } catch (e) {
      log.warn(errorCodes.tag('STS-AUTHZEN-0093') + 'authzen: the ' +
               'approvers of ' + task.id + ' could not be mailed: ' +
               ((e && e.message) || e));
    }
    log.debug("Leaving AccessRequests.mailApprovers(). " + queued);
    return queued;
  }

  /**
   * The username the mail channel addresses a requester by. The task
   * records the caller's DN, and the channel keys a person by their
   * directory name. An application has no person entry, so it is not
   * mailed.
   *
   * @param task - the row
   * @returns the username, or '' when there is nobody to mail
   */
  private requesterMailName(task: Json): string {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.requesterMailName().");
    const raw = String(task.requester || '').trim();
    if (!raw || task.requesterKind === 'application') {
      log.debug("Leaving AccessRequests.requesterMailName(). Nobody.");
      return '';
    }
    let name = '';
    try {
      const hooks = this.deps.loadAdmin().directoryHooks();
      const entry = hooks && hooks.locate ? hooks.locate(raw) : null;
      if (entry && entry.person && entry.name) {
        name = String(entry.name);
      }
    } catch (e) {
      // A directory that cannot be asked leaves the notice unsent. The
      // revocation already stands.
      log.debug("Caught in AccessRequests.requesterMailName(): " +
                ((e && e.message) || e));
      name = '';
    }
    log.debug("Leaving AccessRequests.requesterMailName(). " +
              (name ? 'A person.' : 'Nobody.'));
    return name;
  }

  /**
   * Mails the requester that an approval of their request was revoked.
   * Never throws: the revocation is already saved. A requester the channel
   * cannot address — an application, a person with no `mail` — is skipped.
   *
   * @param task - the row, already revoked
   * @param approver - who revoked it
   * @returns nothing
   */
  mailRequester(task: Json, approver: Approver): void {
    const { log, errorCodes } = this.deps;
    log.debug("Entering AccessRequests.mailRequester(). " + task.id);
    try {
      const approval = task.approval || {};
      this.deps.loadMailUses().authzenAccessRevoked(
        this.requesterMailName(task), {
          approver: approver.label || approver.username || approver.door,
          subject: String((task.subject || {}).id || ''),
          action: String((task.action || {}).name || ''),
          resource: String((task.resource || {}).type || '') + ' ' +
                    String((task.resource || {}).id || ''),
          application: task.application,
          dedupKey: 'authzen-access-revoked:' + task.id + ':' +
                    String(approval.revokedAt || '')
        });
    } catch (e) {
      // The revocation stands. The code is the mail's failure, logged.
      log.debug("Caught in AccessRequests.mailRequester(): " +
                ((e && e.message) || e));
      log.warn(errorCodes.tag('STS-AUTHZEN-0138') + 'authzen: the ' +
               'requester of ' + task.id + ' could not be mailed: ' +
               ((e && e.message) || e));
    }
    log.debug("Leaving AccessRequests.mailRequester().");
  }

  // -------------------------------------------------------------------------
  // RE-EVALUATION (the profile's section on verifying the approval).
  // -------------------------------------------------------------------------
  /**
   * Verifies a presented `context.approval` against the store: the id
   * names an approved task of this realm, presented by the caller it was
   * issued to, for the same application, not revoked, inside its
   * `approved_until`, and the tuple an exact match. A presented `state`
   * is verified first and must name that same approval and tuple; a bad
   * signature is not an approval even when the row would be. The
   * timestamps beside the id are never believed, and a state with no row
   * is not an approval: revocation stays a write.
   *
   * @param approval - `context.approval` as sent
   * @param body - the evaluation request
   * @param callerName - the trusted caller
   * @param application - the trusted application
   * @returns the verdict, with the reason the profile names when it fails
   */
  verify(approval: Json, body: Json, callerName: string,
         application: string): Verdict {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AccessRequests.verify().");
    const id = isObject(approval) && typeof approval.id === 'string'
      ? approval.id.slice(0, MAX_ID) : '';
    const given: Json = isObject(body) ? body : {};
    const stateToken = isObject(approval) && typeof approval.state === 'string'
      ? approval.state : '';
    const stateClaims = stateToken ? self.verifyApprovalState(stateToken)
                                   : null;
    // A STATE THAT VERIFIES BUT NAMES ANOTHER TUPLE IS NOT A FORGERY
    // (#1204): a PEP echoing a real approval for another resource is
    // out_of_scope, next_action request — what it would be answered had it
    // sent the id alone. The tuple is held below, against the row.
    if (stateToken && (!stateClaims ||
                       String(stateClaims.id || '') !== id)) {
      log.debug("Leaving AccessRequests.verify(). The state does not " +
                "verify.");
      return { ok: false, reason: 'approval_unverifiable' };
    }
    const held = self.recalled('approval', id);
    const task = held ? self.task(String(held.task)) : null;
    // AN APPROVAL COUNTS ONLY ON AN APPROVED TASK (#1590): a copy that a
    // denial or a cancellation overtook can still carry the approval.
    if (!task || task.status !== 'approved' || !task.approval ||
        task.approval.id !== id || task.requester !== callerName) {
      log.debug("Leaving AccessRequests.verify(). Unverifiable.");
      return { ok: false, reason: 'approval_unverifiable' };
    }
    if (stateClaims) {
      const audiences = [].concat(stateClaims.aud || []);
      if (stateClaims.iss !== task.base || audiences.indexOf(task.base) < 0) {
        log.debug("Leaving AccessRequests.verify(). The state is not " +
                  "this realm's.");
        return { ok: false, reason: 'approval_unverifiable' };
      }
    }
    if (task.approval.revokedAt ||
        Number(task.approval.approvedUntil) <= self.nowS()) {
      log.debug("Leaving AccessRequests.verify(). Expired or revoked.");
      return { ok: false, reason: 'approval_expired', task: task };
    }
    const same = task.application === application &&
      AccessRequests.sameTuple(task, given, task.contextMembers || []);
    if (!same) {
      log.debug("Leaving AccessRequests.verify(). Out of scope.");
      return { ok: false, reason: 'out_of_scope', task: task };
    }
    log.debug("Leaving AccessRequests.verify(). Verified.");
    return { ok: true, reason: '', task: task };
  }

  /**
   * The trusted facts a verified approval adds to the XACML request.
   *
   * @param verdict - what `verify()` answered
   * @returns `{ approvalId, approvedUntil, approver }`, or null
   */
  static factsOf(verdict: Verdict | null): Json {
    log.debug("Entering AccessRequests.factsOf().");
    if (!verdict || !verdict.ok || !verdict.task) {
      log.debug("Leaving AccessRequests.factsOf(). None.");
      return null;
    }
    const approval = verdict.task.approval;
    log.debug("Leaving AccessRequests.factsOf().");
    // The entitlement the approved request chose (#1204), a fourth
    // trusted fact; '' (and so absent) when it chose none.
    return { approvalId: approval.id,
             approvedUntil: instant(Number(approval.approvedUntil) * 1000),
             approver: String(approval.approver || ''),
             approvedEntitlement: String(verdict.task.entitlement || ''),
             // Its item of the dependent catalog (#2022), a fifth.
             approvedEntitlementScope:
               String(verdict.task.entitlementScope || '') };
  }

  /**
   * The Decision Context members of a re-evaluation that presented an
   * approval (the profile's re-evaluation denials): on a permit, the
   * approval's id and expiry; on a denial, `reason` and `next_action` —
   * `request` only where a fresh requestable denial goes with it.
   *
   * @param verdict - what `verify()` answered
   * @param decision - the decision
   * @param fresh - the fresh requestable denial's members, or null
   * @returns the members
   */
  static reevaluation(verdict: Verdict, decision: boolean,
                      fresh: Json | null): Json {
    log.debug("Entering AccessRequests.reevaluation().");
    if (decision && verdict.ok) {
      log.debug("Leaving AccessRequests.reevaluation(). Permitted.");
      return { approval: { id: verdict.task.approval.id,
                           approved_until: instant(Number(
                             verdict.task.approval.approvedUntil) * 1000) } };
    }
    const reason = verdict.ok ? 'policy_denied' : verdict.reason;
    const again = !!fresh && (reason === 'approval_expired' ||
                              reason === 'out_of_scope');
    log.debug("Leaving AccessRequests.reevaluation(). " + reason);
    return { reason: reason, next_action: again ? 'request' : 'none' };
  }

  // -------------------------------------------------------------------------
  // THE METADATA
  // -------------------------------------------------------------------------
  /**
   * The members the PDP metadata gains while the profile is on: the
   * endpoint, the capability, and `jwks_uri` (the profile: a PDP issuing a
   * signed `binding_token` publishes one).
   *
   * @param req - the request
   * @returns the members, or null while off
   */
  metadata(req: Req): Json | null {
    const self = this;
    const { log, helpers } = this.deps;
    log.debug("Entering AccessRequests.metadata().");
    if (!self.enabled()) {
      log.debug("Leaving AccessRequests.metadata(). Off.");
      return null;
    }
    log.debug("Leaving AccessRequests.metadata().");
    return { access_request_endpoint: self.baseOf(req) + REQUESTS_PATH,
             jwks_uri: String(helpers.baseUrlOf(req) || '') + '/oauth2/jwks',
             capability: CAPABILITY };
  }

  // -------------------------------------------------------------------------
  // THE JOB (rcbj's rule on periodic work): expiry, and the retention.
  // -------------------------------------------------------------------------
  /**
   * One run in the ambient realm: every pending task past its deadline
   * moved to `expired` (its callback sent), every finished one past its
   * retention removed with its index rows, every denial record past its
   * `keepUntil` removed, and every callback delivery that is due sent
   * again.
   *
   * @param ctx - the scheduler's run context
   * @returns `{ summary }`
   */
  sweep(ctx?: Json): Json {
    const self = this;
    const { log, tasks, index, denials, errorCodes } = this.deps;
    log.debug("Entering AccessRequests.sweep().");
    const now = self.nowS();
    let expired = 0;
    let removed = 0;
    let retried = 0;
    let dropped = 0;
    let failed = 0;
    let held = 0;
    const pendingIds: string[] = [];
    try {
      const rows: Json[] = [];
      tasks.forEach(function (row: Json) {
        rows.push(row);
      });
      for (let i = 0; i < rows.length; i += 1) {
        if (ctx && typeof ctx.stillOwner === 'function' && !ctx.stillOwner()) {
          break;
        }
        const row = rows[i];
        if (!row || !row.id) {
          continue;
        }
        // THE SUBJECT INDEX'S BACKFILL (2026-11-16): a task written before
        // it existed is noted here; a noted one costs a get. The approver
        // and pending indexes are repaired the same way (#1203).
        self.noteSubject(row);
        self.noteApprover(row);
        if (row.status === 'pending') {
          pendingIds.push(String(row.id));
        }
        // A SHARED SIGNALS EVENT NOT YET SENT (#2022): its first try could
        // not be claimed, or the process stopped before it. Tried while
        // the request finished recently; the claim keeps it to one send.
        if (row.status !== 'pending' && self.signalsOn() &&
            !(row.signalled || {})[String(row.status)] &&
            now - Number(row.finishedAt || 0) < SIGNAL_WINDOW_S) {
          self.signal(row);
        }
        if (row.status === 'pending' && Number(row.expiresAt) <= now) {
          if (self.finish(row, 'expired', {
                actor: 'the access request service',
                why: 'it reached its expires_at' })) {
            expired += 1;
          }
        } else if (row.status === 'pending') {
          // A STEP THAT CANNOT COMPLETE (#1202): the advice named
          // approvers, and they resolve, certainly, to nobody.
          const walk = self.approverWalk(row);
          if (walk.certain && !walk.names.length &&
              self.finish(row, 'failed', {
                actor: 'the access request service',
                code: 'STS-AUTHZEN-0143',
                why: 'the approvers its advice names resolve to nobody ' +
                     'who may decide it' })) {
            failed += 1;
          }
        } else if (Number(row.keepUntil) <= now &&
                   ((self.deliveryOutstanding(row) &&
                     now < Number(row.keepUntil) + self.horizonS(row)) ||
                    self.bundleHeld(row, now))) {
          // KEPT WHILE ITS CALLBACK IS STILL BEING TRIED (#1202), never
          // past the bound's last attempt — or, for the first item of a
          // bulk request, while its BUNDLE's callback is still owed
          // (#2022): the bundle pending, or its delivery still tried.
          held += 1;
          if (self.callbackDue(row, now)) {
            self.notify(row);
            retried += 1;
          }
          if (row.bundleCallback && self.callbackDue(row, now, true)) {
            self.notify(row, true);
            retried += 1;
          }
        } else if (Number(row.keepUntil) <= now) {
          if (self.deliveryOutstanding(row)) {
            // The horizon passed with the delivery still open: the final
            // row is written before the task goes.
            const bound = Number((row.callbackDelivery || {}).bound) ||
              Number((row.callback || {}).attempts) || 1;
            self.giveUp(row, String(row.status), bound,
                        'was not delivered before the task was removed');
          }
          const owed = self.bundleOutstanding(row);
          if (owed.open && owed.event !== 'pending') {
            const bound = Number(((row.bundleDeliveries || {})[owed.event] ||
                                  {}).bound) ||
              Number((row.bundleCallback || {}).attempts) || 1;
            self.giveUp(row, owed.event, bound, 'was not delivered before ' +
                        'the item carrying it was removed', true);
          }
          tasks.delete(row.id);
          self.unnoteSubject(row);
          self.unnoteUnder(PENDING_KEY, String(row.id));
          if (row.approval) {
            index.delete('approval:' +
                         stsCrypto.credentialDigest(row.approval.id));
            if (row.approval.approver) {
              self.unnoteUnder(AccessRequests.approverKey(
                String(row.approval.approver)), String(row.id));
            }
          }
          if (row.idempotency) {
            index.delete(row.idempotency.key);
          }
          removed += 1;
        } else {
          if (self.callbackDue(row, now)) {
            self.notify(row);
            retried += 1;
          }
          // A bulk request's callback (#2022), on the row of its first
          // item: due once its bundle finished, which may have been on
          // another node, or between two items that finished at once.
          if (row.bundleCallback && self.callbackDue(row, now, true)) {
            self.notify(row, true);
            retried += 1;
          }
        }
      }
      // THE PENDING LIST, repaired: every task still pending, whether this
      // walk found it or a submission since listed it.
      const listed = self.idsUnder(PENDING_KEY).filter(function (id: string) {
        const one = tasks.get(id);
        return !!one && one.status === 'pending';
      });
      const repaired = rows.filter(function (one: Json) {
        return one && one.status === 'pending' &&
               pendingIds.indexOf(String(one.id)) >= 0;
      }).map(function (one: Json) {
        return String(one.id);
      });
      listed.forEach(function (id: string) {
        if (repaired.indexOf(id) < 0) {
          repaired.push(id);
        }
      });
      if (repaired.length) {
        index.set(PENDING_KEY, { tasks: repaired,
                                 until: now + RETENTION_S * 30 });
      } else if (index.get(PENDING_KEY)) {
        index.delete(PENDING_KEY);
      }
      const stale: string[] = [];
      index.forEach(function (row: Json, key: string) {
        if (!row || Number(row.until) <= now) {
          stale.push(key);
        }
      });
      stale.forEach(function (key: string) {
        index.delete(key);
      });
      const gone: string[] = [];
      denials.forEach(function (row: Json, key: string) {
        if (!row || Number(row.keepUntil) <= now) {
          gone.push(key);
        }
      });
      gone.forEach(function (key: string) {
        denials.delete(key);
        dropped += 1;
      });
    } catch (e) {
      log.error(errorCodes.tag('STS-AUTHZEN-0092') + 'authzen: the access ' +
                'request sweep failed: ' + ((e && e.message) || e));
      throw e;
    }
    const parts: string[] = [];
    if (expired || removed) {
      parts.push(expired + ' access request(s) expired, ' + removed +
                 ' removed.');
    }
    if (failed) {
      parts.push(failed + ' access request(s) failed.');
    }
    if (retried) {
      parts.push(retried + ' callback(s) retried.');
    }
    if (held) {
      parts.push(held + ' finished access request(s) kept for a callback ' +
                 'still being tried.');
    }
    if (dropped) {
      parts.push(dropped + ' denial record(s) removed.');
    }
    const summary = parts.join(' ');
    log.debug("Leaving AccessRequests.sweep(). " + (summary || 'Nothing.'));
    return { summary: summary };
  }

  /**
   * Registers the job with the scheduler, once per process.
   *
   * @returns true when registered, false when it already was
   */
  registerJobs(): boolean {
    const self = this;
    const { log, config } = this.deps;
    log.debug("Entering AccessRequests.registerJobs().");
    const s = self.deps.loadScheduler();
    if (s.job(JOB)) {
      log.debug("Leaving AccessRequests.registerJobs(). Already there.");
      return false;
    }
    s.register({
      id: JOB,
      title: 'AuthZEN access request expiry',
      describe: 'Moves every pending AuthZEN access request (#1180) past ' +
                'its expires_at to expired — writing its audit row and ' +
                'sending its callback — removes a finished one a day ' +
                'after it finished, or once its approval ran out if that ' +
                'is later, removes a requestable denial a day after its ' +
                'window, and retries a callback delivery that failed ' +
                'with a network error or an HTTP 5xx, up to the attempt ' +
                'bound, each wait twice the last (#1202). A finished one ' +
                'is kept while its callback is still being tried, and a ' +
                'pending one whose approvers resolve to nobody is moved to ' +
                'failed. A read applies the deadline itself, so this is ' +
                'the record and the clean-up, never what decides.',
      owner: 'authzen/authzen_access_request.ts',
      kind: 'cluster', scope: 'realm',
      everyMs: function (): number {
        return JOB_EVERY_MS;
      },
      off: function (): string {
        return config.value('authzen.accessRequests') === false
          ? 'authzen.accessRequests is off in this realm.' : '';
      },
      manual: true,
      timeoutS: 300,
      run: function (ctx: Json): Promise<Json> {
        return Promise.resolve().then(function () {
          return self.sweep(ctx);
        });
      }
    });
    log.debug("Leaving AccessRequests.registerJobs().");
    return true;
  }

  /**
   * Forgets every task of the ambient realm. For a test.
   */
  resetForTests(): void {
    const { log, tasks, index, denials } = this.deps;
    log.debug("Entering AccessRequests.resetForTests().");
    const keys: string[] = [];
    tasks.forEach(function (value: Json, key: string) {
      keys.push(key);
    });
    keys.forEach(function (key: string) {
      tasks.delete(key);
    });
    const indexKeys: string[] = [];
    index.forEach(function (value: Json, key: string) {
      indexKeys.push(key);
    });
    indexKeys.forEach(function (key: string) {
      index.delete(key);
    });
    const denialKeys: string[] = [];
    denials.forEach(function (value: Json, key: string) {
      denialKeys.push(key);
    });
    denialKeys.forEach(function (key: string) {
      denials.delete(key);
    });
    flights.clear();
    log.debug("Leaving AccessRequests.resetForTests().");
  }

  // Whether a row past its keepUntil is kept for the bundle callback it
  // carries (#2022).
  private bundleHeld(row: Json, now: number): boolean {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.bundleHeld().");
    const owed = row && row.bundleCallback ? this.bundleOutstanding(row)
                                           : { open: false, event: '' };
    const out = owed.open && this.bundleHoldOpen(row, owed.event, now);
    log.debug("Leaving AccessRequests.bundleHeld(). " + out);
    return out;
  }

  // A finished task whose callback event includes this status, and whose
  // delivery is not already done, in flight, or waiting for its backoff.
  // A task that finished before the delivery record existed is due too:
  // the process can stop between finish()'s save and notify().
  private callbackDue(row: Json, now: number, bundle?: boolean): boolean {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.callbackDue().");
    const callback = row && (bundle ? row.bundleCallback : row.callback);
    // A bulk request's event is its aggregate (#2022).
    const event = !callback ? '' : bundle ? this.bundleEvent(row)
                                          : String(row.status);
    let due = false;
    if (row && event && event !== 'pending' && callback &&
        Array.isArray(callback.events) &&
        callback.events.indexOf(event) >= 0) {
      const delivery = bundle ? (row.bundleDeliveries || {})[event]
                              : row.callbackDelivery;
      const done = delivery && (delivery.state === 'delivered' ||
                                delivery.state === 'failed');
      const inflight = delivery && Number(delivery.inflightUntil) > now;
      const waiting = delivery && delivery.attempts &&
                      delivery.attempts.length > 0 &&
                      Number(delivery.nextAt) > now;
      due = !done && !inflight && !waiting &&
            !flights.has(this.flightKey(row, bundle));
    }
    log.debug("Leaving AccessRequests.callbackDue(). " + due);
    return due;
  }
}

// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2); the job is
// registered when it is installed, as `post_login_activities.ts`'s is.
const slot = new InstanceSlot<AccessRequests>(
  'authzen/authzen_access_request',
  () => new AccessRequests(AccessRequests.defaultDeps()),
  function (instance: AccessRequests): void {
    instance.registerJobs();
  },
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * The AuthZEN Access Request and Approval Profile (#1180).
 * @namespace
 */
export = {
  AccessRequests: AccessRequests,
  installInstance: (instance: AccessRequests): void =>
    slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  ADVICE_ID: ADVICE_ID,
  ADVICE_PREFIX: ADVICE_PREFIX,
  CAPABILITY: CAPABILITY,
  REQUESTS_PATH: REQUESTS_PATH,
  SCHEMA_PATH: SCHEMA_PATH,
  submissionSchema: AccessRequests.submissionSchema,
  GATE_RESOURCE: GATE_RESOURCE,
  GATE_ACTION: GATE_ACTION,
  STATES: STATES,
  EVENTS: EVENTS,
  JOB: JOB,
  MAX_CALLBACKS: MAX_CALLBACKS,
  canonical: AccessRequests.canonical,
  bound: AccessRequests.bound,
  relevant: AccessRequests.relevant,
  bindingHash: AccessRequests.bindingHash,
  termsOf: AccessRequests.termsOf,
  factsOf: AccessRequests.factsOf,
  reevaluation: AccessRequests.reevaluation,
  enabled: slot.forward('enabled'),
  baseOf: slot.forward('baseOf'),
  requestableDenial: slot.forward('requestableDenial'),
  signDeferredDenials: slot.forward('signDeferredDenials'),
  submit: slot.forward('submit'),
  status: slot.forward('status'),
  cancel: slot.forward('cancel'),
  problem: slot.forward('problem'),
  task: slot.forward('task'),
  handleOf: slot.forward('handleOf'),
  formOn: slot.forward('formOn'),
  formView: slot.forward('formView'),
  submitByForm: slot.forward('submitByForm'),
  FORM_PATH: FORM_PATH,
  actorOn: slot.forward('actorOn'),
  bulkOn: slot.forward('bulkOn'),
  bundleOf: slot.forward('bundleOf'),
  actorOf: slot.forward('actorOf'),
  // #2022: routing by an actor, a bulk request's callback, and the catalog
  // items' well-known members.
  actorRoutingOn: slot.forward('actorRoutingOn'),
  actorOwnersOf: slot.forward('actorOwnersOf'),
  bulkCallbacksOn: slot.forward('bulkCallbacksOn'),
  bundleEvent: slot.forward('bundleEvent'),
  aggregateOf: AccessRequests.aggregateOf,
  mergeTasks: AccessRequests.mergeTasks,
  catalogItemFieldsOn: slot.forward('catalogItemFieldsOn'),
  catalogScopesOn: slot.forward('catalogScopesOn'),
  actorAssertionsOn: slot.forward('actorAssertionsOn'),
  standingCallbacksOn: slot.forward('standingCallbacksOn'),
  standingCallbackOf: slot.forward('standingCallbackOf'),
  signalsOn: slot.forward('signalsOn'),
  signal: slot.forward('signal'),
  actorAssertionOf: slot.forward('actorAssertionOf'),
  grantedValues: slot.forward('grantedValues'),
  CATALOGS_PATH: CATALOGS_PATH,
  catalogsOn: slot.forward('catalogsOn'),
  catalogsDocument: slot.forward('catalogsDocument'),
  catalogItems: slot.forward('catalogItems'),
  verify: slot.forward('verify'),
  decide: slot.forward('decide'),
  cancelByAdministrator: slot.forward('cancelByAdministrator'),
  // Through the task's one decision claim (#1590).
  decideOnce: slot.forward('decideOnce'),
  cancelByAdministratorOnce: slot.forward('cancelByAdministratorOnce'),
  viewOf: slot.forward('viewOf'),
  list: slot.forward('list'),
  awaiting: slot.forward('awaiting'),
  grantedBy: slot.forward('grantedBy'),
  eligible: slot.forward('eligible'),
  approversOf: slot.forward('approversOf'),
  metadata: slot.forward('metadata'),
  notify: slot.forward('notify'),
  sweep: slot.forward('sweep'),
  forgetSubject: slot.forward('forgetSubject'),
  registerJobs: slot.forward('registerJobs'),
  resetForTests: slot.forward('resetForTests')
};
