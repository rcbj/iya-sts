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
//      approvers are mailed through the mail channel.
//   4. **CALLBACK IS IN THE FIRST BUILD**, to a URL registered for the
//      requester only (`appAuthzenCallbackUri` on an application,
//      `stsAuthzenCallbackUri` on a person's or service account's entry,
//      written by an administrator) and never one taken from the request
//      alone, under the outbound policy every other delivery takes
//      (`federation_http.deliverJson()`): https verified, no redirect, the
//      internal-address refusal, the kill switch. `federation/CLAUDE.md`
//      carries its row among the URLs this service dials.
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
// id are never believed.
//
// THE BINDING. A requestable denial carries a `binding_token`: a JWS this
// realm signs (`oauth2.ts`'s `signPublishedDocument()`, the one signer of a
// published document) over the denied tuple — subject, resource and action
// whole (less `subject.properties.act`, the profile's exclusion), the
// context members the advice named, the caller, the application and the
// advice's approval terms — audienced to this realm's access request
// endpoint and expiring with the denial. So a submission needs no state from
// the denial: it is verified offline, which is the by-value form the profile
// requires of an independent service and allows a same-service one, and
// nothing is written per denial. The approval is the other way round: the
// task is a store row and the PDP looks `approval.id` up in it (the
// profile's by-reference form), so revoking one is a write, not a wait.
//
// THE TASK is a row of the per-realm store `authzen.accessRequests`:
// `pending`, then exactly once one of `approved`, `denied`, `expired`,
// `cancelled`, `failed` — every transition one audit row. Expiry is the
// scheduler job `authzen.access-requests` (rcbj's rule on periodic work):
// a pending task past its `expires_at` is moved to `expired` (and its
// callback sent), and a finished one is removed a day after it finished, or
// after its approval ran out if that is later. A read checks the deadline
// itself, so an expired task never answers pending whenever the job last
// ran.
//
// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50): `AccessRequests` takes what it uses through
// its constructor; the stores are declared at module scope, because a store
// becomes per realm at its declaration (`tests/realm_isolation.js`). A
// LIBRARY: it registers no route — `authzen.ts` carries the three — and its
// job is registered when the composition root installs the instance.
// ===========================================================================

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import realms = require('../common/realms');
import stsCrypto = require('../common/crypto');
// The lexical spaces of an advice's values (`termsOf()`). A leaf the
// mapping already loads.
import datatypes = require('../xacml/xacml_datatypes');
import authzenModel = require('./authzen_model');

const { log } = helpers;

type Json = any;
type Req = import('express').Request;
type Res = import('express').Response;

// THE ADVICE that marks a denial requestable, and its assignments' prefix.
const ADVICE_ID = 'urn:sts:xacml:advice:access-request';
const ADVICE_PREFIX = ADVICE_ID + ':';

// The capability the metadata names while this is on.
const CAPABILITY = 'urn:openid:authzen:capability:access-request';

// The request endpoint, under the realm's prefix.
const REQUESTS_PATH = '/access/v1/access-requests';

// The access-control question (`common/access_gate.ts`).
const GATE_RESOURCE = 'authzen-access-request';
const GATE_ACTION = 'approve-access-request';

// The lifecycle, the first status the only one that is not terminal, and
// the CALLBACK companion's event names, which are the terminal statuses:
// the model's Task Handle (`models/authzen/authzen_members.tsp`, #1579).
const STATES = Object.freeze(authzenModel.valuesOf('task-handle', 'status'));
const EVENTS = Object.freeze(STATES.slice(1));

// The context members that are the profile's machinery, never part of the
// authorization-relevant context and never bound.
const MACHINERY = Object.freeze(['access_request', 'evaluation_id',
  'evaluated_at', 'reason', 'approval', 'application',
  'supported_obligations']);

// How long a finished task is kept for the PEP to read it (the profile's
// SHOULD: at least 24 hours after it reached a terminal status).
const RETENTION_S = 86400;

// How long past the task's last possible moment its one decision claim
// outlives it (#1590), seconds.
const DECISION_CLAIM_SLACK_S = 3600;

// The scope of a task's one decision claim (#1590).
const DECISION_CLAIM_SCOPE = 'authzen.access-request';

// The clock skew a submission's freshness tolerates (the profile's typical
// 30 seconds).
const SKEW_S = 30;

// The most of anything one row carries, and the most approvers one task
// mails.
const MAX_ID = 128;
const MAX_TEXT = 1024;
const MAX_LIST = 32;
const MAX_MAILED = 50;
const MAX_CALLBACKS = 8;

// The scheduler job.
const JOB = 'authzen.access-requests';
const JOB_EVERY_MS = 60000;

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

// The parts of a `realms.map()` store this module uses.
interface Store {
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
  loadClaims(): any;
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
   *   helpers, the two stores, a clock, and lazy loaders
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
      // The cluster's one-decision claims (#1590).
      loadClaims: lazy('loadClaims', '../cluster/cluster_claims')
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
        if (name === 'approver-role') {
          add(out.roles);
        } else if (name === 'approver-group') {
          add(out.groups);
        } else if (name === 'approver-owners') {
          out.owners = out.owners || text === 'true';
        } else if (name === 'max-approval-seconds') {
          const n = Math.floor(Number(text));
          if (n > 0 && (!out.maxSeconds || n < out.maxSeconds)) {
            out.maxSeconds = n;
          }
        } else if (name === 'emergency') {
          out.emergency = out.emergency || text === 'true';
        } else if (name === 'context-member') {
          add(out.contextMembers);
        } else if (name === 'template') {
          out.template = out.template || text.slice(0, 128);
        } else if (name === 'reason') {
          out.reason = out.reason || text.slice(0, 128);
        }
      });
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
   * `binding_token` this realm signed over the denied tuple. Null when the
   * profile is off, the answer carries no access-request advice, or the
   * token could not be signed — in each case the denial stays an ordinary
   * `false` (the profile: no `access_request` without verifiable binding
   * material).
   *
   * @param req - the request, for the base
   * @param body - the evaluation request as the caller sent it
   * @param terms - the advice's terms
   * @param caller - the trusted caller's name
   * @param application - the trusted application
   * @returns the context members, or null
   */
  requestableDenial(req: Req, body: Json, terms: Terms | null,
                    caller: string, application: string): Json | null {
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
    const claims: Json = {
      aud: base + REQUESTS_PATH,
      sub: String((given.subject || {}).id || ''),
      jti: helpers.randomId(18),
      typ: 'authzen-access-request-denial',
      denial_expires_at: expiresAt,
      evaluation_id: evaluationId,
      subject: AccessRequests.bound('subject', given.subject),
      resource: AccessRequests.bound('resource', given.resource),
      action: AccessRequests.bound('action', given.action),
      context: AccessRequests.relevant(given.context, terms.contextMembers),
      binding_context_members: terms.contextMembers.slice(0),
      caller: caller,
      application: application,
      terms: terms
    };
    let token = '';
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
    const accessRequest: Json = { expires_at: expiresAt,
                                  endpoint: base + REQUESTS_PATH,
                                  binding_token: token };
    if (terms.template) {
      accessRequest.template = terms.template;
    }
    log.debug("Leaving AccessRequests.requestableDenial().");
    return { evaluation_id: evaluationId, evaluated_at: instant(now * 1000),
             reason: terms.reason || 'approval_required',
             access_request: accessRequest };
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
    const body: Json = {
      type: named ? named.uri : 'about:blank',
      title: named ? named.title : (status >= 500 ? 'Server error'
                                                  : 'Bad request'),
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
    log.debug("Leaving AccessRequests.save().");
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

  // Notes a task under its subject.
  private noteSubject(task: Json): void {
    const { log, index } = this.deps;
    log.debug("Entering AccessRequests.noteSubject().");
    const subject = AccessRequests.subjectOf(task);
    if (!subject || !task.id) {
      log.debug("Leaving AccessRequests.noteSubject(). No subject.");
      return;
    }
    const key = AccessRequests.subjectKey(subject);
    const row = index.get(key);
    const ids: string[] = row && Array.isArray(row.tasks)
      ? row.tasks.slice(0) : [];
    const was = row ? Number(row.until) || 0 : 0;
    const until = Math.max(was, Number(task.keepUntil) || 0);
    if (row && ids.indexOf(task.id) >= 0 && was >= until) {
      log.debug("Leaving AccessRequests.noteSubject(). Already noted.");
      return;
    }
    if (ids.indexOf(task.id) < 0) {
      ids.push(task.id);
    }
    index.set(key, { tasks: ids, until: until });
    log.debug("Leaving AccessRequests.noteSubject().");
  }

  // Takes a removed task out of its subject's row.
  private unnoteSubject(task: Json): void {
    const { log, index } = this.deps;
    log.debug("Entering AccessRequests.unnoteSubject().");
    const subject = AccessRequests.subjectOf(task);
    const key = subject ? AccessRequests.subjectKey(subject) : '';
    const row = key ? index.get(key) : null;
    if (!row || !Array.isArray(row.tasks)) {
      log.debug("Leaving AccessRequests.unnoteSubject(). Not noted.");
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
   * @returns the handle
   */
  handleOf(task: Json): Json {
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
    log.debug("Leaving AccessRequests.handleOf().");
    return out;
  }

  /**
   * The response body for a task: the handle, and the `reevaluate` result
   * once it is approved (the profile: REQUIRED then).
   *
   * @param task - the row
   * @returns `{ task, result? }`
   */
  bodyOf(task: Json): Json {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AccessRequests.bodyOf().");
    const out: Json = { task: self.handleOf(task) };
    if (task.status === 'approved' && task.approval) {
      out.result = { mode: 'reevaluate',
                     approval: { id: task.approval.id,
                                 approved_at: instant(
                                   task.approval.approvedAt * 1000),
                                 approved_until: instant(
                                   task.approval.approvedUntil * 1000) } };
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
    self.save(task);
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
    self.notify(task);
    log.debug("Leaving AccessRequests.finish().");
    return true;
  }

  // -------------------------------------------------------------------------
  // THE SUBMISSION (the profile's section on it).
  // -------------------------------------------------------------------------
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
    const { log, helpers } = this.deps;
    log.debug("Entering AccessRequests.submit().");
    // THE SHAPE IS THE MODEL'S (#1579): `AccessRequestSubmission` — the
    // members it takes, BULK's refused, the denied tuple's three objects.
    // `denial`, `requested_access` and `callback` are read at their own
    // places below, between the checks that need state.
    const shape = authzenModel.read('access-request', body);
    if (shape) {
      self.problem(res, 400, '', shape.code, shape.message);
      log.debug("Leaving AccessRequests.submit(). " + shape.code);
      return;
    }
    const given: Json = body;
    const denial = given.denial;
    const unbound = authzenModel.field('access-request', 'denial', denial);
    if (unbound) {
      self.problem(res, 400, 'not_requestable', unbound.code,
                   unbound.message);
      log.debug("Leaving AccessRequests.submit(). No denial.");
      return;
    }
    if (!denial.binding_token) {
      // THE BY-REFERENCE FORM IS NOT KEPT HERE: this service records
      // nothing per denial (the header), so an evaluation_id alone names
      // nothing it can resolve.
      self.problem(res, 400, 'invalid_denial_binding', 'STS-AUTHZEN-0073',
                   'denial.binding_token is required here: this PDP binds ' +
                   'a denial by value and keeps no record of evaluations ' +
                   'to resolve an evaluation_id against.');
      log.debug("Leaving AccessRequests.submit(). No token.");
      return;
    }
    const base = self.baseOf(req);
    const bound = self.verifyBinding(String(denial.binding_token), base);
    if (!bound) {
      self.problem(res, 400, 'invalid_denial_binding', 'STS-AUTHZEN-0073',
                   'denial.binding_token is not one this realm issued for ' +
                   'this endpoint.');
      log.debug("Leaving AccessRequests.submit(). Did not verify.");
      return;
    }
    const now = self.nowS();
    const echoed = Date.parse(String(denial.expires_at || ''));
    if (String(denial.expires_at || '') !== String(bound.denial_expires_at)) {
      self.problem(res, 400, 'invalid_denial_binding', 'STS-AUTHZEN-0074',
                   'denial.expires_at is not the value the denial carried; ' +
                   'echo it unchanged.');
      log.debug("Leaving AccessRequests.submit(). expires_at differs.");
      return;
    }
    const deadline = Math.min(Number(bound.exp) || 0,
                              Math.floor(echoed / 1000) || 0);
    if (!(deadline > 0) || now > deadline + SKEW_S) {
      self.problem(res, 410, 'expired_denial', 'STS-AUTHZEN-0075',
                   'The requestable denial expired at ' +
                   String(denial.expires_at) + '; evaluate again for a ' +
                   'fresh one.');
      log.debug("Leaving AccessRequests.submit(). Expired.");
      return;
    }
    const mismatch = self.bindingMismatch(bound, given, caller.name);
    if (mismatch) {
      self.problem(res, 400, 'invalid_denial_binding', 'STS-AUTHZEN-0074',
                   'The request does not match the denial it names: ' +
                   mismatch + '.');
      log.debug("Leaving AccessRequests.submit(). " + mismatch);
      return;
    }
    // THE APPLICATION IS STILL THE CALLER'S: a scope taken away between
    // the denial and the submission ends the request here.
    const scoped = scope(caller, String(bound.application || ''));
    if (!scoped.application) {
      self.problem(res, 403, '', 'STS-AUTHZEN-0077', 'This caller may no ' +
                   'longer ask about the application "' +
                   String(bound.application).slice(0, 120) + '".');
      log.debug("Leaving AccessRequests.submit(). Out of scope.");
      return;
    }
    // IDEMPOTENCY, scoped to the authenticated caller (the profile's
    // SHOULD), compared over the canonical body.
    const key = String(req.headers['idempotency-key'] || '').slice(0, 256);
    const fingerprint = stsCrypto.digest('sha256',
      AccessRequests.canonical(given), 'base64url');
    const again = (key ? self.recalled('idem', caller.name + '\n' + key)
                       : null) ||
                  self.recalled('jti', String(bound.jti || ''));
    if (again) {
      const earlier = self.task(String(again.task));
      if (earlier && again.fingerprint === fingerprint &&
          earlier.requester === caller.name) {
        res.status(earlier.status === 'pending' ? 202 : 201)
           .type('application/json').set('Cache-Control', 'no-store')
           .set('Location', self.handleOf(earlier).status_endpoint)
           .send(JSON.stringify(self.bodyOf(earlier), null, 2));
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
      self.problem(res, 400, '', 'STS-AUTHZEN-0079', callback.problem);
      log.debug("Leaving AccessRequests.submit(). A callback refused.");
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
    const task: Json = {
      id: 'arq_' + helpers.randomId(24),
      status: 'pending',
      realm: String(self.deps.realms.currentId() || ''),
      base: base,
      requester: caller.name,
      requesterKind: caller.kind,
      client: isObject(given.client)
        ? { id: String(given.client.id || '').slice(0, MAX_ID),
            name: String(given.client.name || '').slice(0, MAX_TEXT) }
        : null,
      application: scoped.application,
      evaluationId: String(bound.evaluation_id || ''),
      subject: bound.subject,
      // Whose entries the two are, where they are people of this realm.
      // See `sameNames()`.
      subjectEntry: entries.subject,
      requesterEntry: entries.requester,
      resource: bound.resource,
      action: bound.action,
      context: bound.context || {},
      contextMembers: bound.binding_context_members || [],
      terms: bound.terms || {},
      requestedUntil: asked.until,
      emergency: asked.emergency,
      justification: asked.justification,
      callback: callback.value,
      createdAt: now,
      expiresAt: now + self.seconds('authzen.accessRequestLifetimeS'),
      keepUntil: now + self.seconds('authzen.accessRequestLifetimeS') +
                 RETENTION_S,
      approval: null,
      decidedBy: '',
      idempotency: null
    };
    const indexRow = { fingerprint: fingerprint };
    if (key) {
      const indexKey = 'idem:' + stsCrypto.credentialDigest(caller.name +
                                                            '\n' + key);
      task.idempotency = { key: indexKey, row: Object.assign(
        { task: task.id }, indexRow) };
    }
    self.save(task);
    if (key) {
      self.remember('idem', caller.name + '\n' + key, task.id, indexRow,
                    task.keepUntil);
    }
    self.remember('jti', String(bound.jti || ''), task.id, indexRow,
                  Number(bound.exp) + SKEW_S);
    self.deps.audit.audit({
      action: 'authzen.access-request.submitted',
      actor: caller.name,
      protocol: 'AuthZEN',
      detail: 'The access request ' + task.id + ' was submitted for a ' +
        String(task.subject.type || '') + ' to ' +
        String(task.action.name || '') + ' a ' +
        String(task.resource.type || '') + ', application "' +
        task.application + '"' + (task.emergency ? ', as an emergency' : '') +
        (key ? ', with an Idempotency-Key' : '') + '.'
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
    res.status(task.status === 'pending' ? 202 : 201)
       .type('application/json').set('Cache-Control', 'no-store')
       .set('Location', self.handleOf(task).status_endpoint)
       .send(JSON.stringify(self.bodyOf(task), null, 2));
    log.debug("Leaving AccessRequests.submit(). " + task.id + " " +
              task.status);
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

  // A BINDING TOKEN OF AN APPLICATION WHOSE TOKENS ENDED (#3426): its
  // registration was withdrawn or its entry deleted after the token was
  // signed. What it binds is that application's, and it is read as one that
  // does not verify. Judged by `iat`, through `applications.tokensEnded()`;
  // within the second the application registered again in, as before the
  // end, since a second cannot place it.
  private applicationEnded(claims: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.applicationEnded().");
    const application = String((claims && claims.application) || '');
    const signedAt = Number(claims && claims.iat) > 0
      ? Number(claims.iat) * 1000 + 999 : 0;
    const ended = !!application &&
      require('../common/applications').tokensEnded(application, signedAt,
        function (): number {
          return 0;
        });
    log.debug("Leaving AccessRequests.applicationEnded(). " + ended);
    return ended;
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
    log.debug("Leaving AccessRequests.bindingMismatch(). " + (out || 'ok'));
    return out;
  }

  /**
   * Reads `requested_access` (the two well-known members, the others
   * ignored as the profile's forward compatibility asks) and the
   * emergency path's justification.
   *
   * @param given - the submission
   * @param terms - the advice's terms
   * @returns `{ until, emergency, justification }` or `{ problem, code }`
   */
  requestedAccess(given: Json, terms: Json): Json {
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
    log.debug("Leaving AccessRequests.requestedAccess().");
    return { until: until, emergency: emergency,
             justification: justification };
  }

  // -------------------------------------------------------------------------
  // THE CALLBACK (the CALLBACK companion), rcbj's decision 4.
  // -------------------------------------------------------------------------
  /**
   * The callback URLs registered for a caller: `appAuthzenCallbackUri` on
   * an application, `stsAuthzenCallbackUri` on a person's or service
   * account's entry — an administrator's, never the caller's.
   *
   * @param caller - the caller, `{ kind, name, identifier }`
   * @returns the URLs
   */
  registeredCallbacks(caller: Json): string[] {
    const { log } = this.deps;
    log.debug("Entering AccessRequests.registeredCallbacks().");
    let out: string[] = [];
    try {
      const looked = this.deps.loadAdmin().callerOf(
        caller.kind === 'application'
          ? String(caller.identifier || caller.clientId || caller.name)
          : String(caller.name));
      out = looked && Array.isArray(looked.callbacks) ? looked.callbacks
                                                       : [];
    } catch (e) {
      // A registry that cannot be read registers nothing: the request is
      // then refused a callback, the safe direction.
      log.debug("Caught in AccessRequests.registeredCallbacks(): " +
                ((e && e.message) || e));
      out = [];
    }
    log.debug("Leaving AccessRequests.registeredCallbacks(). " + out.length);
    return out;
  }

  /**
   * Reads a submission's `callback` and holds its endpoint to the caller's
   * registered URLs, exactly.
   *
   * @param given - the submission's `callback`
   * @param caller - the caller
   * @returns `{ value }` (null for none) or `{ problem }`
   */
  callbackOf(given: unknown, caller: Json): Json {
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
    const asked: Json = given;
    const endpoint = String(asked.endpoint);
    if (!/^https:\/\//i.test(endpoint) ||
        self.registeredCallbacks(caller).indexOf(endpoint) < 0) {
      log.debug("Leaving AccessRequests.callbackOf(). Not registered.");
      return { problem: 'callback.endpoint must be an https URL an ' +
                        'administrator registered for this caller; this ' +
                        'service never dials one taken from a request ' +
                        'alone.' };
    }
    const listed = authzenModel.field('access-request', 'callback.events',
                                      asked.events);
    if (listed) {
      log.debug("Leaving AccessRequests.callbackOf(). Bad events.");
      return { problem: listed.message };
    }
    const events: string[] = asked.events === undefined ? EVENTS.slice(0)
      : asked.events.map(String);
    const state = asked.state === undefined ? undefined
      : String(asked.state).slice(0, MAX_TEXT);
    log.debug("Leaving AccessRequests.callbackOf().");
    return { value: { endpoint: endpoint, state: state,
                      events: events.filter(function (one: string) {
                        return EVENTS.indexOf(one) >= 0;
                      }) } };
  }

  /**
   * Sends a finished task's callback, where it asked for one and for this
   * event. One attempt, never awaited: a callback is a notification and the
   * task status endpoint stays authoritative (the companion's words), so a
   * failure is recorded and nothing is retried. The notification carries
   * no `result`, so a PEP fetches the task before it enforces; it is
   * authenticated by a short JWT this realm signs, audienced to the
   * endpoint, as the Bearer — verifiable with the realm's JWKS.
   *
   * @param task - the finished row
   * @returns a promise of whether it was sent, for a test
   */
  notify(task: Json): Promise<boolean> {
    const self = this;
    const { log, audit, errorCodes } = this.deps;
    log.debug("Entering AccessRequests.notify(). " + task.id);
    const callback = task.callback;
    if (!callback || callback.events.indexOf(task.status) < 0) {
      log.debug("Leaving AccessRequests.notify(). Not asked for.");
      return Promise.resolve(false);
    }
    const payload: Json = { task: self.handleOf(task) };
    if (callback.state !== undefined) {
      payload.state = callback.state;
    }
    let bearer = '';
    try {
      bearer = String(self.deps.loadOauth2().signPublishedDocument(
        { aud: callback.endpoint, sub: task.requester,
          jti: self.deps.helpers.randomId(18),
          typ: 'authzen-access-request-callback', task_id: task.id,
          status: task.status },
        task.base, 300, 'oauth-signed-metadata') || '');
    } catch (e) {
      log.debug("Caught in AccessRequests.notify(): " +
                ((e && e.message) || e));
      bearer = '';
    }
    const failed = function (why: string): boolean {
      log.debug("Entering failed().");
      log.warn(errorCodes.tag('STS-AUTHZEN-0091') + 'authzen: the ' +
               'callback for the access request ' + task.id + ' was not ' +
               'delivered: ' + why);
      audit.audit({ action: 'authzen.access-request.callback',
                    actor: 'the access request service', protocol: 'AuthZEN',
                    errorCode: 'STS-AUTHZEN-0091',
                    detail: 'The ' + task.status + ' callback for ' +
                            task.id + ' was not delivered: ' +
                            String(why).slice(0, 300) + '.' });
      log.debug("Leaving failed().");
      return false;
    };
    if (!bearer) {
      log.debug("Leaving AccessRequests.notify(). Not signed.");
      return Promise.resolve(failed('the notification could not be signed'));
    }
    authzenModel.hold('callback-notification', payload,
                      'an access request callback');
    let sent: Promise<Json>;
    try {
      sent = self.deps.loadFedHttp().deliverJson(
        { id: task.id, authzenCallbackEndpoint: callback.endpoint },
        'authzenCallbackEndpoint', payload,
        { Authorization: 'Bearer ' + bearer }, {});
    } catch (e) {
      log.debug("Caught in AccessRequests.notify(): " +
                ((e && e.message) || e));
      log.debug("Leaving AccessRequests.notify(). Threw.");
      return Promise.resolve(failed(String((e && e.message) || e)));
    }
    log.debug("Leaving AccessRequests.notify(). Sending.");
    return Promise.resolve(sent).then(function (result: Json): boolean {
      if (!result || !result.ok) {
        return failed(String((result && (result.why || result.status)) ||
                             'no answer'));
      }
      audit.audit({ action: 'authzen.access-request.callback',
                    actor: 'the access request service', protocol: 'AuthZEN',
                    detail: 'The ' + task.status + ' callback for ' +
                            task.id + ' was delivered (' + result.status +
                            ').' });
      return true;
    }, function (e: Json): boolean {
      log.debug("Caught in AccessRequests.notify(): " +
                ((e && e.message) || e));
      return failed(String((e && e.message) || e));
    });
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
    const task = self.callersTask(res, caller, id);
    if (!task) {
      log.debug("Leaving AccessRequests.status(). Refused.");
      return;
    }
    if (task.status === 'pending') {
      res.set('Retry-After',
              String(self.seconds('authzen.accessRequestRetryAfterS')));
    }
    res.status(200).type('application/json').set('Cache-Control', 'no-store')
       .send(JSON.stringify(self.bodyOf(task), null, 2));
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
    res.status(200).type('application/json').set('Cache-Control', 'no-store')
       .send(JSON.stringify(authzenModel.held('task-response',
         { task: self.handleOf(task) }, 'the cancellation'), null, 2));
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
    this.problem(res, 503, '', 'STS-AUTHZEN-0200',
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
   * @returns the gate's answer
   */
  mayDecide(task: Json, approver: Approver): Json {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AccessRequests.mayDecide().");
    const gate = self.deps.loadGate();
    const identity = self.approverIdentity(approver.username);
    // A hot path inside one decision: no Entering/Leaving pair.
    const lower = function (value: unknown): string {
      return String(value == null ? '' : value).toLowerCase();
    };
    const answer = gate.check({
      resource: gate.RESOURCE.AUTHZEN_ACCESS_REQUEST || GATE_RESOURCE,
      action: gate.ACTION.APPROVE_ACCESS_REQUEST || GATE_ACTION,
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

  // Marks a task approved: the approval, its lifetime and its index row.
  private approve(task: Json, approver: Approver, why: string): void {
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
    task.approval = approval;
    task.decidedBy = approval.approverLabel || approval.approver;
    self.finish(task, 'approved', {
      actor: approver.actor || approval.approver, why: why });
    self.remember('approval', approval.id, task.id, {},
                  Number(task.keepUntil));
    log.debug("Leaving AccessRequests.approve().");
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
    // For a row and a sentence; `approver.username` is what decides.
    const actor = approver.actor || approver.username;
    const shown = approver.label || approver.username;
    const answer = self.mayDecide(task, approver);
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
                     GATE_ACTION + ' on ' + GATE_RESOURCE + '). ' +
                     String(answer.why || ''));
    }
    if (decision === 'approve') {
      self.approve(task, approver, 'approved by ' + shown +
                   ' via the ' + approver.door);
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
  // refused gives the claim back; one that stands keeps it for as long as
  // the task is kept.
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
      RETENTION_S + DECISION_CLAIM_SLACK_S;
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
    // Given back when the act was refused. 1.1.x has no unit of work to
    // roll an act back, so one that stood keeps it.
    let answer: Json;
    self.claimHeld = taskId;
    try {
      answer = act();
    } catch (e) {
      // AN ACT THAT THREW decided nothing that stands: the claim is given
      // back, or every later decision would be refused until it expires.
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
    return {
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
                   owners: !!(task.terms || {}).owners }
    };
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
    const out = self.list(Number.MAX_SAFE_INTEGER).filter(function (row) {
      return row.status === 'pending' && self.eligible(username, row) &&
        self.mayDecide(row, { username: username, door: 'portal' }).allowed;
    }).slice(0, 100).map(function (row: Json) {
      return self.viewOf(row);
    });
    log.debug("Leaving AccessRequests.awaiting(). " + out.length);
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
    const terms: Json = task.terms || {};
    const out: string[] = [];
    let hooks: Json = null;
    try {
      hooks = this.deps.loadAdmin().directoryHooks();
    } catch (e) {
      log.debug("Caught in AccessRequests.approversOf(): " +
                ((e && e.message) || e));
      hooks = null;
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
    } catch (e) {
      log.debug("Caught in AccessRequests.approversOf(): " +
                ((e && e.message) || e));
    }
    const subject = String((task.subject || {}).id || '').toLowerCase();
    log.debug("Leaving AccessRequests.approversOf(). " + out.length);
    return out.filter(function (one: string) {
      return one.toLowerCase() !== subject;
    });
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

  // -------------------------------------------------------------------------
  // RE-EVALUATION (the profile's section on verifying the approval).
  // -------------------------------------------------------------------------
  /**
   * Verifies a presented `context.approval` against the store: the id
   * names an approved task of this realm, presented by the caller it was
   * issued to, for the same application, not revoked, inside its
   * `approved_until`, and the tuple an exact match. Only `id` is read off
   * the request; the timestamps beside it are never believed.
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
    const held = self.recalled('approval', id);
    const task = held ? self.task(String(held.task)) : null;
    // AN APPROVAL COUNTS ONLY ON AN APPROVED TASK (#1590): a copy that a
    // denial or a cancellation overtook can still carry the approval.
    if (!task || task.status !== 'approved' || !task.approval ||
        task.approval.id !== id || task.requester !== callerName) {
      log.debug("Leaving AccessRequests.verify(). Unverifiable.");
      return { ok: false, reason: 'approval_unverifiable' };
    }
    if (task.approval.revokedAt ||
        Number(task.approval.approvedUntil) <= self.nowS()) {
      log.debug("Leaving AccessRequests.verify(). Expired or revoked.");
      return { ok: false, reason: 'approval_expired', task: task };
    }
    const given: Json = isObject(body) ? body : {};
    const same = task.application === application &&
      ['subject', 'resource', 'action'].every(function (name: string) {
        return AccessRequests.canonical(AccessRequests.bound(name,
          given[name])) === AccessRequests.canonical(task[name]);
      }) &&
      AccessRequests.canonical(AccessRequests.relevant(given.context,
        task.contextMembers || [])) ===
      AccessRequests.canonical(task.context || {});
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
    return { approvalId: approval.id,
             approvedUntil: instant(Number(approval.approvedUntil) * 1000),
             approver: String(approval.approver || '') };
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
   * retention removed with its index rows.
   *
   * @param ctx - the scheduler's run context
   * @returns `{ summary }`
   */
  sweep(ctx?: Json): Json {
    const self = this;
    const { log, tasks, index, errorCodes } = this.deps;
    log.debug("Entering AccessRequests.sweep().");
    const now = self.nowS();
    let expired = 0;
    let removed = 0;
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
        // it existed is noted here; a noted one costs a get.
        self.noteSubject(row);
        if (row.status === 'pending' && Number(row.expiresAt) <= now) {
          if (self.finish(row, 'expired', {
                actor: 'the access request service',
                why: 'it reached its expires_at' })) {
            expired += 1;
          }
        } else if (row.status !== 'pending' &&
                   Number(row.keepUntil) <= now) {
          tasks.delete(row.id);
          self.unnoteSubject(row);
          if (row.approval) {
            index.delete('approval:' +
                         stsCrypto.credentialDigest(row.approval.id));
          }
          if (row.idempotency) {
            index.delete(row.idempotency.key);
          }
          removed += 1;
        }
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
    } catch (e) {
      log.error(errorCodes.tag('STS-AUTHZEN-0092') + 'authzen: the access ' +
                'request sweep failed: ' + ((e && e.message) || e));
      throw e;
    }
    const summary = expired || removed
      ? expired + ' access request(s) expired, ' + removed + ' removed.'
      : '';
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
                'sending its callback — and removes a finished one a day ' +
                'after it finished, or once its approval ran out if that ' +
                'is later. A read applies the deadline itself, so this is ' +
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
    const { log, tasks, index } = this.deps;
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
    log.debug("Leaving AccessRequests.resetForTests().");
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
  GATE_RESOURCE: GATE_RESOURCE,
  GATE_ACTION: GATE_ACTION,
  STATES: STATES,
  EVENTS: EVENTS,
  JOB: JOB,
  MAX_CALLBACKS: MAX_CALLBACKS,
  canonical: AccessRequests.canonical,
  bound: AccessRequests.bound,
  relevant: AccessRequests.relevant,
  termsOf: AccessRequests.termsOf,
  factsOf: AccessRequests.factsOf,
  reevaluation: AccessRequests.reevaluation,
  enabled: slot.forward('enabled'),
  requestableDenial: slot.forward('requestableDenial'),
  submit: slot.forward('submit'),
  status: slot.forward('status'),
  cancel: slot.forward('cancel'),
  problem: slot.forward('problem'),
  task: slot.forward('task'),
  verify: slot.forward('verify'),
  decide: slot.forward('decide'),
  cancelByAdministrator: slot.forward('cancelByAdministrator'),
  // Through the task's one decision claim (#1590).
  decideOnce: slot.forward('decideOnce'),
  cancelByAdministratorOnce: slot.forward('cancelByAdministratorOnce'),
  viewOf: slot.forward('viewOf'),
  list: slot.forward('list'),
  awaiting: slot.forward('awaiting'),
  eligible: slot.forward('eligible'),
  approversOf: slot.forward('approversOf'),
  metadata: slot.forward('metadata'),
  notify: slot.forward('notify'),
  sweep: slot.forward('sweep'),
  forgetSubject: slot.forward('forgetSubject'),
  registerJobs: slot.forward('registerJobs'),
  resetForTests: slot.forward('resetForTests')
};
