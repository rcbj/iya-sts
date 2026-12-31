// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: grant_management.ts
//
// ===========================================================================
// GRANT MANAGEMENT FOR OAUTH 2.0 (#142, 2026-09-24), draft 03 of the FAPI
// working group's text (`oauth-v2-grant-management-03`).
//
// OAuth has always had a GRANT — what a person let a client do — and never a
// name for it: a client could only learn its grant was gone when a refresh
// failed. This specification names it. A client asks, in its authorization
// request, to `create` a grant, or to `merge` more into one it holds, or to
// `replace` one; the token response hands back its `grant_id`; and the Grant
// Management API (`GET` and `DELETE /oauth2/grants/{grant_id}`) lets the
// client read the grant and revoke it.
//
// rcbj's decisions (on #142, 2026-09-24): in full, with a REGISTER OF ITS OWN
// (this file); every action; the API gated by the two scopes, tied to the
// client as #110 ties this service's own scopes; a DELETE revokes the grant's
// tokens; consent records stay what says the person agreed, and the grant is
// the OAuth object over them; a console page and `/admin-api`; on in every
// mode.
//
// ---------------------------------------------------------------------------
// A GRANT IS WRITTEN WHEN ITS TOKENS ARE CLAIMED, NEVER BEFORE.
//
// Section "Lifecycle of the grant": a grant "should be considered active when
// associated tokens have been successfully claimed by the client", and one
// whose tokens were never claimed "should be deleted by the AS after a
// reasonable timeout". So nothing is written at the authorization endpoint:
// the code carries the PLAN (`planFor()` — the action, the id, the
// generation and what the grant will hold), the token endpoint checks it is
// still possible (`redemptionRefusal()`), mints, and only then writes the
// grant (`apply()`). A code nobody redeems leaves nothing behind, so there is
// no timeout to run. A CIBA request carries its plan the same way.
//
// ---------------------------------------------------------------------------
// WHAT REVOKING A GRANT REACHES, ACROSS A CLUSTER.
//
//   * **REFRESH TOKENS, ALWAYS.** Every refresh token minted under a grant
//     carries `grant_id` and `grant_gen` inside its JWE (`oauth2.ts`'s
//     `refreshToken()`), and the refresh grant asks `refreshRefusal()`: a
//     grant gone is refused, and one whose GENERATION moved on — a `merge` or
//     `replace` "shall invalidate existing refresh tokens associated with the
//     updated grant" — is refused too. The register is a persisted store, so
//     every node answers the same.
//   * **ACCESS TOKENS, AS FAR AS THIS SERVICE'S OWN RESOURCES GO** (the
//     draft's SHOULD). Every token minted under a grant is a row here, keyed
//     by its own `jti` (one key per issuance, so two nodes cannot lose each
//     other's rows), and a DELETE revokes each through `admin_stats.revoke()`,
//     the persisted revocation introspection and every resource server here
//     honour. A resource server elsewhere reading the JWT alone still accepts
//     it until it expires — the draft's own security consideration.
//
// ---------------------------------------------------------------------------
// WHAT IS NOT A GRANT MANAGEMENT REQUEST.
//
//   * A PUBLIC CLIENT: "Grant management is restricted to confidential only
//     clients" (STS-OAUTH-0666).
//   * A RESPONSE TYPE THAT RETURNS AN ACCESS TOKEN FROM THE AUTHORIZATION
//     ENDPOINT: the grant_id is returned only in a token response, and a
//     grant only exists once its tokens are claimed there (STS-OAUTH-0667).
//
// ---------------------------------------------------------------------------
// TWO READINGS WHERE THE DRAFT IS AMBIGUOUS, written down:
//
//   * **`last_updated`, not `last_updated_at`.** The grant resource's fields
//     are defined as `last_updated`, `expires_at`, `created_at` and
//     `updated_by`; one example writes `last_updated_at`. The definition is
//     what is served.
//   * **A grant EXPIRES WITH ITS LAST TOKEN** (`expires_at`): the latest
//     `exp` of anything minted under it. Past that it holds nothing a client
//     can use, and the `oauth2.grant-management-purge` job removes it — the
//     draft's "some deployments could purge a grant when all … attached to
//     the grant have expired". A `merge` extends it.
// ===========================================================================

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import config = require('../common/config');
import realms = require('../common/realms');
import OauthOidcProperties = require('./properties');
import loopSlices = require('../common/loop_slices');
import errorCodes = require('../common/error_codes');
import audit = require('../common/audit');
import stats = require('../common/admin_stats');
import stsCrypto = require('../common/crypto');
// Where a revoked grant is SAID, so a refresh grant waits for it (the
// review of #879). A leaf over `helpers`.
import RevokingWrites = require('../common/revoking_writes');
import HttpStatus = require('../common/http_status');

type Json = any;
type Req = any;
type Res = any;

/**
 * The three grant management actions an authorization request may ask for.
 */
const ACTIONS = Object.freeze(['create', 'merge', 'replace']);
// What `grant_management_actions_supported` lists: the three request actions
// and the API's two.
/**
 * What `grant_management_actions_supported` lists: the three request actions
 * and the API's two.
 */
const SUPPORTED = Object.freeze(['create', 'merge', 'replace', 'query',
                                 'revoke']);
/**
 * The scope the Grant Management API's GET requires.
 */
const QUERY_SCOPE = 'grant_management_query';
/**
 * The scope the Grant Management API's DELETE requires.
 */
const REVOKE_SCOPE = 'grant_management_revoke';
/**
 * The Grant Management API's path; a grant is at `PATH/{grant_id}`.
 */
const PATH = '/oauth2/grants';
/**
 * The scheduler job id that purges expired grants and token rows.
 */
const PURGE_JOB = 'oauth2.grant-management-purge';
/**
 * The scheduler job id that revokes the late tokens of a revoked grant.
 */
const ENDED_JOB = 'oauth2.grant-management-ended';

// grant_id -> the grant (see `apply()` for its shape). PERSISTED: every node
// must answer the same grant, and a refresh refused on one node must be
// refused on all.
// `expiresAt` (#333): the purge's own rule — the grant's `expiresAt` (epoch
// SECONDS, the latest exp of its tokens; 0 is none) plus the clock skew.
//
// A REVOKED GRANT STAYS AS A MARK (#1590): `{ id, ended, client, gen: 0,
// clientId: '', expiresAt }`, for longer than any token can live, and two
// nodes' copies are merged (`mergeGrants()`), the mark over a live grant. The
// mark is also the PROOF that a grant was revoked
// (`endedGrantOf()`): an absent grant may only not have arrived here yet, or
// have expired. `clientId` is empty so that a node on an older build, which
// knows no mark, refuses the grant to every client.
const grants = realms.map({
  persist: 'oauth2.grants',
  // Hot paths (every row a flush or an apply touches): no debug pair.
  mergeRow: function (mine: Json, theirs: Json): Json {
    return GrantManagement.mergeGrants(mine, theirs);
  },
  mergeOnApply: true,
  // A hot path (every row a flush writes): no Entering/Leaving pair.
  expiresAt: function (grant: Json): number | null {
    const at = Number(grant && grant.expiresAt);
    const skew = Number(config.value('oauth2.clockSkewS'));
    return at > 0 && isFinite(skew) && skew >= 0 ? (at + skew) * 1000 : null;
  }
});
// jti -> { grant, gen, kind, forget } — one row per token minted under a
// grant, so a DELETE can revoke each. TOMBSTONED, so a row the purge removed
// is not written back by a node that had not heard.
const issued = realms.map({ persist: 'oauth2.grantIssued', tombstone: true,
                            // #333: the purge's `forget`, in ms.
                            expiresAt: realms.expiryField('forget', 1) });

interface GrantManagementDeps {
  log: typeof helpers.log;
  config: typeof config;
  errorCodes: typeof errorCodes;
  stats: typeof stats;
  // Lazily: the audit log, the scheduler, the DPoP/Bearer check and the
  // scope policy load around this module.
  audit: () => Json;
  scheduler: () => Json;
  dpop: () => Json;
  scopePolicy: () => Json;
  baseUrlOf: (req: Req) => string;
  now: () => number;
}

interface Refusal {
  code: string;
  error: string;
  description: string;
  status?: number;
}

/**
 * Grant Management for OAuth 2.0 (#142): the register of grants, written when
 * their tokens are claimed, the create, merge and replace actions, and the
 * Grant Management API.
 */
class GrantManagement {
  /**
   * The three grant management actions an authorization request may ask for.
   */
  static readonly ACTIONS = ACTIONS;
  /**
   * What `grant_management_actions_supported` lists.
   */
  static readonly SUPPORTED = SUPPORTED;
  /**
   * The scope the Grant Management API's GET requires.
   */
  static readonly QUERY_SCOPE = QUERY_SCOPE;
  /**
   * The scope the Grant Management API's DELETE requires.
   */
  static readonly REVOKE_SCOPE = REVOKE_SCOPE;
  /**
   * The Grant Management API's path.
   */
  static readonly PATH = PATH;
  /**
   * The scheduler job id that purges expired grants and token rows.
   */
  static readonly PURGE_JOB = PURGE_JOB;
  /**
   * The scheduler job id that revokes the late tokens of a revoked grant.
   */
  static readonly ENDED_JOB = ENDED_JOB;

  /**
   * Merges two nodes' copies of one grant: a revocation is final, else the
   * later generation stands, and the later expiry either way. Pure, and the
   * same whichever copy is given first.
   *
   * @param mine - one copy
   * @param theirs - the other
   * @returns the grant both nodes end with, a new object
   */
  // A hot path (every grant row a flush or an apply touches): no
  // Entering/Leaving pair.
  static mergeGrants(mine: Json, theirs: Json): Json {
    if (!mine || !theirs) {
      return mine || theirs;
    }
    const rank = function (row: Json): string {
      return JSON.stringify(row);
    };
    const first = mine.ended || theirs.ended
      ? (mine.ended && theirs.ended
        ? Number(mine.ended) - Number(theirs.ended)
        : (mine.ended ? -1 : 1))
      : (Number(theirs.gen) || 0) - (Number(mine.gen) || 0) ||
        (Number(theirs.updatedAt) || 0) - (Number(mine.updatedAt) || 0);
    const kept = first < 0 || (first === 0 && rank(mine) >= rank(theirs))
      ? mine : theirs;
    const out = Object.assign({}, kept, {
      expiresAt: Math.max(Number(mine.expiresAt) || 0,
                          Number(theirs.expiresAt) || 0) });
    if (out.ended && (mine.swept || theirs.swept)) {
      out.swept = true;
    }
    return out;
  }

  // The grant under an id, unless it was revoked. A hot path (every refresh).
  private held(grantId: Json): Json {
    const row = grants.get(String(grantId || ''));
    return row && !row.ended ? row : null;
  }

  /**
   * Tells whether a token was minted under a grant that was REVOKED: asked by
   * `admin_stats.isRevoked()`, so every door of this cell that refuses a
   * revoked token refuses every token of a revoked grant. It answers true
   * only on the revocation's own mark, never because the grant is not here.
   *
   * @param jti - the token's id
   * @returns true when its grant was revoked
   */
  // A hot path (every token presented): no Entering/Leaving pair.
  static endedGrantOf(jti: string): boolean {
    const row = issued.get(String(jti));
    const grant = row && row.grant ? grants.get(String(row.grant)) : null;
    return !!(grant && grant.ended);
  }

  /**
   * Builds the module from its dependencies.
   *
   * @param deps - the logger, settings, error codes, statistics, a base URL
   *   reader, the clock, and lazy loaders of the audit log, scheduler, DPoP
   *   check and scope policy
   */
  constructor(private readonly deps: GrantManagementDeps) {
    deps.log.debug("Entering GrantManagement.constructor().");
    deps.log.debug("Leaving GrantManagement.constructor().");
  }

  /**
   * Returns the dependencies built from this module's own imports.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): GrantManagementDeps {
    helpers.log.debug("Entering GrantManagement.defaultDeps().");
    helpers.log.debug("Leaving GrantManagement.defaultDeps().");
    return {
      log: helpers.log, config: config, errorCodes: errorCodes, stats: stats,
      audit: function (): Json {
        return audit;
      },
      scheduler: function (): Json {
        return require('../cluster/scheduler');
      },
      dpop: function (): Json {
        return require('./dpop');
      },
      scopePolicy: function (): Json {
        return require('../common/scope_policy');
      },
      baseUrlOf: helpers.baseUrlOf,
      now: function (): number {
        return Date.now();
      }
    };
  }

  private refuse(code: string, error: string, description: string,
                 status?: number): Refusal {
    this.deps.log.debug("Entering GrantManagement.refuse(). " + code);
    this.deps.log.debug("Leaving GrantManagement.refuse().");
    return { code: code, error: error, description: description,
             status: status };
  }

  // Space-separated values, each once, in the order first seen.
  /**
   * Joins space-separated values, each once, in the order first seen.
   *
   * @param lists - space-separated strings or arrays of values
   * @returns the joined string
   */
  static words(...lists: Json[]): string {
    helpers.log.debug("Entering GrantManagement.words().");
    const out: string[] = [];
    lists.forEach(function (list: Json): void {
      String(list || '').split(/\s+/).forEach(function (one: string): void {
        if (one && out.indexOf(one) < 0) {
          out.push(one);
        }
      });
    });
    helpers.log.debug("Leaving GrantManagement.words().");
    return out.join(' ');
  }

  // Values of two arrays, each once — by their canonical JSON, so two
  // authorization_details objects saying the same thing are one.
  /**
   * Returns the values of two arrays, each once by its canonical JSON.
   *
   * @param a - the first array
   * @param b - the second array
   * @returns the union
   */
  static union(a: Json, b: Json): Json[] {
    helpers.log.debug("Entering GrantManagement.union().");
    const out: Json[] = [];
    const seen: Record<string, boolean> = {};
    [].concat(Array.isArray(a) ? a : [], Array.isArray(b) ? b : [])
      .forEach(function (one: Json): void {
        const key = stsCrypto.jcsCanonicalJson(one);
        if (!seen[key]) {
          seen[key] = true;
          out.push(one);
        }
      });
    helpers.log.debug("Leaving GrantManagement.union().");
    return out;
  }

  // Two OIDC Core 5.5 claims requests as one: each member's claims, the
  // later request's wording winning for a claim both name.
  /**
   * Merges two OpenID Connect Core 5.5 claims requests, the later wording
   * winning for a claim both name.
   *
   * @param a - the earlier claims request
   * @param b - the later claims request
   * @returns the merged claims request
   */
  static mergeClaims(a: Json, b: Json): Json {
    helpers.log.debug("Entering GrantManagement.mergeClaims().");
    if (!a && !b) {
      helpers.log.debug("Leaving GrantManagement.mergeClaims(). Neither.");
      return null;
    }
    const out: Json = {};
    [a || {}, b || {}].forEach(function (req: Json): void {
      Object.keys(req).forEach(function (member: string): void {
        if (req[member] && typeof req[member] === 'object') {
          out[member] = Object.assign({}, out[member] || {}, req[member]);
        }
      });
    });
    helpers.log.debug("Leaving GrantManagement.mergeClaims().");
    return out;
  }

  // ---------------------------------------------------------------------------
  // THE REQUEST, BEFORE ANYBODY SIGNS IN: the parameters' own rules (draft
  // "Authorization Error Response"), the client being confidential, and a
  // response type that ends at the token endpoint. `opts.responseTypes` is
  // the request's list. Null, or a refusal in the authorization endpoint's
  // vocabulary. A request naming neither parameter is no business of this
  // file's.
  // ---------------------------------------------------------------------------
  /**
   * Checks an authorization request's grant management parameters before anyone
   * signs in: their own rules, a confidential client, and a response type that
   * ends at the token endpoint.
   *
   * @param params - the authorization request's parameters
   * @param opts - `responseTypes`, the request's response types
   * @returns null, or a refusal in the authorization endpoint's vocabulary
   */
  requestRefusal(params: Json, opts: Json): Refusal | null {
    const { log } = this.deps;
    log.debug("Entering GrantManagement.requestRefusal().");
    const p = params || {};
    const action = String(p.grant_management_action || '');
    const grantId = String(p.grant_id || '');
    if (!action && !grantId) {
      log.debug("Leaving GrantManagement.requestRefusal(). Not asked.");
      return null;
    }
    if (!action) {
      log.debug("Leaving GrantManagement.requestRefusal(). An id alone.");
      return this.refuse('STS-OAUTH-0665', 'invalid_request', 'grant_id ' +
                         'was sent with no grant_management_action.');
    }
    if (ACTIONS.indexOf(action) < 0) {
      log.debug("Leaving GrantManagement.requestRefusal(). Unknown action.");
      return this.refuse('STS-OAUTH-0665', 'invalid_request',
                         'grant_management_action is one of ' +
                         ACTIONS.join(', ') + '; "' + action + '" is not.');
    }
    if (action === 'create' && grantId) {
      log.debug("Leaving GrantManagement.requestRefusal(). create with an " +
                "id.");
      return this.refuse('STS-OAUTH-0665', 'invalid_request', 'a create ' +
                         'makes a new grant and takes no grant_id.');
    }
    if (action !== 'create' && !grantId) {
      log.debug("Leaving GrantManagement.requestRefusal(). No id.");
      return this.refuse('STS-OAUTH-0665', 'invalid_request', 'a ' + action +
                         ' names the grant it applies to in grant_id.');
    }
    const o = opts || {};
    if (!o.confidential) {
      log.debug("Leaving GrantManagement.requestRefusal(). Public.");
      return this.refuse('STS-OAUTH-0666', 'invalid_request', 'grant ' +
                         'management is for confidential clients only, and ' +
                         'this client authenticates with none.');
    }
    if ((o.responseTypes || []).indexOf('token') >= 0) {
      log.debug("Leaving GrantManagement.requestRefusal(). A token from " +
                "the authorization endpoint.");
      return this.refuse('STS-OAUTH-0667', 'invalid_request', 'a grant is ' +
                         'claimed at the token endpoint, and this ' +
                         'response_type returns an access token from the ' +
                         'authorization endpoint.');
    }
    if (grantId) {
      const held = this.held(grantId);
      if (!held || held.clientId !== String(o.clientId || '')) {
        log.debug("Leaving GrantManagement.requestRefusal(). Unknown id.");
        return this.refuse('STS-OAUTH-0668', 'invalid_grant_id', 'no grant ' +
                           'of this client has that grant_id.');
      }
    }
    log.debug("Leaving GrantManagement.requestRefusal(). Allowed.");
    return null;
  }

  // ---------------------------------------------------------------------------
  // THE PLAN, once the person is known and has agreed: what the grant will
  // be when its tokens are claimed. `asked` is `{ params, clientId, sub,
  // scope, resources, authorizationDetails, claims, stillConsented }`, the
  // last a function that keeps the earlier scopes a merge may carry forward
  // (those the person has not withdrawn). `{ ok, plan }` or a refusal; `plan`
  // is null for a request that asked for no grant management.
  // ---------------------------------------------------------------------------
  /**
   * Plans what the grant will be once its tokens are claimed, after the person
   * is known and has agreed.
   *
   * @param asked - `params`, `clientId`, `sub`, `scope`, `resources`,
   *   `authorizationDetails`, `claims` and `stillConsented`, a function keeping
   *   the earlier scopes a merge may carry forward
   * @returns `{ ok: true, plan }` (plan null when no grant management was asked
   *   for), or a refusal
   */
  planFor(asked: Json): Json {
    const { log } = this.deps;
    log.debug("Entering GrantManagement.planFor().");
    const a = asked || {};
    const p = a.params || {};
    const action = String(p.grant_management_action || '');
    if (!action) {
      log.debug("Leaving GrantManagement.planFor(). None asked.");
      return { ok: true, plan: null };
    }
    const now = this.deps.now();
    if (action === 'create') {
      const plan = {
        action: 'create', id: stsCrypto.randomToken(128), gen: 1,
        clientId: String(a.clientId), sub: String(a.sub),
        scope: String(a.scope || ''), resources: a.resources || [],
        authorizationDetails: a.authorizationDetails || null,
        claims: a.claims || null,
        claimsLocales: a.claimsLocales && a.claimsLocales.length ?
          a.claimsLocales : null, createdAt: now
      };
      log.debug("Leaving GrantManagement.planFor(). create.");
      return { ok: true, plan: plan };
    }
    const grantId = String(p.grant_id || '');
    const held = this.held(grantId);
    // "the logged in user doesn't match a resource owner".
    if (!held || held.clientId !== String(a.clientId) ||
        held.sub !== String(a.sub)) {
      log.debug("Leaving GrantManagement.planFor(). Not this person's.");
      return { ok: false, refusal: this.refuse('STS-OAUTH-0668',
        'invalid_grant_id', 'no grant of this client and this person has ' +
        'that grant_id.') };
    }
    let plan: Json;
    if (action === 'replace') {
      plan = {
        action: 'replace', id: grantId, gen: Number(held.gen || 1) + 1,
        clientId: held.clientId, sub: held.sub,
        scope: String(a.scope || ''), resources: a.resources || [],
        authorizationDetails: a.authorizationDetails || null,
        claims: a.claims || null,
        claimsLocales: a.claimsLocales && a.claimsLocales.length ?
          a.claimsLocales : null, createdAt: held.createdAt
      };
    } else {
      const earlier = typeof a.stillConsented === 'function'
        ? a.stillConsented(String(held.scope || '')) : String(held.scope || '');
      const details = GrantManagement.union(held.authorizationDetails,
                                            a.authorizationDetails);
      plan = {
        action: 'merge', id: grantId, gen: Number(held.gen || 1) + 1,
        clientId: held.clientId, sub: held.sub,
        scope: GrantManagement.words(earlier, a.scope),
        resources: GrantManagement.union(held.resources, a.resources),
        authorizationDetails: details.length ? details : null,
        claims: GrantManagement.mergeClaims(held.claims, a.claims),
        claimsLocales: a.claimsLocales && a.claimsLocales.length ?
          a.claimsLocales : (held.claimsLocales || null),
        createdAt: held.createdAt
      };
    }
    log.debug("Leaving GrantManagement.planFor(). " + action + ".");
    return { ok: true, plan: plan };
  }

  // At the token endpoint, just before the mint: a merge or replace whose
  // grant was revoked since the code was issued is refused. Null, or a
  // refusal in the token endpoint's vocabulary.
  /**
   * Refuses, at the token endpoint, a merge or replace whose grant was revoked
   * since the code was issued.
   *
   * @param plan - the plan the code carries
   * @returns null, or a refusal in the token endpoint's vocabulary
   */
  redemptionRefusal(plan: Json): Refusal | null {
    const { log } = this.deps;
    log.debug("Entering GrantManagement.redemptionRefusal().");
    if (!plan || plan.action === 'create') {
      log.debug("Leaving GrantManagement.redemptionRefusal(). Nothing held.");
      return null;
    }
    const held = this.held(plan.id);
    if (!held || held.clientId !== plan.clientId || held.sub !== plan.sub) {
      log.debug("Leaving GrantManagement.redemptionRefusal(). Gone.");
      return this.refuse('STS-OAUTH-0669', 'invalid_grant', 'the grant ' +
                         'this authorization was to ' + plan.action + ' was ' +
                         'revoked before its tokens were claimed.');
    }
    log.debug("Leaving GrantManagement.redemptionRefusal(). Still there.");
    return null;
  }

  // ---------------------------------------------------------------------------
  // THE GRANT WRITTEN, once its tokens were claimed. It expires with the
  // latest exp of what was just minted under it — read off the rows
  // `noteIssued()` wrote while they were minted — and a merge keeps the
  // later of that and what the grant already had.
  // ---------------------------------------------------------------------------
  /**
   * Writes the grant once its tokens were claimed, expiring with the latest of
   * what was minted under it.
   *
   * @param plan - the plan from `planFor()`
   * @returns the grant record, or null when there was no plan
   */
  apply(plan: Json): Json {
    const { log } = this.deps;
    log.debug("Entering GrantManagement.apply(). " + (plan && plan.action));
    if (!plan) {
      log.debug("Leaving GrantManagement.apply(). No plan.");
      return null;
    }
    const now = this.deps.now();
    let expiresAt = 0;
    issued.forEach(function (row: Json): void {
      if (row && row.grant === String(plan.id) &&
          Number(row.gen) === Number(plan.gen)) {
        expiresAt = Math.max(expiresAt, Number(row.exp) || 0);
      }
    });
    const before = grants.get(String(plan.id));
    if (before && before.ended) {
      // REVOKED WHILE THESE TOKENS WERE MINTED: the mark stays, and the
      // tokens are refused as their grant's (`endedGrantOf()`).
      log.debug("Leaving GrantManagement.apply(). The grant was revoked.");
      return null;
    }
    const record = {
      id: String(plan.id), gen: Number(plan.gen), clientId: plan.clientId,
      sub: plan.sub, scope: plan.scope, resources: plan.resources || [],
      authorizationDetails: plan.authorizationDetails || null,
      claims: plan.claims || null,
      claimsLocales: plan.claimsLocales || null,
      createdAt: Number(plan.createdAt) || now,
      updatedAt: now,
      updatedBy: plan.action === 'create' ? '' : 'client',
      expiresAt: plan.action === 'merge' && before
        ? Math.max(Number(before.expiresAt) || 0, Number(expiresAt) || 0)
        : Number(expiresAt) || 0
    };
    grants.set(record.id, record);
    if (plan.action !== 'create') {
      // THE EARLIER GENERATION'S REFRESH TOKENS ARE INVALIDATED (draft,
      // merge and replace): each one this node knows is revoked, and
      // `refreshRefusal()` refuses the rest by their generation.
      this.revokeIssued(record.id, function (row: Json): boolean {
        return row.kind === 'refresh_token' && Number(row.gen) < record.gen;
      }, 'grant ' + plan.action);
    }
    log.info('oauth2: grant ' + record.id.slice(0, 8) + '… ' +
             (plan.action === 'create' ? 'created' : plan.action + 'd') +
             ' for "' + record.clientId + '" (generation ' + record.gen +
             ', scope "' + record.scope + '").');
    log.debug("Leaving GrantManagement.apply().");
    return record;
  }

  // One token minted under a grant, for a DELETE to reach. Kept until the
  // token expires (`expSec`).
  /**
   * Records one token minted under a grant, for a DELETE to reach, until the
   * token expires.
   *
   * @param grantId - the grant
   * @param gen - the grant's generation
   * @param jti - the token's id
   * @param kind - the token's kind
   * @param expSec - the token's expiry, in seconds
   */
  noteIssued(grantId: string, gen: number, jti: string, kind: string,
             expSec: number): void {
    const { log } = this.deps;
    log.debug("Entering GrantManagement.noteIssued(). " + kind);
    if (!grantId || !jti) {
      log.debug("Leaving GrantManagement.noteIssued(). Nothing to note.");
      return;
    }
    const skewS = Math.max(0, Number(this.deps.config.value(
      'oauth2.clockSkewS')));
    issued.set(String(jti), { grant: String(grantId), gen: Number(gen) || 1,
                              kind: String(kind), exp: Number(expSec),
                              forget: (Number(expSec) + skewS) * 1000 });
    // Minted under a grant this node already knows was revoked (a refresh
    // that read the grant before the revocation arrived): listed now, so
    // another cell refuses it without waiting for the job (#1590).
    const grant = grants.get(String(grantId));
    if (grant && grant.ended) {
      this.deps.stats.revoke(String(jti), 'grant revoked (minted meanwhile)',
                             { superseded: true }, Number(expSec), true);
      log.debug("Leaving GrantManagement.noteIssued(). Its grant was " +
                "revoked.");
      return;
    }
    log.debug("Leaving GrantManagement.noteIssued().");
  }

  // The refresh grant's question: may a refresh token carrying
  // `grant_id` / `grant_gen` still be redeemed? Null, or a refusal.
  /**
   * Tells whether a refresh token carrying a grant id and generation may still
   * be redeemed.
   *
   * @param grantId - the token's `grant_id`
   * @param gen - the token's grant generation
   * @param clientId - the client redeeming it
   * @returns null, or a refusal
   */
  refreshRefusal(grantId: Json, gen: Json, clientId: Json): Refusal | null {
    const { log } = this.deps;
    log.debug("Entering GrantManagement.refreshRefusal().");
    if (!grantId) {
      log.debug("Leaving GrantManagement.refreshRefusal(). No grant.");
      return null;
    }
    const held = this.held(grantId);
    if (!held || held.clientId !== String(clientId || '')) {
      log.debug("Leaving GrantManagement.refreshRefusal(). Revoked.");
      return this.refuse('STS-OAUTH-0670', 'invalid_grant', 'the grant ' +
                         'this refresh token was issued under has been ' +
                         'revoked.');
    }
    if (Number(gen) !== Number(held.gen)) {
      log.debug("Leaving GrantManagement.refreshRefusal(). An earlier " +
                "generation.");
      return this.refuse('STS-OAUTH-0670', 'invalid_grant', 'the grant ' +
                         'this refresh token was issued under was ' +
                         (held.updatedBy ? 'updated' : 'changed') + ' since, ' +
                         'which invalidates the refresh tokens issued ' +
                         'before (Grant Management, merge and replace).');
    }
    log.debug("Leaving GrantManagement.refreshRefusal(). Current.");
    return null;
  }

  // The grant a refresh extends: its generation, for the tokens the refresh
  // mints. Null when there is none.
  /**
   * Returns the grant a refresh extends.
   *
   * @param grantId - the grant id
   * @returns the grant record, or null
   */
  current(grantId: Json): Json {
    this.deps.log.debug("Entering GrantManagement.current().");
    const held = this.held(grantId);
    this.deps.log.debug("Leaving GrantManagement.current(). " + !!held);
    return held || null;
  }

  // Refresh tokens also move the grant's expiry out: a grant lives while
  // anything minted under it does.
  /**
   * Moves a grant's expiry out to a refresh token's, so a grant lives while
   * anything minted under it does.
   *
   * @param grantId - the grant id
   * @param expSec - the new token's expiry, in seconds
   */
  extend(grantId: Json, expSec: number): void {
    const { log } = this.deps;
    log.debug("Entering GrantManagement.extend().");
    const held = this.held(grantId);
    if (held && Number(expSec) > Number(held.expiresAt || 0)) {
      grants.set(held.id, Object.assign({}, held,
                                        { expiresAt: Number(expSec) }));
    }
    log.debug("Leaving GrantManagement.extend().");
  }

  // Revoke what this realm recorded under `grantId` that `which` selects.
  // `how` is the act as CAEP reports it (#239; `oauth_grant_signals.ts`).
  private revokeIssued(grantId: string, which: (row: Json) => boolean,
                       via: string, how?: Json, ended?: boolean): number {
    const { log, stats } = this.deps;
    log.debug("Entering GrantManagement.revokeIssued().");
    const jtis: Array<[string, number]> = [];
    issued.forEach(function (row: Json, jti: string): void {
      if (row && row.grant === grantId && which(row)) {
        jtis.push([jti, Number(row.exp) || 0]);
      }
    });
    let count = 0;
    // Each with its token's `exp` (#345), which this row recorded at issue.
    jtis.forEach(function (pair: [string, number]): void {
      if (stats.revoke(pair[0], via, how, pair[1], !!ended)) {
        count += 1;
      }
    });
    log.debug("Leaving GrantManagement.revokeIssued(). " + count);
    return count;
  }

  // ---------------------------------------------------------------------------
  // REVOKE A GRANT (the API's DELETE, and the console's): gone from the
  // register, so every refresh token under it is refused on every node, and
  // every token this realm recorded under it revoked. `{ ok, revoked }`, or
  // `{ ok: false }` for a grant this realm does not hold.
  // ---------------------------------------------------------------------------
  /**
   * Revokes a grant: it leaves the register, and every token this realm
   * recorded under it is revoked.
   *
   * @param grantId - the grant id
   * @param actor - who revoked it
   * @param via - the door it was revoked through
   * @param entity - CAEP's initiating entity, where the door states one (a
   *   sign-out, a received signal — #432); by default `user` for the
   *   client's DELETE and `admin` for every other door
   * @returns `{ ok: true, revoked }`, or `{ ok: false }` for a grant this realm
   *   does not hold
   */
  revoke(grantId: string, actor: string, via: string, entity?: string): Json {
    const { log } = this.deps;
    log.debug("Entering GrantManagement.revoke().");
    const held = this.held(grantId);
    if (!held) {
      log.debug("Leaving GrantManagement.revoke(). Not held.");
      return { ok: false };
    }
    // A MARK, never a delete: see the store. The two dates are for a node on
    // an older build, whose list of grants shows every row and needs them.
    const nowMs = this.deps.now();
    grants.set(held.id, {
      id: held.id, ended: nowMs, client: held.clientId, clientId: '', gen: 0,
      createdAt: Number(held.createdAt) || nowMs, updatedAt: nowMs,
      expiresAt: Math.max(Number(held.expiresAt) || 0,
        Math.floor(nowMs / 1000) + OauthOidcProperties.ENDED_GRANT_KEEP_S) });
    // Its refresh tokens ask the grant register; a refresh on a worker that
    // has not seen this delete must wait for it (the review of #879).
    RevokingWrites.note('grant ' + held.id.slice(0, 8) + '… revoked');
    // WHO ENDED IT, for CAEP (#239): the client's DELETE acts for the person
    // who granted it (`user`); every other door is the console's or the
    // management API's (`admin`).
    const revoked = this.revokeIssued(held.id, function (): boolean {
      return true;
    }, 'grant revoked (' + via + ')',
    { initiatingEntity: entity || (via === 'client' ? 'user' : 'admin') },
    true);
    try {
      this.deps.audit().record({
        category: via === 'client' ? 'oauth' : 'admin',
        action: 'oauth2.grant-revoked', actor: String(actor || ''),
        target: held.clientId, outcome: 'success',
        summary: 'Grant ' + held.id.slice(0, 8) + '… of "' + held.clientId +
                 '" revoked by ' + via + ' — ' + revoked + ' token(s) ' +
                 'revoked with it (realm "' + String(realms.current().id) +
                 '").' });
    } catch (e: any) {
      log.debug("Caught in GrantManagement.revoke(): " +
                ((e && e.message) || e));
    }
    log.info('oauth2: grant ' + held.id.slice(0, 8) + '… of "' +
             held.clientId + '" revoked by ' + via + '; ' + revoked +
             ' token(s) revoked with it.');
    log.debug("Leaving GrantManagement.revoke(). " + revoked);
    return { ok: true, revoked: revoked, clientId: held.clientId };
  }

  // ---------------------------------------------------------------------------
  // THE CONSOLE'S AND `/admin-api`'s ONE ACT (rule 7): `revoke-grant`, as a
  // client's DELETE does it, recorded as the administrator's. `{ ok, message,
  // revoked }` or `{ ok: false, errors }` carrying its code.
  // ---------------------------------------------------------------------------
  /**
   * Performs the console's and `/admin-api`'s one act, `revoke-grant`, recorded
   * as the administrator's.
   *
   * @param body - the posted body, naming the action and the grant
   * @param ctx - `via` and `actor`
   * @returns `{ ok: true, message, revoked }`, or `{ ok: false, errors }`
   *   carrying its code
   */
  act(body: Json, ctx: Json): Json {
    const { log, errorCodes } = this.deps;
    const b = body || {};
    const action = String(b.action || '');
    log.debug("Entering GrantManagement.act(). " + action);
    if (action !== 'revoke-grant') {
      log.debug("Leaving GrantManagement.act(). Unknown action.");
      // error-code: none — marked on the result, the next line.
      return errorCodes.mark({ ok: false, errors: ['Unknown action "' +
        action + '". The one is: revoke-grant.'] }, 'STS-OAUTH-0673');
    }
    const grantId = String(b.grantId || b.grant_id || '').trim();
    const done = this.revoke(grantId, String((ctx && ctx.actor) || ''),
                             String((ctx && ctx.via) || 'console'));
    if (!done.ok) {
      log.debug("Leaving GrantManagement.act(). No such grant.");
      return errorCodes.mark({ ok: false, errors: ['No grant has the ' +
        'grant_id "' + grantId + '" in this realm.'] }, 'STS-OAUTH-0673');
    }
    log.debug("Leaving GrantManagement.act(). Revoked.");
    return { ok: true, revoked: done.revoked,
             message: 'The grant of "' + done.clientId + '" was revoked, ' +
                      'and ' + done.revoked + ' token(s) with it.' };
  }

  // The grant resource (draft "Query Status of a Grant").
  /**
   * Builds the grant resource the Grant Management API answers.
   *
   * @param record - the grant record
   * @returns the grant resource
   */
  resourceOf(record: Json): Json {
    this.deps.log.debug("Entering GrantManagement.resourceOf().");
    const scopes: Json = { scope: String(record.scope || '') };
    if (Array.isArray(record.resources) && record.resources.length) {
      scopes.resource = record.resources.slice(0);
    }
    const out: Json = { scopes: [scopes] };
    const claims: string[] = [];
    Object.keys(record.claims || {}).forEach(function (member: string) {
      Object.keys(record.claims[member] || {}).forEach(function (name) {
        if (claims.indexOf(name) < 0) {
          claims.push(name);
        }
      });
    });
    if (claims.length) {
      out.claims = claims;
    }
    if (Array.isArray(record.authorizationDetails) &&
        record.authorizationDetails.length) {
      out.authorization_details = record.authorizationDetails;
    }
    out.created_at = Math.floor(Number(record.createdAt) / 1000);
    out.last_updated = Math.floor(Number(record.updatedAt) / 1000);
    if (Number(record.expiresAt) > 0) {
      out.expires_at = Number(record.expiresAt);
    }
    if (record.updatedBy) {
      out.updated_by = record.updatedBy;
    }
    this.deps.log.debug("Leaving GrantManagement.resourceOf().");
    return out;
  }

  // The metadata members (draft "Authorization server's metadata").
  /**
   * Returns the authorization server metadata members for grant management: the
   * actions supported and the endpoint.
   *
   * @param base - the authorization server's base URL
   * @returns the metadata members
   */
  metadata(base: string): Json {
    this.deps.log.debug("Entering GrantManagement.metadata().");
    this.deps.log.debug("Leaving GrantManagement.metadata().");
    return { grant_management_actions_supported: SUPPORTED.slice(0),
             grant_management_endpoint: base + PATH };
  }

  // What the console and `/admin-api` list: every grant in the realm, the
  // newest first, optionally one client's. Never a token.
  //
  // THE TOKEN COUNTS IN ONE PASS (2026-10-22, #820). Each grant walked every
  // row of `issued` to count its own — grants times tokens, about a million
  // of each on 8081. The rows are counted by grant once, and each grant reads
  // its count from the map.
  //
  // `bare` leaves the grant resource off each row — `created_at` is still
  // set, for the order — so a caller that pages first can decorate only the
  // page it shows (`decorate()`), as `/admin-api/grants` does.
  /**
   * Lists every grant in the realm, newest first, never with a token.
   *
   * @param clientId - only this client's grants
   * @param options - `bare`: leave the grant resource off each row
   * @returns the grant rows
   */
  list(clientId?: string, options?: Json): Json[] {
    const { log } = this.deps;
    log.debug("Entering GrantManagement.list().");
    const bare = !!(options && options.bare);
    const counts = new Map<string, number>();
    issued.forEach(function (row: Json): void {
      if (row && row.grant) {
        const id = String(row.grant);
        counts.set(id, (counts.get(id) || 0) + 1);
      }
    });
    const out: Json[] = [];
    const self = this;
    grants.forEach(function (record: Json): void {
      if (record.ended) {
        return;
      }
      if (clientId && record.clientId !== clientId) {
        return;
      }
      const row: Json = { grantId: record.id, clientId: record.clientId,
                          subject: record.sub, generation: record.gen,
                          tokens: counts.get(String(record.id)) || 0 };
      if (bare) {
        row.created_at = Math.floor(Number(record.createdAt) / 1000);
        out.push(row);
        return;
      }
      out.push(Object.assign(row, self.resourceOf(record)));
    });
    out.sort(function (a: Json, b: Json): number {
      return Number(b.created_at) - Number(a.created_at);
    });
    log.debug("Leaving GrantManagement.list(). " + out.length);
    return out;
  }

  // A `bare` row of `list()` with its grant resource, as `list()` without
  // `bare` would have answered it: the grant read again by its id. A grant
  // gone since is answered as the bare row.
  /**
   * Adds the grant resource to one row `list(…, { bare: true })` answered.
   *
   * @param row - the bare row
   * @returns the row with its grant resource
   */
  decorate(row: Json): Json {
    const { log } = this.deps;
    log.debug("Entering GrantManagement.decorate().");
    const record = this.held(row && row.grantId);
    if (!record) {
      log.debug("Leaving GrantManagement.decorate(). Gone.");
      return Object.assign({}, row);
    }
    const out = Object.assign({ grantId: row.grantId, clientId: row.clientId,
                                subject: row.subject,
                                generation: row.generation,
                                tokens: row.tokens },
                              this.resourceOf(record));
    log.debug("Leaving GrantManagement.decorate().");
    return out;
  }

  // ---------------------------------------------------------------------------
  // THE PURGE (#49's rule: ejecting what expired is a job): rows of tokens
  // past their exp, and grants past their last token's.
  // ---------------------------------------------------------------------------
  /**
   * Purges token rows past their expiry and grants past their last token's. The
   * scheduler job's body. Each register is walked in slices, a turn of the
   * event loop between them (#704, `common/loop_slices.js`); the deletes
   * follow each walk, as before.
   *
   * @returns a promise of `{ summary }` for the scheduler
   */
  async purge(): Promise<Json> {
    const { log, now } = this.deps;
    log.debug("Entering GrantManagement.purge().");
    const at = now();
    const rows: string[] = [];
    await loopSlices.walkInSlices(issued.realmMap(),
      function (row: Json, jti: string): void {
        if (!row || Number(row.forget) <= at) {
          rows.push(jti);
        }
      });
    rows.forEach(function (jti: string): void {
      issued.delete(jti);
    });
    const skewS = Math.max(0, Number(this.deps.config.value(
      'oauth2.clockSkewS')));
    const gone: string[] = [];
    await loopSlices.walkInSlices(grants.realmMap(),
      function (record: Json, id: string): void {
        if (Number(record.expiresAt) > 0 &&
            (Number(record.expiresAt) + skewS) * 1000 <= at) {
          gone.push(id);
        }
      });
    gone.forEach(function (id: string): void {
      grants.delete(id);
    });
    log.debug("Leaving GrantManagement.purge(). " + rows.length + " rows, " +
              gone.length + " grants.");
    return { summary: rows.length + ' token row(s) and ' + gone.length +
             ' expired grant(s) removed' };
  }

  // ---------------------------------------------------------------------------
  // EVERY TOKEN OF A REVOKED GRANT IS ON THE STATUS LIST. `endedGrantOf()`
  // refuses them all in this cell, but the list is built from what was
  // REVOKED, and it is all another cell reads. So each run revokes every
  // token recorded under a revoked grant that the list does not hold yet.
  // They are reported to nobody: the grant's end was.
  //
  // EVERY RUN, NOT ONCE, AND BY NOBODY'S CLOCK (#1590). It waited until the
  // revocation was thirty seconds old by the revoking node's clock, swept
  // once and marked the grant swept. A node whose clock was ahead had it
  // swept before the late rows could arrive, and a row that arrived after
  // the sweep, from a node that was slow or cut off, was never listed: its
  // token was refused in the grant's cell and accepted in every other until
  // it expired. A run that finds every token listed writes nothing, and the
  // mark, which outlives every token, bounds what is asked. `swept` is still
  // merged, for a node on an older build, and read by nothing here.
  // ---------------------------------------------------------------------------
  /**
   * Revokes each token recorded under a revoked grant that the list of
   * revoked tokens does not hold yet. The scheduler job's body.
   *
   * @returns a promise of `{ summary }` for the scheduler
   */
  async sweepEnded(): Promise<Json> {
    const { log, now, stats, config } = this.deps;
    log.debug("Entering GrantManagement.sweepEnded().");
    // An expired token is refused by its `exp` everywhere; listing it would
    // only fill the list. EXPIRED MEANS PAST ITS SKEW TOO: a verifier
    // accepts a token `oauth2.clockSkewS` past its `exp`, and the leader's
    // clock may be ahead of that verifier's, so a token in its last moments
    // is still listed.
    const skewS = Math.max(0, Number(config.value('oauth2.clockSkewS')) || 0);
    const nowS = Math.floor(now() / 1000) - skewS;
    const due = new Set<string>();
    await loopSlices.walkInSlices(grants.realmMap(),
      function (record: Json, id: string): void {
        if (record && record.ended) {
          due.add(id);
        }
      });
    let revoked = 0;
    if (due.size) {
      const late: Array<[string, number]> = [];
      await loopSlices.walkInSlices(issued.realmMap(),
        function (row: Json, jti: string): void {
          if (row && due.has(String(row.grant)) &&
              Number(row.exp) > nowS && !stats.onRevokedList(jti)) {
            late.push([jti, Number(row.exp) || 0]);
          }
        });
      late.forEach(function (one: [string, number]): void {
        if (stats.revoke(one[0], 'grant revoked (minted meanwhile)',
                         { superseded: true }, one[1], true)) {
          revoked += 1;
        }
      });
    }
    log.debug("Leaving GrantManagement.sweepEnded(). " + revoked + ".");
    return { summary: revoked + ' late token(s) of ' + due.size +
             ' revoked grant(s) revoked' };
  }

  /**
   * Registers the two jobs on the scheduler, once.
   */
  scheduleJobs(): void {
    const { log, scheduler } = this.deps;
    const self = this;
    log.debug("Entering GrantManagement.scheduleJobs().");
    const s = scheduler();
    if (s.job(PURGE_JOB)) {
      log.debug("Leaving GrantManagement.scheduleJobs(). Registered.");
      return;
    }
    s.register({
      id: PURGE_JOB,
      title: 'Grant Management: expired grants',
      describe: 'Removes each OAuth grant whose last token has expired, and ' +
                'the record of each token minted under a grant once it ' +
                'expires (#142).',
      owner: 'oauth-oidc/grant_management.ts',
      kind: 'cluster', scope: 'realm', everyMs: function (): number {
        return 3600000;
      },
      manual: true,
      run: function (): Promise<Json> {
        return self.purge();
      }
    });
    s.register({
      id: ENDED_JOB,
      title: 'Grant Management: tokens of revoked grants',
      describe: 'Revokes each token still recorded as good under a revoked ' +
                'OAuth grant, so that the status list names it.',
      owner: 'oauth-oidc/grant_management.ts',
      kind: 'cluster', scope: 'realm', everyMs: function (): number {
        return OauthOidcProperties.ENDED_GRANT_SWEEP_MS;
      },
      manual: true,
      run: function (): Promise<Json> {
        return self.sweepEnded();
      }
    });
    log.debug("Leaving GrantManagement.scheduleJobs(). On the scheduler.");
  }

  // ===========================================================================
  // THE GRANT MANAGEMENT API: GET and DELETE /oauth2/grants/{grant_id}.
  // ===========================================================================

  // An RFC 6750 error, with the challenge a 401 or 403 carries.
  private apiError(res: Res, scheme: string, status: number, error: string,
                   description: string, extra?: string): void {
    const { log } = this.deps;
    log.debug("Entering GrantManagement.apiError(). " + status);
    if (status === HttpStatus.UNAUTHORIZED || status === HttpStatus.FORBIDDEN) {
      res.set('WWW-Authenticate', (scheme === 'dpop' ? 'DPoP' : 'Bearer') +
        ' error="' + error + '", error_description="' +
        description.replace(/[^\x20-\x7E]/g, '').replace(/"/g, "'") + '"' +
        (extra || ''));
    }
    res.status(status).type('application/json')
       .set('Cache-Control', 'no-store')
       .send(JSON.stringify({ error: error, error_description: description }));
    log.debug("Leaving GrantManagement.apiError().");
  }

  // One API call: the token checked, then the grant, then the act.
  /**
   * Answers one Grant Management API call: the access token checked, then the
   * grant, then the GET or DELETE.
   *
   * @param req - the request
   * @param res - the response
   */
  handle(req: Req, res: Res): void {
    const { log, errorCodes, stats } = this.deps;
    log.debug("Entering GrantManagement.handle(). " + req.method);
    res.set('Cache-Control', 'no-store');
    const presented = this.deps.dpop().presentedAccessToken(req, res,
      'the grant management endpoint', { actsForSubject: true });
    if (!presented) {
      log.debug("Leaving GrantManagement.handle(). No usable token.");
      return;
    }
    const scheme = String(presented.scheme || 'bearer');
    const claims = presented.claims || {};
    // A token revoked BY THE REVOCATION OF THE GRANT IN THE PATH, asking
    // about that grant, is told the grant is gone (section 6.6's 404) rather
    // than that it is unauthorised. Section 6.6 says the AS SHOULD revoke the
    // access tokens under a grant, and the token a client revoked with is one
    // of them — so the query a client makes next, to see the revocation
    // took, would otherwise meet a 401 that says nothing about the grant.
    // The OpenID conformance suite's query-and-revoke asks exactly that
    // (#176). It answers nothing but "not found" about the one grant the
    // token was minted under, and only once that grant no longer exists; a
    // token revoked for any other reason, or asking about any other grant,
    // is refused as before.
    const grantInPath = String((req.params || {}).grantId || '');
    const mintedUnder = claims.jti ? issued.get(String(claims.jti)) : null;
    if (presented.verified && claims.typ === 'Bearer' &&
        stats.isRevoked(claims.jti) && mintedUnder &&
        mintedUnder.grant === grantInPath && !this.held(grantInPath)) {
      errorCodes.mark(res, 'STS-OAUTH-0673');
      this.apiError(res, scheme, HttpStatus.NOT_FOUND, 'not_found',
                    'no grant has that ' +
                    'grant_id.');
      log.debug("Leaving GrantManagement.handle(). Revoked with its grant.");
      return;
    }
    if (!presented.verified || claims.typ !== 'Bearer' ||
        stats.isRevoked(claims.jti)) {
      errorCodes.mark(res, 'STS-OAUTH-0671');
      this.apiError(res, scheme, HttpStatus.UNAUTHORIZED, 'invalid_token',
                    'the grant ' +
                    'management endpoint needs an access token this ' +
                    'service issued, unrevoked.');
      log.debug("Leaving GrantManagement.handle(). The token.");
      return;
    }
    const wanted = req.method === 'DELETE' ? REVOKE_SCOPE : QUERY_SCOPE;
    const clientId = String(claims.client_id || '');
    const scopes = String(claims.scope || '').split(/\s+/);
    // #110: this service's own protected scope, asked again on every call,
    // so a client whose declaration was removed is cut off at once.
    if (scopes.indexOf(wanted) < 0 ||
        !this.deps.scopePolicy().declares(clientId, wanted)) {
      errorCodes.mark(res, 'STS-OAUTH-0672');
      this.apiError(res, scheme, HttpStatus.FORBIDDEN, 'insufficient_scope',
                    'this call ' +
                    'needs an access token with the ' + wanted + ' scope, ' +
                    'issued to a client that declares it.',
                    ', scope="' + wanted + '"');
      log.debug("Leaving GrantManagement.handle(). The scope.");
      return;
    }
    const grantId = String((req.params || {}).grantId || '');
    const held = this.held(grantId);
    if (!held) {
      errorCodes.mark(res, 'STS-OAUTH-0673');
      this.apiError(res, scheme, HttpStatus.NOT_FOUND, 'not_found',
                    'no grant has that ' +
                    'grant_id.');
      log.debug("Leaving GrantManagement.handle(). Unknown.");
      return;
    }
    if (held.clientId !== clientId) {
      errorCodes.mark(res, 'STS-OAUTH-0672');
      this.apiError(res, scheme, HttpStatus.FORBIDDEN, 'insufficient_scope',
                    'that grant ' +
                    'belongs to another client.');
      log.debug("Leaving GrantManagement.handle(). Another client's.");
      return;
    }
    if (req.method === 'DELETE') {
      this.revoke(grantId, clientId, 'client');
      res.status(HttpStatus.NO_CONTENT).end();
      log.debug("Leaving GrantManagement.handle(). Revoked.");
      return;
    }
    res.status(HttpStatus.OK).type('application/json')
       .send(JSON.stringify(this.resourceOf(held)));
    log.debug("Leaving GrantManagement.handle(). Answered.");
  }

  /**
   * Registers `GET` and `DELETE /oauth2/grants/{grant_id}`.
   *
   * @param app - the express app
   */
  registerRoutes(app: Json): void {
    const { log, errorCodes } = this.deps;
    const self = this;
    log.debug("Entering GrantManagement.registerRoutes().");
    const route = function (req: Req, res: Res): void {
      log.debug("Entering the grant management endpoint.");
      try {
        self.handle(req, res);
      } catch (e: any) {
        log.error(errorCodes.tag('STS-OAUTH-0674') + 'oauth2: the grant ' +
                  'management endpoint failed: ' + ((e && e.stack) || e));
        if (!res.headersSent) {
          errorCodes.mark(res, 'STS-OAUTH-0674');
          res.status(HttpStatus.INTERNAL_SERVER_ERROR).type('application/json')
             .send(JSON.stringify({ error: 'server_error' }));
        }
      }
      log.debug("Leaving the grant management endpoint.");
    };
    app.get(PATH + '/:grantId', route);
    app.delete(PATH + '/:grantId', route);
    log.debug("Leaving GrantManagement.registerRoutes().");
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2).
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<GrantManagement>(
  'oauth-oidc/grant_management',
  () => new GrantManagement(GrantManagement.defaultDeps()),
  function (instance: GrantManagement): void {
    instance.scheduleJobs();
  },
  helpers.log);

slot.buildNowUnlessDeferred();

// Installed when this module loads (rule 3e): `admin_stats` cannot require
// this module, which requires it.
stats.setEndedGrantCheck(GrantManagement.endedGrantOf);

/**
 * Grant Management for OAuth 2.0: the grant register and its API.
 *
 * The composition root builds the instance and calls `registerRoutes()`.
 *
 * @namespace
 */
export = {
  GrantManagement: GrantManagement,
  /**
   * Installs the instance the composition root built, and runs its wiring.
   * Refused once an instance is installed or a default built.
   *
   * @param instance - the instance every facade here forwards to
   */
  installInstance: (instance: GrantManagement): void =>
    slot.install(instance),
  /**
   * Tells where the instance in use came from.
   *
   * @returns `root`, `default` or `none`
   */
  instanceOrigin: (): string => slot.origin(),
  ACTIONS: ACTIONS,
  SUPPORTED: SUPPORTED,
  QUERY_SCOPE: QUERY_SCOPE,
  REVOKE_SCOPE: REVOKE_SCOPE,
  PATH: PATH,
  PURGE_JOB: PURGE_JOB,
  ENDED_JOB: ENDED_JOB,
  registerRoutes: slot.forward('registerRoutes'),
  requestRefusal: slot.forward('requestRefusal'),
  planFor: slot.forward('planFor'),
  redemptionRefusal: slot.forward('redemptionRefusal'),
  apply: slot.forward('apply'),
  noteIssued: slot.forward('noteIssued'),
  refreshRefusal: slot.forward('refreshRefusal'),
  current: slot.forward('current'),
  extend: slot.forward('extend'),
  revoke: slot.forward('revoke'),
  resourceOf: slot.forward('resourceOf'),
  metadata: slot.forward('metadata'),
  list: slot.forward('list'),
  decorate: slot.forward('decorate'),
  act: slot.forward('act'),
  purge: slot.forward('purge'),
  sweepEnded: slot.forward('sweepEnded')
};
