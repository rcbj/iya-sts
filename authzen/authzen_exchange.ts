// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: authzen_exchange.ts
//
// ===========================================================================
// THE AUTHZEN BINDING FOR OAUTH 2.0 TOKEN EXCHANGE, DIRECTION A: THIS
// SERVICE AS THE PDP ANOTHER AUTHORIZATION SERVER ASKS (#1181).
//
// The binding (OpenID AuthZEN WG, `authzen-oauth-token-exchange-1_0`, Draft
// 1) and the Token Issuance Profile it builds on
// (`authzen-oauth-token-issuance-1_0`) have an authorization server that is
// about to perform an RFC 8693 exchange ask a PDP, over
// `/access/v1/evaluations` with `execute_all`, three kinds of tuple:
//
//   THE SUBJECT GATE          subject = the exchange subject,
//                             action  = issue:<token type>:token_exchange,
//                             resource { type: audience, id: the target }
//   THE REQUESTING PARTY GATE the same, subject = the actor_token's party,
//                             else the authenticated client
//   SCOPE TUPLES              subject = the exchange subject (and, for a
//                             Txn-Token, the requesting party too),
//                             action  = one requested scope, verbatim,
//                             resource { type: protected_resource, id }
//
// with advisory `context`: `client_id`, `subject_token_type`,
// `actor_token_type`, selected claims of the subject token, its `act` and
// `may_act`, `cnf`, and the profile's `acr`, `amr`, `auth_time`, `jti`.
//
// **THIS SERVICE ALREADY DECIDES THAT QUESTION FOR ITS OWN EXCHANGES**, so
// the binding is a CONVERSION and nothing else (rcbj on #1181, 2026-10-30,
// decision 1 and its constraint): the tuples become the question
// `common/delegation_policy.ts` already puts to the issuance policy for a
// local RFC 8693 exchange — the same facts, gathered from the same entries,
// asked through the same `issuance_gate.checkExchange()`, decided by the same
// XACML rules (`xacml_templates.ts`'s EXCHANGE_ATTRIBUTE, or the realm's own
// issuance policy). There is NO second register of who may act for whom,
// and what a local RFC 8693, WS-Trust or Kerberos delegation decides does not
// change: the one addition there is an `authzen` member of the question that
// no other door sends, carried to the request so a policy CAN tell the two
// apart (`xacml_request.js`'s `exchange()`). A scope tuple is the per-scope
// questions a local exchange's scopes meet — `exchange` stage of the issuance
// policy (`exchange-widens-scope`, `exchange-permission-not-delegated`), the
// client's declaration (`scope_policy.ts`), and the subject's roles
// (`role_permissions.ts`) — asked without writing a narrowing row, because
// nothing here issues a token.
//
// **THE CONVERSION RULES ARE FIXED** (decision 2), like the five fixed
// AuthZEN members: `FIXED_RULES` below is the whole table, published on
// `docs/v1.2.0/authzen.md`, and `authzen_catalogue.ts` refuses a row naming any
// context member they read (BINDING_CONTEXT). A realm's catalogue may ADD
// rows — a `context.tenant` — and their attributes reach the exchange
// question beside the fixed facts.
//
// **ID-JAG AND TXN-TOKEN ARE IN SCOPE** (decision 3): `id_jag` and
// `txn_token` are registered token type short names here like the OAuth
// ones, an ID-JAG's gate tuples name the peer authorization server and its
// scope and authorization-detail tuples name the level-2 resources, and a
// Txn-Token's scope tuples for the requesting party are decided as that
// party's. A detail tuple is never added for that party: the binding's
// requesting-party exception is scopes on a Txn-Token only.
//
// **AUTHORIZATION-DETAIL TUPLES ARE THE SUBJECT'S CELLS** (#1201). One
// evaluation per RFC 9396 cell of a type this realm has declared. The
// resource type is the detail type, the resource id one location, and the
// action name an action, or `action:datatype` split on the LAST colon, or
// the reserved name `authorization_detail` when the cell names neither.
// `privileges` and `identifier` are not read. The cell is decided as a
// local exchange decides a detail — covered by the subject token's own
// `authorization_details` when the type's application enforces fine-grained
// authorization (`exchangeBoundProblem`), then that application's policy
// (`fineGrainedRefusal`) — and only for the exchange subject. The answer
// never returns a rewritten `authorization_details` array: the
// authorization server reassembles the cells it was permitted.
// `classify()` stays a pure reading of audience and protected_resource, so
// a type this realm has not declared, and a lone evaluation of one it has,
// with no gate in the batch, is an ordinary question.
//
// **THE RESPONSE MAY ONLY NARROW.** `context.issuance` on the subject gate
// carries `token_lifetime` (the subject token's remaining life and this
// realm's access-token lifetime for the client, the lesser) and, for a
// request naming no scope, `granted_scope` (the subject token's scope,
// narrowed by the same per-scope questions), and nothing else. The
// profile's `audience` and `claims` keys are never built: no fixed rule
// produces one (the review of #1201 chose to say so rather than invent a
// rule the ticket does not define). `shape()` is the last check over what
// leaves, and holds either key were one ever built: an audience only by
// being this gate's own resource id (an empty array withdraws the target),
// a claim only when the subject token already carries it and the value is
// narrower. Never `sub`, `aud`, `act` or `may_act`, and never a claim the
// profile reserves: a PDP that wrote `act` could fabricate a delegation
// history.
//
// **DEVELOPMENT MODE ANSWERS AS THE LOCAL TOKEN ENDPOINT WOULD ISSUE.** The
// issuance policy computes `enforced` from the mode, and a local exchange it
// refuses unenforced is issued with "would have been refused" on its row; so
// a gate the policy refused unenforced is `true` here, with STS-AUTHZEN-0110
// on the audit row saying what product would have answered. Product refuses.
//
// Direction B — this authorization server consulting an external PDP — is
// `authzen_external_pdp.ts` (#1200). This file stays direction A only.
// ===========================================================================

import helpers = require('../common/helpers');
import errorCodes = require('../common/error_codes');
import ownMembers = require('../common/own_members');
import catalogue = require('./authzen_catalogue');
import HttpStatus = require('../common/http_status');

const { log } = helpers;

type Json = any;

// THE TOKEN TYPE SHORT NAMES (the issuance profile's registry, and the
// binding's additions), each with the RFC 8693 token type URI it names.
const TOKEN_TYPES: Readonly<Record<string, string>> = Object.freeze({
  access_token: 'urn:ietf:params:oauth:token-type:access_token',
  refresh_token: 'urn:ietf:params:oauth:token-type:refresh_token',
  id_token: 'urn:ietf:params:oauth:token-type:id_token',
  jwt: 'urn:ietf:params:oauth:token-type:jwt',
  saml1: 'urn:ietf:params:oauth:token-type:saml1',
  saml2: 'urn:ietf:params:oauth:token-type:saml2',
  id_jag: 'urn:ietf:params:oauth:token-type:id-jag',
  txn_token: 'urn:ietf:params:oauth:token-type:txn_token'
});

// The grant segment this binding applies to, and its grant type.
const GRANT = 'token_exchange';
const GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:token-exchange';

// A gate action: `issue:<token type>:<grant>`, each a registered short name
// (`[a-z][a-z0-9_]{0,20}`, the profile's portability bound).
const GATE_ACTION = /^issue:([a-z][a-z0-9_]{0,20}):([a-z][a-z0-9_]{0,20})$/;

// The two resource types, and the three subject types, of the registry.
const GATE_RESOURCE = 'audience';
const SCOPE_RESOURCE = 'protected_resource';
const SUBJECT_TYPES = Object.freeze(['user', 'client', 'workload']);

// The capability the metadata advertises while the binding is on.
const CAPABILITY = 'urn:openid:authzen:capability:token-issuance';

// The JSON type of each context member the fixed rules read (the profile's
// single-type rule). `subject_token` is an object of validated claims.
const CONTEXT_TYPES: Readonly<Record<string, string>> = Object.freeze({
  client_id: 'string',
  acr: 'string',
  amr: 'strings',
  auth_time: 'integer',
  cnf: 'object',
  jti: 'string',
  subject_token_type: 'string',
  actor_token_type: 'string',
  subject_token: 'object',
  act: 'object',
  may_act: 'object'
});

// The subject token claims a fixed rule reads, and their types. Any other
// claim is advisory and ignored, as the binding says of an unknown key.
const SUBJECT_TOKEN_CLAIMS: Readonly<Record<string, string>> = Object.freeze({
  iss: 'string',
  aud: 'string-or-strings',
  client_id: 'string',
  azp: 'string',
  scope: 'string',
  exp: 'integer',
  // The bound a detail cell is held to. Read, never echoed.
  authorization_details: 'objects'
});

// Claim names `context.issuance.claims` must not set (the Token Issuance
// Profile). `aud` is this list; the shaping key is `audience`, a different
// member, and it is not a claim.
const RESERVED_CLAIMS = Object.freeze(['iss', 'iat', 'jti', 'sub', 'aud',
  'exp', 'nbf', 'scope', 'client_id', 'cnf', 'act', 'authorization_details',
  'may_act']);

// The deepest `act` chain read; deeper is refused as malformed.
const MAX_ACT_DEPTH = 32;

// WHICH GATE A REFUSAL IS ABOUT. The policy's refusal kinds
// (`delegation_policy.ts`'s REFUSAL_ATTRIBUTE and sentences): what the
// subject and the target are refuse the SUBJECT gate — whether a token of
// this kind may exist for this subject and target at all — and what the
// requesting party may do refuses ITS gate. `subject` (protected, or outside
// the actor's subject groups) and a realm policy's own `policy` are about
// the pair, and refuse both. The binding has the AS fail on either and tell
// the client neither, so the split is for the operator's audit row.
const SUBJECT_REFUSALS = Object.freeze(['authority', 'unregistered-target',
                                        'no-target', 'targets']);
const PARTY_REFUSALS = Object.freeze(['intermediary', 'semantics', 'target',
                                      'may-act']);

// THE FIXED CONVERSION RULES (decision 2), as published. Each is a rule of
// this file, and `docs/v1.2.0/authzen.md`'s table is this one;
// `tests/authzen_token_exchange.js` F holds the two together.
const FIXED_RULES = Object.freeze([
  { member: 'resource.type = audience, action.name = ' +
            'issue:<type>:token_exchange',
    rule: 'a GATE tuple. The first one for a target is the subject gate; ' +
          'one naming another subject for the same target and type is the ' +
          'requesting party gate; a third subject is refused' },
  { member: 'resource.type = audience, action.name = issue:<type>:<grant>',
    rule: 'any other grant, or a token type not registered: decided false ' +
          '(this PDP decides the token-exchange gate only)' },
  { member: 'resource.type = protected_resource',
    rule: 'a SCOPE tuple: action.name is the scope, verbatim; decided only ' +
          'beside a token-exchange gate in the same batch, and only for the ' +
          'exchange subject (or, for txn_token, the requesting party)' },
  { member: 'resource.type = a declared authorization_details type',
    rule: 'an AUTHORIZATION-DETAIL tuple, one cell: decided only beside a ' +
          'token-exchange gate in the same batch, and only for the ' +
          'exchange subject. A type this realm has not declared, and ' +
          'audience or protected_resource, is not this tuple' },
  { member: 'action.name of an authorization-detail tuple',
    rule: 'the cell\'s action, or action:datatype split on the last ' +
          'colon; the reserved name authorization_detail means the cell ' +
          'names neither. privileges and identifier are not read' },
  { member: '<type> of the gate action',
    rule: 'the token type short name: access_token, refresh_token, ' +
          'id_token, jwt, saml1, saml2, id_jag, txn_token; sent as ' +
          'urn:sts:xacml:authzen:token-type' },
  { member: 'subject (subject gate)',
    rule: 'the exchange subject: the access-subject of the exchange ' +
          'question, a person by name or urn:uuid subject, an application ' +
          'by identifier or client_id (urn:sts:client:<id> is <id>)' },
  { member: 'subject (requesting party gate)',
    rule: 'the actor: the intermediary-subject of the exchange question; ' +
          'with no requesting party gate, the subject itself (the gates ' +
          'coincide)' },
  { member: 'subject.type',
    rule: 'user, client or workload, else 400; sent as ' +
          'urn:sts:xacml:authzen:subject-type on each party' },
  { member: 'resource.id (gate)',
    rule: 'the one target R, resolved as a local exchange\'s audience is' },
  { member: 'context.subject_token.aud, .client_id, .azp',
    rule: 'S, the application the subject token was issued for, in that ' +
          'order, as a local exchange reads its subject_token' },
  { member: 'context.may_act',
    rule: 'may-act-present, and may-act-names-actor compared with the ' +
          'requesting party (sub, and iss where the claim has one); never ' +
          'a permit by itself' },
  { member: 'context.act',
    rule: 'its depth, as urn:sts:xacml:authzen:act-depth' },
  { member: 'context.subject_token_type, context.actor_token_type',
    rule: 'verbatim, as urn:sts:xacml:authzen:subject-token-type and ' +
          '...:actor-token-type' },
  { member: 'context.subject_token.scope',
    rule: 'what a scope tuple may not widen (exchange stage), and the set ' +
          'granted_scope narrows when the request names no scope' },
  { member: 'context.subject_token.exp',
    rule: 'the ceiling on token_lifetime; none left is a false subject gate' },
  { member: 'context.subject_token.authorization_details',
    rule: 'the bound a detail cell of an enforcing type must be covered ' +
          'by; absent, or a subject token not issued here, and the cell ' +
          'is false. Never copied into the answer' },
  { member: 'context.subject_token.iss',
    rule: 'whether the subject token was issued here, which is what makes ' +
          'its authorization_details a bound; compared with this realm\'s ' +
          'issuer and not re-verified' },
  { member: 'context.client_id',
    rule: 'the client whose declared scopes a scope tuple is held to, and ' +
          'whose access-token lifetime bounds token_lifetime' },
  { member: 'context.cnf, .acr, .amr, .auth_time, .jti',
    rule: 'read for their type only; no rule decides on them' },
  { member: 'exchange_semantics',
    rule: 'not sent: the policy chooses by its precedence, as for a local ' +
          'exchange that named none' },
  { member: 'urn:sts:xacml:protocol',
    rule: 'OAuth 2.0, the act\'s protocol, so one policy decides both; the ' +
          'trusted urn:sts:xacml:authzen:caller tells this one apart' }
]);

// What `classify()` answers.
interface Kind {
  kind: string;
  tokenType: string;
}

// One gate group: a target and a token type, its two parties, and the
// decision once made.
interface Group {
  key: string;
  audience: string;
  tokenType: string;
  subject: { type: string; id: string };
  party: { type: string; id: string } | null;
  decided: Json | null;
}

// One item's place in the batch.
interface Entry {
  kind: string;
  tokenType: string;
  group: Group | null;
}

// What `plan()` answers.
interface Plan {
  // The authorization server's base as the AuthZEN request reached this
  // realm (`helpers.baseUrlOf(req, 'oauth-oidc')`), the base the token
  // endpoint names itself from on the main listener (#1201's review).
  // Absent for a plan built without a request.
  asBase?: string;
  entries: Entry[];
  groups: Group[];
  hasScopes: boolean;
  exchangeSubject: { type: string; id: string } | null;
  txnParties: string[];
  scopeCache: Record<string, Json>;
}

// The fixed context, read.
interface Fixed {
  clientId: string;
  subjectTokenType: string;
  actorTokenType: string;
  subjectToken: Json;
  act: Json;
  actDepth: number;
  mayAct: Json;
  supplied: string[];
}

// What one item is answered.
interface Answer {
  decision: boolean;
  code: string;
  why: string;
  issuance: Json | null;
  semantics: string;
  decidedBy: string;
  xacmlDecision: string;
  // A fine-grained authorization fault is not a decision: the HTTP result
  // is STS-AUTHZEN-0046 and the audit row carries the STS-FGA code.
  fault: boolean;
  status: number;
  httpCode: string;
}

interface ExchangeDeps {
  log: typeof log;
  config: { value(key: string): any };
  mode: { current(): string };
  applications: Json;
  delegation: Json;
  gate: Json;
  scopeVerdicts: Json;
  scopePolicy: Json;
  rolePermissions: Json;
  loadOauth2(): Json;
  loadAuthorizationDetails(): Json;
  loadJwt(): Json;
  loadListenerMap(): Json;
  loadRealms(): Json;
  nowSec(): number;
}

/**
 * The token-exchange binding: which tuples it reads, the fixed conversion,
 * and each tuple's answer from the questions a local exchange asks.
 */
class AuthzenTokenExchange {
  /**
   * Builds the binding over its dependencies.
   *
   * @param deps - the logger, settings, mode, application registry, the
   *   delegation policy, the issuance gate, the scope verdicts, the scope
   *   policy, the role permissions, the authorization server, the
   *   authorization details, the access-token issuer, the listener map,
   *   the realms and the clock
   */
  constructor(private readonly deps: ExchangeDeps) {
    deps.log.debug("Entering AuthzenTokenExchange.constructor().");
    deps.log.debug("Leaving AuthzenTokenExchange.constructor().");
  }

  /**
   * The dependencies built from the real modules. Every one is a library
   * the token endpoint already loaded, so each require is a cache hit.
   *
   * @returns the dependencies
   */
  static defaultDeps(): ExchangeDeps {
    log.debug("Entering AuthzenTokenExchange.defaultDeps().");
    log.debug("Leaving AuthzenTokenExchange.defaultDeps().");
    return {
      log: log,
      config: require('../common/config'),
      mode: require('../common/mode'),
      applications: require('../common/applications'),
      delegation: require('../common/delegation_policy'),
      gate: require('../common/issuance_gate'),
      scopeVerdicts: require('../xacml/xacml_scope_verdicts'),
      scopePolicy: require('../common/scope_policy'),
      rolePermissions: require('../common/role_permissions'),
      loadOauth2: function (): Json {
        log.debug("Entering loadOauth2().");
        log.debug("Leaving loadOauth2().");
        return require('../oauth-oidc/oauth2');
      },
      // Lazy, and only from a detail cell or the issuer comparison: a
      // require here at load would be a cycle through the token endpoint,
      // and a batch that is not the binding's never loads them.
      loadAuthorizationDetails: function (): Json {
        log.debug("Entering loadAuthorizationDetails().");
        log.debug("Leaving loadAuthorizationDetails().");
        return require('../oauth-oidc/authorization_details');
      },
      loadJwt: function (): Json {
        log.debug("Entering loadJwt().");
        log.debug("Leaving loadJwt().");
        return require('../oauth-oidc/jwt_access_token');
      },
      loadListenerMap: function (): Json {
        log.debug("Entering loadListenerMap().");
        log.debug("Leaving loadListenerMap().");
        return require('../common/listener_map');
      },
      loadRealms: function (): Json {
        log.debug("Entering loadRealms().");
        log.debug("Leaving loadRealms().");
        return require('../common/realms');
      },
      nowSec: helpers.nowSec
    };
  }

  /**
   * Whether the binding answers in this realm (`authzen.tokenExchange`).
   *
   * @returns true while it is on
   */
  enabled(): boolean {
    const { log, config } = this.deps;
    log.debug("Entering AuthzenTokenExchange.enabled().");
    log.debug("Leaving AuthzenTokenExchange.enabled().");
    return config.value('authzen.tokenExchange') === true;
  }

  /**
   * What kind of tuple a request is, by the fixed rules: a token-exchange
   * gate, another gate, a scope tuple, or none of the binding's.
   *
   * @param body - one evaluation request, defaults merged
   * @returns `{ kind, tokenType }`; kind is `gate`, `other-gate`,
   *   `unregistered-gate`, `scope` or ''
   */
  static classify(body: unknown): Kind {
    log.debug("Entering AuthzenTokenExchange.classify().");
    const given: Json = body && typeof body === 'object' ? body : {};
    const resource = given.resource && typeof given.resource === 'object'
      ? given.resource : {};
    const action = given.action && typeof given.action === 'object'
      ? given.action : {};
    const type = typeof resource.type === 'string' ? resource.type : '';
    const out: Kind = { kind: '', tokenType: '' };
    if (type === SCOPE_RESOURCE) {
      out.kind = 'scope';
    } else if (type === GATE_RESOURCE) {
      const parts = GATE_ACTION.exec(typeof action.name === 'string'
        ? action.name : '');
      if (parts) {
        out.tokenType = parts[1];
        out.kind = parts[2] !== GRANT ? 'other-gate'
          : (Object.prototype.hasOwnProperty.call(TOKEN_TYPES, parts[1])
            ? 'gate' : 'unregistered-gate');
      }
    }
    log.debug("Leaving AuthzenTokenExchange.classify(). " +
              (out.kind || 'Not the binding\'s.'));
    return out;
  }

  /**
   * Plans a batch: each item's kind, the gate groups (one per target and
   * token type) with their two parties, and the exchange subject the scope
   * tuples must name. Answers every item `''` while the binding is off.
   *
   * @param bodies - the items, defaults merged; a null is not an object
   * @returns the plan
   */
  plan(bodies: unknown[]): Plan {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AuthzenTokenExchange.plan(). " + bodies.length);
    const out: Plan = { entries: [], groups: [], hasScopes: false,
                        exchangeSubject: null, txnParties: [],
                        scopeCache: {} };
    const on = self.enabled();
    // One lookup for the batch. A throw is logged once and treated as no
    // declarations: failing every ordinary evaluation would turn a registry
    // problem into a 500 for questions that are not detail tuples.
    let declared: Json | null = null;
    let declaredFailed = false;
    const declaredOf = function (): Json {
      log.debug("Entering declaredOf().");
      if (declared || declaredFailed) {
        log.debug("Leaving declaredOf(). Kept.");
        return declared || {};
      }
      try {
        declared = self.deps.loadAuthorizationDetails().declaredTypes() ||
          {};
      } catch (e) {
        log.debug("Caught in AuthzenTokenExchange.plan(): " +
                  ((e && e.message) || e));
        declaredFailed = true;
        declared = {};
        log.error(errorCodes.tag('STS-AUTHZEN-0131') + 'authzen: the ' +
          'authorization-detail types could not be read while planning a ' +
          'token-exchange batch, so no detail tuple is recognized.');
      }
      log.debug("Leaving declaredOf().");
      return declared || {};
    };
    const subjectOf = function (body: Json): { type: string; id: string } {
      log.debug("Entering subjectOf().");
      const s = body && body.subject && typeof body.subject === 'object'
        ? body.subject : {};
      log.debug("Leaving subjectOf().");
      return { type: String(s.type || ''), id: String(s.id || '') };
    };
    const resourceTypeOf = function (body: Json): string {
      log.debug("Entering resourceTypeOf().");
      const resource = body && body.resource &&
        typeof body.resource === 'object' ? body.resource : {};
      log.debug("Leaving resourceTypeOf().");
      return typeof resource.type === 'string' ? resource.type : '';
    };
    bodies.forEach(function (body: Json) {
      const kind = on ? AuthzenTokenExchange.classify(body)
                      : { kind: '', tokenType: '' };
      const entry: Entry = { kind: kind.kind, tokenType: kind.tokenType,
                             group: null };
      // A declared type, and only then: audience and protected_resource
      // stay gates and scopes even if a realm declared a type of that
      // name, and classify() has already named those.
      if (on && kind.kind === '') {
        const type = resourceTypeOf(body);
        if (type && type !== GATE_RESOURCE && type !== SCOPE_RESOURCE &&
            ownMembers.has(declaredOf(), type)) {
          entry.kind = 'detail';
        }
      }
      if (kind.kind === 'gate') {
        const audience = String(body.resource.id || '');
        const key = audience + '\u0000' + kind.tokenType;
        const subject = subjectOf(body);
        let group = out.groups.filter(function (one: Group) {
          return one.key === key;
        })[0];
        if (!group) {
          group = { key: key, audience: audience, tokenType: kind.tokenType,
                    subject: subject, party: null, decided: null };
          out.groups.push(group);
          if (!out.exchangeSubject) {
            out.exchangeSubject = subject;
          }
          entry.kind = 'subject-gate';
        } else if (subject.id === group.subject.id &&
                   subject.type === group.subject.type) {
          // The same subject gate asked twice is the same question.
          entry.kind = 'subject-gate';
        } else if (!group.party) {
          group.party = subject;
          entry.kind = 'party-gate';
          if (kind.tokenType === 'txn_token') {
            out.txnParties.push(subject.type + '\u0000' + subject.id);
          }
        } else if (subject.id === group.party.id &&
                   subject.type === group.party.type) {
          entry.kind = 'party-gate';
        } else {
          entry.kind = 'extra-gate';
        }
        entry.group = group;
      } else if (kind.kind === 'scope') {
        out.hasScopes = true;
      }
      out.entries.push(entry);
    });
    // THE SCOPE AND DETAIL TUPLES, once every gate is known. A detail with
    // no gate in the batch is an ordinary evaluation again (kind ''), so a
    // binding member on it is still STS-AUTHZEN-0101. There is no
    // party-detail: the requesting party is a scope exception, and only
    // for a Txn-Token.
    out.entries.forEach(function (entry: Entry, i: number) {
      const subject = subjectOf(bodies[i]);
      const same = !!out.exchangeSubject &&
        subject.id === out.exchangeSubject.id &&
        subject.type === out.exchangeSubject.type;
      if (entry.kind === 'scope') {
        if (!out.exchangeSubject) {
          entry.kind = 'orphan-scope';
        } else if (same) {
          entry.kind = 'subject-scope';
        } else if (out.txnParties.indexOf(subject.type + '\u0000' +
                                          subject.id) >= 0) {
          entry.kind = 'party-scope';
        } else {
          entry.kind = 'stranger-scope';
        }
      } else if (entry.kind === 'detail') {
        if (!out.exchangeSubject) {
          entry.kind = '';
        } else if (same) {
          entry.kind = 'subject-detail';
        } else {
          entry.kind = 'stranger-detail';
        }
      }
    });
    log.debug("Leaving AuthzenTokenExchange.plan(). " + out.groups.length +
              " gate group(s).");
    return out;
  }

  /**
   * Says why a request's context names a member the binding reads although
   * the request is not one of the binding's tuples, or the binding is off.
   *
   * @param body - one evaluation request
   * @param on - whether the binding is on
   * @returns the refusal message, or ''
   */
  static strayContext(body: unknown, on: boolean): string {
    log.debug("Entering AuthzenTokenExchange.strayContext().");
    const given: Json = body && typeof body === 'object' ? body : {};
    const context = given.context && typeof given.context === 'object' &&
      !Array.isArray(given.context) ? given.context : {};
    const named = catalogue.BINDING_CONTEXT.filter(function (key: string) {
      return context[key] !== undefined;
    })[0];
    if (!named) {
      log.debug("Leaving AuthzenTokenExchange.strayContext(). None.");
      return '';
    }
    log.debug("Leaving AuthzenTokenExchange.strayContext(). " + named);
    return 'context.' + named + ' is read by the OAuth token-exchange ' +
      'binding\'s fixed rules, and only on its gate, scope and ' +
      'authorization-detail tuples (resource.type audience, ' +
      'protected_resource, or a declared authorization_details type ' +
      'beside a gate)' +
      (on ? '.' : '; the binding is off in this realm ' +
                  '(authzen.tokenExchange).');
  }

  /**
   * Reads the context members the fixed rules read, each by its one JSON
   * type, and answers the request without them for the catalogue's reader.
   *
   * @param body - one evaluation request of the binding's
   * @returns `{ fixed, rest }`, or `{ refusal }` (STS-AUTHZEN-0100)
   */
  static readContext(body: unknown): { fixed?: Fixed; rest?: Json;
                                       refusal?: string } {
    log.debug("Entering AuthzenTokenExchange.readContext().");
    const given: Json = body && typeof body === 'object' ? body : {};
    const context = given.context && typeof given.context === 'object' &&
      !Array.isArray(given.context) ? given.context : null;
    const isObject = function (value: unknown): boolean {
      log.debug("Entering isObject().");
      log.debug("Leaving isObject().");
      return !!value && typeof value === 'object' && !Array.isArray(value);
    };
    const typed = function (type: string, value: unknown): boolean {
      log.debug("Entering typed(). " + type);
      let ok: boolean;
      switch (type) {
        case 'string':
          ok = typeof value === 'string' && value.length <= 2048;
          break;
        case 'strings':
          ok = Array.isArray(value) && value.length <= 64 &&
            value.every(function (one: unknown) {
              return typeof one === 'string' && one.length <= 256;
            });
          break;
        case 'string-or-strings':
          ok = typed('string', value) || typed('strings', value);
          break;
        case 'integer':
          ok = typeof value === 'number' && Number.isSafeInteger(value);
          break;
        case 'objects':
          ok = Array.isArray(value) && value.length <= 64 &&
            value.every(function (one: unknown) {
              return isObject(one);
            });
          break;
        default:
          ok = isObject(value);
          break;
      }
      log.debug("Leaving typed().");
      return ok;
    };
    const fixed: Fixed = { clientId: '', subjectTokenType: '',
                           actorTokenType: '', subjectToken: {}, act: null,
                           actDepth: 0, mayAct: null, supplied: [] };
    const rest: Json = Object.assign({}, given);
    if (!context) {
      log.debug("Leaving AuthzenTokenExchange.readContext(). No context.");
      return { fixed: fixed, rest: rest };
    }
    const keys = Object.keys(CONTEXT_TYPES);
    for (let i = 0; i < keys.length; i += 1) {
      const key = keys[i];
      const value = context[key];
      if (value === undefined) {
        continue;
      }
      if (!typed(CONTEXT_TYPES[key], value)) {
        log.debug("Leaving AuthzenTokenExchange.readContext(). " + key);
        return { refusal: 'context.' + key + ' must be ' +
          ({ string: 'a string', strings: 'an array of strings',
             integer: 'a whole number', object: 'a JSON object' } as Json)[
            CONTEXT_TYPES[key]] + ' (the token-exchange binding gives each ' +
          'of its context keys one JSON type).' };
      }
      fixed.supplied.push('context.' + key);
    }
    const token = context.subject_token || {};
    const claims = Object.keys(SUBJECT_TOKEN_CLAIMS);
    for (let j = 0; j < claims.length; j += 1) {
      const claim = claims[j];
      if (token[claim] !== undefined &&
          !typed(SUBJECT_TOKEN_CLAIMS[claim], token[claim])) {
        log.debug("Leaving AuthzenTokenExchange.readContext(). " +
                  "subject_token." + claim);
        const claimType = SUBJECT_TOKEN_CLAIMS[claim];
        const claimPhrase = claimType === 'integer' ? 'a whole number'
          : (claimType === 'string' ? 'a string'
            : (claimType === 'objects' ? 'an array of JSON objects'
              : 'a string or an array of strings'));
        return { refusal: 'context.subject_token.' + claim + ' must be ' +
          claimPhrase + '.' };
      }
    }
    let depth = 0;
    let link = context.act;
    while (isObject(link)) {
      depth += 1;
      if (depth > MAX_ACT_DEPTH) {
        log.debug("Leaving AuthzenTokenExchange.readContext(). Too deep.");
        return { refusal: 'context.act is nested more than ' + MAX_ACT_DEPTH +
                          ' deep.' };
      }
      link = link.act;
    }
    if (context.may_act !== undefined &&
        typeof context.may_act.sub !== 'string') {
      log.debug("Leaving AuthzenTokenExchange.readContext(). may_act.sub.");
      return { refusal: 'context.may_act must carry sub, a string (RFC ' +
                        '8693 section 4.4).' };
    }
    fixed.clientId = String(context.client_id || '');
    fixed.subjectTokenType = String(context.subject_token_type || '');
    fixed.actorTokenType = String(context.actor_token_type || '');
    fixed.subjectToken = token;
    fixed.act = context.act || null;
    fixed.actDepth = depth;
    fixed.mayAct = context.may_act || null;
    const others: Json = {};
    Object.keys(context).forEach(function (key: string) {
      if (catalogue.BINDING_CONTEXT.indexOf(key) < 0) {
        others[key] = context[key];
      }
    });
    if (Object.keys(others).length) {
      rest.context = others;
    } else {
      delete rest.context;
    }
    log.debug("Leaving AuthzenTokenExchange.readContext().");
    return { fixed: fixed, rest: rest };
  }

  /**
   * A party's name as `delegation_policy.ts` is asked about it: a client's
   * subject `urn:sts:client:<id>` is its client_id, as the token endpoint
   * hands it.
   *
   * @param id - the tuple's subject.id
   * @returns the name
   */
  static partyName(id: string): string {
    log.debug("Entering AuthzenTokenExchange.partyName().");
    const given = String(id || '');
    log.debug("Leaving AuthzenTokenExchange.partyName().");
    return /^urn:sts:client:./.test(given)
      ? given.slice('urn:sts:client:'.length) : given;
  }

  /**
   * The question `delegation_policy.decide()` is asked for one gate group,
   * as the token endpoint would ask it for the same exchange
   * (`oauth2.ts`'s token exchange): the protocol, no requested semantics,
   * the actor, the subject, S's candidates, the one target and may_act —
   * and the `authzen` facts no other door sends.
   *
   * @param group - the gate group
   * @param fixed - the fixed context
   * @param evaluation - the subject gate as `authzen_map.ts` read it
   * @param trusted - `{ caller, application }`
   * @returns the question
   */
  questionFor(group: Group, fixed: Fixed, evaluation: Json,
              trusted: Json): Json {
    const { log, delegation } = this.deps;
    log.debug("Entering AuthzenTokenExchange.questionFor().");
    const party = group.party || group.subject;
    const actorName = AuthzenTokenExchange.partyName(party.id);
    const token = fixed.subjectToken || {};
    const audiences = Array.isArray(token.aud) ? token.aud.map(String)
      : (token.aud ? [String(token.aud)] : []);
    // The requesting party in both of a client's spellings, the token
    // endpoint's `actorIdentity` reason: a may_act naming the bare client_id
    // or its subject names the same client.
    const aliases = [actorName, 'urn:sts:client:' + actorName]
      .filter(function (one: string) {
        return one !== party.id;
      });
    const mayActNamesActor = !!fixed.mayAct &&
      delegation.mayActNames(fixed.mayAct, { sub: party.id, iss: '',
                                             aliases: aliases });
    const question = {
      protocol: 'OAuth 2.0',
      requested: '',
      actor: actorName,
      subject: AuthzenTokenExchange.partyName(group.subject.id),
      source: audiences.concat([String(token.client_id || ''),
                                String(token.azp || '')]),
      targets: group.audience ? [group.audience] : [],
      targetKind: 'audience',
      mayActPresent: !!fixed.mayAct,
      mayActNamesActor: mayActNamesActor,
      authzen: {
        caller: String(trusted.caller || ''),
        application: String(trusted.application || ''),
        subjectType: group.subject.type,
        actorType: party.type,
        tokenType: group.tokenType,
        subjectTokenType: fixed.subjectTokenType,
        actorTokenType: fixed.actorTokenType,
        actDepth: fixed.actDepth,
        supplied: (evaluation.supplied || []).concat(fixed.supplied),
        attributes: evaluation.attributes || []
      }
    };
    log.debug("Leaving AuthzenTokenExchange.questionFor().");
    return question;
  }

  /**
   * Decides one gate group once: the delegation question, then what the
   * subject gate may carry in `context.issuance`.
   *
   * @param plan - the batch's plan
   * @param group - the gate group
   * @param fixed - the fixed context
   * @param evaluation - the gate as `authzen_map.ts` read it
   * @param trusted - `{ caller, application }`
   * @returns the group's decision, kept on the group
   */
  decideGroup(plan: Plan, group: Group, fixed: Fixed, evaluation: Json,
              trusted: Json): Json {
    const self = this;
    const { log, delegation } = this.deps;
    log.debug("Entering AuthzenTokenExchange.decideGroup().");
    if (group.decided) {
      log.debug("Leaving AuthzenTokenExchange.decideGroup(). Kept.");
      return group.decided;
    }
    const question = self.questionFor(group, fixed, evaluation, trusted);
    const decision = delegation.decide(question);
    const out: Json = { decision: decision, question: question,
                        expired: false, issuance: null };
    const passes = decision.allowed || !decision.enforced;
    if (passes) {
      const shaped = self.issuance(plan, group, fixed);
      out.expired = shaped.expired;
      out.issuance = shaped.issuance;
    }
    group.decided = out;
    log.debug("Leaving AuthzenTokenExchange.decideGroup(). " +
              (decision.allowed ? 'Allowed.' : 'Refused: ' +
               decision.refusal));
    return out;
  }

  /**
   * What the subject gate's `context.issuance` carries: `token_lifetime`
   * (the lesser of the subject token's remaining life and this realm's
   * access-token lifetime for the client, for an access token) and, for a
   * request naming no scope, `granted_scope` (the subject token's scope,
   * narrowed by the per-scope questions). Each only NARROWS what the AS
   * would otherwise grant; nothing else is ever written.
   *
   * @param plan - the batch's plan
   * @param group - the gate group
   * @param fixed - the fixed context
   * @returns `{ issuance, expired }`; issuance null when there is nothing
   */
  issuance(plan: Plan, group: Group, fixed: Fixed): { issuance: Json;
                                                      expired: boolean } {
    const self = this;
    const { log, applications, config, nowSec } = this.deps;
    log.debug("Entering AuthzenTokenExchange.issuance().");
    const token = fixed.subjectToken || {};
    const ceilings: number[] = [];
    if (typeof token.exp === 'number') {
      const left = token.exp - nowSec();
      if (left <= 0) {
        log.debug("Leaving AuthzenTokenExchange.issuance(). Expired.");
        return { issuance: null, expired: true };
      }
      ceilings.push(left);
    }
    if (group.tokenType === 'access_token') {
      const client = fixed.clientId ||
        (group.party ? AuthzenTokenExchange.partyName(group.party.id) : '');
      let ttl = 0;
      try {
        ttl = Number(applications.settingFor(client, 'oauth2.accessTokenTtlS',
                                             config)) || 0;
      } catch (e) {
        log.debug("Caught in AuthzenTokenExchange.issuance(): " +
                  ((e && e.message) || e));
        ttl = 0;
      }
      if (ttl > 0) {
        ceilings.push(ttl);
      }
    }
    const out: Json = {};
    if (ceilings.length) {
      out.token_lifetime = Math.floor(Math.min.apply(null, ceilings));
    }
    // A REQUEST NAMING NO SCOPE: the profile's "permit, and grant this set",
    // from the set a local exchange would carry forward — the subject
    // token's scope — narrowed by the same questions a scope tuple meets.
    // A subject token with no scope claim leaves it out, and the AS falls
    // back to its own defaults, the profile's safe degradation.
    if (!plan.hasScopes && typeof token.scope === 'string') {
      const asked = token.scope.split(/\s+/).filter(Boolean);
      const verdicts = self.scopeVerdicts(plan, group.subject, fixed, asked,
                                          true);
      out.granted_scope = asked.filter(function (one: string) {
        const verdict = ownMembers.read(verdicts, one);
        return verdict && verdict.keep;
      }).join(' ');
    }
    log.debug("Leaving AuthzenTokenExchange.issuance().");
    return { issuance: Object.keys(out).length ? out : null,
             expired: false };
  }

  /**
   * The per-scope questions a local exchange's scope meets, for one party
   * and a set of scope values: the exchange stage of the issuance policy
   * (not for the inherited set, which is the subject token's own), the
   * client's declaration, and the party's roles. Asked once per party and
   * set, and kept on the plan.
   *
   * @param plan - the batch's plan
   * @param party - the subject the scopes are for
   * @param fixed - the fixed context
   * @param asked - the scope values
   * @param inherited - true for the subject token's own scope
   * @returns scope → `{ keep, code, why }`
   */
  scopeVerdicts(plan: Plan, party: { type: string; id: string },
                fixed: Fixed, asked: string[], inherited: boolean): Json {
    const self = this;
    const { log, delegation, gate, scopeVerdicts, scopePolicy,
            rolePermissions, mode } = this.deps;
    log.debug("Entering AuthzenTokenExchange.scopeVerdicts(). " +
              asked.length);
    const key = party.type + '\u0000' + party.id + '\u0000' +
      (inherited ? 'i' : 'a') + '\u0000' + asked.join(' ');
    if (plan.scopeCache[key]) {
      log.debug("Leaving AuthzenTokenExchange.scopeVerdicts(). Kept.");
      return plan.scopeCache[key];
    }
    const name = AuthzenTokenExchange.partyName(party.id);
    const exchangeSubject = plan.exchangeSubject || party;
    const isSubject = party.id === exchangeSubject.id &&
      party.type === exchangeSubject.type;
    // The client: the authenticated one the context names, else — a
    // Txn-Token party's own scopes, or no client named — the party itself.
    const client = isSubject ? (fixed.clientId || '') : name;
    const facts = delegation.partyFacts(name) || {};
    const subject = { kind: facts.kind === 'application' ? 'application'
                                                         : 'user',
                      name: String(facts.id || name), authenticated: true };
    // A SCOPE IS A NAME A CALLER CHOSE (2026-11-12): every verdict is an
    // own member, read and written through `common/own_members.ts`, so a
    // scope called `constructor` is not inherited as a verdict or as a
    // delegated permission, and one called `__proto__` is a verdict rather
    // than the map's prototype (which every other scope would then inherit).
    const out: Json = {};
    asked.forEach(function (one: string) {
      ownMembers.put(out, one, { keep: true, code: '', why: '' });
    });
    const drop = function (one: string, code: string, why: string): void {
      log.debug("Entering drop(). " + one);
      const was = ownMembers.read(out, one);
      if (was && was.keep) {
        ownMembers.put(out, one, { keep: false, code: code, why: why });
      }
      log.debug("Leaving drop().");
    };
    // 1. THE EXCHANGE STAGE (`exchange-widens-scope`, and a delegated
    //    permission the client does not hold), the token endpoint's own
    //    question with its own facts, for the subject's requested scopes.
    if (isSubject && !inherited && asked.length) {
      const token = fixed.subjectToken || {};
      const hasScope = typeof token.scope === 'string';
      const granted = hasScope ? token.scope.split(/\s+/).filter(Boolean)
                               : [];
      let permissionOf: Json = {};
      try {
        const found = self.deps.loadOauth2().audienceScopes(asked.join(' '),
                                                            client);
        (found.permissions || []).forEach(function (p: Json) {
          ownMembers.put(permissionOf, p.scope, p);
        });
      } catch (e) {
        log.debug("Caught in AuthzenTokenExchange.scopeVerdicts(): " +
                  ((e && e.message) || e));
        permissionOf = {};
      }
      const SA = scopeVerdicts.ATTRIBUTE;
      const answer = gate.checkScopes({
        subject: { kind: 'application', name: client, authenticated: true },
        client: client,
        protocol: 'OAuth 2.0',
        mode: mode.current(),
        stage: 'exchange',
        grantType: GRANT_TYPE,
        requested: asked,
        facts: asked.map(function (one: string): Json {
          const permission = ownMembers.read(permissionOf, one);
          const inSubject = granted.indexOf(one) >= 0 ||
            (!!permission && granted.indexOf(permission.permission) >= 0);
          const attributes = [
            scopeVerdicts.resourceFact(SA.SUBJECT_TOKEN_HAS_SCOPE, hasScope),
            scopeVerdicts.resourceFact(SA.SCOPE_IN_SUBJECT_TOKEN, inSubject)];
          if (permission) {
            attributes.push(
              scopeVerdicts.resourceFact(SA.SCOPE_DELEGATED, true),
              scopeVerdicts.resourceFact(SA.SCOPE_GRANTED,
                                         !!permission.granted));
          }
          return { scope: one, attributes: attributes };
        })
      }) || {};
      (answer.verdicts || []).forEach(function (v: Json) {
        if (v.verdict === 'refuse' || v.verdict === 'drop') {
          drop(String(v.scope), 'STS-AUTHZEN-0111',
               'the issuance policy ' + (v.verdict === 'refuse'
                 ? 'refuses' : 'drops') + ' it at the exchange stage' +
               (v.code ? ' (' + v.code + ')' : ''));
        }
      });
    }
    // 2. THE CLIENT'S DECLARATION (#110), as `tokenSet()`'s backstop asks.
    if (asked.length) {
      const judged = scopePolicy.judge(asked.join(' '), client,
                                       { stage: 'mint' }) || {};
      ([] as string[])
        .concat(judged.protectedRefused || [], judged.undeclaredRefused || [],
                judged.nativeSsoRefused || [])
        .forEach(function (one: string) {
          drop(one, 'STS-AUTHZEN-0112', 'the client "' + client + '" does ' +
               'not declare it (oauthAllowedScope)');
        });
    }
    // 3. THE PARTY'S ROLES (#302), as `tokenSet()` asks, without the
    //    narrowing row: nothing is issued here.
    if (asked.length && rolePermissions.asksFor(asked.join(' '), subject)) {
      const narrowed = rolePermissions.narrowScope(asked.join(' '), subject,
        { clientId: client, grant: GRANT_TYPE, record: false }) || {};
      (narrowed.removed || []).forEach(function (one: string) {
        drop(one, 'STS-AUTHZEN-0113', narrowed.why || 'no role of "' +
             subject.name + '" authorizes it');
      });
    }
    plan.scopeCache[key] = out;
    log.debug("Leaving AuthzenTokenExchange.scopeVerdicts().");
    return out;
  }

  /**
   * Answers one of the binding's tuples.
   *
   * @param plan - the batch's plan
   * @param entry - the item's entry in the plan
   * @param body - the item, defaults merged
   * @param fixed - its fixed context
   * @param evaluation - the item as `authzen_map.ts` read it
   * @param trusted - `{ caller, application }`
   * @returns the answer
   */
  answer(plan: Plan, entry: Entry, body: Json, fixed: Fixed,
         evaluation: Json, trusted: Json): Answer {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AuthzenTokenExchange.answer(). " + entry.kind);
    const out: Answer = { decision: false, code: '', why: '', issuance: null,
                          semantics: '', decidedBy: '', xacmlDecision: '',
                          fault: false, status: HttpStatus.OK, httpCode: '' };
    const fixedFalse = function (code: string, why: string): Answer {
      log.debug("Entering fixedFalse(). " + code);
      log.debug("Leaving fixedFalse().");
      return Object.assign(out, { code: code, why: why,
                                  decidedBy: 'fixed rule' });
    };
    if (entry.kind === 'stranger-detail') {
      log.debug("Leaving AuthzenTokenExchange.answer(). Another subject.");
      return fixedFalse('STS-AUTHZEN-0128', 'An authorization-detail ' +
        'tuple names the exchange subject; this one names somebody else.');
    }
    if (entry.kind === 'subject-detail') {
      const detailed = self.detailVerdict(body, fixed, plan.asBase);
      log.debug("Leaving AuthzenTokenExchange.answer(). A detail.");
      return Object.assign(out, detailed);
    }
    if (entry.kind === 'other-gate') {
      log.debug("Leaving AuthzenTokenExchange.answer(). Another grant.");
      return fixedFalse('STS-AUTHZEN-0103', 'This PDP decides the ' +
        'token-exchange gate only; ' + String(body.action.name) +
        ' names another grant.');
    }
    if (entry.kind === 'unregistered-gate') {
      log.debug("Leaving AuthzenTokenExchange.answer(). Unregistered type.");
      return fixedFalse('STS-AUTHZEN-0104', '"' + entry.tokenType + '" is ' +
        'not a registered token type short name (' +
        Object.keys(TOKEN_TYPES).join(', ') + ').');
    }
    if (entry.kind === 'extra-gate') {
      log.debug("Leaving AuthzenTokenExchange.answer(). A third party.");
      return fixedFalse('STS-AUTHZEN-0107', 'A token exchange has two ' +
        'parties; this gate names a third subject for the same target and ' +
        'token type.');
    }
    if (entry.kind === 'orphan-scope') {
      log.debug("Leaving AuthzenTokenExchange.answer(). No gate.");
      return fixedFalse('STS-AUTHZEN-0105', 'A scope tuple is decided ' +
        'beside its token-exchange gate (issue:<type>:token_exchange on ' +
        'an audience), and this request carries none.');
    }
    if (entry.kind === 'stranger-scope') {
      log.debug("Leaving AuthzenTokenExchange.answer(). Another subject.");
      return fixedFalse('STS-AUTHZEN-0106', 'A scope tuple names the ' +
        'exchange subject (or, for a Txn-Token, the requesting party); ' +
        'this one names somebody else.');
    }
    if (entry.kind === 'subject-scope' || entry.kind === 'party-scope') {
      const scope = String(body.action.name);
      const party = { type: String(body.subject.type),
                      id: String(body.subject.id) };
      const asked = self.scopesOf(plan, party);
      const verdicts = self.scopeVerdicts(plan, party, fixed, asked, false);
      const verdict = ownMembers.read(verdicts, scope) || { keep: false,
        code: 'STS-AUTHZEN-0111', why: 'not decided' };
      out.decision = !!verdict.keep;
      out.code = verdict.code;
      out.why = verdict.keep ? 'The issuance policy, the client\'s ' +
        'declaration and the roles keep "' + scope + '".'
        : '"' + scope + '" is not granted: ' + verdict.why + '.';
      out.decidedBy = 'issuance policy';
      out.xacmlDecision = verdict.keep ? 'Permit' : 'Deny';
      log.debug("Leaving AuthzenTokenExchange.answer(). A scope.");
      return out;
    }
    const group = entry.group as Group;
    const decided = self.decideGroup(plan, group, fixed, evaluation, trusted);
    const decision = decided.decision;
    out.semantics = String(decision.semantics || '');
    out.decidedBy = String(decision.decidedBy || '');
    const refusal = String(decision.refusal || '');
    const mine = entry.kind === 'party-gate' ? PARTY_REFUSALS
                                             : SUBJECT_REFUSALS;
    const theirs = entry.kind === 'party-gate' ? SUBJECT_REFUSALS
                                               : PARTY_REFUSALS;
    const aboutMe = !decision.allowed && (theirs.indexOf(refusal) < 0 ||
                                          mine.indexOf(refusal) >= 0);
    // A single gate is both gates (they coincide), so every refusal is its.
    const refusesThis = !decision.allowed &&
      (!group.party || aboutMe);
    if (refusesThis && decision.enforced) {
      out.decision = false;
      out.code = entry.kind === 'party-gate' ? 'STS-AUTHZEN-0109'
                                             : 'STS-AUTHZEN-0108';
      out.why = 'The issuance policy refused the exchange (' + refusal +
        '): ' + String(decision.why || '');
      out.xacmlDecision = 'Deny';
    } else if (decided.expired && entry.kind === 'subject-gate') {
      out.decision = false;
      out.code = 'STS-AUTHZEN-0114';
      out.why = 'The subject token has no lifetime left (subject_token.exp), ' +
        'so any token_lifetime would be 0, which the profile reads as a ' +
        'denial.';
      out.xacmlDecision = 'Deny';
    } else {
      out.decision = true;
      out.xacmlDecision = 'Permit';
      if (refusesThis) {
        out.code = 'STS-AUTHZEN-0110';
        out.why = 'Development mode: the local token endpoint would issue ' +
          'this exchange, so this gate answers true; product would refuse ' +
          'it (' + refusal + '): ' + String(decision.why || '');
      } else if (!decision.allowed) {
        out.why = 'The other gate carries the refusal (' + refusal + ').';
      } else {
        out.why = 'The issuance policy allowed ' + out.semantics + ': ' +
          String(decision.authorizedBy || '');
      }
      if (entry.kind === 'subject-gate' && decided.issuance) {
        const shaped = AuthzenTokenExchange.shape(decided.issuance, fixed,
          group.audience);
        if (shaped.deny) {
          out.decision = false;
          out.code = shaped.code;
          out.why = 'context.issuance.audience is empty, which withdraws ' +
            'this gate\'s target.';
          out.xacmlDecision = 'Deny';
          out.issuance = null;
        } else {
          out.issuance = shaped.issuance;
        }
      }
    }
    log.debug("Leaving AuthzenTokenExchange.answer(). " + out.decision);
    return out;
  }

  /**
   * Every scope a party's scope tuples ask for in this batch, so the
   * per-scope questions are asked once with the whole requested set, as a
   * local exchange asks them.
   *
   * @param plan - the batch's plan
   * @param party - the party
   * @returns the scope values
   */
  scopesOf(plan: Plan, party: { type: string; id: string }): string[] {
    const { log } = this.deps;
    log.debug("Entering AuthzenTokenExchange.scopesOf().");
    const out: string[] = ((plan as Json).scopeNames || {})[
      party.type + '\u0000' + party.id] || [];
    log.debug("Leaving AuthzenTokenExchange.scopesOf(). " + out.length);
    return out.slice(0);
  }

  /**
   * Notes the scope tuples' values on the plan, by party, once the bodies
   * are known.
   *
   * @param plan - the plan
   * @param bodies - the items, defaults merged
   */
  static noteScopes(plan: Plan, bodies: unknown[]): void {
    log.debug("Entering AuthzenTokenExchange.noteScopes().");
    const names: Json = {};
    plan.entries.forEach(function (entry: Entry, i: number) {
      if (entry.kind !== 'subject-scope' && entry.kind !== 'party-scope') {
        return;
      }
      const body: Json = bodies[i];
      const key = String(body.subject.type) + '\u0000' +
        String(body.subject.id);
      const scope = String((body.action || {}).name || '');
      names[key] = names[key] || [];
      if (scope && names[key].indexOf(scope) < 0) {
        names[key].push(scope);
      }
    });
    (plan as Json).scopeNames = names;
    log.debug("Leaving AuthzenTokenExchange.noteScopes().");
  }

  /**
   * One authorization-detail cell, as the tuple's resource and action name
   * it: type, one location when the tuple names an id, and an action or
   * `action:datatype` split on the last colon. `authorization_detail`, and
   * a missing name, name neither.
   *
   * @param body - the tuple
   * @returns the cell
   */
  static detailCell(body: Json): Json {
    log.debug("Entering AuthzenTokenExchange.detailCell().");
    const resource = body && body.resource &&
      typeof body.resource === 'object' ? body.resource : {};
    const action = body && body.action && typeof body.action === 'object'
      ? body.action : {};
    const cell: Json = { type: String(resource.type || '') };
    if (typeof resource.id === 'string' && resource.id.length) {
      cell.locations = [resource.id];
    }
    const name = typeof action.name === 'string' ? action.name : '';
    if (name && name !== 'authorization_detail') {
      const at = name.lastIndexOf(':');
      if (at >= 0) {
        cell.actions = [name.slice(0, at)];
        cell.datatypes = [name.slice(at + 1)];
      } else {
        cell.actions = [name];
      }
    }
    log.debug("Leaving AuthzenTokenExchange.detailCell().");
    return cell;
  }

  /**
   * This realm's issuer identifier, the local substitute for "issued here":
   * a pinned `oauth2.issuer` (https-upgraded when this port is HTTPS), else
   * the authorization server's advertised base plus the realm prefix, else
   * — the main listener, which advertises no base of its own — the issuer
   * the token endpoint names itself by for the base the AuthZEN request
   * reached (#1201's review: '' there refused every enforcing type's cell
   * on a default deployment, `STS-AUTHZEN-0129`). The binding does not
   * re-verify the token.
   *
   * @param asBase - the authorization server's base for this request
   * @returns the issuer, or '' when there is no request to read one from
   */
  ownIssuer(asBase?: string): string {
    const { log, config } = this.deps;
    log.debug("Entering AuthzenTokenExchange.ownIssuer().");
    if (config.value('oauth2.issuer')) {
      const issuer = String(this.deps.loadJwt()
        .issuerFor('https://issuer.invalid') || '');
      log.debug("Leaving AuthzenTokenExchange.ownIssuer(). Pinned.");
      return issuer;
    }
    const base = String(this.deps.loadListenerMap()
      .advertisedBase('oauth-oidc') || '');
    if (!base) {
      const asked = String(asBase || '').replace(/\/+$/, '');
      const issuer = asked
        ? String(this.deps.loadJwt().issuerFor(asked) || '') : '';
      log.debug("Leaving AuthzenTokenExchange.ownIssuer(). Main.");
      return issuer;
    }
    const trimmed = base.replace(/\/+$/, '');
    const prefix = String(this.deps.loadRealms().currentPrefix() || '');
    log.debug("Leaving AuthzenTokenExchange.ownIssuer().");
    return trimmed + prefix;
  }

  /**
   * Whether `iss` is this realm's issuer. Empty on either side is not.
   *
   * @param iss - `context.subject_token.iss`
   * @param asBase - the authorization server's base for this request
   * @returns true when the two are the same non-empty string
   */
  issuedHere(iss: unknown, asBase?: string): boolean {
    const { log } = this.deps;
    log.debug("Entering AuthzenTokenExchange.issuedHere().");
    const own = this.ownIssuer(asBase);
    const here = typeof iss === 'string' && iss.length > 0 &&
      own.length > 0 && iss === own;
    log.debug("Leaving AuthzenTokenExchange.issuedHere(). " + here);
    return here;
  }

  /**
   * The subject-detail decision: not covered (or not issued here) is
   * false, then the same fine-grained question the token endpoint asks.
   * A type that does not enforce is granted as asked, in every mode. A
   * policy fault is not a false decision.
   *
   * @param body - the tuple
   * @param fixed - the fixed context
   * @param asBase - the authorization server's base for this request
   * @returns the fields `answer()` copies onto its result
   */
  detailVerdict(body: Json, fixed: Fixed, asBase?: string): Json {
    const self = this;
    const { log, applications, delegation } = this.deps;
    log.debug("Entering AuthzenTokenExchange.detailVerdict().");
    const cell = AuthzenTokenExchange.detailCell(body);
    const details = self.deps.loadAuthorizationDetails();
    let definition: Json = null;
    try {
      definition = ownMembers.read(details.declaredTypes(), cell.type) ||
        null;
    } catch (e) {
      log.debug("Caught in AuthzenTokenExchange.detailVerdict(): " +
                ((e && e.message) || e));
      log.error(errorCodes.tag('STS-AUTHZEN-0131') + 'authzen: the ' +
        'authorization-detail types could not be read, so the cell is ' +
        'not granted.');
      log.debug("Leaving AuthzenTokenExchange.detailVerdict(). " +
                "Unreadable.");
      return { code: 'STS-AUTHZEN-0129', decidedBy: 'fixed rule',
               xacmlDecision: 'Deny',
               why: 'The authorization-detail types could not be read, ' +
                    'so the cell is not granted.' };
    }
    if (!definition) {
      log.debug("Leaving AuthzenTokenExchange.detailVerdict(). " +
                "Undeclared.");
      return { code: 'STS-AUTHZEN-0129', decidedBy: 'fixed rule',
               xacmlDecision: 'Deny',
               why: 'The type is not one this realm declares, so the ' +
                    'cell is not granted.' };
    }
    const enforced = !!applications.fgaStateOf(
      String(definition.identifier)).enforced;
    const token = fixed.subjectToken || {};
    // THE BOUND FIRST. A refusal here is not a policy question, and the
    // decider is not asked: an empty slot would otherwise turn "not
    // covered" into a fault.
    if (enforced) {
      const bound = details.exchangeBoundProblem([cell],
        token.authorization_details, self.issuedHere(token.iss, asBase));
      if (bound) {
        log.debug("Leaving AuthzenTokenExchange.detailVerdict(). " +
                  "Uncovered.");
        return { code: 'STS-AUTHZEN-0129', decidedBy: 'fixed rule',
                 xacmlDecision: 'Deny',
                 why: 'The cell is not covered by the subject token\'s ' +
                      'authorization_details, or the subject token was ' +
                      'not issued here.' };
      }
    }
    const party = body && body.subject && typeof body.subject === 'object'
      ? body.subject : {};
    const name = AuthzenTokenExchange.partyName(String(party.id || ''));
    const facts = delegation.partyFacts(name) || {};
    const refusal = details.fineGrainedRefusal([cell], {
      stage: 'exchange',
      clientId: fixed.clientId || '',
      subject: { id: String(facts.id || name),
                 kind: facts.kind === 'application' ? 'application'
                                                    : 'user' },
      // The token endpoint's words, not the grant-type URN.
      grantType: 'token exchange'
    });
    if (!refusal) {
      log.debug("Leaving AuthzenTokenExchange.detailVerdict(). Granted.");
      return {
        decision: true,
        decidedBy: enforced ? 'fine-grained authorization' : 'fixed rule',
        xacmlDecision: 'Permit',
        why: enforced
          ? 'The application\'s fine-grained authorization policy ' +
            'permits the cell.'
          : 'The type is declared and does not enforce fine-grained ' +
            'authorization, so the cell is granted as asked.'
      };
    }
    if (String(refusal.outcome || '') === 'deny') {
      log.debug("Leaving AuthzenTokenExchange.detailVerdict(). Denied.");
      return { code: 'STS-AUTHZEN-0130',
               decidedBy: 'fine-grained authorization',
               xacmlDecision: 'Deny',
               why: 'The application\'s fine-grained authorization ' +
                    'policy does not permit the cell.' };
    }
    const fga = errorCodes.codeOf(refusal) || 'STS-FGA-0015';
    log.debug("Leaving AuthzenTokenExchange.detailVerdict(). A fault.");
    return { fault: true, status: HttpStatus.INTERNAL_SERVER_ERROR, httpCode:
      'STS-AUTHZEN-0046',
             code: fga, decidedBy: 'fine-grained authorization',
             why: 'The application\'s fine-grained authorization policy ' +
                  'cannot be used, so the request could not be evaluated.' };
  }

  /**
   * Whether `value` is an array of strings, or null when it is not.
   *
   * @param value - the candidate
   * @returns the array, or null
   */
  static stringsOf(value: unknown): string[] | null {
    log.debug("Entering AuthzenTokenExchange.stringsOf().");
    if (!Array.isArray(value) || !value.every(function (one: unknown) {
      return typeof one === 'string';
    })) {
      log.debug("Leaving AuthzenTokenExchange.stringsOf(). No.");
      return null;
    }
    log.debug("Leaving AuthzenTokenExchange.stringsOf().");
    return value as string[];
  }

  /**
   * Whether every element of `asked` occurs in `held`.
   *
   * @param asked - the candidate
   * @param held - the set it must fit in
   * @returns true when it is a subset
   */
  static stringSubset(asked: string[], held: string[]): boolean {
    log.debug("Entering AuthzenTokenExchange.stringSubset().");
    const ok = asked.every(function (one: string) {
      return held.indexOf(one) >= 0;
    });
    log.debug("Leaving AuthzenTokenExchange.stringSubset().");
    return ok;
  }

  /**
   * A value with every object's members in sorted order, so two JSON
   * documents that differ only in member order compare equal.
   *
   * @param value - the value
   * @returns the canonical value
   */
  static canonical(value: Json): Json {
    log.debug("Entering AuthzenTokenExchange.canonical().");
    if (Array.isArray(value)) {
      const listed = value.map(AuthzenTokenExchange.canonical);
      log.debug("Leaving AuthzenTokenExchange.canonical(). An array.");
      return listed;
    }
    if (value && typeof value === 'object') {
      const sorted: Json = {};
      Object.keys(value).sort().forEach(function (key: string) {
        sorted[key] = AuthzenTokenExchange.canonical(value[key]);
      });
      log.debug("Leaving AuthzenTokenExchange.canonical(). An object.");
      return sorted;
    }
    log.debug("Leaving AuthzenTokenExchange.canonical().");
    return value;
  }

  /**
   * Whether two JSON values are the same, member order aside.
   *
   * @param a - one value
   * @param b - the other
   * @returns true when they are equal
   */
  static sameValue(a: unknown, b: unknown): boolean {
    log.debug("Entering AuthzenTokenExchange.sameValue().");
    const same = JSON.stringify(AuthzenTokenExchange.canonical(a)) ===
      JSON.stringify(AuthzenTokenExchange.canonical(b));
    log.debug("Leaving AuthzenTokenExchange.sameValue().");
    return same;
  }

  /**
   * `context.issuance.audience` on one gate: an empty array withdraws the
   * target, every element equal to this gate's resource id does not narrow
   * it, and anything else is a broadening and is not sent.
   *
   * @param value - the audience as given
   * @param gateAudience - this gate's resource id
   * @returns `{ deny }` when the empty array withdraws the target
   */
  static audienceOf(value: unknown, gateAudience: string | undefined):
      { deny: boolean } {
    log.debug("Entering AuthzenTokenExchange.audienceOf().");
    const strings = AuthzenTokenExchange.stringsOf(value);
    if (!strings) {
      log.error(errorCodes.tag('STS-AUTHZEN-0132') + 'authzen: an ' +
        'issuance audience is not an array of strings, and is not sent.');
      log.debug("Leaving AuthzenTokenExchange.audienceOf(). Not strings.");
      return { deny: false };
    }
    if (!strings.length) {
      log.debug("Leaving AuthzenTokenExchange.audienceOf(). Empty.");
      return { deny: true };
    }
    const id = typeof gateAudience === 'string' ? gateAudience : '';
    if (id && strings.every(function (one: string) {
      return one === id;
    })) {
      log.debug("Leaving AuthzenTokenExchange.audienceOf(). This gate.");
      return { deny: false };
    }
    log.error(errorCodes.tag('STS-AUTHZEN-0132') + 'authzen: an issuance ' +
      'audience names something other than this gate\'s resource id, ' +
      'and is not sent.');
    log.debug("Leaving AuthzenTokenExchange.audienceOf(). Wider.");
    return { deny: false };
  }

  /**
   * `context.issuance.claims`, narrowing only. A reserved name, a claim
   * the subject token does not carry, or a wider value is logged and
   * dropped. An equal value does not narrow, so it is omitted without a
   * log. A string array is kept when it is a proper subset; a smaller
   * non-negative number is a ceiling; an object or a boolean has no
   * subset, so only an equal one (omitted) is quiet.
   *
   * @param asked - the claims object as given
   * @param token - the subject token
   * @returns the claims that narrow, or null
   */
  static claimsOf(asked: unknown, token: Json): Json | null {
    log.debug("Entering AuthzenTokenExchange.claimsOf().");
    const bad = function (key: string): void {
      log.debug("Entering bad(). " + key.slice(0, 80));
      log.error(errorCodes.tag('STS-AUTHZEN-0133') + 'authzen: issuance ' +
        'claim "' + key.slice(0, 80) + '" would broaden, is reserved, or ' +
        'is not on the subject token, and is not sent.');
      log.debug("Leaving bad().");
    };
    if (!asked || typeof asked !== 'object' || Array.isArray(asked)) {
      log.error(errorCodes.tag('STS-AUTHZEN-0133') + 'authzen: issuance ' +
        'claims is not an object, and is not sent.');
      log.debug("Leaving AuthzenTokenExchange.claimsOf(). Not an object.");
      return null;
    }
    const kept: Json = {};
    Object.keys(asked as Json).forEach(function (key: string) {
      if (RESERVED_CLAIMS.indexOf(key) >= 0 ||
          (token as Json)[key] === undefined) {
        bad(key);
        return;
      }
      const have = (token as Json)[key];
      const want = (asked as Json)[key];
      const askedStrings = AuthzenTokenExchange.stringsOf(want);
      const heldStrings = AuthzenTokenExchange.stringsOf(have);
      if (askedStrings && heldStrings) {
        if (!AuthzenTokenExchange.stringSubset(askedStrings, heldStrings)) {
          bad(key);
          return;
        }
        if (AuthzenTokenExchange.stringSubset(heldStrings, askedStrings)) {
          return;
        }
        kept[key] = askedStrings.slice(0);
        return;
      }
      if (typeof want === 'number' && typeof have === 'number') {
        if (Number.isSafeInteger(want) && want >= 0 && want < have) {
          kept[key] = want;
          return;
        }
        if (want === have) {
          return;
        }
        bad(key);
        return;
      }
      if (AuthzenTokenExchange.sameValue(want, have)) {
        return;
      }
      bad(key);
    });
    log.debug("Leaving AuthzenTokenExchange.claimsOf().");
    return Object.keys(kept).length ? kept : null;
  }

  /**
   * What of `context.issuance` may leave: `token_lifetime`, `granted_scope`,
   * and a narrowing `claims`. `audience` never leaves on a single target —
   * equal to the gate's id does not narrow, and anything else is dropped —
   * except an empty array, which withdraws the target.
   *
   * @param issuance - what was built
   * @param fixed - the fixed context
   * @param gateAudience - the subject gate's resource id
   * @returns `{ issuance, deny, code }`; deny withdraws the gate
   */
  static shape(issuance: Json, fixed: Fixed, gateAudience?: string):
      { issuance: Json | null; deny: boolean; code: string } {
    log.debug("Entering AuthzenTokenExchange.shape().");
    const given = issuance && typeof issuance === 'object' ? issuance : {};
    const out: Json = {};
    if (Number.isSafeInteger(given.token_lifetime) &&
        given.token_lifetime > 0) {
      out.token_lifetime = given.token_lifetime;
    }
    if (typeof given.granted_scope === 'string') {
      const held = String((fixed.subjectToken || {}).scope || '')
        .split(/\s+/).filter(Boolean);
      const granted = given.granted_scope.split(/\s+/).filter(Boolean);
      if (granted.every(function (one: string) {
        return held.indexOf(one) >= 0;
      })) {
        out.granted_scope = granted.join(' ');
      } else {
        log.error(errorCodes.tag('STS-AUTHZEN-0115') + 'authzen: a ' +
                  'granted_scope wider than the subject token was built, ' +
                  'and is not sent.');
      }
    }
    if (Object.prototype.hasOwnProperty.call(given, 'audience')) {
      const audience = AuthzenTokenExchange.audienceOf(given.audience,
                                                       gateAudience);
      if (audience.deny) {
        log.debug("Leaving AuthzenTokenExchange.shape(). Withdrawn.");
        return { issuance: null, deny: true, code: 'STS-AUTHZEN-0134' };
      }
    }
    if (Object.prototype.hasOwnProperty.call(given, 'claims')) {
      const claims = AuthzenTokenExchange.claimsOf(given.claims,
        fixed.subjectToken || {});
      if (claims) {
        out.claims = claims;
      }
    }
    log.debug("Leaving AuthzenTokenExchange.shape().");
    return { issuance: Object.keys(out).length ? out : null, deny: false,
             code: '' };
  }

  /**
   * THE NO-BROADENING RULE, held at the last moment. `shape()` decides;
   * this returns only the envelope, so a caller that does not ask about
   * the withdrawal still sees what would have been sent.
   *
   * @param issuance - what was built
   * @param fixed - the fixed context
   * @param gateAudience - the subject gate's resource id, when there is one
   * @returns the envelope, or null when nothing survives or the target is
   *   withdrawn
   */
  static narrowOnly(issuance: Json, fixed: Fixed,
                    gateAudience?: string): Json {
    log.debug("Entering AuthzenTokenExchange.narrowOnly().");
    const shaped = AuthzenTokenExchange.shape(issuance, fixed,
                                              gateAudience);
    log.debug("Leaving AuthzenTokenExchange.narrowOnly().");
    return shaped.issuance;
  }

  /**
   * The one sentence the audit row adds for a binding tuple: its kind, the
   * token type, and what the exchange question answered. Never a claim or
   * a property value.
   *
   * @param entry - the item's entry
   * @param answer - what `answer()` said
   * @returns the sentence
   */
  static describe(entry: Entry, answer: Answer): string {
    log.debug("Entering AuthzenTokenExchange.describe().");
    const out = 'token exchange binding: ' + entry.kind +
      (entry.tokenType ? ' (' + entry.tokenType + ')' : '') +
      (answer.semantics ? ', semantics ' + answer.semantics : '') +
      (answer.decidedBy ? ', decided by ' + answer.decidedBy : '') +
      (answer.code ? ', ' + answer.code : '') +
      (answer.issuance ? ', shaped ' + Object.keys(answer.issuance).join('+')
                       : '');
    log.debug("Leaving AuthzenTokenExchange.describe().");
    return out;
  }
}

/**
 * The AuthZEN binding for OAuth 2.0 Token Exchange, direction A (#1181).
 * @namespace
 */
export = {
  AuthzenTokenExchange: AuthzenTokenExchange,
  TOKEN_TYPES: TOKEN_TYPES,
  GRANT: GRANT,
  GATE_RESOURCE: GATE_RESOURCE,
  SCOPE_RESOURCE: SCOPE_RESOURCE,
  SUBJECT_TYPES: SUBJECT_TYPES,
  CAPABILITY: CAPABILITY,
  CONTEXT_TYPES: CONTEXT_TYPES,
  FIXED_RULES: FIXED_RULES,
  SUBJECT_REFUSALS: SUBJECT_REFUSALS,
  PARTY_REFUSALS: PARTY_REFUSALS,
  classify: AuthzenTokenExchange.classify,
  readContext: AuthzenTokenExchange.readContext,
  strayContext: AuthzenTokenExchange.strayContext,
  narrowOnly: AuthzenTokenExchange.narrowOnly,
  shape: AuthzenTokenExchange.shape,
  detailCell: AuthzenTokenExchange.detailCell
};
