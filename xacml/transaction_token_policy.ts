// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: transaction_token_policy.ts
//
// ---------------------------------------------------------------------------
// WHO MAY BE ISSUED A TRANSACTION TOKEN (#3028, section 22).
//
// The realm's `transaction-token-issuance` entry in `ou=policies`, evaluated
// by the XACML engine and read from the directory for every request. Where
// the realm has none, the template's default document decides, which permits a
// client bound to an agent host and nobody else.
//
// An entry that is there decides alone. One that is disabled or does not load
// refuses, and never falls back to the built-in document: an administrator
// who turned issuing off must not have it turned on again by that.
//
// Only a Permit with no obligation permits (`agent_tool_policy.ts`).
//
// A LIBRARY: it registers no route.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import model = require('./xacml_model');
import templates = require('./xacml_templates');
import xacmlRequest = require('./xacml_request');

const { AuthorizationRequest } = xacmlRequest;

type Json = any;

const AGENT = templates.AGENT_ATTRIBUTE;

const POLICY_NAME = 'transaction-token-issuance';

/** What the policy is asked about. Every value is this service's own. */
interface Facts {
  /** The client that authenticated. */
  clientId: string;
  /** The agent host it is bound to, or ''. */
  hostId: string;
  /** `issue` or `replace`. */
  action: string;
  /** The trust domain the token is for. */
  audience: string;
  /** Whom the token is about. */
  subject: string;
  /** The delegation and execution session of an agent, or ''. */
  relationshipId: string;
  sessionId: string;
  /** The agent's risk level, or `NONE` where no agent acts. */
  risk: string;
}

interface PolicyDeps {
  log: typeof helpers.log;
  store(): Json;
  pdp(): Json;
  pip(): Json;
}

/**
 * The realm's Transaction Token policy, and the engine's answer to it.
 */
class TransactionTokenPolicy {
  /** The name of the entry in `ou=policies` that decides. */
  static readonly POLICY_NAME = POLICY_NAME;

  /**
   * @param deps - the logger, the policy repository, the engine and its
   *   attribute resolver
   */
  constructor(private readonly deps: PolicyDeps) {
    deps.log.debug("Entering TransactionTokenPolicy.constructor().");
    deps.log.debug("Leaving TransactionTokenPolicy.constructor().");
  }

  /**
   * The real modules, required when they are first used.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): PolicyDeps {
    helpers.log.debug("Entering TransactionTokenPolicy.defaultDeps().");
    helpers.log.debug("Leaving TransactionTokenPolicy.defaultDeps().");
    return {
      log: helpers.log,
      store: function (): Json {
        return require('./xacml_store');
      },
      pdp: function (): Json {
        return require('./xacml_pdp');
      },
      pip: function (): Json {
        return require('./xacml_pip');
      }
    };
  }

  // The document that decides now, or null where none can.
  private load(): Json {
    const { log } = this.deps;
    log.debug("Entering TransactionTokenPolicy.load().");
    const store = this.deps.store();
    const row = store.read(POLICY_NAME);
    let policy: Json = null;
    if (!row) {
      const built = templates.build(POLICY_NAME, {}, { name: POLICY_NAME });
      policy = built.ok ? built.policy : null;
    } else if (row.enabled === true) {
      policy = store.parseDocument(row.document);
    }
    log.debug("Leaving TransactionTokenPolicy.load(). " + !!policy);
    return policy;
  }

  /**
   * Whether the realm's policy permits one request.
   *
   * @param facts - who asks, and for what
   * @returns whether it permits, and an administrator's reason
   */
  judge(facts: Facts): { permit: boolean, why: string } {
    const { log } = this.deps;
    log.debug("Entering TransactionTokenPolicy.judge().");
    const one = function (value: string): string[] {
      return value ? [value] : [];
    };
    let answer: Json = null;
    let why = '';
    try {
      const policy = this.load();
      if (policy) {
        const request = new AuthorizationRequest({ includeInResult: false })
          .principal(facts.clientId)
          .target(facts.audience)
          .requestedAction(facts.action)
          .environment(AGENT.HOST, one(facts.hostId))
          .environment(AGENT.PRINCIPAL, one(facts.subject))
          .environment(AGENT.DELEGATION, one(facts.relationshipId))
          .environment(AGENT.SESSION, one(facts.sessionId))
          .environment(AGENT.RISK, one(facts.risk))
          .build();
        answer = this.deps.pdp().evaluate(policy, request, {
          repository: this.deps.store().repository(),
          resolver: this.deps.pip().resolverFor(request) });
      } else {
        why = 'the policy ' + POLICY_NAME + ' is disabled or does not load';
      }
    } catch (e) {
      log.debug("Caught in TransactionTokenPolicy.judge(): " +
        ((e && (e as Error).message) || e));
      answer = null;
      why = 'the policy ' + POLICY_NAME + ' could not be evaluated: ' +
        String((e && (e as Error).message) || e);
    }
    const permit = !!answer && answer.decision === model.DECISION.PERMIT &&
      !(answer.obligations || []).length;
    if (!permit && !why) {
      why = 'the policy ' + POLICY_NAME + ' answered ' +
        String((answer && answer.decision) || 'nothing') +
        ((answer && answer.obligations || []).length
          ? ' with an obligation, which nothing here can carry out' : '');
    }
    log.debug("Leaving TransactionTokenPolicy.judge(). " + permit);
    return { permit: permit, why: permit ? '' : why };
  }
}

const shared = new TransactionTokenPolicy(
  TransactionTokenPolicy.defaultDeps());

/**
 * Who may be issued a Transaction Token (#3028).
 *
 * @namespace
 */
export = {
  TransactionTokenPolicy: TransactionTokenPolicy,
  POLICY_NAME: POLICY_NAME,
  judge: (facts: Facts): { permit: boolean, why: string } =>
    shared.judge(facts)
};
