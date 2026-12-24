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
// Only a Permit with no obligation permits (`agent_tool_policy.ts`). A Deny
// says which rule it was in an obligation, and `CODES` is the one table from
// that word to an error code. A word it does not have is still a denial.
//
// WHAT AN AGENT'S DELEGATION COVERS IS NOT ASKED HERE. That is
// `agent_verdicts.ts`'s question, and both have to permit.
//
// A LIBRARY: it registers no route.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import model = require('./xacml_model');
import templates = require('./xacml_templates');
import xacmlRequest = require('./xacml_request');

const { AuthorizationRequest } = xacmlRequest;

type Json = any;

const SCOPE = templates.AGENT_ATTRIBUTE.SCOPE;
const TXN = templates.TRANSACTION_TOKEN_ATTRIBUTE;

const POLICY_NAME = 'transaction-token-issuance';

const DENIED = 'STS-AGENT-0641';

/** The rule that denied, to the code that is recorded. */
const CODES: Record<string, string> = Object.freeze({
  'relation': 'STS-AGENT-0652',
  'scope': 'STS-AGENT-0648',
  'sign-on': 'STS-AGENT-0653',
  'replacements': 'STS-AGENT-0655',
  'origin': 'STS-AGENT-0663',
  'client': DENIED
});

/** What the policy is asked about. Every value is this service's own. */
interface Facts {
  /** The client that authenticated, and the agent host it is bound to. */
  clientId: string;
  hostId: string;
  /** `issue` or `replace`. */
  action: string;
  /** The trust domain the token is for. */
  audience: string;
  /** How the client came by the subject token. */
  relation: string;
  /** The scopes asked for, and the subject token's. */
  requested: string[];
  scopes: string[];
  /** `live` or `ended`, or '' where the token names no sign-on session. */
  signOn: string;
  /** Which replacement this would be; 0 for a new token. */
  replacement: number;
  /** The other issuer the work began at, or '' for work that began here. */
  originIssuer: string;
}

/** What it answers: the code and an administrator's reason of a refusal. */
interface Verdict {
  permit: boolean;
  code: string;
  why: string;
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
  judge(facts: Facts): Verdict {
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
          .subject(TXN.CLIENT_HOST, one(facts.hostId))
          .target(facts.audience)
          .resource(SCOPE, facts.requested)
          .resource(TXN.SUBJECT_SCOPE, facts.scopes)
          .requestedAction(facts.action)
          .environment(TXN.RELATION, one(facts.relation))
          .environment(TXN.SIGN_ON, one(facts.signOn))
          .environment(TXN.REPLACEMENT, [facts.replacement],
                       model.TYPE.INTEGER)
          .environment(TXN.ORIGIN_ISSUER, one(facts.originIssuer))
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
    const obligations = (answer && answer.obligations) || [];
    const permit = !!answer && answer.decision === model.DECISION.PERMIT &&
      !obligations.length;
    const said = answer && answer.decision === model.DECISION.DENY
      ? this.reasonOf(obligations) : '';
    if (!permit && !why) {
      why = 'the policy ' + POLICY_NAME + ' answered ' +
        String((answer && answer.decision) || 'nothing') +
        (said ? ', by its rule about ' + said
          : (obligations.length ? ' with an obligation, which nothing here ' +
            'can carry out' : ''));
    }
    log.debug("Leaving TransactionTokenPolicy.judge(). " + permit);
    return { permit: permit, why: permit ? '' : why, code: permit ? ''
      : (Object.prototype.hasOwnProperty.call(CODES, said) ? CODES[said]
        : DENIED) };
  }

  // The word a Deny carries, or ''.
  private reasonOf(obligations: Json[]): string {
    const { log } = this.deps;
    log.debug("Entering TransactionTokenPolicy.reasonOf().");
    const found = obligations.filter((one) =>
      one && one.id === TXN.REFUSAL)[0];
    const said = ((found && found.assignments) || []).filter((one: Json) =>
      one.attributeId === TXN.REASON)[0];
    const out = String((said && (said.lexical !== undefined ? said.lexical
      : said.value)) || '');
    log.debug("Leaving TransactionTokenPolicy.reasonOf(). " + out);
    return out;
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
  judge: (facts: Facts): Verdict => shared.judge(facts)
};
