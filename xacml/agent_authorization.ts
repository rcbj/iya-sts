// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_authorization.ts
//
// ---------------------------------------------------------------------------
// THE AGENT AUTHORIZATION DECISION (#3028, section 10).
//
// This is the decision a later AuthZEN route will call. It registers
// no route, and it does not read the agent register, the delegation
// register, a session, or an approval. The caller passes the
// relationship it already resolved. Identity is not authority: a
// subject, including `urn:uuid:` of an agent, names who is asking and
// grants nothing by itself. No AuthZEN subject-type string is looked
// up. `agent` does not have to be registered anywhere for that URN to
// be accepted.
//
// A capability is a description. `payroll.pay` in `capabilities` does
// not put `payroll.pay` in the grant. When that description is present
// and the relationship's operations do not list it, the decision is
// deny (STS-AGENT-0120), including when some other operation would
// otherwise have been permitted. Any other operation that appears only
// in `capabilities` is the same refusal.
//
// Permit requires the operation to be in `relationship.operations` and
// the resource to be in `relationship.resources`. An empty resources
// list delegates no resource. It does not mean every resource.
//
// `policy.deny` is a list of `{ operation, resource }`. A matching
// entry wins over a relationship that would have permitted
// (STS-AGENT-0122). A missing subject, operation, resource, or
// relationship fails closed (STS-AGENT-0123). A value that was passed
// but is not a relationship fails closed as well (STS-AGENT-0124).
//
// A `gateway` object is not an input. `relationship`, `session`,
// `policy`, and `risk` on it are never read. A gateway cannot supply
// the relationship the argument omitted, and it cannot supply the
// policy revision.
//
// Each decision records `{ revision, decision, why }` in the realm
// named by the `realm` argument. The revision is `policy.revision` at
// that call, copied, never a constant baked into this file. The next
// call reads the policy object again, so a new revision is visible
// immediately, and the row already stored keeps the revision it was
// decided under. The store is `realms.map()` at this declaration, one
// partition per realm, 1000 rows, and the oldest is dropped.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import errorCodes = require('../common/error_codes');
import realms = require('../common/realms');

const CAPABILITY = 'STS-AGENT-0120';

const NOT_DELEGATED = 'STS-AGENT-0121';

const EXPLICIT_DENY = 'STS-AGENT-0122';

const MISSING = 'STS-AGENT-0123';

const NO_RELATIONSHIP = 'STS-AGENT-0124';

const PAYROLL_PAY = 'payroll.pay';

const NAME_SUBJECT = 'Name the subject.';

const NAME_OPERATION = 'Name the operation.';

const NAME_RESOURCE = 'Name the resource.';

const NAME_RELATIONSHIP = 'Name the relationship.';

const NOT_A_RELATIONSHIP = 'There is no relationship.';

const CAPABILITY_GRANTS_NOTHING =
  'A capability is a description. It grants nothing.';

const OPERATION_NOT_DELEGATED = 'That operation is not delegated.';

const RESOURCE_NOT_DELEGATED = 'That resource is not delegated.';

const EXPLICIT_DENY_WINS =
  'An explicit deny wins over the delegation.';

const PERMITTED =
  'The operation and the resource are both delegated.';

// One key in the realm's partition. The value is the oldest-first
// list. The partition itself is the realm boundary.
const ROW_KEY = 'explanations';

interface AuthzLog {
  debug(message: string): void;
  warn(message: string): void;
}

interface AuthzCodes {
  mark(target: object, code: string): object;
  tag(code: string): string;
}

interface AuthzDeps {
  log: AuthzLog;
  errorCodes: AuthzCodes;
}

interface DecideInput {
  subject?: unknown;
  operation?: unknown;
  resource?: unknown;
  relationship?: unknown;
  capabilities?: unknown;
  policy?: unknown;
  realm?: unknown;
  gateway?: unknown;
}

interface Failure {
  code: string;
  sentence: string;
}

interface Explanation {
  revision: unknown;
  decision: 'deny' | 'permit';
  why: string;
}

interface Refused {
  ok: false;
  errors: string[];
  decision: 'deny';
}

interface Permitted {
  ok: true;
  decision: 'permit';
}

type Decision = Refused | Permitted;

// Per realm at the declaration, not persisted: an explanation is the
// decision just made, and a later call reads the live policy rather
// than this list. `realmMap(id)` is the partition for the argument,
// not whichever realm happens to be ambient.
const explanations = realms.map();

/**
 * The agent authorization decision (#3028, section 10).
 *
 * One instance decides for every realm. The rows sit in the
 * per-realm store declared above, keyed by the `realm` argument.
 */
class AgentAuthorization {
  /** How many explanations one realm keeps. The oldest is dropped. */
  static readonly EXPLANATION_CAP = 1000;

  private readonly deps: AuthzDeps;

  /**
   * Builds the decider.
   *
   * @param deps - the logger and the error-code table; omitted uses
   *   this module's own
   */
  constructor(deps?: AuthzDeps) {
    const resolved = deps || AgentAuthorization.defaultDeps();
    this.deps = resolved;
    resolved.log.debug("Entering AgentAuthorization.constructor().");
    resolved.log.debug("Leaving AgentAuthorization.constructor().");
  }

  /**
   * The logger and the error-code table this module was written with.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): AuthzDeps {
    helpers.log.debug("Entering AgentAuthorization.defaultDeps().");
    helpers.log.debug("Leaving AgentAuthorization.defaultDeps().");
    return {
      log: helpers.log,
      errorCodes: errorCodes
    };
  }

  /**
   * A trimmed string, or empty when the value is not one.
   *
   * @param value - the caller's field
   * @returns the trimmed text, or ''
   */
  private text(value: unknown): string {
    const { log } = this.deps;
    log.debug("Entering AgentAuthorization.text().");
    let out = '';
    if (typeof value === 'string') {
      out = value.trim();
    }
    log.debug("Leaving AgentAuthorization.text().");
    return out;
  }

  /**
   * The subject being decided. A string is the subject. An object
   * contributes its `id` and nothing else: `type` is not consulted,
   * so no AuthZEN subject type has to be registered for an agent.
   *
   * @param value - the caller's subject
   * @returns the subject text, or ''
   */
  private subjectText(value: unknown): string {
    const { log } = this.deps;
    log.debug("Entering AgentAuthorization.subjectText().");
    let out = this.text(value);
    if (!out && value && typeof value === 'object' &&
        !Array.isArray(value)) {
      out = this.text((value as { id?: unknown }).id);
    }
    log.debug("Leaving AgentAuthorization.subjectText().");
    return out;
  }

  /**
   * The string entries of a list. Anything else is an empty list,
   * which fails closed: it never means "every value".
   *
   * @param value - the caller's list
   * @returns the trimmed strings
   */
  private strings(value: unknown): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentAuthorization.strings().");
    const out: string[] = [];
    if (Array.isArray(value)) {
      for (let i = 0; i < value.length; i += 1) {
        const one = this.text(value[i]);
        if (one) {
          out.push(one);
        }
      }
    }
    log.debug("Leaving AgentAuthorization.strings().");
    return out;
  }

  /**
   * Whether the list holds that exact string.
   *
   * @param list - the strings already trimmed
   * @param value - the candidate
   * @returns true when one entry is equal
   */
  private contains(list: string[], value: string): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentAuthorization.contains().");
    let found = false;
    for (let i = 0; i < list.length; i += 1) {
      if (list[i] === value) {
        found = true;
      }
    }
    log.debug("Leaving AgentAuthorization.contains().");
    return found;
  }

  /**
   * The realm argument, or the default realm when the caller did not
   * name one. The ambient realm is not consulted.
   *
   * @param value - the caller's realm
   * @returns the partition id
   */
  private realmId(value: unknown): string {
    const { log } = this.deps;
    log.debug("Entering AgentAuthorization.realmId().");
    const named = this.text(value);
    const id = named || 'default';
    log.debug("Leaving AgentAuthorization.realmId().");
    return id;
  }

  /**
   * A copy of a revision. A later edit of the policy object must not
   * change the revision already recorded, and this file does not
   * substitute a revision of its own.
   *
   * @param value - `policy.revision` as it was passed
   * @returns the copy, or null when there was nothing to copy
   */
  private snapshot(value: unknown): unknown {
    const { log } = this.deps;
    log.debug("Entering AgentAuthorization.snapshot().");
    let out: unknown = value;
    if (value === undefined) {
      out = null;
    } else if (value && typeof value === 'object') {
      try {
        out = JSON.parse(JSON.stringify(value));
      } catch (e) {
        log.debug("Caught in AgentAuthorization.snapshot(): " +
          ((e && (e as Error).message) || e));
        out = null;
      }
    }
    log.debug("Leaving AgentAuthorization.snapshot().");
    return out;
  }

  /**
   * The policy revision to record. Only the policy argument is read.
   * A gateway's policy is not this object.
   *
   * @param policy - the caller's policy
   * @returns the copied revision, or null
   */
  private revisionOf(policy: unknown): unknown {
    const { log } = this.deps;
    log.debug("Entering AgentAuthorization.revisionOf().");
    let revision: unknown = null;
    if (policy && typeof policy === 'object' && !Array.isArray(policy)) {
      revision = this.snapshot(
        (policy as { revision?: unknown }).revision);
    }
    log.debug("Leaving AgentAuthorization.revisionOf().");
    return revision;
  }

  /**
   * Whether the value is a relationship record: an object with an
   * operations list or a resources list. A missing argument is not
   * this; that is a missing input. An empty list is still a list.
   *
   * @param value - the relationship argument
   * @returns true when the record can be decided
   */
  private isRelationship(value: unknown): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentAuthorization.isRelationship().");
    let ok = false;
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      const row = value as { operations?: unknown; resources?: unknown };
      ok = Array.isArray(row.operations) || Array.isArray(row.resources);
    }
    log.debug("Leaving AgentAuthorization.isRelationship().");
    return ok;
  }

  /**
   * Whether `policy.deny` names this operation on this resource.
   *
   * @param policy - the caller's policy
   * @param operation - the operation being decided
   * @param resource - the resource being decided
   * @returns true when one entry matches both
   */
  private denied(policy: unknown, operation: string,
      resource: string): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentAuthorization.denied().");
    let hit = false;
    if (policy && typeof policy === 'object' && !Array.isArray(policy)) {
      const list = (policy as { deny?: unknown }).deny;
      if (Array.isArray(list)) {
        for (let i = 0; i < list.length; i += 1) {
          const row = list[i];
          if (row && typeof row === 'object') {
            const op = this.text(
              (row as { operation?: unknown }).operation);
            const named = this.text(
              (row as { resource?: unknown }).resource);
            if (op === operation && named === resource) {
              hit = true;
            }
          }
        }
      }
    }
    log.debug("Leaving AgentAuthorization.denied().");
    return hit;
  }

  /**
   * The refusal, or null when the relationship permits.
   *
   * Gateway fields are not read here. A relationship, a session, a
   * policy, or a risk the gateway attached does not change the
   * outcome.
   *
   * @param body - the caller's argument
   * @returns the code and the sentence, or null to permit
   */
  private failure(body: DecideInput): Failure | null {
    const { log } = this.deps;
    log.debug("Entering AgentAuthorization.failure().");
    const subject = this.subjectText(body.subject);
    const operation = this.text(body.operation);
    const resource = this.text(body.resource);
    let found: Failure | null = null;
    if (!subject) {
      found = { code: MISSING, sentence: NAME_SUBJECT };
    } else if (!operation) {
      found = { code: MISSING, sentence: NAME_OPERATION };
    } else if (!resource) {
      found = { code: MISSING, sentence: NAME_RESOURCE };
    } else if (body.relationship === undefined ||
        body.relationship === null) {
      found = { code: MISSING, sentence: NAME_RELATIONSHIP };
    } else if (!this.isRelationship(body.relationship)) {
      found = { code: NO_RELATIONSHIP, sentence: NOT_A_RELATIONSHIP };
    } else {
      const row = body.relationship as {
        operations?: unknown;
        resources?: unknown;
      };
      const operations = this.strings(row.operations);
      const resources = this.strings(row.resources);
      const capabilities = this.strings(body.capabilities);
      const delegatedOperation = this.contains(operations, operation);
      const delegatedResource = this.contains(resources, resource);
      const payrollDescribed = this.contains(capabilities, PAYROLL_PAY) &&
        !this.contains(operations, PAYROLL_PAY);
      const capabilityOnly = this.contains(capabilities, operation) &&
        !delegatedOperation;
      if (payrollDescribed || capabilityOnly) {
        found = { code: CAPABILITY, sentence: CAPABILITY_GRANTS_NOTHING };
      } else if (delegatedOperation && delegatedResource &&
          this.denied(body.policy, operation, resource)) {
        found = { code: EXPLICIT_DENY, sentence: EXPLICIT_DENY_WINS };
      } else if (!delegatedOperation) {
        found = { code: NOT_DELEGATED, sentence: OPERATION_NOT_DELEGATED };
      } else if (!delegatedResource) {
        found = {
          code: NOT_DELEGATED,
          sentence: RESOURCE_NOT_DELEGATED
        };
      }
    }
    log.debug("Leaving AgentAuthorization.failure().");
    return found;
  }

  /**
   * Appends one explanation and drops the oldest past the cap.
   *
   * @param realm - the partition
   * @param revision - the revision this decision used
   * @param decision - permit or deny
   * @param why - the sentence recorded with it
   */
  private record(realm: string, revision: unknown,
      decision: 'deny' | 'permit', why: string): void {
    const { log } = this.deps;
    log.debug("Entering AgentAuthorization.record().");
    const partition = explanations.realmMap(realm);
    const prior = partition.get(ROW_KEY);
    const next: Explanation[] = [];
    if (Array.isArray(prior)) {
      for (let i = 0; i < prior.length; i += 1) {
        next.push(prior[i]);
      }
    }
    next.push({
      revision: revision,
      decision: decision,
      why: why
    });
    while (next.length > AgentAuthorization.EXPLANATION_CAP) {
      next.shift();
    }
    partition.set(ROW_KEY, next);
    log.debug("Leaving AgentAuthorization.record().");
  }

  /**
   * A denial. The code is marked on the result and is not a field a
   * caller can read back by enumerating it. The explanation keeps the
   * revision passed in, which is the policy's revision at this call.
   *
   * @param code - the error code
   * @param sentence - what the caller is told
   * @param revision - the copied policy revision
   * @param realm - the partition
   * @returns `{ ok: false, errors, decision: 'deny' }`
   */
  private refuse(code: string, sentence: string, revision: unknown,
      realm: string): Refused {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentAuthorization.refuse().");
    const out: Refused = {
      ok: false,
      errors: [sentence],
      decision: 'deny'
    };
    codes.mark(out, code);
    this.record(realm, revision, 'deny', sentence);
    log.warn(codes.tag(code) + 'agent authorization: ' + sentence);
    log.debug("Leaving AgentAuthorization.refuse().");
    return out;
  }

  /**
   * A permit. The relationship delegated this operation on this
   * resource, and no explicit deny matched.
   *
   * @param revision - the copied policy revision
   * @param realm - the partition
   * @returns `{ ok: true, decision: 'permit' }`
   */
  private permit(revision: unknown, realm: string): Permitted {
    const { log } = this.deps;
    log.debug("Entering AgentAuthorization.permit().");
    this.record(realm, revision, 'permit', PERMITTED);
    const out: Permitted = { ok: true, decision: 'permit' };
    log.debug("Leaving AgentAuthorization.permit().");
    return out;
  }

  /**
   * Decides one operation on one resource.
   *
   * `gateway` is ignored when the caller passes one. The relationship
   * is the relationship argument, and the revision is `policy.revision`
   * on that same argument.
   *
   * @param input - subject, operation, resource, relationship,
   *   capabilities, policy, and realm
   * @returns a permit, or a denial with one sentence
   */
  decide(input: DecideInput): Decision {
    const { log } = this.deps;
    log.debug("Entering AgentAuthorization.decide().");
    const body = input && typeof input === 'object' ? input : {};
    const realm = this.realmId(body.realm);
    const revision = this.revisionOf(body.policy);
    const failure = this.failure(body);
    let result: Decision;
    if (failure) {
      result = this.refuse(failure.code, failure.sentence, revision,
        realm);
    } else {
      result = this.permit(revision, realm);
    }
    log.debug("Leaving AgentAuthorization.decide().");
    return result;
  }

  /**
   * The explanations recorded for a realm, oldest first. Each row is
   * a copy. The revision on it is the revision that decision used.
   *
   * @param realm - the realm argument, or the default realm
   * @returns the copied rows
   */
  explanations(realm?: unknown): Explanation[] {
    const { log } = this.deps;
    log.debug("Entering AgentAuthorization.explanations().");
    const partition = explanations.realmMap(this.realmId(realm));
    const prior = partition.get(ROW_KEY);
    const out: Explanation[] = [];
    if (Array.isArray(prior)) {
      for (let i = 0; i < prior.length; i += 1) {
        const row = prior[i];
        out.push({
          revision: this.snapshot(row && row.revision),
          decision: row && row.decision,
          why: row && row.why
        });
      }
    }
    log.debug("Leaving AgentAuthorization.explanations().");
    return out;
  }
}

const agentAuthorization = new AgentAuthorization();

export = agentAuthorization;
