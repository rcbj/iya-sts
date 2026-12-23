// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_approvals.ts
//
// ---------------------------------------------------------------------------
// ONE TRANSACTION, SPENT ONCE (#3028, section 12).
//
// ask() stores a pending approval. The caller passes the
// relationship `{ delegator, delegate, status, expiresAt }`. This
// module does not read the directory and does not import the
// delegation store. The caller is the ask's delegator, and that
// person has to be the relationship's delegator. The relationship
// has to name the agent. It is live only when its status is
// `active` and its expiry is an instant still in the future. A
// missing relationship, a missing status, a status that is not
// `active`, or an expiry that is missing, unreadable, or past, is
// refused. Nothing here treats a missing relationship as live.
//
// redeem() hashes the fields the caller presents and, when they
// are the approval that was asked, spends it by calling
// cluster_claims.claim(). The scope is `agent-approval` and the
// value is the approval id. The claim is the spend: two redeems at
// once produce one success, and a claim that answers `store` is
// refused. Nothing here takes its own lock.
//
// The hash covers the approval id, the payment id, the amount, the
// payee, the agent, the relationship and the delegator, in that
// order. A field omitted on redeem is hashed as absent. It is not
// copied off the stored row, and a row with no hash is not given
// one. The row keeps the hash, the agent id, the relationship id,
// the expiry, the state and, when the ask required it, `webauthn`.
// It also keeps the operation and the resource when the ask named
// them. It does not keep the amount or the payee, so a later redeem
// cannot fill them in. An omitted operation or resource, when the
// ask named one, is a mismatch and is not copied from the row.
// Neither field is in the hash. The approver is not in the hash.
// An approver who is the agent, or the urn:uuid of that agent, is
// refused, and that attempt does not spend the approval. When the
// second argument names an approver, that name is the subject and
// the body's approver is not required.
//
// A policy that required WebAuthn is remembered on the row. A
// redeem whose presented `amr` does not include `webauthn` is
// refused, including a password (`pwd`), and the approval stays
// unspent. Omitting `requiredAmr` on the redeem does not clear the
// row. When the second argument is passed, `amr` comes from that
// argument and not from the body. An oauth-client credential on
// that argument is refused when it is this agent. The portal page
// that would complete that ceremony is not this module.
//
// The pending list holds at most CAP rows. An ask that finds the
// list full drops expired unspent rows first. A new ask is not
// refused while those rows were the only reason it was full.
//
// A library (rule 3). It registers no route. Standing approval is
// not this module. A redeem whose stored agent id is an agent form
// is checked against the restriction hold before the claim. The
// hold is not a hashed field, and a host on the redeem body is not
// read and is not filled from the row. No host id was accepted with
// the redeem, so an agent form is the missing-host refusal and the
// approval is not spent. A refused redeem is not remembered as
// redeemed. The claim still has not run. A username is not an
// agent form and is not checked.
//
// requiresApproval reads the relationship's own `approval` field.
// `ciba` and `webauthn` require an approval. `none`, and a missing
// relationship, do not. matches does not ask and does not redeem.
// ---------------------------------------------------------------------------

import bunyan = require('bunyan');
import config = require('./config');
import errorCodes = require('./error_codes');
import stsCrypto = require('./crypto');
import realms = require('./realms');
import claims = require('../cluster/cluster_claims');

const log = bunyan.createLogger({ name: 'sts-agent-approvals' });
config.registerLogger(log);

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/;

const NAME_APPROVAL = 'Name the approval.';
const NAME_DELEGATOR = 'Name the delegator.';
const NAME_AGENT = 'Name the agent.';
const NAME_RELATIONSHIP = 'Name the relationship.';
const NAME_PAYMENT = 'Name the payment.';
const NAME_AMOUNT = 'Name the amount.';
const NAME_PAYEE = 'Name the payee.';
const NAME_EXPIRY = 'Name when the approval expires.';
const BAD_EXPIRY = 'The expiry must be an ISO-8601 instant in UTC, ' +
  'such as 2026-12-19T00:00:00Z.';
const ALREADY = 'That approval was already asked.';
const FULL = 'The list of approvals is full.';
const MISMATCH = 'The approval does not match the transaction.';
const SPENT = 'That approval was already spent.';
const EXPIRED = 'That approval has expired.';
const REJECTED = 'That approval was rejected.';
const AGENT = 'An agent cannot approve its own action.';
const UNCONFIRMED = 'The approval could not be confirmed unused.';
const NO_APPROVAL = 'No such approval.';
const NAME_REL = 'The relationship was not passed.';
const NOT_DELEGATOR =
  'The caller is not the relationship\'s delegator.';
const NOT_AGENT = 'The relationship does not name the agent.';
const NOT_LIVE = 'The relationship is not live.';
const NEEDS_WEBAUTHN =
  'The approval requires a WebAuthn authentication.';

interface Refusal {
  ok: false;
  errors: string[];
}

interface Accepted {
  ok: true;
}

type Decision = Refusal | Accepted;

interface ApprovalRow {
  approvalId: string;
  agentId: string;
  relationshipId: string;
  operation: string;
  resource: string;
  hash: string;
  expiresAt: number;
  status: 'pending' | 'rejected' | 'spent';
  realm: string;
  requiredAmr: string;
  redeemed: boolean;
}

interface AskReady {
  ok: true;
  realm: string;
  approvalId: string;
  agentId: string;
  delegator: string;
  relationshipId: string;
  paymentId: string;
  amount: string;
  payee: string;
  operation: string;
  resource: string;
  expiresAt: number;
  requiredAmr: string;
}

interface RedeemReady {
  ok: true;
  row: ApprovalRow;
  hash: string;
  approver: string;
  amr: unknown;
  requireWebAuthn: boolean;
}

interface ExpiryMissing {
  kind: 'missing';
}

interface ExpiryBad {
  kind: 'bad';
}

interface ExpiryAt {
  kind: 'at';
  at: number;
}

type ExpiryRead = ExpiryMissing | ExpiryBad | ExpiryAt;

interface ClaimAnswer {
  ok?: boolean;
  reason?: string;
}

interface AgentApprovalDeps {
  log: {
    debug(message: string): void;
    warn(message: string): void;
  };
  errorCodes: {
    mark(target: object, code: string): object;
    tag(code: string): string;
  };
  crypto: {
    digest(algorithm: string, data: string, encoding: string): string;
    constantTimeEquals(left: string, right: string): boolean;
  };
  realms: {
    currentId(): string;
  };
  claims: {
    claim(opts: {
      scope: string;
      value: string;
      ttlMs: number;
      realm: string;
    }): Promise<ClaimAnswer>;
  };
  now(): number;
}

/**
 * One-transaction approvals for an agent payment (#3028).
 *
 * The instance the module exports is the one the process uses. A
 * second instance has a list of its own and the same claim store.
 */
class AgentApprovals {
  // The pending list's ceiling. Expired unspent rows are dropped
  // before an ask is refused for being full.
  static readonly CAP = 10000;
  static readonly CLAIM_SCOPE = 'agent-approval';
  static readonly CODE_ASK = 'STS-AGENT-0135';
  static readonly CODE_MISMATCH = 'STS-AGENT-0136';
  static readonly CODE_SPENT = 'STS-AGENT-0137';
  static readonly CODE_EXPIRED = 'STS-AGENT-0138';
  static readonly CODE_REJECTED = 'STS-AGENT-0139';
  static readonly CODE_AGENT = 'STS-AGENT-0140';
  static readonly CODE_AMR = 'STS-AGENT-0200';

  private readonly rows = new Map<string, ApprovalRow>();

  /**
   * @param deps - the logger, the claim store, the clock and the
   *   hash
   */
  constructor(private readonly deps: AgentApprovalDeps) {
    deps.log.debug("Entering AgentApprovals.constructor().");
    deps.log.debug("Leaving AgentApprovals.constructor().");
  }

  /**
   * The dependencies of the instance this module exports.
   *
   * @returns the real claim store, clock and hash
   */
  static defaultDeps(): AgentApprovalDeps {
    log.debug("Entering AgentApprovals.defaultDeps().");
    const deps: AgentApprovalDeps = {
      log: log,
      errorCodes: errorCodes,
      crypto: stsCrypto,
      realms: realms,
      claims: claims,
      now: function () {
        return Date.now();
      }
    };
    log.debug("Leaving AgentApprovals.defaultDeps().");
    return deps;
  }

  /**
   * Stores a pending approval. A missing field is refused. Nothing
   * is invented for it.
   *
   * @param input - the approval id, the delegator, the agent, the
   *   relationship id, the payment, the amount, the payee, the
   *   expiry, and `relationship` as the caller read it
   * @returns the acceptance, or one sentence
   */
  ask(input: unknown): Decision {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentApprovals.ask().");
    const read = this.readAsk(input);
    if (!read.ok) {
      logger.debug("Leaving AgentApprovals.ask().");
      return read;
    }
    const key = this.keyOf(read.realm, read.approvalId);
    if (this.rows.has(key)) {
      const refusal = this.refuse(AgentApprovals.CODE_ASK, ALREADY);
      logger.debug("Leaving AgentApprovals.ask().");
      return refusal;
    }
    if (!this.roomForAnother()) {
      const refusal = this.refuse(AgentApprovals.CODE_ASK, FULL);
      logger.debug("Leaving AgentApprovals.ask().");
      return refusal;
    }
    const parts = [read.approvalId, read.paymentId, read.amount,
      read.payee, read.agentId, read.relationshipId, read.delegator];
    this.rows.set(key, {
      approvalId: read.approvalId,
      agentId: read.agentId,
      relationshipId: read.relationshipId,
      operation: read.operation,
      resource: read.resource,
      hash: this.hashOf(parts),
      expiresAt: read.expiresAt,
      status: 'pending',
      realm: read.realm,
      requiredAmr: read.requiredAmr,
      redeemed: false
    });
    require('./agent_metrics').record('approvalsRequested', read.agentId);
    logger.debug("Leaving AgentApprovals.ask().");
    return { ok: true };
  }

  /**
   * Spends a pending approval when the presented fields hash to the
   * stored approval. An omitted field is a mismatch.
   *
   * The second argument, when it is an object, is the authentication
   * that happened. Its `amr` is checked instead of the body's, and
   * an oauth-client credential that is this agent is refused. One
   * argument keeps the body's `amr` and approver.
   *
   * @param input - the same transaction fields, plus the approver
   * @param evidence - the authentication, when one was verified
   * @returns a promise of the acceptance, or one sentence
   */
  redeem(input: unknown, evidence?: unknown): Promise<Decision> {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentApprovals.redeem().");
    const proof = this.recordOf(evidence);
    const ready = this.readRedeem(input, proof);
    if (!ready.ok) {
      logger.debug("Leaving AgentApprovals.redeem().");
      return Promise.resolve(ready);
    }
    const agent = this.agentApprover(ready.approver, ready.row);
    if (agent) {
      logger.debug("Leaving AgentApprovals.redeem().");
      return Promise.resolve(agent);
    }
    if (!this.sameHash(ready.hash, ready.row.hash)) {
      const refusal = this.refuse(AgentApprovals.CODE_MISMATCH,
        MISMATCH);
      logger.debug("Leaving AgentApprovals.redeem().");
      return Promise.resolve(refusal);
    }
    const closed = this.closed(ready.row);
    if (closed) {
      logger.debug("Leaving AgentApprovals.redeem().");
      return Promise.resolve(closed);
    }
    if (ready.requireWebAuthn &&
        !this.includesAmr(ready.amr, 'webauthn')) {
      const refusal = this.refuse(AgentApprovals.CODE_AMR,
        NEEDS_WEBAUTHN);
      logger.debug("Leaving AgentApprovals.redeem().");
      return Promise.resolve(refusal);
    }
    const bound = this.bindingRefused(ready.row, input);
    if (bound) {
      logger.debug("Leaving AgentApprovals.redeem().");
      return Promise.resolve(bound);
    }
    // After the hash, so a mismatch is still reported when this
    // client is not the agent, and before the claim, so a refusal
    // does not spend. The lookup grants nothing. A host is not read
    // from the body or from this argument.
    if (proof) {
      const credential = this.oauthClientRefused(ready.row, proof);
      if (credential) {
        logger.debug("Leaving AgentApprovals.redeem().");
        return Promise.resolve(credential);
      }
    }
    // An agent form is the restriction hold, before the claim, so a
    // refusal does not spend the approval. No host id was accepted
    // with this redeem. The check is asked with no host. A host on
    // the body is not read, and an omitted field is still not filled
    // from the row. A username is not an agent form.
    const held = this.agentHold(ready.row);
    if (held) {
      // The hold refused. The row stays pending and unredeemed, so a
      // decision cannot treat this redeem as the approval it asked for.
      logger.debug("Leaving AgentApprovals.redeem(). Held.");
      return Promise.resolve(held);
    }
    const ttlMs = this.ttl(ready.row);
    const row = ready.row;
    let pending: Promise<ClaimAnswer>;
    try {
      pending = this.deps.claims.claim({
        scope: AgentApprovals.CLAIM_SCOPE,
        value: row.approvalId,
        ttlMs: ttlMs,
        realm: row.realm
      });
    } catch (e) {
      logger.debug("Caught in AgentApprovals.redeem(): " +
        ((e && (e as Error).message) || e));
      const refusal = this.refuse(AgentApprovals.CODE_SPENT,
        UNCONFIRMED);
      logger.debug("Leaving AgentApprovals.redeem().");
      return Promise.resolve(refusal);
    }
    const self = this;
    logger.debug("Leaving AgentApprovals.redeem().");
    return Promise.resolve(pending).then(function (claimed) {
      return self.afterClaim(row, claimed);
    }, function (e) {
      self.deps.log.debug("Caught in AgentApprovals.redeem(): " +
        ((e && (e as Error).message) || e));
      return self.refuse(AgentApprovals.CODE_SPENT, UNCONFIRMED);
    });
  }

  /**
   * Marks a pending approval rejected. A later redeem is refused.
   *
   * @param approvalId - the approval that was asked
   * @returns the acceptance, or one sentence
   */
  reject(approvalId: unknown): Decision {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentApprovals.reject().");
    const id = this.textOf(approvalId);
    if (!id) {
      const refusal = this.refuse(AgentApprovals.CODE_ASK, NO_APPROVAL);
      logger.debug("Leaving AgentApprovals.reject().");
      return refusal;
    }
    const row = this.rows.get(this.keyOf(this.realmNow(), id));
    if (!row) {
      const refusal = this.refuse(AgentApprovals.CODE_ASK, NO_APPROVAL);
      logger.debug("Leaving AgentApprovals.reject().");
      return refusal;
    }
    if (row.status === 'spent') {
      const refusal = this.refuse(AgentApprovals.CODE_SPENT, SPENT);
      logger.debug("Leaving AgentApprovals.reject().");
      return refusal;
    }
    row.status = 'rejected';
    logger.debug("Leaving AgentApprovals.reject().");
    return { ok: true };
  }

  /**
   * Whether the relationship requires an approval (#3028).
   *
   * The field is the delegation's `approval`. `ciba` and `webauthn`
   * require one. `none`, an empty field, and a missing relationship
   * do not. This does not ask and does not redeem.
   *
   * @param relationship - the stored relationship, or null
   * @returns true when a decision must find a redeemed approval
   */
  requiresApproval(relationship: unknown): boolean {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentApprovals.requiresApproval().");
    const rel = this.recordOf(relationship);
    const approval = rel ? this.textOf(rel.approval) : null;
    let yes = false;
    if (approval === 'ciba' || approval === 'webauthn') {
      yes = true;
    }
    logger.debug("Leaving AgentApprovals.requiresApproval(). " + yes);
    return yes;
  }

  /**
   * Whether an approval was asked and redeemed for this agent,
   * relationship, operation and resource.
   *
   * A missing field is not a match. The row is not a source of
   * fields for a redeem. This does not spend the approval.
   *
   * @param query - agentId, relationshipId, operation, resource
   * @returns true when one row covers that tuple
   */
  matches(query: unknown): boolean {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentApprovals.matches().");
    const record = this.recordOf(query);
    const agentId = record ? this.textOf(record.agentId) : null;
    const relationshipId = record ?
      this.textOf(record.relationshipId) : null;
    const operation = record ? this.textOf(record.operation) : null;
    const resource = record ? this.textOf(record.resource) : null;
    if (!agentId || !relationshipId || !operation || !resource) {
      logger.debug("Leaving AgentApprovals.matches(). No.");
      return false;
    }
    const who = agentId;
    const relId = relationshipId;
    const op = operation;
    const what = resource;
    const realm = this.realmNow();
    const now = this.deps.now();
    const self = this;
    let found = false;
    this.rows.forEach(function (row) {
      if (found || row.realm !== realm) {
        return;
      }
      if (!self.sameParty(who, row.agentId) ||
          row.relationshipId !== relId ||
          row.operation !== op || row.resource !== what) {
        return;
      }
      if (row.status === 'rejected' || row.expiresAt <= now) {
        return;
      }
      if (row.redeemed === true || row.status === 'spent') {
        found = true;
      }
    });
    logger.debug("Leaving AgentApprovals.matches(). " + found);
    return found;
  }

  /**
   * The refusal a decision uses when no matching approval was
   * redeemed. The sentence is the redeem mismatch. Nothing is spent.
   *
   * @returns `{ ok: false, errors }`
   */
  unmatched(): Refusal {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentApprovals.unmatched().");
    const refusal = this.refuse(AgentApprovals.CODE_MISMATCH,
      MISMATCH);
    logger.debug("Leaving AgentApprovals.unmatched().");
    return refusal;
  }

  /**
   * A refusal. The code is marked on the result and is not one of
   * its enumerable fields.
   *
   * @param code - the operator's code
   * @param sentence - what the caller is told
   * @returns `{ ok: false, errors }`
   */
  refuse(code: string, sentence: string): Refusal {
    const { log: logger, errorCodes: codes } = this.deps;
    logger.debug("Entering AgentApprovals.refuse().");
    const out: Refusal = { ok: false, errors: [sentence] };
    codes.mark(out, code);
    logger.warn(codes.tag(code) + 'agent approvals: ' + sentence);
    logger.debug("Leaving AgentApprovals.refuse().");
    return out;
  }

  /**
   * The ask, or the first missing field. The parts are not hashed
   * here: the caller hashes the values it just checked.
   *
   * @param input - the ask body
   * @returns the fields, or a refusal
   */
  readAsk(input: unknown): AskReady | Refusal {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentApprovals.readAsk().");
    const record = this.recordOf(input);
    const approvalId = record ? this.textOf(record.approvalId) : null;
    if (!approvalId) {
      const refusal = this.refuse(AgentApprovals.CODE_ASK,
        NAME_APPROVAL);
      logger.debug("Leaving AgentApprovals.readAsk().");
      return refusal;
    }
    const delegator = this.textOf(record && record.delegator);
    if (!delegator) {
      const refusal = this.refuse(AgentApprovals.CODE_ASK,
        NAME_DELEGATOR);
      logger.debug("Leaving AgentApprovals.readAsk().");
      return refusal;
    }
    const agentId = this.textOf(record && record.agentId);
    if (!agentId) {
      const refusal = this.refuse(AgentApprovals.CODE_ASK, NAME_AGENT);
      logger.debug("Leaving AgentApprovals.readAsk().");
      return refusal;
    }
    const relationshipId = this.textOf(record &&
      record.relationshipId);
    if (!relationshipId) {
      const refusal = this.refuse(AgentApprovals.CODE_ASK,
        NAME_RELATIONSHIP);
      logger.debug("Leaving AgentApprovals.readAsk().");
      return refusal;
    }
    const paymentId = this.textOf(record && record.paymentId);
    if (!paymentId) {
      const refusal = this.refuse(AgentApprovals.CODE_ASK,
        NAME_PAYMENT);
      logger.debug("Leaving AgentApprovals.readAsk().");
      return refusal;
    }
    const amount = this.amountOf(record && record.amount);
    if (!amount) {
      const refusal = this.refuse(AgentApprovals.CODE_ASK, NAME_AMOUNT);
      logger.debug("Leaving AgentApprovals.readAsk().");
      return refusal;
    }
    const payee = this.textOf(record && record.payee);
    if (!payee) {
      const refusal = this.refuse(AgentApprovals.CODE_ASK, NAME_PAYEE);
      logger.debug("Leaving AgentApprovals.readAsk().");
      return refusal;
    }
    const expiry = this.expiryOf(record && record.expiresAt);
    if (expiry.kind === 'missing') {
      const refusal = this.refuse(AgentApprovals.CODE_ASK, NAME_EXPIRY);
      logger.debug("Leaving AgentApprovals.readAsk().");
      return refusal;
    }
    if (expiry.kind === 'bad') {
      const refusal = this.refuse(AgentApprovals.CODE_ASK, BAD_EXPIRY);
      logger.debug("Leaving AgentApprovals.readAsk().");
      return refusal;
    }
    const held = this.relationshipRefused(record, delegator, agentId);
    if (held) {
      logger.debug("Leaving AgentApprovals.readAsk().");
      return held;
    }
    const requiredAmr = this.requiredAmrOf(record);
    const operation = this.textOf(record && record.operation) || '';
    const resource = this.textOf(record && record.resource) || '';
    const ready: AskReady = {
      ok: true,
      realm: this.realmNow(),
      approvalId: approvalId,
      agentId: agentId,
      delegator: delegator,
      relationshipId: relationshipId,
      paymentId: paymentId,
      amount: amount,
      payee: payee,
      operation: operation,
      resource: resource,
      expiresAt: expiry.at,
      requiredAmr: requiredAmr
    };
    logger.debug("Leaving AgentApprovals.readAsk().");
    return ready;
  }

  /**
   * The presented hash. The stored row is found by the approval id
   * and is not a source of fields. An unknown id is a mismatch.
   * The hash is only the input's fields. Evidence, when passed,
   * supplies the approver and the `amr`, and the body's `requiredAmr`
   * does not turn the WebAuthn check on or off.
   *
   * @param input - the redeem body
   * @param evidence - the second argument, or null
   * @returns the row and the presented hash, or a mismatch
   */
  readRedeem(input: unknown,
      evidence: Record<string, unknown> | null): RedeemReady | Refusal {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentApprovals.readRedeem().");
    const record = this.recordOf(input);
    const approvalId = record ? this.textOf(record.approvalId) : null;
    if (!approvalId) {
      const refusal = this.refuse(AgentApprovals.CODE_MISMATCH,
        MISMATCH);
      logger.debug("Leaving AgentApprovals.readRedeem().");
      return refusal;
    }
    const row = this.rows.get(this.keyOf(this.realmNow(), approvalId));
    if (!row) {
      const refusal = this.refuse(AgentApprovals.CODE_MISMATCH,
        MISMATCH);
      logger.debug("Leaving AgentApprovals.readRedeem().");
      return refusal;
    }
    let approver = record ? this.textOf(record.approver) : null;
    let amr: unknown = record ? record.amr : null;
    let fromBody = false;
    if (evidence) {
      // The body can claim webauthn, or name no approver. Neither
      // is the authentication that happened. A blank subject still
      // needs the body's approver.
      amr = evidence.amr;
      const subject = this.textOf(evidence.approver);
      if (subject && subject.trim().length > 0) {
        approver = subject;
      }
    } else {
      fromBody = this.requiredAmrOf(record) === 'webauthn';
    }
    if (!approver || approver.trim().length === 0) {
      const refusal = this.refuse(AgentApprovals.CODE_MISMATCH,
        MISMATCH);
      logger.debug("Leaving AgentApprovals.readRedeem().");
      return refusal;
    }
    const parts = this.presentedParts(record);
    const ready: RedeemReady = {
      ok: true,
      row: row,
      hash: this.hashOf(parts),
      approver: approver,
      amr: amr,
      requireWebAuthn: row.requiredAmr === 'webauthn' || fromBody
    };
    logger.debug("Leaving AgentApprovals.readRedeem().");
    return ready;
  }

  /**
   * The seven hashed fields, taken only from the object the caller
   * passed. A missing one is null. The stored row is not read.
   *
   * @param record - the redeem body, or null
   * @returns the parts, in hash order
   */
  presentedParts(record: Record<string, unknown> | null):
      Array<string | null> {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentApprovals.presentedParts().");
    const source = record || {};
    const parts = [
      this.textOf(source.approvalId),
      this.textOf(source.paymentId),
      this.amountOf(source.amount),
      this.textOf(source.payee),
      this.textOf(source.agentId),
      this.textOf(source.relationshipId),
      this.textOf(source.delegator)
    ];
    logger.debug("Leaving AgentApprovals.presentedParts().");
    return parts;
  }

  /**
   * The approver is the agent whose approval this is. Compared with
   * the stored agent id, not with a presented agent id that a caller
   * could swap.
   *
   * @param approver - the presented approver
   * @param row - the stored approval
   * @returns the refusal, or null when the approver is someone else
   */
  agentApprover(approver: string, row: ApprovalRow): Refusal | null {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentApprovals.agentApprover().");
    const who = approver.trim().toLowerCase();
    const id = row.agentId.trim().toLowerCase();
    let self = false;
    if (who.length > 0 && id.length > 0) {
      if (who === id || who === 'urn:uuid:' + id) {
        self = true;
      }
    }
    if (!self) {
      logger.debug("Leaving AgentApprovals.agentApprover().");
      return null;
    }
    const refusal = this.refuse(AgentApprovals.CODE_AGENT, AGENT);
    logger.debug("Leaving AgentApprovals.agentApprover().");
    return refusal;
  }

  /**
   * An oauth-client credential that is this agent. The lookup is
   * not authority: it does not make the relationship live, delegate,
   * or issue anything. A throw, a missing answer, and two agents for
   * one client are the same refusal, and the approval is not spent.
   * Another client is not a refusal. Compared with the stored agent
   * id, not with a presented one and not with the approver.
   *
   * @param row - the stored approval
   * @param evidence - the second argument
   * @returns the refusal, or null when the credential is not this agent
   */
  oauthClientRefused(row: ApprovalRow,
      evidence: Record<string, unknown>): Refusal | null {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentApprovals.oauthClientRefused().");
    const cred = this.recordOf(evidence.credential);
    const kind = cred ? this.textOf(cred.kind) : null;
    const clientId = cred ? this.textOf(cred.clientId) : null;
    if (kind !== 'oauth-client' || !clientId) {
      logger.debug("Leaving AgentApprovals.oauthClientRefused().");
      return null;
    }
    let found: unknown = null;
    try {
      // Required here, not at load, so a one-argument redeem does
      // not load the register and this file does not join its cycle.
      const agents = require('../common/agents');
      found = agents.agentForOauthClient(clientId);
    } catch (e) {
      logger.debug("Caught in AgentApprovals.oauthClientRefused(): " +
        ((e && (e as Error).message) || e));
      const refusal = this.refuse(AgentApprovals.CODE_AGENT, AGENT);
      logger.debug("Leaving AgentApprovals.oauthClientRefused().");
      return refusal;
    }
    const answer = this.recordOf(found);
    if (!answer || answer.ok !== true) {
      const refusal = this.refuse(AgentApprovals.CODE_AGENT, AGENT);
      logger.debug("Leaving AgentApprovals.oauthClientRefused().");
      return refusal;
    }
    const named = this.textOf(answer.agentId);
    if (named && this.sameAgentId(named, row.agentId)) {
      const refusal = this.refuse(AgentApprovals.CODE_AGENT, AGENT);
      logger.debug("Leaving AgentApprovals.oauthClientRefused().");
      return refusal;
    }
    logger.debug("Leaving AgentApprovals.oauthClientRefused().");
    return null;
  }

  /**
   * The looked-up agent and the stored agent id. The lookup returns
   * `urn:uuid:` plus the identifier and does not lowercase it. The
   * row may store either spelling. Either one may be the other with
   * that prefix. The presented agent id is not read.
   *
   * @param found - the agent id the lookup returned
   * @param stored - the approval's agent id
   * @returns true when they name the same agent
   */
  sameAgentId(found: string, stored: string): boolean {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentApprovals.sameAgentId().");
    const left = found.trim().toLowerCase();
    const right = stored.trim().toLowerCase();
    let same = false;
    if (left.length > 0 && right.length > 0) {
      if (left === right || left === 'urn:uuid:' + right ||
          right === 'urn:uuid:' + left) {
        same = true;
      }
    }
    logger.debug("Leaving AgentApprovals.sameAgentId().");
    return same;
  }

  /**
   * Rejected, expired, or already spent. Pending returns null so the
   * caller can spend it.
   *
   * @param row - the stored approval
   * @returns the refusal, or null while it is still pending
   */
  closed(row: ApprovalRow): Refusal | null {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentApprovals.closed().");
    if (row.status === 'rejected') {
      const refusal = this.refuse(AgentApprovals.CODE_REJECTED,
        REJECTED);
      logger.debug("Leaving AgentApprovals.closed().");
      return refusal;
    }
    if (row.expiresAt <= this.deps.now()) {
      const refusal = this.refuse(AgentApprovals.CODE_EXPIRED, EXPIRED);
      logger.debug("Leaving AgentApprovals.closed().");
      return refusal;
    }
    if (row.status === 'spent') {
      const refusal = this.refuse(AgentApprovals.CODE_SPENT, SPENT);
      logger.debug("Leaving AgentApprovals.closed().");
      return refusal;
    }
    logger.debug("Leaving AgentApprovals.closed().");
    return null;
  }

  /**
   * What the claim answered. A `used` claim records the spend. A
   * `store` claim does not: the approval stays pending and the
   * redeem is still refused.
   *
   * @param row - the approval the claim was for
   * @param claimed - the claim's answer, which does not reject
   * @returns the acceptance, or one sentence
   */
  afterClaim(row: ApprovalRow, claimed: ClaimAnswer | null): Decision {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentApprovals.afterClaim().");
    if (row.status === 'rejected') {
      const refusal = this.refuse(AgentApprovals.CODE_REJECTED,
        REJECTED);
      logger.debug("Leaving AgentApprovals.afterClaim().");
      return refusal;
    }
    if (row.expiresAt <= this.deps.now()) {
      const refusal = this.refuse(AgentApprovals.CODE_EXPIRED, EXPIRED);
      logger.debug("Leaving AgentApprovals.afterClaim().");
      return refusal;
    }
    if (claimed && claimed.ok === true) {
      row.status = 'spent';
      row.redeemed = true;
      require('./agent_metrics').record('approvalsSpent', row.agentId);
      logger.debug("Leaving AgentApprovals.afterClaim().");
      return { ok: true };
    }
    if (claimed && claimed.reason === 'used') {
      row.status = 'spent';
      const refusal = this.refuse(AgentApprovals.CODE_SPENT, SPENT);
      logger.debug("Leaving AgentApprovals.afterClaim().");
      return refusal;
    }
    const refusal = this.refuse(AgentApprovals.CODE_SPENT, UNCONFIRMED);
    logger.debug("Leaving AgentApprovals.afterClaim().");
    return refusal;
  }

  /**
   * How long the claim has to outlive the approval. The claim's own
   * ceiling may be shorter; the row's spent state is what refuses a
   * redeem after that.
   *
   * @param row - the stored approval
   * @returns a lifetime in milliseconds, at least one second
   */
  ttl(row: ApprovalRow): number {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentApprovals.ttl().");
    let ttlMs = Math.floor(row.expiresAt - this.deps.now());
    if (!isFinite(ttlMs) || ttlMs < 1000) {
      ttlMs = 1000;
    }
    logger.debug("Leaving AgentApprovals.ttl().");
    return ttlMs;
  }

  /**
   * True when the presented hash is the stored one. An empty stored
   * hash does not match, and it is not replaced.
   *
   * @param presented - the hash of the redeem body
   * @param stored - the hash written at ask
   * @returns true when they are the same
   */
  sameHash(presented: string, stored: string): boolean {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentApprovals.sameHash().");
    let same = false;
    if (typeof stored === 'string' && stored.length > 0 &&
        typeof presented === 'string' && presented.length > 0) {
      same = this.deps.crypto.constantTimeEquals(presented, stored);
    }
    logger.debug("Leaving AgentApprovals.sameHash().");
    return same;
  }

  /**
   * SHA-256 of the parts, in hash order. Null is a missing field and
   * is not a stand-in for a stored value.
   *
   * @param parts - the seven fields
   * @returns the base64url digest
   */
  hashOf(parts: Array<string | null>): string {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentApprovals.hashOf().");
    const digest = this.deps.crypto.digest('sha256',
      JSON.stringify(parts), 'base64url');
    logger.debug("Leaving AgentApprovals.hashOf().");
    return digest;
  }

  /**
   * Room for one more row. At the cap, expired unspent rows go first.
   *
   * @returns true when a row can be stored
   */
  roomForAnother(): boolean {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentApprovals.roomForAnother().");
    if (this.rows.size < AgentApprovals.CAP) {
      logger.debug("Leaving AgentApprovals.roomForAnother().");
      return true;
    }
    this.evictExpired(this.deps.now());
    const open = this.rows.size < AgentApprovals.CAP;
    logger.debug("Leaving AgentApprovals.roomForAnother(). " + open);
    return open;
  }

  /**
   * Drops expired approvals that were never spent. Rejected and
   * spent rows stay until something else removes them.
   *
   * @param now - the clock, in milliseconds
   * @returns how many rows were dropped
   */
  evictExpired(now: number): number {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentApprovals.evictExpired().");
    const dead: string[] = [];
    this.rows.forEach(function (row, key) {
      if (row.status === 'pending' && row.expiresAt <= now) {
        dead.push(key);
      }
    });
    const self = this;
    dead.forEach(function (key) {
      self.rows.delete(key);
    });
    logger.debug("Leaving AgentApprovals.evictExpired(). " +
      dead.length);
    return dead.length;
  }

  /**
   * A non-empty string, or null. A number is not coerced into one.
   *
   * @param raw - the presented value
   * @returns the string, or null when it is not one
   */
  textOf(raw: unknown): string | null {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentApprovals.textOf().");
    let out: string | null = null;
    if (typeof raw === 'string' && raw.length > 0) {
      out = raw;
    }
    logger.debug("Leaving AgentApprovals.textOf().");
    return out;
  }

  /**
   * The amount as hashed. A finite number is its JSON form. A string
   * is that string. Anything else is missing.
   *
   * @param raw - the presented amount
   * @returns the canonical text, or null
   */
  amountOf(raw: unknown): string | null {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentApprovals.amountOf().");
    let out: string | null = null;
    if (typeof raw === 'number' && isFinite(raw)) {
      out = JSON.stringify(raw);
    } else if (typeof raw === 'string' && raw.length > 0) {
      out = raw;
    }
    logger.debug("Leaving AgentApprovals.amountOf().");
    return out;
  }

  /**
   * An ISO-8601 instant in UTC. A missing value is not a bad one,
   * and a bad one is not treated as never expiring.
   *
   * @param raw - the presented expiry
   * @returns missing, bad, or the instant
   */
  expiryOf(raw: unknown): ExpiryRead {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentApprovals.expiryOf().");
    if (raw === undefined || raw === null || raw === '') {
      logger.debug("Leaving AgentApprovals.expiryOf(). Missing.");
      return { kind: 'missing' };
    }
    if (typeof raw !== 'string' || !ISO.test(raw)) {
      logger.debug("Leaving AgentApprovals.expiryOf(). Bad.");
      return { kind: 'bad' };
    }
    const at = Date.parse(raw);
    if (!isFinite(at)) {
      logger.debug("Leaving AgentApprovals.expiryOf(). Unparsed.");
      return { kind: 'bad' };
    }
    logger.debug("Leaving AgentApprovals.expiryOf().");
    return { kind: 'at', at: at };
  }

  /**
   * The body as a record. An array is not one: its indexes are not
   * the fields.
   *
   * @param input - the caller's argument
   * @returns the record, or null
   */
  recordOf(input: unknown): Record<string, unknown> | null {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentApprovals.recordOf().");
    let out: Record<string, unknown> | null = null;
    if (input && typeof input === 'object' && !Array.isArray(input)) {
      out = input as Record<string, unknown>;
    }
    logger.debug("Leaving AgentApprovals.recordOf().");
    return out;
  }

  /**
   * The ambient realm. The list and the claim are both keyed by it.
   *
   * @returns the realm id
   */
  realmNow(): string {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentApprovals.realmNow().");
    const id = this.deps.realms.currentId();
    const out = id === undefined || id === null ? '' : String(id);
    logger.debug("Leaving AgentApprovals.realmNow().");
    return out;
  }

  /**
   * The list key. Both parts are kept whole, so an id that contains
   * the other realm's text does not collide with it.
   *
   * @param realm - the realm id
   * @param approvalId - the approval id
   * @returns the key
   */
  keyOf(realm: string, approvalId: string): string {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentApprovals.keyOf().");
    const out = JSON.stringify([realm, approvalId]);
    logger.debug("Leaving AgentApprovals.keyOf().");
    return out;
  }

  /**
   * The caller is the relationship's delegator, the relationship
   * names the agent, and the relationship is live. The object is
   * the one the caller passed. A missing object is not live.
   *
   * @param record - the ask body, or null
   * @param delegator - the caller
   * @param agentId - the agent the approval is for
   * @returns a refusal, or null when the ask may be stored
   */
  relationshipRefused(record: Record<string, unknown> | null,
      delegator: string, agentId: string): Refusal | null {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentApprovals.relationshipRefused().");
    const raw = record ? record.relationship : null;
    const rel = this.recordOf(raw);
    if (!rel) {
      const refusal = this.refuse(AgentApprovals.CODE_ASK, NAME_REL);
      logger.debug("Leaving AgentApprovals.relationshipRefused().");
      return refusal;
    }
    const who = this.textOf(rel.delegator);
    if (!this.sameParty(delegator, who)) {
      const refusal = this.refuse(AgentApprovals.CODE_ASK,
        NOT_DELEGATOR);
      logger.debug("Leaving AgentApprovals.relationshipRefused().");
      return refusal;
    }
    const named = this.textOf(rel.delegate);
    if (!this.sameParty(agentId, named)) {
      const refusal = this.refuse(AgentApprovals.CODE_ASK, NOT_AGENT);
      logger.debug("Leaving AgentApprovals.relationshipRefused().");
      return refusal;
    }
    if (!this.liveRelationship(rel)) {
      const refusal = this.refuse(AgentApprovals.CODE_ASK, NOT_LIVE);
      logger.debug("Leaving AgentApprovals.relationshipRefused().");
      return refusal;
    }
    logger.debug("Leaving AgentApprovals.relationshipRefused().");
    return null;
  }

  /**
   * The same party, compared without case or surrounding space. An
   * empty name is not a party.
   *
   * @param left - the ask's text
   * @param right - the relationship's text, or null
   * @returns true when both name the same party
   */
  sameParty(left: string, right: string | null): boolean {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentApprovals.sameParty().");
    let same = false;
    if (right) {
      const ask = left.trim().toLowerCase();
      const held = right.trim().toLowerCase();
      if (ask.length > 0 && ask === held) {
        same = true;
      }
    }
    logger.debug("Leaving AgentApprovals.sameParty().");
    return same;
  }

  /**
   * Active, and the expiry is an instant still ahead of the clock.
   * A missing or unreadable expiry is not live. Suspended, revoked
   * and any other status are not live.
   *
   * @param rel - the relationship the caller passed
   * @returns true when an approval may be asked against it
   */
  liveRelationship(rel: Record<string, unknown>): boolean {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentApprovals.liveRelationship().");
    const status = this.textOf(rel.status);
    let live = false;
    if (status === 'active') {
      const expiry = this.expiryOf(rel.expiresAt);
      if (expiry.kind === 'at' && expiry.at > this.deps.now()) {
        live = true;
      }
    }
    logger.debug("Leaving AgentApprovals.liveRelationship().");
    return live;
  }

  /**
   * `webauthn` when the ask required that authentication, and ''
   * otherwise. Any other text is not that requirement.
   *
   * @param record - the ask or redeem body, or null
   * @returns `webauthn`, or ''
   */
  requiredAmrOf(record: Record<string, unknown> | null): string {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentApprovals.requiredAmrOf().");
    const raw = record ? this.textOf(record.requiredAmr) : null;
    let out = '';
    if (raw && raw.trim() === 'webauthn') {
      out = 'webauthn';
    }
    logger.debug("Leaving AgentApprovals.requiredAmrOf().");
    return out;
  }

  /**
   * Whether the presented `amr` includes the token. An array is the
   * authentication that happened. A string is that list written out.
   * A substring is not a method.
   *
   * @param amr - the presented authentication methods
   * @param token - the method that has to be there
   * @returns true when one method is the token
   */
  includesAmr(amr: unknown, token: string): boolean {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentApprovals.includesAmr().");
    let found = false;
    if (Array.isArray(amr)) {
      amr.forEach(function (one) {
        if (typeof one === 'string' && one.trim() === token) {
          found = true;
        }
      });
    } else if (typeof amr === 'string') {
      amr.split(/[\s,]+/).forEach(function (one) {
        if (one === token) {
          found = true;
        }
      });
    }
    logger.debug("Leaving AgentApprovals.includesAmr().");
    return found;
  }

  /**
   * The operation and resource the ask named, against the redeem.
   *
   * A payment approval names neither, and this is not a mismatch.
   * A field the ask named and the redeem omits is a mismatch. The
   * stored text is not written onto the redeem, and it is not hashed.
   *
   * @param row - the stored approval
   * @param input - the redeem body
   * @returns the mismatch, or null when the redeem may continue
   */
  private bindingRefused(row: ApprovalRow,
      input: unknown): Refusal | null {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentApprovals.bindingRefused().");
    const record = this.recordOf(input);
    let refused: Refusal | null = null;
    if (row.operation) {
      const presented = record ? this.textOf(record.operation) : null;
      if (presented !== row.operation) {
        refused = this.refuse(AgentApprovals.CODE_MISMATCH, MISMATCH);
      }
    }
    if (!refused && row.resource) {
      const presented = record ? this.textOf(record.resource) : null;
      if (presented !== row.resource) {
        refused = this.refuse(AgentApprovals.CODE_MISMATCH, MISMATCH);
      }
    }
    logger.debug("Leaving AgentApprovals.bindingRefused().");
    return refused;
  }

  /**
   * The restriction hold for an agent-form approval, or null when
   * this redeem is not one.
   *
   * No host id was accepted with the redeem, so the check is asked
   * with no host and refuses. The redeem body is not a source of
   * that host. A username is not checked.
   *
   * @param row - the stored approval
   * @returns the check's refusal, or null
   */
  private agentHold(row: ApprovalRow): Refusal | null {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentApprovals.agentHold().");
    let refused: Refusal | null = null;
    if (this.agentForm(row.agentId)) {
      const holds = require('./agent_holds');
      const checked = holds.check({ agentId: row.agentId });
      if (!checked || checked.ok !== true) {
        refused = checked as Refusal;
      }
    }
    logger.debug("Leaving AgentApprovals.agentHold().");
    return refused;
  }

  /**
   * Whether the stored agent id is an agent form.
   *
   * `urn:uuid:` with a body is an agent. A DN whose parent RDN is
   * exactly `ou=agents` is an agent. A username, a client id and
   * `urn:sts:client:` are not, so identity is not authority here.
   *
   * @param value - the agent id stored on the approval
   * @returns true when the hold applies
   */
  private agentForm(value: string): boolean {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentApprovals.agentForm().");
    const text = String(value || '').trim();
    const lower = text.toLowerCase();
    let agent = false;
    if (lower.indexOf('urn:sts:client:') !== 0) {
      if (lower.indexOf('urn:uuid:') === 0 &&
          text.length > 'urn:uuid:'.length &&
          text.slice('urn:uuid:'.length).trim() !== '') {
        agent = true;
      } else if (this.agentsParent(text)) {
        agent = true;
      }
    }
    logger.debug("Leaving AgentApprovals.agentForm(). " + agent);
    return agent;
  }

  /**
   * Whether the immediate parent RDN is exactly `ou=agents`.
   *
   * `ou=agentsmith` and `ou=secret-agents` are not that RDN.
   *
   * @param text - a distinguished name
   * @returns true when the second RDN is `ou=agents`
   */
  private agentsParent(text: string): boolean {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentApprovals.agentsParent().");
    const parts = String(text || '').split(',');
    let yes = false;
    if (parts.length >= 2) {
      const rdn = parts[1].trim().toLowerCase();
      const eq = rdn.indexOf('=');
      const key = eq < 0 ? '' : (rdn.slice(0, eq).trim() + '=' +
        rdn.slice(eq + 1).trim());
      yes = key === 'ou=agents';
    }
    logger.debug("Leaving AgentApprovals.agentsParent(). " + yes);
    return yes;
  }
}

const approvals = new AgentApprovals(AgentApprovals.defaultDeps());

export = approvals;
