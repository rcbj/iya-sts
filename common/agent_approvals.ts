// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_approvals.ts
//
// ---------------------------------------------------------------------------
// ONE TRANSACTION, APPROVED BY A PERSON AND SPENT ONCE (#3028, section 12).
//
// A delegation whose `approval` is `ciba` or `webauthn` issues nothing on
// its own. The agent's token exchange names the exact transaction in an
// RFC 9396 `authorization_details` entry of type `agent_transaction`, and:
//
//   settle()   no request yet: writes one, tells the approvers, and answers
//              "pending". Approved: spends it, once. Anything else refuses.
//   answer()   the person's approval or denial, from the portal.
//   isApproved()  reads it for AuthZEN, and spends nothing.
//
// AN APPROVAL MAY CARRY OVER TO THE AGENT'S GATEWAY (#3585): where a
// gateway is also registered as an agent, directly below the approved
// agent, `agent_carry_over.ts` says whether the row counts for it. A use by
// the gateway's agent spends the SAME row, by the same claim, so the
// approval is spent once whichever of the two uses it.
//
// A TRANSACTION IS ANY ACTION: one operation (`actions`) on one resource
// (`identifier`), with details the agent names. A payment is one kind of it,
// with a payee, an amount and a currency. The operation and the resource
// have to be the delegation's, where it lists any, before anybody is asked.
//
// THE ROW IS EVERY PROCESS'S (`agent_store.ts`) and its key is the
// relationship and the transaction id. So a transaction is asked about once:
// the same id with anything changed is a mismatch and never a second request
// a tired person might wave through.
//
// THE HASH IS WHAT WAS SHOWN. It covers the agent, the relationship, the
// execution session, every scope and audience of the token, and every member
// of the transaction. A missing field is refused before anything is hashed,
// and nothing is filled in from the row.
//
// ONE ANSWER AND ONE SPEND, ACROSS THE CLUSTER. Each is a claim
// (`cluster/cluster_claims.js`) on the row's key, because two nodes can both
// read "pending", or "approved", inside the replication window. A claim
// store that cannot be asked refuses. Withdrawing an approval takes the
// SPEND's claim, so either the payment went out or it was withdrawn.
//
// ONE TRANSACTION, ACROSS THE CELLS (#3282). A request stays in the cell it
// was asked for in, but the claim to ask for it and the claim to spend it
// are in the store that every cell shares, and so are the runs of a standing
// approval. The claim says which cell has the request and a digest of what it
// names, so another cell answers "asked for in another region", or that it
// is not the same transaction, and asks nobody. A run of a standing approval
// takes the first claim only: its request is written as spent.
//
// WHO WAS ASKED IS ON THE ROW, and only they may answer; whether they still
// may is read again when the answer arrives (`agent_approvers.ts`).
//
// WHAT IS WORKED OUT AT THE READ: the expiry, and whether the delegation,
// the agent and the session still stand. The job adds the escalation to the
// group and writes an expiry down; no answer waits for it.
//
// A library (rule 3). It registers one scheduler job and no route.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import errorCodes = require('./error_codes');
import stsCrypto = require('./crypto');
import config = require('./config');
import CommonProperties = require('./properties');
import AgentStore = require('./agent_store');
import AgentApprovers = require('./agent_approvers');
import CallerIdentity = require('./caller_identity');
import claims = require('../cluster/cluster_claims');
import writeScope = require('../persistence/write_scope');

type Json = any;

const TYPE = 'agent_transaction';

// The longest operation, and the longest name, a message carries.
const MAILED_CHARS = 80;

// `actions` and `identifier` are RFC 9396 section 2.2's own members.
const MEMBERS = ['type', 'transaction_id', 'actions', 'identifier',
                 'details', 'payee', 'amount', 'currency'];

const PAYMENT = ['payee', 'amount', 'currency'];

const DETAIL_NAME = /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/;

const AMOUNT = /^(0|[1-9][0-9]{0,17})(\.[0-9]{1,8})?$/;

const CURRENCY = /^[A-Z]{3}$/;

// A control, format or unassigned character can make a payee read as
// another one, so what a person is shown holds none.
const HIDDEN = /[\p{C}\p{Zl}\p{Zp}]/u;

const JOB = 'agents.approvals';

const NO_TRANSACTION = 'The delegation requires an approval. Name the ' +
  'transaction in one authorization_details entry of type ' + TYPE + '.';

const MISMATCH = 'The approval does not match the transaction.';

const PENDING = 'The transaction waits for a person to approve it.';

const DENIED = 'The transaction was not approved.';

const EXPIRED = 'Nobody approved the transaction in time.';

const SPENT = 'That approval was already spent.';

const ELSEWHERE = 'The transaction was asked for in another region of the ' +
  'service. Send the request again where it was first asked for, or start a ' +
  'new transaction with another transaction_id.';

const UNCONFIRMED = 'The approval could not be confirmed unused.';

const NOBODY = 'There is nobody who can approve the transaction.';

const FULL = 'Too many transactions of this delegation wait for an approval.';

const OUTSIDE = 'The delegation does not cover that action on that ' +
  'resource.';

const NOT_YOURS = 'No such request is waiting for you.';

const ANSWERED = 'That request has already been answered.';

const ENDED = 'That request has ended.';

const WEAKER = 'The delegation asks for a stronger approval than the one ' +
  'given. Name the transaction under a new transaction_id.';

const STRONGER = 'The delegation asks for a stronger sign-in now. Sign in ' +
  'again to answer.';

const UNSAVED = 'The answer could not be recorded. Try again.';

type State = 'pending' | 'expired' | 'approved' | 'denied' | 'cancelled' |
  'spent';

/** Later states win a merge. A denial beats an approval. */
const RANK: Record<State, number> = {
  pending: 0, expired: 1, approved: 2, denied: 3, cancelled: 3, spent: 4
};

/** One transaction, as its detail names it. */
interface Transaction {
  /** The caller's own id for it. */
  transaction_id: string;
  /** The operation: exactly one. */
  actions: string[];
  /** The resource it acts on. */
  identifier: string;
  /** What else the person has to know, by name. */
  details?: Record<string, string>;
  /** A payment has all three of these, and nothing else has any. */
  payee?: string;
  amount?: string;
  currency?: string;
}

/** What one token would be issued for. */
interface Bound {
  agentId: string;
  relationshipId: string;
  sessionId: string;
  scopes: string[];
  audiences: string[];
  transaction: Transaction;
}

interface Asked extends Bound {
  /** What `agent_schemas.check()` answered. `settle()` adds it. */
  checked?: Json;
  /** `ciba` or `webauthn`, as the relationship says. */
  approval: string;
  /** Whom the agent acts for, as the register names them. */
  subject: string;
  /** The risk level the exchange was decided at. */
  risk: string;
  /** Where the agent runs, which a standing approval remembers. */
  hostId?: string;
  /** The request named no session, so this service chose the one it has. */
  sessionChosen?: boolean;
  /** A call that waits (`agent_held_calls.ts`): what tells it from others,
   *  and the state its caller was given. */
  call?: string;
  ticket?: string;
  /** Says why nobody may be asked for this, or null. */
  mayAsk?(): Json;
  /** Says why the agent may not act now, or null. Read, never awaited. */
  refusal(): Json;
}

interface ApprovalRow extends Bound {
  key: string;
  id: string;
  hash: string;
  approval: string;
  subject: string;
  risk: string;
  /** The agents it came through, the one that acts for the person first. */
  agents: string[];
  person: string;
  group: string;
  asked: string[];
  widened: boolean;
  askedAt: number;
  widenAt: number;
  expiresAt: number;
  state: State;
  answeredBy: string;
  /** Who that is, whatever they are called later: the subject they signed in
   *  as, or '' (or absent) where that is not known. */
  answeredSubject?: string;
  answeredAt: number;
  amr: string[];
  goodUntil: number;
  hostId: string;
  /** The standing approval this was a run of, or ''. */
  standingId: string;
  /** The kind it was approved as, which is `approval` where it is absent. */
  given?: string;
  /** The versions it was checked with (#3267), which a waiting one keeps. */
  schemas?: Json;
  /** The details no schema says anything of. */
  unchecked?: string[];
  /** The call that waits for it, and the newest states its caller was given,
   *  each its time and its hash. */
  call?: string;
  tickets?: string[];
  /** The CIBA request that waits for the answer, by its key (#3322). */
  ciba?: string;
  /** What the client said in its `binding_message`. */
  message?: string;
  /** The `jti` of the one token this approval was spent on (#3730), noted
   *  once that token is minted. An enforcement point that names it is
   *  answered on the approval while the token lives (`byToken()`). */
  tokenJti?: string;
  // When that token expires, in milliseconds (#3730): the answer by its
  // `jti` ends then, even where the approval's `goodUntil` is later.
  tokenExpiresAt?: number;
  // That token's `ath` (RFC 9449 section 4.2), base64url SHA-256 of it: what
  // a question has to show beside the `jti` (#3730). Never the token.
  tokenHash?: string;
}

const RETAIN_MS = 24 * 60 * 60 * 1000;

const TICKETS = CommonProperties.AGENT_CALL_TICKETS;

const APPROVAL_ROWS = {
  persist: 'agents.approvals',
  indexBy: function (row: ApprovalRow): string[] {
    const keys = ['id:' + row.id, 'hash:' + row.hash];
    if (row.call) {
      keys.push('call:' + row.call);
    }
    if (row.tokenJti) {
      keys.push('jti:' + row.tokenJti);
    }
    if (row.state === 'pending') {
      keys.push('pending', 'pending:' + row.relationshipId);
    }
    if (row.state === 'pending' || row.state === 'approved') {
      row.asked.forEach(function (one) {
        keys.push('asked:' + one.toLowerCase());
      });
    }
    return keys;
  },
  mergeRow: function (mine: ApprovalRow, theirs: ApprovalRow): ApprovalRow {
    helpers.log.debug("Entering mergeApproval().");
    let out = JSON.stringify(mine) >= JSON.stringify(theirs) ? mine : theirs;
    if (RANK[mine.state] !== RANK[theirs.state]) {
      out = RANK[mine.state] > RANK[theirs.state] ? mine : theirs;
    } else if (mine.id !== theirs.id) {
      // Two nodes wrote the first request at once. One of them stays.
      out = mine.id < theirs.id ? mine : theirs;
    }
    if (mine.id === theirs.id && (mine.tickets || theirs.tickets)) {
      out = Object.assign({}, out, { tickets: AgentStore.union(
        mine.tickets || [], theirs.tickets || []).sort().slice(-TICKETS) });
    }
    if (mine.id === theirs.id && out.state === 'pending') {
      out = Object.assign({}, out, {
        asked: AgentStore.union(mine.asked, theirs.asked).sort(),
        widened: mine.widened || theirs.widened
      });
    }
    helpers.log.debug("Leaving mergeApproval().");
    return out;
  },
  expiresAt: function (row: ApprovalRow): number {
    return row.expiresAt + RETAIN_MS;
  }
};

const sharedApprovals = AgentStore.shared<ApprovalRow>(APPROVAL_ROWS);

interface ApprovalDeps {
  log: typeof helpers.log;
  store: AgentStore<ApprovalRow>;
  claims: { claim(opts: Json): Promise<Json>;
            digestOf(scope: string, value: string): string;
            release(handle: Json): Promise<Json>;
            isClaimed(opts: Json): Promise<boolean> };
  approvers: Pick<typeof AgentApprovers,
                  'of' | 'available' | 'memberOf' | 'members' | 'agents' |
                  'nameOf'>;
  /** The subject of the person a username or a subject names now, or ''. */
  subjectOf(username: string): string;
  now(): number;
  setting(key: string): number;
  /** Why a waiting request can no longer be used, or null. */
  ended(row: ApprovalRow): Json;
  /** The kind of approval a delegation asks for now, or '' if unreadable. */
  kindOf(relationshipId: string): string;
  /** The standing approvals (`agent_standing.ts`). */
  standing(): Json;
  /** The schemas on the agent's entry (`agent_schemas.ts`). */
  schemas(): Json;
  /** Whether the delegation covers one operation on one resource. */
  covers(relationshipId: string, operation: string,
         resource: string): boolean;
  /** The execution sessions (`agent_sessions.ts`). */
  sessions(): Json;
  /** Asks the access-control policy (`agent_administration.ts`). */
  administration(): Json;
  mail(): Json;
  // Tells people who may be homed in another cell.
  cells(): Json;
  /** This cell's id, or '' in a service of one. */
  here(): string;
  audit(): Json;
  scheduler(): Json;
}

/**
 * The transactions agents ask a person to approve (#3028).
 */
class AgentApprovals {
  /** The `authorization_details` type a transaction is named in. */
  static readonly TYPE = TYPE;

  /** How many requests of one relationship wait at a time. */
  static readonly PENDING_CAP = 20;

  /** How long a request is kept after its time has passed. */
  static readonly RETAIN_MS = RETAIN_MS;

  /** The store's options, for a test that merges two rows. */
  static readonly APPROVAL_ROWS = APPROVAL_ROWS;

  static readonly SPEND_SCOPE = 'agent-approval';

  static readonly ANSWER_SCOPE = 'agent-approval-answer';

  /** The claim a transaction is asked for under, once in the realm. */
  static readonly ASK_SCOPE = 'agent-approval-ask';

  /** The claim on putting one request to the group. */
  static readonly WIDEN_SCOPE = 'agent-approval-widen';

  /** The scheduler job. */
  static readonly JOB = JOB;

  static readonly CODE_NO_TRANSACTION = 'STS-AGENT-0490';
  static readonly CODE_MISMATCH = 'STS-AGENT-0491';
  static readonly CODE_PENDING = 'STS-AGENT-0492';
  static readonly CODE_DENIED = 'STS-AGENT-0493';
  static readonly CODE_EXPIRED = 'STS-AGENT-0494';
  static readonly CODE_SPENT = 'STS-AGENT-0495';
  static readonly CODE_UNCONFIRMED = 'STS-AGENT-0496';
  static readonly CODE_NOBODY = 'STS-AGENT-0497';
  static readonly CODE_FULL = 'STS-AGENT-0498';
  static readonly CODE_NOT_YOURS = 'STS-AGENT-0499';
  static readonly CODE_ANSWERED = 'STS-AGENT-0500';
  static readonly CODE_UNSAVED = 'STS-AGENT-0501';
  static readonly CODE_ENDED = 'STS-AGENT-0502';
  static readonly CODE_OUTSIDE = 'STS-AGENT-0505';

  static readonly CODE_WEAKER = 'STS-AGENT-0745';
  static readonly CODE_UNREAD = 'STS-AGENT-0746';
  static readonly CODE_ELSEWHERE = 'STS-AGENT-0585';

  static readonly CODE_NOT_ENDED_BY = 'STS-AGENT-0515';

  static readonly CODE_NOT_ENDED = 'STS-AGENT-0516';

  /** How many details one transaction names. */
  static readonly DETAIL_CAP = 10;

  private readonly deps: ApprovalDeps;

  /**
   * @param deps - replaces any of this module's own
   */
  constructor(deps?: Partial<ApprovalDeps>) {
    this.deps = Object.assign(AgentApprovals.defaultDeps(), deps || {});
    this.deps.log.debug("Entering AgentApprovals.constructor().");
    this.deps.log.debug("Leaving AgentApprovals.constructor().");
  }

  /**
   * The shared rows, the claim store and the registers a request rests on.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): ApprovalDeps {
    helpers.log.debug("Entering AgentApprovals.defaultDeps().");
    helpers.log.debug("Leaving AgentApprovals.defaultDeps().");
    return {
      log: helpers.log,
      store: sharedApprovals,
      claims: claims,
      approvers: AgentApprovers,
      subjectOf: function (username: string): string {
        return AgentApprovers.subjectOf(username);
      },
      now: function (): number {
        return Date.now();
      },
      setting: function (key: string): number {
        return Number(config.value(key));
      },
      ended: function (row: ApprovalRow): Json {
        return AgentApprovals.endedNow(row);
      },
      covers: function (relationshipId: string, operation: string,
          resource: string): boolean {
        return AgentApprovals.coversNow(relationshipId, operation, resource);
      },
      kindOf: function (relationshipId: string): string {
        const read = require('./agent_delegations').read(relationshipId);
        return read && read.ok === true
          ? String(read.relationship.approval || '') : '';
      },
      standing: function (): Json {
        return require('./agent_standing');
      },
      schemas: function (): Json {
        return require('./agent_schemas');
      },
      sessions: function (): Json {
        return require('./agent_sessions');
      },
      administration: function (): Json {
        return require('./agent_administration');
      },
      mail: function (): Json {
        return require('./mail');
      },
      cells: function (): Json {
        return require('./cell_approvals');
      },
      here: function (): string {
        return require('./cells').id();
      },
      audit: function (): Json {
        return require('./audit');
      },
      scheduler: function (): Json {
        return require('../cluster/scheduler');
      }
    };
  }

  /**
   * Requests no other instance sees, for a test.
   *
   * @returns the store
   */
  static localStore(): AgentStore<ApprovalRow> {
    helpers.log.debug("Entering AgentApprovals.localStore().");
    helpers.log.debug("Leaving AgentApprovals.localStore().");
    return AgentStore.local<ApprovalRow>(APPROVAL_ROWS);
  }

  // Why the agent may not act on what a request rests on any more, or null:
  // the policies' answer about the delegation, the agent and the session.
  private static endedNow(row: ApprovalRow): Json {
    helpers.log.debug("Entering AgentApprovals.endedNow().");
    const verdicts = require('../xacml/agent_verdicts');
    const verdict = verdicts.ask({ action: verdicts.ACTION.RUN,
      about: require('./agent_question').gather({ agentId: row.agentId,
        relationshipId: row.relationshipId, sessionId: row.sessionId }) });
    const out = verdict.ok ? null : verdicts.refusal(verdict, ENDED);
    helpers.log.debug("Leaving AgentApprovals.endedNow(). " + !!out);
    return out;
  }

  // Whether a delegation covers one operation on one resource, as the policy
  // says it. A list that is empty covers nothing.
  private static coversNow(relationshipId: string, operation: string,
      resource: string): boolean {
    helpers.log.debug("Entering AgentApprovals.coversNow().");
    const verdicts = require('../xacml/agent_verdicts');
    const yes = verdicts.ask({ action: verdicts.ACTION.STAND,
      about: require('./agent_question').gather({
        relationshipId: relationshipId, only: 'chain' }),
      questions: [{ operation: operation, resource: resource }] }).ok;
    helpers.log.debug("Leaving AgentApprovals.coversNow(). " + yes);
    return yes;
  }

  /**
   * Whether a delegation covers one operation on one resource now, as
   * `settle()` asks before anybody is asked. An identity assertion that
   * carries a transaction is checked by it before it is signed (#3028).
   *
   * @param relationshipId - the delegation
   * @param operation - the transaction's operation
   * @param resource - its resource
   * @returns true where it does
   */
  covers(relationshipId: string, operation: string,
      resource: string): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentApprovals.covers().");
    const out = this.deps.covers(relationshipId, operation, resource);
    log.debug("Leaving AgentApprovals.covers(). " + out);
    return out;
  }

  /**
   * Whether an approval given as one kind is enough, as the policy says it
   * (`xacml/agent_boundary.ts`, `approval-strength`).
   *
   * @param given - the kind it was given as
   * @param needed - every kind that is asked for
   * @returns true only where the policy permits it
   */
  accepts(given: unknown, needed: string[]): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentApprovals.accepts().");
    const verdict = require('../xacml/agent_verdicts').acceptsApproval(
      String(given || ''), needed);
    log.debug("Leaving AgentApprovals.accepts(). " + (verdict.ok ||
      verdict.refused.why));
    return verdict.ok === true;
  }

  // The kind the delegation asks for now, or '' where it cannot be read.
  private kindNow(relationshipId: string): string {
    const { log } = this.deps;
    log.debug("Entering AgentApprovals.kindNow().");
    let kind = '';
    try {
      kind = require('../xacml/agent_boundary')
        .strongest([this.deps.kindOf(relationshipId)]);
    } catch (e) {
      log.debug("Caught in AgentApprovals.kindNow(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentApprovals.kindNow(). " + kind);
    return kind;
  }

  // The kind an approval is asked for as: the stronger of the request's and
  // the delegation's. '' where the delegation cannot be read.
  private needed(relationshipId: string, asked: string): string {
    const { log } = this.deps;
    log.debug("Entering AgentApprovals.needed().");
    const now = this.kindNow(relationshipId);
    const out = now ? require('../xacml/agent_boundary')
      .strongest([now, asked]) : '';
    log.debug("Leaving AgentApprovals.needed(). " + out);
    return out;
  }

  // Why an approval of one kind cannot be used for a transaction, or null.
  private kindRefusal(given: unknown, asked: Asked): Json {
    const { log } = this.deps;
    log.debug("Entering AgentApprovals.kindRefusal().");
    const now = this.kindNow(asked.relationshipId);
    const out = !now
      ? this.refuse(AgentApprovals.CODE_UNCONFIRMED, UNCONFIRMED)
      : (this.accepts(given, [asked.approval, now]) ? null
        : this.refuse(AgentApprovals.CODE_WEAKER, WEAKER, 'invalid_grant'));
    log.debug("Leaving AgentApprovals.kindRefusal(). " + !!out);
    return out;
  }

  /**
   * Whether this relationship issues only on an approval.
   *
   * @param relationship - the relationship as the register answers it
   * @returns true for `ciba` and `webauthn`
   */
  requiresApproval(relationship: unknown): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentApprovals.requiresApproval().");
    const approval = relationship && typeof relationship === 'object'
      ? (relationship as Json).approval : '';
    const yes = approval === 'ciba' || approval === 'webauthn';
    log.debug("Leaving AgentApprovals.requiresApproval(). " + yes);
    return yes;
  }

  /**
   * Reads one `agent_transaction` detail. An operation and a resource are
   * required, the three members of a payment come together, and a member
   * this service does not know is refused, because nobody would be shown it.
   *
   * @param detail - the `authorization_details` entry
   * @returns `{ transaction }`, or `{ error }`
   */
  readTransaction(detail: Json):
      { transaction?: Transaction, error?: string } {
    const { log } = this.deps;
    log.debug("Entering AgentApprovals.readTransaction().");
    const d = detail && typeof detail === 'object' ? detail : {};
    const plain = function (value: Json, longest: number): boolean {
      return typeof value === 'string' && value !== '' &&
        value === value.trim() && value.length <= longest &&
        !HIDDEN.test(value);
    };
    const unknown = Object.keys(d).filter(function (name) {
      return MEMBERS.indexOf(name) < 0;
    });
    // One member of a payment asks for the other two.
    const paying = PAYMENT.some(function (name) {
      return d[name] !== undefined;
    });
    let error = '';
    if (d.type !== TYPE || unknown.length) {
      error = 'An ' + TYPE + ' detail has the members ' +
        MEMBERS.join(', ') + ' and no other.';
    } else if (!plain(d.transaction_id, 128)) {
      error = 'transaction_id must be 1 to 128 printable characters.';
    } else if (!Array.isArray(d.actions) || d.actions.length !== 1 ||
        !plain(d.actions[0], 128)) {
      error = 'actions must be a list of one operation, of 1 to 128 ' +
        'printable characters.';
    } else if (!plain(d.identifier, 512)) {
      error = 'identifier must be the resource, in 1 to 512 printable ' +
        'characters.';
    } else if (d.details !== undefined && !this.readDetails(d.details, plain)) {
      error = 'details must be an object of 1 to ' +
        AgentApprovals.DETAIL_CAP + ' members. A name is a letter and up to ' +
        '63 letters, digits, "_", "." or "-", and not a member of a payment. ' +
        'A value is a string of 1 to 256 printable characters.';
    } else if (paying && !plain(d.payee, 256)) {
      error = 'payee must be 1 to 256 printable characters.';
    } else if (paying && (typeof d.amount !== 'string' ||
        !AMOUNT.test(d.amount))) {
      error = 'amount must be a decimal number in a string, such as ' +
        '"125.00".';
    } else if (paying && (typeof d.currency !== 'string' ||
        !CURRENCY.test(d.currency))) {
      error = 'currency must be three capital letters (ISO 4217).';
    }
    log.debug("Leaving AgentApprovals.readTransaction(). " + !error);
    return error ? { error: error } : { transaction: Object.assign(
      { transaction_id: d.transaction_id, actions: d.actions.slice(),
        identifier: d.identifier },
      d.details === undefined ? {} : { details: Object.assign({}, d.details) },
      paying ? { payee: d.payee, amount: d.amount,
                        currency: d.currency } : {}) };
  }

  /**
   * Whether a token's details name a transaction: the token was issued for
   * that one operation, at that one service, and is for nothing else.
   *
   * @param details - the token's `authorization_details`
   * @returns true when one entry is an `agent_transaction`
   */
  carriesTransaction(details: unknown): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentApprovals.carriesTransaction().");
    const out = [].concat((details || []) as any).some(function (one: Json):
        boolean {
      return !!one && one.type === TYPE;
    });
    log.debug("Leaving AgentApprovals.carriesTransaction(). " + out);
    return out;
  }

  // Whether these are details a person can be shown. A name that reads like
  // a member of a payment would show a payment that is none.
  private readDetails(details: Json,
      plain: (value: Json, longest: number) => boolean): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentApprovals.readDetails().");
    const names = details && typeof details === 'object' &&
      !Array.isArray(details) ? Object.keys(details) : [];
    const whole = names.length > 0 &&
      names.length <= AgentApprovals.DETAIL_CAP &&
      names.every(function (name) {
        return DETAIL_NAME.test(name) && plain(details[name], 256) &&
          PAYMENT.indexOf(name.toLowerCase()) < 0;
      });
    log.debug("Leaving AgentApprovals.readDetails(). " + whole);
    return whole;
  }

  /**
   * The hash of what a person approves. Two requests have one hash only
   * when every field is the same.
   *
   * @param bound - the agent, relationship, session, scopes, audiences and
   *   transaction
   * @returns the SHA-256 digest, or '' when a field is missing
   */
  transactionHash(bound: Json): string {
    const { log } = this.deps;
    log.debug("Entering AgentApprovals.transactionHash().");
    const b = bound || {};
    const read = this.readTransaction(
      Object.assign({ type: TYPE }, b.transaction));
    const party = require('./agent_delegations').AgentDelegations
      .party(b.agentId);
    const list = function (value: Json): string[] | null {
      const whole = Array.isArray(value) && value.length > 0 &&
        value.every(function (one: Json): boolean {
          return typeof one === 'string' && one !== '';
        });
      return whole ? Array.from(new Set<string>(value)).sort() : null;
    };
    const scopes = list(b.scopes);
    const audiences = list(b.audiences);
    const named = [b.relationshipId, b.sessionId]
      .every(function (one: Json): boolean {
        return typeof one === 'string' && one !== '';
      });
    if (!read.transaction || !party || party.kind !== 'agent' || !named ||
        !scopes || !audiences) {
      log.debug("Leaving AgentApprovals.transactionHash(). Incomplete.");
      return '';
    }
    const t = read.transaction;
    // JSON keeps the fields apart: no value can run into the next one.
    const out = stsCrypto.digest('sha256', JSON.stringify([TYPE, 1,
      party.identity, b.relationshipId, b.sessionId, scopes, audiences,
      t.transaction_id, t.actions[0], t.identifier,
      Object.entries(t.details || {}).sort(function (x, y) {
        return x[0] < y[0] ? -1 : 1;
      }), t.payee ? [t.payee, t.amount, t.currency] : null]), 'base64url');
    log.debug("Leaving AgentApprovals.transactionHash().");
    return out;
  }

  /**
   * Whether a person approved this transaction, for a decision that spends
   * nothing. A spent approval stays good for as long as the token issued on
   * it may live.
   *
   * @param query - `agentId`, `relationshipId` and `transactionHash`
   * @returns true only when one row says so
   */
  isApproved(query: Json): boolean {
    const { log, store, now } = this.deps;
    log.debug("Entering AgentApprovals.isApproved().");
    const q = query || {};
    const party = require('./agent_delegations').AgentDelegations.party;
    const asked = party(q.agentId);
    const at = now();
    const yes = !!asked && typeof q.transactionHash === 'string' &&
      q.transactionHash !== '' &&
      store.keys('hash:' + q.transactionHash).some((key) => {
        const row = store.get(key);
        const held = row ? party(row.agentId) : null;
        return !!row && !!held && held.identity === asked.identity &&
          row.relationshipId === q.relationshipId &&
          ((row.state === 'approved' && row.expiresAt > at &&
            this.accepts(row.given, [row.approval,
              this.kindNow(row.relationshipId)])) ||
           (row.state === 'spent' && row.goodUntil > at));
      });
    log.debug("Leaving AgentApprovals.isApproved(). " + yes);
    return yes;
  }

  /**
   * The row of one transaction of a delegation, while it is kept, for the
   * carry-over to a gateway (`agent_carry_over.ts`). A read by its key.
   *
   * @param relationshipId - the delegation it was asked on
   * @param transactionId - the transaction, as the agent named it
   * @returns a copy of the row, or null
   */
  transactionRow(relationshipId: string, transactionId: string):
      ApprovalRow | null {
    const { log, store, now } = this.deps;
    log.debug("Entering AgentApprovals.transactionRow().");
    const row = relationshipId && transactionId ? store.get(stsCrypto.digest(
      'sha256', JSON.stringify([relationshipId, transactionId]),
      'base64url')) : null;
    const kept = !!row && row.expiresAt + RETAIN_MS > now();
    log.debug("Leaving AgentApprovals.transactionRow(). " + kept);
    return kept ? Object.assign({}, row) : null;
  }

  /**
   * Whether a row stands for a decision that spends nothing, as
   * `isApproved()` reads one: approved, unexpired and of a kind the
   * delegation still accepts, or spent and within the life of its token.
   *
   * @param row - the row
   * @returns true when it does
   */
  stands(row: ApprovalRow | null): boolean {
    const { log, now } = this.deps;
    log.debug("Entering AgentApprovals.stands().");
    const at = now();
    const yes = !!row && ((row.state === 'approved' && row.expiresAt > at &&
      this.accepts(row.given, [row.approval,
        this.kindNow(row.relationshipId)])) ||
      (row.state === 'spent' && row.goodUntil > at));
    log.debug("Leaving AgentApprovals.stands(). " + yes);
    return yes;
  }

  /**
   * Always false. An operation and a resource do not name a transaction, so
   * they cannot say it was approved: `isApproved()` is the question.
   *
   * @param _query - not read
   * @returns false
   */
  matches(_query?: unknown): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentApprovals.matches().");
    log.debug("Leaving AgentApprovals.matches(). Never.");
    return false;
  }

  /**
   * The refusal a decision answers when no approval covers it.
   *
   * @returns `{ ok: false, errors }`
   */
  unmatched(): Json {
    const { log } = this.deps;
    log.debug("Entering AgentApprovals.unmatched().");
    log.debug("Leaving AgentApprovals.unmatched().");
    return this.refuse(AgentApprovals.CODE_MISMATCH, MISMATCH);
  }

  /**
   * Notes the `jti` of the one token an approval was spent on (#3730). It is
   * written on the row of the operation that spent it, so a rollback of that
   * operation takes the note back with the spend. Only a spent row is noted,
   * and a row keeps the first token's: one approval, one token.
   *
   * @param approvalId - the row's id, as `settle()` answered it
   * @param jti - the minted token's `jti`
   * @param expiresAt - when the minted token expires, in milliseconds
   * @param tokenHash - the minted token's `ath`
   * @returns true when the row now names that token
   */
  noteToken(approvalId: string, jti: string, expiresAt: number,
      tokenHash: string): boolean {
    const { log, store } = this.deps;
    log.debug("Entering AgentApprovals.noteToken().");
    const key = approvalId ? store.keys('id:' + approvalId)[0] : '';
    const row: ApprovalRow | null = key ? store.get(key) : null;
    if (!row || row.state !== 'spent' || !jti || !tokenHash) {
      log.debug("Leaving AgentApprovals.noteToken(). Not a spent row.");
      return false;
    }
    if (row.tokenJti) {
      log.debug("Leaving AgentApprovals.noteToken(). Already noted.");
      return row.tokenJti === jti;
    }
    store.change(key, function (copy: ApprovalRow) {
      copy.tokenJti = jti;
      // A token whose expiry cannot be read is answered nothing.
      copy.tokenExpiresAt = Number.isFinite(expiresAt) ? expiresAt : 0;
      copy.tokenHash = String(tokenHash);
    });
    log.debug("Leaving AgentApprovals.noteToken().");
    return true;
  }

  /**
   * The approval the token with this `jti` was spent on (#3730), while it is
   * good, for the agent, delegation and session asked about: what
   * `evidence()` answers, and the row's key for `spendHeld()`. Read on this
   * node: a node that has not heard of it yet answers null, which is a no.
   *
   * @param query - `jti`, `ath`, `agentId`, `relationshipId` and
   *   `sessionId`
   * @returns `{ key, evidence }`, or null
   */
  byToken(query: Json): Json {
    const { log, store } = this.deps;
    log.debug("Entering AgentApprovals.byToken().");
    const q = query || {};
    const jti = typeof q.jti === 'string' ? q.jti : '';
    const key = jti ? store.keys('jti:' + jti)[0] : '';
    const row: ApprovalRow | null = key ? store.get(key) : null;
    // Only while the token itself lives (#3730), which can end before the
    // approval's `goodUntil`: its lifetime is capped by more than the
    // approval's setting.
    const lives = !!row && Number(row.tokenExpiresAt || 0) > this.deps.now();
    // And only for a caller that shows it holds that token, by its hash: a
    // `jti` is an identifier, and can be read where the token cannot.
    const holds = !!row && !!row.tokenHash && typeof q.ath === 'string' &&
      stsCrypto.constantTimeEquals(q.ath, row.tokenHash);
    const evidence = row && lives && holds && row.tokenJti === jti
      ? this.evidence({ approvalId: row.id, agentId: q.agentId,
        relationshipId: q.relationshipId, sessionId: q.sessionId })
      : null;
    log.debug("Leaving AgentApprovals.byToken(). " + !!evidence);
    return evidence ? { key: key, evidence: evidence } : null;
  }

  /**
   * The key of the row that names a token's `jti` (#3730), on this node, or
   * ''. Nothing about the row is read: `byToken()` decides whether it counts.
   *
   * @param jti - a token's `jti`
   * @returns the key, or ''
   */
  tokenKey(jti: unknown): string {
    const { log, store } = this.deps;
    log.debug("Entering AgentApprovals.tokenKey().");
    const key = typeof jti === 'string' && jti
      ? String(store.keys('jti:' + jti)[0] || '') : '';
    log.debug("Leaving AgentApprovals.tokenKey(). " + !!key);
    return key;
  }

  /**
   * Whether the spend of a row still stands in the claim store (#3730): the
   * one statement every process against the store agrees on at once. A
   * spend its operation gave back is no longer held. A store that cannot be
   * asked answers false.
   *
   * @param key - the row's key, as `byToken()` answered it
   * @returns a promise of true while the spend's claim is held
   */
  async spendHeld(key: string): Promise<boolean> {
    const { log, claims: claimStore } = this.deps;
    log.debug("Entering AgentApprovals.spendHeld().");
    let held = false;
    try {
      held = !!key && await claimStore.isClaimed({
        scope: AgentApprovals.SPEND_SCOPE, value: key }) === true;
    } catch (e) {
      log.debug("Caught in AgentApprovals.spendHeld(): " +
        ((e && (e as Error).message) || e));
      held = false;
    }
    log.debug("Leaving AgentApprovals.spendHeld(). " + held);
    return held;
  }

  /**
   * The approval a token was issued on, while it is still good: spent, and
   * within the life of what it was spent on. One a standing approval gave is
   * gone with that approval, unless it only ran out of days or runs.
   *
   * @param query - `relationshipId` and `agentId`, with `transactionId` or
   *   `approvalId`, and `sessionId` where the caller knows it
   * @returns `{ approvalId, standingId, transaction, scopes, audiences,
   *   goodUntil }`, or null
   */
  evidence(query: Json): Json {
    const { log, store, now } = this.deps;
    log.debug("Entering AgentApprovals.evidence().");
    const party = require('./agent_delegations').AgentDelegations.party;
    const q = query || {};
    const key = q.approvalId ? store.keys('id:' + q.approvalId)[0]
      : (q.transactionId ? stsCrypto.digest('sha256', JSON.stringify(
        [q.relationshipId, q.transactionId]), 'base64url') : '');
    const row: Json = key ? store.get(key) : null;
    const asked = party(q.agentId);
    const held = row ? party(row.agentId) : null;
    let good = !!row && !!asked && !!held &&
      held.identity === asked.identity && row.state === 'spent' &&
      row.goodUntil > now() && row.relationshipId === q.relationshipId &&
      (q.sessionId === undefined || row.sessionId === q.sessionId);
    if (good && row.standingId) {
      const one = require('./agent_standing').get(row.standingId);
      good = !!one && (one.state === 'active' || (one.state === 'ended' &&
        (one.reason === 'date' || one.reason === 'runs')));
    }
    log.debug("Leaving AgentApprovals.evidence(). " + good);
    return good ? { approvalId: row.id, standingId: row.standingId || '',
      transaction: Object.assign({}, row.transaction),
      scopes: row.scopes.slice(), audiences: row.audiences.slice(),
      goodUntil: row.goodUntil } : null;
  }

  /**
   * The newest request made for a call that waits.
   *
   * @param call - what tells the call from others
   * @returns the request's row, or null
   */
  forCall(call: string): ApprovalRow | null {
    const { log, store } = this.deps;
    log.debug("Entering AgentApprovals.forCall().");
    const rows = store.keys('call:' + call).map(function (key) {
      return store.get(key);
    }).filter(function (row): row is ApprovalRow {
      return !!row;
    }).sort(function (a, b) {
      return b.askedAt - a.askedAt || (a.id < b.id ? -1 : 1);
    });
    log.debug("Leaving AgentApprovals.forCall(). " + rows.length);
    return rows[0] || null;
  }

  /**
   * Records another state that the caller of a waiting call was given. The
   * newest are kept.
   *
   * @param key - the request's key
   * @param ticket - the state's time and hash
   */
  addTicket(key: string, ticket: string): void {
    const { log, store } = this.deps;
    log.debug("Entering AgentApprovals.addTicket().");
    store.change(key, function (copy) {
      copy.tickets = (copy.tickets || []).concat([ticket]).sort()
        .slice(-TICKETS);
    });
    log.debug("Leaving AgentApprovals.addTicket().");
  }

  /**
   * The session a person was asked in about a transaction. An agent whose
   * first calls arrive together opens one in each process, and is asked for
   * in one of them: the next call about that transaction belongs there.
   *
   * @param relationshipId - the delegation
   * @param transactionId - the transaction, as the agent names it
   * @returns the session's id, or ''
   */
  sessionOf(relationshipId: string, transactionId: string): string {
    const { log, store, now } = this.deps;
    log.debug("Entering AgentApprovals.sessionOf().");
    const row = transactionId ? store.get(stsCrypto.digest('sha256',
      JSON.stringify([relationshipId, transactionId]), 'base64url')) : null;
    log.debug("Leaving AgentApprovals.sessionOf(). " + !!row);
    return row && row.expiresAt + RETAIN_MS > now() ? row.sessionId : '';
  }

  // Whether the only thing that is not as it was asked is the session, and
  // this service chose it: another process asked at the same moment, in a
  // session of its own. The next call finds that one (`sessionOf()`).
  private elsewhere(row: ApprovalRow, asked: Asked): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentApprovals.elsewhere().");
    const out = asked.sessionChosen === true &&
      this.transactionHash(Object.assign({}, asked, {
        sessionId: row.sessionId })) === row.hash &&
      require('./agent_sessions').alike(row.sessionId, asked.sessionId);
    log.debug("Leaving AgentApprovals.elsewhere(). " + out);
    return out;
  }

  // The versions a row's request was judged by, or null where the row is of
  // another request, or of none.
  private versionsOf(row: ApprovalRow | null | undefined, hash: string,
      asked: Asked): Json {
    const { log, now } = this.deps;
    log.debug("Entering AgentApprovals.versionsOf().");
    const same = !!row && row.expiresAt + RETAIN_MS > now() &&
      (row.hash === hash || this.elsewhere(row, asked));
    log.debug("Leaving AgentApprovals.versionsOf(). " + same);
    return (same && row!.schemas) || null;
  }

  // The refusal of a request whose row was written for other facts.
  private otherwise(row: ApprovalRow, asked: Asked): Json {
    const { log } = this.deps;
    log.debug("Entering AgentApprovals.otherwise().");
    const out = this.elsewhere(row, asked)
      ? (this.stateRefusal(row) ||
         this.refuse(AgentApprovals.CODE_PENDING, PENDING,
                     'authorization_pending'))
      : this.refuse(AgentApprovals.CODE_MISMATCH, MISMATCH);
    log.debug("Leaving AgentApprovals.otherwise().");
    return out;
  }

  // A refusal. `error` is the token endpoint's, where it is not
  // `invalid_request`. The code is marked and is not a member.
  private refuse(code: string, sentence: string, error?: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentApprovals.refuse(). " + code);
    const out = errorCodes.mark({ ok: false, errors: [sentence],
      error: error || 'invalid_request' }, code);
    log.debug("Leaving AgentApprovals.refuse().");
    return out;
  }

  /**
   * Ties a CIBA request to the approval it waits for, so that the answer is
   * sent to its client. The latest one is told; an earlier one can poll.
   *
   * @param bound - `relationshipId` and `transactionId`
   * @param key - the CIBA request's key
   * @param message - its `binding_message`, or ''
   * @returns the approval's state, for an answer that came first
   */
  follow(bound: Json, key: string, message: string): string {
    const { log, store } = this.deps;
    log.debug("Entering AgentApprovals.follow().");
    const row = stsCrypto.digest('sha256', JSON.stringify(
      [bound.relationshipId, bound.transactionId]), 'base64url');
    const held = store.get(row);
    if (held && held.state === 'pending') {
      store.change(row, function (copy) {
        copy.ciba = key;
        copy.message = message || copy.message || '';
      });
    }
    log.debug("Leaving AgentApprovals.follow(). " + !!held);
    return held ? held.state : '';
  }

  /**
   * What became of an approval a CIBA request waits for.
   *
   * @param bound - `relationshipId` and `transactionId`
   * @returns `approved`, `denied`, or '' while nobody answered
   */
  answerOf(bound: Json): string {
    const { log, store } = this.deps;
    log.debug("Entering AgentApprovals.answerOf().");
    const row = store.get(stsCrypto.digest('sha256', JSON.stringify(
      [bound.relationshipId, bound.transactionId]), 'base64url'));
    const state = row ? row.state : '';
    log.debug("Leaving AgentApprovals.answerOf(). " + state);
    return state === 'approved' || state === 'denied' ? state : '';
  }

  /**
   * How long what an approval request asks for still waits.
   *
   * @param bound - `relationshipId` and `transactionId`
   * @returns the milliseconds left, or 0
   */
  waitsFor(bound: Json): number {
    const { log, store, now } = this.deps;
    log.debug("Entering AgentApprovals.waitsFor().");
    const row = store.get(stsCrypto.digest('sha256', JSON.stringify(
      [bound.relationshipId, bound.transactionId]), 'base64url'));
    log.debug("Leaving AgentApprovals.waitsFor().");
    return row && row.state === 'pending'
      ? Math.max(0, row.expiresAt - now()) : 0;
  }

  // One audit row about a request: what it was, and never a credential.
  // An audit row keeps twelve facts and drops the rest: this has them all.
  // `extra` (a carried spend's two agents, #3585) takes the place of the
  // chain, which the row's ask already recorded, and of the empty facts,
  // so that the twelve still hold the payment and who answered.
  private record(row: ApprovalRow, action: string, actor: string,
      outcome: string, summary: string, code?: string, extra?: Json): void {
    const { log } = this.deps;
    log.debug("Entering AgentApprovals.record(). " + action);
    const detail: Json = { approvalId: row.id,
      relationshipId: row.relationshipId,
      sessionId: row.sessionId, transactionHash: row.hash,
      agents: row.agents.join(', '),
      transactionId: row.transaction.transaction_id,
      operation: row.transaction.actions[0],
      resource: row.transaction.identifier,
      standingId: row.standingId,
      asked: row.asked.join(', '), answeredBy: row.answeredBy,
      payment: row.transaction.payee ? row.transaction.amount + ' ' +
        row.transaction.currency + ' to ' + row.transaction.payee
        : '' };
    if (extra) {
      delete detail.agents;
      Object.keys(detail).forEach(function (key) {
        if (detail[key] === '' || detail[key] === undefined) {
          delete detail[key];
        }
      });
      Object.assign(detail, extra);
    }
    this.deps.audit().record(Object.assign({
      category: 'authentication', action: action, actor: actor,
      target: row.agentId, outcome: outcome, summary: summary,
      detail: detail
    }, code ? { errorCode: code } : {}));
    require('./agent_correlation').append(row.sessionId, 'approval', row.id);
    log.debug("Leaving AgentApprovals.record().");
  }

  // The operation, and the application it is on by its registered name, for a
  // message: one line, shortened. The resource itself is not in it, because
  // an agent wrote it and a mail program would make a link of an address.
  private asksFor(row: ApprovalRow): string {
    const { log } = this.deps;
    log.debug("Entering AgentApprovals.asksFor().");
    let named = '';
    try {
      const applications = require('./applications');
      [row.transaction.identifier].concat(row.audiences).forEach(
        function (one) {
          const known = named ? null : applications.forAudience(one);
          named = named || String((known && known.name) || '');
        });
    } catch (e) {
      log.debug("Caught in AgentApprovals.asksFor(): " +
                ((e && (e as Error).message) || e));
    }
    const out = [row.transaction.actions[0], named].filter(Boolean)
      .map(function (one) {
        const line = String(one).replace(/[\s\p{C}]+/gu, ' ').trim();
        return line.length > MAILED_CHARS
          ? line.slice(0, MAILED_CHARS - 1) + '…' : line;
      }).join(' – ');
    log.debug("Leaving AgentApprovals.asksFor().");
    return out;
  }

  // Tells people that something waits, which agents ask, by the names they
  // are registered under, and for what in one line. The details are shown
  // only to somebody who signed in, and the link is the page.
  // Somebody homed in another cell is told by their home (#3259).
  private async notify(row: ApprovalRow, people: string[]): Promise<void> {
    const { log } = this.deps;
    const mail = this.deps.mail();
    const approvers = this.deps.approvers;
    log.debug("Entering AgentApprovals.notify(). " + people.length);
    // In the portal they have open, and by mail where they have none.
    require('./attention').ask(people, 'agent-approval');
    const agents = row.agents.map(function (one) {
      return approvers.nameOf(one) || one;
    }).join(' > ');
    const asks = this.asksFor(row);
    await this.deps.cells().tell(row, people, function (username: string) {
      // It never throws, and a person with no address still has the queue.
      mail.send({ username: username, template: 'agent-approval-waiting',
                  values: { user: username, agents: agents, asks: asks },
                  links: { link: '/portal/agent-approvals' },
                  dedupKey: 'agent-approval:' +
                  row.id, via: 'agent-approval', actor: '' });
    });
    log.debug("Leaving AgentApprovals.notify().");
  }

  /**
   * Asks for, or spends, the approval of one transaction. The caller has
   * decided everything else about the token first, so an approval is not
   * spent on a request that would have been refused anyway.
   *
   * @param request - what the token would be issued for
   * @returns a promise of `{ ok: true, approvalId }` once and only once, or
   *   a refusal carrying the token endpoint's `error`
   */
  async settle(request: Asked): Promise<Json> {
    const { log, store, now } = this.deps;
    log.debug("Entering AgentApprovals.settle().");
    let asked = request;
    const hash = this.transactionHash(asked);
    if (!hash) {
      log.debug("Leaving AgentApprovals.settle(). Incomplete.");
      return this.refuse(AgentApprovals.CODE_NO_TRANSACTION, NO_TRANSACTION);
    }
    // Before anybody is asked, and again before anything is spent.
    if (!this.deps.covers(asked.relationshipId, asked.transaction.actions[0],
                          asked.transaction.identifier)) {
      log.debug("Leaving AgentApprovals.settle(). Outside the delegation.");
      return this.refuse(AgentApprovals.CODE_OUTSIDE, OUTSIDE,
                         'invalid_authorization_details');
    }
    const forbidden = asked.mayAsk ? asked.mayAsk() : null;
    if (forbidden) {
      log.debug("Leaving AgentApprovals.settle(). Nobody may approve it.");
      return forbidden;
    }
    const key = stsCrypto.digest('sha256', JSON.stringify(
      [asked.relationshipId, asked.transaction.transaction_id]), 'base64url');
    // The agent's own schemas come after every check above, so they can only
    // refuse more. One that waits is held to the versions it was asked with,
    // also where it was asked while this waited.
    let kept = this.versionsOf(store.get(key), hash, asked);
    let checked: Json;
    let judged: string;
    do {
      judged = JSON.stringify(kept);
      checked = await this.deps.schemas().check(asked.agentId,
                                                asked.transaction, kept);
      kept = this.versionsOf(store.get(key), hash, asked);
    } while (kept && JSON.stringify(kept) !== judged);
    if (checked.ok !== true) {
      log.debug("Leaving AgentApprovals.settle(). Not what its schema says.");
      return checked;
    }
    asked = Object.assign({}, asked, { checked: checked });
    const row = store.get(key);
    const carried = !row || row.expiresAt + RETAIN_MS <= now()
      ? this.carriedTo(asked) : null;
    let out: Json;
    if (carried) {
      out = carried.ok !== true
        ? this.refuse(carried.code, carried.why, carried.error)
        : (this.stateRefusal(carried.row) ||
           await this.spend(carried.key, carried.row.hash, asked, carried));
    } else if (!row || row.expiresAt + RETAIN_MS <= now()) {
      out = await this.repeat(key, hash, asked) ||
        await this.ask(key, hash, asked);
    } else if (row.hash !== hash) {
      out = this.otherwise(row, asked);
    } else if (row.state === 'pending' && row.expiresAt > now()) {
      await this.widen(key);
      out = this.stateRefusal(row);
    } else {
      out = this.stateRefusal(row) || await this.spend(key, hash, asked);
    }
    log.debug("Leaving AgentApprovals.settle(). " + out.ok);
    return out;
  }

  // The approval of the agent above that counts for this one, as its
  // gateway's agent (`agent_carry_over.ts`), or null where none does.
  private carriedTo(asked: Asked): Json {
    const { log } = this.deps;
    log.debug("Entering AgentApprovals.carriedTo().");
    const out = require('./agent_carry_over').carried({
      agentId: asked.agentId, relationshipId: asked.relationshipId,
      transaction: asked.transaction, audiences: asked.audiences });
    log.debug("Leaving AgentApprovals.carriedTo(). " + !!out);
    return out;
  }

  /**
   * `settle()` for a door that issues a token: who the agent acts for and
   * whether it may still act are read from the register here, so every door
   * asks the same.
   *
   * @param issue - `agentId`, the live `relationship`, `sessionId`,
   *   `actions`, which of the scopes are operations, `scopes`,
   *   `audiences`, `transaction`, `risk`, `hostId`, `door`, `grant` and
   *   `sessionChosen`; and `lastRefusal`, whatever else can still refuse
   *   the token,
   *   asked before the approval is spent
   * @returns a promise of `{ ok: true }`, or `{ ok: false, code, error,
   *   sentence }`
   */
  async settleIssuance(issue: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering AgentApprovals.settleIssuance().");
    const renewal = require('../oauth-oidc/agent_renewal');
    const relationshipId = String(issue.relationship.id);
    const hostId = String(issue.hostId || '');
    let settled: Json = null;
    const named = issue.transaction ? {
      operation: issue.transaction.actions[0],
      resource: issue.transaction.identifier } : null;
    const wanted = {
      agentId: issue.agentId, relationshipId: relationshipId,
      sessionId: issue.sessionId, audience: issue.audiences[0],
      // A GNAP location is on either list of a delegation.
      [issue.door === 'gnap' ? 'targets' : 'audiences']: issue.audiences,
      scopes: issue.scopes, actions: issue.actions || [],
      hostIds: hostId ? [hostId] : [], door: issue.door,
      grant: issue.grant };
    try {
      settled = await this.settle({
        agentId: issue.agentId, relationshipId: relationshipId,
        sessionId: issue.sessionId, audiences: issue.audiences,
        scopes: issue.scopes, transaction: issue.transaction,
        // The class of an operation can ask where the delegation does not.
        approval: this.requiresApproval(issue.relationship)
          ? issue.relationship.approval : 'ciba',
        subject: renewal.root(relationshipId),
        risk: String(issue.risk || ''), hostId: hostId,
        sessionChosen: issue.sessionChosen === true,
        mayAsk: function (): Json {
          return require('./agent_issuance').mayAsk(
            Object.assign({ transaction: named }, wanted));
        },
        // Asked again at the spend. The person can take an hour, and a
        // delegation, an agent or a session can end, or be held, meanwhile.
        // Whether this was approved is the row's to say, and it is read
        // beside this: what the policy is told is what would be spent.
        refusal: function (): Json {
          return require('./agent_issuance').mayIssue(
            Object.assign({ approval: named }, wanted)) ||
            (issue.lastRefusal ? issue.lastRefusal() : null);
        }
      });
    } catch (e) {
      log.debug("Caught in AgentApprovals.settleIssuance(): " +
        ((e && (e as Error).message) || e));
    }
    // The approval that was spent, which the token minted on it is noted
    // on (#3730).
    const out = settled && settled.ok === true ? { ok: true,
      approvalId: String(settled.approvalId || '') } : {
      ok: false,
      code: String(errorCodes.codeOf(settled) ||
                   AgentApprovals.CODE_UNCONFIRMED),
      error: String((settled || { error: 'temporarily_unavailable' })
        .error || 'invalid_request'),
      sentence: String((settled && settled.errors && settled.errors[0]) ||
                       UNCONFIRMED)
    };
    log.debug("Leaving AgentApprovals.settleIssuance(). " + out.ok);
    return out;
  }

  // Why a row cannot be spent, or null for one that is approved.
  private stateRefusal(row: ApprovalRow): Json {
    const { log, now } = this.deps;
    log.debug("Entering AgentApprovals.stateRefusal(). " + row.state);
    let out: Json = null;
    if (row.state === 'spent') {
      out = this.refuse(AgentApprovals.CODE_SPENT, SPENT, 'invalid_grant');
    } else if (row.state === 'denied' || row.state === 'cancelled') {
      out = this.refuse(AgentApprovals.CODE_DENIED, DENIED, 'access_denied');
    } else if (row.state === 'expired' || row.expiresAt <= now()) {
      out = this.refuse(AgentApprovals.CODE_EXPIRED, EXPIRED,
                        'expired_token');
    } else if (row.state === 'pending') {
      out = this.refuse(AgentApprovals.CODE_PENDING, PENDING,
                        'authorization_pending');
    }
    log.debug("Leaving AgentApprovals.stateRefusal(). " + !!out);
    return out;
  }

  // Writes the request and tells whoever is asked first.
  private async ask(key: string, hash: string, asked: Asked):
      Promise<Json> {
    const { log, store, now, approvers, setting } = this.deps;
    log.debug("Entering AgentApprovals.ask().");
    const at = now();
    const waiting = store.keys('pending:' + asked.relationshipId)
      .filter(function (one) {
        const held = store.get(one);
        return !!held && held.expiresAt > at;
      });
    if (waiting.length >= AgentApprovals.PENDING_CAP) {
      log.debug("Leaving AgentApprovals.ask(). Full.");
      return this.refuse(AgentApprovals.CODE_FULL, FULL);
    }
    let who: Json = null;
    let first: string[] = [];
    let people: string[] = [];
    try {
      who = approvers.of(asked.relationshipId);
      first = who.person && approvers.available(who.person)
        ? [who.person] : [];
      people = first.length || !who.group ? first
        : await approvers.members(who.group);
    } catch (e) {
      // Nobody is asked in the place of somebody who may well be there.
      log.debug("Caught in AgentApprovals.ask(): " +
        ((e && (e as Error).message) || e));
      log.debug("Leaving AgentApprovals.ask(). Unreadable.");
      return this.refuse(AgentApprovals.CODE_UNREAD, UNCONFIRMED);
    }
    if (!people.length) {
      log.debug("Leaving AgentApprovals.ask(). Nobody.");
      return this.refuse(AgentApprovals.CODE_NOBODY, NOBODY);
    }
    // The wait above let another request for the same transaction write it.
    const before = this.askedAlready(key, hash, at, asked);
    if (before) {
      log.debug("Leaving AgentApprovals.ask(). Asked meanwhile.");
      return before;
    }
    // Another node or cell may be asking at this moment. One of them writes
    // the request, tells the people and is counted.
    const claimed = await this.claimTransaction(key, hash);
    if (claimed.ok !== true) {
      log.debug("Leaving AgentApprovals.ask(). Not claimed.");
      return claimed.refused;
    }
    const meanwhile = this.askedAlready(key, hash, at, asked);
    if (meanwhile) {
      await this.deps.claims.release(claimed.handle);
      log.debug("Leaving AgentApprovals.ask(). Asked during the claim.");
      return meanwhile;
    }
    const lifetime = setting('agents.approvalLifetimeS') * 1000;
    const row: ApprovalRow = {
      key: key, id: stsCrypto.randomUuid(), hash: hash,
      agentId: asked.agentId, relationshipId: asked.relationshipId,
      sessionId: asked.sessionId, scopes: asked.scopes.slice(),
      audiences: asked.audiences.slice(),
      transaction: Object.assign({}, asked.transaction),
      approval: asked.approval, subject: asked.subject, risk: asked.risk,
      agents: approvers.agents(asked.relationshipId),
      person: who.person, group: who.group, asked: people.slice().sort(),
      widened: !first.length, askedAt: at,
      widenAt: at + Math.floor(lifetime / 2), expiresAt: at + lifetime,
      state: 'pending', answeredBy: '', answeredAt: 0, amr: [], goodUntil: 0,
      hostId: asked.hostId || '', standingId: '',
      schemas: asked.checked.used, unchecked: asked.checked.unchecked
    };
    if (asked.call) {
      row.call = asked.call;
      row.tickets = asked.ticket ? [asked.ticket] : [];
    }
    store.put(key, row);
    this.deps.schemas().used(row, asked.checked.warned);
    this.record(row, 'agent.approval.requested', asked.agentId, 'success',
      'An agent asked for the approval of one transaction.');
    require('./agent_metrics').record('approvalsRequested', asked.agentId);
    await this.notify(row, people);
    log.debug("Leaving AgentApprovals.ask(). Asked " + people.length + ".");
    return this.stateRefusal(row);
  }

  // What a request already made for this key answers, or null for none.
  private askedAlready(key: string, hash: string, at: number,
      asked: Asked): Json {
    const { log, store } = this.deps;
    log.debug("Entering AgentApprovals.askedAlready().");
    const row = store.get(key);
    let out: Json = null;
    if (row && row.expiresAt + RETAIN_MS > at) {
      out = row.hash === hash
        ? (this.stateRefusal(row) ||
           this.refuse(AgentApprovals.CODE_PENDING, PENDING,
                       'authorization_pending'))
        : this.otherwise(row, asked);
    }
    log.debug("Leaving AgentApprovals.askedAlready(). " + !!out);
    return out;
  }

  /**
   * Puts a request to the group once the first part of its time has passed
   * without an answer, or once the person can give none. Where the directory
   * cannot say, it stays where it is until the next time.
   *
   * @param key - the row's key
   * @returns a promise of whether anybody was added
   */
  private async widen(key: string): Promise<boolean> {
    const { log, store, now, approvers } = this.deps;
    log.debug("Entering AgentApprovals.widen().");
    const row = store.get(key);
    let people: string[] = [];
    try {
      if (!row || row.state !== 'pending' || row.widened || !row.group ||
          row.expiresAt <= now() ||
          (row.widenAt > now() && approvers.available(row.person))) {
        log.debug("Leaving AgentApprovals.widen(). Not now.");
        return false;
      }
      people = await approvers.members(row.group);
    } catch (e) {
      log.debug("Caught in AgentApprovals.widen(): " +
        ((e && (e as Error).message) || e));
      log.debug("Leaving AgentApprovals.widen(). Unreadable.");
      return false;
    }
    const held = store.get(key);
    if (!held || held.state !== 'pending' || held.widened) {
      log.debug("Leaving AgentApprovals.widen(). Answered meanwhile.");
      return false;
    }
    const added = people.filter(function (one) {
      return held.asked.indexOf(one) < 0;
    });
    // One node puts it to the group and tells them; the job of another, or
    // the agent's next request there, may be doing the same.
    if ((await this.claim(AgentApprovals.WIDEN_SCOPE, key)).ok !== true ||
        (store.get(key) || held).widened) {
      log.debug("Leaving AgentApprovals.widen(). Another does it.");
      return false;
    }
    const written = store.change(key, function (copy) {
      copy.asked = AgentStore.union(copy.asked, people).sort();
      copy.widened = true;
    }) as ApprovalRow;
    this.record(written, 'agent.approval.escalated', '', 'success',
      'A transaction nobody answered was put to a group.');
    await this.notify(written, added);
    log.debug("Leaving AgentApprovals.widen(). " + added.length);
    return added.length > 0;
  }

  // Spends an approved row: the claim, then everything that could have
  // changed while it was asked for, then the row.
  // `carried` is the carry-over a gateway's agent spends it through: the
  // row stays the approved agent's, and the audit row names both.
  private async spend(key: string, hash: string, asked: Asked,
      carried?: Json): Promise<Json> {
    const { log, store, now, claims: claimStore, setting } = this.deps;
    log.debug("Entering AgentApprovals.spend().");
    const before = asked.refusal();
    if (before) {
      log.debug("Leaving AgentApprovals.spend(). The agent may not act.");
      return before;
    }
    const claimed = await this.claim(AgentApprovals.SPEND_SCOPE, key);
    if (claimed.ok !== true) {
      log.debug("Leaving AgentApprovals.spend(). Not claimed.");
      return claimed.reason === 'used'
        ? this.refuse(AgentApprovals.CODE_SPENT, SPENT, 'invalid_grant')
        : this.unconfirmed();
    }
    const row = store.get(key);
    const refused = !row || row.hash !== hash
      ? this.refuse(AgentApprovals.CODE_MISMATCH, MISMATCH)
      : (this.stateRefusal(row) || asked.refusal() ||
         this.kindRefusal(row.given, asked));
    if (refused) {
      // A hold placed while the claim was asked for: nothing was issued, so
      // the approval is still there when the hold is lifted.
      await claimStore.release(claimed.handle);
      log.debug("Leaving AgentApprovals.spend(). Changed meanwhile.");
      return refused;
    }
    const spent = store.change(key, function (copy) {
      copy.state = 'spent';
      copy.goodUntil = now() +
        setting('agents.approvedTokenLifetimeS') * 1000;
    }) as ApprovalRow;
    if (carried) {
      this.record(spent, 'agent.approval.spent', asked.agentId, 'success',
        'An approval given for ' + carried.from + ' was spent on one ' +
        'token of ' + carried.to + ', its downstream delegation actor, ' +
        'through the carry-over to that actor.', undefined,
        { carriedFrom: carried.from,
          carriedTo: carried.to });
    } else {
      this.record(spent, 'agent.approval.spent', spent.agentId, 'success',
        'An approval was spent on one token.');
    }
    require('./agent_metrics').record('approvalsSpent', spent.agentId);
    log.debug("Leaving AgentApprovals.spend(). Spent.");
    return { ok: true, approvalId: spent.id };
  }

  // Spends a transaction a standing approval covers, by the claim every
  // transaction is asked for under. Null is a transaction none covers: the
  // person is asked.
  private async repeat(key: string, hash: string, asked: Asked):
      Promise<Json> {
    const { log, store, now, claims: claimStore, setting } = this.deps;
    log.debug("Entering AgentApprovals.repeat().");
    const standing = this.deps.standing();
    const id = await standing.covering(asked);
    const before = id ? asked.refusal() : null;
    if (!id || before) {
      log.debug("Leaving AgentApprovals.repeat(). " + (id ? 'Held.' : 'No.'));
      return before;
    }
    const claimed = await this.claimTransaction(key, hash);
    if (claimed.ok !== true) {
      log.debug("Leaving AgentApprovals.repeat(). Not claimed.");
      return claimed.refused;
    }
    const run = await standing.take(id);
    const held = store.get(key);
    let refused: Json = null;
    if (run.ok !== true && run.reason === 'store') {
      refused = this.unconfirmed();
    } else if (held && held.expiresAt + RETAIN_MS > now()) {
      // It was put to a person meanwhile, and is theirs to answer.
      refused = this.stateRefusal(held) || this.refuse(
        AgentApprovals.CODE_PENDING, PENDING, 'authorization_pending');
    } else {
      refused = asked.refusal() ||
        (run.ok === true ? this.kindRefusal(run.given, asked) : null);
    }
    if (refused || run.ok !== true) {
      await claimStore.release(claimed.handle);
      log.debug("Leaving AgentApprovals.repeat(). No run.");
      return refused;
    }
    const at = now();
    const row: ApprovalRow = {
      key: key, id: stsCrypto.randomUuid(), hash: hash,
      agentId: asked.agentId, relationshipId: asked.relationshipId,
      sessionId: asked.sessionId, scopes: asked.scopes.slice(),
      audiences: asked.audiences.slice(),
      transaction: Object.assign({}, asked.transaction),
      approval: asked.approval, subject: asked.subject, risk: asked.risk,
      agents: this.deps.approvers.agents(asked.relationshipId),
      person: '', group: '', asked: [], widened: true, askedAt: at,
      widenAt: at,
      expiresAt: at + setting('agents.approvalLifetimeS') * 1000,
      state: 'spent', answeredBy: run.chosenBy,
      answeredSubject: run.signedInAs || '', answeredAt: at, amr: [],
      goodUntil: at + setting('agents.approvedTokenLifetimeS') * 1000,
      hostId: asked.hostId || '', standingId: id, given: run.given,
      schemas: asked.checked.used, unchecked: asked.checked.unchecked
    };
    if (asked.call) {
      row.call = asked.call;
      row.tickets = asked.ticket ? [asked.ticket] : [];
    }
    store.put(key, row);
    this.deps.schemas().used(row, asked.checked.warned);
    standing.ran(id, asked);
    this.record(row, 'agent.approval.spent', row.agentId, 'success',
      'Run ' + run.run + ' of a standing approval was issued one token.');
    log.debug("Leaving AgentApprovals.repeat(). Run " + run.run + ".");
    return { ok: true, approvalId: row.id, standingId: id, run: run.run };
  }

  // The refusal where the store that has the claims could not be asked.
  private unconfirmed(): Json {
    const { log } = this.deps;
    log.debug("Entering AgentApprovals.unconfirmed().");
    log.debug("Leaving AgentApprovals.unconfirmed().");
    return this.refuse(AgentApprovals.CODE_UNCONFIRMED, UNCONFIRMED,
                       'temporarily_unavailable');
  }

  // The claim on one transaction of a delegation, once in the realm. Where
  // somebody has it, `refused` says what is known of theirs.
  private async claimTransaction(key: string, hash: string): Promise<Json> {
    const { log, claims: claimStore } = this.deps;
    log.debug("Entering AgentApprovals.claimTransaction().");
    const here = this.deps.here();
    const contents = claimStore.digestOf('agent-approval-contents', hash);
    const claimed = await this.claim(AgentApprovals.ASK_SCOPE, key,
                                     here + '|' + contents);
    if (claimed.ok === true) {
      log.debug("Leaving AgentApprovals.claimTransaction(). Claimed.");
      return claimed;
    }
    // A store in memory is one process's and names no holder.
    const held = String((claimed.existing && claimed.existing.origin) || '')
      .split('|');
    const known = held.length === 2;
    let refused: Json;
    if (claimed.reason !== 'used') {
      refused = this.unconfirmed();
    } else if (known && held[1] !== contents) {
      refused = this.refuse(AgentApprovals.CODE_MISMATCH, held[0] === here
        ? MISMATCH : MISMATCH + ' ' + ELSEWHERE);
    } else if (known && held[0] !== here) {
      refused = this.refuse(AgentApprovals.CODE_ELSEWHERE, ELSEWHERE);
    } else {
      // Another request here has it and has not written its row yet, or this
      // node has not heard. The next one reads what became of it.
      refused = this.refuse(AgentApprovals.CODE_PENDING, PENDING,
                            'authorization_pending');
    }
    log.debug("Leaving AgentApprovals.claimTransaction(). Not claimed.");
    return { ok: false, refused: refused };
  }

  // A one-time claim on a row, given back if the operation is rolled back.
  // `holder` is what another claimant is told of this one.
  private async claim(scope: string, key: string, holder?: string):
      Promise<Json> {
    const { log, store, now, claims: claimStore } = this.deps;
    log.debug("Entering AgentApprovals.claim(). " + scope);
    const row = store.get(key);
    // A row past its keeping is about to be replaced by a new request.
    const kept = row && row.expiresAt + RETAIN_MS > now();
    const until = (kept ? row.expiresAt : now() +
      this.deps.setting('agents.approvalLifetimeS') * 1000) + RETAIN_MS;
    let out: Json;
    try {
      out = await claimStore.claim(Object.assign({ scope: scope, value: key,
        ttlMs: Math.max(1, until - now()) },
      holder ? { origin: holder } : {}));
    } catch (e) {
      log.debug("Caught in AgentApprovals.claim(): " +
        ((e && (e as Error).message) || e));
      out = { ok: false, reason: 'store' };
    }
    if (out && out.ok === true) {
      writeScope.compensate(function () {
        return claimStore.release(out.handle);
      });
    }
    log.debug("Leaving AgentApprovals.claim(). " + !!(out && out.ok));
    return out || { ok: false, reason: 'store' };
  }

  // The request a person may answer now, by its id. `row` is null with the
  // reason in `refused`.
  private answerable(id: unknown, username: string):
      { row: ApprovalRow | null, refused: Json } {
    const { log, now } = this.deps;
    log.debug("Entering AgentApprovals.answerable().");
    const row = this.rowOf(id);
    const relations = row ? this.relationsNow(row, username) : [];
    let refused: Json = null;
    if (!relations) {
      refused = this.refuse(AgentApprovals.CODE_UNREAD, UNSAVED);
    } else if (!row || !relations.length) {
      refused = this.refuse(AgentApprovals.CODE_NOT_YOURS, NOT_YOURS);
    } else if (row.state === 'expired' || row.expiresAt <= now()) {
      refused = this.refuse(AgentApprovals.CODE_EXPIRED, EXPIRED);
    } else if (row.state !== 'pending' && row.state !== 'approved') {
      refused = this.refuse(AgentApprovals.CODE_ANSWERED, ANSWERED);
    }
    log.debug("Leaving AgentApprovals.answerable(). " + !refused);
    return { row: refused ? null : row, refused: refused };
  }

  // Whether the register and the directory still name this person: they are
  // the first approver now, or a member of the group that was asked.
  private stillApprover(row: ApprovalRow, username: string): boolean {
    const { log, approvers } = this.deps;
    log.debug("Entering AgentApprovals.stillApprover().");
    const names = approvers.of(row.relationshipId);
    const yes = (!!names.person &&
        names.person.toLowerCase() === username.toLowerCase()) ||
      (row.widened && !!names.group && names.group === row.group &&
       approvers.memberOf(username, names.group));
    log.debug("Leaving AgentApprovals.stillApprover(). " + yes);
    return yes;
  }

  /**
   * One request, for the portal to say what an approval of it needs.
   *
   * @param id - the request
   * @param username - the person who would answer
   * @returns the request as `waitingFor()` lists it, or null
   */
  requestFor(id: unknown, username: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentApprovals.requestFor().");
    const found = this.answerable(id, username);
    log.debug("Leaving AgentApprovals.requestFor(). " + !!found.row);
    return found.row ? this.view(found.row) : null;
  }

  // The subject somebody signed in as, or '' where none is known. One made
  // for a client alone (a pairwise one) names no entry.
  private static subjectIn(caller: Json): string {
    helpers.log.debug("Entering AgentApprovals.subjectIn().");
    const sub = String((caller && caller.sub) || '');
    helpers.log.debug("Leaving AgentApprovals.subjectIn().");
    return /^urn:uuid:/i.test(sub) ? sub : '';
  }

  /**
   * Records a person's answer, which `refusalOf()` was asked about first.
   * Denying a request that was approved and not spent withdraws it.
   *
   * @param id - the request
   * @param username - the person answering, from their own session
   * @param approve - true to approve, false to deny
   * @param facts - `amr`, what their session proved, and `standing` where
   *   they let the agent repeat it: `days`, `runs` and `limits`. With
   *   `endSession`, a denial ends the execution session as well, where the
   *   policy permits it to `caller`, who signed in as
   *   `agent_administration.ts` describes them. Without a `caller` the
   *   answer says nothing of who gave it, and does not carry over
   * @returns a promise of `{ ok: true, state, standing }`, with
   *   `sessionEnded` where that was asked, or a refusal
   */
  async answer(id: unknown, username: string, approve: boolean,
      facts: Json): Promise<Json> {
    const { log, store, now, claims: claimStore } = this.deps;
    log.debug("Entering AgentApprovals.answer(). approve=" + approve);
    const found = this.answerable(id, username);
    if (!found.row) {
      log.debug("Leaving AgentApprovals.answer(). Not answerable.");
      return found.refused;
    }
    const was = found.row.state;
    if (approve && was === 'approved') {
      log.debug("Leaving AgentApprovals.answer(). Already approved.");
      return this.refuse(AgentApprovals.CODE_ANSWERED, ANSWERED);
    }
    if (approve && this.deps.ended(found.row)) {
      log.debug("Leaving AgentApprovals.answer(). It has ended.");
      return this.refuse(AgentApprovals.CODE_ENDED, ENDED);
    }
    const standing = this.deps.standing();
    const wanted = approve && facts && facts.standing;
    const terms = wanted ? standing.terms(found.row, facts.standing) : null;
    if (terms && terms.ok !== true) {
      log.debug("Leaving AgentApprovals.answer(). No standing approval.");
      return terms;
    }
    // The kind the policy was asked about, just before this.
    const kind = this.needed(found.row.relationshipId, found.row.approval);
    const key = found.row.key;
    const claimed = await this.claim(was === 'approved'
      ? AgentApprovals.SPEND_SCOPE : AgentApprovals.ANSWER_SCOPE, key);
    if (claimed.ok !== true) {
      log.debug("Leaving AgentApprovals.answer(). Not claimed.");
      return claimed.reason === 'used'
        ? this.refuse(AgentApprovals.CODE_ANSWERED, ANSWERED)
        : this.refuse(AgentApprovals.CODE_UNSAVED, UNSAVED);
    }
    // Read again after the wait: what is held now is what is answered.
    const again = this.answerable(id, username);
    if (!again.row || again.row.state !== was ||
        (approve && this.deps.ended(again.row))) {
      await claimStore.release(claimed.handle);
      log.debug("Leaving AgentApprovals.answer(). Changed meanwhile.");
      return again.refused || this.refuse(AgentApprovals.CODE_ENDED, ENDED);
    }
    const strong = approve ? this.needed(again.row.relationshipId,
                                         again.row.approval) : kind;
    if (approve && !this.accepts(kind, [strong])) {
      await claimStore.release(claimed.handle);
      log.debug("Leaving AgentApprovals.answer(). Another kind now.");
      return strong ? this.refuse(AgentApprovals.CODE_WEAKER, STRONGER)
        : this.refuse(AgentApprovals.CODE_UNREAD, UNSAVED);
    }
    // THE NAME HAS TO BE THEIRS STILL. The door knows who signed in, and a
    // username can be given to somebody else during the wait above, who
    // would then be the one found to be an approver. Nothing is waited for
    // from here to the write.
    const signedIn = AgentApprovals.subjectIn(facts && facts.caller);
    let subject = '';
    let holder = '';
    try {
      subject = signedIn ? this.deps.subjectOf(signedIn) : '';
      holder = signedIn ? this.deps.subjectOf(username) : '';
    } catch (e) {
      log.debug("Caught in AgentApprovals.answer(): " +
        ((e && (e as Error).message) || e));
      await claimStore.release(claimed.handle);
      log.debug("Leaving AgentApprovals.answer(). Unreadable.");
      return this.refuse(AgentApprovals.CODE_UNREAD, UNSAVED);
    }
    if (signedIn && (!subject || subject !== holder)) {
      await claimStore.release(claimed.handle);
      log.debug("Leaving AgentApprovals.answer(). Another person's name now.");
      return this.refuse(AgentApprovals.CODE_NOT_YOURS, NOT_YOURS);
    }
    const state: State = approve ? 'approved'
      : (was === 'approved' ? 'cancelled' : 'denied');
    const written = store.change(key, function (copy) {
      copy.state = state;
      copy.answeredBy = username;
      copy.answeredSubject = subject;
      copy.answeredAt = now();
      copy.amr = ((facts && facts.amr) || []).map(String);
      if (approve) {
        copy.given = kind;
      }
    }) as ApprovalRow;
    this.record(written, 'agent.approval.' + state, username,
      approve ? 'success' : 'refused', username + ' ' +
      (approve ? 'approved' : (state === 'denied' ? 'denied' : 'withdrew')) +
      ' a transaction an agent asked for.',
      approve ? undefined : AgentApprovals.CODE_DENIED);
    const given = terms ? standing.grant(written, terms, username,
                                         subject) : null;
    if (state === 'cancelled') {
      require('../ssf/agent_signals').emit({ type: 'approval-revoked',
        subject: written.id, agent: written.agentId });
      // What was let repeat with it goes with it.
      await standing.withdrawn(written.id, username);
    }
    require('./attention').settled(written.asked, 'agent-approval');
    if (written.ciba && was === 'pending') {
      // The client that asked over CIBA is told. It never rejects.
      await require('../oauth-oidc/ciba').approvalAnswered(written.ciba,
                                                           approve);
    }
    const out: Json = { ok: true, state: state, standing: given };
    if (!approve && facts && facts.endSession === true) {
      out.sessionEnded = this.endSession(written, username,
                                         facts.caller);
    }
    log.debug("Leaving AgentApprovals.answer(). " + state);
    return out;
  }

  /**
   * Asks the access-control policy whether a person may answer a request:
   * who asks, whether they are one of its approvers now, what became of it,
   * how they signed in, and the stronger of the kind of approval asked for
   * and the one the delegation says now. `answer()` reads the request again
   * under its claim, so what was decided here still holds when it is written.
   *
   * @param id - the request
   * @param caller - who asks, as `agent_administration.ts` describes them
   * @param act - `approve` or `deny`; denying what was approved is asked as
   *   `withdraw`
   * @param signIn - `{ age, limit, classes }` of their session
   * @returns null when they may, or the refusal, which says nothing about a
   *   request that is not theirs
   */
  refusalOf(id: unknown, caller: Json, act: 'approve' | 'deny',
      signIn?: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AgentApprovals.refusalOf(). " + act);
    const row = this.rowOf(id);
    const username = CallerIdentity.nameHere(caller);
    const known = row ? this.relationsNow(row, username) : [];
    const relations = known || [];
    // What has expired or was answered is nobody's to decide any more, and
    // only its approvers are told so.
    const needed = row ? this.needed(row.relationshipId, row.approval) : '';
    const over = !known
      ? this.refuse(AgentApprovals.CODE_UNREAD, UNSAVED)
      : !relations.length ? null
      : (this.answerable(id, username).refused ||
         (act === 'approve' && !needed
           ? this.refuse(AgentApprovals.CODE_UNREAD, UNSAVED) : null));
    const out = over || this.deps.administration().decide({
      kind: 'agent-approval', id: row ? row.id : '',
      act: act === 'deny' && row && row.state === 'approved' ? 'withdraw'
        : act,
      caller: caller, relations: relations, state: row ? [row.state] : [],
      approval: row ? needed || row.approval : undefined, signIn: signIn });
    log.debug("Leaving AgentApprovals.refusalOf(). " + !out);
    return out;
  }

  // The request of an id, or null.
  private rowOf(id: unknown): ApprovalRow | null {
    const { log, store } = this.deps;
    log.debug("Entering AgentApprovals.rowOf().");
    const key = typeof id === 'string' && id ? store.keys('id:' + id)[0]
      : undefined;
    log.debug("Leaving AgentApprovals.rowOf(). " + !!key);
    return key ? store.get(key) : null;
  }

  // `relationsTo()`, or null where the directory cannot be read.
  private relationsNow(row: ApprovalRow, username: string): string[] | null {
    const { log } = this.deps;
    log.debug("Entering AgentApprovals.relationsNow().");
    let out: string[] | null = null;
    try {
      out = this.relationsTo(row, username);
    } catch (e) {
      log.debug("Caught in AgentApprovals.relationsNow(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentApprovals.relationsNow(). " + !!out);
    return out;
  }

  // `approver` for somebody the request was put to, whom the register and
  // the directory still name.
  private relationsTo(row: ApprovalRow, username: string): string[] {
    const { log, approvers } = this.deps;
    log.debug("Entering AgentApprovals.relationsTo().");
    const who = String(username || '').toLowerCase();
    const yes = !!who && row.asked.some(function (one) {
      return one.toLowerCase() === who;
    }) && this.stillApprover(row, username) && approvers.available(username);
    log.debug("Leaving AgentApprovals.relationsTo(). " + yes);
    return yes ? ['approver'] : [];
  }

  // Ends the session of a request that was just denied, and nothing else:
  // the delegation stays, and so does every other session of it. The denial
  // is recorded already and stands whatever happens here. False where the
  // session may still be running.
  private endSession(row: ApprovalRow, username: string, caller: Json):
      boolean {
    const { log } = this.deps;
    log.debug("Entering AgentApprovals.endSession().");
    let code = '';
    let ended = false;
    try {
      const sessions = this.deps.sessions();
      const held = sessions.get(row.sessionId);
      const session = held && held.ok === true ? held.session : null;
      if (!session) {
        code = AgentApprovals.CODE_NOT_ENDED;
      } else if (this.deps.administration().decide({
        kind: 'agent-approval', id: row.id, act: 'endSession',
        caller: caller, relations: row.answeredBy === username
          ? this.relationsTo(row, username) : [],
        state: session.delegationId === row.relationshipId &&
          'urn:uuid:' + session.agentId === row.agentId
          ? ['session-of-request'] : [] })) {
        code = AgentApprovals.CODE_NOT_ENDED_BY;
      } else {
        const done = session.endedAt ? null : sessions.terminate(session.id);
        ended = !done || (done.ok === true && done.session.live === false);
        code = ended ? '' : AgentApprovals.CODE_NOT_ENDED;
      }
    } catch (e) {
      log.debug("Caught in AgentApprovals.endSession(): " +
        ((e && (e as Error).message) || e));
      code = AgentApprovals.CODE_NOT_ENDED;
    }
    this.deps.audit().record(Object.assign({
      category: 'admin', action: 'agent.session.terminated',
      actor: username, outcome: ended ? 'success' : 'refused',
      protocol: 'Agents', channel: 'portal', target: row.sessionId,
      summary: ended ? 'A person who denied a transaction ended its ' +
        'execution session.' : 'A person who denied a transaction could ' +
        'not end its execution session.',
      detail: { sessionId: row.sessionId, agentId: row.agentId,
                delegationId: row.relationshipId, approvalId: row.id }
    }, code ? { errorCode: code } : {}));
    log.debug("Leaving AgentApprovals.endSession(). " + ended);
    return ended;
  }

  /**
   * What a person who approves a request may let the agent repeat.
   *
   * @param request - the request, as `waitingFor()` lists it
   * @returns `{ days, runs, choose }`, or null
   */
  offer(request: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AgentApprovals.offer().");
    log.debug("Leaving AgentApprovals.offer().");
    return this.deps.standing().offer(request);
  }

  // What a person is shown.
  private view(row: ApprovalRow): Json {
    const { log } = this.deps;
    const t = row.transaction;
    log.debug("Entering AgentApprovals.view().");
    log.debug("Leaving AgentApprovals.view().");
    return {
      id: row.id, state: row.state, agentId: row.agentId,
      relationshipId: row.relationshipId, sessionId: row.sessionId,
      agents: row.agents.slice(),
      subject: row.subject,
      approval: this.needed(row.relationshipId, row.approval) || row.approval,
      transactionId: t.transaction_id, operation: t.actions[0],
      resource: t.identifier,
      details: Object.keys(t.details || {}).map(function (name) {
        return { name: name, value: t.details[name],
                 checked: !!row.unchecked && row.unchecked.indexOf(name) < 0 };
      }),
      ...(t.payee ? { payee: t.payee, amount: t.amount,
                      currency: t.currency } : {}),
      ...(row.message ? { message: row.message } : {}),
      scopes: row.scopes.slice(), audiences: row.audiences.slice(),
      risk: row.risk, answeredBy: row.answeredBy,
      at: new Date(row.askedAt).toISOString(),
      expiresAt: new Date(row.expiresAt).toISOString()
    };
  }

  /**
   * The requests of one delegation that nobody has answered, for an
   * administrator's page. There are at most `PENDING_CAP`.
   *
   * @param relationshipId - the delegation
   * @returns the requests, oldest first
   */
  waitingOn(relationshipId: unknown): Json[] {
    const { log, store, now } = this.deps;
    log.debug("Entering AgentApprovals.waitingOn().");
    const at = now();
    const rows = store.keys('pending:' + String(relationshipId || ''))
      .map((key) => store.get(key))
      .filter((row): row is ApprovalRow => !!row && row.expiresAt > at &&
        !this.deps.ended(row))
      .sort(function (a, b) {
        return a.askedAt - b.askedAt || (a.id < b.id ? -1 : 1);
      });
    log.debug("Leaving AgentApprovals.waitingOn(). " + rows.length);
    return rows.map((row) => this.view(row));
  }

  /**
   * The requests this person can still answer or withdraw, oldest first.
   * One whose delegation, agent or session has ended is not among them.
   *
   * @param username - the person
   * @returns the requests; it throws where the directory cannot be read
   */
  waitingFor(username: string): Json[] {
    const { log, store } = this.deps;
    const self = this;
    log.debug("Entering AgentApprovals.waitingFor().");
    const who = String(username || '').toLowerCase();
    const rows = (who ? store.keys('asked:' + who) : [])
      .map(function (key) {
        const row = store.get(key);
        const found = row ? self.answerable(row.id, username) : null;
        if (found && errorCodes.codeOf(found.refused) ===
            AgentApprovals.CODE_UNREAD) {
          // A page without it would say that nothing waits.
          throw new Error('whom a request waits for could not be read');
        }
        return found ? found.row : null;
      }).filter(function (row): row is ApprovalRow {
        return !!row && !self.deps.ended(row);
      }).sort(function (a, b) {
        return a.askedAt - b.askedAt || (a.id < b.id ? -1 : 1);
      });
    log.debug("Leaving AgentApprovals.waitingFor(). " + rows.length);
    return rows.map(function (row) {
      return self.view(row);
    });
  }

  /**
   * Whether any request here was put to a person, answered or not.
   *
   * @param username - the person
   * @returns true when one was
   */
  anyFor(username: string): boolean {
    const { log, store } = this.deps;
    log.debug("Entering AgentApprovals.anyFor().");
    const who = String(username || '').toLowerCase();
    log.debug("Leaving AgentApprovals.anyFor().");
    return !!who && store.keys('asked:' + who).length > 0;
  }

  /**
   * The job: puts unanswered requests to their group, writes down the ones
   * that expired, and deletes old rows.
   *
   * @returns a promise of what was done
   */
  async sweep(): Promise<Json> {
    const { log, store, now } = this.deps;
    log.debug("Entering AgentApprovals.sweep().");
    const out = { escalated: 0, expired: 0, removed: 0,
                  standing: await this.deps.standing().sweep() };
    for (const key of store.keys('pending')) {
      const row = store.get(key);
      if (row && row.state === 'pending' && row.expiresAt <= now()) {
        const written = store.change(key, function (copy) {
          copy.state = 'expired';
        }) as ApprovalRow;
        this.record(written, 'agent.approval.expired', '', 'refused',
          'Nobody answered a transaction an agent asked for.',
          AgentApprovals.CODE_EXPIRED);
        out.expired += 1;
      } else if (await this.widen(key)) {
        out.escalated += 1;
      }
    }
    store.all().forEach(function (row) {
      if (row.expiresAt + RETAIN_MS <= now()) {
        store.remove(row.key);
        out.removed += 1;
      }
    });
    log.debug("Leaving AgentApprovals.sweep().");
    return out;
  }

  /**
   * Registers the job, once.
   *
   * @returns whether this call registered it
   */
  registerJobs(): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentApprovals.registerJobs().");
    const s = this.deps.scheduler();
    if (s.job(JOB)) {
      log.debug("Leaving AgentApprovals.registerJobs(). Already there.");
      return false;
    }
    const self = this;
    s.register({
      id: JOB,
      title: 'Agent approval requests',
      describe: 'Puts a transaction its first approver did not answer to ' +
                'the group behind them, records the requests that expired, ' +
                'and deletes those past their retention (#3028).',
      owner: 'common/agent_approvals.ts',
      kind: 'cluster', scope: 'realm',
      everyMs: function (): number {
        return 60 * 1000;
      },
      manual: true,
      timeoutS: 300,
      run: function (): Promise<Json> {
        return self.sweep();
      }
    });
    log.debug("Leaving AgentApprovals.registerJobs().");
    return true;
  }
}

const approvals = new AgentApprovals();

export = approvals;
